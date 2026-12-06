import Foundation

struct GuardPacketPolicy {
    private let policy: GuardPolicy
    private let prefixes: [IPPrefix]
    private let resolvers: Set<IPAddress>
    private let endpoints: [IPAddress: [GuardEndpoint]]
    private var snapshot: GuardSnapshot?
    private var domains: [IPAddress: Date] = [:]
    var socketFilterReady = false

    init(_ policy: GuardPolicy) {
        self.policy = policy
        prefixes = policy.routing.prefixes
        resolvers = Set(policy.resolvers.compactMap(IPAddress.init))
        endpoints = Dictionary(grouping: policy.endpoints, by: { IPAddress($0.address)! })
    }

    mutating func update(_ snapshot: GuardSnapshot?) {
        self.snapshot = snapshot.flatMap { $0.generation == policy.generation ? $0 : nil }
        domains = [:]
        for mapping in self.snapshot?.mappings ?? [] {
            if let address = IPAddress(mapping.address) {
                domains[address] = max(domains[address] ?? .distantPast, mapping.expiresAt)
            }
        }
    }

    func allows(_ bytes: UnsafeRawBufferPointer, interface: String, index: UInt32, outbound: Bool, now: Date = .now) -> Bool {
        if interface == "lo0" { return true }
        if let snapshot, let boot = snapshot.bootSession, boot == GuardSnapshot.currentBootSession, snapshot.interface == interface, index != 0, snapshot.interfaceIndex == index { return true }
        if let ip = IPPacket(bytes) {
            return allowsIP(ip, bytes: bytes, outbound: outbound, now: now)
        }
        // The filter may also receive Ethernet frames. Keep ARP working so the
        // outer tunnel socket can resolve its next hop after a link change.
        guard bytes.count >= 14 else { return false }
        var type = IPPacket.word(bytes, 12)
        var offset = 14
        for _ in 0..<2 where type == 0x8100 || type == 0x88a8 {
            guard offset + 4 <= bytes.count else { return false }
            type = IPPacket.word(bytes, offset + 2)
            offset += 4
        }
        let payload = UnsafeRawBufferPointer(rebasing: bytes[offset...])
        if type == 0x0806 {
            return payload.count >= 28 && IPPacket.word(payload, 0) == 1 &&
                IPPacket.word(payload, 2) == 0x0800 && payload[4] == 6 && payload[5] == 4 &&
                (1...2).contains(IPPacket.word(payload, 6))
        }
        guard type == 0x0800 || type == 0x86dd, let ip = IPPacket(payload),
              ip.source.isIPv4 == (type == 0x0800) else { return false }
        return allowsIP(ip, bytes: payload, outbound: outbound, now: now)
    }

    private func allowsIP(_ ip: IPPacket, bytes: UnsafeRawBufferPointer, outbound: Bool, now: Date) -> Bool {
        let remote = outbound ? ip.destination : ip.source
        let ports = ip.ports(bytes)
        if let ports {
            let localPort = outbound ? ports.source : ports.destination
            let remotePort = outbound ? ports.destination : ports.source
            if ip.protocolNumber == 17,
               (localPort == 68 && remotePort == 67 && ip.source.isIPv4 ||
                localPort == 546 && remotePort == 547 && !ip.source.isIPv4) { return true }
            if endpoints[remote]?.contains(where: {
                $0.port == remotePort && $0.protocolNumber == ip.protocolNumber
            }) == true { return socketFilterReady }
        }
        if ip.protocolNumber == 58, let start = ip.transportOffset, start + 8 <= ip.end,
           bytes[7] == 255, (133...136).contains(bytes[start]), bytes[start + 1] == 0 { return true }

        if ports.map({ $0.source == 53 || $0.destination == 53 }) == true || resolvers.contains(remote) { return false }
        let listed = prefixes.contains(where: { $0.contains(remote) })
        switch policy.routing.mode {
        case .all: return false
        case .bypass: return listed || domains[remote].map { $0 > now } == true
        case .only:
            // Retain the last observed target after a transport outage. A new DNS
            // reply will replace the route once the tunnel is available again.
            return !listed && domains[remote] == nil
        }
    }
}
