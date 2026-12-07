import BearNetCore
import Foundation
import Network
import NetworkExtension
import OSLog

final class TunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    // NetworkExtension callbacks and Rust events are serialized on this queue.
    private let queue = DispatchQueue(label: "com.codensk.bearnet.packets")
    private let logger = Logger(subsystem: "com.codensk.bearnet", category: "tunnel")
    private var session: Session?
    private var pendingStart: PendingStart?

    private struct PendingStart {
        let id: UUID
        let transport: ProfileTransport?
        let guardPolicy: GuardPolicy
        let completion: @Sendable (Error?) -> Void
    }

    private enum Failure: Int, Error {
        case missingProfile = 1, invalidSettings, connectionTimedOut, stopped, engineClosed, guardUnavailable
    }

    private final class Session: @unchecked Sendable {
        let client: CoreClient
        let address: String
        let mtu: Int
        let ipv4: [String]
        let ipv6: [String]
        let policy: GuardPolicy
        let store: GuardStore
        var dns: DNSRoutingTable
        let dnsSource: IPAddress?
        var initialDNSDeadline: DispatchTime?
        var mappings: [DNSRoutingTable.Mapping] = []
        var routeAddresses: [String] = []
        var readyToStart = false
        var readingPackets = false
        var interface: (name: String, index: UInt32)?
        var nextRouteCheck = DispatchTime.now()
        var pendingPackets: [NEPacket] = []
        let allowsIPv6: Bool
        let allowsIPv4: Bool
        let deadline = DispatchTime.now() + .seconds(28)
        let monitor = NWPathMonitor()
        var timer: DispatchSourceTimer?
        var buffer = [UInt8](repeating: 0, count: CoreClient.packetCapacity)
        var completion: ((Error?) -> Void)?
        var applyingSettings = false
        var status = TunnelStatus()
        var path: String?
        let https: NativeHTTPSTransport.Configuration?
        var webSocket: NativeHTTPSTransport?
        var wireBuffer = [UInt8](repeating: 0, count: CoreClient.wireCapacity)

        init(client: CoreClient, metadata: ProfileParser.Metadata, https: NativeHTTPSTransport.Configuration?,
             policy: GuardPolicy, completion: @escaping (Error?) -> Void) throws {
            self.client = client
            self.https = https
            self.completion = completion
            self.policy = policy
            store = try GuardStore()
            let previous = store.snapshot().flatMap { $0.generation == policy.generation ? $0 : nil }
            let retained = previous?.mappings.filter { $0.expiresAt > .now } ?? []
            dns = DNSRoutingTable(domains: policy.routing.domains, resolvers: policy.resolvers, retained: retained)
            mappings = dns.mappings(at: .now)
            routeAddresses = mappings.map(\.address)
            let resolverFamily = policy.resolvers.first.flatMap(IPAddress.init)?.isIPv4
            dnsSource = metadata.tunnelIPs.compactMap(IPAddress.init).first { $0.isIPv4 == resolverFamily }
            mtu = metadata.mtu
            guard let portSeparator = metadata.udpEndpoint.lastIndex(of: ":") else { throw Failure.invalidSettings }
            address = metadata.udpEndpoint.prefix(upTo: portSeparator).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            let v4 = metadata.tunnelIPs.filter { !$0.contains(":") }
            let v6 = metadata.tunnelIPs.filter { $0.contains(":") }
            allowsIPv4 = !v4.isEmpty
            allowsIPv6 = !v6.isEmpty
            ipv4 = v4.isEmpty ? ["192.0.2.1"] : v4
            ipv6 = v6.isEmpty ? ["fd00:6265:6172:6e65::1"] : v6
        }

        func settings(mappings: [DNSRoutingTable.Mapping]) -> NEPacketTunnelNetworkSettings {
            let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: address)
            let routing = policy.routing
            let resolvers = policy.resolvers.compactMap(IPAddress.init)
            let dynamic = mappings.compactMap { IPPrefix($0.address) }
            let prefixes = Set(routing.prefixes + dynamic)
            let v4 = NEIPv4Settings(addresses: ipv4, subnetMasks: ipv4.map { _ in "255.255.255.255" })
            let v6 = NEIPv6Settings(addresses: ipv6, networkPrefixLengths: ipv6.map { _ in 128 })
            func ipv4Routes(_ prefixes: Set<IPPrefix>) -> [NEIPv4Route] {
                prefixes.filter { $0.address.isIPv4 }.sorted { $0.description < $1.description }.map {
                    NEIPv4Route(destinationAddress: $0.address.description, subnetMask: $0.ipv4Mask)
                }
            }
            func ipv6Routes(_ prefixes: Set<IPPrefix>) -> [NEIPv6Route] {
                prefixes.filter { !$0.address.isIPv4 }.sorted { $0.description < $1.description }.map {
                    NEIPv6Route(destinationAddress: $0.address.description, networkPrefixLength: NSNumber(value: $0.length))
                }
            }
            let dnsRoutes = Set(resolvers.map { IPPrefix($0) })
            if routing.isSplit {
                // Keep the encrypted transport on the uplink, including after reconnects.
                // The socket filter still restricts access to the configured endpoint ports.
                let outerHosts = Set(policy.endpoints.compactMap { IPPrefix($0.address) }).subtracting(dnsRoutes)
                let included: Set<IPPrefix>
                let exclusions: Set<IPPrefix>
                if routing.mode == .only {
                    let outer = Array(outerHosts)
                    included = Set(prefixes.union(dnsRoutes).flatMap { $0.excluding(outer) })
                    exclusions = outerHosts
                } else {
                    // Scoped sockets can still select an overlapping tunnel route even
                    // when the system routing table shows a direct route to the host.
                    let resolverPrefixes = Array(dnsRoutes)
                    exclusions = Set(prefixes.flatMap { $0.excluding(resolverPrefixes) }).union(outerHosts)
                    let internet = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"].compactMap(IPPrefix.init)
                    let excluded = Array(exclusions)
                    included = Set(internet.flatMap { $0.excluding(excluded) })
                }
                v4.includedRoutes = ipv4Routes(included)
                v6.includedRoutes = ipv6Routes(included)
                v4.excludedRoutes = ipv4Routes(exclusions)
                v6.excludedRoutes = ipv6Routes(exclusions)
            } else {
                v4.includedRoutes = [.default()] + ipv4Routes(dnsRoutes)
                // Explicit halves also install routes when the physical uplink has only IPv4.
                v6.includedRoutes = [.default(), NEIPv6Route(destinationAddress: "::", networkPrefixLength: 1),
                                     NEIPv6Route(destinationAddress: "8000::", networkPrefixLength: 1)] + ipv6Routes(dnsRoutes)
            }
            settings.ipv4Settings = v4
            settings.ipv6Settings = v6
            let dns = NEDNSSettings(servers: policy.resolvers)
            dns.matchDomains = [""]
            settings.dnsSettings = dns
            settings.mtu = NSNumber(value: mtu)
            return settings
        }

        func snapshot(interface: (name: String, index: UInt32)?, mappings: [DNSRoutingTable.Mapping]) -> GuardSnapshot {
            GuardSnapshot(generation: policy.generation, revision: UUID(), interface: interface?.name,
                          interfaceIndex: interface?.index ?? 0, mappings: mappings)
        }

        func filterReady(revision: UUID? = nil) -> Bool {
            guard let receipt = store.receipt(), receipt.generation == policy.generation,
                  let sockets = store.socketReceipt(), sockets.generation == policy.generation else { return false }
            let now = Date.now
            if let revision, receipt.revision != revision { return false }
            return (0..<3).contains(now.timeIntervalSince(receipt.updatedAt)) &&
                (0..<3).contains(now.timeIntervalSince(sockets.updatedAt))
        }

        func finishStarting(_ error: Error?) {
            let callback = completion
            completion = nil
            callback?(error)
        }
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping @Sendable (Error?) -> Void) {
        guard let text = options?[TunnelStatus.startIDOption] as? String, let id = UUID(uuidString: text),
              let policyData = options?[GuardPolicy.preferenceKey] as? Data,
              let policy = try? GuardPolicy.decode(policyData) else {
            completionHandler(Failure.missingProfile)
            return
        }
        let transport = (options?[TunnelStatus.transportOption] as? String).flatMap(ProfileTransport.init(rawValue:))
        queue.async {
            self.pendingStart?.completion(Failure.stopped)
            self.pendingStart = PendingStart(id: id, transport: transport, guardPolicy: policy, completion: completionHandler)
            self.queue.asyncAfter(deadline: .now() + .seconds(10)) {
                guard let pending = self.pendingStart, pending.id == id else { return }
                self.pendingStart = nil
                pending.completion(Failure.missingProfile)
            }
        }
    }

    private func start(profile: Data, pending: PendingStart) {
        do {
            let metadata = try ProfileParser.validatedMetadata(profile)
            let mode = switch pending.transport {
            case .udpOnly: BEARNET_MODE_UDP_ONLY
            case .httpsOnly: BEARNET_MODE_HTTPS_ONLY
            case .auto: BEARNET_MODE_AUTO
            case nil: BEARNET_MODE_PROFILE
            }
            let https = try metadata.httpsEndpoint.map { _ in
                try JSONDecoder().decode(NativeHTTPSTransport.Configuration.self, from: profile)
            }
            let client = try CoreClient(profile: profile, mode: https == nil ? mode : mode | BEARNET_NATIVE_HTTPS)
            let current = try Session(client: client, metadata: metadata, https: https, policy: pending.guardPolicy, completion: pending.completion)
            start(current)
        } catch {
            pending.completion(error)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping @Sendable () -> Void) {
        queue.async {
            let pending = self.pendingStart
            self.pendingStart = nil
            pending?.completion(Failure.stopped)
            if let session = self.session { self.end(session, error: Failure.stopped) }
            completionHandler()
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: (@Sendable (Data?) -> Void)?) {
        queue.async {
            if let pending = self.pendingStart {
                let prefix = TunnelStatus.profilePrefix(pending.id)
                if messageData.count > prefix.count,
                   messageData.count <= ProfileParser.maximumSize + prefix.count,
                   messageData.starts(with: prefix) {
                    self.pendingStart = nil
                    var profile = Data(messageData.dropFirst(prefix.count))
                    defer { profile.resetBytes(in: 0..<profile.count) }
                    self.start(profile: profile, pending: pending)
                    completionHandler?(TunnelStatus.profileAccepted)
                    return
                }
            }
            guard messageData == TunnelStatus.request, let session = self.session else {
                completionHandler?(nil)
                return
            }
            completionHandler?(try? JSONEncoder().encode(session.status))
        }
    }

    override func wake() {
        queue.async {
            guard let session = self.session else { return }
            try? session.client.networkChanged()
        }
    }

    private func start(_ current: Session) {
        if let previous = session { end(previous, error: Failure.stopped) }
        session = current
        current.monitor.pathUpdateHandler = { [weak self, weak current] path in
            guard let self, let current, self.session === current else { return }
            let interfaces = path.availableInterfaces.filter { !$0.name.hasPrefix("utun") }.map(\.name)
            // Installing NetworkExtension policy can change the generic path's
            // status even when the underlying network has stayed the same.
            let key = Set(interfaces).sorted().joined(separator: ",")
            if let previous = current.path, previous != key {
                self.logger.info("Physical path changed from \(previous, privacy: .public) to \(key, privacy: .public)")
                try? current.client.networkChanged()
            }
            current.path = key
        }
        current.monitor.start(queue: queue)
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now(), repeating: .milliseconds(2), leeway: .microseconds(250))
        timer.setEventHandler { [weak self, weak current] in
            guard let self, let current, self.session === current else { return }
            self.poll(current)
        }
        current.timer = timer
        timer.resume()
    }

    private func poll(_ current: Session) {
        if current.completion != nil, DispatchTime.now() >= current.deadline {
            logger.error("Tunnel startup timed out; filter receipt received: \(current.readyToStart, privacy: .public)")
            end(current, error: current.readyToStart ? Failure.connectionTimedOut : Failure.guardUnavailable)
            return
        }
        if !current.readyToStart {
            guard current.filterReady() else { return }
            do {
                try current.client.start()
                current.readyToStart = true
            } catch {
                end(current, error: error)
            }
            return
        }
        var packets: [NEPacket] = []
        do {
            if let configuration = current.https {
                current.webSocket?.tick()
                while current.webSocket?.sending != true,
                      let event = try current.client.readWire(into: &current.wireBuffer) {
                    switch event.kind {
                    case BEARNET_WIRE_OPEN:
                        current.webSocket?.cancel()
                        current.webSocket = NativeHTTPSTransport(id: event.id, configuration: configuration, client: current.client, queue: queue)
                    case BEARNET_WIRE_SEND: current.webSocket?.send(event.frame)
                    case BEARNET_WIRE_CLOSE:
                        current.webSocket?.cancel()
                        current.webSocket = nil
                    default: break
                    }
                }
            }
            for _ in 0..<64 {
                guard let event = try current.client.readEvent(into: &current.buffer) else { break }
                switch event {
                case .state(let state, let code):
                    logger.info("engine state \(state.rawValue, privacy: .public) code \(code, privacy: .public)")
                    if state == .closed {
                        handleEngineFailure(current, error: Failure.engineClosed)
                        return
                    }
                    update(state, for: current)
                    if current.status.transport == nil { packets.removeAll() }
                case .metrics(let metrics):
                    current.status.handshakeRTTNanoseconds = metrics.handshakeRTTNanoseconds
                    current.status.pathRTTNanoseconds = current.status.transport == .httpsOnly
                        ? current.webSocket?.pingRTTNanoseconds : metrics.pathRTTNanoseconds
                    current.status.bytesIn = metrics.bytesIn
                    current.status.bytesOut = metrics.bytesOut
                    current.status.quota = current.status.transport == nil ? nil : metrics.quota
                    if metrics.pathRTTNanoseconds != nil, current.status.transport != nil {
                        installRoutesIfNeeded(current)
                    }
                case .packet(let packet):
                    guard current.status.transport != nil,
                          let version = packet.first.map({ $0 >> 4 }) else { continue }
                    guard version == 4 && current.allowsIPv4 || version == 6 && current.allowsIPv6 else { continue }
                    let answer = current.dns.observeAnswer(packet, now: .now)
                    if answer != .unrelated { current.nextRouteCheck = .now() }
                    guard current.completion == nil, answer != .internalReply else { continue }
                    let object = NEPacket(data: packet, protocolFamily: sa_family_t(version == 4 ? AF_INET : AF_INET6))
                    if answer == .waitForRoutes {
                        if current.pendingPackets.count < 64 { current.pendingPackets.append(object) }
                    } else {
                        packets.append(object)
                    }
                }
            }
        } catch {
            handleEngineFailure(current, error: error)
            return
        }
        if !packets.isEmpty { _ = packetFlow.writePacketObjects(packets) }
        if current.initialDNSDeadline != nil { installRoutesIfNeeded(current) }
        if current.completion == nil, current.status.transport != nil, !current.applyingSettings,
           current.nextRouteCheck <= .now() {
            current.nextRouteCheck = .now() + .milliseconds(250)
            sendRuleLookups(current)
            let mappings = current.dns.mappings(at: .now)
            if mappings != current.mappings {
                reconcileRoutes(current, mappings: mappings)
            } else {
                releaseDNSAnswers(current)
            }
        }
    }

    private func update(_ state: CoreClient.State, for current: Session) {
        current.status.transport = switch state {
        case .udpActive: .udpOnly
        case .httpsActive: .httpsOnly
        default: nil
        }
        let active = current.status.transport != nil
        if current.completion == nil, reasserting == active { reasserting = !active }
    }

    private func installRoutesIfNeeded(_ current: Session) {
        // A handshake can succeed without an active server forwarding session.
        // Wait for an authenticated path pong before installing network settings.
        guard current.completion != nil, current.status.transport != nil, !current.applyingSettings else { return }
        if current.initialDNSDeadline == nil {
            sendRuleLookups(current)
            current.initialDNSDeadline = .now() + .milliseconds(1500)
        }
        if let deadline = current.initialDNSDeadline, deadline > .now(), current.dns.hasPendingLookups { return }

        current.initialDNSDeadline = nil
        current.mappings = current.dns.mappings(at: .now)
        current.routeAddresses = current.mappings.map(\.address)
        current.applyingSettings = true
        setTunnelNetworkSettings(current.settings(mappings: current.mappings)) { [weak self, weak current] error in
            guard let self, let current else { return }
            self.queue.async {
                guard self.session === current else { return }
                guard error == nil,
                      let interface = IPAddress.tunnelInterface(addresses: current.ipv4 + current.ipv6) else {
                    self.end(current, error: Failure.invalidSettings)
                    return
                }
                current.interface = interface
                self.publish(current, mappings: current.mappings) {
                    current.applyingSettings = false
                    current.status.connectedAt = .now
                    current.finishStarting(nil)
                    self.reasserting = current.status.transport == nil
                    self.readPackets(current)
                }
            }
        }
    }

    private func sendRuleLookups(_ current: Session) {
        guard let source = current.dnsSource else { return }
        let queries = current.dns.lookupPackets(source: source, now: .now)
        for query in queries { try? current.client.write(query) }
    }

    private func reconcileRoutes(_ current: Session, mappings: [DNSRoutingTable.Mapping]) {
        current.applyingSettings = true
        publish(current, mappings: mappings) {
            let addresses = mappings.map(\.address)
            guard current.routeAddresses != addresses else {
                current.mappings = mappings
                current.applyingSettings = false
                return
            }
            self.setTunnelNetworkSettings(current.settings(mappings: mappings)) { [weak self, weak current] error in
                guard let self, let current else { return }
                self.queue.async {
                    guard self.session === current else { return }
                    guard error == nil else {
                        self.handleEngineFailure(current, error: Failure.invalidSettings)
                        return
                    }
                    current.mappings = mappings
                    current.routeAddresses = addresses
                    current.applyingSettings = false
                    current.nextRouteCheck = .now()
                }
            }
        }
    }

    private func publish(_ current: Session, mappings: [DNSRoutingTable.Mapping], completion: @escaping @Sendable () -> Void) {
        let snapshot = current.snapshot(interface: current.interface, mappings: mappings)
        do {
            try current.store.write(snapshot)
            waitForReceipt(current, revision: snapshot.revision, deadline: .now() + .seconds(4), completion: completion)
        } catch {
            handleEngineFailure(current, error: Failure.guardUnavailable)
        }
    }

    private func waitForReceipt(_ current: Session, revision: UUID, deadline: DispatchTime,
                                completion: @escaping @Sendable () -> Void) {
        guard session === current else { return }
        if current.filterReady(revision: revision) {
            completion()
        } else if .now() >= deadline {
            handleEngineFailure(current, error: Failure.guardUnavailable)
        } else {
            queue.asyncAfter(deadline: .now() + .milliseconds(50)) {
                self.waitForReceipt(current, revision: revision, deadline: deadline, completion: completion)
            }
        }
    }

    private func releaseDNSAnswers(_ current: Session) {
        if !current.pendingPackets.isEmpty {
            _ = packetFlow.writePacketObjects(current.pendingPackets)
            current.pendingPackets.removeAll()
        }
    }

    private func readPackets(_ current: Session) {
        guard session === current, !current.readingPackets else { return }
        current.readingPackets = true
        packetFlow.readPacketObjects { [weak self, weak current] packets in
            guard let self, let current else { return }
            self.queue.async {
                current.readingPackets = false
                guard self.session === current else { return }
                if current.status.transport != nil {
                    for packet in packets {
                        if packet.protocolFamily == sa_family_t(AF_INET) && current.allowsIPv4 ||
                            packet.protocolFamily == sa_family_t(AF_INET6) && current.allowsIPv6 {
                            do {
                                try current.client.write(packet.data)
                                current.dns.observeQuery(packet.data, now: .now)
                            } catch {
                                // The Rust engine already accounts for local backpressure.
                            }
                        }
                    }
                }
                self.readPackets(current)
            }
        }
    }

    private func handleEngineFailure(_ current: Session, error: Error) {
        guard current.completion == nil else {
            end(current, error: error)
            return
        }
        current.status.transport = nil
        current.status.engineFailed = true
        current.pendingPackets.removeAll()
        current.timer?.cancel()
        current.monitor.cancel()
        current.webSocket?.cancel()
        try? current.client.stop()
        // Keep the active network settings in place until the user disconnects.
        reasserting = true
    }

    private func end(_ current: Session, error: Error) {
        session = nil
        try? current.store.write(current.snapshot(interface: nil, mappings: current.mappings))
        current.timer?.cancel()
        current.monitor.cancel()
        current.webSocket?.cancel()
        try? current.client.stop()
        if current.completion != nil {
            current.finishStarting(error)
        } else if (error as? Failure) != .stopped {
            cancelTunnelWithError(error)
        }
    }
}
