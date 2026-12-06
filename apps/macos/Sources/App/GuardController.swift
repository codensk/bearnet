import Darwin
import Foundation
import NetworkExtension

@MainActor
struct GuardController {
    let identifier: String

    private var manager: NEFilterManager { .shared() }
    private var filterBundleID: String { identifier + ".guard" }

    func current() async throws -> GuardPolicy? {
        try await manager.loadFromPreferences()
        guard manager.isEnabled, manager.providerConfiguration?.filterPacketProviderBundleIdentifier == filterBundleID,
              let data = manager.providerConfiguration?.vendorConfiguration?[GuardPolicy.preferenceKey] as? Data else {
            return nil
        }
        return try GuardPolicy.decode(data)
    }

    func arm(_ policy: GuardPolicy) async throws -> GuardPolicy {
        if let existing = try await current(), manager.providerConfiguration?.filterSockets == true,
           manager.providerConfiguration?.filterDataProviderBundleIdentifier == filterBundleID,
           existing.routing == policy.routing,
           existing.endpoints == policy.endpoints, existing.resolvers == policy.resolvers {
            return existing
        }
        let configuration = NEFilterProviderConfiguration()
        configuration.filterPackets = true
        configuration.filterPacketProviderBundleIdentifier = filterBundleID
        configuration.filterSockets = true
        configuration.filterDataProviderBundleIdentifier = filterBundleID
        configuration.vendorConfiguration = [GuardPolicy.preferenceKey: try JSONEncoder().encode(policy)]
        manager.providerConfiguration = configuration
        manager.localizedDescription = "BearNet"
        manager.isEnabled = true
        try await manager.saveToPreferences()
        return policy
    }

    func disarm() async throws {
        try await manager.loadFromPreferences()
        guard manager.providerConfiguration?.filterPacketProviderBundleIdentifier == filterBundleID else { return }
        manager.isEnabled = false
        try await manager.saveToPreferences()
    }

    nonisolated static func endpoints(metadata: ProfileParser.Metadata, transport: ProfileTransport,
                                      cached: [GuardEndpoint] = []) async throws -> [GuardEndpoint] {
        guard let separator = metadata.udpEndpoint.lastIndex(of: ":"),
              let port = UInt16(metadata.udpEndpoint[metadata.udpEndpoint.index(after: separator)...]) else {
            throw ProfileImportError.invalid
        }
        let udpHost = metadata.udpEndpoint[..<separator].trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        var endpoints = transport == .httpsOnly ? [] : [GuardEndpoint(address: udpHost, port: port, protocolNumber: 17)]
        if transport != .udpOnly, let endpoint = metadata.httpsEndpoint,
           let url = URL(string: endpoint), let host = url.host,
           let httpsPort = UInt16(exactly: url.port ?? 443) {
            let hostname = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            if let address = IPAddress(hostname) {
                endpoints.append(GuardEndpoint(address: address.description, port: httpsPort, protocolNumber: 6))
            } else {
                let known = cached.filter { $0.protocolNumber == 6 && $0.port == httpsPort }
                if known.isEmpty {
                    let addresses = await Task.detached { resolve(hostname) }.value
                    endpoints += addresses.prefix(32).map { GuardEndpoint(address: $0, port: httpsPort, protocolNumber: 6) }
                } else {
                    endpoints += known.prefix(32)
                }
            }
        }
        guard !endpoints.isEmpty else { throw URLError(.cannotFindHost) }
        return endpoints
    }

    nonisolated private static func resolve(_ host: String) -> [String] {
        var first: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, nil, &first) == 0, let first else { return [] }
        defer { freeaddrinfo(first) }
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        var addresses: Set<String> = []
        while let node = cursor, addresses.count < 32 {
            let address = node.pointee
            cursor = address.ai_next
            var text = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let length = socklen_t(text.count)
            if getnameinfo(address.ai_addr, address.ai_addrlen, &text, length, nil, 0, NI_NUMERICHOST) == 0,
               let ip = IPAddress(String(decoding: text.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)), as: UTF8.self)) {
                addresses.insert(ip.description)
            }
        }
        return addresses.sorted()
    }
}
