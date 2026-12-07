import Foundation
import NetworkExtension
import Observation

@MainActor
@Observable
final class VPNController {
    #if BEARNET_PACKET_TUNNEL
    static let available = true
    #else
    static let available = false
    #endif

    private(set) var status: NEVPNStatus = .disconnected
    private(set) var selectedID: UUID?
    private(set) var isConfiguring = false
    private var manager: NETunnelProviderManager?
    private var stopRequested = false

    var isIdle: Bool { !isConfiguring && (status == .disconnected || status == .invalid) }

    var title: String {
        switch status {
        case .connecting: "Подключаемся"
        case .connected: "VPN подключён"
        case .reasserting: "Восстанавливаем связь"
        case .disconnecting: "Отключаемся"
        default: "VPN отключён"
        }
    }

    func refresh() async throws {
        guard Self.available else { return }
        if manager == nil, !isConfiguring {
            manager = try await loadManager()
        }
        updateStatus()
    }

    @discardableResult
    func updateStatus() -> Bool {
        let wasConnecting = status == .connecting
        status = manager?.connection.status ?? .disconnected
        let configuration = manager?.protocolConfiguration as? NETunnelProviderProtocol
        let id = configuration?.providerConfiguration?[IOSProfileStore.profileIDKey] as? String
        selectedID = id.flatMap(UUID.init(uuidString:))
        return wasConnecting && !stopRequested && status == .disconnected
    }

    func connect(_ profile: ProfileSummary, transport: ProfileTransport?, routing: RoutingPolicy) async throws {
        guard Self.available, isIdle else { return }
        stopRequested = false
        isConfiguring = true
        defer { isConfiguring = false }
        guard let bundleID = Bundle.main.bundleIdentifier else { throw VPNError.configuration }
        let manager: NETunnelProviderManager
        if let existing = try await loadManager() {
            manager = existing
        } else {
            manager = NETunnelProviderManager()
        }
        guard manager.connection.status == .disconnected || manager.connection.status == .invalid else {
            self.manager = manager
            updateStatus()
            return
        }

        let configuration = NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = bundleID + IOSProfileStore.extensionSuffix
        configuration.serverAddress = profile.udpEndpoint
        var settings: [String: Any] = [
            IOSProfileStore.profileIDKey: profile.id.uuidString,
            IOSRoutingPlan.configurationKey: try JSONEncoder().encode(routing)
        ]
        if let transport { settings[TunnelStatus.transportOption] = transport.rawValue }
        configuration.providerConfiguration = settings
        configuration.includeAllNetworks = !routing.isSplit
        configuration.enforceRoutes = routing.mode == .only
        manager.protocolConfiguration = configuration
        manager.localizedDescription = "BearNet"
        manager.isEnabled = true
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        self.manager = manager
        updateStatus()
        try manager.connection.startVPNTunnel()
        updateStatus()
    }

    func disconnect() {
        stopRequested = true
        manager?.connection.stopVPNTunnel()
        updateStatus()
    }

    enum VPNError: Error { case configuration }

    private func loadManager() async throws -> NETunnelProviderManager? {
        guard let identifier = Bundle.main.bundleIdentifier else { throw VPNError.configuration }
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        return managers.first {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier ==
                identifier + IOSProfileStore.extensionSuffix
        }
    }
}
