import Foundation
import NetworkExtension
import Observation
import OSLog

@MainActor @Observable
final class ConnectionController {
    enum StartupStage: Equatable {
        case finishingProbe, preparing, armingFilter, connecting, cancelling

        var detail: String {
            switch self {
            case .finishingProbe: "Завершаем проверку пинга"
            case .preparing: "Читаем профиль и готовим настройки VPN"
            case .armingFilter: "Включаем сетевой фильтр macOS"
            case .connecting: "Проверяем ключ сервера и настраиваем маршруты"
            case .cancelling: "Завершаем попытку подключения"
            }
        }
    }

    private(set) var profiles: [ProfileSummary] = []
    private(set) var status: NEVPNStatus = .disconnected
    private(set) var tunnelStatus: TunnelStatus?
    private(set) var speed: (received: UInt64, sent: UInt64)?
    private var sampledAt: ContinuousClock.Instant?
    private(set) var profileID: UUID?
    private(set) var error: String?
    private(set) var busy = false
    private(set) var guarded = false
    private(set) var startupStage: StartupStage?
    var starting: Bool { startupStage != nil }
    private(set) var probes: [UUID: LatencyProbe] = [:]
    var selection: UUID?
    @ObservationIgnored private var probeTask: Task<Void, Never>?
    private(set) var probingProfile: UUID?

    private let identifier: String
    private let logger = Logger(subsystem: "com.codensk.bearnet", category: "connection")
    private var manager: NETunnelProviderManager?
    private var guardController: GuardController { GuardController(identifier: identifier) }
    private var guardPolicy: GuardPolicy?
    private var statusRequested = false
    private var userDisconnect = false
    private var startedHere = false
    private var acceptedProfile: UUID?

    init(identifier: String = Bundle.main.bundleIdentifier ?? "com.codensk.bearnet") {
        self.identifier = identifier
    }

    var store: KeychainProfileStore { KeychainProfileStore(bundleIdentifier: identifier) }
    var selectedProfile: ProfileSummary? { profiles.first { $0.id == selection } }
    var active: Bool { status != .disconnected && status != .invalid }

    func reloadProfiles() {
        do {
            profiles = try store.list()
            if !profiles.contains(where: { $0.id == selection }) {
                selection = profiles.first(where: { $0.id == profileID })?.id ?? profiles.first?.id
            }
        } catch {
            self.error = "Не удалось прочитать профили из Связки ключей."
        }
    }

    func importProfile(_ url: URL) {
        do {
            let imported = try store.importFile(url)
            reloadProfiles()
            if !active { selection = imported.id }
            error = nil
        } catch ProfileImportError.duplicate {
            error = "Этот профиль уже импортирован."
        } catch ProfileImportError.expired {
            error = "Срок действия профиля истёк. Запросите новый файл на сервере."
        } catch {
            self.error = "Не удалось импортировать файл .bearnet."
        }
    }

    func probe(_ profile: ProfileSummary, transport: ProfileTransport?) {
        guard !active, !busy, !guarded, probeTask == nil else { return }
        probingProfile = profile.id
        probes[profile.id] = .checking
        probeTask = Task {
            defer {
                probingProfile = nil
                probeTask = nil
            }
            let result: LatencyProbe
            do {
                var bytes = try store.secretMaterial(for: profile.id)
                defer { bytes.resetBytes(in: 0..<bytes.count) }
                result = try await LatencyProbe.measure(bytes, transport: transport)
            } catch ProfileImportError.expired {
                result = .expired
            } catch {
                result = .unavailable
            }
            probes[profile.id] = result
        }
    }

    func restore() async {
        reloadProfiles()
        guard !busy else { return }
        do {
            manager = try await existingManager()
            if let configuration = manager?.protocolConfiguration as? NETunnelProviderProtocol,
               let configuredID = configuration.providerConfiguration?["profileID"] as? String {
                profileID = UUID(uuidString: configuredID)
                if profiles.contains(where: { $0.id == profileID }) { selection = profileID }
            }
            updateStatus()
            guardPolicy = try await guardController.current()
            guarded = guardPolicy != nil
        } catch {
            show(error, message: "Не удалось прочитать настройки VPN в macOS.")
        }
    }

    func connect(_ profile: ProfileSummary, transport: ProfileTransport?) async {
        guard !busy, !active else { return }
        busy = true
        startupStage = probeTask == nil ? .preparing : .finishingProbe
        userDisconnect = false
        error = nil
        var enabledNewGuard = false
        defer {
            startupStage = nil
            busy = false
        }
        do {
            await probeTask?.value
            if userDisconnect { throw CancellationError() }
            startupStage = .preparing
            var bytes = try store.secretMaterial(for: profile.id)
            defer { bytes.resetBytes(in: 0..<bytes.count) }
            let metadata = try ProfileParser.validatedMetadata(bytes)
            let policy = try RoutingPolicy.load()
            let effectiveTransport = transport ?? metadata.transport ?? .udpOnly
            let resolvers = RoutingPolicy.resolvers(tunnelIPs: metadata.tunnelIPs)
            let cachedEndpoints = guarded && profileID == profile.id ? guardPolicy?.endpoints ?? [] : []
            let endpoints = try await GuardController.endpoints(metadata: metadata, transport: effectiveTransport,
                                                                cached: cachedEndpoints)
            let proposedGuard = GuardPolicy(generation: UUID(), routing: policy, endpoints: endpoints, resolvers: resolvers)
            let manager = try await existingManager() ?? NETunnelProviderManager()
            self.manager = manager
            updateStatus()
            guard !active else { return }

            let configuration = NETunnelProviderProtocol()
            configuration.providerBundleIdentifier = identifier + ".tunnel"
            configuration.serverAddress = profile.udpEndpoint
            configuration.providerConfiguration = ["profileID": profile.id.uuidString]
            configuration.includeAllNetworks = !policy.isSplit
            // In bypass mode, enforceRoutes can scope browser sockets to the
            // tunnel's default route even for destinations excluded on the uplink.
            // The packet filter still blocks unlisted traffic on the uplink.
            configuration.enforceRoutes = policy.mode == .only
            configuration.excludeLocalNetworks = false
            configuration.excludeAPNs = false
            configuration.excludeCellularServices = false
            if #available(macOS 14.4, *) { configuration.excludeDeviceCommunication = false }
            configuration.disconnectOnSleep = false
            manager.protocolConfiguration = configuration
            manager.localizedDescription = "BearNet"
            manager.isEnabled = true
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()

            guard let session = manager.connection as? NETunnelProviderSession else {
                throw NEVPNError(.configurationInvalid)
            }
            if userDisconnect { throw CancellationError() }
            let wasGuarded = guarded
            startupStage = .armingFilter
            let armed = try await guardController.arm(proposedGuard)
            enabledNewGuard = !wasGuarded
            guardPolicy = armed
            guarded = true
            if userDisconnect { throw CancellationError() }
            startupStage = .connecting
            let startID = UUID()
            acceptedProfile = nil
            // macOS displays start options in its connection status. Keep secrets in provider messages.
            var options: [String: NSObject] = [TunnelStatus.startIDOption: startID.uuidString as NSString]
            options[GuardPolicy.preferenceKey] = try JSONEncoder().encode(armed) as NSData
            if let transport { options[TunnelStatus.transportOption] = transport.rawValue as NSString }
            try session.startTunnel(options: options)
            profileID = profile.id
            selection = profile.id
            startedHere = true
            status = .connecting
            try await deliverProfile(bytes, for: startID, to: session)
            try await waitForConnection()
        } catch ProfileImportError.expired {
            error = "Срок действия профиля истёк. Запросите новый файл на сервере."
        } catch let failure as ProfileImportError {
            show(failure, message: "Не удалось открыть профиль. Проверьте Связку ключей и файл .bearnet.")
        } catch {
            if enabledNewGuard {
                let restored = await stopAndDisarm()
                if !restored { return }
            } else if startedHere {
                startedHere = false
                manager?.connection.stopVPNTunnel()
                updateStatus()
            }
            if userDisconnect {
                self.error = nil
            } else {
                let message = guarded
                    ? "VPN не подключился. Защита остаётся включённой."
                    : "VPN не подключился. Проверьте пинг и разрешения BearNet в macOS."
                show(error, message: message)
            }
        }
    }

    private func waitForConnection() async throws {
        let clock = ContinuousClock()
        let deadline = clock.now + .seconds(30)
        while clock.now < deadline {
            if userDisconnect { throw CancellationError() }
            updateStatus()
            if status == .connected || status == .reasserting { return }
            if !active { throw NEVPNError(.connectionFailed) }
            try await Task.sleep(for: .milliseconds(100))
        }
        throw NEVPNError(.connectionFailed)
    }

    private func deliverProfile(_ bytes: Data, for id: UUID, to session: NETunnelProviderSession) async throws {
        var message = TunnelStatus.profilePrefix(id)
        message.append(bytes)
        defer { message.resetBytes(in: 0..<message.count) }
        for attempt in 0..<24 {
            if acceptedProfile == id || userDisconnect { return }
            if attempt > 0, !active { throw NEVPNError(.connectionFailed) }
            try? session.sendProviderMessage(message) { [weak self] response in
                guard response == TunnelStatus.profileAccepted else { return }
                Task { @MainActor in self?.acceptedProfile = id }
            }
            try await Task.sleep(for: .milliseconds(300))
        }
        if acceptedProfile != id {
            session.stopVPNTunnel()
            throw NEVPNError(.connectionFailed)
        }
    }

    func disconnect() async {
        if starting {
            userDisconnect = true
            startupStage = .cancelling
            manager?.connection.stopVPNTunnel()
            return
        }
        guard !busy, active || guarded else { return }
        busy = true
        defer { busy = false }
        userDisconnect = true
        error = nil
        _ = await stopAndDisarm()
    }

    private func stopAndDisarm() async -> Bool {
        startedHere = false
        manager?.connection.stopVPNTunnel()
        let clock = ContinuousClock()
        let deadline = clock.now + .seconds(8)
        updateStatus()
        while active, clock.now < deadline {
            try? await Task.sleep(for: .milliseconds(100))
            updateStatus()
        }
        guard !active else {
            error = "macOS ещё отключает туннель. Повторите операцию после остановки."
            return false
        }
        do {
            if guarded { try await guardController.disarm() }
            guardPolicy = nil
            guarded = false
            return true
        } catch {
            show(error, message: "Не удалось снять блокировку. Проверьте сетевой фильтр BearNet в настройках macOS.")
            return false
        }
    }

    func updateStatus() {
        guard let connection = manager?.connection else { return }
        let previous = status
        status = connection.status
        if !active {
            tunnelStatus = nil
            sampledAt = nil
            speed = nil
            if startedHere, !starting, !userDisconnect, previous != status {
                startedHere = false
                error = guarded ? "Соединение прервано. Защита остаётся включённой."
                    : "Соединение прервано. Проверьте доступность сервера и срок действия профиля."
            }
        }
    }

    func refreshMetrics() {
        updateStatus()
        guard active, !statusRequested, let session = manager?.connection as? NETunnelProviderSession else { return }
        statusRequested = true
        do {
            try session.sendProviderMessage(TunnelStatus.request) { [weak self] data in
                Task { @MainActor in
                    guard let self else { return }
                    self.statusRequested = false
                    guard self.active else { return }
                    self.setMetrics(data.flatMap { try? JSONDecoder().decode(TunnelStatus.self, from: $0) })
                }
            }
        } catch {
            statusRequested = false
        }
    }

    private func setMetrics(_ updated: TunnelStatus?) {
        let now = ContinuousClock.now
        if let sampledAt, let previous = tunnelStatus, let updated,
           updated.bytesIn >= previous.bytesIn, updated.bytesOut >= previous.bytesOut,
           updated.connectedAt == previous.connectedAt {
            let elapsed = sampledAt.duration(to: now).components
            let seconds = Double(elapsed.seconds) + Double(elapsed.attoseconds) / 1e18
            if seconds >= 0.1 {
                let incoming = Double(updated.bytesIn - previous.bytesIn) / seconds
                let outgoing = Double(updated.bytesOut - previous.bytesOut) / seconds
                speed = (UInt64(exactly: incoming.rounded(.down)) ?? .max, UInt64(exactly: outgoing.rounded(.down)) ?? .max)
            }
        } else {
            speed = nil
        }
        tunnelStatus = updated
        sampledAt = now
    }

    private func existingManager() async throws -> NETunnelProviderManager? {
        try await NETunnelProviderManager.loadAllFromPreferences().first { manager in
            (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == identifier + ".tunnel"
        }
    }

    private func show(_ error: Error, message: String) {
        let cause = error as NSError
        logger.error("connection error domain \(cause.domain, privacy: .public) code \(cause.code, privacy: .public)")
        self.error = message
    }
}
