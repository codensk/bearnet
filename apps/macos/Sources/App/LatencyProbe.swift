import BearNetCore
import Foundation

enum LatencyProbe: Equatable, Sendable {
    case checking
    case accepted(milliseconds: UInt64, transport: ProfileTransport)
    case reachable(milliseconds: UInt64)
    case noResponse
    case expired
    case unavailable

    var title: String {
        switch self {
        case .checking: "Измеряем пинг…"
        case let .accepted(ms, transport): "Пинг \(ms) мс · \(transport == .httpsOnly ? "HTTPS" : "UDP") · профиль принят"
        case let .reachable(ms): "ICMP \(ms) мс · приём профиля не подтверждён"
        case .noResponse: "Сервер не ответил на проверку"
        case .expired: "Срок действия профиля истёк"
        case .unavailable: "Не удалось запустить проверку"
        }
    }

    static func measure(_ bytes: Data, transport: ProfileTransport?) async throws -> Self {
        let metadata = try ProfileParser.validatedMetadata(bytes)
        let mode = switch transport {
        case .udpOnly: BEARNET_MODE_UDP_ONLY
        case .httpsOnly: BEARNET_MODE_HTTPS_ONLY
        case .auto: BEARNET_MODE_AUTO
        case nil: BEARNET_MODE_PROFILE
        }
        #if os(iOS)
        let queue = DispatchQueue(label: "com.codensk.bearnet.ios.probe")
        let configuration = try metadata.httpsEndpoint.map { _ in
            try JSONDecoder().decode(NativeHTTPSTransport.Configuration.self, from: bytes)
        }
        let client = try CoreClient(profile: bytes, mode: mode | (configuration == nil ? 0 : BEARNET_NATIVE_HTTPS))
        let relay = configuration.map { IOSHTTPSRelay(client: client, configuration: $0, queue: queue) }
        defer { queue.sync { relay?.cancel() } }
        #else
        let client = try CoreClient(profile: bytes, mode: mode)
        #endif
        try client.start()
        defer { try? client.stop() }
        var buffer = [UInt8](repeating: 0, count: CoreClient.packetCapacity)
        let clock = ContinuousClock()
        let deadline = clock.now + .seconds(12)
        var active: ProfileTransport?
        while clock.now < deadline {
            try Task.checkCancellation()
            #if os(iOS)
            try queue.sync { try relay?.poll() }
            #endif
            while let event = try client.readEvent(into: &buffer) {
                switch event {
                case .state(.udpActive, _): active = .udpOnly
                case .state(.httpsActive, _): active = .httpsOnly
                case .state(.closed, _): return try await icmp(metadata.udpEndpoint)
                case .state: active = nil
                case .metrics(let metrics):
                    // Wait for an authenticated pong. A handshake alone leaves a pending
                    // session on the server, which can reject an immediate VPN connection.
                    if let ns = metrics.pathRTTNanoseconds, let active {
                        return .accepted(milliseconds: max(1, ns / 1_000_000), transport: active)
                    }
                case .packet: break
                }
            }
            try await Task.sleep(for: .milliseconds(50))
        }
        return try await icmp(metadata.udpEndpoint)
    }

    private static func icmp(_ endpoint: String) async throws -> Self {
        #if os(macOS)
        guard let separator = endpoint.lastIndex(of: ":") else { return .noResponse }
        let host = endpoint[..<separator].trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        // ProfileParser guarantees a numeric socket address.
        let ipv6 = host.contains(":")
        let process = Process()
        process.executableURL = URL(fileURLWithPath: ipv6 ? "/sbin/ping6" : "/sbin/ping")
        process.arguments = ["-n", "-c", "1"] + (ipv6 ? [] : ["-W", "1000"]) + [host]
        process.environment = ["LC_ALL": "C"]
        let output = Pipe()
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try process.run()
        defer { if process.isRunning { process.terminate() } }
        let clock = ContinuousClock()
        let deadline = clock.now + .seconds(2)
        while process.isRunning {
            if clock.now >= deadline { return .noResponse }
            try await Task.sleep(for: .milliseconds(50))
        }
        guard process.terminationStatus == 0,
              let reply = String(data: output.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8),
              let range = reply.range(of: "time="),
              let token = reply[range.upperBound...].split(separator: " ").first,
              let milliseconds = Double(token), milliseconds.isFinite, (0..<10_000).contains(milliseconds)
        else { return .noResponse }
        return .reachable(milliseconds: max(1, UInt64(milliseconds.rounded())))
        #else
        return .noResponse
        #endif
    }
}
