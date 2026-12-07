import BearNetCore
import Foundation
import Network
import NetworkExtension
import OSLog

final class TunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.codensk.bearnet.ios.tunnel")
    private let logger = Logger(subsystem: "com.codensk.bearnet.ios", category: "tunnel")
    private var session: Session?

    private enum Failure: Int, Error {
        case missingProfile = 1, stopped, timeout
    }

    private final class Session: @unchecked Sendable {
        let client: CoreClient
        let https: IOSHTTPSRelay?
        let routing: RoutingPolicy
        let remoteAddress: String
        let mtu: Int
        let ipv4: [String]
        let ipv6: [String]
        let resolvers: [String]
        let outerAddresses: [String]
        let dnsSource: IPAddress?
        var dns: DNSRoutingTable
        var appliedPlan: IOSRoutingPlan?
        var appliedDNSAddresses: [String] = []
        var pendingDNSAnswers: [NEPacket] = []
        var initialDNSDeadline: DispatchTime?
        var nextRouteCheck = DispatchTime.now()
        var allowsIPv4: Bool { !ipv4.isEmpty }
        var allowsIPv6: Bool { !ipv6.isEmpty }
        let deadline = DispatchTime.now() + .seconds(28)
        let monitor = NWPathMonitor()
        let timer: DispatchSourceTimer
        var buffer = [UInt8](repeating: 0, count: CoreClient.packetCapacity)
        var completion: (@Sendable (Error?) -> Void)?
        var ready = false
        var transport: ProfileTransport?
        var active: Bool { transport != nil }
        var installingRoutes = false
        var hasPathProof = false
        var interfaces: Set<String>?

        init(client: CoreClient, metadata: ProfileParser.Metadata, https: IOSHTTPSRelay?,
             routing: RoutingPolicy, transport: ProfileTransport?, queue: DispatchQueue,
             completion: @escaping @Sendable (Error?) -> Void) {
            self.client = client
            self.https = https
            self.routing = routing
            self.completion = completion
            timer = DispatchSource.makeTimerSource(queue: queue)
            mtu = metadata.mtu
            ipv4 = metadata.tunnelIPs.filter { !$0.contains(":") }
            ipv6 = metadata.tunnelIPs.filter { $0.contains(":") }

            let separator = metadata.udpEndpoint.lastIndex(of: ":") ?? metadata.udpEndpoint.endIndex
            remoteAddress = metadata.udpEndpoint[..<separator].trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            let effectiveTransport = transport ?? metadata.transport ?? .udpOnly
            let httpsHost = metadata.httpsEndpoint.flatMap { URL(string: $0)?.host }
                .map { $0.trimmingCharacters(in: CharacterSet(charactersIn: "[]")) }
            outerAddresses = [
                effectiveTransport == .httpsOnly ? nil : remoteAddress,
                effectiveTransport == .udpOnly ? nil : httpsHost
            ].compactMap { $0 }

            let dnsServers = RoutingPolicy.resolvers(tunnelIPs: metadata.tunnelIPs)
            resolvers = dnsServers
            dnsSource = (ipv4.first ?? ipv6.first).flatMap(IPAddress.init)
            dns = DNSRoutingTable(domains: routing.domains, resolvers: dnsServers)
        }

        func settings(for plan: IOSRoutingPlan) -> NEPacketTunnelNetworkSettings {
            let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remoteAddress)
            // Capture both address families, including when the profile only forwards one.
            let v4 = ipv4.isEmpty ? ["192.0.2.1"] : ipv4
            let v6 = ipv6.isEmpty ? ["fd00:6265:6172:6e65::1"] : ipv6
            let ipv4Settings = NEIPv4Settings(addresses: v4, subnetMasks: v4.map { _ in "255.255.255.255" })
            let ipv6Settings = NEIPv6Settings(addresses: v6, networkPrefixLengths: v6.map { _ in 128 })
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
            ipv4Settings.includedRoutes = (plan.includesDefaultRoutes ? [.default()] : []) + ipv4Routes(plan.included)
            ipv6Settings.includedRoutes = (plan.includesDefaultRoutes ? [.default()] : []) + ipv6Routes(plan.included)
            ipv4Settings.excludedRoutes = ipv4Routes(plan.excluded)
            ipv6Settings.excludedRoutes = ipv6Routes(plan.excluded)
            settings.ipv4Settings = ipv4Settings
            settings.ipv6Settings = ipv6Settings
            let dnsSettings = NEDNSSettings(servers: resolvers)
            dnsSettings.matchDomains = [""]
            settings.dnsSettings = dnsSettings
            settings.mtu = NSNumber(value: mtu)
            return settings
        }

        func supports(_ packet: Data) -> Bool {
            let version = packet.first.map { $0 >> 4 }
            return version == 4 && allowsIPv4 || version == 6 && allowsIPv6
        }

        func finishStarting(_ error: Error?) {
            let callback = completion
            completion = nil
            callback?(error)
        }
    }

    override func startTunnel(options: [String: NSObject]?,
                              completionHandler: @escaping @Sendable (Error?) -> Void) {
        let configuration = protocolConfiguration as? NETunnelProviderProtocol
        guard let text = configuration?.providerConfiguration?[IOSProfileStore.profileIDKey] as? String,
              let profileID = UUID(uuidString: text) else {
            completionHandler(Failure.missingProfile)
            return
        }
        let transport = (configuration?.providerConfiguration?[TunnelStatus.transportOption] as? String)
            .flatMap(ProfileTransport.init(rawValue:))
        let routingData = configuration?.providerConfiguration?[IOSRoutingPlan.configurationKey] as? Data
        queue.async {
            do {
                if let current = self.session { self.finish(current, error: Failure.stopped) }
                guard let store = IOSProfileStore.make(shared: true) else { throw Failure.missingProfile }
                var profile = try store.secretMaterial(for: profileID)
                defer { profile.resetBytes(in: 0..<profile.count) }
                let metadata = try ProfileParser.validatedMetadata(profile)
                let routing = try routingData.map(RoutingPolicy.decode) ?? .fullTunnel
                let configuration = try IOSHTTPSRelay.configuration(for: profile, metadata: metadata)
                let mode = switch transport {
                case .udpOnly: BEARNET_MODE_UDP_ONLY
                case .httpsOnly: BEARNET_MODE_HTTPS_ONLY
                case .auto: BEARNET_MODE_AUTO
                case nil: BEARNET_MODE_PROFILE
                }
                let client = try CoreClient(profile: profile, mode: mode | (configuration == nil ? 0 : BEARNET_NATIVE_HTTPS))
                let https = configuration.map { IOSHTTPSRelay(client: client, configuration: $0, queue: self.queue) }
                try client.start()
                let session = Session(client: client, metadata: metadata, https: https, routing: routing,
                                      transport: transport, queue: self.queue, completion: completionHandler)
                self.session = session
                self.startPolling(session)
            } catch {
                completionHandler(error)
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason,
                             completionHandler: @escaping @Sendable () -> Void) {
        queue.async {
            if let session = self.session { self.finish(session, error: Failure.stopped) }
            completionHandler()
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: (@Sendable (Data?) -> Void)?) {
        queue.async {
            guard let session = self.session else {
                completionHandler?(nil)
                return
            }
            switch messageData {
            case TunnelStatus.request:
                completionHandler?(try? JSONEncoder().encode(TunnelStatus(transport: session.transport)))
            case IOSRoutingStatus.request:
                let status = IOSRoutingStatus(mode: session.routing.mode,
                                              resolvedAddressCount: session.appliedDNSAddresses.count)
                completionHandler?(try? JSONEncoder().encode(status))
            default:
                completionHandler?(nil)
            }
        }
    }

    override func wake() {
        queue.async { try? self.session?.client.networkChanged() }
    }

    private func startPolling(_ session: Session) {
        session.timer.schedule(deadline: .now(), repeating: .milliseconds(4), leeway: .milliseconds(1))
        session.timer.setEventHandler { [weak self, weak session] in
            guard let self, let session, self.session === session else { return }
            self.poll(session)
        }
        session.timer.resume()
        session.monitor.pathUpdateHandler = { [weak self, weak session] path in
            guard let self, let session, self.session === session else { return }
            let interfaces = Set(path.availableInterfaces
                .filter { !$0.name.hasPrefix("utun") && path.usesInterfaceType($0.type) }
                .map(\.name))
            if let previous = session.interfaces, previous != interfaces {
                try? session.client.networkChanged()
            }
            session.interfaces = interfaces
        }
        session.monitor.start(queue: queue)
    }

    private func poll(_ session: Session) {
        guard session.ready || DispatchTime.now() < session.deadline else {
            fail(session, error: Failure.timeout)
            return
        }

        var incoming: [NEPacket] = []
        do {
            try session.https?.poll()
            for _ in 0..<64 {
                guard let event = try session.client.readEvent(into: &session.buffer) else { break }
                switch event {
                case .state(.closed, let code):
                    logger.error("Tunnel engine stopped, status \(code, privacy: .public)")
                    fail(session, error: CoreClient.CoreError(code: code))
                    return
                case .state(let state, _):
                    session.transport = switch state {
                    case .udpActive: .udpOnly
                    case .httpsActive: .httpsOnly
                    default: nil
                    }
                    if !session.active {
                        session.hasPathProof = false
                        session.pendingDNSAnswers.removeAll()
                        incoming.removeAll(keepingCapacity: true)
                    }
                    if session.ready { reasserting = !session.active }
                case .metrics(let metrics):
                    if session.active, metrics.pathRTTNanoseconds != nil { session.hasPathProof = true }
                case .packet(let packet):
                    guard session.active, session.supports(packet) else { continue }
                    let answer = session.dns.observeAnswer(packet, now: .now)
                    if answer != .unrelated { session.nextRouteCheck = .now() }
                    guard session.ready, answer != .internalReply else { continue }
                    let family = sa_family_t(packet.first.map { $0 >> 4 } == 4 ? AF_INET : AF_INET6)
                    let object = NEPacket(data: packet, protocolFamily: family)
                    if answer == .waitForRoutes {
                        if session.pendingDNSAnswers.count < 64 { session.pendingDNSAnswers.append(object) }
                    } else {
                        incoming.append(object)
                    }
                }
            }
        } catch {
            fail(session, error: error)
            return
        }
        if !incoming.isEmpty { _ = packetFlow.writePacketObjects(incoming) }
        if !session.ready || session.routing.isSplit { updateRoutes(for: session) }
    }

    private func updateRoutes(for session: Session) {
        guard session.active, session.hasPathProof, !session.installingRoutes else { return }
        let uptime = DispatchTime.now()
        let now = Date.now

        if session.nextRouteCheck <= uptime {
            session.nextRouteCheck = uptime + .milliseconds(250)
            if let source = session.dnsSource, !session.routing.domains.isEmpty {
                for query in session.dns.lookupPackets(source: source, now: now) {
                    try? session.client.write(query)
                }
            }
        } else if session.ready {
            return
        }

        if !session.ready {
            if session.initialDNSDeadline == nil { session.initialDNSDeadline = uptime + .milliseconds(1_500) }
            if let deadline = session.initialDNSDeadline, uptime < deadline, session.dns.hasPendingLookups { return }
        }

        let addresses = session.dns.mappings(at: now).map(\.address)
        if session.appliedPlan != nil, session.appliedDNSAddresses == addresses {
            releaseDNSAnswers(for: session)
            return
        }
        let plan = IOSRoutingPlan(policy: session.routing, mappedAddresses: addresses,
                                  resolvers: session.resolvers, outerAddresses: session.outerAddresses)
        if session.appliedPlan == plan {
            session.appliedDNSAddresses = addresses
            releaseDNSAnswers(for: session)
            return
        }

        session.installingRoutes = true
        setTunnelNetworkSettings(session.settings(for: plan)) { [weak self, weak session] error in
            guard let self, let session else { return }
            self.queue.async {
                guard self.session === session else { return }
                if let error {
                    self.fail(session, error: error)
                    return
                }
                session.appliedPlan = plan
                session.appliedDNSAddresses = addresses
                session.installingRoutes = false
                session.nextRouteCheck = .now()
                if !session.ready {
                    session.ready = true
                    self.reasserting = !session.active
                    session.finishStarting(nil)
                    self.readPackets(for: session)
                }
            }
        }
    }

    private func releaseDNSAnswers(for session: Session) {
        guard !session.pendingDNSAnswers.isEmpty else { return }
        _ = packetFlow.writePacketObjects(session.pendingDNSAnswers)
        session.pendingDNSAnswers.removeAll(keepingCapacity: true)
    }

    private func readPackets(for session: Session) {
        packetFlow.readPacketObjects { [weak self, weak session] packets in
            guard let self, let session else { return }
            let payloads = packets.map(\.data)
            self.queue.async {
                guard self.session === session else { return }
                if session.active {
                    for packet in payloads where session.supports(packet) {
                        do {
                            try session.client.write(packet)
                            session.dns.observeQuery(packet, now: .now)
                        } catch {
                            // The core accounts for backpressure.
                        }
                    }
                }
                self.readPackets(for: session)
            }
        }
    }

    private func fail(_ session: Session, error: Error) {
        let established = session.ready
        finish(session, error: error)
        if established { cancelTunnelWithError(error) }
    }

    private func finish(_ session: Session, error: Error) {
        self.session = nil
        session.timer.cancel()
        session.monitor.cancel()
        session.https?.cancel()
        try? session.client.stop()
        session.finishStarting(error)
    }
}
