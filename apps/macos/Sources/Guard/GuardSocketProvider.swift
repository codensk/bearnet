import Foundation
import Network
import NetworkExtension
import Security

final class GuardSocketProvider: NEFilterDataProvider, @unchecked Sendable {
    private struct Requirements {
        let tunnel: SecRequirement
        let system: SecRequirement

        init() throws {
            guard let bundle = Bundle.main.bundleIdentifier, bundle.hasSuffix(".guard"),
                  let group = Bundle.main.object(forInfoDictionaryKey: "BearNetProviderGroup") as? String,
                  let team = group.split(separator: ".", maxSplits: 1).first,
                  team.utf8.count == 10, team.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) }),
                  bundle.utf8.allSatisfy({ (45...46).contains($0) || (48...57).contains($0) ||
                      (65...90).contains($0) || (97...122).contains($0) }) else {
                throw CocoaError(.coderValueNotFound)
            }
            let identifier = bundle.dropLast(".guard".count) + ".tunnel"
            tunnel = try Self.requirement("anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"\(team)\"")
            system = try Self.requirement("anchor apple")
        }

        private static func requirement(_ text: String) throws -> SecRequirement {
            var requirement: SecRequirement?
            let status = SecRequirementCreateWithString(text as CFString, [], &requirement)
            guard status == errSecSuccess, let requirement else {
                throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
            }
            return requirement
        }

        static func matches(_ token: Data, _ requirement: SecRequirement) -> Bool {
            var code: SecCode?
            let attributes = [kSecGuestAttributeAudit as String: token] as CFDictionary
            return SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess &&
                code.map { SecCodeCheckValidity($0, [], requirement) == errSecSuccess } == true
        }
    }

    private let queue = DispatchQueue(label: "com.codensk.bearnet.guard.sockets")
    private var requirements: Requirements?
    private var refresh: DispatchSourceTimer?

    override func startFilter(completionHandler: @escaping @Sendable (Error?) -> Void) {
        queue.async {
            do {
                guard let data = self.filterConfiguration.vendorConfiguration?[GuardPolicy.preferenceKey] as? Data else {
                    throw CocoaError(.coderValueNotFound)
                }
                let policy = try GuardPolicy.decode(data)
                let store = try GuardStore()
                self.requirements = try Requirements()
                let settings = NEFilterSettings(rules: policy.endpoints.map(Self.rule), defaultAction: .allow)
                self.apply(settings) { error in
                    self.queue.async {
                        if let error {
                            self.requirements = nil
                            completionHandler(error)
                            return
                        }
                        let timer = DispatchSource.makeTimerSource(queue: self.queue)
                        timer.setEventHandler {
                            try? store.writeSocketReceipt(.init(generation: policy.generation, revision: nil, updatedAt: .now))
                        }
                        timer.schedule(deadline: .now(), repeating: .seconds(1), leeway: .milliseconds(100))
                        self.refresh = timer
                        timer.resume()
                        completionHandler(nil)
                    }
                }
            } catch {
                completionHandler(error)
            }
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping @Sendable () -> Void) {
        queue.async {
            self.refresh?.cancel()
            self.refresh = nil
            self.requirements = nil
            completionHandler()
        }
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socket = flow as? NEFilterSocketFlow else { return .drop() }
        let requirements = queue.sync { self.requirements }
        guard let requirements else { return .drop() }
        let allowed = GuardFlowIdentity.allows(
            source: socket.sourceAppAuditToken, process: socket.sourceProcessAuditToken,
            protocolNumber: socket.socketProtocol,
            isTunnel: { Requirements.matches($0, requirements.tunnel) },
            isSystemProcess: { Requirements.matches($0, requirements.system) }
        )
        return allowed ? .allow() : .drop()
    }

    private static func rule(_ endpoint: GuardEndpoint) -> NEFilterRule {
        let proto: NENetworkRule.`Protocol` = endpoint.protocolNumber == 17 ? .UDP : .TCP
        let prefix = endpoint.address.contains(":") ? 128 : 32
        let network: NENetworkRule
        if #available(macOS 15.0, *) {
            let host = NWEndpoint.hostPort(host: NWEndpoint.Host(endpoint.address), port: NWEndpoint.Port(rawValue: endpoint.port)!)
            network = NENetworkRule(remoteNetworkEndpoint: host, remotePrefix: prefix, localNetworkEndpoint: nil, localPrefix: 0,
                                    protocol: proto, direction: .outbound)
        } else {
            let host = __NWHostEndpoint(hostname: endpoint.address, port: String(endpoint.port))
            network = NENetworkRule(__remoteNetwork: host, remotePrefix: prefix, localNetwork: nil, localPrefix: 0,
                                    protocol: proto, direction: .outbound)
        }
        return NEFilterRule(networkRule: network, action: .filterData)
    }
}
