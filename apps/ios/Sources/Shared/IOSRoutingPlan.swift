import Foundation

struct IOSRoutingPlan: Equatable, Sendable {
    static let configurationKey = "routing.v2"
    private static let internet = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"].compactMap(IPPrefix.init)

    let includesDefaultRoutes: Bool
    let included: Set<IPPrefix>
    let excluded: Set<IPPrefix>

    init(policy: RoutingPolicy, mappedAddresses: [String], resolvers: [String], outerAddresses: [String]) {
        let dnsRoutes = Set(resolvers.compactMap(IPPrefix.init))
        guard policy.isSplit else {
            includesDefaultRoutes = true
            included = dnsRoutes
            excluded = []
            return
        }

        includesDefaultRoutes = false
        let outerHosts = Set(outerAddresses.compactMap(IPPrefix.init)).subtracting(dnsRoutes)
        let configured = Set(policy.prefixes + mappedAddresses.compactMap(IPPrefix.init))
        switch policy.mode {
        case .only:
            excluded = outerHosts
            let exceptions = Array(outerHosts)
            included = Set(configured.flatMap { $0.excluding(exceptions) }).union(dnsRoutes)
        case .bypass, .all:
            let exceptions = Array(dnsRoutes)
            let bypass = Set(configured.flatMap { $0.excluding(exceptions) }).union(outerHosts)
            excluded = bypass
            let excludedPrefixes = Array(bypass)
            included = Set(Self.internet.flatMap { $0.excluding(excludedPrefixes) }).union(dnsRoutes)
        }
    }
}

struct IOSRoutingStatus: Codable {
    static let request = Data("routing.status.v1".utf8)

    let mode: RoutingPolicy.Mode
    let resolvedAddressCount: Int
}
