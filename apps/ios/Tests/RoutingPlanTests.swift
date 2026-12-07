import XCTest
@testable import BearNetPreview

final class RoutingPlanTests: XCTestCase {
    func testBypassCarvesIPv4IPv6AndResolvedAddressesOutOfVPN() throws {
        let policy = try RoutingPolicy.parse(mode: .bypass,
                                             rules: ["198.51.100.0/24", "2001:db8::/64", "1.1.1.0/24", "example.com"])
        let plan = IOSRoutingPlan(policy: policy, mappedAddresses: ["203.0.113.9"], resolvers: ["1.1.1.1"],
                                  outerAddresses: ["192.0.2.2"])
        XCTAssertFalse(plan.includesDefaultRoutes)
        for address in ["198.51.100.1", "2001:db8::9", "203.0.113.9", "192.0.2.2", "1.1.1.2"] {
            XCTAssertFalse(try contains(address, in: plan.included), address)
            XCTAssertTrue(try contains(address, in: plan.excluded), address)
        }
        for address in ["1.1.1.1", "203.0.113.10", "2001:db8:ffff::9"] {
            XCTAssertTrue(try contains(address, in: plan.included), address)
            XCTAssertFalse(try contains(address, in: plan.excluded), address)
        }
    }

    func testOnlyRoutesListedIPv4IPv6AndDNSWithoutCapturingEndpoint() throws {
        let policy = try RoutingPolicy.parse(mode: .only, rules: ["192.0.2.0/24", "2001:db8::/64", "*.example.com"])
        let plan = IOSRoutingPlan(policy: policy, mappedAddresses: ["198.51.100.50"],
                                  resolvers: ["1.1.1.1"], outerAddresses: ["192.0.2.2", "2001:db8::3"])
        XCTAssertFalse(plan.includesDefaultRoutes)
        for address in ["192.0.2.3", "2001:db8::1", "198.51.100.50", "1.1.1.1"] {
            XCTAssertTrue(try contains(address, in: plan.included), address)
        }
        for address in ["192.0.2.2", "2001:db8::3", "203.0.113.8", "2001:db8:ffff::1"] {
            XCTAssertFalse(try contains(address, in: plan.included), address)
        }
    }

    func testFullTunnelAndEmptyBypassHaveTheSameRoutes() throws {
        let emptyBypass = try RoutingPolicy.parse(mode: .bypass, rules: [])
        let all = IOSRoutingPlan(policy: .fullTunnel, mappedAddresses: [], resolvers: ["1.1.1.1"],
                                 outerAddresses: ["192.0.2.2"])
        let bypass = IOSRoutingPlan(policy: emptyBypass, mappedAddresses: [], resolvers: ["1.1.1.1"],
                                    outerAddresses: ["192.0.2.2"])
        XCTAssertTrue(all.includesDefaultRoutes)
        XCTAssertTrue(all.excluded.isEmpty)
        XCTAssertEqual(bypass, all)
    }

    private func contains(_ text: String, in prefixes: Set<IPPrefix>) throws -> Bool {
        let address = try XCTUnwrap(IPAddress(text))
        return prefixes.contains { $0.contains(address) }
    }
}
