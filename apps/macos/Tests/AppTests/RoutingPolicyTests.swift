import Foundation
import XCTest
@testable import BearNet

final class RoutingPolicyTests: XCTestCase {
    func testCanonicalPrefixesAndDomains() throws {
        let policy = try RoutingPolicy.parse(mode: .bypass, rules: [
            " 192.0.2.17/24 ", "192.0.2.0/24", "2001:DB8::ABCD/65", "example.COM.", "*.ПРИМЕР.рф"
        ])
        XCTAssertEqual(policy.rules, ["192.0.2.0/24", "2001:db8::/65", "example.com", "*.xn--e1afmkfd.xn--p1ai"])
        let ipv4 = try XCTUnwrap(policy.prefixes.first)
        XCTAssertTrue(ipv4.contains(try XCTUnwrap(IPAddress("192.0.2.255"))))
        XCTAssertFalse(ipv4.contains(try XCTUnwrap(IPAddress("192.0.3.0"))))
        let ipv6 = try XCTUnwrap(policy.prefixes.last)
        XCTAssertTrue(ipv6.contains(try XCTUnwrap(IPAddress("2001:db8::abcd"))))
        XCTAssertFalse(ipv6.contains(try XCTUnwrap(IPAddress("2001:db8:0:0:8000::1"))))
        XCTAssertFalse(policy.domains[0].matches("www.example.com"))
        XCTAssertTrue(policy.domains[1].matches("www.xn--e1afmkfd.xn--p1ai"))
        XCTAssertFalse(policy.domains[1].matches("notxn--e1afmkfd.xn--p1ai"))
    }

    func testRejectsCatchAllMalformedAndEmptyOnlyRules() {
        for rule in ["0.0.0.0/0", "::/0", "192.0.2.0/33", "1.2.3.4:443", "1.2.3.456", "http://example.com",
                     "*.com", "foo..example", "1.2.3.4/24/32", "-x.example", "x.example:443"] {
            XCTAssertThrowsError(try RoutingPolicy.parse(mode: .only, rules: [rule]), rule)
        }
        XCTAssertThrowsError(try RoutingPolicy.parse(mode: .only, rules: [" "]))
        XCTAssertThrowsError(try RoutingPolicy.parse(mode: .bypass, rules: Array(repeating: "x.example", count: 65)))
    }

    func testBypassRemovesExcludedAddressesFromScopedTunnelPrefixes() throws {
        let excluded = ["167.172.54.177", "198.51.100.0/24", "2001:db8:1::42", "2001:db8:2::/48"]
        let internet = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]
        let exclusions = try excluded.map { try XCTUnwrap(IPPrefix($0)) }
        let included = try internet.flatMap { try XCTUnwrap(IPPrefix($0)).excluding(exclusions) }
        for address in excluded + ["198.51.100.255", "2001:db8:2:ffff::1"] {
            let ip = try XCTUnwrap(IPPrefix(address)).address
            XCTAssertFalse(included.contains { $0.contains(ip) }, address)
        }
        for address in ["1.1.1.1", "167.172.54.176", "198.51.101.0", "2001:db8:1::43", "2001:db8:3::"] {
            let ip = try XCTUnwrap(IPAddress(address))
            XCTAssertEqual(included.filter { $0.contains(ip) }.count, 1, address)
        }
    }

    func testResolverAddressStaysInTunnelWithinABroadBypassRule() throws {
        let resolver = try XCTUnwrap(IPPrefix("1.1.1.1"))
        let bypass = try XCTUnwrap(IPPrefix("1.0.0.0/8"))
        let exclusions = bypass.excluding([resolver])
        let included = try XCTUnwrap(IPPrefix("0.0.0.0/1")).excluding(exclusions)
        XCTAssertFalse(exclusions.contains { $0.contains(resolver.address) })
        XCTAssertTrue(included.contains { $0.contains(resolver.address) })
        XCTAssertFalse(included.contains { $0.contains(IPAddress("1.1.1.2")!) })
        XCTAssertTrue(bypass.excluding([bypass]).isEmpty)
    }

    @MainActor
    func testMigratesMatchingProfilePoliciesAndSavesOneGlobalPolicy() throws {
        let suite = "BearNet.RoutingPolicyTests.\(UUID())"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        XCTAssertEqual(try RoutingPolicy.load(from: defaults), .fullTunnel)

        let policy = try RoutingPolicy.parse(mode: .only, rules: ["2001:db8::1", "example.org"])
        let reordered = try RoutingPolicy.parse(mode: .only, rules: Array(policy.rules.reversed()))
        defaults.set(try JSONEncoder().encode(policy), forKey: "routing.v1.\(UUID())")
        defaults.set(try JSONEncoder().encode(reordered), forKey: "routing.v1.\(UUID())")
        let migrated = try RoutingPolicy.load(from: defaults)
        XCTAssertEqual(migrated.mode, .only)
        XCTAssertEqual(Set(migrated.rules), Set(policy.rules))

        let updated = try RoutingPolicy.parse(mode: .bypass, rules: ["192.0.2.0/24"])
        try updated.save(to: defaults)
        XCTAssertEqual(try RoutingPolicy.load(from: defaults), updated)
    }

    @MainActor
    func testConflictingProfilePoliciesStartWithFullTunnel() throws {
        let suite = "BearNet.RoutingPolicyTests.\(UUID())"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let firstKey = "routing.v1.\(UUID())"
        let first = try RoutingPolicy.parse(mode: .only, rules: ["192.0.2.1"])
        let second = try RoutingPolicy.parse(mode: .bypass, rules: ["192.0.2.1"])
        defaults.set(try JSONEncoder().encode(first), forKey: firstKey)
        defaults.set(try JSONEncoder().encode(second), forKey: "routing.v1.\(UUID())")
        XCTAssertEqual(try RoutingPolicy.load(from: defaults), .fullTunnel)
        XCTAssertNotNil(defaults.data(forKey: firstKey))
        defaults.removeObject(forKey: firstKey)
        XCTAssertEqual(try RoutingPolicy.load(from: defaults), .fullTunnel)
    }

    func testTransportChangeRebuildsTheGuardEndpointAllowlist() async throws {
        let metadata = ProfileParser.Metadata(profileID: UUID(), udpEndpoint: "192.0.2.7:51888", expiresAt: nil,
                                              transport: .auto, tunnelIPs: ["10.10.0.2"], mtu: 1420,
                                              httpsEndpoint: "https://192.0.2.7:4443")
        let udp = GuardEndpoint(address: "192.0.2.7", port: 51888, protocolNumber: 17)
        let https = GuardEndpoint(address: "192.0.2.7", port: 4443, protocolNumber: 6)
        let forcedHTTPS = try await GuardController.endpoints(metadata: metadata, transport: .httpsOnly, cached: [udp])
        let forcedUDP = try await GuardController.endpoints(metadata: metadata, transport: .udpOnly, cached: [https])
        let auto = try await GuardController.endpoints(metadata: metadata, transport: .auto, cached: [udp])
        XCTAssertEqual(forcedHTTPS, [https])
        XCTAssertEqual(forcedUDP, [udp])
        XCTAssertEqual(auto, [udp, https])
    }

    func testPacketGuardBlocksThePhysicalInterfaceIndependentlyOfTunnel() throws {
        let generation = UUID()
        let policy = GuardPolicy(generation: generation, routing: .fullTunnel, endpoints: [
            GuardEndpoint(address: "192.0.2.7", port: 51888, protocolNumber: 17)
        ], resolvers: ["1.1.1.1"])
        var guardPolicy = GuardPacketPolicy(policy)
        let traffic = udpPacket(source: "192.0.2.3", destination: "198.51.100.1", sourcePort: 51000, destinationPort: 443)
        let outer = udpPacket(source: "192.0.2.3", destination: "192.0.2.7", sourcePort: 51000, destinationPort: 51888)
        let wrongPort = udpPacket(source: "192.0.2.3", destination: "192.0.2.7", sourcePort: 51000, destinationPort: 53)
        func allowed(_ packet: Data, _ interface: String, _ index: UInt32) -> Bool {
            packet.withUnsafeBytes { guardPolicy.allows($0, interface: interface, index: index, outbound: true) }
        }
        XCTAssertFalse(allowed(traffic, "en0", 1))
        XCTAssertFalse(allowed(outer, "en0", 1))
        guardPolicy.socketFilterReady = true
        XCTAssertTrue(allowed(outer, "en0", 1))
        XCTAssertFalse(allowed(wrongPort, "en0", 1))
        guardPolicy.update(GuardSnapshot(generation: generation, revision: UUID(), interface: "utun4", interfaceIndex: 12, mappings: []))
        XCTAssertTrue(allowed(traffic, "utun4", 12))
        XCTAssertFalse(allowed(traffic, "utun4", 13))
        XCTAssertFalse(allowed(traffic, "en0", 1))
        guardPolicy.update(nil)
        XCTAssertFalse(allowed(traffic, "utun4", 12))
        guardPolicy.socketFilterReady = false
        XCTAssertFalse(allowed(outer, "en0", 1))
    }

    func testOuterFlowRequiresSignedTunnelAttribution() {
        let tunnel = Data(repeating: 1, count: MemoryLayout<audit_token_t>.size)
        let system = Data(repeating: 2, count: tunnel.count)
        let foreign = Data(repeating: 3, count: tunnel.count)
        func allowed(_ source: Data?, _ process: Data?, _ proto: Int32) -> Bool {
            GuardFlowIdentity.allows(source: source, process: process, protocolNumber: proto,
                                     isTunnel: { $0 == tunnel }, isSystemProcess: { $0 == system })
        }
        XCTAssertTrue(allowed(tunnel, tunnel, IPPROTO_UDP))
        XCTAssertTrue(allowed(tunnel, tunnel, IPPROTO_TCP))
        XCTAssertTrue(allowed(tunnel, system, IPPROTO_TCP))
        XCTAssertFalse(allowed(tunnel, system, IPPROTO_UDP))
        XCTAssertFalse(allowed(tunnel, foreign, IPPROTO_TCP))
        XCTAssertFalse(allowed(foreign, system, IPPROTO_TCP))
        XCTAssertFalse(allowed(system, tunnel, IPPROTO_TCP))
        XCTAssertFalse(allowed(nil, tunnel, IPPROTO_UDP))
        XCTAssertFalse(allowed(tunnel, nil, IPPROTO_TCP))
    }

    func testOnlyAndBypassHaveOppositeVerdictsOnThePhysicalInterface() throws {
        let packet = udpPacket(source: "2001:db8::1", destination: "2001:db8:ff::2", sourcePort: 51000, destinationPort: 443)
        for mode: RoutingPolicy.Mode in [.only, .bypass] {
            let policy = GuardPolicy(generation: UUID(), routing: try .parse(mode: mode, rules: ["2001:db8:ff::/48"]),
                                     endpoints: [], resolvers: ["2606:4700:4700::1111"])
            let guardPolicy = GuardPacketPolicy(policy)
            XCTAssertEqual(packet.withUnsafeBytes {
                guardPolicy.allows($0, interface: "en0", index: 1, outbound: true)
            }, mode == .bypass)
        }
    }

    func testDNSAnswersMustMatchTheQueryAndExpireWithTTL() {
        let rule = DomainRule("example.com")!
        let start = Date(timeIntervalSince1970: 1_000)
        var table = DNSRoutingTable(domains: [rule], resolvers: ["1.1.1.1"])
        let q: [UInt8] = [7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0, 0, 1, 0, 1]
        let question = [UInt8]([0, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]) + q
        let answer = [UInt8]([0, 9, 129, 128, 0, 1, 0, 1, 0, 0, 0, 0]) + q
        let query = udpPacket(source: "192.0.2.5", destination: "1.1.1.1", sourcePort: 51000, destinationPort: 53, body: question)
        func reply(port: UInt16 = 51000, last: UInt8 = 1, ttl: UInt8 = 3) -> Data {
            let record: [UInt8] = [192, 12, 0, 1, 0, 1, 0, 0, 0, ttl, 0, 4, 203, 0, 113, last]
            return udpPacket(source: "1.1.1.1", destination: "192.0.2.5", sourcePort: 53, destinationPort: port, body: answer + record)
        }
        XCTAssertEqual(table.observeAnswer(reply(), now: start), .unrelated)
        table.observeQuery(query, now: start)
        XCTAssertEqual(table.observeAnswer(reply(port: 51001), now: start), .unrelated)
        XCTAssertEqual(table.observeAnswer(reply(), now: start), .waitForRoutes)
        XCTAssertEqual(table.mappings(at: start).map(\.address), ["203.0.113.1"])
        XCTAssertTrue(table.mappings(at: start + 3).isEmpty)

        table.observeQuery(query, now: start + 1)
        XCTAssertEqual(table.observeAnswer(reply(last: 2), now: start + 1), .waitForRoutes)
        XCTAssertEqual(table.mappings(at: start + 1).map(\.address), ["203.0.113.2"])
        table.observeQuery(query, now: start + 2)
        XCTAssertEqual(table.observeAnswer(reply(last: 3, ttl: 0), now: start + 2), .waitForRoutes)
        XCTAssertTrue(table.mappings(at: start + 2).isEmpty)
    }

    func testConfiguredDomainIsResolvedWithoutABrowserQuery() throws {
        let start = Date(timeIntervalSince1970: 1_000)
        let source = try XCTUnwrap(IPAddress("192.0.2.5"))
        var table = DNSRoutingTable(domains: [try XCTUnwrap(DomainRule("example.com"))], resolvers: ["1.1.1.1"])
        let queries = table.lookupPackets(source: source, now: start)
        XCTAssertEqual(queries.count, 2)
        XCTAssertTrue(table.hasPendingLookups)
        XCTAssertTrue(table.lookupPackets(source: source, now: start).isEmpty)
        let query = try XCTUnwrap(queries.first)
        let (port, payload) = try query.withUnsafeBytes { bytes in
            let packet = try XCTUnwrap(IPPacket(bytes))
            XCTAssertEqual(packet.destination.description, "1.1.1.1")
            let ports = try XCTUnwrap(packet.ports(bytes))
            XCTAssertEqual(ports.destination, 53)
            return (ports.source, try XCTUnwrap(packet.udpPayload(bytes)))
        }
        var answer = Array(payload)
        answer[2] = 0x81
        answer[3] = 0x80
        answer[7] = 1
        answer += [192, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 203, 0, 113, 1]
        let reply = udpPacket(source: "1.1.1.1", destination: source.description, sourcePort: 53,
                              destinationPort: port, body: answer)
        XCTAssertEqual(table.observeAnswer(reply, now: start), .internalReply)
        XCTAssertEqual(table.mappings(at: start).map(\.address), ["203.0.113.1"])
        XCTAssertTrue(table.lookupPackets(source: source, now: start + 4).isEmpty)
        XCTAssertEqual(table.lookupPackets(source: source, now: start + 6).count, 1)
        XCTAssertTrue(table.mappings(at: start + 10).isEmpty)
    }

    private func udpPacket(source: String, destination: String, sourcePort: UInt16, destinationPort: UInt16,
                           body: [UInt8] = []) -> Data {
        func wire(_ word: UInt16) -> [UInt8] { [UInt8(word >> 8), UInt8(truncatingIfNeeded: word)] }
        let udp = wire(sourcePort) + wire(destinationPort) + wire(UInt16(8 + body.count)) + [0, 0] + body
        let source = IPAddress(source)!
        let destination = IPAddress(destination)!
        var bytes: [UInt8]
        if source.isIPv4 {
            bytes = [0x45, 0] + wire(UInt16(20 + udp.count)) + [0, 0, 0, 0, 64, 17, 0, 0]
        } else {
            bytes = [0x60, 0, 0, 0] + wire(UInt16(udp.count)) + [17, 64]
        }
        return Data(bytes + source.bytes + destination.bytes + udp)
    }
}
