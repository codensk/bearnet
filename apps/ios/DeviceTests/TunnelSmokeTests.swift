import Foundation
import NetworkExtension
import XCTest
@testable import BearNet

final class TunnelSmokeTests: XCTestCase {
    @MainActor
    func testVPNOnPhysicalDevice() async throws {
        #if targetEnvironment(simulator)
        throw XCTSkip("This test uses a signed VPN extension on a physical iPhone or iPad.")
        #else
        let fixture = URL.cachesDirectory.appending(path: "BearNet-device-smoke.bearnet")
        guard FileManager.default.fileExists(atPath: fixture.path) else {
            throw XCTSkip("Stage a fresh BearNet test profile in the app's Caches folder first.")
        }
        defer { try? FileManager.default.removeItem(at: fixture) }

        let controller = VPNController()
        try await controller.refresh()
        guard controller.isIdle else { throw XCTSkip("Disconnect the existing BearNet session first.") }

        let store = try XCTUnwrap(IOSProfileStore.make(shared: true))
        let data = try Data(contentsOf: fixture, options: .mappedIfSafe)
        let summary = try ProfileParser.parse(data)
        if let current = controller.selectedID, current != summary.id {
            throw XCTSkip("The current BearNet configuration belongs to a different profile.")
        }

        let profile: ProfileSummary
        if let existing = try store.list().first(where: { $0.id == summary.id }) {
            guard try store.secretMaterial(for: existing.id) == data else {
                throw XCTSkip("A different file is already stored under the test profile identifier.")
            }
            profile = existing
        } else {
            profile = try store.importFile(fixture)
        }
        defer { controller.disconnect() }

        let metadata = try ProfileParser.validatedMetadata(data)
        let modes: [ProfileTransport?] = metadata.httpsEndpoint == nil ? [nil, .udpOnly] : [.udpOnly, .httpsOnly]
        let rules = ["198.51.100.0/24", "2001:db8::/64", "example.com"]
        let bypass = try RoutingPolicy.parse(mode: .bypass, rules: rules)
        let only = try RoutingPolicy.parse(mode: .only, rules: rules)
        let scenarios = modes.map { ($0, RoutingPolicy.fullTunnel) } + [(.udpOnly, bypass), (.udpOnly, only)]
        for (mode, routing) in scenarios {
            let transport = mode?.rawValue ?? "profile"
            let scenario = "\(transport), \(routing.mode.rawValue)"
            print("BearNet device test: connecting with \(scenario)")
            try await controller.connect(profile, transport: mode, routing: routing)
            try await waitForStatus(connected: true, controller: controller, scenario: scenario)
            XCTAssertEqual(controller.selectedID, profile.id)
            let active = try await verifyTunnel(for: profile.id, routing: routing)
            XCTAssertEqual(active, mode ?? .udpOnly)
            controller.disconnect()
            try await waitForStatus(connected: false, controller: controller, scenario: scenario)
            print("BearNet device test: \(scenario) connected and disconnected")
        }
        #endif
    }

    @MainActor
    private func verifyTunnel(for id: UUID, routing: RoutingPolicy) async throws -> ProfileTransport? {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        let manager = try XCTUnwrap(managers.first { manager in
            let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol
            return configuration?.providerConfiguration?[IOSProfileStore.profileIDKey] as? String == id.uuidString
        })
        let configuration = try XCTUnwrap(manager.protocolConfiguration as? NETunnelProviderProtocol)
        let saved = try XCTUnwrap(configuration.providerConfiguration?[IOSRoutingPlan.configurationKey] as? Data)
        XCTAssertEqual(try RoutingPolicy.decode(saved), routing)
        XCTAssertEqual(configuration.includeAllNetworks, !routing.isSplit)
        let session = try XCTUnwrap(manager.connection as? NETunnelProviderSession)
        let deadline = ContinuousClock.now + .seconds(12)
        while true {
            let data = try await message(IOSRoutingStatus.request, to: session)
            let status = try JSONDecoder().decode(IOSRoutingStatus.self, from: data)
            XCTAssertEqual(status.mode, routing.mode)
            if routing.domains.isEmpty || status.resolvedAddressCount > 0 { break }
            guard ContinuousClock.now < deadline else {
                XCTFail("The device did not install routes for the test domain.")
                break
            }
            try await Task.sleep(for: .milliseconds(200))
        }
        let data = try await message(TunnelStatus.request, to: session)
        return try JSONDecoder().decode(TunnelStatus.self, from: data).transport
    }

    @MainActor
    private func message(_ request: Data, to session: NETunnelProviderSession) async throws -> Data {
        let data: Data? = try await withCheckedThrowingContinuation { continuation in
            do {
                try session.sendProviderMessage(request) { continuation.resume(returning: $0) }
            } catch { continuation.resume(throwing: error) }
        }
        return try XCTUnwrap(data)
    }

    @MainActor
    private func waitForStatus(connected: Bool, controller: VPNController, scenario: String) async throws {
        let deadline = ContinuousClock.now + .seconds(35)
        while ContinuousClock.now < deadline {
            controller.updateStatus()
            if connected ? controller.status == .connected : controller.isIdle { return }
            try await Task.sleep(for: .milliseconds(200))
        }
        throw SmokeError.connectionState(scenario: scenario, status: controller.status.rawValue)
    }

    private enum SmokeError: Error {
        case connectionState(scenario: String, status: Int)
    }
}
