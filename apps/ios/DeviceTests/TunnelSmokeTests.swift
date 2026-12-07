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
        for mode in modes {
            let transport = mode?.rawValue ?? "profile"
            print("BearNet device test: connecting with \(transport)")
            try await controller.connect(profile, transport: mode)
            try await waitForStatus(connected: true, controller: controller, transport: transport)
            XCTAssertEqual(controller.selectedID, profile.id)
            let active = try await activeTransport(for: profile.id)
            XCTAssertEqual(active, mode ?? .udpOnly)
            controller.disconnect()
            try await waitForStatus(connected: false, controller: controller, transport: transport)
            print("BearNet device test: \(transport) connected and disconnected")
        }
        #endif
    }

    @MainActor
    private func activeTransport(for id: UUID) async throws -> ProfileTransport? {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        let manager = try XCTUnwrap(managers.first { manager in
            let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol
            return configuration?.providerConfiguration?[IOSProfileStore.profileIDKey] as? String == id.uuidString
        })
        let session = try XCTUnwrap(manager.connection as? NETunnelProviderSession)
        let data: Data? = try await withCheckedThrowingContinuation { continuation in
            do {
                try session.sendProviderMessage(TunnelStatus.request) { continuation.resume(returning: $0) }
            } catch { continuation.resume(throwing: error) }
        }
        return try JSONDecoder().decode(TunnelStatus.self, from: XCTUnwrap(data)).transport
    }

    @MainActor
    private func waitForStatus(connected: Bool, controller: VPNController, transport: String) async throws {
        let deadline = ContinuousClock.now + .seconds(35)
        while ContinuousClock.now < deadline {
            controller.updateStatus()
            if connected ? controller.status == .connected : controller.isIdle { return }
            try await Task.sleep(for: .milliseconds(200))
        }
        throw SmokeError.connectionState(transport: transport, status: controller.status.rawValue)
    }

    private enum SmokeError: Error {
        case connectionState(transport: String, status: Int)
    }
}
