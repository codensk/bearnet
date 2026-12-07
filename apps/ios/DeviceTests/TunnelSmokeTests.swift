import Foundation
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

        try await controller.connect(profile)
        try await waitForStatus(connected: true, controller: controller)
        XCTAssertEqual(controller.selectedID, profile.id)

        controller.disconnect()
        try await waitForStatus(connected: false, controller: controller)
        #endif
    }

    @MainActor
    private func waitForStatus(connected: Bool, controller: VPNController) async throws {
        let deadline = ContinuousClock.now + .seconds(35)
        while ContinuousClock.now < deadline {
            controller.updateStatus()
            if connected ? controller.status == .connected : controller.isIdle { return }
            try await Task.sleep(for: .milliseconds(200))
        }
        throw SmokeError.connectionState(controller.status.rawValue)
    }

    private enum SmokeError: Error {
        case connectionState(Int)
    }
}
