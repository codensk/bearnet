import SystemExtensions
import XCTest
@testable import BearNet

@MainActor
final class SystemExtensionActivatorTests: XCTestCase {
    func testLaunchRequestsActivationForMissingComponent() {
        let submitter = ExtensionSubmitterStub()
        let activator = SystemExtensionActivator(availability: .available, submitter: submitter)

        activator.refresh(activateIfNeeded: true)
        submitter.update(.finished(.active), for: .tunnel)
        submitter.update(.finished(.uninstalled), for: .guardFilter)

        XCTAssertEqual(submitter.requests.map(\.operation), [.inspect, .inspect, .activate])
        XCTAssertEqual(submitter.requests.last?.component, .guardFilter)
        XCTAssertEqual(activator.state(for: .guardFilter), .activating)
        XCTAssertFalse(activator.startupCheckResolved)
        XCTAssertFalse(activator.takeStartupWarning())
        submitter.update(.finished(.active), for: .guardFilter)
        XCTAssertTrue(activator.startupCheckResolved)
        XCTAssertFalse(activator.takeStartupWarning())
    }

    func testBothExtensionsMustActivate() {
        let submitter = ExtensionSubmitterStub()
        let activator = SystemExtensionActivator(availability: .available, submitter: submitter)

        activator.activate()
        XCTAssertEqual(activator.state(for: .tunnel), .activating)
        XCTAssertEqual(activator.state(for: .guardFilter), .activating)
        submitter.update(.finished(.active), for: .tunnel)
        XCTAssertFalse(activator.allActive)
        submitter.update(.finished(.active), for: .guardFilter)
        XCTAssertTrue(activator.allActive)
        XCTAssertFalse(activator.isBusy)
    }

    func testApprovalPreventsDuplicateRequestsAndDenialIsRecoverable() {
        let submitter = ExtensionSubmitterStub()
        let activator = SystemExtensionActivator(availability: .available, submitter: submitter)

        activator.activate()
        submitter.update(.approvalRequired, for: .tunnel)
        XCTAssertTrue(activator.needsSystemSettings)
        XCTAssertTrue(activator.takeStartupWarning())
        XCTAssertFalse(activator.takeStartupWarning())
        activator.refresh()
        activator.activate()
        XCTAssertEqual(submitter.requests.count, 2)

        submitter.update(.finished(.failed(.permission)), for: .tunnel)
        submitter.update(.finished(.active), for: .guardFilter)
        XCTAssertEqual(activator.state(for: .tunnel), .failed(.permission))
        XCTAssertTrue(activator.needsSystemSettings)
        activator.activate()
        XCTAssertEqual(submitter.requests.count, 3)
        XCTAssertEqual(submitter.requests.last?.component, .tunnel)
    }

    func testCancelledActivationAndLateCallbackCannotOverrideRetry() {
        let submitter = ExtensionSubmitterStub()
        let activator = SystemExtensionActivator(availability: .available, submitter: submitter)

        activator.activate()
        let firstRequest = submitter.requests[0]
        firstRequest.update(.finished(.failed(.cancelled)))
        XCTAssertEqual(activator.state(for: .tunnel), .failed(.cancelled))
        activator.activate()
        firstRequest.update(.finished(.active))
        XCTAssertEqual(activator.state(for: .tunnel), .activating)
    }

    func testRebootResultDoesNotEnableExtensionInCurrentSession() {
        let submitter = ExtensionSubmitterStub()
        let activator = SystemExtensionActivator(availability: .available, submitter: submitter)

        activator.activate()
        submitter.update(.finished(.needsRestart), for: .tunnel)
        submitter.update(.finished(.active), for: .guardFilter)
        XCTAssertTrue(activator.needsRestart)
        XCTAssertFalse(activator.allActive)
        activator.refresh()
        XCTAssertEqual(submitter.requests.count, 3)
        XCTAssertEqual(submitter.requests.last?.component, .guardFilter)
        XCTAssertEqual(activator.state(for: .tunnel), .needsRestart)
    }

    func testRefreshReflectsUninstalledExtensionAfterExternalChange() {
        let submitter = ExtensionSubmitterStub()
        let activator = SystemExtensionActivator(availability: .available, submitter: submitter)

        activator.refresh()
        submitter.update(.finished(.active), for: .tunnel)
        submitter.update(.finished(.active), for: .guardFilter)
        XCTAssertTrue(activator.allActive)
        activator.refresh()
        submitter.update(.finished(.uninstalled), for: .tunnel)
        XCTAssertFalse(activator.allActive)
    }

    func testDisabledExtensionNeedsSettingsAndWarnsOnceAfterLaunch() {
        let submitter = ExtensionSubmitterStub()
        let activator = SystemExtensionActivator(availability: .available, submitter: submitter)

        activator.refresh(activateIfNeeded: true)
        XCTAssertFalse(activator.takeStartupWarning())
        submitter.update(.finished(.active), for: .tunnel)
        submitter.update(.finished(.disabled), for: .guardFilter)
        XCTAssertEqual(submitter.requests.map(\.operation), [.inspect, .inspect])
        XCTAssertTrue(activator.needsSystemSettings)
        XCTAssertTrue(activator.takeStartupWarning())
        XCTAssertFalse(activator.takeStartupWarning())

        activator.refresh()
        submitter.update(.finished(.active), for: .guardFilter)
        XCTAssertTrue(activator.allActive)
        XCTAssertFalse(activator.needsSystemSettings)
    }

    func testDeactivatesOnlyRegisteredExtension() {
        let submitter = ExtensionSubmitterStub()
        let activator = SystemExtensionActivator(availability: .available, submitter: submitter)
        activator.deactivate(.tunnel)
        XCTAssertTrue(submitter.requests.isEmpty)

        activator.refresh()
        submitter.update(.finished(.active), for: .tunnel)
        activator.deactivate(.tunnel)
        XCTAssertEqual(submitter.requests.last?.operation, .deactivate)
        XCTAssertEqual(activator.state(for: .tunnel), .deactivating)
        submitter.update(.finished(.uninstalled), for: .tunnel)
        XCTAssertEqual(activator.state(for: .tunnel), .uninstalled)
    }

    func testUnpreparedBuildMakesNoSystemRequests() {
        for availability in [ActivationAvailability.preview, .outsideApplications, .missingExtensions] {
            let submitter = ExtensionSubmitterStub()
            let activator = SystemExtensionActivator(availability: availability, submitter: submitter)
            activator.refresh()
            activator.activate()
            XCTAssertTrue(submitter.requests.isEmpty)
            XCTAssertFalse(activator.allActive)
        }
    }

    func testUnexpectedErrorDoesNotExposeAnUnderlyingMessage() {
        XCTAssertEqual(ActivationFailure(NSError(domain: "unexpected", code: 8)), .system)
        let denial = NSError(domain: OSSystemExtensionErrorDomain, code: OSSystemExtensionError.Code.authorizationRequired.rawValue)
        let invalidSignature = NSError(domain: OSSystemExtensionErrorDomain, code: OSSystemExtensionError.Code.codeSignatureInvalid.rawValue)
        XCTAssertEqual(ActivationFailure(denial), .permission)
        XCTAssertEqual(ActivationFailure(invalidSignature), .signing)
    }
}

@MainActor
private final class ExtensionSubmitterStub: SystemExtensionSubmitting {
    struct Request {
        let component: BearNetExtension
        let operation: ExtensionOperation
        let update: (ExtensionUpdate) -> Void
    }

    private(set) var requests: [Request] = []

    func submit(_ operation: ExtensionOperation, for component: BearNetExtension, onUpdate: @escaping (ExtensionUpdate) -> Void) {
        requests.append(Request(component: component, operation: operation, update: onUpdate))
    }

    func update(_ update: ExtensionUpdate, for component: BearNetExtension) {
        requests.last(where: { $0.component == component })?.update(update)
    }
}
