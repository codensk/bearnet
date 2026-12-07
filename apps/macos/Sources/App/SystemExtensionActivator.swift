import Foundation
import Observation
import SystemExtensions

enum BearNetExtension: String, CaseIterable, Identifiable {
    case tunnel
    case guardFilter = "guard"

    var id: Self { self }

    func bundleIdentifier(for hostIdentifier: String) -> String {
        "\(hostIdentifier).\(rawValue)"
    }
}

enum ActivationAvailability: Equatable {
    case available, preview, outsideApplications, missingExtensions

    static func current(bundle: Bundle = .main) -> Self {
        guard bundle.object(forInfoDictionaryKey: "BearNetActivationEnabled") as? String == "YES" else {
            return .preview
        }
        let appURL = bundle.bundleURL.resolvingSymlinksInPath()
        guard appURL.deletingLastPathComponent().path == "/Applications" else {
            return .outsideApplications
        }
        let directory = appURL.appending(path: "Contents/Library/SystemExtensions")
        guard let hostIdentifier = bundle.bundleIdentifier else { return .missingExtensions }
        let allEmbedded = BearNetExtension.allCases.allSatisfy { component in
            let identifier = component.bundleIdentifier(for: hostIdentifier)
            let url = directory.appending(path: "\(identifier).systemextension")
            return Bundle(url: url)?.bundleIdentifier == identifier
        }
        return allEmbedded ? .available : .missingExtensions
    }
}

enum ActivationFailure: Equatable, Sendable {
    case permission, cancelled, signing, location, missingExtension, system

    init(_ error: Error) {
        let error = error as NSError
        guard error.domain == OSSystemExtensionErrorDomain else {
            self = .system
            return
        }
        switch OSSystemExtensionError.Code(rawValue: error.code) {
        case .forbiddenBySystemPolicy, .authorizationRequired: self = .permission
        case .requestCanceled, .requestSuperseded: self = .cancelled
        case .codeSignatureInvalid, .validationFailed, .missingEntitlement: self = .signing
        case .unsupportedParentBundleLocation: self = .location
        case .extensionNotFound, .extensionMissingIdentifier: self = .missingExtension
        default: self = .system
        }
    }
}

enum SystemExtensionState: Equatable, Sendable {
    case unknown, uninstalled, disabled, activating, needsApproval, active, deactivating, needsRestart
    case failed(ActivationFailure)
}

enum ExtensionOperation: Equatable { case inspect, activate, deactivate }

enum ExtensionUpdate {
    case approvalRequired
    case finished(SystemExtensionState)
}

@MainActor
protocol SystemExtensionSubmitting {
    func submit(
        _ operation: ExtensionOperation,
        for component: BearNetExtension,
        onUpdate: @escaping (ExtensionUpdate) -> Void
    )
}

@MainActor @Observable
final class SystemExtensionActivator {
    let availability: ActivationAvailability
    private let submitter: any SystemExtensionSubmitting
    private var states: [BearNetExtension: SystemExtensionState] = [:]
    private var pending: [BearNetExtension: UUID] = [:]
    private var didHandleStartupCheck = false

    init(availability: ActivationAvailability, submitter: any SystemExtensionSubmitting) {
        self.availability = availability
        self.submitter = submitter
    }

    convenience init() {
        self.init(availability: .current(), submitter: AppleSystemExtensionSubmitter())
    }

    func state(for component: BearNetExtension) -> SystemExtensionState {
        states[component] ?? .unknown
    }

    var allActive: Bool { BearNetExtension.allCases.allSatisfy { state(for: $0) == .active } }
    var isBusy: Bool { !pending.isEmpty }
    var needsSystemSettings: Bool {
        states.values.contains(.needsApproval) || states.values.contains(.disabled) ||
            states.values.contains(.failed(.permission))
    }
    var needsRestart: Bool { states.values.contains(.needsRestart) }

    var startupCheckResolved: Bool {
        // macOS may wait for approval of one extension before finishing the next request.
        availability != .available || needsSystemSettings || BearNetExtension.allCases.allSatisfy {
            switch state(for: $0) {
            case .unknown, .activating, .deactivating: false
            default: true
            }
        }
    }

    func takeStartupWarning() -> Bool {
        guard startupCheckResolved, !didHandleStartupCheck else { return false }
        didHandleStartupCheck = true
        return availability != .preview && !allActive
    }

    func refresh(activateIfNeeded: Bool = false) {
        for component in BearNetExtension.allCases where state(for: component) != .needsRestart {
            submit(.inspect, for: component, activateIfNeeded: activateIfNeeded)
        }
    }

    func activate() {
        for component in BearNetExtension.allCases {
            let state = state(for: component)
            guard state != .active && state != .needsRestart else { continue }
            submit(.activate, for: component)
        }
    }

    func deactivate(_ component: BearNetExtension) {
        guard state(for: component) == .active else { return }
        submit(.deactivate, for: component)
    }

    private func submit(_ operation: ExtensionOperation, for component: BearNetExtension, activateIfNeeded: Bool = false) {
        guard availability == .available, pending[component] == nil else { return }
        let token = UUID()
        pending[component] = token
        switch operation {
        case .inspect: break
        case .activate: states[component] = .activating
        case .deactivate: states[component] = .deactivating
        }
        submitter.submit(operation, for: component) { [weak self] update in
            guard let self, self.pending[component] == token else { return }
            switch update {
            case .approvalRequired:
                self.states[component] = .needsApproval
            case .finished(let state):
                self.pending[component] = nil
                self.states[component] = state
                if activateIfNeeded, state == .uninstalled || state == .needsApproval {
                    self.submit(.activate, for: component)
                }
            }
        }
    }
}

// SystemExtensions delivers all callbacks to the main queue specified in each request.
@MainActor
final class AppleSystemExtensionSubmitter: NSObject, SystemExtensionSubmitting,
    @preconcurrency OSSystemExtensionRequestDelegate
{
    private struct PendingRequest {
        let operation: ExtensionOperation
        let version: String?
        let onUpdate: (ExtensionUpdate) -> Void
    }

    private var pending: [ObjectIdentifier: PendingRequest] = [:]

    func submit(
        _ operation: ExtensionOperation,
        for component: BearNetExtension,
        onUpdate: @escaping (ExtensionUpdate) -> Void
    ) {
        guard let hostIdentifier = Bundle.main.bundleIdentifier else {
            onUpdate(.finished(.failed(.missingExtension)))
            return
        }
        let identifier = component.bundleIdentifier(for: hostIdentifier)
        let request = switch operation {
        case .inspect: OSSystemExtensionRequest.propertiesRequest(forExtensionWithIdentifier: identifier, queue: .main)
        case .activate: OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: identifier, queue: .main)
        case .deactivate: OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: identifier, queue: .main)
        }
        let url = Bundle.main.bundleURL.appending(path: "Contents/Library/SystemExtensions/\(identifier).systemextension")
        let version = Bundle(url: url)?.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        pending[ObjectIdentifier(request)] = PendingRequest(operation: operation, version: version, onUpdate: onUpdate)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        pending[ObjectIdentifier(request)]?.onUpdate(.approvalRequired)
    }

    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension replacement: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        guard pending[ObjectIdentifier(request)]?.operation == .activate else { return .cancel }
        return .replace
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        guard let operation = pending[ObjectIdentifier(request)]?.operation, operation != .inspect else { return }
        let state: SystemExtensionState = switch result {
        case .completed: operation == .activate ? .active : .uninstalled
        case .willCompleteAfterReboot: .needsRestart
        @unknown default: .failed(.system)
        }
        finish(request, with: state)
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let failure = ActivationFailure(error)
        if pending[ObjectIdentifier(request)]?.operation == .inspect, failure == .missingExtension {
            finish(request, with: .uninstalled)
        } else {
            finish(request, with: .failed(failure))
        }
    }

    func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        guard let inspection = pending[ObjectIdentifier(request)], inspection.operation == .inspect else { return }
        let state: SystemExtensionState
        let enabled = properties.filter { $0.isEnabled && !$0.isUninstalling && !$0.isAwaitingUserApproval }
        if enabled.contains(where: { $0.bundleVersion == inspection.version }) {
            state = .active
        } else if properties.contains(where: { $0.isAwaitingUserApproval && $0.bundleVersion == inspection.version }) {
            state = .needsApproval
        } else if properties.contains(where: { !$0.isUninstalling && $0.bundleVersion == inspection.version }) {
            state = .disabled
        } else if !enabled.isEmpty {
            state = .uninstalled
        } else if properties.contains(where: { $0.isUninstalling && $0.bundleVersion == inspection.version }) {
            state = .needsRestart
        } else {
            state = .uninstalled
        }
        finish(request, with: state)
    }

    private func finish(_ request: OSSystemExtensionRequest, with state: SystemExtensionState) {
        pending.removeValue(forKey: ObjectIdentifier(request))?.onUpdate(.finished(state))
    }
}
