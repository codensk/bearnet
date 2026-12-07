import Foundation

enum IOSProfileStore {
    static let profileIDKey = "profileID"
    static let extensionSuffix = ".tunnel"

    static func make(bundle: Bundle = .main, shared: Bool) -> KeychainProfileStore? {
        guard let bundleID = bundle.bundleIdentifier else { return nil }
        guard shared else { return KeychainProfileStore(bundleIdentifier: bundleID) }
        let appID = bundleID.hasSuffix(extensionSuffix)
            ? String(bundleID.dropLast(extensionSuffix.count))
            : bundleID
        guard let group = bundle.object(forInfoDictionaryKey: "BearNetKeychainGroup") as? String,
              group.hasSuffix(".\(appID).profiles"),
              !group.hasPrefix("."), !group.contains("$") else { return nil }
        return KeychainProfileStore(bundleIdentifier: appID, accessGroup: group)
    }
}

extension ProfileTransport {
    var displayName: String {
        switch self {
        case .auto: "Авто"
        case .udpOnly: "UDP"
        case .httpsOnly: "HTTPS"
        }
    }
}
