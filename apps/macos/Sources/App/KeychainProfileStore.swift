import Foundation
import Security

struct KeychainProfileStore {
    private let service: String
    private let accessGroup: String?

    init(bundleIdentifier: String, accessGroup: String? = nil) {
        service = bundleIdentifier + ".profiles.v1"
        self.accessGroup = accessGroup
    }

    func list() throws -> [ProfileSummary] {
        var query = baseQuery
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        var items: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &items)
        if status == errSecItemNotFound { return [] }
        try check(status)
        guard let records = items as? [[String: Any]] else {
            throw ProfileImportError.keychain(errSecDecode)
        }
        let summaries = try records.map { record in
            guard let data = record[kSecAttrGeneric as String] as? Data,
                  var summary = try? JSONDecoder().decode(ProfileSummary.self, from: data) else {
                throw ProfileImportError.keychain(errSecDecode)
            }
            if summary.name == summary.udpEndpoint { summary.name = "Профиль BearNet" }
            return summary
        }
        return summaries.sorted { left, right in
            left.name.localizedStandardCompare(right.name) == .orderedAscending
        }
    }

    @discardableResult
    func importFile(_ url: URL) throws -> ProfileSummary {
        guard url.pathExtension.lowercased() == "bearnet" else { throw ProfileImportError.invalid }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        var bytes: Data
        do {
            let file = try FileHandle(forReadingFrom: url)
            defer { try? file.close() }
            bytes = try file.read(upToCount: ProfileParser.maximumSize + 1) ?? Data()
        } catch {
            throw ProfileImportError.unreadable
        }
        defer { bytes.resetBytes(in: 0..<bytes.count) }

        let summary = try ProfileParser.parse(bytes, filename: url.deletingPathExtension().lastPathComponent)
        try add(summary, contents: bytes)
        return summary
    }

    func rename(_ profile: ProfileSummary, to name: String) throws {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 120,
              !trimmed.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            throw ProfileImportError.invalid
        }
        var renamed = profile
        renamed.name = trimmed
        let attributes = [kSecAttrGeneric as String: try JSONEncoder().encode(renamed)]
        try check(SecItemUpdate(itemQuery(profile.id) as CFDictionary, attributes as CFDictionary))
    }

    func duplicate(_ profile: ProfileSummary) throws {
        var bytes = try secretMaterial(for: profile.id)
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        var copy = profile
        copy.id = UUID()
        copy.name = String(profile.name.prefix(110)) + " (копия)"
        try add(copy, contents: bytes)
    }

    func secretMaterial(for id: UUID) throws -> Data {
        var query = itemQuery(id)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        try check(SecItemCopyMatching(query as CFDictionary, &result))
        guard let bytes = result as? Data else { throw ProfileImportError.keychain(errSecDecode) }
        return bytes
    }

    private func add(_ summary: ProfileSummary, contents: Data) throws {
        var item = itemQuery(summary.id)
        item[kSecAttrGeneric as String] = try JSONEncoder().encode(summary)
        item[kSecValueData as String] = contents
        item[kSecAttrAccessible as String] = accessGroup == nil
            ? kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            : kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        try check(SecItemAdd(item as CFDictionary, nil))
    }

    func delete(id: UUID) throws {
        let status = SecItemDelete(itemQuery(id) as CFDictionary)
        if status != errSecItemNotFound { try check(status) }
    }

    private var baseQuery: [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrService as String: service,
            kSecAttrSynchronizable as String: false
        ]
        if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
        return query
    }

    private func itemQuery(_ id: UUID) -> [String: Any] {
        var query = baseQuery
        query[kSecAttrAccount as String] = id.uuidString
        return query
    }

    private func check(_ status: OSStatus) throws {
        switch status {
        case errSecSuccess: return
        case errSecDuplicateItem: throw ProfileImportError.duplicate
        default: throw ProfileImportError.keychain(status)
        }
    }
}
