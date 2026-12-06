import Foundation
import XCTest
@testable import BearNet

final class ProfileParserTests: XCTestCase {
    private func fixture() throws -> Data {
        let url = try XCTUnwrap(Bundle(for: Self.self).url(forResource: "test-profile", withExtension: "bearnet"))
        return try Data(contentsOf: url)
    }

    func testSummaryUsesTheFileNameAndExcludesPrivateKey() throws {
        let summary = try ProfileParser.parse(fixture(), filename: "Мой сервер")
        let metadata = String(decoding: try JSONEncoder().encode(summary), as: UTF8.self)
        XCTAssertEqual(summary.id.uuidString.lowercased(), "00112233-4455-6677-8899-aabbccddeeff")
        XCTAssertEqual(summary.name, "Мой сервер")
        XCTAssertEqual(summary.transport, .udpOnly)
        XCTAssertFalse(metadata.contains(String(repeating: "1", count: 64)))
        XCTAssertFalse(metadata.contains(String(repeating: "2", count: 64)))
    }

    func testExpiredMalformedAndOversizedProfilesProduceSpecificErrors() throws {
        let fixtures: [(Data, ProfileImportError)] = [
            (Data(), .invalid),
            (Data([0xff]), .invalid),
            (Data(repeating: 0, count: ProfileParser.maximumSize + 1), .tooLarge),
            (try update("expires_at", to: "2001-01-01T00:00:00Z"), .expired),
            (try update("unexpected", to: "test-private-key-canary"), .invalid),
            (try update("identity_private_key", to: "test-private-key-canary"), .invalid)
        ]
        for (profile, expected) in fixtures {
            XCTAssertThrowsError(try ProfileParser.parse(profile)) { error in
                XCTAssertEqual(error as? ProfileImportError, expected)
            }
        }
    }

    func testFractionalExpiryFromServerIsReadable() throws {
        let profile = try update("expires_at", to: "2099-05-01T12:34:00.123456Z")
        let summary = try ProfileParser.parse(profile)
        let expiry = try XCTUnwrap(summary.expiresAt)
        XCTAssertEqual(Calendar(identifier: .gregorian).component(.year, from: expiry), 2099)
    }

    private func update(_ field: String, to value: String) throws -> Data {
        var json = try XCTUnwrap(JSONSerialization.jsonObject(with: fixture()) as? [String: Any])
        json[field] = value
        return try JSONSerialization.data(withJSONObject: json)
    }
}

final class KeychainProfileStoreTests: XCTestCase {
    func testSignedAppImportsListsRenamesDuplicatesAndDeletes() throws {
        guard Bundle.main.object(forInfoDictionaryKey: "BearNetActivationEnabled") as? String == "YES" else {
            throw XCTSkip("The user data protection keychain requires the signed BearNet host.")
        }
        let identifier = try XCTUnwrap(Bundle.main.bundleIdentifier) + ".xctest." + UUID().uuidString
        let fixture = try XCTUnwrap(Bundle(for: Self.self).url(forResource: "test-profile", withExtension: "bearnet"))
        let store = KeychainProfileStore(bundleIdentifier: identifier)
        defer {
            for profile in (try? store.list()) ?? [] { try? store.delete(id: profile.id) }
        }

        XCTAssertTrue(try store.list().isEmpty)
        let original = try store.importFile(fixture)
        XCTAssertEqual(original.name, "test-profile")
        XCTAssertEqual(try store.list(), [original])
        XCTAssertThrowsError(try store.importFile(fixture)) { error in
            XCTAssertEqual(error as? ProfileImportError, .duplicate)
        }

        try store.rename(original, to: "Локальный профиль")
        let renamed = try XCTUnwrap(store.list().first)
        XCTAssertEqual(renamed.name, "Локальный профиль")
        try store.duplicate(renamed)
        let all = try store.list()
        XCTAssertEqual(all.count, 2)
        let copy = try XCTUnwrap(all.first { $0.id != original.id })
        XCTAssertEqual(copy.serverProfileID, original.serverProfileID)
        try store.delete(id: original.id)
        XCTAssertEqual(try store.list(), [copy])
        try store.delete(id: copy.id)
        XCTAssertTrue(try store.list().isEmpty)
    }
}
