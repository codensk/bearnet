import Foundation
import XCTest
@testable import BearNetPreview

final class ProfileStoreTests: XCTestCase {
    func testImportRenamingAndDeletionOnIOS() throws {
        let store = KeychainProfileStore(bundleIdentifier: "com.codensk.bearnet.ios.test.\(UUID())")
        let fixture = try XCTUnwrap(Bundle(for: Self.self).url(forResource: "test-profile", withExtension: "bearnet"))
        let item = try store.importFile(fixture)
        defer { try? store.delete(id: item.id) }

        XCTAssertEqual(item.name, "test-profile")
        XCTAssertEqual(try store.list(), [item])
        XCTAssertEqual(try store.secretMaterial(for: item.id), try Data(contentsOf: fixture))
        XCTAssertThrowsError(try store.importFile(fixture)) { error in
            XCTAssertEqual(error as? ProfileImportError, .duplicate)
        }

        try store.rename(item, to: "Домашний VPN")
        XCTAssertEqual(try store.list().map(\.name), ["Домашний VPN"])
        try store.delete(id: item.id)
        XCTAssertTrue(try store.list().isEmpty)
    }

    func testRejectsInvalidProfileWithoutStoringIt() throws {
        let store = KeychainProfileStore(bundleIdentifier: "com.codensk.bearnet.ios.test.\(UUID())")
        let fixture = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID()).bearnet")
        try Data("invalid".utf8).write(to: fixture)
        defer { try? FileManager.default.removeItem(at: fixture) }

        XCTAssertThrowsError(try store.importFile(fixture)) { error in
            XCTAssertEqual(error as? ProfileImportError, .invalid)
        }
        XCTAssertTrue(try store.list().isEmpty)
    }
}
