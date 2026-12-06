import BearNetCore
import Foundation
import XCTest

final class FFITests: XCTestCase {
    func testSwiftReceivesNumericErrorsForInvalidInput() {
        XCTAssertThrowsError(try CoreClient(profile: Data([0xff]))) { error in
            XCTAssertEqual(error as? CoreClient.CoreError, .init(code: BEARNET_INVALID_PROFILE))
        }
        var handle: BearnetClient = 17
        XCTAssertEqual(bearnet_client_new(nil, 1, BEARNET_MODE_PROFILE, &handle), BEARNET_INVALID_ARGUMENT)
        XCTAssertEqual(handle, 0)
        XCTAssertEqual(bearnet_client_free(handle), BEARNET_INVALID_HANDLE)
    }

    func testSwiftReadsLifecycleEventsInOrderAndStopsPendingHandshake() throws {
        let fixture = try XCTUnwrap(Bundle(for: Self.self).url(forResource: "test-profile", withExtension: "bearnet"))
        let client = try CoreClient(profile: Data(contentsOf: fixture))
        var buffer = [UInt8](repeating: 0, count: CoreClient.packetCapacity)
        XCTAssertNil(try client.readEvent(into: &buffer))
        try client.start()
        XCTAssertThrowsError(try client.start()) { error in
            XCTAssertEqual(error as? CoreClient.CoreError, .init(code: BEARNET_INVALID_STATE))
        }
        try client.stop()
        XCTAssertEqual(try client.readEvent(into: &buffer), .state(.connecting, status: BEARNET_OK))
        XCTAssertEqual(try client.readEvent(into: &buffer), .state(.closed, status: BEARNET_OK))
        XCTAssertNil(try client.readEvent(into: &buffer))
    }
}
