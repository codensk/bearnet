import BearNetCore
import Foundation
import Security
import XCTest

final class NativeHTTPSTransportTests: XCTestCase {
    private let fixturePin = "9cd4450963f2dbe2b042677d0e48a379458c623ba05faf1382c95ca9a9368354"

    func testUntrustedCertificateRequiresItsExactPin() throws {
        let trust = try certificateTrust(host: "localhost")
        XCTAssertEqual(NativeHTTPSTransport.trustFailure(trust, pin: nil), BEARNET_WIRE_BAD_TLS)
        XCTAssertEqual(NativeHTTPSTransport.trustFailure(trust, pin: String(repeating: "0", count: 64)), BEARNET_WIRE_BAD_PIN)
        XCTAssertNil(NativeHTTPSTransport.trustFailure(trust, pin: fixturePin))
    }

    func testUnpinnedTLSChecksTheHostnameEvenWithATrustedAnchor() throws {
        for host in ["localhost", "another.example"] {
            let trust = try certificateTrust(host: host)
            let authority = try certificateFixture("tls-test-ca")
            XCTAssertEqual(SecTrustSetAnchorCertificates(trust, [authority] as CFArray), errSecSuccess)
            XCTAssertEqual(SecTrustSetAnchorCertificatesOnly(trust, true), errSecSuccess)
            let expected = host == "localhost" ? nil : BEARNET_WIRE_BAD_TLS
            XCTAssertEqual(NativeHTTPSTransport.trustFailure(trust, pin: nil), expected)
        }
    }

    private func certificateFixture(_ name: String) throws -> SecCertificate {
        let fixture = try XCTUnwrap(Bundle(for: Self.self).url(forResource: name, withExtension: "cer"))
        return try XCTUnwrap(SecCertificateCreateWithData(nil, Data(contentsOf: fixture) as CFData))
    }

    private func certificateTrust(host: String) throws -> SecTrust {
        let certificate = try certificateFixture("localhost")
        var result: SecTrust?
        XCTAssertEqual(SecTrustCreateWithCertificates(certificate, SecPolicyCreateSSL(true, host as CFString), &result), errSecSuccess)
        let trust = try XCTUnwrap(result)
        let date = try Date.ISO8601FormatStyle().parse("2027-02-01T00:00:00Z")
        XCTAssertEqual(SecTrustSetVerifyDate(trust, date as CFDate), errSecSuccess)
        XCTAssertEqual(SecTrustSetNetworkFetchAllowed(trust, false), errSecSuccess)
        return trust
    }
}
