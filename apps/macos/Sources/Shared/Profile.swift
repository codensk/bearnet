import Foundation

enum ProfileTransport: String, Codable, Sendable {
    case auto
    case udpOnly = "udp-only"
    case httpsOnly = "https-only"
}

struct TunnelStatus: Codable, Equatable, Sendable {
    static let startIDOption = "BearNetStartID"
    static let transportOption = "BearNetTransport"
    static let request = Data("status.v1".utf8)
    static let profileAccepted = Data("profile.accepted.v1".utf8)

    static func profilePrefix(_ id: UUID) -> Data {
        Data("profile.v1:\(id.uuidString)\n".utf8)
    }

    var transport: ProfileTransport?
    var handshakeRTTNanoseconds: UInt64?
    var pathRTTNanoseconds: UInt64?
    var pingNanoseconds: UInt64? { pathRTTNanoseconds ?? handshakeRTTNanoseconds }
    var connectedAt: Date?
    var bytesIn: UInt64 = 0
    var bytesOut: UInt64 = 0
    var quota: TrafficQuota?
    var engineFailed: Bool = false
}

struct TrafficQuota: Codable, Equatable, Sendable {
    let limitBytes: UInt64?
    let usedBytes: UInt64

    var remainingBytes: UInt64? {
        limitBytes.map { $0 - min($0, usedBytes) }
    }
}

struct ProfileSummary: Codable, Identifiable, Equatable, Sendable {
    var id: UUID
    let serverProfileID: UUID
    var name: String
    let udpEndpoint: String
    let expiresAt: Date?
    let transport: ProfileTransport
}
