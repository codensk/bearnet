import BearNetCore
import Foundation

enum ProfileImportError: Error, Equatable {
    case invalid
    case expired
    case tooLarge
    case unreadable
    case duplicate
    case keychain(OSStatus)
}

enum ProfileParser {
    static let maximumSize = 1_048_576

    struct Metadata: Decodable {
        let profileID: UUID
        let udpEndpoint: String
        let expiresAt: Date?
        let transport: ProfileTransport?
        let tunnelIPs: [String]
        let mtu: Int
        let httpsEndpoint: String?

        enum CodingKeys: String, CodingKey {
            case profileID = "profile_id"
            case udpEndpoint = "udp_endpoint"
            case expiresAt = "expires_at"
            case transport = "transport_mode"
            case tunnelIPs = "tunnel_ips"
            case mtu
            case httpsEndpoint = "https_endpoint"
        }
    }

    static func parse(_ bytes: Data, filename: String? = nil) throws -> ProfileSummary {
        let metadata = try validatedMetadata(bytes)
        return ProfileSummary(
            id: metadata.profileID,
            serverProfileID: metadata.profileID,
            name: displayName(filename ?? ""),
            udpEndpoint: metadata.udpEndpoint,
            expiresAt: metadata.expiresAt,
            transport: metadata.transport ?? .udpOnly
        )
    }

    static func displayName(_ filename: String) -> String {
        let name = String(String.UnicodeScalarView(filename.unicodeScalars.filter {
            !CharacterSet.controlCharacters.contains($0)
        })).trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty ? "Профиль BearNet" : String(name.prefix(120))
    }

    static func validatedMetadata(_ bytes: Data) throws -> Metadata {
        guard bytes.count <= maximumSize else { throw ProfileImportError.tooLarge }
        let status = bytes.withUnsafeBytes { bytes in
            bearnet_profile_validate(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
        }
        switch status {
        case BEARNET_OK: break
        case BEARNET_PROFILE_EXPIRED: throw ProfileImportError.expired
        default: throw ProfileImportError.invalid
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let text = try decoder.singleValueContainer().decode(String.self)
            let style = Date.ISO8601FormatStyle(includingFractionalSeconds: true)
            if let date = try? style.parse(text) { return date }
            return try Date.ISO8601FormatStyle().parse(text)
        }
        guard let metadata = try? decoder.decode(Metadata.self, from: bytes) else {
            throw ProfileImportError.invalid
        }
        return metadata
    }
}
