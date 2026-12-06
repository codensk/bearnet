import Foundation

struct IPPacket {
    let source: IPAddress
    let destination: IPAddress
    let protocolNumber: UInt8
    let transportOffset: Int?
    let end: Int

    init?(_ bytes: UnsafeRawBufferPointer) {
        guard let version = bytes.first.map({ $0 >> 4 }) else { return nil }
        switch version {
        case 4 where bytes.count >= 20:
            let header = Int(bytes[0] & 15) * 4
            let length = Int(Self.word(bytes, 2))
            guard header >= 20, length >= header, length <= bytes.count else { return nil }
            source = IPAddress(bytes: Array(bytes[12..<16])[...])
            destination = IPAddress(bytes: Array(bytes[16..<20])[...])
            protocolNumber = bytes[9]
            transportOffset = Self.word(bytes, 6) & 0x3fff == 0 ? header : nil
            end = length
        case 6 where bytes.count >= 40:
            let length = 40 + Int(Self.word(bytes, 4))
            guard length <= bytes.count else { return nil }
            source = IPAddress(bytes: Array(bytes[8..<24])[...])
            destination = IPAddress(bytes: Array(bytes[24..<40])[...])
            end = length
            var next = bytes[6]
            var offset = 40
            // Walk only well-defined IPv6 extension headers. Fragmented transport cannot
            // be attributed to a DNS exchange or to an outer VPN socket by its ports.
            while [0, 43, 60].contains(next) {
                guard offset + 2 <= length else { return nil }
                next = bytes[offset]
                offset += (Int(bytes[offset + 1]) + 1) * 8
                guard offset <= length else { return nil }
            }
            protocolNumber = next
            transportOffset = next == 44 ? nil : offset
        default:
            return nil
        }
    }

    func ports(_ bytes: UnsafeRawBufferPointer) -> (source: UInt16, destination: UInt16)? {
        guard protocolNumber == 6 || protocolNumber == 17,
              let start = transportOffset, start + 4 <= end else { return nil }
        return (Self.word(bytes, start), Self.word(bytes, start + 2))
    }

    func udpPayload(_ bytes: UnsafeRawBufferPointer) -> Data? {
        guard protocolNumber == 17, let start = transportOffset, start + 8 <= end else { return nil }
        let length = Int(Self.word(bytes, start + 4))
        guard length >= 8, start + length == end else { return nil }
        return Data(bytes[(start + 8)..<end])
    }

    static func word(_ bytes: UnsafeRawBufferPointer, _ index: Int) -> UInt16 {
        UInt16(bytes[index]) << 8 | UInt16(bytes[index + 1])
    }
}
