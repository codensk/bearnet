import Foundation

struct DNSRoutingTable {
    struct Mapping: Codable, Equatable {
        let address: String
        let expiresAt: Date
    }

    private struct Key: Hashable {
        let client: IPAddress
        let resolver: IPAddress
        let port: UInt16
        let id: UInt16
    }

    private struct Question: Hashable {
        let name: String
        let type: UInt16
    }

    private struct Query {
        let question: Question
        let deadline: Date
    }

    private let domains: [DomainRule]
    private let resolvers: Set<IPAddress>
    private var pending: [Key: Query] = [:]
    private var answers: [Question: [Mapping]] = [:]
    private let retained: [Mapping]

    init(domains: [DomainRule], resolvers: [String], retained: [Mapping] = []) {
        self.domains = domains
        self.retained = domains.isEmpty ? [] : retained
        self.resolvers = Set(resolvers.compactMap(IPAddress.init))
    }

    mutating func observeQuery(_ data: Data, now: Date) {
        guard !domains.isEmpty else { return }
        data.withUnsafeBytes { packet in
            guard let ip = IPPacket(packet), resolvers.contains(ip.destination),
                  let ports = ip.ports(packet), ports.destination == 53,
                  let dns = ip.udpPayload(packet).flatMap(DNSMessage.init), !dns.isReply,
                  domains.contains(where: { $0.matches(dns.question.name) }) else { return }
            if pending.count >= 256 { pending = pending.filter { $0.value.deadline > now } }
            guard pending.count < 256 else { return }
            let key = Key(client: ip.source, resolver: ip.destination, port: ports.source, id: dns.id)
            pending[key] = Query(question: dns.question, deadline: now.addingTimeInterval(10))
        }
    }

    /// Returns true for a matched reply that must wait for the corresponding routes.
    mutating func observeAnswer(_ data: Data, now: Date) -> Bool {
        guard !domains.isEmpty else { return false }
        return data.withUnsafeBytes { packet in
            guard let ip = IPPacket(packet), resolvers.contains(ip.source),
                  let ports = ip.ports(packet), ports.source == 53,
                  let dns = ip.udpPayload(packet).flatMap(DNSMessage.init), dns.isReply else { return false }
            let key = Key(client: ip.destination, resolver: ip.source, port: ports.destination, id: dns.id)
            guard let query = pending[key], query.deadline >= now, query.question == dns.question else { return false }
            pending.removeValue(forKey: key)
            guard !dns.truncated, dns.responseCode == 0 || dns.responseCode == 3 else { return false }

            answers = answers.mapValues { $0.filter { $0.expiresAt > now } }.filter { !$0.value.isEmpty }
            if answers.count >= 128, answers[dns.question] == nil {
                // Preserve already installed routes when the mapping table is full.
                return false
            }
            let records = dns.addresses().map {
                Mapping(address: $0.address.description, expiresAt: now.addingTimeInterval(TimeInterval($0.ttl)))
            }
            answers[dns.question] = records.isEmpty ? nil : records
            return true
        }
    }

    func mappings(at now: Date) -> [Mapping] {
        var latest: [String: Date] = [:]
        for mapping in Array(answers.values.joined()) + retained where mapping.expiresAt > now {
            latest[mapping.address] = max(latest[mapping.address] ?? .distantPast, mapping.expiresAt)
        }
        return latest.keys.sorted().compactMap { address in
            latest[address].map { Mapping(address: address, expiresAt: $0) }
        }
    }

    private struct DNSMessage {
        struct AddressRecord {
            let address: IPAddress
            let ttl: UInt32
        }

        private struct Resource {
            let name: String
            let target: String?
            let address: IPAddress?
            let ttl: UInt32
        }

        let id: UInt16
        let question: Question
        let isReply: Bool
        let truncated: Bool
        let responseCode: UInt16
        private let records: [Resource]

        init?(_ data: Data) {
            let bytes = Array(data)
            guard (12...4096).contains(bytes.count), Self.word(bytes, 4) == 1 else { return nil }
            id = Self.word(bytes, 0)
            let flags = Self.word(bytes, 2)
            guard flags & 0x7800 == 0 else { return nil }
            isReply = flags & 0x8000 != 0
            truncated = flags & 0x0200 != 0
            responseCode = flags & 0x000f

            var cursor = 12
            guard let name = Self.name(bytes, cursor: &cursor), cursor + 4 <= bytes.count,
                  Self.word(bytes, cursor + 2) == 1 else { return nil }
            let type = Self.word(bytes, cursor)
            guard type == 1 || type == 28 else { return nil }
            question = Question(name: name, type: type)
            cursor += 4
            let count = Self.word(bytes, 6)
            guard count <= 96 else { return nil }
            var records: [Resource] = []
            if isReply && !truncated {
                for _ in 0..<count {
                    guard let owner = Self.name(bytes, cursor: &cursor), cursor + 10 <= bytes.count else { return nil }
                    let type = Self.word(bytes, cursor)
                    let klass = Self.word(bytes, cursor + 2)
                    let ttl = UInt32(Self.word(bytes, cursor + 4)) << 16 | UInt32(Self.word(bytes, cursor + 6))
                    let length = Int(Self.word(bytes, cursor + 8))
                    cursor += 10
                    let end = cursor + length
                    guard end <= bytes.count else { return nil }
                    if klass == 1, type == question.type, length == (type == 1 ? 4 : 16) {
                        records.append(Resource(name: owner, target: nil, address: IPAddress(bytes: bytes[cursor..<end]), ttl: ttl))
                    }
                    if klass == 1, type == 5 {
                        var cnameCursor = cursor
                        guard let target = Self.name(bytes, cursor: &cnameCursor), cnameCursor == end else { return nil }
                        records.append(Resource(name: owner, target: target, address: nil, ttl: ttl))
                    }
                    cursor = end
                }
            }
            self.records = records
        }

        func addresses() -> [AddressRecord] {
            var name = question.name
            var ttl: UInt32 = 86_400
            for _ in 0..<16 {
                let matching = records.filter { $0.name == name }
                if let alias = matching.first(where: { $0.target != nil }), let target = alias.target {
                    ttl = min(ttl, alias.ttl)
                    name = target
                } else {
                    return matching.compactMap { record in
                        let expiry = min(ttl, record.ttl)
                        guard let address = record.address, expiry > 0 else { return nil }
                        return AddressRecord(address: address, ttl: expiry)
                    }
                }
            }
            return []
        }

        private static func word(_ bytes: [UInt8], _ offset: Int) -> UInt16 {
            UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
        }

        private static func name(_ bytes: [UInt8], cursor: inout Int) -> String? {
            var labels: [String] = []
            var offset = cursor
            var jumped = false
            var length = 0
            while offset < bytes.count {
                let label = Int(bytes[offset])
                if label == 0 {
                    if !jumped { cursor = offset + 1 }
                    return labels.joined(separator: ".").lowercased()
                }
                if label & 0xc0 == 0xc0 {
                    guard offset + 1 < bytes.count else { return nil }
                    let destination = (label & 0x3f) << 8 | Int(bytes[offset + 1])
                    guard destination >= 12, destination < offset else { return nil }
                    if !jumped { cursor = offset + 2 }
                    jumped = true
                    offset = destination
                    continue
                }
                guard label <= 63, offset + 1 + label <= bytes.count else { return nil }
                length += 1 + label
                guard length <= 253 else { return nil }
                let bytes = bytes[(offset + 1)..<(offset + 1 + label)]
                guard bytes.allSatisfy({ (33...126).contains($0) && $0 != 46 }) else { return nil }
                labels.append(String(decoding: bytes, as: UTF8.self))
                offset += 1 + label
            }
            return nil
        }
    }
}
