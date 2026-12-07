import Darwin
import Foundation

struct IPAddress: Hashable, Sendable, CustomStringConvertible {
    let bytes: [UInt8]

    init?(_ text: String) {
        var buffer = [UInt8](repeating: 0, count: 16)
        if inet_pton(AF_INET, text, &buffer) == 1 {
            bytes = Array(buffer.prefix(4))
        } else if inet_pton(AF_INET6, text, &buffer) == 1 {
            bytes = buffer
        } else {
            return nil
        }
    }

    init(bytes: ArraySlice<UInt8>) {
        self.bytes = Array(bytes)
    }

    var isIPv4: Bool { bytes.count == 4 }
    var description: String {
        var output = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        return bytes.withUnsafeBytes { raw in
            _ = inet_ntop(isIPv4 ? AF_INET : AF_INET6, raw.baseAddress, &output, socklen_t(output.count))
            return String(decoding: output.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)), as: UTF8.self)
        }
    }
}

struct IPPrefix: Hashable, Sendable, CustomStringConvertible {
    let address: IPAddress
    let length: Int

    init(_ address: IPAddress, length: Int? = nil) {
        self.length = length ?? address.bytes.count * 8
        let mask = Self.mask(bytes: address.bytes.count, length: self.length)
        self.address = IPAddress(bytes: Array(zip(address.bytes, mask).map { $0 & $1 })[...])
    }

    init?(_ text: String) {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false)
        guard (1...2).contains(parts.count), let address = IPAddress(String(parts[0])) else { return nil }
        let bits = address.bytes.count * 8
        if parts.count == 1 {
            self.init(address)
        } else {
            guard parts[1].utf8.allSatisfy({ (48...57).contains($0) }),
                  let length = Int(parts[1]), (1...bits).contains(length) else { return nil }
            self.init(address, length: length)
        }
    }

    var description: String {
        length == address.bytes.count * 8 ? address.description : "\(address)/\(length)"
    }

    var ipv4Mask: String {
        Self.mask(bytes: 4, length: length).map(String.init).joined(separator: ".")
    }

    func contains(_ other: IPAddress) -> Bool {
        guard address.bytes.count == other.bytes.count else { return false }
        let wholeBytes = length / 8
        guard address.bytes.prefix(wholeBytes).elementsEqual(other.bytes.prefix(wholeBytes)) else { return false }
        let remainder = length % 8
        if remainder == 0 { return true }
        return address.bytes[wholeBytes] >> (8 - remainder) == other.bytes[wholeBytes] >> (8 - remainder)
    }

    func excluding(_ prefixes: [IPPrefix]) -> [IPPrefix] {
        let overlaps = prefixes.filter { contains($0.address) || $0.contains(address) }
        guard !overlaps.isEmpty else { return [self] }
        guard !overlaps.contains(where: { $0.length <= length }) else { return [] }

        var upper = address.bytes
        upper[length / 8] |= 0x80 >> (length % 8)
        let lowerHalf = IPPrefix(address, length: length + 1)
        let upperHalf = IPPrefix(IPAddress(bytes: upper[...]), length: length + 1)
        return lowerHalf.excluding(overlaps) + upperHalf.excluding(overlaps)
    }

    private static func mask(bytes: Int, length: Int) -> [UInt8] {
        (0..<bytes).map { index in
            let bits = min(8, max(0, length - 8 * index))
            return UInt8(truncatingIfNeeded: 255 << (8 - bits))
        }
    }
}

struct DomainRule: Hashable, Sendable {
    let name: String
    let includesSubdomains: Bool

    init?(_ text: String) {
        let wildcard = text.hasPrefix("*.")
        let host = wildcard ? String(text.dropFirst(2)) : text
        let trimmed = host.hasSuffix(".") ? String(host.dropLast()) : host
        guard !trimmed.isEmpty, trimmed.utf8.allSatisfy({ byte in
            byte >= 128 || (48...57).contains(byte) || (65...90).contains(byte) ||
                (97...122).contains(byte) || byte == 45 || byte == 46
        }), let ascii = URL(string: "https://\(trimmed)")?.host?.lowercased(),
              Self.valid(ascii) else { return nil }
        name = ascii
        includesSubdomains = wildcard
    }

    var text: String { (includesSubdomains ? "*." : "") + name }

    func matches(_ query: String) -> Bool {
        query == name || (includesSubdomains && query.hasSuffix("." + name))
    }

    private static func valid(_ host: String) -> Bool {
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        return host.utf8.count <= 253 && labels.count >= 2 &&
            labels.last?.utf8.allSatisfy { (48...57).contains($0) } == false && labels.allSatisfy { label in
                (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-" &&
                    label.utf8.allSatisfy { (48...57).contains($0) || (97...122).contains($0) || $0 == 45 }
            }
    }
}

struct RoutingPolicy: Codable, Equatable, Sendable {
    enum Mode: String, Codable, CaseIterable, Sendable {
        case all, bypass, only

        var title: String {
            switch self {
            case .all: "Весь трафик"
            case .bypass: "Кроме списка"
            case .only: "Только список"
            }
        }
    }

    enum Validation: Error { case invalidRule(String), tooManyRules, emptyList }

    let mode: Mode
    let rules: [String]

    static let fullTunnel = RoutingPolicy(mode: .all, rules: [])

    static func parse(mode: Mode, rules: [String]) throws -> Self {
        guard rules.count <= 64 else { throw Validation.tooManyRules }
        var seen: Set<String> = []
        let normalized = try rules.compactMap { line -> String? in
            let text = line.trimmingCharacters(in: .whitespaces)
            guard !text.isEmpty else { return nil }
            guard text.utf8.count <= 260,
                  let canonical = IPPrefix(text)?.description ?? DomainRule(text)?.text else {
                throw Validation.invalidRule(String(text.prefix(64)))
            }
            return seen.insert(canonical).inserted ? canonical : nil
        }
        if mode == .only, normalized.isEmpty { throw Validation.emptyList }
        return RoutingPolicy(mode: mode, rules: normalized)
    }

    static func decode(_ data: Data) throws -> Self {
        guard data.count <= 24_000 else { throw Validation.tooManyRules }
        let stored = try JSONDecoder().decode(Self.self, from: data)
        return try parse(mode: stored.mode, rules: stored.rules)
    }

    var prefixes: [IPPrefix] { mode == .all ? [] : rules.compactMap(IPPrefix.init) }
    var domains: [DomainRule] { mode == .all ? [] : rules.compactMap(DomainRule.init) }
    static func resolvers(tunnelIPs: [String]) -> [String] {
        tunnelIPs.contains(where: { !$0.contains(":") })
            ? ["1.1.1.1", "1.0.0.1"] : ["2606:4700:4700::1111", "2606:4700:4700::1001"]
    }

    var isSplit: Bool { mode == .only || (mode == .bypass && !rules.isEmpty) }

    private static let preferenceKey = "routing.v2"
    private static let legacyPrefix = "routing.v1."

    @MainActor
    static func load(from defaults: UserDefaults = .standard) throws -> Self {
        if let data = defaults.data(forKey: preferenceKey) { return try decode(data) }

        let legacy = defaults.dictionaryRepresentation().filter { key, _ in
            key.hasPrefix(legacyPrefix) && UUID(uuidString: String(key.dropFirst(legacyPrefix.count))) != nil
        }
        guard !legacy.isEmpty else { return .fullTunnel }
        let policies = legacy.keys.sorted().compactMap { key in
            (legacy[key] as? Data).flatMap { try? decode($0) }
        }
        // Never broaden the set of direct routes by merging profiles with different policies.
        let migrated: Self
        if policies.count == legacy.count, let first = policies.first,
           policies.allSatisfy({ $0.mode == first.mode && Set($0.rules) == Set(first.rules) }) {
            migrated = first
        } else {
            migrated = .fullTunnel
        }
        try migrated.save(to: defaults)
        return migrated
    }

    @MainActor
    func save(to defaults: UserDefaults = .standard) throws {
        defaults.set(try JSONEncoder().encode(self), forKey: Self.preferenceKey)
    }
}
