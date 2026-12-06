import Foundation

struct GuardEndpoint: Codable, Equatable, Sendable {
    let address: String
    let port: UInt16
    let protocolNumber: UInt8
}

struct GuardPolicy: Codable, Equatable, Sendable {
    static let preferenceKey = "BearNetGuardPolicy.v1"

    let generation: UUID
    let routing: RoutingPolicy
    let endpoints: [GuardEndpoint]
    let resolvers: [String]

    static func decode(_ data: Data) throws -> Self {
        guard data.count <= 32_768 else { throw RoutingPolicy.Validation.tooManyRules }
        let value = try JSONDecoder().decode(Self.self, from: data)
        let routing = try RoutingPolicy.parse(mode: value.routing.mode, rules: value.routing.rules)
        guard (1...33).contains(value.endpoints.count), value.endpoints.allSatisfy({
            guard let address = IPAddress($0.address), address.bytes.contains(where: { $0 != 0 }) else { return false }
            return $0.port != 0 && ($0.protocolNumber == 6 || $0.protocolNumber == 17)
        }), (1...4).contains(value.resolvers.count), value.resolvers.allSatisfy({ IPAddress($0) != nil }) else {
            throw RoutingPolicy.Validation.emptyList
        }
        return Self(generation: value.generation, routing: routing, endpoints: value.endpoints, resolvers: value.resolvers)
    }
}

struct GuardSnapshot: Codable, Equatable {
    let generation: UUID
    let revision: UUID
    let interface: String?
    let interfaceIndex: UInt32
    let mappings: [DNSRoutingTable.Mapping]
    var bootSession: String? = Self.currentBootSession

    static let currentBootSession: String? = {
        var bytes = [CChar](repeating: 0, count: 128)
        var count = bytes.count
        guard sysctlbyname("kern.bootsessionuuid", &bytes, &count, nil, 0) == 0 else { return nil }
        return String(decoding: bytes.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)), as: UTF8.self)
    }()
}

struct GuardStore {
    struct Receipt: Codable, Equatable {
        let generation: UUID
        let revision: UUID?
        let updatedAt: Date
    }

    private let directory: URL

    init() throws {
        guard let id = Bundle.main.object(forInfoDictionaryKey: "BearNetProviderGroup") as? String,
              let root = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: id) else {
            throw CocoaError(.fileNoSuchFile)
        }
        directory = root.appending(path: "Guard", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
    }

    func snapshot() -> GuardSnapshot? { read(GuardSnapshot.self, name: "routes.json", maximum: 524_288) }
    func receipt() -> Receipt? { read(Receipt.self, name: "receipt.json", maximum: 4096) }
    func socketReceipt() -> Receipt? { read(Receipt.self, name: "socket-receipt.json", maximum: 4096) }
    func write(_ snapshot: GuardSnapshot) throws { try write(snapshot, name: "routes.json") }
    func write(_ receipt: Receipt) throws { try write(receipt, name: "receipt.json") }
    func writeSocketReceipt(_ receipt: Receipt) throws { try write(receipt, name: "socket-receipt.json") }

    private func read<T: Decodable>(_ type: T.Type, name: String, maximum: Int) -> T? {
        guard let file = try? FileHandle(forReadingFrom: directory.appending(path: name)),
              let data = try? file.read(upToCount: maximum + 1), data.count <= maximum else { return nil }
        return try? JSONDecoder().decode(type, from: data)
    }

    private func write(_ value: some Encodable, name: String) throws {
        try JSONEncoder().encode(value).write(to: directory.appending(path: name), options: .atomic)
    }
}

extension IPAddress {
    var isLoopback: Bool {
        isIPv4 ? bytes.first == 127 : bytes.dropLast().allSatisfy { $0 == 0 } && bytes.last == 1
    }

    static func tunnelInterface(addresses: [String]) -> (name: String, index: UInt32)? {
        let wanted = Set(addresses.compactMap(IPAddress.init))
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0, let first else { return nil }
        defer { freeifaddrs(first) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let item = cursor {
            let entry = item.pointee
            cursor = entry.ifa_next
            let name = String(cString: entry.ifa_name)
            guard name.hasPrefix("utun"), let socketAddress = entry.ifa_addr else { continue }
            let raw: [UInt8]
            switch Int32(socketAddress.pointee.sa_family) {
            case AF_INET:
                var address = UnsafeRawPointer(socketAddress).assumingMemoryBound(to: sockaddr_in.self).pointee.sin_addr
                raw = withUnsafeBytes(of: &address, Array.init)
            case AF_INET6:
                var address = UnsafeRawPointer(socketAddress).assumingMemoryBound(to: sockaddr_in6.self).pointee.sin6_addr
                raw = withUnsafeBytes(of: &address, Array.init)
            default: continue
            }
            if wanted.contains(IPAddress(bytes: raw[...])) {
                return (name, if_nametoindex(name))
            }
        }
        return nil
    }
}
