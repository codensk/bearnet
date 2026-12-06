import BearNetCore
import Foundation

final class CoreClient: Sendable {
    struct CoreError: Error, Equatable {
        let code: UInt32
    }

    enum State: UInt32, Sendable {
        case connecting = 1
        case udpActive = 2
        case httpsActive = 3
        case reconnecting = 4
        case blocked = 5
        case closed = 6
    }

    struct Metrics: Equatable, Sendable {
        let handshakeRTTNanoseconds: UInt64?
        let pathRTTNanoseconds: UInt64?
        let bytesIn: UInt64
        let bytesOut: UInt64
        let packetsLost: UInt64
        let quota: TrafficQuota?
    }

    enum Event: Equatable, Sendable {
        case state(State, status: UInt32)
        case metrics(Metrics)
        case packet(Data)
    }

    static let packetCapacity = Int(BEARNET_MAX_PACKET_SIZE)
    static let wireCapacity = Int(BEARNET_MAX_WIRE_SIZE)
    private let handle: BearnetClient

    convenience init(profile: Data, udpOnly: Bool = false) throws {
        try self.init(profile: profile, mode: udpOnly ? BEARNET_MODE_UDP_ONLY : BEARNET_MODE_PROFILE)
    }

    init(profile: Data, mode: UInt32) throws {
        var handle: BearnetClient = 0
        let result = profile.withUnsafeBytes { bytes in
            bearnet_client_new(
                bytes.bindMemory(to: UInt8.self).baseAddress,
                bytes.count,
                mode,
                &handle
            )
        }
        try Self.check(result)
        self.handle = handle
    }

    deinit { _ = bearnet_client_free(handle) }

    func start() throws { try Self.check(bearnet_client_start(handle)) }
    func stop() throws { try Self.check(bearnet_client_stop(handle)) }
    func networkChanged() throws { try Self.check(bearnet_client_network_changed(handle)) }

    func write(_ packet: Data) throws {
        let result = packet.withUnsafeBytes { bytes in
            bearnet_client_write_ip(handle, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
        }
        try Self.check(result)
    }

    func readWire(into buffer: inout [UInt8]) throws -> (kind: UInt32, id: UInt64, frame: Data)? {
        var event = BearnetWireEvent()
        let result = buffer.withUnsafeMutableBufferPointer { buffer in
            bearnet_client_read_wire_event(handle, &event, buffer.baseAddress, buffer.count)
        }
        if result == BEARNET_NO_EVENT { return nil }
        try Self.check(result)
        return (event.kind, event.id, Data(buffer.prefix(Int(event.length))))
    }

    func wireStatus(_ id: UInt64, _ status: UInt32) {
        _ = bearnet_client_wire_status(handle, id, status)
    }

    func receiveWireFrame(_ id: UInt64, _ frame: Data) {
        frame.withUnsafeBytes { bytes in
            _ = bearnet_client_receive_wire_frame(handle, id, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
        }
    }

    func readEvent(into packetBuffer: inout [UInt8]) throws -> Event? {
        var event = BearnetEvent()
        var quota = BearnetQuota()
        let result = packetBuffer.withUnsafeMutableBufferPointer { buffer in
            bearnet_client_read_event_with_quota(handle, &event, buffer.baseAddress, buffer.count, &quota)
        }
        if result == BEARNET_NO_EVENT { return nil }
        try Self.check(result)

        switch event.kind {
        case BEARNET_EVENT_STATE:
            guard let state = State(rawValue: event.state) else { throw CoreError(code: BEARNET_INTERNAL_ERROR) }
            return .state(state, status: event.status)
        case BEARNET_EVENT_METRICS:
            return .metrics(Metrics(
                handshakeRTTNanoseconds: event.handshake_rtt_ns == 0 ? nil : event.handshake_rtt_ns,
                pathRTTNanoseconds: event.path_rtt_ns == 0 ? nil : event.path_rtt_ns,
                bytesIn: event.bytes_in,
                bytesOut: event.bytes_out,
                packetsLost: event.packets_lost,
                quota: quota.available == 0 ? nil : TrafficQuota(
                    limitBytes: quota.limited == 0 ? nil : quota.limit_bytes, usedBytes: quota.used_bytes
                )
            ))
        case BEARNET_EVENT_PACKET:
            return .packet(Data(packetBuffer.prefix(Int(event.packet_length))))
        default:
            throw CoreError(code: BEARNET_INTERNAL_ERROR)
        }
    }

    private static func check(_ result: UInt32) throws {
        guard result == BEARNET_OK else { throw CoreError(code: result) }
    }
}
