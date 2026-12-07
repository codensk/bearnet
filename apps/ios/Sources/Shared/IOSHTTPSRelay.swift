import BearNetCore
import Foundation

// The caller serializes polling, cancellation and URLSession callbacks on queue.
final class IOSHTTPSRelay: @unchecked Sendable {
    private let client: CoreClient
    private let queue: DispatchQueue
    private let configuration: NativeHTTPSTransport.Configuration
    private var socket: NativeHTTPSTransport?
    private var buffer = [UInt8](repeating: 0, count: CoreClient.wireCapacity)

    init(client: CoreClient, configuration: NativeHTTPSTransport.Configuration, queue: DispatchQueue) {
        self.client = client
        self.configuration = configuration
        self.queue = queue
    }

    static func configuration(for profile: Data, metadata: ProfileParser.Metadata)
        throws -> NativeHTTPSTransport.Configuration? {
        guard metadata.httpsEndpoint != nil else { return nil }
        let configuration = try JSONDecoder().decode(NativeHTTPSTransport.Configuration.self, from: profile)
        // Use the core's exact leaf verification for pinned endpoints. Unpinned
        // HTTPS delegates certificate validation to the iOS trust store.
        return configuration.pin == nil ? configuration : nil
    }

    func poll() throws {
        socket?.tick()
        for _ in 0..<64 {
            guard socket?.sending != true, let event = try client.readWire(into: &buffer) else { return }
            switch event.kind {
            case BEARNET_WIRE_OPEN:
                cancel()
                socket = NativeHTTPSTransport(id: event.id, configuration: configuration, client: client, queue: queue)
            case BEARNET_WIRE_SEND:
                socket?.send(event.frame)
            case BEARNET_WIRE_CLOSE:
                cancel()
            default:
                break
            }
        }
    }

    func cancel() {
        socket?.cancel()
        socket = nil
    }
}
