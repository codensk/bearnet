import Foundation
import Network
import NetworkExtension
import OSLog
import os

final class GuardProvider: NEFilterPacketProvider, @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.codensk.bearnet.guard")
    private let logger = Logger(subsystem: "com.codensk.bearnet", category: "guard")
    private var refresh: DispatchSourceTimer?

    override func startFilter(completionHandler: @escaping @Sendable (Error?) -> Void) {
        queue.async {
            do {
                guard let bytes = self.filterConfiguration.vendorConfiguration?[GuardPolicy.preferenceKey] as? Data else {
                    throw CocoaError(.coderValueNotFound)
                }
                let policy = try GuardPolicy.decode(bytes)
                let store = try GuardStore()
                let runtime = OSAllocatedUnfairLock(initialState: GuardPacketPolicy(policy))
                self.packetHandler = { _, interface, direction, bytes, length in
                    let index = nw_interface_get_index(interface)
                    let name = String(cString: nw_interface_get_name(interface))
                    let packet = UnsafeRawBufferPointer(start: bytes, count: length)
                    return runtime.withLock {
                        $0.allows(packet, interface: name, index: index, outbound: direction == .outbound) ? .allow : .drop
                    }
                }
                let timer = DispatchSource.makeTimerSource(queue: self.queue)
                var lastSnapshot: GuardSnapshot?
                var lastReceipt = Date.distantPast
                var socketFilterReady = false
                timer.setEventHandler {
                    let snapshot = store.snapshot().flatMap { $0.generation == policy.generation ? $0 : nil }
                    let now = Date()
                    let socketsReady = store.socketReceipt().map {
                        $0.generation == policy.generation && (0..<3).contains(now.timeIntervalSince($0.updatedAt))
                    } ?? false
                    let changed = snapshot != lastSnapshot || socketsReady != socketFilterReady
                    if changed {
                        runtime.withLock {
                            $0.socketFilterReady = socketsReady
                            $0.update(snapshot)
                        }
                    }
                    if socketsReady && (changed || now.timeIntervalSince(lastReceipt) >= 1) {
                        try? store.write(GuardStore.Receipt(generation: policy.generation, revision: snapshot?.revision, updatedAt: now))
                        lastReceipt = now
                    }
                    lastSnapshot = snapshot
                    socketFilterReady = socketsReady
                }
                timer.schedule(deadline: .now(), repeating: .milliseconds(100), leeway: .milliseconds(25))
                self.refresh = timer
                timer.resume()
                self.logger.info("Packet filter started")
                completionHandler(nil)
            } catch {
                self.logger.error("Packet filter startup failed: \((error as NSError).code, privacy: .public)")
                completionHandler(error)
            }
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping @Sendable () -> Void) {
        queue.async {
            self.refresh?.cancel()
            self.refresh = nil
            completionHandler()
        }
    }
}

