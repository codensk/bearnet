import Darwin
import Foundation

enum GuardFlowIdentity {
    static func allows(source: Data?, process: Data?, protocolNumber: Int32,
                       isTunnel: (Data) -> Bool, isSystemProcess: (Data) -> Bool) -> Bool {
        guard let source, let process, source.count == MemoryLayout<audit_token_t>.size,
              process.count == MemoryLayout<audit_token_t>.size, isTunnel(source) else { return false }
        switch protocolNumber {
        case IPPROTO_UDP:
            return source == process
        case IPPROTO_TCP:
            // URLSession can delegate the socket to a macOS process. The
            // kernel must still attribute the request to the signed tunnel.
            return source == process || isSystemProcess(process)
        default:
            return false
        }
    }
}
