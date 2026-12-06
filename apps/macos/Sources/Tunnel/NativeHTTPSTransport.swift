import BearNetCore
import CryptoKit
import Foundation
import OSLog
import Security

final class NativeHTTPSTransport: NSObject, URLSessionWebSocketDelegate, @unchecked Sendable {
    struct Configuration: Decodable, Sendable {
        let endpoint: URL
        let path: String
        let credential: String
        let pin: String?

        enum CodingKeys: String, CodingKey {
            case endpoint = "https_endpoint"
            case path = "websocket_path"
            case credential = "https_credential"
            case pin = "certificate_sha256"
        }

        var request: URLRequest? {
            guard var components = URLComponents(url: endpoint, resolvingAgainstBaseURL: false),
                  components.scheme == "https", components.host != nil else { return nil }
            components.scheme = "wss"
            components.user = nil
            components.password = nil
            components.path = path
            components.query = nil
            components.fragment = nil
            guard let url = components.url else { return nil }
            var request = URLRequest(url: url)
            request.setValue("Bearer \(credential)", forHTTPHeaderField: "Authorization")
            request.setValue("bearnet.v1", forHTTPHeaderField: "Sec-WebSocket-Protocol")
            return request
        }
    }

    private let logger = Logger(subsystem: "com.codensk.bearnet", category: "https")
    private let id: UInt64
    private let client: CoreClient
    private let pin: String?
    private let queue: DispatchQueue
    private var session: URLSession?
    private var socket: URLSessionWebSocketTask?
    private var nextPing: DispatchTime?
    private var pongDeadline: DispatchTime?
    private(set) var sending = false
    private(set) var pingRTTNanoseconds: UInt64?

    init(id: UInt64, configuration: Configuration, client: CoreClient, queue: DispatchQueue) {
        self.id = id
        self.client = client
        self.pin = configuration.pin?.lowercased()
        self.queue = queue
        super.init()
        guard let request = configuration.request else {
            client.wireStatus(id, BEARNET_WIRE_BAD_UPGRADE)
            return
        }
        let settings = URLSessionConfiguration.ephemeral
        settings.httpCookieStorage = nil
        settings.httpShouldSetCookies = false
        settings.urlCache = nil
        settings.urlCredentialStorage = nil
        settings.connectionProxyDictionary = [:]
        settings.timeoutIntervalForRequest = 8
        settings.tlsMinimumSupportedProtocolVersion = .TLSv12
        let session = URLSession(configuration: settings, delegate: self, delegateQueue: nil)
        let socket = session.webSocketTask(with: request)
        socket.maximumMessageSize = Int(BEARNET_MAX_WIRE_SIZE)
        self.session = session
        self.socket = socket
        socket.resume()
    }

    func send(_ frame: Data) {
        guard let socket else { return }
        sending = true
        socket.send(.data(frame)) { [weak self] error in
            guard let self else { return }
            self.queue.async {
                self.sending = false
                if error != nil { self.fail(BEARNET_WIRE_DISCONNECTED) }
            }
        }
    }

    func tick() {
        guard let socket else { return }
        let now = DispatchTime.now()
        if let pongDeadline {
            if now >= pongDeadline { fail(BEARNET_WIRE_DISCONNECTED) }
            return
        }
        guard let nextPing, now >= nextPing else { return }
        pongDeadline = now + .seconds(5)
        socket.sendPing { [weak self] error in
            guard let self else { return }
            self.queue.async {
                guard self.socket != nil else { return }
                if error != nil {
                    self.fail(BEARNET_WIRE_DISCONNECTED)
                    return
                }
                self.pingRTTNanoseconds = DispatchTime.now().uptimeNanoseconds - now.uptimeNanoseconds
                self.pongDeadline = nil
                self.nextPing = .now() + .seconds(8)
            }
        }
    }

    func cancel() {
        socket?.cancel(with: .goingAway, reason: nil)
        socket = nil
        session?.invalidateAndCancel()
        session = nil
        nextPing = nil
    }

    func urlSession(_ session: URLSession, webSocketTask: URLSessionWebSocketTask, didOpenWithProtocol selected: String?) {
        queue.async {
            guard self.socket === webSocketTask else { return }
            guard selected == "bearnet.v1" else {
                self.fail(BEARNET_WIRE_BAD_UPGRADE)
                return
            }
            self.logger.info("Native HTTPS upgraded to WebSocket")
            self.nextPing = .now() + .seconds(8)
            self.client.wireStatus(self.id, BEARNET_WIRE_READY)
            self.receive(webSocketTask)
        }
    }

    func urlSession(_ session: URLSession, webSocketTask: URLSessionWebSocketTask,
                    didCloseWith closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?) {
        queue.async { self.fail(BEARNET_WIRE_DISCONNECTED) }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        let status: UInt32
        if let response = task.response as? HTTPURLResponse, response.statusCode != 101 {
            status = BEARNET_WIRE_BAD_UPGRADE
        } else if let error = error as? URLError, [URLError.secureConnectionFailed,
                  .serverCertificateUntrusted, .serverCertificateHasBadDate,
                  .serverCertificateHasUnknownRoot, .serverCertificateNotYetValid].contains(error.code) {
            status = BEARNET_WIRE_BAD_TLS
        } else {
            status = BEARNET_WIRE_DISCONNECTED
        }
        let code = (error as NSError?)?.code ?? 0
        let http = (task.response as? HTTPURLResponse)?.statusCode ?? 0
        queue.async {
            guard self.socket != nil else { return }
            self.logger.info("Native HTTPS ended: URLSession code \(code, privacy: .public), HTTP \(http, privacy: .public)")
            self.fail(status)
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        guard let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        let status = Self.trustFailure(trust, pin: pin)
        if let status {
            queue.async { self.fail(status) }
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }

    static func trustFailure(_ trust: SecTrust, pin: String?) -> UInt32? {
        guard let pin else {
            return SecTrustEvaluateWithError(trust, nil) ? nil : BEARNET_WIRE_BAD_TLS
        }
        // Pinning needs only the leaf. Avoid fetching issuer certificates while
        // the packet filter allows traffic exclusively to the VPN endpoint.
        guard SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
              let leaf = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first else {
            return BEARNET_WIRE_BAD_PIN
        }
        let fingerprint = SHA256.hash(data: SecCertificateCopyData(leaf) as Data)
            .map { String(format: "%02x", $0) }.joined()
        return fingerprint == pin ? nil : BEARNET_WIRE_BAD_PIN
    }

    private func receive(_ task: URLSessionWebSocketTask) {
        task.receive { [weak self] result in
            guard let self else { return }
            self.queue.async {
                guard self.socket === task else { return }
                switch result {
                case .success(.data(let frame)) where !frame.isEmpty:
                    self.client.receiveWireFrame(self.id, frame)
                    self.receive(task)
                case .success:
                    self.fail(BEARNET_WIRE_BAD_UPGRADE)
                case .failure:
                    self.fail(BEARNET_WIRE_DISCONNECTED)
                }
            }
        }
    }

    private func fail(_ status: UInt32) {
        guard socket != nil else { return }
        client.wireStatus(id, status)
        cancel()
    }
}
