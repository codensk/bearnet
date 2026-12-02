# BearNet HTTPS transport v1

## Scope

The HTTPS transport carries the existing BearNet v1 protocol in binary WebSocket messages over TLS 1.3 and TCP/443. WebSocket is only the outer delivery mechanism: it does not replace the BearNet Noise IK handshake, authenticated session, replay protection, rekey, keepalive, or path telemetry defined in [bearnet-v1.md](bearnet-v1.md). Open HTTP and unauthenticated fallback are forbidden.

## Endpoint and configuration

The endpoint must use the `https` scheme. The configured WebSocket path begins with `/` and contains no query or fragment. The bearer credential is standard base64 and decodes to at least 32 random bytes. An optional certificate pin is the hex-encoded 32-byte SHA-256 digest of the DER-encoded server certificate; it is local configuration, not additional wire data.

Authorization headers, bearer credentials, profile tokens, and private keys must be redacted from configuration formatting, errors, access logs, and application logs.

## WebSocket upgrade

The client requests the configured path with an ordinary WebSocket opening handshake, including:

```http
GET <websocket_path> HTTP/1.1
Host: <endpoint host>
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: <fresh WebSocket nonce>
Sec-WebSocket-Version: 13
Sec-WebSocket-Protocol: bearnet.v1
Authorization: Bearer <credential>
```

The successful response is HTTP 101 and selects `Sec-WebSocket-Protocol: bearnet.v1`. The `Sec-WebSocket-Key` value must be standard base64 and decode to exactly 16 bytes; empty, short, non-base64, and duplicate values are invalid. Invalid paths, credentials, methods, or upgrade requests are handled as ordinary requests to the configured decoy, without a VPN-specific error or public admin-panel route.

## Binary messages

Each complete WebSocket binary message contains exactly one complete BearNet wire message. Text messages are not BearNet messages.

- During initial connection establishment and every subsequent rekey or reconnect, binary messages carry unchanged ClientHello and ServerHello encodings, including the optional stateless cookie challenge and retry.
- Binary messages also carry unchanged BearNet DataFrame encodings under the established session lifecycle. During later Hello exchanges, DataFrames and authenticated Ping/Pong telemetry continue under any still-valid established session; generation promotion or session replacement follows the BearNet v1 lifecycle. Protected IP packets, keepalives, and authenticated control payloads retain their existing semantics, and Hello messages are never treated as application data.
- WebSocket ping/pong, TCP delivery, and arbitrary application data are not BearNet path acknowledgements or loss evidence. Only authenticated BearNet Pong messages matching outstanding probes produce path samples.

## Gateway relay and ownership

The HTTPS gateway authenticates the bearer credential and validates the complete WebSocket upgrade before returning `101`. It does not terminate Noise, interpret Hello messages or DataFrames, own profile keys, activate sessions, or process path telemetry. The existing BearNet UDP server remains the sole owner of server identity, registered profiles, cookies, pending-only activation, rekey, authenticated telemetry, and session-key erasure.

Long-lived server and gateway instances use production runtime reloaders for the atomically replaced public snapshot. The control plane transactionally commits its desired snapshot and revision to a durable SQLite outbox before publication and reconciles the file from committed state after failures or restart. Each reloader validates the complete snapshot and applies only a revision newer than its last applied revision. The server atomically replaces `PublicConfig` and removes changed/revoked sessions; the gateway atomically swaps its credential verifier. Read/validation failures retain the last valid configuration and later polls can recover. Snapshots contain no private profile keys or raw bearer tokens. Reloading occurs outside packet processing and adds no SQLite or control HTTP call to the packet path.

Each authenticated WebSocket connection receives a dedicated UDP socket bound to an ephemeral loopback address and connected to the configured `tunnel_upstream`. Complete binary WebSocket messages become unchanged UDP datagrams to that upstream; UDP datagrams from it become unchanged binary WebSocket messages. The gateway therefore preserves fragmented legal handshakes after WebSocket reassembly and passes truncated Noise messages to the UDP owner without synthesizing a protocol response. Text messages are closed rather than relayed. The gateway does not translate WebSocket delivery, ping/pong, arbitrary binary data, disconnects, or queue drops into BearNet acknowledgements or loss evidence.

The maximum complete WebSocket frame and message size is at most 65,551 bytes. Both the WebSocket-to-UDP and UDP-to-WebSocket channels have fixed capacities; a full queue drops the message rather than growing memory or retransmitting an inner IP packet. Global HTTP connections, authenticated WebSocket connections, concurrent upgrade occupancy, and per-source-IP upgrade attempts are bounded. Header reads, proxy operations, socket writes, and shutdown have finite deadlines. Ordinary HTTP response/connection lifetime, including downstream decoy-body writes, is bounded at 60 seconds. This deadline ends when a WebSocket successfully upgrades; the relay retains its own bounded cancellation and I/O lifecycle. Cancellation closes the relay channels and dedicated UDP socket without waiting indefinitely for a peer close response.

Invalid credentials, paths, methods, subprotocols, and upgrades use the same configured decoy route as ordinary requests. The proxy preserves the request target and safe response status/content headers while removing connection-nominated and other hop-by-hop headers. Bearer authorization is not forwarded to the decoy. Redirects are returned to the client rather than followed by the gateway. A decoy transport failure produces only a generic empty gateway error, never a VPN authentication or profile-existence response.

BearNet does not retransmit inner IP packets as reliable WebSocket messages. Transport shutdown is bounded and never waits indefinitely for a peer close response; it closes the bounded application channels and erases session keys through the existing session lifecycle.

During reconnect, transient TCP connect/read/write/reset/EOF failures and connection timeouts use the existing bounded exponential retry. TLS certificate, pin, hostname, or protocol failures, every non-transient BearNet setup `ClientError::Protocol` failure (including `Handshake`, `InvalidField`, `InvalidCookie`, and a repeated cookie challenge), and WebSocket authentication or upgrade-protocol failures are fatal and do not retry. The redacted fatal variant survives initial setup, later retry, and asynchronous runtime transport closure rather than becoming generic `Closed`. Backpressure and caller-input errors do not close a healthy transport or cause failover, and failed application packets are never replayed on a replacement transport. Once an HTTPS fatal occurs in Auto, every later transition excludes HTTPS, including failure of a subsequently recovered UDP path; only authenticated UDP recovery remains. Candidate-led active close retrieves the active transport's retained fatal before activation. When candidate completion and an HTTPS fatal are both ready, the candidate is closed without emitting IP, the redacted HTTPS cause is returned, and the latch remains set for later UDP-only recovery. HTTPS-only closes after a runtime fatal. Internal error classification preserves these distinctions without exposing credentials, bearer tokens, private keys, or secret-bearing peer responses in public errors.

## Performance limitations

WebSocket over TCP adds head-of-line blocking and can suffer TCP-over-TCP interactions when the tunnel carries TCP traffic. HTTPS throughput and latency must be measured independently. The 1 Gbit/s formal performance target remains UDP-specific and is not promised for HTTPS transport.
