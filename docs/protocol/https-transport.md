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

The successful response is HTTP 101 and selects `Sec-WebSocket-Protocol: bearnet.v1`. Invalid paths, credentials, methods, or upgrade requests are handled as ordinary requests to the configured decoy, without a VPN-specific error or public admin-panel route.

## Binary messages

Each complete WebSocket binary message contains exactly one complete BearNet wire message. Text messages are not BearNet messages.

- During initial connection establishment and every subsequent rekey or reconnect, binary messages carry unchanged ClientHello and ServerHello encodings, including the optional stateless cookie challenge and retry.
- Binary messages also carry unchanged BearNet DataFrame encodings under the established session lifecycle. During later Hello exchanges, DataFrames and authenticated Ping/Pong telemetry continue under any still-valid established session; generation promotion or session replacement follows the BearNet v1 lifecycle. Protected IP packets, keepalives, and authenticated control payloads retain their existing semantics, and Hello messages are never treated as application data.
- WebSocket ping/pong, TCP delivery, and arbitrary application data are not BearNet path acknowledgements or loss evidence. Only authenticated BearNet Pong messages matching outstanding probes produce path samples.

BearNet does not retransmit inner IP packets as reliable WebSocket messages. Transport shutdown is bounded and never waits indefinitely for a peer close response; it closes the bounded application channels and erases session keys through the existing session lifecycle.

## Performance limitations

WebSocket over TCP adds head-of-line blocking and can suffer TCP-over-TCP interactions when the tunnel carries TCP traffic. HTTPS throughput and latency must be measured independently. The 1 Gbit/s formal performance target remains UDP-specific and is not promised for HTTPS transport.
