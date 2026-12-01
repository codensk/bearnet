# BearNet HTTPS Transport and Decoy Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a real HTTPS/TCP BearNet transport with a configurable website decoy and safe automatic UDP/HTTPS failover.

**Architecture:** Caddy terminates TLS and serves the decoy; a Rust gateway accepts only authenticated binary WebSocket upgrades and reverse-proxies invalid requests to the decoy. The gateway relays binary messages through a bounded per-connection loopback UDP socket to the existing BearNet UDP data plane, which remains the sole Noise/session owner. Client-core carries the same Noise-authenticated BearNet session and IP frames over UDP or WebSocket, with no cleartext fallback.

**Tech Stack:** Rust, Tokio, Axum, tokio-tungstenite, rustls, Caddy, TLS 1.3, WebSocket binary frames, shell integration tests, curl.

**Spec:** `docs/superpowers/specs/2026-11-30-bearnet-design.md`
**Depends on:** `docs/superpowers/plans/2026-11-30-bearnet-01-protocol-udp.md`

## Global Constraints

- HTTPS uses TCP/443, TLS 1.3 and binary WebSocket messages carrying BearNet v1; open HTTP fallback is forbidden.
- WebSocket messages must preserve handshake, IP, rekey, keepalive and authenticated Ping/Pong telemetry semantics from the integrated protocol; no transport may treat arbitrary application data as ACK/loss evidence.
- Invalid path, credential, method or upgrade must behave as an ordinary request to the configured decoy, never as a VPN-specific error.
- The public admin panel is not placed on the decoy path.
- Do not forge third-party certificates, use domain fronting, or bypass a target site's restrictions.
- TCP-over-TCP limitations are documented; the 1 Gbit/s formal target remains UDP-specific.
- Authorization headers, profile tokens and private keys are redacted from all access and application logs.

## Review Focus

- An active probe using wrong credentials or a non-upgrade request should receive decoy-equivalent status, body and safe headers; pinned by Tasks 2 and 6.
- A decoy that redirects to its origin, fails TLS or disallows proxying should produce a preflight warning rather than a silently broken disguise; pinned by Task 4.
- Fragmented, oversized, text and prematurely closed WebSocket messages must not panic or allocate without bounds; pinned by Task 2.
- Invalid certificates and TLS downgrade must fail closed rather than retry over HTTP; pinned by Task 3.
- UDP loss, HTTPS stall and reconnect must not duplicate IP packets or temporarily mark two transports active; pinned by Task 5.

---

### Task 1: Unify client transports and add HTTPS credentials

**Files:**
- Create: `crates/client-core/src/transport.rs`, `crates/client-core/src/https.rs`
- Modify: `crates/client-core/src/config.rs`, `crates/client-core/src/lib.rs`, `crates/client-core/src/udp.rs`
- Create: `docs/protocol/https-transport.md`
- Test: `crates/client-core/tests/transport_config.rs`

**Interfaces:**
- Consumes: `UdpClient`, `ClientConfig`, `ClientMetrics` from Plan 01 Task 5.
- Produces: `TransportMode::{Auto,UdpOnly,HttpsOnly}`, `TransportKind::{Udp,Https}`.
- Produces: `HttpsConfig { endpoint: Url, websocket_path: String, credential: Zeroizing<String>, certificate_sha256: Option<[u8;32]> }`.
- Produces: async `Transport` trait with `connect`, `send_ip`, `recv_ip`, `metrics`, `close`; `UdpTransport` and later `HttpsTransport` implement it.

- [ ] **Step 1: Write failing configuration and trait tests**

Assert all three modes parse, path must begin with `/` and contain no query/fragment, credential is at least 32 random bytes when base64-decoded, pin is exactly 32 bytes, `https://` is mandatory, and `Debug`/error output redacts credential material. Debug always redacts `websocket_path` because any segment may be secret; tests include endpoint userinfo/path and standalone path markers.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p bearnet-client-core --test transport_config`
Expected: FAIL because HTTPS configuration and the transport trait are absent.

- [ ] **Step 3: Extract the UDP transport without changing its behavior**

Move common metrics and bounded channel handling behind `Transport`. Add HTTPS configuration and the protocol document defining path, `Sec-WebSocket-Protocol: bearnet.v1`, bearer credential, binary handshake messages and binary IP data messages. Unchanged ClientHello/ServerHello messages are valid not only at initial connect but also during every later rekey/reconnect, while DataFrames and authenticated telemetry continue to use the established session lifecycle.

- [ ] **Step 4: Run UDP regression and redaction tests**

Run: `cargo test -p bearnet-client-core -p bearnet-protocol`
Expected: PASS with no UDP behavior change and no secrets in formatted configuration.

- [ ] **Step 5: Commit**

```bash
git add crates/client-core docs/protocol/https-transport.md
git commit -m "refactor: abstract BearNet client transports"
```

### Task 2: Authenticated WebSocket gateway with bounded frames

**Files:**
- Create: `crates/gateway/Cargo.toml`, `crates/gateway/src/main.rs`, `crates/gateway/src/config.rs`, `crates/gateway/src/auth.rs`, `crates/gateway/src/websocket.rs`, `crates/gateway/src/decoy.rs`
- Modify: `docs/protocol/https-transport.md` to describe the bounded WebSocket↔loopback-UDP relay without changing the BearNet Noise/session owner.
- Test: `crates/gateway/tests/auth.rs`, `crates/gateway/tests/websocket.rs`, `crates/gateway/tests/fallback.rs`

**Interfaces:**
- Consumes: protocol handshake/session types from Plan 01 Tasks 3–4 and `HttpsConfig` semantics from Task 1.
- Produces: `GatewayConfig { listen: SocketAddr, websocket_path, credential_hashes, decoy_upstream: Url, tunnel_upstream: SocketAddr, max_frame_bytes: usize }`; `tunnel_upstream` is the existing BearNet UDP data plane, and no direct server identity/ProfileRegistry is required in the gateway.
- Produces: `CredentialVerifier::verify(&str) -> Option<ProfileId>` using random-token hashes and constant-time comparison.
- Produces: `run_gateway(config, shutdown: CancellationToken) -> Result<()>`.

- [ ] **Step 1: Write failing HTTP and WebSocket tests**

Test valid upgrade, unknown token, missing token, wrong path/method/subprotocol, malformed/short/non-base64/duplicate WebSocket key, text frame, fragmented legal binary handshake, oversized frame, truncated Noise message, slow reader, slow ordinary-decoy reader and abrupt disconnect. A standard-base64 key must decode to exactly 16 bytes before any permit/`101`; malformed keys use decoy fallback. Ordinary HTTP response/connection lifetime is bounded at 60 seconds including downstream writes, while successfully upgraded WebSockets are excluded from this deadline. Invalid non-upgrade requests must be proxied to a local fake decoy with no VPN-specific body or headers.

- [ ] **Step 2: Run gateway tests to verify failure**

Run: `cargo test -p bearnet-gateway`
Expected: FAIL because gateway routes and authentication are missing.

- [ ] **Step 3: Implement pre-upgrade authentication and bounded proxying**

Verify token and WebSocket requirements before returning `101`. For every invalid request, stream the decoy response while removing hop-by-hop headers and preserving safe status/content headers. Never reflect whether a profile exists. After a valid upgrade, relay unchanged binary messages through a dedicated bounded loopback UDP socket to `tunnel_upstream` and relay UDP responses back as binary WebSocket messages. Bound frame size, both relay queues, concurrent upgrades and per-IP attempts. Validate WebSocket key nonce before upgrade. Apply the 60-second ordinary-HTTP deadline without applying it after a successful WebSocket upgrade. The existing UDP server remains the only Noise/session owner.

- [ ] **Step 4: Run gateway and protocol tests**

Run: `cargo test -p bearnet-gateway -p bearnet-protocol && cargo clippy -p bearnet-gateway --all-targets -- -D warnings`
Expected: PASS, including malformed frame and fallback equivalence tests.

- [ ] **Step 5: Commit**

```bash
git add crates/gateway
git commit -m "feat: add BearNet authenticated WebSocket gateway"
```

### Task 3: HTTPS client transport with certificate pinning and Noise session

**Files:**
- Modify: `crates/client-core/src/https.rs`, `crates/client-core/src/transport.rs`, `crates/client-core/src/metrics.rs`
- Test: `crates/client-core/tests/https_client.rs`

**Interfaces:**
- Consumes: `HttpsConfig`, `Transport` from Task 1 and gateway behavior from Task 2.
- Produces: `HttpsTransport` implementing `Transport` with the same IP packet methods as `UdpTransport`.
- Produces: HTTPS-specific metrics `tls_handshake_rtt`, `websocket_reconnects`, `certificate_pin_failures`.

- [ ] **Step 1: Write failing TLS and WebSocket client tests**

Use a local TLS gateway to test valid CA, valid self-signed certificate with exact SHA-256 pin, wrong pin, expired/untrusted certificate, `http://` rejection, invalid bearer, fragmented response, ping/pong timeout and bounded backpressure. Add focused reconnect regressions for TCP reset/EOF during both TLS handshake and WebSocket upgrade: transient setup I/O uses bounded retry, while certificate/pin/hostname/authentication/protocol failures remain fatal and redacted. Assert IP output uses the same replay/session validation as UDP.

- [ ] **Step 2: Run HTTPS client tests to verify failure**

Run: `cargo test -p bearnet-client-core --test https_client`
Expected: FAIL because `HttpsTransport` is unimplemented.

- [ ] **Step 3: Implement rustls WebSocket transport and shared session driver**

Use system roots for normal domain profiles and explicit pin verification only for the no-domain mode. Reuse BearNet Noise handshake and secure frames inside TLS. Send WebSocket pings on idle, bound pong wait, and never retry with disabled certificate verification or downgraded HTTP. Internally classify transient socket I/O separately from fatal certificate/authentication/protocol errors without exposing secrets in public errors.

- [ ] **Step 4: Run both transport test suites**

Run: `cargo test -p bearnet-client-core -p bearnet-gateway`
Expected: PASS including wrong-pin, invalid-auth and timeout cases.

- [ ] **Step 5: Commit**

```bash
git add crates/client-core
git commit -m "feat: add BearNet HTTPS client transport"
```

### Task 4: Caddy TLS frontend and decoy suitability checks

**Files:**
- Create: `deploy/Caddyfile.template`, `deploy/caddy/decoy.snippet`, `deploy/caddy/admin.snippet`
- Create: `scripts/check-decoy.sh`, `scripts/check_decoy_resources.py`, `scripts/render-caddyfile.sh`, `tests/decoy/check-decoy.bats`, `tests/decoy/smoke.sh`
- Create: `docs/operations/decoy.md`
- Test: `tests/decoy/Caddyfile.test`

**Interfaces:**
- Consumes: gateway listener and path from Task 2.
- Produces: environment contract `BEARNET_DOMAIN`, `BEARNET_HTTPS_PORT`, `BEARNET_GATEWAY_ADDR`, `BEARNET_WEBSOCKET_PATH`, `BEARNET_DECOY_URL`, `BEARNET_ADMIN_PORT`.
- Produces: `check-decoy.sh <url>` exit codes `0` suitable, `10` DNS/TLS failure, `11` origin redirect, `12` unsafe/unsupported proxy response.

- [ ] **Step 1: Write failing decoy and template tests**

Cover valid local target, HTTPS certificate failure, DNS failure, redirect to origin, redirect to relative path, hop-by-hop headers, large/streaming body, WebSocket target response and target timeout. Test rendered config with both domain and self-signed IP modes. Add controlled-HOME `.curlrc` (`insecure`/`location`), backslash-origin redirects, unconditional 304, Referer markers on gateway/decoy upstream errors, non-loopback plaintext gateway and broken same-origin main-resource regressions. Assert the complete request-header map is absent from logs and curl `-q` is first.

- [ ] **Step 2: Run tests to verify failure**

Run: `bats tests/decoy/check-decoy.bats && caddy validate --config tests/decoy/Caddyfile.test`
Expected: Bats FAIL because scripts are absent; any invalid existing template must also fail explicitly.

- [ ] **Step 3: Implement Caddy rendering and preflight**

Configure automatic ACME with a domain and internal/self-signed TLS with IP mode. Reverse-proxy normal traffic to the decoy and only the exact valid gateway route to `bearnet-gateway`. Preserve necessary Host/SNI behavior, strip hop-by-hop headers, redact credentials and avoid caching VPN/admin responses. Remove the complete request-header map from application logs. Restrict plaintext gateway proxy to numeric loopback addresses. Invoke curl with `-q` first, reject backslash-origin redirects and unconditional 304, and check up to 10 unique same-origin script/link/image resources with bounded usable 2xx GET responses.

- [ ] **Step 4: Validate Caddy behavior in a local integration topology**

Run: `bats tests/decoy/check-decoy.bats && caddy validate --config tests/decoy/Caddyfile.test && tests/decoy/smoke.sh`
Expected: PASS; browser-like requests see the decoy and an invalid gateway request has equivalent public behavior.

- [ ] **Step 5: Commit**

```bash
git add deploy scripts tests/decoy docs/operations/decoy.md
git commit -m "feat: add TLS website decoy frontend"
```

### Task 5: Automatic transport selection and failover state machine

**Files:**
- Create: `crates/client-core/src/auto.rs`, `crates/client-core/src/client.rs`
- Modify: `crates/client-core/src/lib.rs`, `crates/client-core/src/metrics.rs`
- Test: `crates/client-core/tests/failover.rs`

**Interfaces:**
- Consumes: `Transport`, `UdpTransport`, `HttpsTransport`, `TransportMode` from Tasks 1–3.
- Produces: `BearNetClient::connect(ClientConfig) -> Result<Self>` and the same `send_ip`, `recv_ip`, `metrics`, `close` API for either transport.
- Produces: `ConnectionState::{Connecting,UdpActive,HttpsActive,Reconnecting,Blocked,Closed}` and `ClientEvent::StateChanged`.

- [ ] **Step 1: Write deterministic failing failover tests**

With fake transports, assert Auto tries UDP then HTTPS, UDP-only never uses HTTPS, HTTPS-only never uses UDP, failed HTTPS never becomes open Internet, recovery to UDP occurs only after handshake/path validation, and only one transport can emit IP packets at once. Add Backpressure/EmptyIpPacket preservation without close/failover, failed-send non-replay, fatal Noise authentication, fatal error propagation after initial connect, runtime fatal propagation across transport closure, and post-recovery UDP failure while the HTTPS fatal latch is set. Pause virtual time to test stalls without real sleeps.

- [ ] **Step 2: Run failover tests to verify failure**

Run: `cargo test -p bearnet-client-core --test failover`
Expected: FAIL because the unified client and state machine are missing.

- [ ] **Step 3: Implement single-active-transport state machine**

Drain and close the old transport before exposing the new one. Generate fresh session keys on each reconnect, bound retry backoff with jitter, and expose `Blocked` rather than an implicit direct route when no transport is usable. Do not treat Backpressure/caller input errors as transport death. Preserve redacted fatal Noise/TLS/pin/auth causes across retries and transport closure, apply the HTTPS fatal latch to every subsequent transition, and return later fatal errors rather than replacing them with generic Closed. `close_active` retrieves the retained terminal cause on every path, including candidate-led close; if HTTPS fatal exists, the candidate is dropped before UDP activation and the cause/latch are preserved. Add a deterministic simultaneous fatal+candidate-ready regression.

- [ ] **Step 4: Run all client transport tests and real UDP regression**

Run: `cargo test -p bearnet-client-core && sudo tests/e2e/udp-vpn.sh`
Expected: PASS; the original UDP tunnel remains functional.

- [ ] **Step 5: Commit**

```bash
git add crates/client-core
git commit -m "feat: add safe BearNet transport failover"
```

### Task 6: End-to-end HTTPS tunnel and active-probe verification

**Files:**
- Create: `tests/e2e/https-vpn.sh`, `tests/e2e/https-active-probe.sh`, `tests/e2e/lib/decoy-server.rs`
- Modify: `crates/cli/src/main.rs`, `docs/testing/linux-e2e.md`, `docs/testing/performance.md`

**Interfaces:**
- Consumes: `BearNetClient`, Caddy/gateway deployment and namespace harness from previous plans/tasks.
- Produces: `bearnet-cli connect --profile <path> --mode https-only` and `--mode auto`.

- [ ] **Step 1: Add failing end-to-end preflight and probe assertions**

Assert `https-only` and `auto` are required CLI modes, invalid credentials receive decoy-equivalent responses, random paths receive decoy responses, valid VPN upgrade is not logged with Authorization, and direct client traffic remains blocked when both transports are stopped. Probe missing and present-but-wrong `Upgrade` and `Connection` as four separate cases, each compared with a literal valid direct-decoy positive control.

- [ ] **Step 2: Run scripts to verify the new behavior is absent**

Run: `shellcheck tests/e2e/https-vpn.sh tests/e2e/https-active-probe.sh && sudo tests/e2e/https-vpn.sh`
Expected: syntax PASS; HTTPS scenario FAIL before CLI/deployment wiring.

- [ ] **Step 3: Wire CLI and complete isolated HTTPS topology**

Use the existing Linux namespaces, local CA only for tests, Caddy, decoy server, gateway and server. Restrict CA installation to the test namespace/process and remove all test artifacts via trap.

- [ ] **Step 4: Verify real traffic, probes and baseline throughput**

Run: `sudo tests/e2e/https-vpn.sh && sudo tests/e2e/https-active-probe.sh`
Expected: real IPv4/IPv6 HTTP traffic traverses HTTPS; all unauthenticated probes match decoy behavior; kill-switch assertions PASS.

Run: `source tests/e2e/.runtime/env && iperf3 -c "$BEARNET_TEST_ENDPOINT" -t 10` through HTTPS and record the separate baseline.
Expected: completed measurement with exact loss/RTT/throughput; no claim that HTTPS equals UDP.

- [ ] **Step 5: Commit**

```bash
git add crates/cli tests/e2e docs/testing
git commit -m "test: verify BearNet HTTPS tunnel and decoy"
```
