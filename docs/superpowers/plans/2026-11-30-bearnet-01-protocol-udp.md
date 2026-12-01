# BearNet Protocol and UDP Server Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a specified, tested BearNet v1 UDP protocol and a real Linux-to-Linux IP tunnel without a control panel.

**Architecture:** A shared Rust protocol crate owns wire formats, Noise IK state, replay protection and rekeying. Linux server and client-core use the same state machines but independent Tokio drivers; a CLI client supplies integration traffic before the macOS client exists.

**Tech Stack:** Rust stable, Tokio, Snow Noise, X25519, ChaCha20-Poly1305, BLAKE2s, serde, thiserror, tracing, Linux TUN, cargo-nextest, iperf3.

**Spec:** `docs/superpowers/specs/2026-11-30-bearnet-design.md`

## Global Constraints

- No self-written cryptographic primitives and no ASCII protocol magic on UDP.
- Use `Noise_IK_25519_ChaChaPoly_BLAKE2s`, `PROTOCOL_VERSION = 1`, random 64-bit session IDs and 64-bit counters.
- Unauthenticated UDP replies must not exceed request size; random invalid packets receive no application response.
- IP payload packets are not retransmitted by BearNet; congestion control, pacing, keepalive and rekey are explicit state-machine responsibilities.
- Server hot path performs no SQLite, DNS or HTTP calls.
- Target later verification: 100 active profiles, 1 Gbit/s aggregate for 15 minutes on at least 4 modern cores, 8 GB RAM and a 2.5 Gbit/s network.
- Secrets never appear in logs, panic messages, tests using production data, or committed files.

## Review Focus

- Truncated, oversized and trailing wire input must return bounded parse errors without allocation based on untrusted length; pinned by Task 1 codec tests.
- Duplicate, delayed and far-future counters must neither be accepted nor poison the replay window; pinned by Task 2 tests.
- Handshake flooding from spoofed addresses must create no unbounded server state and no amplification; pinned by Task 3 tests.
- Rekey, keepalive and network migration must not temporarily accept the old key indefinitely or move a session on an unauthenticated packet; pinned by Tasks 4–5 tests.
- Malformed inner IP packets and queue saturation must drop with metrics rather than panic or grow memory indefinitely; pinned by Task 6–7 tests.

---

### Task 1: Workspace, protocol specification and bounded wire codec

**Files:**
- Create: `Cargo.toml`, `rust-toolchain.toml`, `.gitignore`, `.github/workflows/ci.yml`
- Create: `docs/protocol/bearnet-v1.md`
- Create: `crates/protocol/Cargo.toml`
- Create: `crates/protocol/src/lib.rs`, `crates/protocol/src/error.rs`, `crates/protocol/src/ids.rs`, `crates/protocol/src/codec.rs`
- Test: `crates/protocol/tests/codec.rs`, `crates/protocol/tests/vectors/client-hello.json`, `crates/protocol/tests/vectors/server-hello.json`

**Interfaces:**
- Produces: `PROTOCOL_VERSION: u8 = 1`, `CIPHER_SUITE: u8 = 1`, `SessionId(pub u64)`, `ProfileId(pub Uuid)`, `Error::{Truncated, Oversized, UnknownVersion, InvalidField}`.
- Produces: `ClientHello::decode(&[u8]) -> Result<ClientHello>`, `ClientHello::encode(&self, &mut Vec<u8>) -> Result<()>`, and equivalent `ServerHello` methods.
- Consumes: no previous tasks.

- [ ] **Step 1: Write failing codec and golden-vector tests**

```rust
#[test] fn rejects_truncated_hello_without_panicking() {
    for cut in 0..VALID_CLIENT_HELLO.len() {
        assert!(matches!(ClientHello::decode(&VALID_CLIENT_HELLO[..cut]), Err(Error::Truncated)));
    }
}
#[test] fn rejects_oversized_declared_field_before_allocating() { /* declared len 65_535, input cap 1_480 */ }
#[test] fn client_hello_matches_independent_golden_vector() { /* exact byte equality */ }
```

Also test unknown version, unsupported suite, trailing bytes, zero-length Noise message and maximum legal input.

- [ ] **Step 2: Run tests and confirm the missing implementation fails**

Run: `cargo test -p bearnet-protocol --test codec`
Expected: FAIL because protocol types and codec functions do not exist.

- [ ] **Step 3: Specify and implement the versioned binary codec**

Document exact field order, endianness, maximum handshake size `1480` bytes, Noise payload limits, cookie field, client nonce, and rejection of trailing bytes in `docs/protocol/bearnet-v1.md`. Implement only bounded manual encoding/decoding; do not allocate from a declared length before checking remaining input and the global cap.

Create the Rust workspace and CI in the same task: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo nextest run` must be wired for all later tasks.

- [ ] **Step 4: Run codec and workspace checks**

Run: `cargo test -p bearnet-protocol && cargo fmt --check && cargo clippy --all-targets -- -D warnings`
Expected: PASS, including exact golden bytes and all malformed-input tests.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml rust-toolchain.toml .gitignore .github docs/protocol crates/protocol
git commit -m "feat: specify BearNet v1 wire protocol"
```

### Task 2: Data frames and replay protection

**Files:**
- Create: `crates/protocol/src/frame.rs`, `crates/protocol/src/replay.rs`
- Modify: `crates/protocol/src/lib.rs`, `docs/protocol/bearnet-v1.md`
- Test: `crates/protocol/tests/frame.rs`, `crates/protocol/tests/replay.rs`

**Interfaces:**
- Consumes: `SessionId`, codec `Error` from Task 1.
- Produces: `DataFrame { session_id: SessionId, counter: u64, ciphertext: Vec<u8> }`, `DataFrame::{encode,decode}`.
- Produces: `ReplayWindow::new(window_size: NonZeroU32) -> Self`, `ReplayWindow::check(&self, u64) -> Result<(), ReplayError>` for non-mutating pre-authentication rejection, `ReplayWindow::check_and_mark(&mut self, u64) -> Result<(), ReplayError>` for use only after successful authentication, and `ReplayError::{Duplicate,TooOld,CounterExhausted}`.

- [ ] **Step 1: Write failing replay and frame tests**

```rust
#[test] fn sliding_window_accepts_reordered_recent_packets() {
    let mut w = ReplayWindow::new(NonZeroU32::new(2048).unwrap());
    w.check_and_mark(100).unwrap();
    w.check_and_mark(99).unwrap();
    assert_eq!(w.check_and_mark(99), Err(ReplayError::Duplicate));
}
#[test] fn counter_zero_and_exhaustion_follow_the_spec() { /* exact boundary assertions */ }
#[test] fn non_mutating_check_cannot_poison_the_window() { /* far-future check leaves valid counters acceptable */ }
#[test] fn data_frame_rejects_ciphertext_over_65_535_and_truncation() { /* exact errors */ }
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p bearnet-protocol --test replay --test frame`
Expected: FAIL because `ReplayWindow` and `DataFrame` are missing.

- [ ] **Step 3: Implement fixed-header data frames and bitmap replay window**

Use an 8-byte session ID, 8-byte big-endian counter and bounded ciphertext. Document counter start and exhaustion behavior. Implement a constant-size sliding bitmap that advances only on a valid new maximum. `check` may reject known duplicates before AEAD but must never mutate state; `check_and_mark` advances/marks only after successful authentication so unauthenticated counters cannot poison the window.

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test -p bearnet-protocol && cargo clippy -p bearnet-protocol --all-targets -- -D warnings`
Expected: PASS with no warnings.

- [ ] **Step 5: Commit**

```bash
git add crates/protocol
git commit -m "feat: add BearNet data framing and replay protection"
```

### Task 3: Noise IK handshake and stateless anti-amplification cookies

**Files:**
- Create: `crates/protocol/src/noise.rs`, `crates/protocol/src/cookie.rs`, `crates/protocol/src/rate_limit.rs`
- Modify: `docs/protocol/bearnet-v1.md`
- Test: `crates/protocol/tests/handshake.rs`, `crates/protocol/tests/cookie.rs`, `crates/protocol/tests/rate_limit.rs`

**Interfaces:**
- Produces: `IdentityKeyPair`, `PublicKey`, `ClientHandshake`, `ServerHandshake`, `HandshakeOutput { session_id, send_key, receive_key, profile_id, client_public_key, registry_generation, activation }`. Client key and registry generation are local authenticated metadata, not new wire fields. `HandshakeStep::CachedResponse` returns only the exact cached final response for a duplicate accepted request within 15 seconds and creates no output.
- Produces: `HandshakeActivation::{ClientReady,ServerPendingTransportProof}`; server output is pending and must not be installed as active before Task 4's first authenticated data frame.
- Produces: `ClientHandshake::start(server_public: PublicKey, client: IdentityKeyPair) -> Result<(Self, Vec<u8>)>`.
- Produces: `ServerHandshake::accept_from(source: SocketAddr, message: &[u8], registry: &dyn ProfileRegistry, cookie: Option<Cookie>) -> Result<HandshakeStep>`.
- Produces: `HandshakeRateLimiter` with global challenge throttling, an independent global Noise-attempt gate and bounded per-source Noise-attempt throttling; unverified sources never allocate per-source entries. Source-table eviction is stale-only and must never reset an active source's allowance.
- Produces: `CookieIssuer::{issue,verify,rotate,rotate_if_due}` with fallible 15-second rotation, 30-second cookie lifetime, current/previous-only retention and source-address binding; `ProfileRegistry::{server_identity,profile_by_public_key,registry_generation}`.

- [ ] **Step 1: Write failing mutual-authentication and cookie tests**

Test successful handshake with two distinct registered profiles, unknown client key, wrong server key, replayed client hello, modified ciphertext, expired cookie, changed source IP/port, and cookie-free acceptance only while server load policy permits. Assert every unauthenticated response length is `<=` request length and server handshake state has a fixed cap. Replay the oldest request after replay-cache capacity eviction and TTL expiry with real Noise/AEAD and prove captured old data cannot activate or replace current state. Within 15 seconds an exact duplicate accepted request returns only the cached final response; at expiry its nonce remains replay-rejected while a fresh handshake proceeds. Test both cookie policies, global challenge overload, global Noise-attempt overload and per-source Noise-attempt overload with deterministic time; spoofed unverified sources must not create per-source entries. A source limited, evicted through churn and reinserted must not receive a fresh allowance prematurely.

- [ ] **Step 2: Run handshake tests to verify failure**

Run: `cargo test -p bearnet-protocol --test handshake --test cookie`
Expected: FAIL because handshake types are not implemented.

- [ ] **Step 3: Implement Noise IK and cookie policy with Snow**

Keep all primitive operations in Snow and maintained crypto crates. Bind cookies to a rotating server secret, source IP/port, client nonce and short expiry. Store no per-source state for cookie verification. Implement bounded global challenge and global/per-source Noise-attempt rate limiting before responses and Noise operations; allocate per-source limiter entries only after cookie verification or explicit cookieless policy. Evict only stale source windows, reject new sources when all entries are active, and ensure table churn cannot reset allowances or bypass the independent global Noise gate. Mark every server handshake output `ServerPendingTransportProof`; replay-cache eviction/TTL must never itself activate or replace a session. Add handshake messages, activation semantics and test vectors to the protocol spec; log only profile UUID after authentication, never keys or Noise payloads.

- [ ] **Step 4: Run all protocol tests**

Run: `cargo test -p bearnet-protocol`
Expected: PASS, including invalid-key, replay, spoofing and state-cap cases.

- [ ] **Step 5: Commit**

```bash
git add crates/protocol docs/protocol/bearnet-v1.md
git commit -m "feat: add authenticated BearNet handshake"
```

### Task 4: Secure session state, rekey and congestion controller

**Files:**
- Create: `crates/protocol/src/session.rs`, `crates/protocol/src/pacing.rs`, `crates/protocol/src/padding.rs`, `crates/protocol/src/telemetry.rs`
- Test: `crates/protocol/tests/session.rs`, `crates/protocol/tests/pacing.rs`, `crates/protocol/tests/telemetry.rs`

**Interfaces:**
- Consumes: `HandshakeOutput`, `DataFrame`, `ReplayWindow` from Tasks 2–3.
- Produces: `Session::{seal_ip,open_data,rekey_due,rotate,next_keepalive,next_path_ping,seal_pong,expire_path_telemetry}` and `SessionEvent::{IpPacket,Rekey,Keepalive,Ping,PathSample,TelemetryIgnored,Closed}`. Public `seal_ip` rejects empty application IP; authenticated empty control payloads return inbound `SessionEvent::Keepalive`, never `IpPacket`. Versioned 19-byte Ping/Pong payloads carry sequence and nonce inside existing AEAD.
- Produces: `PathTelemetry` with at most 64 outstanding probes, 32 bounded outcomes, one-second cadence and two-second timeout. Only authenticated matching Pongs produce `PathSample`; reordering is not loss, timeout is bounded loss evidence, and cancelled unsent probes have no outcome.
- Produces: `PaddingPolicy::{Disabled,Randomized{max_padding:u16}}`; encrypted padding is added and removed inside `seal_ip`/`open_data`, defaults to `Disabled`, and never changes the inner IP packet.
- Produces: `CongestionController::{on_sent,on_ack_sample,on_loss,next_send_time}`, `PathSample { rtt: Duration, loss: f64, now: Instant }`.

- [ ] **Step 1: Write failing session-transition tests**

Cover seal/open in both directions, wrong session ID, wrong key, duplicate counter, counter exhaustion, time/byte rekey thresholds, bounded old-key grace, keepalive idle timeout, zeroization on close, and zeroization of dropped `HandshakeOutput`. A server handshake in `ServerPendingTransportProof` must remain inactive through invalid/replayed data and become active only after the first valid AEAD data frame; an old replayed ClientHello must not displace that active session. Padding tests cover disabled/default behavior, randomized round-trip, exact overhead cap, truncated padding and authentication failure when padding is modified. Telemetry tests cover valid samples in both directions, forged/replayed/wrong-nonce Pongs, reorder/timeout, bounded loss, and unsent-probe cancellation. Pacing tests use a deterministic virtual clock and assert rate reduction on sustained loss/RTT growth and bounded recovery without exceeding configured burst. A drained-bucket backward-timestamp regression proves older ACK/loss/send inputs cannot move the refill baseline backward or mint credit.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p bearnet-protocol --test session --test pacing`
Expected: FAIL because session and pacing types are missing.

- [ ] **Step 3: Implement the session and document exact thresholds**

Use separate directional keys and counters. Do not insert a pending server handshake into the active session table; only the first successfully authenticated data frame may promote `ServerPendingTransportProof` to active. In `open_data`, use non-mutating `ReplayWindow::check` only as a pre-AEAD rejection hint and call `check_and_mark` only after successful authentication. Encode optional padding inside the AEAD-protected payload with an explicit bounded length, authenticate it and strip it before returning the inner IP packet. Choose and record exact rekey, old-key grace, idle timeout, padding limits and initial congestion parameters in `bearnet-v1.md`; expose them in a `SessionLimits` test configuration rather than scattered constants. Do not retransmit inner IP packets. Keepalive uses a private empty-control sealing path distinct from public IP input and is consumed as `SessionEvent::Keepalive` on receipt. Congestion refill and deadlines are monotonic: backward samples are ignored and `last_refill` never moves backward.

- [ ] **Step 4: Run deterministic tests and miri-compatible pure-state checks**

Run: `cargo test -p bearnet-protocol && cargo clippy -p bearnet-protocol --all-targets -- -D warnings`
Expected: PASS with no timing-dependent sleeps.

- [ ] **Step 5: Commit**

```bash
git add crates/protocol docs/protocol/bearnet-v1.md
git commit -m "feat: add BearNet secure session state"
```

### Task 5: Async UDP client-core with migration and transport metrics

**Files:**
- Create: `crates/client-core/Cargo.toml`, `crates/client-core/src/lib.rs`, `crates/client-core/src/config.rs`, `crates/client-core/src/udp.rs`, `crates/client-core/src/metrics.rs`
- Test: `crates/client-core/tests/udp_client.rs`

**Interfaces:**
- Consumes: all public protocol state from Tasks 1–4.
- Produces: `ClientConfig { profile, server_addr, mode: TransportMode::UdpOnly, limits }`.
- Produces: `UdpClient::connect(config) -> Result<UdpClient>`, `send_ip(&mut self, &[u8]) -> Result<()>`, `recv_ip(&mut self) -> Result<Vec<u8>>`, `metrics(&self) -> ClientMetrics`, `close(self)`.
- Produces: `ClientMetrics { rtt, handshake_rtt, bytes_in, bytes_out, packets_lost, reconnects, transport }`; authenticated Ping/Pong samples update RTT and congestion. The application-reply heuristic remains metric-only and never drives congestion; `packets_lost` is exact local send/ingress-drop accounting, never counter-gap/ACK inference.

- [ ] **Step 1: Write failing Tokio client tests against an in-process server**

Assert handshake RTT is measured, malformed UDP does not reach IP output, idle keepalive works with paused time, a valid authenticated migration updates the path, an unauthenticated migration does not, and queue saturation returns a bounded backpressure error. Add close-during-handshake and data-during-rekey tests: shutdown remains responsive and valid old-session IP is still delivered while a fresh handshake proceeds. Lost responses retry with bounded 250 ms–5 second exponential backoff without killing the old session, using the same request inside the 15-second cache window and a fresh Noise handshake after it. Authenticated Ping/Pong drives production adaptation in both directions; forged and arbitrary-data feedback cannot. Prove local ingress overflow never calls network `on_loss`, one send yields at most one heuristic RTT sample, and reordered/rekey counters create no fictitious loss.

- [ ] **Step 2: Run client-core tests to verify failure**

Run: `cargo test -p bearnet-client-core`
Expected: FAIL because `UdpClient` is not implemented.

- [ ] **Step 3: Implement bounded Tokio UDP channels and metrics**

Use a single socket owner task, bounded IP ingress/egress channels, atomic/counter-based metrics and explicit shutdown. Implement rekey/reconnect as a cancellable owner state that continues polling shutdown and old-session data instead of nesting a blocking socket receive loop. Timeout/send-loss retries preserve the original handshake and old session with bounded backoff; config/auth failure remains fatal. Do not create an unbounded task or channel per packet. Reconnect creates fresh session keys before routes can be considered active by later clients. Respond to authenticated Pings, emit bounded telemetry, consume only matching Pong samples, and cancel unsent probes without loss. Never call network `on_loss` for local overflow and do not infer network loss from counter gaps.

- [ ] **Step 4: Run client and protocol regression tests**

Run: `cargo test -p bearnet-client-core -p bearnet-protocol`
Expected: PASS including migration and backpressure.

- [ ] **Step 5: Commit**

```bash
git add crates/client-core
git commit -m "feat: add asynchronous BearNet UDP client"
```

### Task 6: Linux UDP server, static profiles and TUN forwarding

**Files:**
- Create: `crates/server/Cargo.toml`, `crates/server/src/main.rs`, `crates/server/src/config.rs`, `crates/server/src/udp.rs`, `crates/server/src/session_table.rs`, `crates/server/src/tun.rs`, `crates/server/src/forwarder.rs`, `crates/server/src/metrics.rs`
- Test: `crates/server/tests/session_table.rs`, `crates/server/tests/forwarder.rs`

**Interfaces:**
- Consumes: `UdpClient` peer behavior and protocol interfaces from Tasks 1–5.
- Produces: `ServerConfig::load(Path) -> Result<ServerConfig>` for versioned static TOML containing server identity and public profile keys only. `shard_count` is limited to `1..=64`, `queue_capacity` to `1..=4096`, and out-of-range values return `ConfigError` before allocation. Profiles without assigned tunnel IPs must not forward inner IP packets.
- Produces: `run(config: ServerConfig, shutdown: CancellationToken) -> Result<()>`; every public run entry point validates config before TUN/UDP/worker allocation. Handshake installation revalidates authenticated client key and registry generation under the control lock before install/response.
- Produces: `IpDevice` abstraction with async `read_packet`/`write_packet`, allowing `MockIpDevice` tests and Linux `TunDevice` production implementation.

- [ ] **Step 1: Write failing forwarding and shard tests**

Test IPv4/IPv6 packet validation, malformed inner packet drop with counter, two sessions making concurrent progress on independent shard workers without a global packet lock, revoked-profile removal, bounded queues under a slow TUN reader, and graceful cancellation. Add key-only and cross-profile source-spoofing rejection, out-of-range `shard_count`/`queue_capacity` rejection before allocation, blocked-writer/handshake cancellation, unrelated-shard progress during a blocked writer, and continued receive/dispatch while a handshake-response writer is blocked. No test may require production private keys.

- [ ] **Step 2: Run server tests to verify failure**

Run: `cargo test -p bearnet-server`
Expected: FAIL because server modules are missing.

- [ ] **Step 3: Implement Tokio server and minimal-privilege TUN setup**

Use bounded dedicated UDP/handshake, shard-affine, TUN, scheduler and handshake-response workers on the multithreaded Tokio runtime; race shutdown against every potentially blocking path so one writer cannot stall unrelated shards or cancellation. UDP ingress never awaits socket writes: cookie/final/cached handshake responses use a bounded response writer and failed admission is counted/dropped without stalling receive or dispatch. Rotate cookie secrets every 15 seconds with controlled errors, expire first-pending sessions at 15 seconds, and answer/consume authenticated Ping/Pong in both directions. Use `SO_REUSEPORT` and batched UDP I/O only behind runtime capability checks. Start with one correct TUN implementation, then enable multi-queue after the integration test passes. Apply revocations by immutable, generation-checked configuration snapshots; put metrics in shard-local counters with periodic aggregation. Reject forwarding from profiles without assigned tunnel IPs instead of accepting arbitrary source addresses.

- [ ] **Step 4: Run unit and unsafe-code checks**

Run: `cargo test -p bearnet-server -p bearnet-client-core && cargo clippy -p bearnet-server --all-targets -- -D warnings`
Expected: PASS; all required `unsafe` has a localized safety justification.

- [ ] **Step 5: Commit**

```bash
git add crates/server
git commit -m "feat: add Linux BearNet UDP server"
```

### Task 7: CLI client and real Linux network-namespace tunnel test

**Files:**
- Create: `crates/cli/Cargo.toml`, `crates/cli/src/main.rs`
- Create: `tests/e2e/udp-vpn.sh`, `tests/e2e/lib/netns.sh`, `tests/e2e/lib/capture.sh`, `tests/e2e/lib/capture_tests.sh`, `docs/testing/linux-e2e.md`
- Test: `crates/cli/tests/config.rs`

**Interfaces:**
- Consumes: `UdpClient` and `ServerConfig` from Tasks 5–6.
- Produces: `bearnet-cli connect --profile <path> --tun <name>` and `bearnet-server run --config <path>` with nonzero exit and redacted diagnostics on failure. Backpressure retention, inbound reception, TUN writes and Ctrl-C remain selectable. A bounded 64-packet inbound queue preserves FIFO while a TUN write is blocked and continues reception until capacity is reached; process stopping uses a bounded 2-second TERM deadline followed by KILL without skipping namespace/secret cleanup.

- [ ] **Step 1: Add failing CLI parsing and namespace preflight tests**

Test missing/unreadable profile, invalid endpoint, invalid MTU, missing root/capabilities, occupied TUN name and IPv6-disabled host. Assert error output contains no private-key text. Add shell negative controls for cleartext detection, failed `ip route show`, capture startup/readiness/read errors, direct-leak positive control, non-writable TUN/backpressure cancellation, reception of a second inbound packet while the TUN write remains blocked, bounded TERM→KILL cleanup, and proof that private material is outside the HTTP document root.

- [ ] **Step 2: Run preflight tests to verify failure**

Run: `cargo test -p bearnet-cli && shellcheck tests/e2e/udp-vpn.sh tests/e2e/lib/netns.sh`
Expected: cargo tests FAIL; shell syntax must already pass ShellCheck.

- [ ] **Step 3: Implement CLI and isolated namespace topology**

Create server/client namespaces, TUN interfaces, NAT and a third namespace representing an Internet endpoint. Route only test traffic, clean every namespace via trap, and never alter the host default route in the test harness. Serve HTTP from a dedicated directory containing only `index.html`; keep all private DER/config/profile material in a separate mode-0700 work directory. Stop processes with a bounded 2-second TERM deadline followed by KILL while always continuing namespace/file cleanup. Write `BEARNET_TEST_ENDPOINT` to the git-ignored `tests/e2e/.runtime/env` for the subsequent iperf3 command.

- [ ] **Step 4: Verify real IP traffic and leak behavior**

Run: `sudo tests/e2e/udp-vpn.sh`
Expected: IPv4 and IPv6 ping plus TCP HTTP requests traverse the tunnel. Captures wait for readiness, verify tcpdump health/drop diagnostics, correlate bidirectional datagram growth with marked IPv4/IPv6 HTTP exchanges, validate BearNet frame shapes and pass a cleartext negative control. The direct baseline first proves the exact leak filter sees direct client packets; killing the server then produces no direct test-client route and zero matching direct packets. Failed `ip`/capture commands never count as absence or success.

Run: `source tests/e2e/.runtime/env && iperf3 -c "$BEARNET_TEST_ENDPOINT" -t 10` through the harness.
Expected: successful bidirectional TCP transfer with a recorded baseline, not yet a production performance claim.

- [ ] **Step 5: Commit**

```bash
git add crates/cli tests/e2e docs/testing/linux-e2e.md
git commit -m "test: verify real BearNet UDP IP tunnel"
```

### Task 8: UDP baseline observability and reproducible load harness

**Files:**
- Create: `crates/load/Cargo.toml`, `crates/load/src/main.rs`, `tests/load/udp-100.toml`, `tests/load/run-udp.sh`, `docs/testing/performance.md`
- Modify: `crates/server/src/metrics.rs`, `crates/client-core/src/metrics.rs`
- Investigate/modify only with measured evidence: `crates/cli/src/lib.rs`, `crates/cli/tests/config.rs`

**Interfaces:**
- Consumes: running CLI/server from Task 7 and metrics from Task 5–6.
- Produces: `bearnet-load --config tests/load/udp-100.toml` generating up to 100 isolated test profiles with public-key-only server registry.
- Produces: versioned schema-3 JSON benchmark report containing host, kernel, CPU, RAM, NIC, MTU, cipher, streams, offered/target bits per second, receiver-side throughput, loss, loaded RTT, per-host memory and per-profile interval/cumulative receiver progress plus loaded connectivity. Unmeasured values use `null` plus explicit measurement status, never fabricated zero.
- Produces: `offered_bits_per_second` and `streams` in TOML driving actual iperf3 execution. Formal PASS requires exactly 900 complete one-second samples, every one of 100 profiles showing receiver progress and loaded connectivity in at least 90% of intervals with no inactivity/connectivity gap longer than 3 seconds, and at least 1 Gbit/s receiver-side aggregate; mismatches or missing measurements produce FAIL/UNVERIFIED. Every tunnel PID is monitored each second during load. Isolated packet loss is not inactivity; zero-progress profiles and gaps >3 seconds are hard failures.
- Produces: `aggregate.py --expected-profiles <TOML count>` requiring exact client/listener/loaded-ping ID sets `0..expected-1`, rejecting missing/duplicate/unexpected artifacts and zero/stale activity instead of inferring activity from files or startup session counts. Distributed listener JSON and server-memory JSONL are securely retrieved with BatchMode and StrictHostKeyChecking or explicitly verified regular non-symlink pre-copied artifacts.

- [ ] **Step 1: Write failing report-schema and cleanup tests**

Assert required fields, no private keys in JSON, stable units (bytes and bits explicitly named), deterministic fail-closed cleanup after interruption, and refusal when the host link is below 2.5 Gbit/s for the formal 1 Gbit/s target test. Add regressions for CLI/TOML duration-stream-offered mismatch, receiver-vs-sender accounting under loss, `null` unmeasured values, live pacing-rate changes, early distributed interruption, cleanup failure producing nonzero result, loaded RTT and per-host memory scope. Add separate-filesystem listener and server-memory transfer tests, missing/duplicate/unexpected-profile-artifact negatives, isolated-loss tolerance, any inactivity or loaded-connectivity gap over 3 seconds rejected, 99 productive plus one zero-progress rejection, stale evidence rejection, and second-PID exit rejection. Formal PASS must be impossible with short samples, inactive profiles, stale evidence or insufficient receiver throughput. Reproduce Task 7's forward/reverse throughput asymmetry and add a focused failing regression for the confirmed mechanism before changing any performance-sensitive code; do not guess at a root cause.

- [ ] **Step 2: Run harness tests to verify failure**

Run: `cargo test -p bearnet-load && shellcheck tests/load/run-udp.sh`
Expected: FAIL because report generation and preflight are absent.

- [ ] **Step 3: Implement the reproducible load harness**

Reuse Task 7 namespaces for functional load; support a distributed mode with real hosts for the formal benchmark. Drive duration, streams, offered load and expected profile count from the validated TOML, securely retrieve every listener JSON to a defined client-accessible path before aggregation, require the exact expected profile ID set, use receiver-side interval/end totals, sample RTT under load and memory per relevant host against one-second deadlines without hiding overruns, and preserve raw results separately from the human summary. Bound reports to the configured duration so trailing partial intervals cannot create extra samples while missing in-window evidence remains fatal. Require each profile's receiver progress and loaded connectivity in at least 90% of intervals with no inactivity or loaded-connectivity gap longer than 3 seconds; isolated loss is not inactivity, but zero-progress profiles and gaps over 3 seconds are hard failures. Install role-aware traps before any failure-capable step and propagate cleanup failures to a nonzero result. Refresh pacing-rate metrics from live session state or test actual send deadlines. Document the measured forward/reverse asymmetry mechanism and, only if the regression proves it, make the smallest evidence-backed optimization while preserving bounded backpressure and cancellation.

- [ ] **Step 4: Run smoke load and full regression**

Run: `sudo tests/load/run-udp.sh --clients 100 --duration 15s --smoke`
Expected: 100 profiles establish sessions, report is valid JSON, no process/namespace remains afterward. A deliberately mismatched/short/low-receiver formal fixture must return FAIL or UNVERIFIED without printing PASS, proving the acceptance gate before any real-host claim. Re-run the live forward/reverse baseline after the measured fix and record both results with the confirmed root cause; this remains a functional baseline, not the formal 1 Gbit/s claim.

Run: `cargo nextest run --workspace && cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/load crates/server/src/metrics.rs crates/client-core/src/metrics.rs tests/load docs/testing/performance.md
git commit -m "test: add reproducible BearNet UDP benchmark"
```
