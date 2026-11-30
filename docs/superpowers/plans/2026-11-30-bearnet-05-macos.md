# BearNet macOS Client Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver a native macOS 14+ client with multiple imported profiles, UDP/HTTPS transports, latency checks, local exclusions and fail-closed VPN routing.

**Architecture:** SwiftUI/AppKit owns the user experience; a Packet Tunnel Provider System Extension carries IP traffic and a Packet Filter Provider guards against leaks when the tunnel is unavailable. Rust client-core handles protocol state through a narrow C FFI, while Apple URLSession/Network frameworks provide the native HTTPS transport.

**Tech Stack:** Swift 6, SwiftUI, AppKit, NetworkExtension, SystemExtensions, URLSessionWebSocketTask, Keychain Services, XPC, Rust static library/XCFramework, C FFI, XCTest, XCUITest, XcodeGen, universal2 macOS builds.

**Spec:** `docs/superpowers/specs/2026-11-30-bearnet-design.md`
**Depends on:** `docs/superpowers/plans/2026-11-30-bearnet-01-protocol-udp.md`, `docs/superpowers/plans/2026-11-30-bearnet-02-https.md`, `docs/superpowers/plans/2026-11-30-bearnet-03-control-panel.md`

## Global Constraints

- Minimum macOS 14; universal Apple Silicon + Intel builds; independent distribution requires System Extension, Developer ID and notarization.
- Development signing is validated first; no global Gatekeeper/SIP disable instructions and no fallback to a custom root-helper.
- Multiple `.bearnet` profiles, one active VPN connection, per-profile local exclusions; panel does not sync exclusions.
- Private keys and bearer credentials live only in Keychain/protected extension memory, never UserDefaults, source, logs or diagnostics.
- UDP uses Rust networking; HTTPS uses native Apple networking with TLS validation/pinning. No cleartext fallback.
- Unexpected disconnect blocks all non-excluded traffic, including tunnel crash/restart, network change and sleep/wake; explicit exclusions may continue directly.
- Russian UI, macOS-native controls and accessible keyboard/focus behavior.

## Review Focus

- Invalid or maliciously large profiles and FFI buffers must not crash app/extension or leak key material; pinned by Tasks 2–3.
- System Extension activation, denied user consent, duplicate activation and keychain denial must produce recoverable states rather than a UI that falsely claims connection; pinned by Tasks 1 and 3.
- Shared CDN IPs, DNS TTL expiry, IPv6 and applications using private DoH must not silently broaden or lose domain exceptions; pinned by Task 7.
- Wi-Fi change, sleep/wake, UDP timeout, HTTPS stall and forced tunnel termination must preserve blocking and avoid duplicate IP injection; pinned by Tasks 5 and 8.
- Intel/ARM slices and extension entitlements must be present in the actual shipped bundles, not only in source configuration; pinned by Task 9.

---

### Task 1: Development-signed System Extension activation gate

**Files:**
- Create: `apps/macos/project.yml`, `apps/macos/Config/Development.xcconfig`, `apps/macos/Config/Release.xcconfig`
- Create: `apps/macos/Sources/App/BearNetApp.swift`, `apps/macos/Sources/App/SystemExtensionActivator.swift`
- Create: `apps/macos/Sources/Tunnel/TunnelProvider.swift`, `apps/macos/Sources/Tunnel/Info.plist`, `apps/macos/Sources/Tunnel/Tunnel.entitlements`
- Create: `apps/macos/Sources/Guard/GuardProvider.swift`, `apps/macos/Sources/Guard/Info.plist`, `apps/macos/Sources/Guard/Guard.entitlements`
- Create: `apps/macos/Tests/AppTests/SystemExtensionActivatorTests.swift`, `apps/macos/Scripts/test-development-activation.sh`, `docs/development/macos-signing.md`

**Interfaces:**
- Produces: bundle IDs `com.codensk.bearnet`, `com.codensk.bearnet.tunnel`, `com.codensk.bearnet.guard` with configurable development team.
- Produces: `SystemExtensionActivator` wrapping activation/deactivation requests and `SystemExtensionState::{uninstalled,needsApproval,activating,active,failed}`.
- Produces: `TunnelProvider: NEPacketTunnelProvider` and `GuardProvider: NEFilterDataProvider` minimal activatable providers.

- [ ] **Step 1: Add activation-state tests and expected signing preflight failures**

Test activation success, user denial, duplicate request, cancellation, extension crash notification and missing development team. Add a script assertion that both provider entitlements request only required Network Extension capabilities and no root-helper entitlement exists.

- [ ] **Step 2: Build before implementation and capture the expected failure**

Run: `cd apps/macos && xcodegen generate && xcodebuild -scheme BearNet -configuration Debug -destination 'platform=macOS' build`
Expected: FAIL because application/providers and configured entitlements are incomplete.

- [ ] **Step 3: Implement minimal host app and both System Extensions**

Use `OSSystemExtensionRequest` for activation and clear Russian instructions for System Settings approval. Keep packet/filter behavior minimal in this task; the deliverable is a verified deployment shape, not a mock tunnel.

- [ ] **Step 4: Activate on the real Apple Silicon development Mac**

Run: `cd apps/macos && scripts/test-development-activation.sh`
Expected: both extensions activate with development signing and user approval, survive logout/reboot according to provider type, and appear in System Settings. If Apple rejects the signing/entitlement path, STOP and report the exact blocker; do not substitute root-helper or claim distributable support.

- [ ] **Step 5: Commit**

```bash
git add apps/macos docs/development/macos-signing.md
git commit -m "feat: add BearNet macOS system extensions"
```

### Task 2: Universal Rust XCFramework and memory-safe C FFI

**Files:**
- Create: `crates/client-core/src/ffi.rs`, `crates/client-core/src/ffi_types.rs`, `crates/client-core/include/bearnet_core.h`
- Create: `apps/macos/Scripts/build-rust.sh`, `apps/macos/Tests/CoreTests/FFITests.swift`, `apps/macos/Fixtures/test-profile.bearnet`
- Modify: `crates/client-core/Cargo.toml`, `apps/macos/project.yml`

**Interfaces:**
- Consumes: `BearNetClient`, `ClientEvent`, `ClientMetrics`, `ConnectionState` from Plan 02.
- Produces C API: `bearnet_client_new`, `bearnet_client_start`, `bearnet_client_write_ip`, `bearnet_client_read_event`, `bearnet_client_https_message`, `bearnet_client_network_changed`, `bearnet_client_free`, `bearnet_event_free`, `bearnet_error_free`.
- Produces: `BearnetEvent` tagged union for IP packet, state, metrics, native HTTPS start/stop/send and redacted diagnostic message; every pointer/length pair has explicit ownership in the header.

- [ ] **Step 1: Write failing Rust and Swift FFI tests**

Test null pointers, zero/oversized lengths, invalid UTF-8/profile JSON, double free prevention at API boundary, event ordering, callback during shutdown, and a 1,000,000-iteration create/start/stop/free smoke under ASan for Rust tests. Assert private-key canaries never appear in errors/events.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p bearnet-client-core --features ffi && cd apps/macos && xcodebuild test -scheme BearNetCoreTests -destination 'platform=macOS'`
Expected: FAIL because C exports and Swift bridge are absent.

- [ ] **Step 3: Implement bounded FFI and universal build script**

Use `catch_unwind` at every exported entry, explicit box ownership, bounded copies and thread-safe event queues. Build `aarch64-apple-darwin` and `x86_64-apple-darwin`, combine with `lipo`/XCFramework, and expose only the declared C header to Swift.

- [ ] **Step 4: Verify FFI tests and binary slices**

Run: `cargo test -p bearnet-client-core --features ffi && apps/macos/Scripts/build-rust.sh && lipo -info apps/macos/Artifacts/BearNetCore.xcframework/macos-arm64_x86_64/libbearnet_client_core.a`
Expected: PASS; output contains both `arm64` and `x86_64`; ASan reports no FFI memory errors.

- [ ] **Step 5: Commit**

```bash
git add crates/client-core apps/macos
git commit -m "feat: bridge BearNet core to macOS"
```

### Task 3: Strict profile import, Keychain storage and multi-profile model

**Files:**
- Create: `apps/macos/Sources/Shared/Profile.swift`, `apps/macos/Sources/Shared/ProfileParser.swift`, `apps/macos/Sources/Shared/ProfileStore.swift`, `apps/macos/Sources/Shared/KeychainProfileStore.swift`, `apps/macos/Sources/Shared/ProfileSummary.swift`
- Create: `apps/macos/Sources/App/ProfileImporter.swift`, `apps/macos/Tests/AppTests/ProfileParserTests.swift`, `apps/macos/Tests/AppTests/ProfileStoreTests.swift`, `apps/macos/Scripts/test-profile-access.sh`

**Interfaces:**
- Consumes: `.bearnet` v1 schema from Plan 03 Task 3.
- Produces: `ProfileSummary {id,name,serverName,expiresAt,quotaBytes,usedBytes,transportMode,exclusions}` without private key/credential.
- Produces: `ProfileStore` protocol with `list`, `importFile`, `duplicate`, `rename`, `delete`, `secretMaterial(for:)`; production implementation `KeychainProfileStore`.
- Produces: `ImportResult::{imported(ProfileSummary),duplicate,expired,invalid(String)}`.

- [ ] **Step 1: Write failing parser and Keychain tests**

Test valid profile, unknown fields, wrong version, huge file, invalid base64/key length, duplicate ID, expired profile, malformed endpoint/pin, rename/delete, keychain denied/unavailable, and app/extension access-group behavior. Assert secrets are absent from summaries, UserDefaults, filenames and errors.

- [ ] **Step 2: Run tests to verify failure**

Run: `cd apps/macos && xcodebuild test -scheme BearNetAppTests -destination 'platform=macOS' -only-testing:BearNetAppTests/ProfileParserTests -only-testing:BearNetAppTests/ProfileStoreTests`
Expected: FAIL because model/store are unimplemented.

- [ ] **Step 3: Implement strict Codable parsing and Keychain-backed separation**

Limit import file size, reject duplicates and unknown required fields, store nonsecret summaries separately, and place private key + HTTPS credential in a shared Keychain access group usable by app/extension. Delete overwrites require explicit confirmation; diagnostic export uses only summaries.

- [ ] **Step 4: Verify import and real extension access**

Run: `cd apps/macos && xcodebuild test -scheme BearNetAppTests -destination 'platform=macOS' && scripts/test-profile-access.sh`
Expected: PASS; imported secret is accessible to the activated tunnel extension but not written to app preferences or diagnostic output.

- [ ] **Step 5: Commit**

```bash
git add apps/macos
git commit -m "feat: add secure BearNet profile storage"
```

### Task 4: Real UDP packet tunnel and XPC connection control

**Files:**
- Create: `apps/macos/Sources/Tunnel/TunnelXPC.swift`, `apps/macos/Sources/Tunnel/PacketTunnelController.swift`, `apps/macos/Sources/Tunnel/PacketFlowBridge.swift`, `apps/macos/Sources/Shared/ConnectionState.swift`, `apps/macos/Sources/Shared/ClientMetrics.swift`
- Modify: `apps/macos/Sources/Tunnel/TunnelProvider.swift`
- Test: `apps/macos/Tests/TunnelTests/PacketTunnelControllerTests.swift`, `apps/macos/Tests/TunnelTests/XPCValidationTests.swift`
- Create: `apps/macos/Scripts/test-real-udp-vpn.sh`

**Interfaces:**
- Consumes: FFI from Task 2, `KeychainProfileStore` from Task 3 and Linux server from Plan 01.
- Produces: `BearNetTunnelXPC` with `start(profileID)`, `stop`, `status`, `metrics`, `exportDiagnostics`; no method accepts arbitrary shell/config paths.
- Produces: `ConnectionState` mapping exactly to Rust `ConnectionState` and `ClientMetrics` including handshake RTT.

- [ ] **Step 1: Write failing state and XPC validation tests**

Test start/stop idempotency, only one active profile, wrong/expired/revoked profile, malformed packets from `packetFlow`, duplicate injection, queue saturation, client identity validation and redacted logs. Assert `setTunnelNetworkSettings` completes before `.connected` is published.

- [ ] **Step 2: Run tunnel tests to verify failure**

Run: `cd apps/macos && xcodebuild test -scheme BearNetTunnelTests -destination 'platform=macOS'`
Expected: FAIL because packet tunnel controller and XPC are unimplemented.

- [ ] **Step 3: Implement bounded packet bridge and XPC**

Use `packetFlow.readPackets`/`writePackets`, bounded queues and Rust events. Apply tunnel IPs, MTU, full-tunnel routes and DNS before publishing connected state. XPC validates the host/extension code-signing requirement and sends only typed values.

- [ ] **Step 4: Verify real UDP VPN on the development Mac**

Run: `cd apps/macos && scripts/test-real-udp-vpn.sh --server <test-server>`
Expected: actual IP traffic uses the test BearNet server, handshake RTT appears, IPv4/IPv6/DNS leak tests match policy, and no direct fallback occurs when UDP stops.

- [ ] **Step 5: Commit**

```bash
git add apps/macos
git commit -m "feat: connect BearNet macOS UDP tunnel"
```

### Task 5: Native URLSession HTTPS adapter and automatic transport recovery

**Files:**
- Create: `apps/macos/Sources/Tunnel/NativeHTTPSTransport.swift`, `apps/macos/Sources/Tunnel/TLSPinEvaluator.swift`, `apps/macos/Sources/Tunnel/NetworkMonitor.swift`
- Modify: `apps/macos/Sources/Tunnel/PacketTunnelController.swift`
- Test: `apps/macos/Tests/TunnelTests/NativeHTTPSTransportTests.swift`, `apps/macos/Tests/TunnelTests/RecoveryTests.swift`
- Create: `apps/macos/Scripts/test-real-failover.sh`

**Interfaces:**
- Consumes: FFI native HTTPS start/stop/send events from Task 2 and HTTPS gateway from Plan 02.
- Produces: `NativeHTTPSTransport` wrapping an ephemeral `URLSessionWebSocketTask` with `onBinaryMessage`, `onClose`, `send`, `resume`, `cancel`.
- Produces: `TLSPinEvaluator` accepting normal system trust or exact no-domain SHA-256 pin; no “trust everything” callback.
- Produces: `NetworkMonitor` publishing path/sleep/wake changes to Rust `bearnet_client_network_changed`.

- [ ] **Step 1: Write failing native HTTPS and recovery tests**

Use local TLS fixtures for system trust, correct/wrong pin, invalid certificate, credential rejection, fragmented binary messages, pong timeout, Wi-Fi path change, sleep/wake and UDP-to-HTTPS-to-UDP transitions. Assert no URLSession cache/cookie persistence and no state reports connected before fresh BearNet authentication.

- [ ] **Step 2: Run tests to verify failure**

Run: `cd apps/macos && xcodebuild test -scheme BearNetTunnelTests -destination 'platform=macOS'`
Expected: FAIL because native HTTPS adapter and recovery are absent.

- [ ] **Step 3: Implement native transport and path notifications**

Create ephemeral URLSession configuration, set the BearNet subprotocol and Authorization only inside protected extension memory, handle trust with system defaults or exact pin, forward binary messages to FFI and close old tasks before activating replacements. Do not lower TLS requirements on retry.

- [ ] **Step 4: Verify both real transports and failover on macOS**

Run: `cd apps/macos && scripts/test-real-failover.sh --server <test-server>`
Expected: UDP, forced HTTPS and Auto all pass real traffic; blocking UDP moves to HTTPS; restoring UDP revalidates before switchback; no direct non-excluded leak is observed.

- [ ] **Step 5: Commit**

```bash
git add apps/macos
git commit -m "feat: add native BearNet HTTPS transport on macOS"
```

### Task 6: Multi-profile UI and meaningful latency probes

**Files:**
- Create: `apps/macos/Sources/App/ProfilesView.swift`, `apps/macos/Sources/App/ProfileDetailView.swift`, `apps/macos/Sources/App/ImportProfileView.swift`, `apps/macos/Sources/App/ConnectionViewModel.swift`, `apps/macos/Sources/App/LatencyProbe.swift`, `apps/macos/Sources/App/StatusView.swift`
- Test: `apps/macos/Tests/AppTests/ConnectionViewModelTests.swift`, `apps/macos/Tests/AppTests/LatencyProbeTests.swift`, `apps/macos/UITests/ProfilesUITests.swift`
- Create: `apps/macos/Scripts/test-ui.sh`, `apps/macos/Scripts/test-latency-probes.sh`

**Interfaces:**
- Consumes: `ProfileStore`, `BearNetTunnelXPC`, `ClientMetrics` from Tasks 3–5.
- Produces: `LatencyProbe::probe(ProfileSummary) async -> ProbeResult`, `ProbeResult {handshakeRTT,httpsRTT,icmpRTT,status,checkedAt}`.
- Produces: Russian UI actions import/connect/disconnect/duplicate/rename/delete/probe and per-profile transport selection.

- [ ] **Step 1: Write failing view-model and probe tests**

Cover many profiles, long Russian/server names, missing profile, expired/quota state, concurrent probe cancellation, ICMP unavailable but handshake successful, server reachable but profile rejected, and only one active connection. UI tests assert VoiceOver labels, keyboard actions and no private material in accessibility text.

- [ ] **Step 2: Run tests to verify failure**

Run: `cd apps/macos && xcodebuild test -scheme BearNetAppTests -destination 'platform=macOS' && scripts/test-ui.sh ProfilesUITests`
Expected: FAIL because views and probes are not implemented.

- [ ] **Step 3: Implement native SwiftUI list/detail and probe orchestration**

Show connection state, transport, handshake RTT, speed, bytes, expiry/quota and clear error reasons. Use actual tunnel handshake for the primary latency metric; HTTPS/ICMP are optional separate values and never substitute for VPN authentication success. Limit concurrent probes and cancel stale results.

- [ ] **Step 4: Run UI and real-server probe verification**

Run: `cd apps/macos && xcodebuild test -scheme BearNetAppTests -destination 'platform=macOS' && scripts/test-ui.sh && scripts/test-latency-probes.sh`
Expected: PASS; accessible profiles workflow works and displayed handshake RTT matches measured connection within test tolerance.

- [ ] **Step 5: Commit**

```bash
git add apps/macos
git commit -m "feat: add BearNet profile and latency UI"
```

### Task 7: Local IP/CIDR/domain exclusions with dynamic DNS mapping

**Files:**
- Create: `apps/macos/Sources/Shared/ExclusionRule.swift`, `apps/macos/Sources/Shared/DNSMappingStore.swift`, `apps/macos/Sources/Tunnel/ExclusionEngine.swift`, `apps/macos/Sources/Tunnel/DNSObserver.swift`, `apps/macos/Sources/App/ExclusionsEditor.swift`
- Test: `apps/macos/Tests/TunnelTests/ExclusionEngineTests.swift`, `apps/macos/Tests/TunnelTests/DNSMappingStoreTests.swift`, `apps/macos/UITests/ExclusionsUITests.swift`
- Create: `apps/macos/Scripts/test-exclusions.sh`

**Interfaces:**
- Consumes: per-profile summaries/store and PacketTunnel settings from Tasks 3–4.
- Produces: `IPAddress::{ipv4(UInt32),ipv6([UInt8;16])}` and `ExclusionRule::{ip(IPAddress),cidr(IPPrefix),domain(String)}` with strict canonical parser.
- Produces: `ExclusionEngine::{updateRules,rebuildRoutes,observeDNSAnswer,expireMappings,isExcluded}` and `DNSMapping {domain,addresses,expiresAt}`.
- Produces: per-profile local persistence of rules without private keys or panel synchronization.

- [ ] **Step 1: Write failing routing and DNS tests**

Test IPv4/IPv6/CIDR boundaries, invalid domains, trailing-dot/IDNA normalization, duplicate rules, TTL `0`/expiry/overflow, changed DNS answer, shared CDN address, excluded route removal, default DNS-through-VPN and private-DoH unclassified behavior. Assert no TLS interception or blanket exclusion of `0.0.0.0/0` is accepted as a valid domain shortcut.

- [ ] **Step 2: Run exclusion tests to verify failure**

Run: `cd apps/macos && xcodebuild test -scheme BearNetTunnelTests -destination 'platform=macOS' -only-testing:BearNetTunnelTests/ExclusionEngineTests -only-testing:BearNetTunnelTests/DNSMappingStoreTests`
Expected: FAIL because exclusion engine is absent.

- [ ] **Step 3: Implement route reconciliation and bounded DNS mappings**

Observe only DNS visible to the tunnel, store bounded mappings per profile, expire by TTL, atomically rebuild excluded routes and show CDN/DoH limitations in the editor. Domain rules remain best-effort when an app hides DNS; IP/CIDR is offered as the reliable alternative.

- [ ] **Step 4: Verify real routing and DNS/IPv6 leak tests**

Run: `cd apps/macos && scripts/test-exclusions.sh --server <test-server> && scripts/test-ui.sh ExclusionsUITests`
Expected: IP/CIDR always follow rules, system-DNS domains follow current mappings, other traffic uses VPN, and no IPv6 route bypasses policy.

- [ ] **Step 5: Commit**

```bash
git add apps/macos
git commit -m "feat: add BearNet macOS exclusions"
```

### Task 8: Packet Filter kill switch for reconnect, crash and reboot transitions

**Files:**
- Create: `apps/macos/Sources/Guard/GuardRuleEngine.swift`, `apps/macos/Sources/Guard/GuardStateStore.swift`, `apps/macos/Sources/Guard/FlowClassifier.swift`, `apps/macos/Sources/Shared/GuardState.swift`
- Modify: `apps/macos/Sources/Guard/GuardProvider.swift`, `apps/macos/Sources/Tunnel/PacketTunnelController.swift`
- Test: `apps/macos/Tests/GuardTests/GuardRuleEngineTests.swift`, `apps/macos/Tests/GuardTests/FlowClassifierTests.swift`
- Create: `apps/macos/Scripts/test-kill-switch.sh`

**Interfaces:**
- Consumes: connection states, current server endpoint and `ExclusionEngine` from Tasks 4–7.
- Produces: `GuardState::{disabled,arming,protected,active}` and `GuardRuleEngine::verdict(for:FlowDescription) -> NEFilterNewFlowVerdict`.
- Produces: shared atomic rule snapshot containing VPN process identity, server endpoint, exclusions and tunnel generation; no browsing history.

- [ ] **Step 1: Write failing default-deny flow tests**

Cover blocked non-excluded flow while disconnected, allowed exclusion, allowed outer BearNet endpoint, denied spoofed client process, IPv4/IPv6 parity, active tunnel transition, stale generation, tunnel `SIGKILL`, guard restart and intentional user disconnect. Assert rules arm before tunnel teardown and relax only after authenticated tunnel routes are active.

- [ ] **Step 2: Run guard tests to verify failure**

Run: `cd apps/macos && xcodebuild test -scheme BearNetGuardTests -destination 'platform=macOS'`
Expected: FAIL because filter rule engine is unimplemented.

- [ ] **Step 3: Implement fail-closed Packet Filter Provider**

On unexpected transition, block new non-excluded flows except the authenticated outer VPN connection. Persist only minimal guard state needed across provider restart; make intentional user disable a separate confirmed operation. Keep filter disabled only when the user has deliberately disconnected BearNet.

- [ ] **Step 4: Verify actual leak scenarios on macOS**

Run: `cd apps/macos && scripts/test-kill-switch.sh --server <test-server>`
Expected: during server kill, tunnel `SIGKILL`, network switch and sleep/wake, packet capture shows no non-excluded direct traffic; exclusions continue; explicit disconnect removes blocking as requested.

- [ ] **Step 5: Commit**

```bash
git add apps/macos
git commit -m "feat: add fail-closed BearNet macOS guard"
```

### Task 9: Diagnostics, universal release verification and installation documentation

**Files:**
- Create: `apps/macos/Sources/App/DiagnosticsExporter.swift`, `apps/macos/Sources/App/SettingsView.swift`, `apps/macos/Scripts/package.sh`, `apps/macos/Scripts/verify-bundle.sh`
- Create: `docs/install/macos.md`, `docs/development/macos-release.md`, `tests/macos/release-checks.sh`
- Test: `apps/macos/Tests/AppTests/DiagnosticsExporterTests.swift`

**Interfaces:**
- Consumes: all previous tasks and signed release pipeline from Plan 04.
- Produces: `DiagnosticsExporter::export(includeExclusions: Bool) -> URL` with preview and redaction.
- Produces: versioned universal DMG for development now and Developer ID/notarized release later; installation docs distinguish these states explicitly.

- [ ] **Step 1: Write failing diagnostics and bundle assertions**

Test private key, bearer, TOTP, password, profile raw JSON, source IP and optional exclusion canaries are absent from export; filenames are safe; user can preview before export. Bundle script must fail if either architecture slice, provider entitlement, embedded XCFramework or version metadata is missing.

- [ ] **Step 2: Run diagnostics and packaging checks to verify failure**

Run: `cd apps/macos && xcodebuild test -scheme BearNetAppTests -destination 'platform=macOS' -only-testing:BearNetAppTests/DiagnosticsExporterTests && Scripts/verify-bundle.sh`
Expected: FAIL because exporter/package verification is incomplete.

- [ ] **Step 3: Implement redacted diagnostics and reproducible packaging**

Export only summaries, state transitions and redacted logs. Build universal app/providers, verify embedded entitlements and architectures, and create installation instructions without global Gatekeeper/SIP changes. Add Developer ID/notarization commands as a separate later release path, not a claim about development builds.

- [ ] **Step 4: Run full macOS and workspace verification**

Run: `cd apps/macos && Scripts/package.sh && Scripts/verify-bundle.sh && xcodebuild test -scheme BearNet -destination 'platform=macOS'`
Expected: PASS on Apple Silicon; DMG contains both architectures and both providers.

Run: `tests/macos/release-checks.sh && cargo nextest run --workspace`
Expected: PASS for available checks; report real Intel System Extension/Guard testing as `UNVERIFIED` until run on physical Intel hardware.

- [ ] **Step 5: Commit**

```bash
git add apps/macos docs/install/macos.md docs/development/macos-release.md tests/macos
git commit -m "test: verify BearNet macOS client package"
```
