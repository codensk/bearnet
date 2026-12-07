# BearNet Hardening, Verification and Beta Release Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Prove BearNet's behavior under malformed input, active probing, target load and long-running network churn, then publish a clearly labeled beta through the requested private/public repositories.

**Architecture:** Protocol fuzzing and property tests protect parsers/state machines; isolated active-probe and network-chaos harnesses test deployment behavior. Reproducible real-host benchmarks and soak tests generate evidence for release notes, while CI/SBOM/secret scans protect the private source and public binary channel.

**Tech Stack:** cargo-fuzz, libFuzzer, cargo-nextest, Miri where supported, cargo-audit, CycloneDX, npm audit, ShellCheck, Bats, iperf3, Linux network namespaces/netem, curl, Caddy, GitHub CLI/Actions, QEMU.

**Spec:** `docs/superpowers/specs/2026-11-30-bearnet-design.md`
**Depends on:** all BearNet implementation plans 01–05.

## Evidence for 6 December 2026

- Seven local fuzz targets completed 60 seconds each with AddressSanitizer. The Rust integration suite includes replay-window and authenticated rekey properties.
- RustSec findings in Snow, Curve25519 and bundled SQLite were addressed by dependency updates. Source and artifact checks, dependency SBOMs and entitlement checks are available from `scripts/security`.
- An isolated Linux ARM64 UDP smoke run completed with 100 profiles.
- The development macOS build 20 contains separate arm64 and x86_64 slices and passes the artifact content scan. Developer ID signing, notarization and a live Intel run remain open.
- See the [verification report](../../security/verification-report.md) for commands, results and release blockers.

## Acceptance scope for 7 December 2026

- Defer reference UDP/HTTPS benchmarks and other scenarios that require a new reference test stand. Keep the reference targets for future verification.
- Run a one-hour soak on the existing isolated Linux environment. Record the scenarios exercised and any checks that still require a separate stand or release artifacts.
- The reported Yandex Internetometer result with the VPN is approximately 80 Mbit/s. The cause remains unverified.
- The local 100-profile UDP run completed an hour of traffic. Automated report acceptance stays `UNVERIFIED` because one receiver's final interval exceeded the allowed sampling window. A separate UDP E2E verified recovery after link interruption and server restart. See the [soak results](../../testing/soak.md).

## Global Constraints

- No production/stable release before independent protocol and implementation audit; public artifacts before that are labeled beta/unaudited.
- Formal UDP target is 100 active profiles and at least 1 Gbit/s aggregate for 15 minutes on at least 4 modern cores, 8 GB RAM and a 2.5 Gbit/s network.
- HTTPS performance is reported separately; no undetectability or absolute anonymity claims.
- Missing real reference hardware or physical Intel Mac yields `UNVERIFIED`, never a claimed pass; shrinking the support matrix requires user approval.
- Private source goes only to `codensk/bearnet`; public channel contains only the allowlisted installer/binaries/signatures/checksums/public key.
- No secret, private profile, destination history or production credential in tests, artifacts, logs or release notes.

## Review Focus

- Mutated handshake, WebSocket and profile inputs may take disproportionate CPU/memory even without crashing; fuzz tasks enforce runtime/allocation bounds as well as no panic.
- Loss, jitter, reordering and MTU black holes can make a fast idle tunnel unusable under real TCP; load tasks measure these cases rather than only clean LAN throughput.
- Release artifacts and diagnostics can accidentally contain keys even when source is clean; Tasks 2 and 6 scan actual shipped files and generated reports.
- A beta update can reject old profiles or lose quotas after migration; Tasks 4 and 6 verify compatibility across the previous release.
- A green CI matrix can conceal untested ARM/Intel/real-TSPU conditions; Tasks 3–7 preserve explicit evidence and limitations.

---

### Task 1: Protocol, gateway and profile fuzzing with resource limits

**Files:**
- Create: `fuzz/Cargo.toml`, `fuzz/fuzz_targets/client_hello.rs`, `fuzz/fuzz_targets/server_hello.rs`, `fuzz/fuzz_targets/data_frame.rs`, `fuzz/fuzz_targets/noise_handshake.rs`, `fuzz/fuzz_targets/websocket_message.rs`, `fuzz/fuzz_targets/profile_file.rs`, `fuzz/fuzz_targets/session_state.rs`
- Create: `fuzz/seeds/*`, `tests/property/session_machine.rs`, `scripts/test-fuzz.sh`
- Modify: `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: all public decoders/state machines from Plans 01–03.
- Produces: repeatable crash/minimization artifacts under `fuzz/artifacts/` (gitignored) and CI corpus regression tests for every fixed issue.

- [ ] **Step 1: Add failing resource-bound and state-property tests**

Use a deterministic state-model to assert no duplicate counter is accepted, no unauthenticated session emits IP packets, keys rotate before counter exhaustion, and queues/state counts never exceed configured limits. Add oversized/nested/truncated profile and WebSocket seeds.

- [ ] **Step 2: Run property tests before wiring fuzz targets**

Run: `cargo test --test session_machine`
Expected: FAIL wherever state transitions or bounds are not yet enforced; capture each failure with a minimized sequence before fixing.

- [ ] **Step 3: Implement fuzz targets and correct discovered defects**

Keep each target bounded by input size and execution operations. Treat panics, excessive allocation, unexpected response amplification and invalid state acceptance as defects. Add every discovered reproducer to normal tests before applying its fix.

- [x] **Step 4: Run time-bounded fuzzing and full regression**

Run: `scripts/test-fuzz.sh --time-per-target 60 && cargo nextest run --workspace`
Expected: all targets complete without crash/hang/OOM; all regression tests PASS. Record corpus and command versions without claiming that fuzzing proves security.

Local verification used `cargo test --workspace --all-features --locked` in the Linux ARM64 container for the full regression. The CI job uses nextest.

- [ ] **Step 5: Commit**

```bash
git add fuzz tests/property scripts/test-fuzz.sh .github/workflows/ci.yml crates
git commit -m "test: fuzz BearNet protocol and parsers"
```

### Task 2: Dependency, secret, entitlement and artifact security checks

**Files:**
- Create: `deny.toml`, `sbom/README.md`, `scripts/security/sbom.sh`, `scripts/security/secret-scan.sh`, `scripts/security/artifact-scan.sh`, `scripts/security/macos-entitlements.sh`
- Create: `.github/workflows/security.yml`, `docs/security/threat-model.md`, `docs/security/release-checklist.md`
- Test: `tests/security/fixtures/fake-secret-profile.bearnet`, `tests/security/artifact_scan.bats`

**Interfaces:**
- Consumes: complete source, public-release allowlist from Plan 04 and macOS packaging from Plan 05.
- Produces: versioned SBOMs for Rust, web and macOS artifacts; repeatable `security:*` CI jobs and documented exception process.

- [ ] **Step 1: Add failing canary and entitlement tests**

Place only synthetic canaries in test fixtures and verify scans detect private keys, bearer tokens, TOTP secrets, source IPs in diagnostics, unexpected public source files, missing hardened runtime and excessive entitlements. A canary must never resemble a real credential value.

- [ ] **Step 2: Run security scripts to verify detection path**

Run: `bats tests/security/artifact_scan.bats && scripts/security/secret-scan.sh`
Expected: fixture detection works; uncaught canary or incomplete script causes FAIL and is fixed before proceeding.

- [ ] **Step 3: Implement dependency/SBOM and shipped-artifact gates**

Run `cargo audit`, `npm audit`, license/advisory policy, secret scanning and exact public-file allowlist. Inspect the built DMG, app extensions and entitlements rather than only project files. Document reviewed advisories with expiry; do not hide vulnerabilities by broad ignore rules.

- [ ] **Step 4: Run all security gates on real build outputs**

Run: `scripts/security/sbom.sh && scripts/security/artifact-scan.sh && scripts/security/macos-entitlements.sh && npm --prefix web audit --audit-level=high && cargo audit`
Expected: PASS with no unreviewed high/critical advisory and no canary/real secret in artifacts; every exception is explicit and time-bounded.

- [ ] **Step 5: Commit**

```bash
git add deny.toml sbom scripts/security tests/security .github/workflows/security.yml docs/security
git commit -m "test: add BearNet release security gates"
```

### Task 3: Active-probe suite and reference UDP/HTTPS benchmarks

**Files:**
- Create: `tests/probe/active_https.sh`, `tests/probe/udp_invalid.sh`, `tests/probe/report.py`, `tests/load/reference-topology.md`, `tests/load/run-reference.sh`, `tests/load/mtu-matrix.sh`
- Modify: `tests/load/run-udp.sh`, `docs/testing/performance.md`
- Test: `tests/probe/fixtures/*`, `tests/load/report_schema.rs`

**Interfaces:**
- Consumes: deployed decoy/gateway/server and load generator from Plans 01–04.
- Produces: `run-reference.sh --clients 100 --duration 900 --transport udp` and `--transport https`; JSON evidence with full host/network/test parameters.
- Produces: active-probe comparison of status/body/safe headers for browser, curl, wrong path, wrong token, invalid upgrade and random UDP.

- [ ] **Step 1: Add failing benchmark preflight and probe-equivalence tests**

Refuse formal target mode below 2.5 Gbit/s reference link, with fewer than 100 active profiles, inaccurate clock, missing host metadata or stale build hash. Probe tests fail on VPN-specific error text, Authorization logs, response amplification or decoy redirect not documented by preflight.

- [ ] **Step 2: Run preflight against an intentionally invalid stand**

Run: `tests/load/run-reference.sh --clients 100 --duration 900 --transport udp --dry-run`
Expected: FAIL with the exact missing reference condition; no `PASS` report is generated.

- [ ] **Step 3: Implement reproducible reference and MTU/loss matrix**

Measure UDP clean baseline first, then documented loss/jitter/reorder/MTU cases. Run HTTPS separately and capture CPU/RAM/queues/retransmissions/RTT. Probe the public endpoint before and after load to detect fallback behavior changes.

- [ ] **Step 4: Execute real-host target and active probes**

Run: `tests/load/run-reference.sh --clients 100 --duration 900 --transport udp && tests/probe/active_https.sh && tests/probe/udp_invalid.sh`
Expected: on qualifying hardware, UDP aggregate is at least 1 Gbit/s for 15 minutes, all 100 profiles remain functional, memory is bounded, and unauthenticated probes do not expose VPN behavior. If hardware is absent, record `UNVERIFIED` and do not claim completion.

Run: `tests/load/run-reference.sh --clients 100 --duration 900 --transport https && tests/load/mtu-matrix.sh`
Expected: separate evidence is published with exact results and no UDP-equivalence claim.

- [ ] **Step 5: Commit harness and sanitized results**

```bash
git add tests/probe tests/load docs/testing/performance.md
git commit -m "test: measure BearNet reference performance"
```

### Task 4: One-hour soak, churn, restart and compatibility

**Files:**
- Create: `tests/soak/run-soak.sh`, `tests/soak/churn.sh`, `tests/soak/check-invariants.sh`, `tests/soak/config.example.toml`, `docs/testing/soak.md`
- Modify: `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: reference topology and previous release artifacts.
- Produces: hourly invariant report for sessions, memory, CPU, file descriptors, queue lengths, quota totals, reconnects, DNS/IPv6 leaks and errors.

- [ ] **Step 1: Add failing soak invariant checks**

Use a short fixture to prove detection of memory/fd growth beyond declared budgets, dropped quota counters, persistent session without refresh, stale revoked profile, source IP in history, duplicate IP allocation and direct traffic during transition.

- [x] **Step 2: Validate the detector and run a short baseline**

Run `python3 tests/soak/check-invariants.py --self-test` for injected violations and run the 15-second UDP smoke with 100 profiles to verify the isolated environment.

- [ ] **Step 3: Implement network/service churn and previous-version compatibility**

Cycle Wi-Fi-like client paths, UDP blockage, Caddy/gateway/server/control restarts, host sleep where supported, certificate renewal simulation and profile revocation. Perform a rolling upgrade from previous beta while preserving server identity, users and quotas, then rollback.

- [ ] **Step 4: Execute one-hour soak and regression**

Run the commands in [the soak guide](../../testing/soak.md) and run the Linux regression suite.
Expected: no crash, unbounded resource growth, leaked direct traffic, quota reset or stale authorization; sanitized hourly evidence is stored. A missing real stand is `UNVERIFIED`, not a pass.

- [ ] **Step 5: Commit harness and sanitized report**

```bash
git add tests/soak docs/testing/soak.md .github/workflows/ci.yml
git commit -m "test: soak BearNet under network churn"
```

### Task 5: User/operator documentation and limitation review

**Files:**
- Create: `README.md`, `docs/protocol/README.md`, `docs/security/limitations.md`, `docs/guide/admin.md`, `docs/guide/macos-user.md`, `docs/operations/troubleshooting.md`
- Modify: `docs/install/linux.md`, `docs/install/macos.md`, `docs/operations/backup-restore.md`
- Test: `tests/docs/check-links.sh`, `tests/docs/check-examples.sh`

**Interfaces:**
- Consumes: actual commands, screens and verified results from all previous tasks.

- [ ] **Step 1: Add failing documentation contract checks**

Check local links, referenced file paths, exact CLI commands, placeholder secrets, unsupported anonymity/undetectability claims, missing beta/audit label, missing Developer ID requirement and missing Intel/ARM verification status.

- [ ] **Step 2: Run documentation checks to identify gaps**

Run: `tests/docs/check-links.sh && tests/docs/check-examples.sh`
Expected: FAIL for missing/stale instructions or unsupported claims.

- [ ] **Step 3: Write documentation from verified behavior**

Cover one-command install, interactive domain/ACME/decoy, first admin/TOTP, user/profile creation, macOS import, multiple profiles, ping, exclusions/CDN/DoH caveats, kill switch, logs, backup/restore, update/rollback and diagnostics. Clearly distinguish beta from stable and anonymity from VPN privacy.

- [ ] **Step 4: Exercise every documented quickstart exactly as written**

Run: `tests/docs/check-examples.sh`
Expected: all automated examples PASS against test infrastructure; manual macOS steps have a recorded executor/date/result and no unverified “works” statement.

- [ ] **Step 5: Commit**

```bash
git add README.md docs tests/docs
git commit -m "docs: add BearNet installation and security guides"
```

### Task 6: Create requested repositories and publish the signed beta

**Files:**
- Create in private repo only: all previous source/docs/plans.
- Create in public repo only: `README.md`, `install.sh`, `keys/bearnet-release-public.asc`, versioned `manifest.json`, `manifest.json.asc`, binaries, checksums and release notes generated by Plan 04.

**Interfaces:**
- Consumes: green security checks, signed artifacts and sanitized verification reports.
- Produces: private `github.com/codensk/bearnet`, public `github.com/codensk/bearnet-releases`, and a signed beta tag/release with no source publication.

- [x] **Step 1: Verify identity, repository names and clean inputs**

Run: `gh auth status --hostname github.com && git status --short && scripts/security/artifact-scan.sh`
Expected: active account is `codensk`; no unintended files/secrets; both target repository names are either absent or explicitly recognized without overwriting existing content.

- [x] **Step 2: Create the private source repository and push the reviewed branch**

```bash
git remote add origin git@github.com:codensk/bearnet.git
gh repo create codensk/bearnet --private --description "BearNet VPN protocol, server, control panel and macOS client"
git push -u origin main
```

Expected: repository is private, branch and commits are visible only to authorized users, and no public source mirror is created. If either repository already exists, stop rather than reset/force-push.

- [ ] **Step 3: Create the public release-only repository and publish allowlisted content**

```bash
gh repo create codensk/bearnet-releases --public --description "Signed BearNet installers and binary beta releases"
scripts/release/publish-public.sh --channel beta --version <verified-version>
```

Expected: public tree contains only allowlisted installer/release files; OpenPGP fingerprint matches the installer; beta notes include unaudited status and every unverified platform/performance limitation.

Both repositories exist. The artifact repository is temporarily private at the owner's request. The signed Linux candidate and its bootstrap passed local staging checks and were uploaded to a draft release. VM acceptance and release status are tracked in the [verification report](../../security/verification-report.md).

- [ ] **Step 4: Verify the public one-command path from clean VMs**

Run on each supported OS/architecture: the exact documented public install command, then `bearnetctl doctor`, create a profile, connect a real client, and test update/rollback.
Expected: signature verification and end-to-end scenarios PASS; no GitHub authentication is needed for public release download and no private source URL is exposed.

- [ ] **Step 5: Tag the beta only after verification**

```bash
git tag v<verified-version>-beta.<n>
git push origin v<verified-version>-beta.<n>
```

Expected: GitHub release matches the exact tested commit/artifact hashes; working trees are clean and no generated secrets/artifacts remain untracked.

### Task 7: Final whole-system review and stable-release gate

**Files:**
- Modify only defects found by review, with regression tests in the owning component.
- Create: `docs/security/verification-report.md`, `docs/security/independent-audit-checklist.md`

**Interfaces:**
- Consumes: all previous tasks, actual released beta and fresh review of the complete branch.

- [ ] **Step 1: Run the complete standard verification suite**

Run: `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo nextest run --workspace && cargo audit && npm --prefix web ci && npm --prefix web test -- --run && npm --prefix web run build && npm --prefix web run test:e2e && shellcheck installer/install.sh installer/bearnetctl.sh installer/lib/*.sh && bats installer/tests`
Expected: PASS on the exact release commit.

- [ ] **Step 2: Exercise original end-to-end scenarios again on delivered artifacts**

Verify public one-command install, decoy/active probes, UDP and HTTPS, admin bootstrap/TOTP, shared quotas, profile import on macOS, multiple profiles, ping, exclusions, kill switch, encrypted restore and update/rollback. Record actual results separately for x86_64, arm64, Apple Silicon and Intel.

- [ ] **Step 3: Perform fresh whole-branch security and correctness review**

Review protocol invariants, unsafe/FFI boundaries, concurrency, secret handling, privileged helper actions, XPC, admin routes and release allowlist. Every defect gets a failing regression test before its fix; do not fix unrelated pre-existing issues without reporting them.

- [ ] **Step 4: Re-run checks after any review fix and inspect final repository state**

Run: the complete Step 1 suite plus affected real E2E scenarios, then `git status --short` in both repositories.
Expected: PASS; clean trees; public repo still allowlisted; no temporary logs, crash dumps, profiles, signing keys or test artifacts.

- [ ] **Step 5: Record beta completion or remaining blockers and prepare independent audit**

Write `verification-report.md` with commands, commit hashes, hardware, results and every `UNVERIFIED` item. Do not mark production/stable complete until independent audit is finished and critical findings are resolved. If reference hardware or physical Intel Mac was unavailable, state that limitation plainly in the beta report rather than claiming full support.
