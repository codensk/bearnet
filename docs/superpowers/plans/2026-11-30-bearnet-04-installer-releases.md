# BearNet Installer and Signed Releases Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver one-command, interactive, idempotent BearNet installation on supported Ubuntu/Debian x86_64 and arm64 systems through a public signed-release channel.

**Architecture:** A modular Bash installer downloads verified binaries, asks Russian-language questions, renders validated configuration and delegates only narrow privileged actions to systemd/root helper. Private CI publishes signed binaries and manifests to the separate public releases repository; installation and updates verify OpenPGP signatures before execution.

**Tech Stack:** Bash, ShellCheck, Bats, OpenPGP/gpgv, GitHub Actions, Caddy/ACME, systemd, iproute2, nftables, QEMU/cloud images, Docker for unit-level shell tests.

**Spec:** `docs/superpowers/specs/2026-11-30-bearnet-design.md`
**Depends on:** `docs/superpowers/plans/2026-11-30-bearnet-01-protocol-udp.md`, `docs/superpowers/plans/2026-11-30-bearnet-02-https.md`, `docs/superpowers/plans/2026-11-30-bearnet-03-control-panel.md`

## Global Constraints

- The initial release supports Ubuntu 24.04 LTS and Debian 13 stable on Linux `x86_64` and `arm64`. The installer reports an error for other releases. Servers require a public IPv4 address and outbound HTTPS over IPv4. IPv6-only acceptance is deferred until servers without IPv4 are in scope.
- Private source remains in `codensk/bearnet`; public `codensk/bearnet-releases` contains only installer, signatures, checksums, public key and binary artifacts.
- Domain is optional; domain flow checks DNS and automates ACME. No-domain admin uses self-signed HTTPS and displays its fingerprint; open HTTP login is unsupported.
- Installer is interactive, Russian-language, idempotent, logged, secret-redacting and safe to rerun by individual stage.
- Updates and rollbacks require explicit administrator confirmation; no shell evaluation of panel input or downloaded manifest fields.
- Automatic tests cover both architectures; cross-compilation alone is not support verification.

## Review Focus

- Failed downloads, pipes, interrupts and partial writes must not produce a half-verified executable or destroy a working installation; pinned by Tasks 2, 3 and 6.
- Hostnames, decoy URLs, paths and manifest values containing spaces, newlines, glob characters or shell substitutions must remain inert data; pinned by Tasks 1 and 4.
- Bootstrap passwords, TOTP material, profile contents and private keys must never enter logs or terminal scrollback accidentally; pinned by Tasks 1 and 5.
- Repeated installation, failed ACME and occupied ports must resume without duplicate NAT/firewall rules or overwritten working credentials; pinned by Tasks 4–6.
- Reboot, stopped Caddy and failed update must preserve or restore a coherent service and firewall state (Tasks 5–7).

---

### Task 1: Installer shell foundation, prompts and redacted logging

**Files:**
- Create: `installer/install.sh`, `installer/lib/common.sh`, `installer/lib/ui.sh`, `installer/lib/log.sh`, `installer/lib/state.sh`, `installer/lib/redact.sh`
- Create: `installer/tests/common.bats`, `installer/tests/ui.bats`, `installer/tests/log.bats`, `installer/tests/test_helper.bash`
- Create: `docs/operations/installer.md`

**Interfaces:**
- Produces: `main`, `run_stage <name>`, `ask_string`, `ask_secret`, `ask_yes_no`, `ask_port`, `log_info`, `log_error`, `redact_stream`, `state_get`, `state_set`.
- Produces: state root `/var/lib/bearnet/installer`, config root `/etc/bearnet`, log root `/var/log/bearnet`, logs with UTC timestamps and stable stage names.

- [ ] **Step 1: Write failing shell tests**

Test `set -Eeuo pipefail` error traps, pipeline failure, SIGINT cleanup, non-TTY missing-answer error, secret prompt without echo, malicious strings with `$(touch ...)`, spaces/newlines/globs, state atomicity and redaction of `Authorization`, private-key fields, passwords and TOTP secrets.

- [ ] **Step 2: Run shell tests to verify failure**

Run: `shellcheck installer/install.sh installer/lib/*.sh && bats installer/tests/common.bats installer/tests/ui.bats installer/tests/log.bats`
Expected: syntax/static checks PASS where files exist; behavioral Bats tests FAIL because functions are missing.

- [ ] **Step 3: Implement strict shell runtime and deterministic prompts**

Use file descriptors for secret redaction rather than command-line arguments, temporary files on the same filesystem with restrictive umask, and atomic state writes. Never use `eval`; quote all expansions and use arrays for commands.

- [ ] **Step 4: Run shell suite and inspect generated logs**

Run: `bats installer/tests && shellcheck installer/install.sh installer/lib/*.sh`
Expected: PASS; canary secrets from tests are absent from every saved log.

- [ ] **Step 5: Commit**

```bash
git add installer docs/operations/installer.md
git commit -m "feat: add safe BearNet installer foundation"
```

### Task 2: OS, architecture, privilege and resource preflight

**Files:**
- Create: `installer/lib/os.sh`, `installer/lib/preflight.sh`, `installer/lib/packages.sh`, `installer/lib/network.sh`
- Create: `installer/tests/os.bats`, `installer/tests/preflight.bats`, `installer/tests/fixtures/os-release/*`, `tests/installer/run-container-tests.sh`

**Interfaces:**
- Consumes: Task 1 prompt/log/state functions.
- Produces: `detect_platform -> BEARNET_OS, BEARNET_OS_VERSION, BEARNET_ARCH`, `preflight_root`, `preflight_resources`, `preflight_network`, `install_packages`.
- Produces: normalized artifact architectures `x86_64` and `arm64`; unsupported architecture exit code `20`, unsupported OS `21`, insufficient preflight `22`.

- [ ] **Step 1: Write failing platform fixture tests**

Cover the supported Ubuntu 24.04 LTS and Debian 13 stable fixtures, other Ubuntu and Debian releases, unknown OS, `x86_64`, `aarch64`, unsupported CPU, missing root, no systemd, wrong clock, low disk/RAM warning, IPv4-only and missing outbound HTTPS. Keep the IPv6 fallback unit test for future IPv6-only support.

- [ ] **Step 2: Run preflight tests to verify failure**

Run: `bats installer/tests/os.bats installer/tests/preflight.bats`
Expected: FAIL because detection and preflight are unimplemented.

- [ ] **Step 3: Implement explicit allowlist and idempotent package setup**

Parse `/etc/os-release` without sourcing untrusted data, verify systemd and architecture, check required capabilities, and install only declared dependencies through apt after refreshing package metadata. Do not disable host firewall, IPv6 or existing security services.

- [ ] **Step 4: Run preflight tests in Ubuntu and Debian containers**

Run: `tests/installer/run-container-tests.sh ubuntu <supported-lts> && tests/installer/run-container-tests.sh debian <supported-stable>`
Expected: PASS on both supported targets and clear failure on unsupported fixtures.

- [ ] **Step 5: Commit**

```bash
git add installer tests/installer
git commit -m "feat: add BearNet platform preflight"
```

### Task 3: Signed artifact download and private-to-public release pipeline

**Files:**
- Create: `installer/lib/download.sh`, `installer/lib/verify.sh`, `installer/keys/bearnet-release-public.asc`, `installer/manifest.schema.json`
- Create: `.github/workflows/build-release.yml`, `.github/workflows/test-installer.yml`, `scripts/release/build-binaries.sh`, `scripts/release/sign-manifest.sh`, `scripts/release/publish-public.sh`
- Create: `release-public/README.md`, `release-public/install.sh`
- Test: `installer/tests/download.bats`, `installer/tests/verify.bats`, `tests/release/test-pipeline.sh`

**Interfaces:**
- Consumes: platform architecture from Task 2.
- Produces: versioned `manifest.json` fields `version`, `channel`, `released_at`, `artifacts[{name,os,arch,sha256,size}]`; OpenPGP detached signature `manifest.json.asc`.
- Produces: `download_verified_release <version> <destdir>` and `verify_manifest <file> <signature>`.
- Produces: CI secrets contract `RELEASE_UPLOAD_TOKEN`, `RELEASE_SIGNING_KEY`, `RELEASE_SIGNING_PASSPHRASE`; no actual secrets committed.

- [ ] **Step 1: Write failing signature and pipeline tests**

Test valid signed manifest, wrong key, modified binary, modified architecture/version, missing artifact, truncated download, checksum mismatch, HTTP error, malicious filename/path traversal and interrupted publish. Assert public staging contains no Cargo source, private profiles, CI logs with secrets or private keys.

- [ ] **Step 2: Run verification tests to verify failure**

Run: `bats installer/tests/download.bats installer/tests/verify.bats && shellcheck scripts/release/*.sh`
Expected: behavioral tests FAIL because download/verification and release scripts are absent.

- [ ] **Step 3: Implement reproducible artifact packaging and verification**

Pin the public key fingerprint in installer, verify manifest before parsing artifact names, reject absolute/parent paths, download to temporary files, verify size/SHA-256 and atomically install. Build x86_64/arm64 server artifacts and universal macOS artifacts separately; publish only intended files to the public repository with a beta label until audit.

- [ ] **Step 4: Run local fake-release installation and CI dry run**

Run: `tests/release/test-pipeline.sh && bats installer/tests`
Expected: PASS; modified artifacts are rejected and the public file allowlist holds.

Run: `actionlint .github/workflows/*.yml`
Expected: workflow definitions PASS static validation. Actual GitHub-hosted CI runs only after the private repository is created in Plan 06; any unavailable native ARM execution is recorded there as `UNVERIFIED`, not silently skipped.

- [ ] **Step 5: Commit**

```bash
git add installer/keys installer/manifest.schema.json installer/lib/download.sh installer/lib/verify.sh .github/workflows scripts/release release-public tests/release
git commit -m "feat: add signed BearNet release channel"
```

### Task 4: Interactive ports, domain, ACME and decoy configuration

**Files:**
- Create: `installer/lib/questions.sh`, `installer/lib/dns.sh`, `installer/lib/ports.sh`, `installer/lib/decoy.sh`, `installer/lib/caddy.sh`
- Modify: `scripts/check-decoy.sh`, `scripts/render-caddyfile.sh`
- Test: `installer/tests/questions.bats`, `installer/tests/dns.bats`, `installer/tests/ports.bats`, `installer/tests/caddy.bats`

**Interfaces:**
- Consumes: Tasks 1–2 and decoy checker from Plan 02 Task 4.
- Produces: `collect_configuration -> InstallAnswers`, `check_domain`, `check_ports`, `configure_decoy`, `render_and_validate_caddy`.
- Produces: install answers for UDP port, HTTPS port, admin port, optional domain, decoy URL, IPv4/IPv6 and explicit no-domain warning acknowledgement.

- [ ] **Step 1: Write failing interaction and validation tests**

Feed answers for domain/no-domain, incorrect then corrected DNS, A-only/AAAA-only, both records, wrong public IP, occupied UDP/TCP/admin ports, invalid port `0`/65536, same admin/HTTPS port, decoy redirect and ACME failure. Assert retry affects only the failed stage and answers with shell metacharacters cannot execute.

- [ ] **Step 2: Run interaction tests to verify failure**

Run: `bats installer/tests/questions.bats installer/tests/dns.bats installer/tests/ports.bats installer/tests/caddy.bats`
Expected: FAIL because interactive stages are absent.

- [ ] **Step 3: Implement Russian interactive flow and Caddy validation**

Show required DNS records before asking for confirmation, validate public resolution without altering DNS automatically, explain 80/443 ACME requirements, and rerun decoy checks from Plan 02. For no-domain mode configure self-signed HTTPS and derive a SHA-256 fingerprint for final output and profile pinning.

- [ ] **Step 4: Verify success and failure paths against local DNS/TLS fixtures**

Run: `bats installer/tests && caddy validate --config <rendered-test-config>`
Expected: PASS; failed ACME leaves a working previous Caddy configuration untouched.

- [ ] **Step 5: Commit**

```bash
git add installer scripts/check-decoy.sh scripts/render-caddyfile.sh
git commit -m "feat: add interactive BearNet domain setup"
```

### Task 5: Systemd services, NAT/firewall and secure first boot

**Files:**
- Create: `deploy/systemd/bearnet-server.service`, `deploy/systemd/bearnet-gateway.service`, `deploy/systemd/bearnet-control.service`, `deploy/systemd/bearnet-helper.service`
- Create: `deploy/sysctl.d/bearnet.conf`, `deploy/logrotate.d/bearnet`, `installer/lib/services.sh`, `installer/lib/firewall.sh`, `installer/lib/bootstrap.sh`, `installer/lib/verify_install.sh`
- Create: `crates/helper/Cargo.toml`, `crates/helper/src/main.rs`, `crates/helper/src/protocol.rs`, `crates/helper/src/actions.rs`
- Test: `installer/tests/services.bats`, `installer/tests/firewall.bats`, `crates/helper/tests/actions.rs`
- Create: `tests/vm/run-single.sh`

**Interfaces:**
- Consumes: verified binaries and rendered configuration from Tasks 3–4; maintenance API boundary from Plan 03 Task 6.
- Produces: `configure_services`, `configure_firewall`, `create_bootstrap`, `verify_installation`.
- Produces: root-only Unix socket `/run/bearnet/helper.sock` with typed `HelperAction::{RenderConfig,Reload,ApplyUpdate,Rollback,Backup,Restore}` and no shell command payload.
- Produces: one-time bootstrap secret stored `/root/bearnet-bootstrap` mode `0600`, displayed once but excluded from installer logs.

- [ ] **Step 1: Write failing service, firewall and helper tests**

Test minimal capabilities, filesystem protections, service user/group, duplicate NAT rule prevention, IPv4/IPv6 forwarding policy, occupied port rollback, unknown helper action, non-root socket client, path traversal, reboot persistence and secret redaction. Verify no service runs unrestricted as root solely for convenience.

- [ ] **Step 2: Run service tests to verify failure**

Run: `bats installer/tests/services.bats installer/tests/firewall.bats && cargo test -p bearnet-helper`
Expected: FAIL because units/helper/bootstrap are not implemented.

- [ ] **Step 3: Implement least-privilege deployment and typed helper**

Create dedicated users, restrictive `/etc/bearnet` and `/var/lib/bearnet` ownership, systemd sandboxing and only required network/admin capabilities. Use declarative nftables rules in a dedicated table, preserve existing firewall rules, and make config rendering/reload transactional through the helper.

- [ ] **Step 4: Boot a clean VM and verify real services**

Run: `tests/vm/run-single.sh --scenario fresh-install`
Expected: server/gateway/control/Caddy active after reboot, HTTPS panel reachable on chosen port, decoy responds, UDP handshake succeeds, bootstrap file is root-only, and saved logs contain no canary secrets.

- [ ] **Step 5: Commit**

```bash
git add deploy installer crates/helper
git commit -m "feat: deploy secure BearNet system services"
```

### Task 6: `bearnetctl`, backup, confirmed update and rollback

**Files:**
- Create: `installer/bearnetctl.sh`, `installer/lib/update.sh`, `installer/lib/rollback.sh`, `installer/lib/doctor.sh`
- Modify: `crates/helper/src/actions.rs`, `crates/control/src/maintenance.rs`
- Test: `installer/tests/update.bats`, `installer/tests/rollback.bats`, `tests/vm/update-rollback.sh`

**Interfaces:**
- Consumes: Task 3 verified releases, Task 5 helper and Plan 03 backup/restore.
- Produces: `bearnetctl status|logs|doctor|backup|restore|update|rollback|reissue-bootstrap|rerun-stage`.
- Produces: `bearnetctl update --version <v> --yes` and interactive equivalent; automatic update is not provided.

- [ ] **Step 1: Write failing update and recovery tests**

Test current-version no-op, invalid signature, unavailable artifact, interrupted download, database migration failure, service health-check failure, rollback restoring server identity/DB/config, rerun-stage and bootstrap reissue without changing VPN profiles. Assert confirmation is required for every update.

- [ ] **Step 2: Run recovery tests to verify failure**

Run: `bats installer/tests/update.bats installer/tests/rollback.bats && shellcheck installer/bearnetctl.sh`
Expected: behavioral tests FAIL because commands are missing.

- [ ] **Step 3: Implement staged update and atomic rollback**

Create a consistent encrypted backup, verify all new artifacts before stopping services, stage binaries/config, run migrations in a recoverable transaction, health-check every component and automatically restore the previous working set on failure. Keep release channel and audit status visible.

- [ ] **Step 4: Verify update/rollback on a real VM**

Run: `tests/vm/run-single.sh --scenario update-rollback && bats installer/tests`
Expected: PASS; old profiles still connect after both update and rollback and quotas remain correct.

- [ ] **Step 5: Commit**

```bash
git add installer crates/helper crates/control tests/vm
git commit -m "feat: add BearNet update and rollback"
```

### Task 7: Full installation matrix and public installation documentation

**Files:**
- Create: `tests/vm/run-matrix.sh`, `tests/vm/scenarios/{fresh-domain,fresh-no-domain,acme-retry,port-conflict,ipv6-only,restore}.sh`
- Create: `docs/install/linux.md`, `docs/install/first-admin.md`, `docs/install/troubleshooting.md`
- Modify: `release-public/README.md`, `release-public/install.sh`

**Interfaces:**
- Consumes: complete installer and services from Tasks 1–6.
- Produces: final one-command entry point and reproducible VM report per OS/architecture/scenario.

- [ ] **Step 1: Add matrix preflight and expected-failure assertions**

For Ubuntu 24.04 LTS and Debian 13 on `x86_64` and `arm64`, require explicit results for fresh install, rerun, installation with and without a domain, DNS correction, ACME retry, port conflict, reboot, update, rollback and restore. This yields 44 required checks. A missing runner or artifact produces `UNVERIFIED`.

- [ ] **Step 2: Run static checks before the full matrix**

Run: `shellcheck installer/install.sh installer/bearnetctl.sh installer/lib/*.sh && bats installer/tests`
Expected: PASS.

- [ ] **Step 3: Publish documentation and bootstrap entry point**

Document the exact public command, expected interactive questions, domain records, no-domain fingerprint verification, first TOTP login, profile creation, log locations and recovery commands. Explain beta/unaudited status and do not include real credentials in examples.

- [ ] **Step 4: Execute full clean-VM matrix and final regression**

Run: `tests/vm/run-matrix.sh`
Expected: every required cell is `PASS`; otherwise the corresponding OS/architecture remains explicitly unsupported and the release is not declared complete.

Run: `cargo nextest run --workspace && npm --prefix web test -- --run && npm --prefix web run build`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add tests/vm docs/install release-public
git commit -m "test: verify BearNet installation matrix"
```
