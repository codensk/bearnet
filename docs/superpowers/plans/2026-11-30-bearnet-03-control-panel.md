# BearNet Control Plane and Web Panel Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a secure public admin panel with user/profile management, aggregate quotas, live metrics and runtime enforcement on both VPN transports.

**Architecture:** An Axum control service owns SQLite, admin authentication, profiles and authorization decisions; server/gateway call it only at session open and periodic counter flushes. React + TypeScript provides the panel, while atomic runtime snapshots update data-plane public-key configuration without database access per packet.

**Tech Stack:** Rust, Axum, Tokio, rusqlite SQLite WAL, Argon2id, TOTP, UUID, age encryption, React, TypeScript, Vite, Vitest, Testing Library, Playwright.

**Spec:** `docs/superpowers/specs/2026-11-30-bearnet-design.md`
**Depends on:** `docs/superpowers/plans/2026-11-30-bearnet-01-protocol-udp.md`, `docs/superpowers/plans/2026-11-30-bearnet-02-https.md`

## Global Constraints

- Quota and simultaneous-session limit are shared across all profiles of one user; quota resets only manually.
- Private profile keys and HTTPS bearer credentials are returned once and never persisted by the server; only public keys and token hashes remain.
- Admin access requires HTTPS, one-time bootstrap, password change and TOTP; open HTTP login is forbidden.
- Completed sessions retain only profile ID, timestamps, transport, bytes and termination category—never source IP/port, destinations, DNS or payload.
- Default metric/session retention is 30 days; active source address exists only in data-plane memory.
- Hot packet path performs no SQLite or control HTTP calls; authorization occurs at session open and bounded heartbeats.
- Public beta may precede independent audit only with explicit unaudited labeling.

## Review Focus

- Concurrent profile creation and session opens must not duplicate tunnel IPs or bypass user-wide limits; pinned by Tasks 1, 3 and 4.
- Bootstrap, login and TOTP replay/race attempts must not create two admins or reuse a pending session; pinned by Task 2.
- Secret-bearing profile and backup responses must not appear in access logs, browser storage or subsequent GET requests; pinned by Tasks 3, 6 and 8.
- Counter retries must be idempotent so a repeated heartbeat cannot charge bytes twice; pinned by Task 4.
- Malformed time ranges, retention values and quota numbers must not overflow, delete data early or produce unbounded API pages; pinned by Tasks 5–7.

---

### Task 1: SQLite schema, migrations and user invariants

**Files:**
- Create: `crates/control/Cargo.toml`, `crates/control/src/lib.rs`, `crates/control/src/error.rs`, `crates/control/src/models.rs`, `crates/control/src/db.rs`
- Create: `crates/control/migrations/0001_initial.sql`
- Test: `crates/control/tests/migrations.rs`, `crates/control/tests/users.rs`

**Interfaces:**
- Consumes: protocol `ProfileId` and wire `SessionId(pub u64)` from Plan 01; control-plane IDs remain distinct types.
- Produces: `UserId(pub Uuid)`, `ControlSessionId(pub Uuid)`.
- Produces: `NewUser { name: String, expires_at: Option<DateTime<Utc>>, quota_bytes: Option<u64>, max_sessions: u32 }`.
- Produces: `ControlDb::{open,migrate,create_user,update_user,list_users,disable_user,delete_user,reset_user_quota}` and `User { id, name, enabled, expires_at, quota_bytes, used_bytes, max_sessions, created_at }`.

- [ ] **Step 1: Write failing schema and invariant tests**

Test fresh migration, repeated migration, foreign keys, unique normalized name, `max_sessions >= 1`, nonnegative quota/usage, UTC timestamps, manual-only quota reset, and aggregate usage across two profiles. Assert schema contains no source-IP, destination-IP or DNS-history columns.

- [ ] **Step 2: Run database tests to verify failure**

Run: `cargo test -p bearnet-control --test migrations --test users`
Expected: FAIL because migrations and `ControlDb` do not exist.

- [ ] **Step 3: Implement transactional SQLite repository**

Enable foreign keys, WAL, busy timeout and explicit transactions. Store integer byte counters with checked conversions and ISO-8601 UTC times. Use online migrations with a schema version and a rollback-safe failure path.

- [ ] **Step 4: Run repository tests and lint**

Run: `cargo test -p bearnet-control && cargo clippy -p bearnet-control --all-targets -- -D warnings`
Expected: PASS including concurrent writes and migration idempotency.

- [ ] **Step 5: Commit**

```bash
git add crates/control
git commit -m "feat: add BearNet control database"
```

### Task 2: One-time admin bootstrap, password, TOTP and secure sessions

**Files:**
- Create: `crates/control/src/auth.rs`, `crates/control/src/password.rs`, `crates/control/src/totp.rs`, `crates/control/src/http/mod.rs`, `crates/control/src/http/auth.rs`
- Modify: `crates/control/migrations/0001_initial.sql`, `deploy/caddy/admin.snippet` to overwrite the dedicated trusted client-IP header for the future public proxy route.
- Test: `crates/control/tests/auth.rs`, `crates/control/tests/auth_http.rs`

**Interfaces:**
- Consumes: `ControlDb` from Task 1.
- Produces: `AdminAuthService::{bootstrap_begin,bootstrap_confirm,login,logout,authenticate_csrf}`.
- Produces: endpoints `POST /api/v1/auth/bootstrap/begin`, `/bootstrap/confirm`, `/login`, `/logout`, `GET /api/v1/auth/session`.
- Produces: `LoginRequest { username, password, totp }`, `SessionInfo { username, csrf_token, expires_at }`.

- [ ] **Step 1: Write failing authentication tests**

Cover one-time bootstrap token, forced new password, TOTP confirmation, second bootstrap rejection, wrong password/TOTP, TOTP replay within the same timestep and enrollment-code replay at login, concurrent bootstrap, expired session, CSRF rejection, logout revocation, per-IP/account rate limit and generic login errors. Assert Secure/HttpOnly/SameSite=Strict cookies and no secret logging. Add production ProxyHttps missing-header failure, test-only LoopbackTest isolation, spoofed XFF/dedicated client-IP headers, actual 256-entry churn, locked-account pre-Argon2 rejection and a 16-permit in-flight burst regression.

- [ ] **Step 2: Run auth tests to verify failure**

Run: `cargo test -p bearnet-control --test auth --test auth_http`
Expected: FAIL because auth service and routes are missing.

- [ ] **Step 3: Implement Argon2id and TOTP flow with hashed session tokens**

Use OS randomness, Argon2id password hashing, constant-time token comparisons and server-side session records. Keep bootstrap and TOTP pending states short-lived and single-use. Apply uniform login errors and bounded rate-limit state; never log request bodies. Production defaults to explicit ProxyHttps with a trusted dedicated client-IP header, while direct loopback HTTP is test-only. Check persistent locks before expensive password/TOTP work, retain failure accounting on locked requests and cap in-flight authentication at 16.

- [ ] **Step 4: Run auth tests and verify cookie/security headers**

Run: `cargo test -p bearnet-control && curl -k -i <local-test-panel>/api/v1/auth/session`
Expected: tests PASS; HTTP response includes secure cookie attributes, no-store, CSP, frame denial and no credential data.

- [ ] **Step 5: Commit**

```bash
git add crates/control
git commit -m "feat: add secure BearNet admin authentication"
```

### Task 3: Profile issuance, IP allocation and one-time `.bearnet` download

**Files:**
- Create: `crates/control/src/profiles.rs`, `crates/control/src/ipam.rs`, `crates/control/src/profile_file.rs`, `crates/control/src/runtime.rs`, `crates/server/src/runtime.rs`, `crates/gateway/src/runtime.rs`
- Modify: `crates/control/src/models.rs`, `crates/control/src/db.rs`, `crates/cli/src/main.rs`, `crates/cli/tests/config.rs`, `crates/server/src/lib.rs`, `crates/gateway/src/lib.rs`, `crates/gateway/src/config.rs`
- Test: `crates/control/tests/profiles.rs`, `crates/control/tests/profile_file.rs`, `crates/control/tests/ipam.rs`

**Interfaces:**
- Consumes: `UserId`, `ControlDb`, protocol `IdentityKeyPair` and `ProfileId`.
- Produces: `ProfileService::{create,reissue,revoke,list}`.
- Produces: `ProfileDownload { filename: String, contents: Zeroizing<String> }`; no `profile(id) -> download` retrieval API exists.
- Produces: `RuntimeSnapshot { revision: u64, profiles: Vec<RuntimeProfile> }` written atomically for server/gateway.
- Produces: CLI-compatible flat `.bearnet` JSON v1 fields `format_version`, `profile_id`, `identity_private_key`, `server_public_key`, `udp_endpoint`, optional `https_endpoint`/`websocket_path`/`https_credential`/`certificate_sha256`, `tunnel_ips`, `mtu`, and additive optional `transport_mode`, `padding`, `expires_at`. Legacy profiles default to `udp-only`/disabled padding/no client-side expiry field; real CLI import tests prove compatibility.

- [ ] **Step 1: Write failing issuance and schema tests**

Test unique IPv4/IPv6 allocation under concurrent creation, released-address reuse policy, profile revocation, reissue invalidating old public key/token, user quota unaffected by reissue, strict unknown-field rejection, invalid endpoints/keys/MTU and secret redaction. Assert database contains public key and credential hash but neither private key nor raw bearer token. Import both legacy and newly issued profiles through the real CLI parser, including optional transport/padding/expiry fields and expired-profile rejection. Run long-lived server/gateway instances through create/reissue/revoke with production reloaders, and inject rename, directory-sync, commit and restart faults to prove DB/runtime reconciliation without lasting divergence or revision reuse.

- [ ] **Step 2: Run profile tests to verify failure**

Run: `cargo test -p bearnet-control --test profiles --test profile_file --test ipam`
Expected: FAIL because profile issuance and IPAM are missing.

- [ ] **Step 3: Implement transactional profile creation and runtime publication**

Generate keys and 32-byte HTTPS credentials with OS randomness. Persist public material, allocate tunnel addresses transactionally, and return the private material only in the creation/reissue response. Record desired public snapshot/revision transactionally in a durable runtime outbox, publish with root-only atomic files, report success only after publication and reconcile committed DB state after any rename/sync/commit/restart failure. Long-lived server/gateway reloaders apply only newer validated revisions; server swaps PublicConfig and gateway atomically swaps CredentialVerifier while remaining a pure relay. No control call occurs per packet.

- [ ] **Step 4: Verify one-time semantics and reload**

Run: `cargo test -p bearnet-control && cargo test -p bearnet-server -p bearnet-gateway`
Expected: PASS; old profiles are rejected after revocation/reissue and repeated download is not available.

- [ ] **Step 5: Commit**

```bash
git add crates/control crates/server crates/gateway
git commit -m "feat: issue revocable BearNet profiles"
```

### Task 4: User-wide session limits, expiry and idempotent quota accounting

**Files:**
- Create: `crates/control/src/authorization.rs`, `crates/control/src/internal_api.rs`, `crates/control-client/Cargo.toml`, `crates/control-client/src/lib.rs`
- Modify: `crates/server/src/session_table.rs`, `crates/gateway/src/lib.rs`, `crates/gateway/src/config.rs`
- Test: `crates/control/tests/authorization.rs`, `crates/control/tests/counters.rs`, `crates/control-client/tests/retry.rs`

**Interfaces:**
- Consumes: runtime profiles from Task 3 and session drivers from Plans 01–02.
- Produces: `POST /internal/v1/sessions/open`, `/sessions/{id}/heartbeat`, `/sessions/{id}/close` on loopback with a service token.
- Produces: `OpenSession { profile_id, request_id } -> AuthorizationDecision`, `Heartbeat { control_session_id, request_id, ip_bytes_in_delta: u64, ip_bytes_out_delta: u64 }`.
- Produces: `AuthorizationDecision::{Allowed{control_session_id,user_id},Denied{reason:DenyReason}}`, where `DenyReason::{Disabled,Expired,QuotaExceeded,SessionLimit,Revoked}`.
- Produces: `ControlClient::{open,heartbeat,close}` with idempotency UUIDs and bounded retry.

- [ ] **Step 1: Write failing concurrency and retry tests**

Open two profiles for one user and assert the shared session cap. Test disabled, expired, exhausted and revoked users/profiles. Send the same heartbeat ID repeatedly and assert bytes are charged once; send a later heartbeat after close and assert rejection. Verify both UDP and HTTPS close on denied heartbeat.

- [ ] **Step 2: Run authorization tests to verify failure**

Run: `cargo test -p bearnet-control -p bearnet-control-client`
Expected: FAIL because internal authorization is absent.

- [ ] **Step 3: Implement transactional authorization and batch integration**

Check limits in one transaction at open; atomically update user aggregate usage on unique heartbeat IDs. Flush data-plane counters every 5 seconds and on close, never per packet. Retry only with the same request UUID; terminate session on an authoritative denial and enter bounded reconnect backoff on temporary control unavailability without resetting usage.

- [ ] **Step 4: Run cross-crate enforcement tests**

Run: `cargo test -p bearnet-control -p bearnet-control-client -p bearnet-server -p bearnet-gateway`
Expected: PASS including concurrent opens, duplicate heartbeat and both transports.

- [ ] **Step 5: Commit**

```bash
git add crates/control crates/control-client crates/server crates/gateway
git commit -m "feat: enforce BearNet user limits and quotas"
```

### Task 5: Metrics, retention and redacted session history

**Files:**
- Create: `crates/control/src/metrics.rs`, `crates/control/src/retention.rs`, `crates/control/src/http/metrics.rs`
- Modify: `crates/control/src/internal_api.rs`
- Test: `crates/control/tests/metrics.rs`, `crates/control/tests/retention.rs`

**Interfaces:**
- Consumes: idempotent counters from Task 4 and host metrics from Plans 01–02.
- Produces: `GET /api/v1/metrics/summary?range=1h|24h|7d|30d`, `GET /api/v1/metrics/timeseries?range=...&bucket=auto`, `GET /api/v1/sessions?page=&page_size=`.
- Produces: `MetricsSummary { active_sessions, udp_sessions, https_sessions, bits_per_second_in, bits_per_second_out, cpu_percent, memory_bytes, reconnects, handshake_errors }`.
- Produces: `RetentionService::run_once(now) -> Result<RetentionReport>`.

- [ ] **Step 1: Write failing metrics and privacy tests**

Test exact bucket boundaries, counter resets after restart, transport totals, empty ranges, maximum page size `100`, invalid range and retention `0`/overflow rejection. Assert ended sessions expose only allowed fields and that strings matching test source IPs never occur in serialized history/export.

- [ ] **Step 2: Run metrics tests to verify failure**

Run: `cargo test -p bearnet-control --test metrics --test retention`
Expected: FAIL because aggregation and retention services are missing.

- [ ] **Step 3: Implement minute/hour rollups and bounded cleanup**

Aggregate by timestamp and transport, preserve explicit bits/bytes units, and derive current host metrics outside SQLite packet processing. Delete expired rollups and ended sessions in bounded batches. Keep only live source addresses in memory; never add them to API models.

- [ ] **Step 4: Run retention and authorization regression**

Run: `cargo test -p bearnet-control`
Expected: PASS including quota consistency after rollup cleanup.

- [ ] **Step 5: Commit**

```bash
git add crates/control
git commit -m "feat: add privacy-preserving BearNet metrics"
```

### Task 6: Versioned admin API, settings validation and maintenance boundary

**Files:**
- Create: `crates/control/src/http/users.rs`, `crates/control/src/http/profiles.rs`, `crates/control/src/http/settings.rs`, `crates/control/src/http/backup.rs`, `crates/control/src/settings.rs`, `crates/control/src/maintenance.rs`, `crates/control/src/main.rs`
- Test: `crates/control/tests/admin_api.rs`, `crates/control/tests/settings.rs`, `crates/control/tests/fixtures/control.toml`

**Interfaces:**
- Consumes: services from Tasks 1–5.
- Produces: CRUD routes under `/api/v1/users`, `/api/v1/profiles`, `/api/v1/settings`, `/api/v1/audit`, `/api/v1/backup`, `/api/v1/maintenance`.
- Produces: `MaintenanceService::{status,check_update,apply_update,rollback}` over a root-only Unix socket; no arbitrary command arguments.
- Produces: `ValidatedSettings` with ports `1024..=65535` for admin, valid URL/domain/MTU/DNS/retention and conflict checks.

- [ ] **Step 1: Write failing API authorization and validation tests**

Verify every mutating route requires admin session + CSRF, list pagination is capped, other content types fail, settings reject occupied/invalid ports and invalid decoy URLs, profile download is one-time, audit has no secrets, and maintenance accepts only the four typed operations.

- [ ] **Step 2: Run API tests to verify failure**

Run: `cargo test -p bearnet-control --test admin_api --test settings`
Expected: FAIL because routes and settings validation are incomplete.

- [ ] **Step 3: Implement API and transactional apply flow**

Validate first, persist pending revision, call the narrow maintenance helper for privileged rendering/reload, then commit active revision or roll back. Return structured Russian user-facing errors with stable machine codes. Never pass raw panel input to a shell.

- [ ] **Step 4: Run complete backend suite and API smoke**

Run: `cargo test -p bearnet-control && cargo run -p bearnet-control -- --config crates/control/tests/fixtures/control.toml`
Expected: PASS; OpenAPI/schema examples and unauthenticated `401`/CSRF `403` behavior match tests.

- [ ] **Step 5: Commit**

```bash
git add crates/control
git commit -m "feat: add BearNet admin API and settings"
```

### Task 7: React application foundation and authentication UI

**Files:**
- Create: `web/package.json`, `web/tsconfig.json`, `web/vite.config.ts`, `web/index.html`, `web/src/main.tsx`, `web/src/app.tsx`, `web/src/api/client.ts`, `web/src/api/types.ts`, `web/src/auth/session.tsx`, `web/src/pages/login-page.tsx`, `web/src/pages/bootstrap-page.tsx`, `web/src/components/app-shell.tsx`, `web/src/styles.css`
- Test: `web/src/api/client.test.ts`, `web/src/pages/login-page.test.tsx`, `web/tests/auth.spec.ts`

**Interfaces:**
- Consumes: Task 2 and Task 6 API types/routes.
- Produces: typed `apiClient<T>(path, {method,body,csrf}) -> Promise<T>` with `ApiError {code,message,fields?}`.
- Produces: Russian routes `/login`, `/bootstrap`, `/`, `/users`, `/profiles`, `/metrics`, `/settings`, `/audit`, `/maintenance`.

- [ ] **Step 1: Write failing API and login component tests**

Test pending bootstrap, invalid credentials generic message, TOTP required/invalid, CSRF refresh, `401` redirect to login, network failure, double-submit prevention and password managers/autocomplete labels. Assert tokens are not written to localStorage/sessionStorage.

- [ ] **Step 2: Run frontend tests to verify failure**

Run: `npm --prefix web test -- --run`
Expected: FAIL because application components are not implemented.

- [ ] **Step 3: Implement typed client, session state and accessible Russian auth screens**

Use HTTP-only cookies rather than browser token storage. Add keyboard navigation, visible focus, loading/error states and explicit HTTPS/self-signed setup guidance without instructing users to disable TLS checks.

- [ ] **Step 4: Run unit and Playwright authentication flow**

Run: `npm --prefix web test -- --run && npm --prefix web run build && npm --prefix web run test:e2e -- auth.spec.ts`
Expected: PASS; bootstrap, login, TOTP, logout and protected redirect work against the real control service.

- [ ] **Step 5: Commit**

```bash
git add web
git commit -m "feat: add BearNet admin web authentication"
```

### Task 8: Users, profiles, dashboard and metrics screens

**Files:**
- Create: `web/src/pages/users-page.tsx`, `web/src/pages/user-detail-page.tsx`, `web/src/pages/profiles-page.tsx`, `web/src/pages/dashboard-page.tsx`, `web/src/pages/metrics-page.tsx`
- Create: `web/src/components/user-form.tsx`, `web/src/components/profile-download-dialog.tsx`, `web/src/components/quota-badge.tsx`, `web/src/components/transport-chart.tsx`, `web/src/components/metric-chart.tsx`
- Test: `web/src/pages/users-page.test.tsx`, `web/src/pages/profile-download-dialog.test.tsx`, `web/tests/users.spec.ts`, `web/tests/metrics.spec.ts`

**Interfaces:**
- Consumes: typed users/profiles/metrics endpoints from Tasks 3–6 and `apiClient` from Task 7.

- [ ] **Step 1: Write failing behavior and worst-case-data tests**

Cover create/edit/disable/delete, shared quota display across two profiles, manual reset confirmation, expiry UTC display, max-session limit, one-time download, reissue/revoke confirmation, empty/error/loading states, 200-character names, large byte counts, zero users and page-size cap. Assert profile secret disappears from DOM/state after dialog close and cannot be refreshed from a GET endpoint.

- [ ] **Step 2: Run frontend tests to verify failure**

Run: `npm --prefix web test -- --run`
Expected: FAIL because management screens are absent.

- [ ] **Step 3: Implement screens and secret-minimizing download flow**

Use file download only after create/reissue, with explicit warning that `.bearnet` is secret. Provide accessible confirmation dialogs, quota progress, transport labels and charts that do not require destination history. Never persist profile content in browser storage or analytics.

- [ ] **Step 4: Run real full-stack user journeys**

Run: `npm --prefix web test -- --run && npm --prefix web run test:e2e -- users.spec.ts metrics.spec.ts`
Expected: PASS; creating two profiles shows aggregate usage/limits and revoked profiles disappear from active runtime.

- [ ] **Step 5: Commit**

```bash
git add web
git commit -m "feat: add BearNet user and metrics screens"
```

### Task 9: Encrypted node backup, settings/audit UI and full-panel E2E

**Files:**
- Create: `crates/control/src/backup.rs`, `web/src/pages/settings-page.tsx`, `web/src/pages/audit-page.tsx`, `web/src/pages/maintenance-page.tsx`
- Create: `tests/e2e/control-panel.sh`, `docs/operations/backup-restore.md`
- Test: `crates/control/tests/backup.rs`, `web/tests/settings.spec.ts`, `web/tests/backup.spec.ts`

**Interfaces:**
- Consumes: settings/maintenance boundary from Task 6 and authenticated UI from Tasks 7–8.
- Produces: `BackupService::export(admin_reauth, passphrase) -> Result<AgeEncryptedArchive>` and `BackupService::restore(archive, passphrase) -> Result<RestoreReport>`.
- Produces: backup containing SQLite consistent snapshot, server identity private key and configuration; excluding profile private keys because they are never stored.

- [ ] **Step 1: Write failing backup and restore tests**

Test wrong passphrase, tampered archive, missing server key, partial SQLite copy, repeated admin reauthentication, no passphrase logging, full restore preserving public profiles/quotas/users/server identity, and inability to retrieve any profile private key from restored data.

- [ ] **Step 2: Run backup tests to verify failure**

Run: `cargo test -p bearnet-control --test backup && npm --prefix web test -- --run`
Expected: backend backup tests FAIL because export/restore are absent.

- [ ] **Step 3: Implement age-encrypted export and transactional restore**

Require password + current TOTP again, use SQLite online backup, include server identity and control database, encrypt with a user-supplied passphrase, and never retain that passphrase. Restore to staging, validate schema/config/server key, then atomically replace and reload with rollback on failure.

Implement settings, audit and maintenance screens with typed operations only; updates require explicit confirmation and show beta/stable audit status.

- [ ] **Step 4: Verify real backup/restore and full panel regression**

Run: `cargo test -p bearnet-control && npm --prefix web test -- --run && npm --prefix web run test:e2e && sudo tests/e2e/control-panel.sh`
Expected: PASS; restored node accepts previous profiles, preserves aggregate quotas and exposes no source IP or profile private material.

Run: `cargo nextest run --workspace && npm --prefix web run build`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/control web tests/e2e docs/operations/backup-restore.md
git commit -m "feat: complete BearNet control panel and backup"
```
