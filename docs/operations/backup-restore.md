# Encrypted node backup and restore

BearNet is currently a **public beta; an independent security audit has not been completed**. A stable or independently audited release is not claimed by this document or by the panel.

## Scope and confidentiality

Archive format version 1 contains three length-checked entries for a control-only deployment, or four when the optional typed `server_config_path` is configured in `control.toml`:

- `control.db`: a consistent snapshot produced with SQLite's online backup API, not a copy of the database plus its WAL/SHM sidecars. This includes users, public profiles, aggregate quotas, settings, audit state, and administrator security state.
- `control.toml`: the current control configuration, including the internal service token, server identity private key, and optional self-signed certificate SHA-256 pin.
- `server_identity.key`: the 32-byte server identity private key, which must match the key in `control.toml`.
- `server.toml`: present exactly when `server_config_path` is configured. It carries the data-plane identity, Control endpoint and service token, public profiles, and queue/shard/cookie/TUN options.

Export and restore require the archive shape to match the deployment. A full-node deployment rejects a missing `server.toml`; a control-only deployment rejects an archive that contains one instead of silently discarding it. These are node secrets. Protect the archive and any exported test copies as carefully as the live configuration. `runtime.json` is not archived; startup constructs and publishes a fresh runtime snapshot from the restored database.

Profile private keys and issued profile bearer credentials are **not** in the archive. BearNet returns those values once at issuance and never stores them. They cannot be recovered from a backup, a restored public profile, or `GET /api/v1/profiles/{id}/download` (which remains 410). Retain the original `.bearnet` files securely if clients need to reconnect after restore.

The binary age envelope and all temporary staging files are bounded:

| Item | Bound |
| --- | ---: |
| Encrypted archive | 256 MiB (268,435,456 bytes) |
| SQLite snapshot | 192 MiB (201,326,592 bytes) |
| Configuration text per `control.toml` or `server.toml` entry | 1 MiB (1,048,576 bytes) |
| Decrypted payload including bounded entry overhead | 203,489,280 bytes |
| Restore multipart body, including bounded overhead | 268,500,992 bytes |
| Export JSON body | 2,048 bytes |
| Archive entry count | Exactly 3 control-only, or exactly 4 full-node |

Export uses the maintained `age` crate's scrypt recipient with work factor 2^18. Restore accepts no larger work factor, which bounds malicious KDF cost and makes archives portable across devices. No project-specific AEAD, password KDF, or archive path handling is used. Unknown magic/version, duplicate or missing entries, excess lengths, and trailing data are rejected.

## Passphrase and reauthentication

Use a long, unique passphrase generated for this archive. Do not reuse the administrator password or another node's archive passphrase. BearNet does not retain the passphrase and cannot recover it. Losing it makes the archive unusable.

Every export and every restore attempt requires all of the following:

- the authenticated admin cookie and its CSRF token;
- the current administrator password for that same identity;
- a fresh, currently valid six-digit TOTP.

A successful reauthentication transaction advances the existing `last_totp_step` replay boundary and writes a secret-free `auth.reauth` audit event. Concurrent or repeated use of the same step has only one possible winner. **Each attempt consumes the reauthentication, including a wrong archive passphrase, tampered archive, or rejected restore.** Obtain a fresh TOTP for every retry; the panel does not silently reuse it.

Immediately after reauthentication, restore fences normal Control use and holds the retired database lock through replay capture, validation, staging, and replacement. It writes `max(current, restored)` for `last_totp_step` into the staged database, so a concurrent login cannot advance and then lose a newer consumed step. Restoring older data cannot reopen a TOTP replay window. Administrator sessions are deleted, open control sessions are closed, and a new login is required after restart. Ordinary validation or rollback failures resume the old handle and clear the fence; success remains fenced until restart.

Passwords, TOTP values, and archive passphrases travel only in HTTPS request bodies. They are not accepted in URLs, query strings, custom headers, OpenAPI examples, audit metadata, or logs. The service token is never a Settings field.

## Export

1. Open **Maintenance → Export backup** over the trusted admin HTTPS origin.
2. Enter the current admin password, a fresh TOTP, and the distinct archive passphrase.
3. Download the generated `bearnet-node-<UTC>.age` file and store it securely.

Export first creates a mode-0600 SQLite snapshot with the online backup API, validates it, and encrypts the bounded archive in memory. The plaintext staging snapshot is deleted. The panel uses a bounded streaming reader, generates its own safe filename, and revokes the download object URL. Credentials are cleared after settlement; archive bytes are not put in Web Storage, browser history, analytics, or console output.

The `backup.export` audit event is written after the snapshot. Consequently, a later restore replaces that post-snapshot event with the earlier archived audit state. The staged `backup.restore` event and the reauthentication that authorized it are present in the restored database.

## Restore and mandatory restart

Restore is destructive. Read the final confirmation and understand that the current admin session will be revoked.

1. Stop using the node for normal traffic and administration.
2. In **Maintenance → Restore backup**, select the age archive and enter the admin password, a fresh TOTP, and the archive passphrase.
3. Confirm replacement. A successful response has `restart_required: true`; it is not a claim that the node is healthy.
4. Perform a controlled **full control-plane and node restart after the response**. The existing in-process `Arc<ControlDb>` services are not hot-swapped. The retiring process fences normal service use and initiates its own shutdown, but an external operator must start the complete deployment again. On a full-node deployment, `bearnet-server` reads the restored `server.toml` from the trusted `server_config_path`; do not regenerate it from the Control config after restore.
5. Probe the restarted API, then log in with a fresh TOTP. Do not continue using the pre-restore page or assume a late network response proves success.

Before any destination mutation, restore validates age authentication, archive structure and bounds, SQLite header/integrity/foreign keys/migrations, configuration parsing and settings, server-key validity, and config/key equality. For a full-node archive it also runs the real `bearnet-server` configuration parser, including resource and TUN validation, and checks the dependent private key, service token, and public profile IDs/keys/tunnel IPs against the staged restored database. The loopback Control endpoint and UDP listen address are checked against the active SQLite settings revision in that same snapshot/staged database, not the static `control.toml` settings; static TOML continues to supply identity, service token, and trusted paths. Wrong passphrases, tampering, partial SQLite, missing or mismatched dependent material, and unknown formats leave live application data and configuration unchanged. Reauthentication bookkeeping and its allowlisted audit events may still change, because every attempt consumed a TOTP.

Archive-supplied paths are never destinations. The restored `database_path`, `runtime_path`, `maintenance_socket`, and `server_config_path` are replaced with the active deployment's trusted paths. The database and each configured file are staged beside their trusted destinations with restrictive permissions and file/directory synchronization. Valid queue, shard, cookie, and TUN options in `server.toml` are preserved; the archived server file is not regenerated from Control settings.

### Replacement journal and rollback

Replacement uses a durable `.bearnet-control-restore-v1.json` journal next to the active configuration:

- `prepared`: an incomplete replacement must roll back every prior active DB/config file, including the optional dependent server config, on startup.
- `committed`: all replacements are durable; startup removes old rollback/staging files and retains the restored set.

Stale WAL/SHM sidecars are handled before replacement. Each rename and its parent directory are synchronized. A replacement fault rolls back the complete configured file set. If rollback itself is interrupted or fails, the service stays fenced for recovery instead of silently continuing with mixed state.

Startup performs journal recovery **before opening the restored configuration or SQLite**, then runs normal migrations and runtime reconciliation/publication. If startup reports backup recovery required, do not delete the journal, repeatedly restore over the unknown state, or continue normal traffic. Correct the storage/permission problem and start with the same trusted config so recovery can finish.

The future installer/service-manager task owns systemd supervision. It is not present in this Task 9 boundary; no automatic systemd restart or production service unit is claimed here. Restart all components using the deployment's actual controlled process supervisor or manual launch procedure.

## Settings revisions and self-signed certificates

A successful settings revision follows the same full-restart boundary. Only after the typed helper succeeds and the new active revision and audit event commit does Control return `restart_required: true`, fence normal database use and profile issuance, and initiate graceful listener shutdown. The old process cannot continue issuing profiles with its previous endpoint, MTU, WebSocket path, or listener configuration. Perform the external full-node restart before normal use; startup reads the active SQLite settings again. Helper render/reload and service supervision remain installer-owned operations, and an unavailable helper still leaves the prior active revision running without a restart claim.

For self-signed HTTPS, trusted top-level `control.toml` configuration accepts an optional `certificate_sha256` containing exactly 64 hexadecimal characters (32 bytes). Control validates it at startup and places the decoded pin in newly issued profiles; no post-issuance file edit is required or supported. Leaving the field absent retains public-CA mode without a pin. Archive v1 preserves this configuration field through export and restore.

The Caddy certificate and private key are installer/external node state and are **not** added to the archive. A same-node restore reuses the existing certificate/key pair. On another node, install the matching pair before old pinned profiles can connect, or configure the new certificate's pin and reissue profiles. Control does not generate, renew, or claim to restore that Caddy key material.

## Verification

At minimum:

- The pre-restore session returns 401 and the restore-step TOTP cannot log in again.
- A fresh login succeeds after a subsequent TOTP step.
- Users, public profile IDs/keys, aggregate `used_bytes`, and server identity match the pre-backup values.
- An original client `.bearnet` file completes Noise handshakes and passes IP traffic over direct UDP and the WebSocket relay after the full restart.
- `backup.restore` and `auth.reauth` appear in audit with allowlisted metadata only.
- Public profiles, runtime snapshots, audit, and session history contain no profile private key, bearer credential, source IP/port, destination, DNS query, or payload.
- The original profile private download remains unavailable (410).

The isolated real browser journey is:

```bash
npm --prefix web run test:e2e -- backup.spec.ts
```

The full Linux/network-namespace proof is:

```bash
sudo -n tests/e2e/control-panel.sh
```

The root/Linux-only script reuses the existing UDP/HTTPS namespace and capture harnesses. It creates only `bn9-*` namespaces and a unique temporary directory, traps cleanup, verifies real direct-UDP and WebSocket traffic before and after restore, checks aggregate quota and server identity, independently decrypts the age archive in the isolated harness, and removes archives, profiles, credentials, processes, and namespaces. It does not use or modify unrelated `passmanager` resources and does not print secrets.
