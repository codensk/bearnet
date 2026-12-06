#!/usr/bin/env bash
# CURRENT_STAGE is consumed by the guest harness failure handler.
# shellcheck disable=SC2034

update_quota_checkpoint() {
    python3 - "$1" "${2:-0}" <<'PY'
import sqlite3
import sys
import time

comparison, before = sys.argv[1], int(sys.argv[2])
deadline = time.monotonic() + 45
with sqlite3.connect("file:/var/lib/bearnet/control/control.db?mode=ro", uri=True) as db:
    while True:
        quota, used = db.execute(
            "SELECT quota_bytes, used_bytes FROM users WHERE name = 'Disposable VM'"
        ).fetchone()
        profile_count, profile_usage = db.execute(
            "SELECT count(*), sum(used_bytes) FROM profile_usage"
        ).fetchone()
        assert quota == 16_777_216 and profile_count == 1 and profile_usage == used
        if (comparison == "greater" and used > before or
            comparison == "at-least" and used >= before or
            comparison == "equal" and used == before):
            print(used)
            break
        if time.monotonic() >= deadline:
            raise SystemExit("quota accounting did not meet the expected checkpoint")
        time.sleep(0.25)
PY
}

print_maintenance_failure() {
    local operation=$1 log=$2
    printf 'UPDATE_COMMAND_FAILED=%s\n' "$operation"
    local pattern
    for pattern in 'migration' 'integrity' 'configuration' 'recovery required' 'previous working installation was restored' 'listener or HTTPS panel health check failed' 'Helper socket health check failed' 'Service inactive' 'validation failed' 'backup I/O' 'authentication failed' 'permission denied' 'Read-only file system'; do
        if grep -Fiq -- "$pattern" "$log"; then
            printf 'UPDATE_COMMAND_DIAGNOSTIC=%s\n' "$pattern"
        fi
    done
    /usr/local/sbin/bearnetctl status
}

assert_release_rejected() {
    if /usr/local/sbin/bearnetctl update --version "$1" --yes >"$PRIVATE/rejected-$1.log" 2>&1; then
        printf 'Unexpected successful activation of fixture %s\n' "$1" >&2
        return 1
    fi
    if ! grep -Fxq -- "$2" "$PRIVATE/rejected-$1.log"; then
        print_maintenance_failure "expected-$1" "$PRIVATE/rejected-$1.log"
        return 1
    fi
    grep -Fxq 'Maintenance failed. The previous working installation was restored.' \
        "$PRIVATE/rejected-$1.log"
    [[ $(</opt/bearnet/VERSION) == 0.1.0 ]]
    sha256sum --check "$PRIVATE/before-maintenance.sha256" >/dev/null
    assert_services
}

run_update_rollback() {
    local ctl=/usr/local/sbin/bearnetctl used_before used_after archive passphrase
    used_before=$(update_quota_checkpoint greater)
    CURRENT_STAGE=verify-before-update
    "$ctl" rerun-stage verify
    "$ctl" rerun-stage firewall >"$PRIVATE/rerun-firewall.log"
    if "$ctl" reissue-bootstrap >"$PRIVATE/active-bootstrap.log" 2>&1; then
        printf '%s\n' 'A configured administrator was unexpectedly replaced.' >&2
        return 1
    fi
    sha256sum --check "$PRIVATE/before-maintenance.sha256" >/dev/null
    printf 'UPDATE_STAGE=preflight-ok\n'

    CURRENT_STAGE=update-migration-failure
    assert_release_rejected 0.1.2 "Database migration failed."
    update_quota_checkpoint at-least "$used_before" >/dev/null
    printf 'UPDATE_STAGE=migration-recovery-ok\n'
    CURRENT_STAGE=update-health-failure
    assert_release_rejected 0.1.3 "Service health check failed."
    update_quota_checkpoint at-least "$used_before" >/dev/null
    printf 'UPDATE_STAGE=health-recovery-ok\n'

    CURRENT_STAGE=confirmed-update
    if ! "$ctl" update --version 0.1.1 --yes >"$PRIVATE/update.log" 2>&1; then
        print_maintenance_failure update "$PRIVATE/update.log"
        return 1
    fi
    CURRENT_STAGE=updated-version
    [[ $(</opt/bearnet/VERSION) == 0.1.1 ]]
    CURRENT_STAGE=updated-binary
    [[ $(sha256sum /opt/bearnet/bin/bearnet-helper) != "$(grep -F '/opt/bearnet/bin/bearnet-helper' "$PRIVATE/before-maintenance.sha256")" ]]
    CURRENT_STAGE=updated-services
    assert_services
    CURRENT_STAGE=updated-quota
    used_before=$(update_quota_checkpoint at-least "$used_before")
    CURRENT_STAGE=updated-traffic
    run_traffic
    used_after=$(update_quota_checkpoint greater "$used_before")
    printf 'UPDATE_STAGE=updated-profile-and-quota-ok\n'

    CURRENT_STAGE=confirmed-rollback
    if ! "$ctl" rollback --yes >"$PRIVATE/rollback.log" 2>&1; then
        print_maintenance_failure rollback "$PRIVATE/rollback.log"
        return 1
    fi
    [[ $(</opt/bearnet/VERSION) == 0.1.0 ]]
    sha256sum --check "$PRIVATE/before-maintenance.sha256" >/dev/null
    assert_services
    used_after=$(update_quota_checkpoint at-least "$used_after")
    run_traffic
    update_quota_checkpoint greater "$used_after" >/dev/null
    printf 'UPDATE_STAGE=rolled-back-profile-and-quota-ok\n'

    CURRENT_STAGE=portable-backup-and-restore
    archive="$PRIVATE/portable.age"
    passphrase=$(openssl rand -hex 32)
    if ! printf '%s\n' "$passphrase" | "$ctl" backup "$archive" >"$PRIVATE/backup.log" 2>&1; then
        print_maintenance_failure backup "$PRIVATE/backup.log"
        return 1
    fi
    [[ $(stat -c %a "$archive") == 600 ]]
    [[ $(head -n1 "$archive") == age-encryption.org/v1 ]]
    used_after=$(update_quota_checkpoint at-least "$used_after")
    python3 /mnt/bearnet/tests/vm/guest-control.py reset-quota
    update_quota_checkpoint equal 0 >/dev/null
    if ! printf '%s\n' "$passphrase" | "$ctl" restore "$archive" --yes >"$PRIVATE/restore.log" 2>&1; then
        print_maintenance_failure restore "$PRIVATE/restore.log"
        return 1
    fi
    update_quota_checkpoint equal "$used_after" >/dev/null
    unset passphrase
    assert_services
    run_traffic
    update_quota_checkpoint greater "$used_after" >/dev/null
    printf 'UPDATE_STAGE=restored-profile-and-quota-ok\n'

    CURRENT_STAGE=update-secret-scan
    assert_no_secrets_in_logs
    touch "$STATE/complete"
    printf 'VM_ACCEPTANCE=PASS\n'
}
