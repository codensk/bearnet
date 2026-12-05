#!/usr/bin/env bash

: "${BEARNET_MAINTENANCE_ROOT:=/var/lib/bearnet/maintenance}"
: "${BEARNET_DATABASE_PATH:=/var/lib/bearnet/control/control.db}"
: "${BEARNET_RUNTIME_PATH:=/var/lib/bearnet-runtime/runtime.json}"

MAINTENANCE_UNITS=(bearnet-server.service bearnet-gateway.service bearnet-control.service bearnet-helper.service caddy.service)
MAINTENANCE_COMPONENTS=(control gateway helper server)

maintenance_lock() {
    install -d -m 700 -- "$BEARNET_MAINTENANCE_ROOT" || return 1
    exec {MAINTENANCE_LOCK_FD}>"$BEARNET_MAINTENANCE_ROOT/lock" || return 1
    if ! flock -n "$MAINTENANCE_LOCK_FD"; then
        printf '%s\n' 'Another BearNet maintenance operation is running.' >&2
        return 1
    fi
    maintenance_read_state
}

maintenance_read_state() {
    local -a state=(- -)
    if [[ -f $BEARNET_MAINTENANCE_ROOT/state ]]; then
        mapfile -t state <"$BEARNET_MAINTENANCE_ROOT/state"
    fi
    local name
    [[ ${#state[@]} == 2 ]] || return 1
    for name in "${state[@]}"; do
        [[ $name == - || $name =~ ^txn\.[A-Za-z0-9]{8}$ ]] || return 1
    done
    MAINTENANCE_PREVIOUS=${state[0]}
    MAINTENANCE_PENDING=${state[1]}
}

maintenance_write_state() {
    local state
    state=$(mktemp "$BEARNET_MAINTENANCE_ROOT/.state.XXXXXXXX") || return 1
    printf '%s\n' "$1" "$2" >"$state" &&
        sync -f "$state" &&
        mv -fT -- "$state" "$BEARNET_MAINTENANCE_ROOT/state" &&
        sync -f "$BEARNET_MAINTENANCE_ROOT"
}

maintenance_audit() {
    printf '%s %s\n' "$(date -u +%FT%TZ)" "$1" >>"$BEARNET_MAINTENANCE_ROOT/audit.log"
}

maintenance_snapshot_paths() {
    SNAPSHOT_BINARIES=("$BEARNET_INSTALL_ROOT/VERSION")
    local component
    for component in "${MAINTENANCE_COMPONENTS[@]}"; do
        SNAPSHOT_BINARIES+=("$BEARNET_INSTALL_ROOT/bin/bearnet-$component")
    done
    SNAPSHOT_REQUIRED=("${SNAPSHOT_BINARIES[@]}" "$BEARNET_DATABASE_PATH" "$BEARNET_RUNTIME_PATH"
        "$BEARNET_CONFIG_ROOT/control.toml" "$BEARNET_CONFIG_ROOT/server.toml")
    SNAPSHOT_OPTIONAL=("$BEARNET_DATABASE_PATH-wal"
        "$BEARNET_CONFIG_ROOT/gateway.toml" "$BEARNET_CONFIG_ROOT/Caddyfile"
        "$BEARNET_CONFIG_ROOT/bearnet-self-signed.pem" "$BEARNET_CONFIG_ROOT/bearnet-self-signed.key")
}

maintenance_check_quiescent() {
    if [[ -e $BEARNET_CONFIG_ROOT/.bearnet-control-restore-v1.json ]]; then
        printf '%s\n' 'Control must finish backup recovery before release maintenance.' >&2
        return 1
    fi
    if ! runuser -u bearnet-control -- python3 - "$BEARNET_DATABASE_PATH" <<'PY_CHECK'
import sqlite3
import sys
from pathlib import Path

with sqlite3.connect(Path(sys.argv[1]).as_uri() + "?mode=ro", uri=True) as db:
    if db.execute("SELECT EXISTS(SELECT 1 FROM settings_revisions WHERE state = 'pending')").fetchone()[0]:
        sys.exit(1)
PY_CHECK
    then
        printf '%s\n' 'Control settings must finish recovery before release maintenance.' >&2
        return 1
    fi
}

maintenance_snapshot() {
    local transaction=$1 file recipient
    local identity="$BEARNET_MAINTENANCE_ROOT/identity"
    if [[ ! -f $identity ]]; then
        age-keygen -o "$transaction/identity" 2>/dev/null &&
            sync -f "$transaction/identity" &&
            mv -T -- "$transaction/identity" "$identity" &&
            sync -f "$BEARNET_MAINTENANCE_ROOT" || return 1
    fi
    maintenance_snapshot_paths
    local -a files=()
    for file in "${SNAPSHOT_REQUIRED[@]}"; do
        [[ -f $file && ! -L $file ]] || return 1
        files+=(".${file}")
    done
    for file in "${SNAPSHOT_OPTIONAL[@]}"; do
        if [[ -e $file || -L $file ]]; then
            [[ -f $file && ! -L $file ]] || return 1
            files+=(".${file}")
        fi
    done
    # All database writers are stopped. A retained WAL belongs to the same cold snapshot.
    recipient=$(age-keygen -y "$identity") || return 1
    tar -C / -cf - -- "${files[@]}" |
        age -r "$recipient" -o "$transaction/snapshot.age" || return 1
    sync -f "$transaction"
}

maintenance_unpack() {
    local transaction=$1 destination=$2
    mkdir -- "$destination" &&
        age -d -i "$BEARNET_MAINTENANCE_ROOT/identity" "$transaction/snapshot.age" |
        tar -C "$destination" --numeric-owner -xpf -
}

maintenance_replace_file() {
    local source=$1 destination=$2 temporary
    [[ -f $source && ! -L $source ]] || return 1
    temporary=$(mktemp "${destination%/*}/.bearnet-maintenance.XXXXXXXX") || return 1
    if ! cp --preserve=mode,ownership,timestamps -- "$source" "$temporary" ||
        ! mv -fT -- "$temporary" "$destination"; then
        rm -f -- "$temporary"
        return 1
    fi
}

maintenance_restore_snapshot() (
    local archive=$1 mode=$2 restored file
    restored=$(mktemp -d "$BEARNET_MAINTENANCE_ROOT/.restore.XXXXXXXX") || return 1
    trap 'rm -rf -- "$restored"' EXIT
    maintenance_unpack "$archive" "$restored/files" || return 1
    maintenance_snapshot_paths
    local -a required=("${SNAPSHOT_BINARIES[@]}") optional=()
    if [[ $mode == full ]]; then
        required=("${SNAPSHOT_REQUIRED[@]}")
        optional=("${SNAPSHOT_OPTIONAL[@]}")
    fi
    for file in "${required[@]}"; do
        maintenance_replace_file "$restored/files$file" "$file" || return 1
    done
    for file in "${optional[@]}"; do
        if [[ -e $restored/files$file ]]; then
            maintenance_replace_file "$restored/files$file" "$file" || return 1
        else
            rm -f -- "$file" || return 1
        fi
    done
    if [[ $mode == full ]]; then
        rm -f -- "$BEARNET_DATABASE_PATH-shm" || return 1
        sync -f "$BEARNET_DATABASE_PATH" &&
            sync -f "$BEARNET_RUNTIME_PATH" &&
            sync -f "$BEARNET_CONFIG_ROOT" || return 1
    fi
    install_maintenance_client && sync -f "$BEARNET_INSTALL_ROOT"
)

maintenance_stop() {
    "$BEARNET_SYSTEMCTL_BIN" stop "${MAINTENANCE_UNITS[@]}"
}

maintenance_start() {
    "$BEARNET_SYSTEMCTL_BIN" start "${MAINTENANCE_UNITS[@]}"
}

maintenance_recover() {
    local mode=$1
    [[ $MAINTENANCE_PENDING != - ]] || return 0
    local transaction="$BEARNET_MAINTENANCE_ROOT/$MAINTENANCE_PENDING"
    if [[ $mode != boot ]]; then
        maintenance_stop || return 1
    fi
    # Finish the inner Plan 03 journal before replacing its working files with the outer snapshot.
    if [[ -e $BEARNET_CONFIG_ROOT/.bearnet-control-restore-v1.json ]]; then
        "$BEARNET_INSTALL_ROOT/bin/bearnet-control" --maintenance-recover-restore \
            "$BEARNET_CONFIG_ROOT/control.toml" </dev/null || return 1
    fi
    maintenance_restore_snapshot "$transaction" full || return 1
    # The recovered files are durable before systemd can start the boot recovery unit.
    maintenance_write_state "$MAINTENANCE_PREVIOUS" - || return 1
    if [[ $mode != boot ]] && ! { maintenance_start && maintenance_health; }; then
        maintenance_write_state "$MAINTENANCE_PREVIOUS" "$MAINTENANCE_PENDING" || return 1
        return 1
    fi
    rm -rf -- "$transaction"
    maintenance_audit 'recovery completed'
}

# This EXIT handler keeps the lock and recovery record until the original services are healthy.
maintenance_finish_transition() {
    local status=$1
    trap - EXIT ERR HUP INT TERM
    trap '' HUP INT TERM
    if (( status != 0 )); then
        if ! maintenance_read_state; then
            printf '%s\n' 'Maintenance state is unreadable. The recovery archive was retained.' >&2
            exit "$status"
        fi
        if [[ $MAINTENANCE_PENDING != - ]]; then
            if maintenance_recover live; then
                printf '%s\n' 'Maintenance failed. The previous working installation was restored.' >&2
            else
                maintenance_audit 'recovery required'
                printf '%s\n' 'Maintenance failed. Recovery remains pending.' >&2
                exit "$status"
            fi
        elif ! maintenance_start; then
            maintenance_audit 'service restart failed'
        fi
    fi
    if maintenance_read_state && [[ ${transaction##*/} != "$MAINTENANCE_PREVIOUS" ]]; then
        rm -rf -- "$transaction"
    fi
    exit "$status"
}

maintenance_transition() (
    local action=$1
    shift
    local transaction name previous=$MAINTENANCE_PREVIOUS retained=$MAINTENANCE_PREVIOUS
    transaction=$(mktemp -d "$BEARNET_MAINTENANCE_ROOT/txn.XXXXXXXX") || return 1
    name=${transaction##*/}
    trap 'maintenance_finish_transition "$?"' EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM

    maintenance_stop || return 1
    maintenance_check_quiescent || return 1
    maintenance_snapshot "$transaction" || return 1
    maintenance_write_state "$previous" "$name" || return 1

    case "$action" in
        update)
            maintenance_publish_release "$1" "$2" || return 1
            if ! maintenance_migrate; then
                printf '%s\n' 'Database migration failed.' >&2
                return 1
            fi
            retained=$name
            ;;
        rollback)
            maintenance_restore_snapshot "$BEARNET_MAINTENANCE_ROOT/$previous" "$1" &&
                maintenance_migrate || return 1
            retained=-
            ;;
        restore)
            maintenance_restore_portable "$1" || return 1
            ;;
    esac
    if ! maintenance_start || ! maintenance_health; then
        printf '%s\n' 'Service health check failed.' >&2
        return 1
    fi
    maintenance_write_state "$retained" - || return 1
    if [[ $previous != - && $previous != "$retained" ]]; then
        rm -rf -- "${BEARNET_MAINTENANCE_ROOT:?}/${previous:?}"
    fi
    if ! maintenance_audit "$action $(<"$BEARNET_INSTALL_ROOT/VERSION") committed"; then
        printf '%s\n' 'Maintenance completed. The audit log could not be written.' >&2
    fi
)
