#!/usr/bin/env bash
set +x
set -Eeuo pipefail
umask 077

CTL_DIR=$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd -P)
for ctl_lib in common redact log state os download services firewall bootstrap rollback update doctor ui uninstall; do
    # shellcheck source=/dev/null
    source "$CTL_DIR/lib/$ctl_lib.sh"
done
trap - ERR

ctl_usage() {
    cat >&2 <<'USAGE'
Usage: bearnetctl status | logs | doctor
       bearnetctl backup <archive.age>
       bearnetctl restore <archive.age> [--yes]
       bearnetctl update --version <version> [--yes]
       bearnetctl rollback [--restore-snapshot] [--yes]
       bearnetctl uninstall [--yes]
       bearnetctl confirm-bootstrap | reissue-bootstrap
       bearnetctl rerun-stage verify|firewall|services
USAGE
    return 2
}

maintenance_passphrase() {
    local secret confirmation
    if [[ -t 0 ]]; then
        IFS= read -rsp 'Archive passphrase: ' secret || return 1
        printf '\n' >&2
        if [[ $1 == backup ]]; then
            IFS= read -rsp 'Repeat passphrase: ' confirmation || return 1
            printf '\n' >&2
            [[ $secret == "$confirmation" ]] || return 1
        fi
    else
        IFS= read -r secret || [[ -n $secret ]] || return 1
    fi
    [[ -n $secret ]] || return 1
    printf '%s' "$secret"
}

maintenance_backup_portable() (
    local archive=$1 temporary passphrase
    [[ ! -e $archive && ! -L $archive ]] || {
        printf '%s\n' 'Backup destination already exists.' >&2
        return 1
    }
    passphrase=$(maintenance_passphrase backup) || return 1
    temporary=$(mktemp "$(dirname -- "$archive")/.bearnet-backup.XXXXXXXX") || return 1
    trap 'rm -f -- "$temporary"; maintenance_start' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    maintenance_stop && maintenance_check_quiescent || return 1
    printf '%s' "$passphrase" |
        "$BEARNET_INSTALL_ROOT/bin/bearnet-control" --maintenance-backup "$BEARNET_CONFIG_ROOT/control.toml" \
            >"$temporary" || return 1
    unset passphrase
    sync -f "$temporary" && ln -T -- "$temporary" "$archive" && sync -f "$archive" || return 1
    maintenance_start && maintenance_health || return 1
    trap - EXIT
    rm -f -- "$temporary"
    maintenance_audit 'backup completed'
)

maintenance_restore_portable() {
    local archive=$1
    maintenance_passphrase restore |
        "$BEARNET_INSTALL_ROOT/bin/bearnet-control" --maintenance-restore "$BEARNET_CONFIG_ROOT/control.toml" "$archive" ||
        return 1
    chown bearnet-control:bearnet-control "$BEARNET_DATABASE_PATH" &&
        chown root:bearnet-control "$BEARNET_CONFIG_ROOT/control.toml" &&
        chmod 640 "$BEARNET_CONFIG_ROOT/control.toml" &&
        chown root:bearnet-server "$BEARNET_CONFIG_ROOT/server.toml" &&
        chmod 640 "$BEARNET_CONFIG_ROOT/server.toml" &&
        "$BEARNET_INSTALL_ROOT/bin/bearnet-control" --render-restored &&
        sync -f "$BEARNET_DATABASE_PATH" &&
        sync -f "$BEARNET_CONFIG_ROOT"
}

maintenance_reissue_bootstrap() (
    local output
    output=$(mktemp "${BEARNET_BOOTSTRAP_PATH%/*}/.bearnet-bootstrap.XXXXXXXX") || return 1
    trap 'rm -f -- "$output"' EXIT
    "$BEARNET_SYSTEMCTL_BIN" is-active --quiet bearnet-control.service &&
        "$BEARNET_INSTALL_ROOT/bin/bearnet-control" --maintenance-bootstrap "$BEARNET_CONFIG_ROOT/control.toml" >"$output" &&
        validate_bootstrap_file "$output" fresh &&
        sync -f "$output" &&
        mv -fT -- "$output" "$BEARNET_BOOTSTRAP_PATH" &&
        sync -f "$BEARNET_BOOTSTRAP_PATH" || return 1
    printf 'Bootstrap saved to %s (0600).\n' "$BEARNET_BOOTSTRAP_PATH"
    maintenance_audit 'bootstrap reissued'
)

ctl_main() {
    if (( EUID != 0 )); then
        printf '%s\n' 'bearnetctl requires root.' >&2
        return 1
    fi
    local command=${1:-} confirmation='' mode=''
    [[ $# -gt 0 ]] || { ctl_usage; return 2; }
    shift
    case "$command" in
        status|doctor|logs|confirm-bootstrap|reissue-bootstrap|__recover-boot)
            [[ $# -eq 0 ]] || { ctl_usage; return 2; }
            ;;
        backup)
            [[ $# -eq 1 ]] || { ctl_usage; return 2; }
            ;;
        uninstall)
            [[ $# -eq 0 || ( $# -eq 1 && $1 == --yes ) ]] || { ctl_usage; return 2; }
            confirmation=${1:-}
            ;;
        restore)
            [[ $# -eq 1 || ( $# -eq 2 && $2 == --yes ) ]] || { ctl_usage; return 2; }
            confirmation=${2:-}
            ;;
        update)
            [[ ( $# -eq 2 || ( $# -eq 3 && $3 == --yes ) ) && $1 == --version ]] || { ctl_usage; return 2; }
            confirmation=${3:-}
            ;;
        rollback)
            if [[ ${1:-} == --restore-snapshot ]]; then mode=$1; shift; fi
            [[ $# -eq 0 || ( $# -eq 1 && $1 == --yes ) ]] || { ctl_usage; return 2; }
            confirmation=${1:-}
            ;;
        rerun-stage)
            [[ $# -eq 1 ]] || { ctl_usage; return 2; }
            case "$1" in verify|firewall|services) ;; *) ctl_usage; return 2 ;; esac
            ;;
        *) ctl_usage; return 2 ;;
    esac

    case "$command" in
        status) maintenance_status; return ;;
        logs)
            local -a units=()
            local unit
            for unit in "${MAINTENANCE_UNITS[@]}"; do units+=(-u "$unit"); done
            journalctl --no-pager -n 100 -u bearnet-recovery.service "${units[@]}"
            return
            ;;
        doctor) maintenance_health; return ;;
        uninstall) uninstall_bearnet "$confirmation"; return ;;
        __recover-boot)
            maintenance_read_state || return 1
            [[ $MAINTENANCE_PENDING != - ]] || return 0
            maintenance_lock && maintenance_recover boot
            return
            ;;
    esac

    maintenance_lock || return 1
    maintenance_recover live || return 1
    case "$command" in
        backup) maintenance_backup_portable "$1" ;;
        restore)
            [[ -f $1 && ! -L $1 ]] || return 1
            maintenance_confirm 'Restore the encrypted backup and replace the current database?' "$confirmation" || return "$?"
            # Read before downtime. The passphrase travels only through a private pipe.
            local passphrase
            passphrase=$(maintenance_passphrase restore) || return 1
            printf '%s\n' "$passphrase" | maintenance_transition restore "$1"
            ;;
        update) maintenance_update "$2" "$confirmation" ;;
        rollback) maintenance_rollback "$mode" "$confirmation" ;;
        confirm-bootstrap) confirm_bootstrap ;;
        reissue-bootstrap) maintenance_reissue_bootstrap ;;
        rerun-stage)
            case "$1" in
                verify) maintenance_health || return 1 ;;
                firewall) apply_firewall || return 1 ;;
                services) "$BEARNET_SYSTEMCTL_BIN" restart "${MAINTENANCE_UNITS[@]}" && maintenance_health || return 1 ;;
            esac
            maintenance_audit "stage $1 completed"
            ;;
    esac
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    ctl_main "$@"
fi
