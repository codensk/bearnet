#!/usr/bin/env bash

set -Eeuo pipefail
umask 077

: "${BEARNET_STATE_ROOT:=/var/lib/bearnet/installer}"
: "${BEARNET_CONFIG_ROOT:=/etc/bearnet}"
: "${BEARNET_LOG_ROOT:=/var/log/bearnet}"
export BEARNET_STATE_ROOT BEARNET_CONFIG_ROOT BEARNET_LOG_ROOT

BEARNET_CLEANUP_FILES=()

register_cleanup_file() {
    BEARNET_CLEANUP_FILES+=("$1")
}

installer_cleanup() {
    local path
    set +e
    for path in "${BEARNET_CLEANUP_FILES[@]}"; do
        if [[ -n $path && $path != / ]]; then
            rm -f -- "$path" 2>/dev/null
        fi
    done
}

installer_on_error() {
    local status=$1
    trap - ERR INT TERM
    set +e
    if declare -F log_error >/dev/null; then
        log_error "Ошибка установки (код $status). Временные файлы удалены."
    else
        printf 'Ошибка установки (код %s). Временные файлы удалены.\n' "$status" >&2
    fi
    installer_cleanup
    exit "$status"
}

installer_on_interrupt() {
    trap - ERR INT TERM
    set +e
    if declare -F log_error >/dev/null; then
        log_error "Установка прервана пользователем. Временные файлы удалены."
    else
        printf 'Установка прервана пользователем. Временные файлы удалены.\n' >&2
    fi
    installer_cleanup
    exit 130
}

installer_on_terminate() {
    trap - ERR INT TERM
    set +e
    if declare -F log_error >/dev/null; then
        log_error "Установка прервана сигналом. Временные файлы удалены."
    else
        printf 'Установка прервана сигналом. Временные файлы удалены.\n' >&2
    fi
    installer_cleanup
    exit 143
}

runtime_init() {
    umask 077
    mkdir -p -- "$BEARNET_STATE_ROOT" "$BEARNET_CONFIG_ROOT" "$BEARNET_LOG_ROOT"
    chmod 700 "$BEARNET_STATE_ROOT" "$BEARNET_LOG_ROOT"
    if [[ ! -f $BEARNET_CONFIG_ROOT/control.toml ]]; then
        chmod 700 "$BEARNET_CONFIG_ROOT"
    fi
    log_init
}

trap 'installer_on_error "$?"' ERR
trap 'installer_on_interrupt' INT
trap 'installer_on_terminate' TERM
trap 'installer_cleanup' EXIT
