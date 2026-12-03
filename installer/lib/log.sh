#!/usr/bin/env bash

log_init() {
    umask 077
    mkdir -p -- "$BEARNET_LOG_ROOT"
    chmod 700 "$BEARNET_LOG_ROOT"
    if [[ ! -e $BEARNET_LOG_ROOT/installer.log ]]; then
        : > "$BEARNET_LOG_ROOT/installer.log"
    fi
    chmod 600 "$BEARNET_LOG_ROOT/installer.log"
}

log_write() {
    local level=$1
    local message=$2
    log_init
    local rendered
    rendered="$(printf '%s' "$message" | redact_stream)"
    local timestamp
    timestamp="$(date -u +'%Y-%m-%dT%H:%M:%SZ')"
    local line="$timestamp [$level] $rendered"
    if [[ $level == ERROR ]]; then
        printf '%s\n' "$line" >&2
    else
        printf '%s\n' "$line"
    fi
    printf '%s\n' "$line" >> "$BEARNET_LOG_ROOT/installer.log"
}

log_info() {
    log_write INFO "${1-}"
}

log_error() {
    log_write ERROR "${1-}"
}
