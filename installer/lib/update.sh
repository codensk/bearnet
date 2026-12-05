#!/usr/bin/env bash

maintenance_confirm() {
    local prompt=$1 answer
    [[ ${2:-} != --yes ]] || return 0
    if [[ -t 0 ]]; then
        printf '%s [yes/N] ' "$prompt" >&2
        read -r answer && [[ $answer == yes ]] && return 0
    fi
    printf '%s\n' 'Confirmation required. Specify --yes or enter yes at the terminal.' >&2
    return 2
}

maintenance_update() (
    local version=$1 confirmation=${2:-}
    validate_release_version "$version" || return 2
    local current
    current=$(<"$BEARNET_INSTALL_ROOT/VERSION")
    maintenance_confirm "Update BearNet from $current to $version?" "$confirmation" || return "$?"
    if [[ $current == "$version" ]]; then
        printf 'BearNet %s is already installed.\n' "$current"
        return 0
    fi

    local work
    work=$(mktemp -d "$BEARNET_MAINTENANCE_ROOT/.release.XXXXXXXX") || return 1
    trap 'rm -rf -- "$work"' EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    detect_platform || return 1
    if [[ -z ${BEARNET_RELEASE_BASE_URL:-} ]]; then
        BEARNET_RELEASE_BASE_URL=$(state_get release.base-url) || {
            printf '%s\n' 'A release source is required for update.' >&2
            return 1
        }
    fi
    export BEARNET_RELEASE_BASE_URL

    mkdir -- "$work/release" "$work/bin" &&
        download_verified_release "$version" "$work/release" &&
        extract_release_binaries "$work/release/bearnet-linux-$BEARNET_ARCH.tar.gz" "$work/bin" ||
        return 1
    maintenance_transition update "$work/bin" "$version"
)

maintenance_publish_release() {
    local staged=$1 version=$2 component
    for component in "${MAINTENANCE_COMPONENTS[@]}"; do
        maintenance_replace_file "$staged/bearnet-$component" \
            "$BEARNET_INSTALL_ROOT/bin/bearnet-$component" || return 1
    done
    printf '%s\n' "$version" >"$staged/VERSION" &&
        chmod 600 "$staged/VERSION" &&
        maintenance_replace_file "$staged/VERSION" "$BEARNET_INSTALL_ROOT/VERSION" &&
        install_maintenance_client &&
        sync -f "$BEARNET_INSTALL_ROOT"
}

maintenance_migrate() {
    runuser -u bearnet-control -g bearnet-control -G bearnet-config -- "$BEARNET_INSTALL_ROOT/bin/bearnet-control" \
        --maintenance-migrate "$BEARNET_CONFIG_ROOT/control.toml" </dev/null &&
        sync -f "$BEARNET_DATABASE_PATH"
}

maintenance_rollback() {
    local requested=${1:-} confirmation=${2:-}
    if [[ $MAINTENANCE_PREVIOUS == - ]]; then
        printf '%s\n' 'No previous BearNet release is available.' >&2
        return 1
    fi
    local mode=binaries prompt='Roll back BearNet and keep the current database and settings?'
    if [[ $requested == --restore-snapshot ]]; then
        mode=full
        prompt='Roll back BearNet and replace live data with the pre-update snapshot?'
    fi
    maintenance_confirm "$prompt" "$confirmation" || return "$?"
    if ! maintenance_transition rollback "$mode"; then
        if [[ $mode == binaries ]]; then
            printf '%s\n' 'A rollback across incompatible schemas requires --restore-snapshot and replaces data changed since the update.' >&2
        fi
        return 1
    fi
}
