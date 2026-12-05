load test_helper

setup() {
    export INSTALLER_LIB_DIR="$BATS_TEST_DIRNAME/../lib"
    export TEST_SCRIPT="$BATS_TEST_TMPDIR/script.sh"
    export TERMINAL_OUTPUT_INDEX=0
    export BEARNET_LOG_ROOT="$BATS_TEST_TMPDIR/log"
    export BEARNET_INSTALL_ROOT="$BATS_TEST_TMPDIR/opt"
    export BEARNET_CONFIG_ROOT="$BATS_TEST_TMPDIR/etc"
    export BEARNET_MAINTENANCE_ROOT="$BATS_TEST_TMPDIR/maintenance"
    export BEARNET_DATABASE_PATH="$BATS_TEST_TMPDIR/control.db"
    export BEARNET_RUNTIME_PATH="$BATS_TEST_TMPDIR/runtime.json"
    export BEARNET_BOOTSTRAP_PATH="$BATS_TEST_TMPDIR/bootstrap"
    export BEARNET_CONTROL_GROUP=root
    export BEARNET_ARCH=x86_64
    export BEARNET_RELEASE_BASE_URL=https://releases.example.test
    export EVENTS="$BATS_TEST_TMPDIR/events"
    export BEARNET_SYSTEMCTL_BIN="$BATS_TEST_TMPDIR/systemctl"
    export CTL="$BATS_TEST_DIRNAME/../bearnetctl.sh"
    mkdir -p "$BEARNET_INSTALL_ROOT/bin" "$BEARNET_CONFIG_ROOT"
    printf '1.0.0\n' >"$BEARNET_INSTALL_ROOT/VERSION"
    printf 'previous database\n' >"$BEARNET_DATABASE_PATH"
    printf 'previous runtime\n' >"$BEARNET_RUNTIME_PATH"
    printf 'previous identity\n' >"$BEARNET_CONFIG_ROOT/control.toml"
    printf 'previous server config\n' >"$BEARNET_CONFIG_ROOT/server.toml"
    local name
    for name in control server gateway helper; do
        printf 'previous %s\n' "$name" >"$BEARNET_INSTALL_ROOT/bin/bearnet-$name"
        chmod 755 "$BEARNET_INSTALL_ROOT/bin/bearnet-$name"
    done
    cat >"$BEARNET_SYSTEMCTL_BIN" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$1" >>"$EVENTS"
SH
    chmod 755 "$BEARNET_SYSTEMCTL_BIN"
    make_script <<'SH'
source "$CTL"
download_verified_release() {
    printf 'download:%s\n' "$1" >>"$EVENTS"
    case "${FAILURE:-}" in
        signature|unavailable) return 1 ;;
        interrupted) return 143 ;;
    esac
    mkdir -p "$2"
    touch "$2/bearnet-linux-x86_64.tar.gz"
}
extract_release_binaries() {
    printf 'extract\n' >>"$EVENTS"
    local name
    for name in control server gateway helper; do
        printf 'candidate %s\n' "$name" >"$2/bearnet-$name"
        chmod 755 "$2/bearnet-$name"
    done
}
detect_platform() { :; }
maintenance_check_quiescent() { :; }
maintenance_migrate() {
    printf 'migration\n' >>"$EVENTS"
    if [[ ${FAILURE:-} == migration || ${FAILURE:-} == health ]]; then
        printf 'changed database\n' >"$BEARNET_DATABASE_PATH"
        printf 'changed identity\n' >"$BEARNET_CONFIG_ROOT/control.toml"
        if [[ $FAILURE == migration ]]; then return 1; fi
    fi
}
maintenance_health() {
    if [[ ${FAILURE:-} == health && $(<"$BEARNET_INSTALL_ROOT/VERSION") == 1.1.0 ]]; then
        return 1
    fi
}
ctl_main "$@"
SH
}

check_previous() {
    [ "$(cat "$BEARNET_INSTALL_ROOT/VERSION")" = 1.0.0 ]
    assert_file_contains "$BEARNET_INSTALL_ROOT/bin/bearnet-helper" 'previous helper'
    assert_file_contains "$BEARNET_CONFIG_ROOT/control.toml" 'previous identity'
    assert_file_contains "$BEARNET_DATABASE_PATH" 'previous database'
    [ "$(sed -n '2p' "$BEARNET_MAINTENANCE_ROOT/state")" = "-" ]
}
