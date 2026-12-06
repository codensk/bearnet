#!/usr/bin/env bats

load test_helper

setup() {
    export INSTALLER_LIB_DIR="$BATS_TEST_DIRNAME/../lib"
    export INSTALLER_ENTRYPOINT="$BATS_TEST_DIRNAME/../install.sh"
    export BEARNET_STATE_ROOT="$BATS_TEST_TMPDIR/state"
    export BEARNET_CONFIG_ROOT="$BATS_TEST_TMPDIR/config"
    export BEARNET_LOG_ROOT="$BATS_TEST_TMPDIR/log"
    export TEST_SCRIPT="$BATS_TEST_TMPDIR/script.sh"
    export SECRET_INPUT="$BATS_TEST_TMPDIR/secret-input"
    export PTY_OUTPUT="$BATS_TEST_TMPDIR/pty-output"
    export TERMINAL_OUTPUT_INDEX=0
    export BEARNET_CTL_PATH="$BATS_TEST_TMPDIR/sbin/bearnetctl"
    export BEARNET_INSTALL_ROOT="$BATS_TEST_TMPDIR/opt-bearnet"
    export BEARNET_SYSTEMD_ROOT="$BATS_TEST_TMPDIR/systemd"
    export BEARNET_SYSCTL_ROOT="$BATS_TEST_TMPDIR/sysctl.d"
    export BEARNET_LOGROTATE_ROOT="$BATS_TEST_TMPDIR/logrotate.d"
    export BEARNET_CADDY_DROPIN_ROOT="$BATS_TEST_TMPDIR/caddy.service.d"
    export BEARNET_CONTROL_GROUP=root
    export BEARNET_BOOTSTRAP_PATH="$BATS_TEST_TMPDIR/bootstrap"
    export NFT_LIVE="$BATS_TEST_TMPDIR/nft-live"
    export OBSERVED="$BATS_TEST_TMPDIR/observed-version"
    export SYSTEMCTL_LOG="$BATS_TEST_TMPDIR/systemctl.log"
    umask 077
}

make_archive() {
    python3 - "$1" <<'PY'
import io
import sys
import tarfile
with tarfile.open(sys.argv[1], "w:gz") as bundle:
    for name in ("server", "control", "gateway", "helper"):
        if name == "control":
            data = b'#!/bin/sh\nif [ "$FAIL_POINT" = render ]; then cat "$BEARNET_INSTALL_ROOT/VERSION" >"$OBSERVED"; exit 1; fi\nexit 0\n'
        else:
            data = f"#!/bin/sh\n# release-{name}\nexit 0\n".encode()
        member = tarfile.TarInfo(f"bearnet/bearnet-{name}")
        member.size = len(data)
        member.mode = 0o755
        bundle.addfile(member, io.BytesIO(data))
PY
}

make_transaction_script() {
    make_script <<'SCRIPT'
source "$INSTALLER_LIB_DIR/services.sh"
create_service_users() { :; }
fail_stage() {
    cat "$BEARNET_INSTALL_ROOT/VERSION" >"$OBSERVED"
    return 1
}
install_service_definitions() {
    [[ $FAIL_POINT != definitions ]] || fail_stage
    mkdir -p "$BEARNET_SYSTEMD_ROOT" "$BEARNET_INSTALL_ROOT/scripts"
    printf 'new-unit\n' >"$BEARNET_SYSTEMD_ROOT/bearnet-server.service"
    printf 'new-renderer\n' >"$BEARNET_INSTALL_ROOT/scripts/render-caddyfile.sh"
}
prepare_static_control_config() {
    printf 'new-config\n' >"$BEARNET_CONFIG_ROOT/control.toml"
}
apply_firewall() {
    [[ $FAIL_POINT != firewall ]] || fail_stage
    printf 'new-table\n' >"$NFT_LIVE"
}
activate_bearnet_services() {
    [[ $FAIL_POINT != activation ]] || fail_stage
    "$BEARNET_SYSTEMCTL_BIN" enable --now bearnet-helper.service bearnet-control.service bearnet-server.service bearnet-gateway.service caddy.service
}
configure_bootstrap_endpoint() { :; }
bootstrap_admin() {
    [[ $FAIL_POINT != bootstrap ]] || fail_stage
    printf 'new-bootstrap\n' >"$BEARNET_BOOTSTRAP_PATH"
}
configure_verification() { :; }
verify_install_services() {
    [[ $FAIL_POINT != verification ]] || fail_stage
}
verify_install_bootstrap() { :; }
install_production "$NEW_ARCHIVE" 0.2.0
SCRIPT
}

@test "every post-swap failure restores binaries units configs firewall bootstrap and live services" {
    mkdir -p "$BEARNET_STATE_ROOT"
    make_archive "$BATS_TEST_TMPDIR/old.tar.gz"
    make_archive "$BATS_TEST_TMPDIR/new.tar.gz"
    export NEW_ARCHIVE="$BATS_TEST_TMPDIR/new.tar.gz"
    run bash -c 'source "$INSTALLER_LIB_DIR/common.sh"; source "$INSTALLER_LIB_DIR/redact.sh"; source "$INSTALLER_LIB_DIR/log.sh"; source "$INSTALLER_LIB_DIR/services.sh"; install_release_binaries "$1" 0.1.0' _ "$BATS_TEST_TMPDIR/old.tar.gz"
    [ "$status" -eq 0 ]
    chmod 700 "$BEARNET_INSTALL_ROOT/libexec"
    mkdir -p "$BEARNET_SYSTEMD_ROOT/multi-user.target.wants" "$BEARNET_CONFIG_ROOT" "$BEARNET_CADDY_DROPIN_ROOT" \
        "$BEARNET_SYSCTL_ROOT" "$BEARNET_LOGROTATE_ROOT" "$BEARNET_INSTALL_ROOT/scripts"
    ln -s "$BEARNET_SYSTEMD_ROOT/bearnet-server.service" \
        "$BEARNET_SYSTEMD_ROOT/multi-user.target.wants/bearnet-server.service"
    printf 'old-renderer\n' >"$BEARNET_INSTALL_ROOT/scripts/render-caddyfile.sh"
    printf 'old-unit\n' >"$BEARNET_SYSTEMD_ROOT/bearnet-server.service"
    printf 'old-config\n' >"$BEARNET_CONFIG_ROOT/control.toml"
    printf 'old-dropin\n' >"$BEARNET_CADDY_DROPIN_ROOT/bearnet.conf"
    printf 'old-sysctl\n' >"$BEARNET_SYSCTL_ROOT/bearnet.conf"
    printf 'old-logrotate\n' >"$BEARNET_LOGROTATE_ROOT/bearnet"
    printf 'old-bootstrap\n' >"$BEARNET_BOOTSTRAP_PATH"
    printf 'old-table\n' >"$NFT_LIVE"
    cat >"$BATS_TEST_TMPDIR/nft" <<'EOF'
#!/usr/bin/env bash
case ${1-} in
    list) [[ -f $NFT_LIVE ]] && cat "$NFT_LIVE" ;;
    -f)
        if grep -q old-table "$2"; then
            printf 'old-table\n' >"$NFT_LIVE"
        else
            cp "$2" "$NFT_LIVE"
        fi
        ;;
    *) exit 2 ;;
esac
EOF
    cat >"$BATS_TEST_TMPDIR/sysctl" <<'EOF'
#!/usr/bin/env bash
if [[ ${1-} == -n ]]; then printf '0\n'; fi
EOF
    cat >"$BATS_TEST_TMPDIR/systemctl" <<'EOF'
#!/usr/bin/env bash
if [[ ${1-} == is-active ]]; then exit 0; fi
if [[ ${1-} == enable ]]; then
    shift 2
    for service in "$@"; do
        ln -sf "$BEARNET_SYSTEMD_ROOT/$service" "$BEARNET_SYSTEMD_ROOT/multi-user.target.wants/$service"
    done
fi
printf '%s\n' "$*" >>"$SYSTEMCTL_LOG"
EOF
    chmod 755 "$BATS_TEST_TMPDIR/nft" "$BATS_TEST_TMPDIR/sysctl" "$BATS_TEST_TMPDIR/systemctl"
    export BEARNET_NFT_BIN="$BATS_TEST_TMPDIR/nft"
    export BEARNET_SYSCTL_BIN="$BATS_TEST_TMPDIR/sysctl"
    export BEARNET_SYSTEMCTL_BIN="$BATS_TEST_TMPDIR/systemctl"
    sha256sum "$BEARNET_INSTALL_ROOT/bin"/* "$BEARNET_INSTALL_ROOT/VERSION" \
        "$BEARNET_INSTALL_ROOT/libexec/bearnet-maintenance-client" \
        "$BEARNET_SYSTEMD_ROOT/bearnet-server.service" "$BEARNET_CONFIG_ROOT/control.toml" \
        "$BEARNET_CADDY_DROPIN_ROOT/bearnet.conf" "$BEARNET_SYSCTL_ROOT/bearnet.conf" \
        "$BEARNET_LOGROTATE_ROOT/bearnet" "$BEARNET_BOOTSTRAP_PATH" \
        >"$BATS_TEST_TMPDIR/before.sha256"

    local point
    for point in definitions render firewall activation bootstrap verification; do
        make_transaction_script
        run env FAIL_POINT="$point" bash "$TEST_SCRIPT"
        [ "$status" -ne 0 ]
        if [[ ! -e $OBSERVED ]]; then
            printf 'transaction fixture output: %s\n' "$output" >&2
        fi
        [ "$(<"$OBSERVED")" = 0.2.0 ]
        run sha256sum --check "$BATS_TEST_TMPDIR/before.sha256"
        [ "$status" -eq 0 ]
        assert_mode 700 "$BEARNET_INSTALL_ROOT/libexec"
        assert_mode 4750 "$BEARNET_INSTALL_ROOT/libexec/bearnet-maintenance-client"
        [ "$(<"$NFT_LIVE")" = old-table ]
        [ "$(<"$BEARNET_INSTALL_ROOT/scripts/render-caddyfile.sh")" = old-renderer ]
        [ -L "$BEARNET_SYSTEMD_ROOT/multi-user.target.wants/bearnet-server.service" ]
        [ ! -L "$BEARNET_SYSTEMD_ROOT/multi-user.target.wants/bearnet-control.service" ]
        grep -F -q 'daemon-reload' "$SYSTEMCTL_LOG"
        grep -F -q 'restart bearnet-helper.service bearnet-control.service bearnet-server.service bearnet-gateway.service caddy.service' "$SYSTEMCTL_LOG"
    done
}
