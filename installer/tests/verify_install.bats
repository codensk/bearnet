#!/usr/bin/env bats

load test_helper

make_verify_fixture() {
    export BEARNET_SYSTEMCTL_BIN="$BATS_TEST_TMPDIR/systemctl"
    export BEARNET_HELPER_SOCKET="$BATS_TEST_TMPDIR/helper.sock"
    export BEARNET_BOOTSTRAP_PATH="$BATS_TEST_TMPDIR/bearnet-bootstrap"
    export BEARNET_RUNTIME_PATH="$BATS_TEST_TMPDIR/runtime.json"
    export BEARNET_CADDY_URL=https://127.0.0.1:9443/
    export BEARNET_CURL_BIN="$BATS_TEST_TMPDIR/curl"
    export SYSTEMCTL_LOG="$BATS_TEST_TMPDIR/systemctl.log"
    cat >"$BEARNET_SYSTEMCTL_BIN" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$SYSTEMCTL_LOG"
if [[ $1 == is-active && $2 != "${FAIL_SERVICE:-}" ]]; then
    printf 'active\n'
else
    exit 1
fi
EOF
    cat >"$BEARNET_CURL_BIN" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
    chmod 755 "$BEARNET_SYSTEMCTL_BIN" "$BEARNET_CURL_BIN"
    python3 - "$BEARNET_HELPER_SOCKET" <<'PY'
import os
import socket
import sys
path = sys.argv[1]
server = socket.socket(socket.AF_UNIX)
server.bind(path)
os.chmod(path, 0o600)
server.close()
PY
    printf 'one-time-private\n' >"$BEARNET_BOOTSTRAP_PATH"
    chmod 600 "$BEARNET_BOOTSTRAP_PATH"
    printf '{"revision":0,"profiles":[]}\n' >"$BEARNET_RUNTIME_PATH"
    chmod 600 "$BEARNET_RUNTIME_PATH"
    make_script <<'SCRIPT'
source "$INSTALLER_LIB_DIR/verify_install.sh"
verify_install
SCRIPT
}

@test "verification checks every real service socket snapshot and HTTPS endpoint" {
    make_verify_fixture
    run_script
    [ "$status" -eq 0 ]
    [[ $output != *one-time-private* ]]
}

@test "install summary shows the configured panel URL and first login command without the bootstrap secret" {
    make_verify_fixture
    cat >>"$TEST_SCRIPT" <<'SCRIPT'
mkdir -p "$BEARNET_CONFIG_ROOT"
cat >"$BEARNET_CONFIG_ROOT/control.toml" <<'TOML'
[settings]
panel_url = "https://[2001:db8::10]:19543"
TOML
print_install_summary
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [[ $output == *'Веб-панель доступна по адресу https://[2001:db8::10]:19543/'* ]]
    [[ $output == *'bearnetctl confirm-bootstrap'* ]]
    [[ $output != *one-time-private* ]]
}

@test "verification targets the public VPN HTTPS endpoint rather than an authenticated admin route" {
    make_script <<'SCRIPT'
source "$INSTALLER_LIB_DIR/verify_install.sh"
state_set answers.https_port 443
state_set answers.admin_port 9443
state_set answers.ipv4 192.0.2.20
state_set answers.ipv6 ''
state_set answers.domain ''
configure_verification
printf '%s\n%s\n%s\n' "$BEARNET_CADDY_URL" "$BEARNET_CADDY_RESOLVE" "$BEARNET_CADDY_CERTIFICATE"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [ "${lines[0]}" = https://localhost:443/ ]
    [ "${lines[1]}" = localhost:443:192.0.2.20 ]
    [ "${lines[2]}" = "$BEARNET_CONFIG_ROOT/bearnet-self-signed.pem" ]
}

@test "verification fails closed when one production service is not active" {
    make_verify_fixture
    export FAIL_SERVICE=bearnet-gateway.service
    run_script
    [ "$status" -ne 0 ]
    grep -F -q 'is-active bearnet-gateway.service' "$SYSTEMCTL_LOG"
    [[ $output != *one-time-private* ]]
}
