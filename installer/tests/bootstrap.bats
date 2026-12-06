#!/usr/bin/env bats

load test_helper

make_bootstrap_script() {
    make_script <<'SCRIPT'
source "$INSTALLER_LIB_DIR/bootstrap.sh"
SCRIPT
    cat >>"$TEST_SCRIPT"
}

make_bootstrap_fixture() {
    export BEARNET_BOOTSTRAP_PATH="$BATS_TEST_TMPDIR/root/bearnet-bootstrap"
    export BEARNET_CONTROL_URL=http://127.0.0.1:9443
    export BEARNET_CURL_BIN="$BATS_TEST_TMPDIR/curl"
    export CURL_RESPONSE="$BATS_TEST_TMPDIR/response-one.json"
    export CURL_CALLS="$BATS_TEST_TMPDIR/curl-calls"
    cat >"$CURL_RESPONSE" <<'EOF'
{"bootstrap_token":"one-time-token","username":"admin","password":"initial-password-do-not-log","totp_secret":"INITIALTOTPSECRET","totp_uri":"otpauth://totp/BearNet?secret=INITIALTOTPSECRET","expires_at":"2030-01-01T00:00:00.123456789Z"}
EOF
    cat >"$BEARNET_CURL_BIN" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
printf 'call\n' >>"$CURL_CALLS"
output=
while [[ $# -gt 0 ]]; do
    if [[ $1 == --output ]]; then
        output=$2
        shift 2
    else
        shift
    fi
done
[[ -n $output ]]
cp -- "$CURL_RESPONSE" "$output"
EOF
    chmod 755 "$BEARNET_CURL_BIN"
    printf 'profile-identities-must-stay-stable\n' >"$BATS_TEST_TMPDIR/profiles"
}

@test "bootstrap is one-time private and rerun does not call Control or alter profiles" {
    make_bootstrap_fixture
    make_bootstrap_script <<'SCRIPT'
bootstrap_admin
bootstrap_admin
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    assert_mode 600 "$BEARNET_BOOTSTRAP_PATH"
    [ "$(wc -l < "$CURL_CALLS")" -eq 1 ]
    [ "$(<"$BATS_TEST_TMPDIR/profiles")" = profile-identities-must-stay-stable ]
    [[ $output != *initial-password-do-not-log* ]]
    [[ $output != *INITIALTOTPSECRET* ]]
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" initial-password-do-not-log
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" INITIALTOTPSECRET
}

@test "explicit bootstrap reissue rotates only the local one-time secret file" {
    make_bootstrap_fixture
    make_bootstrap_script <<'SCRIPT'
bootstrap_admin
export CURL_RESPONSE="$BATS_TEST_TMPDIR/response-two.json"
reissue_bootstrap
SCRIPT
    cat >"$BATS_TEST_TMPDIR/response-two.json" <<'EOF'
{"bootstrap_token":"replacement-token","username":"admin","password":"replacement-password-do-not-log","totp_secret":"REPLACEMENTTOTPSECRET","totp_uri":"otpauth://totp/BearNet?secret=REPLACEMENTTOTPSECRET","expires_at":"2030-01-01T00:00:00Z"}
EOF
    run_script
    [ "$status" -eq 0 ]
    [ "$(wc -l < "$CURL_CALLS")" -eq 2 ]
    [ "$(<"$BATS_TEST_TMPDIR/profiles")" = profile-identities-must-stay-stable ]
    grep -F -q replacement-token "$BEARNET_BOOTSTRAP_PATH"
    [[ $output != *replacement-password-do-not-log* ]]
    [[ $output != *REPLACEMENTTOTPSECRET* ]]
}

@test "malformed bootstrap response fails closed without a public secret or destination" {
    make_bootstrap_fixture
    printf 'not-json-secret-do-not-log\n' >"$CURL_RESPONSE"
    make_bootstrap_script <<'SCRIPT'
bootstrap_admin
SCRIPT
    run_script
    [ "$status" -ne 0 ]
    [ ! -e "$BEARNET_BOOTSTRAP_PATH" ]
    [ "$(wc -l < "$CURL_CALLS")" -eq 1 ]
    [[ $output != *not-json-secret-do-not-log* ]]
}

@test "rerun detects an invalid existing bootstrap file without disclosing or replacing it" {
    make_bootstrap_fixture
    mkdir -p "$(dirname -- "$BEARNET_BOOTSTRAP_PATH")"
    printf 'corrupt-existing-secret\n' >"$BEARNET_BOOTSTRAP_PATH"
    make_bootstrap_script <<'SCRIPT'
bootstrap_admin
SCRIPT
    run_script
    [ "$status" -ne 0 ]
    [ ! -e "$CURL_CALLS" ]
    [ "$(<"$BEARNET_BOOTSTRAP_PATH")" = corrupt-existing-secret ]
    [[ $output != *corrupt-existing-secret* ]]
}

@test "an expired fresh bootstrap response is rejected" {
    make_bootstrap_fixture
    sed -i 's/2030-01-01/2000-01-01/' "$CURL_RESPONSE"
    make_bootstrap_script <<'SCRIPT'
bootstrap_admin
SCRIPT
    run_script
    [ "$status" -ne 0 ]
    [ ! -e "$BEARNET_BOOTSTRAP_PATH" ]
}

@test "initial admin bootstrap follows the selected port and rejects malformed state" {
    make_script <<'SCRIPT'
source "$INSTALLER_LIB_DIR/bootstrap.sh"
runtime_init >/dev/null
state_set answers.admin_port 9444
configure_bootstrap_endpoint
[[ $BEARNET_CONTROL_URL == http://127.0.0.1:9444 ]]
state_set answers.admin_port 99999
! configure_bootstrap_endpoint
[[ $BEARNET_CONTROL_URL == http://127.0.0.1:9444 ]]
SCRIPT
    run_script
    [ "$status" -eq 0 ]
}
