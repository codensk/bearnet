#!/usr/bin/env bats

TASK4_WITH_TLS=1
load task4_helper

validate_fixture() {
    mkdir -p "$BATS_TEST_TMPDIR/caddy-home" "$BATS_TEST_TMPDIR/caddy-data"
    run env HOME="$BATS_TEST_TMPDIR/caddy-home" \
        XDG_DATA_HOME="$BATS_TEST_TMPDIR/caddy-data" \
        BEARNET_ADMIN_PORT="${TEST_CONTROL_PORT:-18444}" \
        caddy validate --config "$1"
}

run_caddy_transaction() {
    local destination=$1
    make_task4_script <<'SCRIPT'
render_and_validate_caddy "$CADDY_OUTPUT"
SCRIPT
    mkdir -p "$BATS_TEST_TMPDIR/caddy-home" "$BATS_TEST_TMPDIR/caddy-data"
    run env CADDY_OUTPUT="$destination" HOME="$BATS_TEST_TMPDIR/caddy-home" \
        XDG_DATA_HOME="$BATS_TEST_TMPDIR/caddy-data" \
        BEARNET_DOMAIN="${TEST_DOMAIN:-}" \
        BEARNET_HTTPS_PORT="${TEST_HTTPS_PORT:-18443}" \
        BEARNET_ADMIN_HTTPS_PORT="${TEST_ADMIN_HTTPS_PORT:-19443}" \
        BEARNET_GATEWAY_ADDR="${TEST_GATEWAY_ADDR:-http://127.0.0.1:18081}" \
        BEARNET_WEBSOCKET_PATH="${TEST_WEBSOCKET_PATH:-/private-relay}" \
        BEARNET_DECOY_URL="${TEST_DECOY_URL:-$FIXTURE_URL}" \
        BEARNET_ADMIN_PORT="${TEST_CONTROL_PORT:-18444}" \
        BEARNET_BIND_ADDRESSES="${TEST_BIND_ADDRESSES:-0.0.0.0}" \
        BEARNET_ACME_CA="${TEST_ACME_CA:-}" \
        BEARNET_ACME_CA_ROOT="${TEST_ACME_CA_ROOT:-}" \
        BEARNET_CERTIFICATE_SOURCE="${TEST_CERTIFICATE_SOURCE:-}" \
        BEARNET_PRIVATE_KEY_SOURCE="${TEST_PRIVATE_KEY_SOURCE:-}" \
        BEARNET_ACME_TIMEOUT="${TEST_ACME_TIMEOUT:-2}" \
        bash "$TEST_SCRIPT"
}

create_previous_configuration() {
    local directory=$1
    TEST_DOMAIN=
    TEST_HTTPS_PORT=18443
    TEST_ADMIN_HTTPS_PORT=19443
    TEST_ACME_CA=
    TEST_ACME_CA_ROOT=
    run_caddy_transaction "$directory/Caddyfile"
    [ "$status" -eq 0 ]
    sha256sum "$directory/Caddyfile" "$directory/bearnet-self-signed.pem" \
        "$directory/bearnet-self-signed.key" >"$BATS_TEST_TMPDIR/previous.sha256"
}

assert_previous_configuration() {
    run sha256sum --check "$BATS_TEST_TMPDIR/previous.sha256"
    [ "$status" -eq 0 ]
}

@test "domain gateway and admin rendering passes real caddy validate without claiming ACME success" {
    local directory="$BATS_TEST_TMPDIR/domain"
    TEST_DOMAIN=vpn.test
    TEST_ADMIN_HTTPS_PORT=19443
    render_fixture_environment "$directory/Caddyfile"
    [ "$status" -eq 0 ]
    validate_fixture "$directory/Caddyfile"
    [ "$status" -eq 0 ]
    [ ! -e "$directory/bearnet-self-signed.pem" ]
}

@test "self-signed production config serves gateway and admin over TLS but not open HTTP" {
    local directory="$BATS_TEST_TMPDIR/live"
    start_plaintext_fixture
    TEST_DOMAIN=
    TEST_HTTPS_PORT="$(free_port)"
    TEST_ADMIN_HTTPS_PORT="$(free_port)"
    TEST_CONTROL_PORT="$PLAINTEXT_PORT"
    run_caddy_transaction "$directory/Caddyfile"
    [ "$status" -eq 0 ]
    validate_fixture "$directory/Caddyfile"
    [ "$status" -eq 0 ]

    env HOME="$BATS_TEST_TMPDIR/caddy-home" XDG_DATA_HOME="$BATS_TEST_TMPDIR/caddy-data" \
        SSL_CERT_FILE="$FIXTURE_CERT" \
        caddy run --config "$directory/Caddyfile" >"$BATS_TEST_TMPDIR/caddy-run.log" 2>&1 &
    TASK4_PIDS+=("$!")
    local attempt
    for attempt in {1..100}; do
        if curl -q --noproxy '*' --silent --fail --cacert "$directory/bearnet-self-signed.pem" \
            "https://localhost:$TEST_ADMIN_HTTPS_PORT/" >"$BATS_TEST_TMPDIR/admin-body" 2>/dev/null; then
            break
        fi
        sleep 0.05
    done
    [ "$(<"$BATS_TEST_TMPDIR/admin-body")" = decoy-ok ]
    run curl -q --noproxy '*' --silent --fail --cacert "$directory/bearnet-self-signed.pem" \
        "https://localhost:$TEST_HTTPS_PORT/"
    [ "$status" -eq 0 ]
    [ "$output" = decoy-ok ]
    run curl -q --noproxy '*' --silent --fail --max-time 2 \
        "http://localhost:$TEST_ADMIN_HTTPS_PORT/"
    [ "$status" -ne 0 ]
}

@test "transactional no-domain rendering preserves a stable real certificate fingerprint" {
    local directory="$BATS_TEST_TMPDIR/transaction"
    TEST_DOMAIN=
    run_caddy_transaction "$directory/Caddyfile"
    [ "$status" -eq 0 ]
    [[ $output =~ ^BEARNET_CERTIFICATE_SHA256=[0-9a-f]{64}$ ]]
    local first=$output
    local fingerprint=${output#*=}
    run bash -c "openssl x509 -in '$directory/bearnet-self-signed.pem' -outform DER 2>/dev/null | openssl dgst -sha256 -hex | awk '{print \$NF}'"
    [ "$status" -eq 0 ]
    [ "$output" = "$fingerprint" ]
    validate_fixture "$directory/Caddyfile"
    [ "$status" -eq 0 ]

    run_caddy_transaction "$directory/Caddyfile"
    [ "$status" -eq 0 ]
    [ "$output" = "$first" ]
}

@test "real caddy validation failure preserves the previous working config and certificate" {
    local directory="$BATS_TEST_TMPDIR/validation-rollback"
    create_previous_configuration "$directory"
    TEST_DOMAIN=vpn.test
    TEST_ACME_CA_ROOT="$BATS_TEST_TMPDIR"
    run_caddy_transaction "$directory/Caddyfile"
    [ "$status" -ne 0 ]
    assert_previous_configuration
}

@test "unreachable local ACME preserves the previous working config and certificate" {
    local directory="$BATS_TEST_TMPDIR/acme-rollback"
    create_previous_configuration "$directory"
    TEST_DOMAIN=vpn.test
    TEST_ACME_CA=https://127.0.0.1:1/directory
    TEST_ACME_CA_ROOT="$FIXTURE_CERT"
    TEST_ACME_TIMEOUT=2
    run_caddy_transaction "$directory/Caddyfile"
    [ "$status" -ne 0 ]
    [[ $output == *"Ошибка:"* ]]
    assert_previous_configuration
}

assert_issued_chain() {
    local domain=$1
    shopt -s nullglob
    local certificates=("$BATS_TEST_TMPDIR/caddy-data/caddy/certificates/"*/"$domain/$domain.crt")
    [ "${#certificates[@]}" -eq 1 ]
    [ "$(grep -c 'BEGIN CERTIFICATE' "${certificates[0]}")" -eq 2 ]
    run openssl verify -purpose sslserver -verify_hostname "$domain" \
        -CAfile "$PEBBLE_ISSUANCE_ROOT" -untrusted "$PEBBLE_INTERMEDIATE" \
        "${certificates[0]}"
    [ "$status" -eq 0 ]
}

@test "local ACME transaction accepts a real leaf and intermediate chain" {
    start_acme_fixture ipv4
    TEST_DOMAIN=vpn.test
    TEST_HTTPS_PORT="$(free_port)"
    TEST_ADMIN_HTTPS_PORT="$(free_port)"
    TEST_BIND_ADDRESSES=0.0.0.0
    TEST_ACME_CA="$BEARNET_ACME_CA"
    TEST_ACME_CA_ROOT="$BEARNET_ACME_CA_ROOT"
    TEST_ACME_TIMEOUT=8
    run_caddy_transaction "$BATS_TEST_TMPDIR/acme-success/Caddyfile"
    [ "$status" -eq 0 ]
    assert_issued_chain vpn.test
    validate_fixture "$BATS_TEST_TMPDIR/acme-success/Caddyfile"
    [ "$status" -eq 0 ]
}

@test "IPv6-only domain transaction uses a real local ACME chain and IPv6 TLS probe" {
    start_acme_fixture ipv6
    TEST_DOMAIN=vpn6.test
    TEST_HTTPS_PORT="$(free_port ipv6)"
    TEST_ADMIN_HTTPS_PORT="$(free_port ipv6)"
    TEST_BIND_ADDRESSES=::
    TEST_ACME_CA="$BEARNET_ACME_CA"
    TEST_ACME_CA_ROOT="$BEARNET_ACME_CA_ROOT"
    TEST_ACME_TIMEOUT=8
    run_caddy_transaction "$BATS_TEST_TMPDIR/acme-success6/Caddyfile"
    [ "$status" -eq 0 ]
    assert_issued_chain vpn6.test
    validate_fixture "$BATS_TEST_TMPDIR/acme-success6/Caddyfile"
    [ "$status" -eq 0 ]
}

@test "TLS probe uses IPv6 loopback for an IPv6-only rendered listener" {
    TEST_DOMAIN=
    TEST_HTTPS_PORT="$(free_port ipv6)"
    TEST_ADMIN_HTTPS_PORT=
    TEST_BIND_ADDRESSES=::
    TEST_ACME_CA_ROOT=
    render_fixture_environment "$BATS_TEST_TMPDIR/probe6/Caddyfile"
    [ "$status" -eq 0 ]
    make_task4_script <<'SCRIPT'
caddy_attempt_acme "$BATS_TEST_TMPDIR/probe6/Caddyfile" localhost \
    "$TEST_HTTPS_PORT" "$BATS_TEST_TMPDIR/probe6.log"
SCRIPT
    run env TEST_HTTPS_PORT="$TEST_HTTPS_PORT" BEARNET_DOMAIN= BEARNET_BIND_ADDRESSES=:: \
        BEARNET_ADMIN_PORT=18444 BEARNET_ACME_CA_ROOT="$BATS_TEST_TMPDIR/probe6/bearnet-self-signed.pem" \
        BEARNET_ACME_TIMEOUT=2 bash "$TEST_SCRIPT"
    [ "$status" -eq 0 ]
}

@test "IPv4 IPv6 and dual-stack bind selections all pass real caddy validate" {
    local binding
    for binding in '0.0.0.0' '::' '0.0.0.0 ::'; do
        local directory="$BATS_TEST_TMPDIR/bind-${binding//[ :]/_}"
        TEST_DOMAIN=
        TEST_BIND_ADDRESSES=$binding
        TEST_ADMIN_HTTPS_PORT=19443
        render_fixture_environment "$directory/Caddyfile"
        [ "$status" -eq 0 ]
        validate_fixture "$directory/Caddyfile"
        [ "$status" -eq 0 ]
    done
}

@test "rendered family-specific listeners do not claim the other family's occupied port" {
    local family
    for family in ipv4 ipv6; do
        local other_family=ipv4
        local binding=0.0.0.0
        local url_host=127.0.0.1
        if [[ $family == ipv4 ]]; then
            other_family=ipv6
        else
            binding=::
            url_host=localhost
        fi
        start_socket_holder "$other_family" tcp
        local directory="$BATS_TEST_TMPDIR/live-$family"
        TEST_DOMAIN=
        TEST_HTTPS_PORT="$HELD_PORT"
        TEST_ADMIN_HTTPS_PORT="$(free_port)"
        TEST_BIND_ADDRESSES=$binding
        render_fixture_environment "$directory/Caddyfile"
        [ "$status" -eq 0 ]
        env HOME="$BATS_TEST_TMPDIR/caddy-home" XDG_DATA_HOME="$BATS_TEST_TMPDIR/caddy-data" \
            BEARNET_ADMIN_PORT=18444 SSL_CERT_FILE="$FIXTURE_CERT" \
            caddy run --config "$directory/Caddyfile" \
            >"$BATS_TEST_TMPDIR/caddy-$family.log" 2>&1 &
        TASK4_PIDS+=("$!")
        local attempt
        for attempt in {1..60}; do
            if [[ $family == ipv6 ]]; then
                curl -q --noproxy '*' --silent --fail --cacert "$directory/bearnet-self-signed.pem" \
                    --resolve "localhost:$TEST_HTTPS_PORT:[::1]" \
                    "https://localhost:$TEST_HTTPS_PORT/" >"$BATS_TEST_TMPDIR/$family-body" 2>/dev/null || true
            else
                curl -q --noproxy '*' --silent --fail --cacert "$directory/bearnet-self-signed.pem" \
                    "https://127.0.0.1:$TEST_HTTPS_PORT/" >"$BATS_TEST_TMPDIR/$family-body" 2>/dev/null || true
            fi
            [[ -s $BATS_TEST_TMPDIR/$family-body ]] && break
            sleep 0.05
        done
        [ "$(<"$BATS_TEST_TMPDIR/$family-body")" = decoy-ok ]
        kill "${TASK4_PIDS[-1]}" 2>/dev/null || true
        wait "${TASK4_PIDS[-1]}" 2>/dev/null || true
    done
}

@test "renderer rejects shell and Caddy injection without executing it" {
    local directory="$BATS_TEST_TMPDIR/injection"
    TEST_DOMAIN="vpn.test;touch $BATS_TEST_TMPDIR/caddy-pwned"
    render_fixture_environment "$directory/Caddyfile"
    [ "$status" -ne 0 ]
    [ ! -e "$BATS_TEST_TMPDIR/caddy-pwned" ]

    TEST_DOMAIN=
    TEST_WEBSOCKET_PATH='/private" { respond 200 }'
    render_fixture_environment "$directory/Caddyfile"
    [ "$status" -ne 0 ]
    [[ $output != *"respond 200"* ]]
}


@test "settings candidate reuses the existing certificate without modifying its source" {
    local source="$BATS_TEST_TMPDIR/source"
    local candidate="$BATS_TEST_TMPDIR/candidate"
    create_previous_configuration "$source"
    sha256sum "$source/bearnet-self-signed.pem" "$source/bearnet-self-signed.key" \
        >"$BATS_TEST_TMPDIR/source-before.sha256"
    TEST_CERTIFICATE_SOURCE="$source/bearnet-self-signed.pem"
    TEST_PRIVATE_KEY_SOURCE="$source/bearnet-self-signed.key"
    run_caddy_transaction "$candidate/Caddyfile"
    [ "$status" -eq 0 ]
    run sha256sum --check "$BATS_TEST_TMPDIR/source-before.sha256"
    [ "$status" -eq 0 ]
    cmp "$source/bearnet-self-signed.pem" "$candidate/bearnet-self-signed.pem"
    cmp "$source/bearnet-self-signed.key" "$candidate/bearnet-self-signed.key"
}


@test "renderer binds public sites to selected addresses instead of conflicting with loopback Control" {
    local directory="$BATS_TEST_TMPDIR/specific-bind"
    TEST_DOMAIN=
    TEST_HTTPS_PORT="$(free_port)"
    TEST_ADMIN_HTTPS_PORT="$(free_port)"
    TEST_BIND_ADDRESSES="127.0.0.1 ::1"
    render_fixture_environment "$directory/Caddyfile"
    [ "$status" -eq 0 ]
    validate_fixture "$directory/Caddyfile"
    [ "$status" -eq 0 ]
}


@test "loopback Control and selected public admin listener share the logical port" {
    local directory="$BATS_TEST_TMPDIR/shared-admin-port"
    start_plaintext_fixture
    TEST_DOMAIN=
    TEST_HTTPS_PORT="$(free_port)"
    TEST_CONTROL_PORT="$PLAINTEXT_PORT"
    TEST_ADMIN_HTTPS_PORT="$PLAINTEXT_PORT"
    TEST_BIND_ADDRESSES=127.0.0.2
    run_caddy_transaction "$directory/Caddyfile"
    [ "$status" -eq 0 ]
    env HOME="$BATS_TEST_TMPDIR/caddy-home" XDG_DATA_HOME="$BATS_TEST_TMPDIR/caddy-data" \
        SSL_CERT_FILE="$FIXTURE_CERT" \
        caddy run --config "$directory/Caddyfile" >"$BATS_TEST_TMPDIR/caddy-shared.log" 2>&1 &
    TASK4_PIDS+=("$!")
    local attempt
    for attempt in {1..100}; do
        if curl -q --noproxy '*' --silent --fail --cacert "$directory/bearnet-self-signed.pem" \
            --resolve "localhost:$PLAINTEXT_PORT:127.0.0.2" \
            "https://localhost:$PLAINTEXT_PORT/" >"$BATS_TEST_TMPDIR/shared-admin-body" 2>/dev/null; then
            break
        fi
        sleep 0.05
    done
    [ "$(<"$BATS_TEST_TMPDIR/shared-admin-body")" = decoy-ok ]
    run curl -q --noproxy '*' --silent --fail --cacert "$directory/bearnet-self-signed.pem" \
        "http://127.0.0.1:$PLAINTEXT_PORT/"
    [ "$status" -eq 0 ]
}

@test "initial domain rendering validates the config while the service owns certificate acquisition" {
    TEST_DOMAIN=vpn.test
    TEST_ACME_CA=https://127.0.0.1:1/directory
    TEST_ACME_CA_ROOT="$FIXTURE_CERT"
    export BEARNET_VALIDATE_CADDY_ONLY=1
    local directory="$BATS_TEST_TMPDIR/initial-domain"
    run_caddy_transaction "$directory/Caddyfile"
    [ "$status" -eq 0 ]
    [ -s "$directory/Caddyfile" ]
    [ ! -e "$directory/bearnet-self-signed.pem" ]
}
