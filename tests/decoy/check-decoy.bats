#!/usr/bin/env bats

ROOT_DIR=$(cd -- "$BATS_TEST_DIRNAME/../.." && pwd)
CHECK_DECOY="$ROOT_DIR/scripts/check-decoy.sh"
RENDER_CADDYFILE="$ROOT_DIR/scripts/render-caddyfile.sh"

setup_file() {
    umask 077
    export FIXTURE_CERT="$BATS_FILE_TMPDIR/decoy-cert.pem"
    export FIXTURE_KEY="$BATS_FILE_TMPDIR/decoy-key.pem"
    export FIXTURE_PORT_FILE="$BATS_FILE_TMPDIR/decoy-port"
    openssl req -x509 -newkey rsa:2048 -sha256 -days 1 -nodes \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "extendedKeyUsage=serverAuth" \
        -keyout "$FIXTURE_KEY" -out "$FIXTURE_CERT" >/dev/null 2>&1
    python3 "$ROOT_DIR/tests/decoy/helpers/decoy_server.py" \
        --certificate "$FIXTURE_CERT" --key "$FIXTURE_KEY" \
        --port-file "$FIXTURE_PORT_FILE" &
    echo "$!" >"$BATS_FILE_TMPDIR/decoy-pid"
    for _ in $(seq 1 100); do
        [[ -s $FIXTURE_PORT_FILE ]] && break
        sleep 0.05
    done
    [[ -s $FIXTURE_PORT_FILE ]]
    export FIXTURE_URL="https://localhost:$(<"$FIXTURE_PORT_FILE")"
}

teardown_file() {
    if [[ -f $BATS_FILE_TMPDIR/decoy-pid ]]; then
        kill "$(<"$BATS_FILE_TMPDIR/decoy-pid")" 2>/dev/null || true
        wait "$(<"$BATS_FILE_TMPDIR/decoy-pid")" 2>/dev/null || true
    fi
}

run_check() {
    run env CURL_CA_BUNDLE="$FIXTURE_CERT" "$CHECK_DECOY" "$1"
}

render_environment() {
    local directory=$1
    mkdir -p "$directory/caddy"
    cp "$ROOT_DIR"/deploy/caddy/*.snippet "$directory/caddy/"
    run env \
        BEARNET_DOMAIN="${TEST_DOMAIN:-}" \
        BEARNET_HTTPS_PORT="${TEST_HTTPS_PORT:-443}" \
        BEARNET_GATEWAY_ADDR="${TEST_GATEWAY_ADDR:-http://127.0.0.1:18081}" \
        BEARNET_WEBSOCKET_PATH="${TEST_WEBSOCKET_PATH:-/private-relay}" \
        BEARNET_DECOY_URL="${TEST_DECOY_URL:-$FIXTURE_URL}" \
        BEARNET_ADMIN_PORT="${TEST_ADMIN_PORT:-18444}" \
        "$RENDER_CADDYFILE" "$directory/Caddyfile"
}

@test "valid HTTPS decoy with a large streamed response is suitable" {
    run_check "$FIXTURE_URL/"
    [ "$status" -eq 0 ]

    run_check "$FIXTURE_URL/large"
    [ "$status" -eq 0 ]
}

@test "ordinary hop-by-hop response headers do not make a decoy unsuitable" {
    run_check "$FIXTURE_URL/hop"
    [ "$status" -eq 0 ]
}

@test "an untrusted HTTPS certificate exits 10 without echoing the URL" {
    run env -u CURL_CA_BUNDLE -u SSL_CERT_FILE "$CHECK_DECOY" "$FIXTURE_URL/"
    [ "$status" -eq 10 ]
    [[ "$output" != *"$FIXTURE_URL"* ]]
}

@test "a DNS failure exits 10" {
    run_check "https://does-not-exist.invalid/"
    [ "$status" -eq 10 ]
}

@test "an absolute origin redirect exits 11" {
    run_check "$FIXTURE_URL/redirect-origin"
    [ "$status" -eq 11 ]
}

@test "a relative redirect remains suitable" {
    run_check "$FIXTURE_URL/redirect-relative"
    [ "$status" -eq 0 ]
}

@test "an unsolicited WebSocket switch exits 12" {
    run_check "$FIXTURE_URL/websocket"
    [ "$status" -eq 12 ]
}

@test "a forbidden target response exits 12" {
    run_check "$FIXTURE_URL/forbidden"
    [ "$status" -eq 12 ]
}

@test "a target timeout exits 12 without echoing the URL" {
    run_check "$FIXTURE_URL/timeout"
    [ "$status" -eq 12 ]
    [[ "$output" != *"$FIXTURE_URL"* ]]
}

@test "a non-HTTPS decoy is unsupported" {
    run_check "http://localhost/"
    [ "$status" -eq 12 ]
}

@test "domain rendering validates with automatic certificate management" {
    local directory="$BATS_TEST_TMPDIR/domain"
    TEST_DOMAIN=example.com
    render_environment "$directory"
    [ "$status" -eq 0 ]
    [ ! -e "$directory/bearnet-self-signed.pem" ]
    run caddy validate --config "$directory/Caddyfile"
    [ "$status" -eq 0 ]
}

@test "IP rendering validates with a stable self-signed certificate fingerprint" {
    local directory="$BATS_TEST_TMPDIR/ip"
    TEST_DOMAIN=
    TEST_HTTPS_PORT=18443
    render_environment "$directory"
    [ "$status" -eq 0 ]
    [[ "$output" =~ ^BEARNET_CERTIFICATE_SHA256=[0-9a-f]{64}$ ]]
    local first=$output
    [ -f "$directory/bearnet-self-signed.pem" ]
    [ -f "$directory/bearnet-self-signed.key" ]
    [ "$(stat -c '%a' "$directory/bearnet-self-signed.key")" = 600 ]
    run caddy validate --config "$directory/Caddyfile"
    [ "$status" -eq 0 ]

    render_environment "$directory"
    [ "$status" -eq 0 ]
    [ "$output" = "$first" ]
}

@test "renderer rejects injection and unsafe endpoint values without leaking them" {
    local directory="$BATS_TEST_TMPDIR/invalid"
    TEST_DOMAIN='example.com { respond 200 }'
    render_environment "$directory"
    [ "$status" -ne 0 ]
    [[ "$output" != *"respond 200"* ]]

    TEST_DOMAIN=
    TEST_WEBSOCKET_PATH='/private?token=must-not-leak'
    render_environment "$directory"
    [ "$status" -ne 0 ]
    [[ "$output" != *"must-not-leak"* ]]

    TEST_WEBSOCKET_PATH=/private-relay
    TEST_DECOY_URL='http://localhost/'
    render_environment "$directory"
    [ "$status" -ne 0 ]
}


@test "controlled HOME curlrc cannot disable TLS verification" {
    local home="$BATS_TEST_TMPDIR/curl-insecure-home"
    mkdir -p "$home"
    printf 'insecure\n' >"$home/.curlrc"
    run env -u CURL_CA_BUNDLE -u SSL_CERT_FILE HOME="$home" \
        "$CHECK_DECOY" "$FIXTURE_URL/"
    [ "$status" -eq 10 ]
}

@test "controlled HOME curlrc cannot follow root or resource redirects" {
    local home="$BATS_TEST_TMPDIR/curl-location-home"
    mkdir -p "$home"
    printf 'location\n' >"$home/.curlrc"
    run env HOME="$home" CURL_CA_BUNDLE="$FIXTURE_CERT" \
        "$CHECK_DECOY" "$FIXTURE_URL/redirect-origin"
    [ "$status" -eq 11 ]
    run env HOME="$home" CURL_CA_BUNDLE="$FIXTURE_CERT" \
        "$CHECK_DECOY" "$FIXTURE_URL/resource-redirect"
    [ "$status" -eq 12 ]
}

@test "backslash-based network-path redirects exit 11" {
    run_check "$FIXTURE_URL/redirect-backslash-network"
    [ "$status" -eq 11 ]
    run_check "$FIXTURE_URL/redirect-slash-backslash"
    [ "$status" -eq 11 ]
}

@test "unconditional 304 has no usable representation and exits 12" {
    run_check "$FIXTURE_URL/not-modified"
    [ "$status" -eq 12 ]
}

@test "renderer permits only numeric loopback plaintext gateway addresses" {
    local directory="$BATS_TEST_TMPDIR/gateway-addresses"
    TEST_GATEWAY_ADDR='http://192.0.2.1:18081'
    render_environment "$directory"
    [ "$status" -ne 0 ]
    TEST_GATEWAY_ADDR='http://gateway.internal:18081'
    render_environment "$directory"
    [ "$status" -ne 0 ]
    TEST_GATEWAY_ADDR='http://[2001:db8::1]:18081'
    render_environment "$directory"
    [ "$status" -ne 0 ]
    TEST_GATEWAY_ADDR='https://127.0.0.1:18081'
    render_environment "$directory"
    [ "$status" -ne 0 ]

    TEST_GATEWAY_ADDR='127.255.255.254:18081'
    render_environment "$directory"
    [ "$status" -eq 0 ]
    TEST_GATEWAY_ADDR='http://[::1]:18081'
    render_environment "$directory"
    [ "$status" -eq 0 ]
    run caddy validate --config "$directory/Caddyfile"
    [ "$status" -eq 0 ]
}

@test "broken same-origin main resource exits 12" {
    run_check "$FIXTURE_URL/broken-resource"
    [ "$status" -eq 12 ]
}

@test "resource parsing is bounded and ignores external and non-fetchable references" {
    run_check "$FIXTURE_URL/site"
    [ "$status" -eq 0 ]
    run_check "$FIXTURE_URL/external-resources"
    [ "$status" -eq 0 ]
    run_check "$FIXTURE_URL/capped-resources"
    [ "$status" -eq 0 ]
}
