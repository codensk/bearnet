#!/usr/bin/env bash

# shellcheck source=installer/tests/test_helper.bash
source "$BATS_TEST_DIRNAME/test_helper.bash"

TASK4_ROOT_DIR=$(cd -- "$BATS_TEST_DIRNAME/../.." && pwd)
TASK4_PIDS=()

setup() {
    export INSTALLER_LIB_DIR="$BATS_TEST_DIRNAME/../lib"
    export INSTALLER_ENTRYPOINT="$BATS_TEST_DIRNAME/../install.sh"
    export BEARNET_STATE_ROOT="$BATS_TEST_TMPDIR/state"
    export BEARNET_CONFIG_ROOT="$BATS_TEST_TMPDIR/config"
    export BEARNET_LOG_ROOT="$BATS_TEST_TMPDIR/log"
    export TEST_SCRIPT="$BATS_TEST_TMPDIR/script.sh"
    export DNS_ZONE_FILE="$BATS_TEST_TMPDIR/dns-zone.json"
    export DNS_PORT_FILE="$BATS_TEST_TMPDIR/dns-port"
    export TASK4_ROOT_DIR
    umask 077
    printf '{}\n' >"$DNS_ZONE_FILE"
    python3 "$BATS_TEST_DIRNAME/fixtures/dns_server.py" \
        --port-file "$DNS_PORT_FILE" --zone-file "$DNS_ZONE_FILE" &
    TASK4_PIDS+=("$!")
    wait_for_file "$DNS_PORT_FILE"
    export BEARNET_DNS_SERVER=127.0.0.1
    export BEARNET_DNS_PORT="$(<"$DNS_PORT_FILE")"
    export BEARNET_DNS_TIMEOUT=1
    if [[ ${TASK4_WITH_TLS:-0} == 1 ]]; then
        start_tls_fixture
    fi
}

teardown() {
    local pid
    for pid in "${TASK4_PIDS[@]}"; do
        kill "$pid" 2>/dev/null || true
    done
    for pid in "${TASK4_PIDS[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
}

wait_for_file() {
    local path=$1
    local attempt
    for attempt in {1..100}; do
        [[ -s $path ]] && return 0
        sleep 0.03
    done
    printf 'Fixture did not create %s\n' "$path" >&2
    return 1
}

make_task4_script() {
    make_script <<'SCRIPT'
source "$INSTALLER_LIB_DIR/dns.sh"
source "$INSTALLER_LIB_DIR/ports.sh"
source "$INSTALLER_LIB_DIR/decoy.sh"
source "$INSTALLER_LIB_DIR/caddy.sh"
source "$INSTALLER_LIB_DIR/questions.sh"
SCRIPT
    cat >>"$TEST_SCRIPT"
}

start_tls_fixture() {
    export FIXTURE_CERT="$BATS_TEST_TMPDIR/decoy-cert.pem"
    export FIXTURE_KEY="$BATS_TEST_TMPDIR/decoy-key.pem"
    export FIXTURE_PORT_FILE="$BATS_TEST_TMPDIR/decoy-port"
    openssl req -x509 -newkey rsa:2048 -sha256 -days 1 -nodes \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "extendedKeyUsage=serverAuth" \
        -keyout "$FIXTURE_KEY" -out "$FIXTURE_CERT" >/dev/null 2>&1
    python3 "$TASK4_ROOT_DIR/tests/decoy/helpers/decoy_server.py" \
        --certificate "$FIXTURE_CERT" --key "$FIXTURE_KEY" \
        --port-file "$FIXTURE_PORT_FILE" &
    TASK4_PIDS+=("$!")
    wait_for_file "$FIXTURE_PORT_FILE"
    export FIXTURE_URL="https://localhost:$(<"$FIXTURE_PORT_FILE")"
    export CURL_CA_BUNDLE="$FIXTURE_CERT"
}

start_plaintext_fixture() {
    export PLAINTEXT_PORT_FILE="$BATS_TEST_TMPDIR/plaintext-port"
    python3 "$TASK4_ROOT_DIR/tests/decoy/helpers/decoy_server.py" --plaintext \
        --certificate "$FIXTURE_CERT" --key "$FIXTURE_KEY" \
        --port-file "$PLAINTEXT_PORT_FILE" &
    TASK4_PIDS+=("$!")
    wait_for_file "$PLAINTEXT_PORT_FILE"
    export PLAINTEXT_PORT="$(<"$PLAINTEXT_PORT_FILE")"
}

free_port() {
    local family=${1:-ipv4}
    python3 - "$family" <<'PY'
import socket
import sys
family = socket.AF_INET if sys.argv[1] == "ipv4" else socket.AF_INET6
address = "127.0.0.1" if family == socket.AF_INET else "::1"
with socket.socket(family, socket.SOCK_STREAM) as sock:
    sock.bind((address, 0))
    print(sock.getsockname()[1])
PY
}

start_socket_holder() {
    local family=$1
    local protocol=$2
    local port=${3:-0}
    local port_file="$BATS_TEST_TMPDIR/$family-$protocol-port"
    local -a arguments=(--family "$family" --protocol "$protocol" --port "$port" --port-file "$port_file")
    if [[ ${4:-} == reuse ]]; then
        arguments+=(--reuse-port)
    fi
    python3 "$BATS_TEST_DIRNAME/fixtures/socket_holder.py" "${arguments[@]}" &
    TASK4_PIDS+=("$!")
    wait_for_file "$port_file"
    HELD_PORT="$(<"$port_file")"
}

render_fixture_environment() {
    local destination=$1
    mkdir -p "$(dirname "$destination")/caddy"
    cp "$TASK4_ROOT_DIR"/deploy/caddy/*.snippet "$(dirname "$destination")/caddy/"
    run env \
        BEARNET_DOMAIN="${TEST_DOMAIN:-}" \
        BEARNET_HTTPS_PORT="${TEST_HTTPS_PORT:-18443}" \
        BEARNET_ADMIN_HTTPS_PORT="${TEST_ADMIN_HTTPS_PORT:-}" \
        BEARNET_GATEWAY_ADDR="${TEST_GATEWAY_ADDR:-http://127.0.0.1:18081}" \
        BEARNET_WEBSOCKET_PATH="${TEST_WEBSOCKET_PATH:-/private-relay}" \
        BEARNET_DECOY_URL="${TEST_DECOY_URL:-$FIXTURE_URL}" \
        BEARNET_ADMIN_PORT="${TEST_CONTROL_PORT:-18444}" \
        BEARNET_BIND_ADDRESSES="${TEST_BIND_ADDRESSES:-}" \
        BEARNET_ACME_CA="${TEST_ACME_CA:-}" \
        BEARNET_ACME_CA_ROOT="${TEST_ACME_CA_ROOT:-}" \
        "$TASK4_ROOT_DIR/scripts/render-caddyfile.sh" "$destination"
}
