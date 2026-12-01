#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd -- "$SCRIPT_DIR/../.." && pwd)
WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/bearnet-decoy-smoke.XXXXXX")
PIDS=()

cleanup() {
    local status=$?
    trap - EXIT INT TERM
    for pid in "${PIDS[@]}"; do
        kill "$pid" 2>/dev/null || true
    done
    for pid in "${PIDS[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
    rm -rf -- "$WORK_DIR"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'printf "[smoke] failed at line %s\n" "$LINENO" >&2' ERR

for command in caddy cargo curl openssl python3; do
    command -v "$command" >/dev/null
 done

free_port() {
    python3 - <<'PY'
import socket
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
}

wait_for_tcp() {
    python3 - "$1" <<'PY'
import socket
import sys
import time
port = int(sys.argv[1])
deadline = time.monotonic() + 120
while time.monotonic() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
            raise SystemExit(0)
    except OSError:
        time.sleep(0.1)
raise SystemExit(1)
PY
}

header_value() {
    local name=$1
    local file=$2
    awk -F ': ' 'tolower($1) == tolower(name) { gsub("\\r", "", $2); print $2; exit }' \
        "name=$name" "$file"
}

umask 077
FIXTURE_CERT="$WORK_DIR/decoy-cert.pem"
FIXTURE_KEY="$WORK_DIR/decoy-key.pem"
FIXTURE_PORT_FILE="$WORK_DIR/decoy-port"
openssl req -x509 -newkey rsa:2048 -sha256 -days 1 -nodes \
    -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "extendedKeyUsage=serverAuth" \
    -keyout "$FIXTURE_KEY" -out "$FIXTURE_CERT" >/dev/null 2>&1
python3 "$SCRIPT_DIR/helpers/decoy_server.py" \
    --certificate "$FIXTURE_CERT" --key "$FIXTURE_KEY" \
    --port-file "$FIXTURE_PORT_FILE" &
DECOY_PID=$!
PIDS+=("$DECOY_PID")
for _ in $(seq 1 100); do
    [[ -s $FIXTURE_PORT_FILE ]] && break
    sleep 0.05
done
[[ -s $FIXTURE_PORT_FILE ]]
DECOY_PORT=$(<"$FIXTURE_PORT_FILE")
DECOY_URL="https://localhost:$DECOY_PORT"
GATEWAY_DECOY_PORT_FILE="$WORK_DIR/gateway-decoy-port"
python3 "$SCRIPT_DIR/helpers/decoy_server.py" --plaintext \
    --certificate "$FIXTURE_CERT" --key "$FIXTURE_KEY" \
    --port-file "$GATEWAY_DECOY_PORT_FILE" &
PIDS+=("$!")
for _ in $(seq 1 100); do
    [[ -s $GATEWAY_DECOY_PORT_FILE ]] && break
    sleep 0.05
done
[[ -s $GATEWAY_DECOY_PORT_FILE ]]
GATEWAY_DECOY_URL="http://127.0.0.1:$(<"$GATEWAY_DECOY_PORT_FILE")"
GATEWAY_PORT=$(free_port)
CADDY_PORT=$(free_port)
PRIVATE_PATH=/private-relay
TOKEN='MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY='

GATEWAY_DIR="$WORK_DIR/gateway"
mkdir -p "$GATEWAY_DIR/src"
cat >"$GATEWAY_DIR/Cargo.toml" <<EOF
[package]
name = "bearnet-caddy-smoke"
version = "0.0.0"
edition = "2021"

[dependencies]
bearnet-gateway = { path = "$ROOT_DIR/crates/gateway" }
bearnet-protocol = { path = "$ROOT_DIR/crates/protocol" }
sha2 = "0.10"
tokio = { version = "1", features = ["macros", "net", "rt-multi-thread"] }
tokio-util = { version = "0.7", features = ["rt"] }
uuid = "1"
url = "2"
EOF
cat >"$GATEWAY_DIR/src/main.rs" <<'RS'
use bearnet_gateway::{run_gateway, GatewayConfig, MAX_FRAME_BYTES};
use bearnet_protocol::ProfileId;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, env, net::SocketAddr, sync::Arc};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

#[tokio::main]
async fn main() {
    let listen: SocketAddr = env::var("BEARNET_SMOKE_LISTEN").unwrap().parse().unwrap();
    let decoy = Url::parse(&env::var("BEARNET_SMOKE_DECOY_URL").unwrap()).unwrap();
    let token = env::var("BEARNET_SMOKE_TOKEN").unwrap();
    let upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let tunnel_upstream = upstream.local_addr().unwrap();
    let echo = Arc::clone(&upstream);
    tokio::spawn(async move {
        let mut buffer = [0_u8; 65_535];
        loop {
            let (length, peer) = echo.recv_from(&mut buffer).await.unwrap();
            echo.send_to(&buffer[..length], peer).await.unwrap();
        }
    });
    let credentials = HashMap::from([(
        Sha256::digest(token.as_bytes()).into(),
        ProfileId(Uuid::from_u128(0x00112233445566778899aabbccddeeff)),
    )]);
    run_gateway(
        GatewayConfig {
            listen,
            websocket_path: env::var("BEARNET_SMOKE_PATH").unwrap(),
            credential_hashes: credentials,
            decoy_upstream: decoy,
            tunnel_upstream,
            max_frame_bytes: MAX_FRAME_BYTES,
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
}
RS
CARGO_TARGET_DIR="$ROOT_DIR/target" cargo build --quiet \
    --manifest-path "$GATEWAY_DIR/Cargo.toml" >"$WORK_DIR/gateway-build.log" 2>&1
env BEARNET_SMOKE_LISTEN="127.0.0.1:$GATEWAY_PORT" \
    BEARNET_SMOKE_DECOY_URL="$GATEWAY_DECOY_URL" \
    BEARNET_SMOKE_PATH="$PRIVATE_PATH" \
    BEARNET_SMOKE_TOKEN="$TOKEN" \
    "$ROOT_DIR/target/debug/bearnet-caddy-smoke" >"$WORK_DIR/gateway.log" 2>&1 &
GATEWAY_PID=$!
PIDS+=("$GATEWAY_PID")
wait_for_tcp "$GATEWAY_PORT"

mkdir -p "$WORK_DIR/frontend/caddy"
cp "$ROOT_DIR"/deploy/caddy/*.snippet "$WORK_DIR/frontend/caddy/"
RENDER_OUTPUT=$(env \
    BEARNET_DOMAIN= \
    BEARNET_HTTPS_PORT="$CADDY_PORT" \
    BEARNET_GATEWAY_ADDR="http://127.0.0.1:$GATEWAY_PORT" \
    BEARNET_WEBSOCKET_PATH="$PRIVATE_PATH" \
    BEARNET_DECOY_URL="$DECOY_URL" \
    BEARNET_ADMIN_PORT=18444 \
    "$ROOT_DIR/scripts/render-caddyfile.sh" "$WORK_DIR/frontend/Caddyfile")
[[ $RENDER_OUTPUT =~ ^BEARNET_CERTIFICATE_SHA256=[0-9a-f]{64}$ ]]
EXPECTED_FINGERPRINT=${RENDER_OUTPUT#*=}
FRONTEND_CERT="$WORK_DIR/frontend/bearnet-self-signed.pem"
FRONTEND_URL="https://localhost:$CADDY_PORT"
env SSL_CERT_FILE="$FIXTURE_CERT" caddy run \
    --config "$WORK_DIR/frontend/Caddyfile" >"$WORK_DIR/caddy.log" 2>&1 &
PIDS+=("$!")
for _ in $(seq 1 300); do
    if curl --silent --fail --cacert "$FRONTEND_CERT" \
        "$FRONTEND_URL/" >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done

curl --silent --show-error --fail --cacert "$FRONTEND_CERT" \
    --dump-header "$WORK_DIR/browser.headers" --output "$WORK_DIR/browser.body" \
    "$FRONTEND_URL/"
[[ $(<"$WORK_DIR/browser.body") == decoy-ok ]]
[[ $(header_value X-Decoy "$WORK_DIR/browser.headers") == present ]]

curl --silent --show-error --fail --cacert "$FRONTEND_CERT" \
    --header "Authorization: Bearer $TOKEN" --output "$WORK_DIR/request-info.body" \
    "$FRONTEND_URL/request-info"
[[ $(<"$WORK_DIR/request-info.body") == *"host=localhost:$DECOY_PORT"* ]]
[[ $(<"$WORK_DIR/request-info.body") == *"authorization=absent"* ]]

curl --silent --show-error --fail --cacert "$FRONTEND_CERT" \
    --dump-header "$WORK_DIR/hop.headers" --output /dev/null "$FRONTEND_URL/hop"
if grep -Eiq '^(Connection|Keep-Alive|X-Hop):' "$WORK_DIR/hop.headers"; then
    exit 1
fi

curl --silent --show-error --fail --cacert "$FIXTURE_CERT" \
    --output "$WORK_DIR/large.direct" "$DECOY_URL/large"
curl --silent --show-error --fail --cacert "$FRONTEND_CERT" \
    --output "$WORK_DIR/large.proxied" "$FRONTEND_URL/large"
cmp "$WORK_DIR/large.direct" "$WORK_DIR/large.proxied"

curl --silent --show-error --fail --no-buffer --cacert "$FRONTEND_CERT" \
    --output "$WORK_DIR/stream.body" "$FRONTEND_URL/stream" &
STREAM_PID=$!
PIDS+=("$STREAM_PID")
for _ in $(seq 1 20); do
    grep -q '^first$' "$WORK_DIR/stream.body" 2>/dev/null && break
    sleep 0.05
done
grep -q '^first$' "$WORK_DIR/stream.body"
if grep -q '^second$' "$WORK_DIR/stream.body"; then
    exit 1
fi
wait "$STREAM_PID"

DIRECT_STATUS=$(curl --silent --cacert "$FIXTURE_CERT" --request POST \
    --dump-header "$WORK_DIR/direct.headers" --output "$WORK_DIR/direct.body" \
    --write-out '%{http_code}' "$DECOY_URL$PRIVATE_PATH")
INVALID_STATUS=$(curl --silent --cacert "$FRONTEND_CERT" \
    --request POST --header "Authorization: Bearer $TOKEN" \
    --dump-header "$WORK_DIR/invalid.headers" --output "$WORK_DIR/invalid.body" \
    --write-out '%{http_code}' "$FRONTEND_URL$PRIVATE_PATH")
if [[ $INVALID_STATUS != "$DIRECT_STATUS" ]]; then
    printf '[smoke] invalid-gateway status %s differs from direct status %s\n' \
        "$INVALID_STATUS" "$DIRECT_STATUS" >&2
    exit 1
fi
cmp "$WORK_DIR/direct.body" "$WORK_DIR/invalid.body"
RANDOM_DIRECT_STATUS=$(curl --silent --cacert "$FIXTURE_CERT" --request POST \
    --dump-header "$WORK_DIR/random-direct.headers" --output "$WORK_DIR/random-direct.body" \
    --write-out '%{http_code}' "$DECOY_URL/random-control")
RANDOM_STATUS=$(curl --silent --cacert "$FRONTEND_CERT" --request POST \
    --header "Authorization: Bearer $TOKEN" \
    --dump-header "$WORK_DIR/random.headers" --output "$WORK_DIR/random.body" \
    --write-out '%{http_code}' "$FRONTEND_URL/random-control")
[[ $RANDOM_DIRECT_STATUS == "$DIRECT_STATUS" ]]
[[ $RANDOM_STATUS == "$DIRECT_STATUS" ]]
cmp "$WORK_DIR/direct.body" "$WORK_DIR/random-direct.body"
cmp "$WORK_DIR/direct.body" "$WORK_DIR/random.body"
python3 "$SCRIPT_DIR/helpers/compare_headers.py" --exclude-transport \
    "$WORK_DIR/direct.headers" "$WORK_DIR/invalid.headers" \
    "$WORK_DIR/random-direct.headers" "$WORK_DIR/random.headers"
python3 "$SCRIPT_DIR/helpers/compare_headers.py" \
    "$WORK_DIR/invalid.headers" "$WORK_DIR/random.headers"
for file in direct invalid random-direct random; do
    [[ $(header_value Cache-Control "$WORK_DIR/$file.headers") == 'public, max-age=60' ]]
    [[ $(header_value Pragma "$WORK_DIR/$file.headers") == public ]]
    [[ $(header_value Expires "$WORK_DIR/$file.headers") == \
        'Wed, 01 Jan 2031 00:00:00 GMT' ]]
done

env BEARNET_SMOKE_FRONTEND_CERT="$FRONTEND_CERT" \
    BEARNET_SMOKE_FRONTEND_PORT="$CADDY_PORT" \
    BEARNET_SMOKE_PATH="$PRIVATE_PATH" BEARNET_SMOKE_TOKEN="$TOKEN" \
    python3 - <<'PY'
import os
import socket
import ssl

context = ssl.create_default_context(cafile=os.environ["BEARNET_SMOKE_FRONTEND_CERT"])
with socket.create_connection(("127.0.0.1", int(os.environ["BEARNET_SMOKE_FRONTEND_PORT"]))) as raw:
    with context.wrap_socket(raw, server_hostname="localhost") as stream:
        request = (
            f"GET {os.environ['BEARNET_SMOKE_PATH']} HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Sec-WebSocket-Protocol: bearnet.v1\r\n"
            f"Authorization: Bearer {os.environ['BEARNET_SMOKE_TOKEN']}\r\n\r\n"
        )
        stream.sendall(request.encode())
        response = b""
        while b"\r\n\r\n" not in response:
            response += stream.recv(4096)
        headers = response.decode("latin1").lower()
        assert " 101 " in headers.split("\r\n", 1)[0]
        assert "sec-websocket-protocol: bearnet.v1" in headers

        payload = b"bearnet-smoke"
        mask = b"\x11\x22\x33\x44"
        masked = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
        stream.sendall(bytes((0x82, 0x80 | len(payload))) + mask + masked)
        frame = stream.recv(2)
        assert len(frame) == 2 and frame[0] == 0x82 and frame[1] == len(payload)
        echoed = b""
        while len(echoed) < len(payload):
            echoed += stream.recv(len(payload) - len(echoed))
        assert echoed == payload
PY

ACTUAL_FINGERPRINT=$(openssl s_client -connect "localhost:$CADDY_PORT" \
    -servername localhost </dev/null 2>/dev/null | \
    openssl x509 -outform DER 2>/dev/null | openssl dgst -sha256 -hex | awk '{print $NF}')
[[ $ACTUAL_FINGERPRINT == "$EXPECTED_FINGERPRINT" ]]

if curl --silent --fail --cacert "$FRONTEND_CERT" --tlsv1.2 --tls-max 1.2 \
    "$FRONTEND_URL/" >/dev/null 2>&1; then
    exit 1
fi
if curl --silent --fail --max-time 2 "http://localhost:$CADDY_PORT/" >/dev/null 2>&1; then
    exit 1
fi
kill "$GATEWAY_PID"
wait "$GATEWAY_PID" 2>/dev/null || true
GATEWAY_ERROR_STATUS=$(curl --silent --max-time 15 --cacert "$FRONTEND_CERT" \
    --request POST --header "Authorization: Bearer $TOKEN" \
    --header "Referer: https://frontend$PRIVATE_PATH?profile=gateway-referer-marker" \
    --dump-header "$WORK_DIR/gateway-error.headers" \
    --output /dev/null --write-out '%{http_code}' \
    "$FRONTEND_URL$PRIVATE_PATH?profile=gateway-referer-marker")
[[ $GATEWAY_ERROR_STATUS == 502 ]]
if grep -Fqe "$TOKEN" "$WORK_DIR/caddy.log" || \
    grep -Fqe "$PRIVATE_PATH" "$WORK_DIR/caddy.log" || \
    grep -Fqe 'gateway-referer-marker' "$WORK_DIR/caddy.log" || \
    grep -Fqe '"headers"' "$WORK_DIR/caddy.log" || \
    grep -iqe 'Authorization' "$WORK_DIR/caddy.log"; then
    printf '[smoke] Caddy logged gateway-error request headers\n' >&2
    exit 1
fi

kill "$DECOY_PID"
wait "$DECOY_PID" 2>/dev/null || true
DECOY_ERROR_STATUS=$(curl --silent --max-time 15 --cacert "$FRONTEND_CERT" \
    --header "Authorization: Bearer $TOKEN" \
    --header "Referer: https://frontend$PRIVATE_PATH?profile=decoy-referer-marker" \
    --dump-header "$WORK_DIR/decoy-error.headers" \
    --output /dev/null --write-out '%{http_code}' "$FRONTEND_URL/ordinary")
[[ $DECOY_ERROR_STATUS == 502 ]]
python3 "$SCRIPT_DIR/helpers/compare_headers.py" \
    "$WORK_DIR/gateway-error.headers" "$WORK_DIR/decoy-error.headers"
if grep -Fqe "$TOKEN" "$WORK_DIR/caddy.log" || \
    grep -Fqe "$PRIVATE_PATH" "$WORK_DIR/caddy.log" || \
    grep -Fqe 'decoy-referer-marker' "$WORK_DIR/caddy.log" || \
    grep -Fqe '"headers"' "$WORK_DIR/caddy.log" || \
    grep -iqe 'Authorization' "$WORK_DIR/caddy.log"; then
    printf '[smoke] Caddy logged decoy-error request headers\n' >&2
    exit 1
fi

printf '[smoke] decoy, gateway, TLS, streaming, and log-redaction checks passed\n'
