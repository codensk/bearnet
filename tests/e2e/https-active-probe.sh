#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib/netns.sh"

if [[ -z ${BEARNET_PROBE_FRONTEND_URL:-} ]]; then
    exec "$SCRIPT_DIR/https-vpn.sh" --probe-only
fi

NAMESPACE=$BEARNET_PROBE_NAMESPACE
FRONTEND_URL=$BEARNET_PROBE_FRONTEND_URL
FRONTEND_CERT=$BEARNET_PROBE_FRONTEND_CERT
DECOY_URL=$BEARNET_PROBE_DECOY_URL
DECOY_CERT=$BEARNET_PROBE_DECOY_CERT
PRIVATE_PATH=$BEARNET_PROBE_PRIVATE_PATH
TOKEN=$BEARNET_PROBE_CREDENTIAL
WRONG_TOKEN='YmFkLWNyZWRlbnRpYWwtdGhhdC1pcy0zMi1ieXRlcyE='
WORK_DIR=$BEARNET_PROBE_WORK_DIR
PROBE_OUTPUT=$WORK_DIR/probe-output
CADDY_LOG=$BEARNET_PROBE_CADDY_LOG
FIXTURE_LOG=$BEARNET_PROBE_FIXTURE_LOG
mkdir -p "$PROBE_OUTPUT"

in_ns() {
    ip netns exec "$NAMESPACE" "$@"
}

header_value() {
    local name=$1
    local file=$2
    awk -F ': ' 'tolower($1) == tolower(name) { gsub("\\r", "", $2); print $2; exit }' \
        "name=$name" "$file"
}

fetch() {
    local name=$1
    local certificate=$2
    local url=$3
    local method=$4
    shift 4
    if ! in_ns curl -q --noproxy '*' --silent --max-time 10 \
        --cacert "$certificate" --request "$method" \
        --dump-header "$PROBE_OUTPUT/$name.headers" \
        --output "$PROBE_OUTPUT/$name.body" \
        --write-out '%{http_code}' "$@" "$url" \
        >"$PROBE_OUTPUT/$name.status" 2>"$PROBE_OUTPUT/$name.stderr"; then
        netns_error "active probe request failed: $name"
        return 1
    fi
}

assert_decoy_response() {
    local name=$1
    local path=$2
    local credential=$3
    local method=$4
    shift 4
    local headers=("$@")
    local frontend_headers=("${headers[@]}")
    if [[ $credential != '-' ]]; then
        frontend_headers+=("Authorization: Bearer $credential")
    fi
    local header_arguments=()
    local header
    for header in "${headers[@]}"; do
        header_arguments+=(--header "$header")
    done
    fetch "direct-$name" "$DECOY_CERT" "$DECOY_URL$path" "$method" \
        "${header_arguments[@]}"
    header_arguments=()
    for header in "${frontend_headers[@]}"; do
        header_arguments+=(--header "$header")
    done
    fetch "frontend-$name" "$FRONTEND_CERT" "$FRONTEND_URL$path" "$method" \
        "${header_arguments[@]}"

    if [[ $(<"$PROBE_OUTPUT/direct-$name.status") != 200 ]] || \
        [[ $(<"$PROBE_OUTPUT/direct-$name.body") != decoy-ok ]]; then
        netns_error "direct decoy positive control failed: $name"
        return 1
    fi
    if ! cmp -s "$PROBE_OUTPUT/direct-$name.status" "$PROBE_OUTPUT/frontend-$name.status" || \
        ! cmp -s "$PROBE_OUTPUT/direct-$name.body" "$PROBE_OUTPUT/frontend-$name.body"; then
        netns_error "decoy status/body mismatch: $name"
        return 1
    fi
    if [[ $(header_value Cache-Control "$PROBE_OUTPUT/direct-$name.headers") != \
        'public, max-age=60' ]] || \
        [[ $(header_value Pragma "$PROBE_OUTPUT/direct-$name.headers") != public ]] || \
        [[ $(header_value Expires "$PROBE_OUTPUT/direct-$name.headers") != \
        'Wed, 01 Jan 2031 00:00:00 GMT' ]]; then
        netns_error "cacheable decoy fixture changed: $name"
        return 1
    fi
    if ! python3 "$SCRIPT_DIR/../decoy/helpers/compare_headers.py" --exclude-transport \
        "$PROBE_OUTPUT/direct-$name.headers" "$PROBE_OUTPUT/frontend-$name.headers"; then
        netns_error "decoy stable safe-header mismatch: $name"
        return 1
    fi
    if [[ $path == "$PRIVATE_PATH" ]]; then
        if ! cmp -s "$PROBE_OUTPUT/direct-random-path.status" \
            "$PROBE_OUTPUT/frontend-$name.status" || \
            ! cmp -s "$PROBE_OUTPUT/direct-random-path.body" \
            "$PROBE_OUTPUT/frontend-$name.body" || \
            ! python3 "$SCRIPT_DIR/../decoy/helpers/compare_headers.py" --exclude-transport \
            "$PROBE_OUTPUT/direct-$name.headers" "$PROBE_OUTPUT/frontend-$name.headers" \
            "$PROBE_OUTPUT/direct-random-path.headers" \
            "$PROBE_OUTPUT/frontend-random-path.headers" || \
            ! python3 "$SCRIPT_DIR/../decoy/helpers/compare_headers.py" \
            "$PROBE_OUTPUT/frontend-$name.headers" \
            "$PROBE_OUTPUT/frontend-random-path.headers"; then
            netns_error "private/random decoy equivalence mismatch: $name"
            return 1
        fi
    fi
}

assert_logs_redacted() {
    local file
    for file in "$@"; do
        if [[ ! -r $file ]]; then
            netns_error "cannot inspect frontend/gateway log"
            return 1
        fi
        if grep -Fqe "$TOKEN" "$file" || grep -Fqe "$WRONG_TOKEN" "$file" || \
            grep -Fqe "$PRIVATE_PATH" "$file" || grep -iqe 'Authorization' "$file"; then
            netns_error "credential or private path appeared in frontend/gateway logs"
            return 1
        fi
    done
}

umask 077
WS_HEADERS=(
    'Upgrade: websocket'
    'Connection: Upgrade'
    'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=='
    'Sec-WebSocket-Version: 13'
    'Sec-WebSocket-Protocol: bearnet.v1'
)
RANDOM_PATH="/$(python3 -c 'import uuid; print(uuid.uuid4())')"
assert_decoy_response browser / '-' GET \
    'User-Agent: Mozilla/5.0' 'Accept: text/html,application/xhtml+xml'
assert_decoy_response random-path "$RANDOM_PATH" "$TOKEN" GET "${WS_HEADERS[@]}"
assert_decoy_response wrong-credential "$PRIVATE_PATH" "$WRONG_TOKEN" GET "${WS_HEADERS[@]}"
assert_decoy_response missing-credential "$PRIVATE_PATH" - GET "${WS_HEADERS[@]}"
assert_decoy_response wrong-method "$PRIVATE_PATH" "$TOKEN" POST "${WS_HEADERS[@]}"
assert_decoy_response wrong-subprotocol "$PRIVATE_PATH" "$TOKEN" GET \
    'Upgrade: websocket' 'Connection: Upgrade' \
    'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' 'Sec-WebSocket-Version: 13' \
    'Sec-WebSocket-Protocol: bearnet.v2'
assert_decoy_response wrong-nonce "$PRIVATE_PATH" "$TOKEN" GET \
    'Upgrade: websocket' 'Connection: Upgrade' 'Sec-WebSocket-Key: AA==' \
    'Sec-WebSocket-Version: 13' 'Sec-WebSocket-Protocol: bearnet.v1'
assert_decoy_response missing-nonce "$PRIVATE_PATH" "$TOKEN" GET \
    'Upgrade: websocket' 'Connection: Upgrade' 'Sec-WebSocket-Version: 13' \
    'Sec-WebSocket-Protocol: bearnet.v1'
assert_decoy_response missing-upgrade "$PRIVATE_PATH" "$TOKEN" GET \
    'Connection: Upgrade' 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
    'Sec-WebSocket-Version: 13' 'Sec-WebSocket-Protocol: bearnet.v1'
assert_decoy_response wrong-upgrade "$PRIVATE_PATH" "$TOKEN" GET \
    'Upgrade: h2c' 'Connection: Upgrade' 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
    'Sec-WebSocket-Version: 13' 'Sec-WebSocket-Protocol: bearnet.v1'
assert_decoy_response missing-connection "$PRIVATE_PATH" "$TOKEN" GET \
    'Upgrade: websocket' 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
    'Sec-WebSocket-Version: 13' 'Sec-WebSocket-Protocol: bearnet.v1'
assert_decoy_response wrong-connection "$PRIVATE_PATH" "$TOKEN" GET \
    'Upgrade: websocket' 'Connection: keep-alive' \
    'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
    'Sec-WebSocket-Version: 13' 'Sec-WebSocket-Protocol: bearnet.v1'

BEARNET_RAW_FRONTEND_CERT=$FRONTEND_CERT \
BEARNET_RAW_PRIVATE_PATH=$PRIVATE_PATH \
BEARNET_RAW_CREDENTIAL=$TOKEN \
in_ns python3 - <<'PY'
import os
import socket
import ssl

certificate = os.environ["BEARNET_RAW_FRONTEND_CERT"]
path = os.environ["BEARNET_RAW_PRIVATE_PATH"]
credential = os.environ["BEARNET_RAW_CREDENTIAL"]
context = ssl.create_default_context(cafile=certificate)
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.maximum_version = ssl.TLSVersion.TLSv1_3


def read_exact(stream, length, allow_eof=False):
    data = b""
    while len(data) < length:
        chunk = stream.recv(length - len(data))
        if not chunk:
            if allow_eof and not data:
                return None
            raise AssertionError("truncated WebSocket close")
        data += chunk
    return data


def malformed_exchange(opcode, payload, masked):
    with socket.create_connection(("localhost", 443), timeout=5) as raw:
        raw.settimeout(5)
        with context.wrap_socket(raw, server_hostname="localhost") as stream:
            request = (
                f"GET {path} HTTP/1.1\r\n"
                "Host: localhost\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                "Sec-WebSocket-Protocol: bearnet.v1\r\n"
                f"Authorization: Bearer {credential}\r\n\r\n"
            )
            stream.sendall(request.encode())
            response = b""
            while b"\r\n\r\n" not in response:
                chunk = stream.recv(4096)
                assert chunk, "valid upgrade closed before response"
                response += chunk
                assert len(response) <= 16384, "oversized upgrade response"
            status = response.split(b"\r\n", 1)[0]
            assert b" 101 " in status, "valid upgrade did not switch protocols"
            assert b"sec-websocket-protocol: bearnet.v1" in response.lower()
            if masked:
                mask = b"\x11\x22\x33\x44"
                encoded = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
                stream.sendall(bytes((0x80 | opcode, 0x80 | len(payload))) + mask + encoded)
            else:
                stream.sendall(bytes((0x80 | opcode, len(payload))) + payload)
            header = read_exact(stream, 2, allow_eof=True)
            if header is None:
                return
            assert header[0] & 0x0F == 8, "malformed input produced application data"
            length = header[1] & 0x7F
            assert length < 126, "unexpected extended close length"
            read_exact(stream, length)


malformed_exchange(1, b"not-a-bearnet-message", True)
malformed_exchange(2, b"\x00", False)
PY

printf 'Authorization: Bearer %s %s\n' "$TOKEN" "$PRIVATE_PATH" \
    >"$PROBE_OUTPUT/log-detector-control"
if assert_logs_redacted "$PROBE_OUTPUT/log-detector-control" >/dev/null 2>&1; then
    netns_error "log-redaction positive control was not detected"
    exit 1
fi
rm -f "$PROBE_OUTPUT/log-detector-control"
assert_logs_redacted "$CADDY_LOG" "$FIXTURE_LOG"
rm -rf -- "$PROBE_OUTPUT"
printf '[probe] PASS: browser/decoy equivalence, malformed frames, and log redaction\n'
