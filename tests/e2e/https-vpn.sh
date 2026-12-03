#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd -- "$SCRIPT_DIR/../.." && pwd)
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib/netns.sh"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib/capture.sh"

PROBE_ONLY=0
case ${1:-} in
    '') ;;
    --probe-only) PROBE_ONLY=1 ;;
    *) printf 'usage: %s [--probe-only]\n' "$0" >&2; exit 2 ;;
esac

CLIENT_NS=
SERVER_NS=
INTERNET_NS=
CLIENT_OUTER=bn8c-out
SERVER_OUTER=bn8s-out
SERVER_INNER=bn8s-net
INTERNET_INNER=bn8i-net
CLIENT_TUN=bn8ctun
SERVER_TUN=bn8stun
SERVER_PORT=51820
HTTPS_PORT=443
HTTP_PORT=8080
IPERF_PORT=5201
CLIENT_OUTER_IPV4=10.100.0.1
SERVER_OUTER_IPV4=10.100.0.2
SERVER_INNER_IPV4=10.200.0.1
INTERNET_IPV4=10.200.0.2
CLIENT_TUN_IPV4=10.10.0.2
SERVER_TUN_IPV4=10.10.0.1
INTERNET_IPV6=fd00:200::2
CLIENT_TUN_IPV6=fd00:10::2
SERVER_TUN_IPV6=fd00:10::1
MTU=1280
IPERF_DURATION=${BEARNET_IPERF_DURATION:-10}
CLI_BIN=${BEARNET_CLI_BIN:-$ROOT_DIR/target/debug/bearnet-cli}
SERVER_BIN=${BEARNET_SERVER_BIN:-$ROOT_DIR/target/debug/bearnet-server}
RUNTIME_DIR=$SCRIPT_DIR/.runtime
WORK_DIR=$RUNTIME_DIR/https-$$
FIXTURE_BIN=$WORK_DIR/fixture-target/debug/bearnet-e2e-decoy
PIDS=()
TOKEN=
PRIVATE_PATH=

log() {
    printf '[https-e2e] %s\n' "$*"
}

in_ns() {
    local namespace=$1
    shift
    ip netns exec "$namespace" "$@"
}

reset_scenario() {
    local result=0
    local pid namespace
    for pid in "${PIDS[@]}"; do
        stop_process "$pid" TERM || result=1
    done
    PIDS=()
    for namespace in "$CLIENT_NS" "$SERVER_NS" "$INTERNET_NS"; do
        if [[ -n $namespace ]]; then
            ip netns del "$namespace" 2>/dev/null || result=1
        fi
    done
    CLIENT_NS=
    SERVER_NS=
    INTERNET_NS=
    return "$result"
}

assert_no_owned_processes() {
    local processes
    processes=$(ps -eo args=)
    if [[ $processes == *"$WORK_DIR"* ]]; then
        netns_error "an owned test process survived scenario cleanup"
        return 1
    fi
}

cleanup() {
    local status=$?
    trap - EXIT INT TERM
    reset_scenario || status=1
    if [[ -n $WORK_DIR && $WORK_DIR == "$RUNTIME_DIR"/https-* ]]; then
        rm -rf -- "$WORK_DIR" || status=1
    fi
    if ((status == 0 && PROBE_ONLY == 1)); then
        log "PASS: standalone active-probe topology and cleanup"
    elif ((status == 0)); then
        log "PASS: HTTPS-only and Auto IPv4/IPv6 tunnel, probes, baseline, kill switch, and cleanup"
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'printf "[https-e2e] failed at line %s\n" "$LINENO" >&2' ERR

wait_for_link() {
    local namespace=$1
    local name=$2
    local owner_pid=$3
    for _ in {1..100}; do
        if in_ns "$namespace" ip link show dev "$name" >/dev/null 2>&1; then
            return 0
        fi
        if ! kill -0 "$owner_pid" 2>/dev/null; then
            netns_error "tunnel process exited before creating $name in $namespace"
            return 1
        fi
        sleep 0.05
    done
    netns_error "timed out waiting for TUN device"
    return 1
}

wait_for_http() {
    for _ in {1..100}; do
        if in_ns "$SERVER_NS" curl -q --noproxy '*' --fail --silent --max-time 1 \
            "http://$INTERNET_IPV4:$HTTP_PORT/" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.05
    done
    netns_error "HTTP server did not become ready"
    return 1
}

wait_for_iperf() {
    for _ in {1..100}; do
        if in_ns "$INTERNET_NS" ss -ltn | grep -q ":$IPERF_PORT"; then
            return 0
        fi
        sleep 0.05
    done
    netns_error "iperf3 server did not become ready"
    return 1
}

free_port() {
    in_ns "$1" python3 - <<'PY'
import socket
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
}

wait_for_tcp() {
    local namespace=$1
    local port=$2
    in_ns "$namespace" python3 - "$port" <<'PY'
import socket
import sys
import time
port = int(sys.argv[1])
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
            raise SystemExit(0)
    except OSError:
        time.sleep(0.05)
raise SystemExit(1)
PY
}

raw_key() {
    local der_file=$1
    tail -c 32 "$der_file" | od -An -tx1 -v | tr -d ' \n'
}

generate_identity() {
    local name=$1
    openssl genpkey -algorithm X25519 -outform DER \
        -out "$SCENARIO_DIR/$name-private.der" >/dev/null 2>&1
    openssl pkey -inform DER -in "$SCENARIO_DIR/$name-private.der" \
        -pubout -outform DER -out "$SCENARIO_DIR/$name-public.der" >/dev/null 2>&1
}

assert_tunnel_route() {
    local family=$1
    local destination=$2
    local route
    if ! route=$(in_ns "$CLIENT_NS" ip "$family" route get "$destination" 2>&1); then
        netns_error "cannot inspect tunnel route"
        return 1
    fi
    if [[ $route != *"dev $CLIENT_TUN"* ]]; then
        netns_error "test destination does not use the client TUN"
        return 1
    fi
}

assert_http_once() {
    local url=$1
    local response
    response=$(in_ns "$CLIENT_NS" curl -q --noproxy '*' --fail --silent \
        --max-time 2 "$url" 2>/dev/null) || return 1
    [[ $response == "bearnet-tunnel-ok" ]]
}

wait_for_tunnel_http() {
    for _ in {1..400}; do
        if assert_http_once "http://$INTERNET_IPV4:$HTTP_PORT/"; then
            return 0
        fi
        if ! kill -0 "$CLIENT_PID" 2>/dev/null; then
            netns_error "HTTPS client exited before the tunnel became ready"
            return 1
        fi
        sleep 0.05
    done
    netns_error "HTTPS tunnel did not become ready"
    return 1
}

assert_http() {
    local url=$1
    if ! assert_http_once "$url"; then
        netns_error "unexpected HTTP response through HTTPS tunnel"
        return 1
    fi
}

assert_no_direct_test_route() {
    local route
    if ! route=$(in_ns "$CLIENT_NS" ip route show exact "$INTERNET_IPV4/32" 2>&1); then
        netns_error "cannot verify direct baseline route removal"
        return 1
    fi
    if [[ -n $route ]]; then
        netns_error "direct test route remained after baseline cleanup"
        return 1
    fi
}

assert_private_material_not_served() {
    local name code
    for name in server-private.der client-private.der server.toml client.bearnet; do
        if ! code=$(in_ns "$CLIENT_NS" curl -q --noproxy '*' --silent --output /dev/null \
            --write-out '%{http_code}' --max-time 5 \
            "http://$INTERNET_IPV4:$HTTP_PORT/$name"); then
            netns_error "private-material HTTP negative control failed to execute"
            return 1
        fi
        if [[ $code != 404 ]]; then
            netns_error "private material is downloadable from the test docroot"
            return 1
        fi
    done
}

https_capture_counts() {
    local pcap_file=$1
    local client_address=$2
    local server_address=$3
    local live=${4:-}
    if [[ ! -r $pcap_file ]]; then
        netns_error "cannot read HTTPS capture"
        return 1
    fi
    if ! python3 - "$pcap_file" "$client_address" "$server_address" "$live" <<'PY'
import ipaddress
import struct
import sys

path, client, server = sys.argv[1:4]
live = len(sys.argv) > 4 and sys.argv[4] == "--live"
data = open(path, "rb").read()
if len(data) < 24:
    raise SystemExit("truncated pcap header")
endians = {
    b"\xd4\xc3\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\x3c\x4d": ">",
}
magic = data[:4]
if magic not in endians:
    raise SystemExit("unsupported pcap magic")
endian = endians[magic]
if struct.unpack(endian + "I", data[20:24])[0] != 1:
    raise SystemExit("capture is not Ethernet")
counts = {client: 0, server: 0}
offset = 24
markers = (b"GET /", b"bearnet-tunnel-ok", b"HTTP/1.0", b"HTTP/1.1")
while offset < len(data):
    if offset + 16 > len(data):
        if live:
            break
        raise SystemExit("truncated pcap packet header")
    _, _, _, length = struct.unpack(endian + "IIII", data[offset:offset + 16])
    offset += 16
    packet = data[offset:offset + length]
    if len(packet) != length:
        if live:
            break
        raise SystemExit("truncated pcap packet")
    offset += length
    if length < 34 or struct.unpack("!H", packet[12:14])[0] != 0x0800:
        continue
    ihl = (packet[14] & 0x0F) * 4
    if ihl < 20 or len(packet) < 14 + ihl + 20 or packet[23] != 6:
        continue
    total_length = struct.unpack("!H", packet[16:18])[0]
    source = str(ipaddress.ip_address(packet[26:30]))
    destination = str(ipaddress.ip_address(packet[30:34]))
    tcp = packet[14 + ihl:]
    source_port, destination_port = struct.unpack("!HH", tcp[:4])
    if 443 not in (source_port, destination_port):
        continue
    data_offset = (tcp[12] >> 4) * 4
    if data_offset < 20 or total_length < ihl + data_offset:
        raise SystemExit("invalid outer TCP shape")
    payload = tcp[data_offset:total_length - ihl]
    if any(marker in payload for marker in markers):
        raise SystemExit("cleartext HTTP marker in outer TCP payload")
    if payload and source in counts and destination in counts and source != destination:
        counts[source] += 1
print(counts[client], counts[server])
PY
    then
        netns_error "HTTPS capture validation failed"
        return 1
    fi
}

assert_https_exchange() {
    local url=$1
    local before after before_client before_server after_client after_server
    before=$(https_capture_counts "$SCENARIO_DIR/outer.pcap" \
        "$CLIENT_OUTER_IPV4" "$SERVER_OUTER_IPV4" --live)
    assert_http "$url"
    read -r before_client before_server <<<"$before"
    for _ in {1..40}; do
        after=$(https_capture_counts "$SCENARIO_DIR/outer.pcap" \
            "$CLIENT_OUTER_IPV4" "$SERVER_OUTER_IPV4" --live)
        read -r after_client after_server <<<"$after"
        if ((after_client > before_client && after_server > before_server)); then
            return 0
        fi
        sleep 0.05
    done
    netns_error "HTTP exchange did not grow both TCP/443 payload directions"
    return 1
}

run_iperf() {
    local output=$1
    shift
    # shellcheck disable=SC1091
    source "$RUNTIME_DIR/env"
    timeout --signal=TERM --kill-after=5 "$((IPERF_DURATION + 30))" \
        ip netns exec "$CLIENT_NS" iperf3 -c "$BEARNET_TEST_ENDPOINT" \
        -t "$IPERF_DURATION" "$@" >"$output" 2>&1
}

run_iperf_with_output() {
    local output=$1
    if ! run_iperf "$output"; then
        cat "$output"
        return 1
    fi
    cat "$output"
}

build_fixture() {
    local fixture=$WORK_DIR/fixture
    mkdir -p "$fixture/src"
    cp "$SCRIPT_DIR/lib/decoy-server.rs" "$fixture/src/main.rs"
    cat >"$fixture/Cargo.toml" <<EOF
[package]
name = "bearnet-e2e-decoy"
version = "0.0.0"
edition = "2021"

[workspace]

[dependencies]
bearnet-gateway = { path = "$ROOT_DIR/crates/gateway" }
bearnet-protocol = { path = "$ROOT_DIR/crates/protocol" }
rcgen = "0.13"
rustls = { version = "0.23", default-features = false, features = ["ring", "std"] }
sha2 = "0.10"
tokio = { version = "1", features = ["macros", "io-util", "net", "rt-multi-thread"] }
tokio-rustls = { version = "0.26", default-features = false, features = ["ring"] }
tokio-util = { version = "0.7", features = ["rt"] }
url = "2"
uuid = "1"
EOF
    CARGO_TARGET_DIR="$WORK_DIR/fixture-target" cargo build --quiet \
        --manifest-path "$fixture/Cargo.toml"
}

start_server() {
    setsid ip netns exec "$SERVER_NS" "$SERVER_BIN" run --config "$SERVER_CONFIG" \
        >"$SCENARIO_DIR/server.log" 2>&1 &
    SERVER_PID=$!
    PIDS+=("$SERVER_PID")
    wait_for_link "$SERVER_NS" "$SERVER_TUN" "$SERVER_PID"
    in_ns "$SERVER_NS" ip addr add "$SERVER_TUN_IPV4/32" dev "$SERVER_TUN"
    in_ns "$SERVER_NS" ip -6 addr add "$SERVER_TUN_IPV6/128" dev "$SERVER_TUN" nodad
    in_ns "$SERVER_NS" ip link set dev "$SERVER_TUN" up
    in_ns "$SERVER_NS" ip route add "$CLIENT_TUN_IPV4/32" dev "$SERVER_TUN"
    in_ns "$SERVER_NS" ip -6 route add "$CLIENT_TUN_IPV6/128" dev "$SERVER_TUN"
}

start_client() {
    local mode=$1
    setsid ip netns exec "$CLIENT_NS" "$CLI_BIN" connect --profile "$CLIENT_PROFILE" \
        --tun "$CLIENT_TUN" --mode "$mode" >"$SCENARIO_DIR/client.log" 2>&1 &
    CLIENT_PID=$!
    PIDS+=("$CLIENT_PID")
    wait_for_link "$CLIENT_NS" "$CLIENT_TUN" "$CLIENT_PID"
    in_ns "$CLIENT_NS" ip addr add "$CLIENT_TUN_IPV4/32" dev "$CLIENT_TUN"
    in_ns "$CLIENT_NS" ip -6 addr add "$CLIENT_TUN_IPV6/128" dev "$CLIENT_TUN" nodad
    in_ns "$CLIENT_NS" ip link set dev "$CLIENT_TUN" up
    in_ns "$CLIENT_NS" ip route add "$INTERNET_IPV4/32" dev "$CLIENT_TUN"
    in_ns "$CLIENT_NS" ip -6 route add "$INTERNET_IPV6/128" dev "$CLIENT_TUN"
    assert_tunnel_route -4 "$INTERNET_IPV4"
    assert_tunnel_route -6 "$INTERNET_IPV6"
    assert_no_default_route "$CLIENT_NS"
}

assert_process_logs_redacted() {
    local file
    for file in "$SCENARIO_DIR/client.log" "$SCENARIO_DIR/server.log" \
        "$SCENARIO_DIR/caddy.log" "$SCENARIO_DIR/fixture.log"; do
        if [[ ! -r $file ]]; then
            netns_error "cannot inspect HTTPS process log"
            return 1
        fi
        if grep -Fqe "$TOKEN" "$file" || grep -Fqe "$PRIVATE_PATH" "$file" || \
            grep -iqe 'Authorization' "$file"; then
            netns_error "HTTPS credential or private path appeared in process logs"
            return 1
        fi
    done
}

setup_topology() {
    log "creating isolated $mode client, frontend/server, and Internet namespaces"
    ip netns add "$CLIENT_NS"
    ip netns add "$SERVER_NS"
    ip netns add "$INTERNET_NS"
    local namespace
    for namespace in "$CLIENT_NS" "$SERVER_NS" "$INTERNET_NS"; do
        in_ns "$namespace" ip link set dev lo up
    done
    ip link add "$CLIENT_OUTER" type veth peer name "$SERVER_OUTER"
    ip link set "$CLIENT_OUTER" netns "$CLIENT_NS"
    ip link set "$SERVER_OUTER" netns "$SERVER_NS"
    ip link add "$SERVER_INNER" type veth peer name "$INTERNET_INNER"
    ip link set "$SERVER_INNER" netns "$SERVER_NS"
    ip link set "$INTERNET_INNER" netns "$INTERNET_NS"

    in_ns "$CLIENT_NS" ip addr add "$CLIENT_OUTER_IPV4/30" dev "$CLIENT_OUTER"
    in_ns "$CLIENT_NS" ip -6 addr add fd00:100::1/64 dev "$CLIENT_OUTER" nodad
    in_ns "$CLIENT_NS" ip link set dev "$CLIENT_OUTER" up
    in_ns "$SERVER_NS" ip addr add "$SERVER_OUTER_IPV4/30" dev "$SERVER_OUTER"
    in_ns "$SERVER_NS" ip -6 addr add fd00:100::2/64 dev "$SERVER_OUTER" nodad
    in_ns "$SERVER_NS" ip addr add "$SERVER_INNER_IPV4/30" dev "$SERVER_INNER"
    in_ns "$SERVER_NS" ip -6 addr add fd00:200::1/64 dev "$SERVER_INNER" nodad
    in_ns "$SERVER_NS" ip link set dev "$SERVER_OUTER" up
    in_ns "$SERVER_NS" ip link set dev "$SERVER_INNER" up
    in_ns "$SERVER_NS" sysctl -qw net.ipv4.ip_forward=1
    in_ns "$SERVER_NS" sysctl -qw net.ipv6.conf.all.forwarding=1
    in_ns "$SERVER_NS" iptables -P FORWARD DROP
    in_ns "$SERVER_NS" iptables -A FORWARD -o "$SERVER_INNER" -d "$INTERNET_IPV4" -j ACCEPT
    in_ns "$SERVER_NS" iptables -A FORWARD -i "$SERVER_INNER" -s "$INTERNET_IPV4" -j ACCEPT
    in_ns "$SERVER_NS" iptables -t nat -A POSTROUTING -o "$SERVER_INNER" -j MASQUERADE
    in_ns "$SERVER_NS" ip6tables -P FORWARD DROP
    in_ns "$SERVER_NS" ip6tables -A FORWARD -o "$SERVER_INNER" -d "$INTERNET_IPV6" -j ACCEPT
    in_ns "$SERVER_NS" ip6tables -A FORWARD -i "$SERVER_INNER" -s "$INTERNET_IPV6" -j ACCEPT
    in_ns "$SERVER_NS" ip6tables -t nat -A POSTROUTING -o "$SERVER_INNER" -j MASQUERADE
    in_ns "$INTERNET_NS" ip addr add "$INTERNET_IPV4/30" dev "$INTERNET_INNER"
    in_ns "$INTERNET_NS" ip -6 addr add fd00:200::2/64 dev "$INTERNET_INNER" nodad
    in_ns "$INTERNET_NS" ip link set dev "$INTERNET_INNER" up

    ip netns exec "$INTERNET_NS" python3 -m http.server "$HTTP_PORT" --bind :: \
        --directory "$SCENARIO_DIR/http" >"$SCENARIO_DIR/http.log" 2>&1 &
    PIDS+=("$!")
    ip netns exec "$INTERNET_NS" iperf3 -s --bind "$INTERNET_IPV4" \
        >"$SCENARIO_DIR/iperf3-server.log" 2>&1 &
    PIDS+=("$!")
    wait_for_http
    wait_for_iperf
    printf 'BEARNET_TEST_ENDPOINT=%s\n' "$INTERNET_IPV4" >"$RUNTIME_DIR/env"
    chmod 0644 "$RUNTIME_DIR/env"
}

start_frontend() {
    log "starting real gateway, TLS decoy, and Caddy for $mode"
    setsid ip netns exec "$SERVER_NS" env \
        BEARNET_FIXTURE_DECOY_LISTEN="127.0.0.1:$DECOY_PORT" \
        BEARNET_FIXTURE_PLAIN_LISTEN="127.0.0.1:$PLAIN_PORT" \
        BEARNET_FIXTURE_GATEWAY_LISTEN="127.0.0.1:$GATEWAY_PORT" \
        BEARNET_FIXTURE_TUNNEL_UPSTREAM="$SERVER_OUTER_IPV4:$SERVER_PORT" \
        BEARNET_FIXTURE_PATH="$PRIVATE_PATH" \
        BEARNET_FIXTURE_CREDENTIAL="$TOKEN" \
        BEARNET_FIXTURE_CERTIFICATE_OUTPUT="$DECOY_CERT" \
        "$FIXTURE_BIN" >"$SCENARIO_DIR/fixture.log" 2>&1 &
    FIXTURE_PID=$!
    PIDS+=("$FIXTURE_PID")
    wait_for_tcp "$SERVER_NS" "$GATEWAY_PORT"
    for _ in {1..100}; do
        if in_ns "$SERVER_NS" curl -q --noproxy '*' --fail --silent --max-time 1 \
            --cacert "$DECOY_CERT" "https://localhost:$DECOY_PORT/" 2>/dev/null | \
            grep -q '^decoy-ok$'; then
            break
        fi
        sleep 0.05
    done
    in_ns "$SERVER_NS" curl -q --noproxy '*' --fail --silent --max-time 2 \
        --cacert "$DECOY_CERT" "https://localhost:$DECOY_PORT/" >/dev/null
    setsid ip netns exec "$SERVER_NS" env SSL_CERT_FILE="$DECOY_CERT" caddy run \
        --config "$SCENARIO_DIR/frontend/Caddyfile" >"$SCENARIO_DIR/caddy.log" 2>&1 &
    CADDY_PID=$!
    PIDS+=("$CADDY_PID")
    for _ in {1..100}; do
        if in_ns "$SERVER_NS" curl -q --noproxy '*' --fail --silent --max-time 1 \
            --cacert "$FRONTEND_CERT" "https://localhost:$HTTPS_PORT/" 2>/dev/null | \
            grep -q '^decoy-ok$'; then
            break
        fi
        sleep 0.05
    done
    in_ns "$SERVER_NS" curl -q --noproxy '*' --fail --silent --max-time 2 \
        --cacert "$FRONTEND_CERT" "https://localhost:$HTTPS_PORT/" >/dev/null
}

run_scenario() {
    local mode=$1
    CLIENT_NS=bn8-$mode-client-$$
    SERVER_NS=bn8-$mode-server-$$
    INTERNET_NS=bn8-$mode-internet-$$
    SCENARIO_DIR=$WORK_DIR/$mode
    mkdir -p "$SCENARIO_DIR/http"
    chmod 0755 "$SCENARIO_DIR/http"
    printf 'bearnet-tunnel-ok\n' >"$SCENARIO_DIR/http/index.html"

    log "creating isolated $mode client, frontend/server, and Internet namespaces"
    ip netns add "$CLIENT_NS"
    ip netns add "$SERVER_NS"
    ip netns add "$INTERNET_NS"
    local namespace
    for namespace in "$CLIENT_NS" "$SERVER_NS" "$INTERNET_NS"; do
        in_ns "$namespace" ip link set dev lo up
    done
    ip link add "$CLIENT_OUTER" type veth peer name "$SERVER_OUTER"
    ip link set "$CLIENT_OUTER" netns "$CLIENT_NS"
    ip link set "$SERVER_OUTER" netns "$SERVER_NS"
    ip link add "$SERVER_INNER" type veth peer name "$INTERNET_INNER"
    ip link set "$SERVER_INNER" netns "$SERVER_NS"
    ip link set "$INTERNET_INNER" netns "$INTERNET_NS"

    in_ns "$CLIENT_NS" ip addr add "$CLIENT_OUTER_IPV4/30" dev "$CLIENT_OUTER"
    in_ns "$CLIENT_NS" ip -6 addr add fd00:100::1/64 dev "$CLIENT_OUTER" nodad
    in_ns "$CLIENT_NS" ip link set dev "$CLIENT_OUTER" up
    in_ns "$SERVER_NS" ip addr add "$SERVER_OUTER_IPV4/30" dev "$SERVER_OUTER"
    in_ns "$SERVER_NS" ip -6 addr add fd00:100::2/64 dev "$SERVER_OUTER" nodad
    in_ns "$SERVER_NS" ip addr add "$SERVER_INNER_IPV4/30" dev "$SERVER_INNER"
    in_ns "$SERVER_NS" ip -6 addr add fd00:200::1/64 dev "$SERVER_INNER" nodad
    in_ns "$SERVER_NS" ip link set dev "$SERVER_OUTER" up
    in_ns "$SERVER_NS" ip link set dev "$SERVER_INNER" up
    in_ns "$SERVER_NS" sysctl -qw net.ipv4.ip_forward=1
    in_ns "$SERVER_NS" sysctl -qw net.ipv6.conf.all.forwarding=1
    in_ns "$SERVER_NS" iptables -P FORWARD DROP
    in_ns "$SERVER_NS" iptables -A FORWARD -o "$SERVER_INNER" -d "$INTERNET_IPV4" -j ACCEPT
    in_ns "$SERVER_NS" iptables -A FORWARD -i "$SERVER_INNER" -s "$INTERNET_IPV4" -j ACCEPT
    in_ns "$SERVER_NS" iptables -t nat -A POSTROUTING -o "$SERVER_INNER" -j MASQUERADE
    in_ns "$SERVER_NS" ip6tables -P FORWARD DROP
    in_ns "$SERVER_NS" ip6tables -A FORWARD -o "$SERVER_INNER" -d "$INTERNET_IPV6" -j ACCEPT
    in_ns "$SERVER_NS" ip6tables -A FORWARD -i "$SERVER_INNER" -s "$INTERNET_IPV6" -j ACCEPT
    in_ns "$SERVER_NS" ip6tables -t nat -A POSTROUTING -o "$SERVER_INNER" -j MASQUERADE
    in_ns "$INTERNET_NS" ip addr add "$INTERNET_IPV4/30" dev "$INTERNET_INNER"
    in_ns "$INTERNET_NS" ip -6 addr add "$INTERNET_IPV6/64" dev "$INTERNET_INNER" nodad
    in_ns "$INTERNET_NS" ip link set dev "$INTERNET_INNER" up

    ip netns exec "$INTERNET_NS" python3 -m http.server "$HTTP_PORT" --bind :: \
        --directory "$SCENARIO_DIR/http" >"$SCENARIO_DIR/http.log" 2>&1 &
    PIDS+=("$!")
    ip netns exec "$INTERNET_NS" iperf3 -s --bind "$INTERNET_IPV4" \
        >"$SCENARIO_DIR/iperf3-server.log" 2>&1 &
    PIDS+=("$!")
    wait_for_http
    wait_for_iperf
    printf 'BEARNET_TEST_ENDPOINT=%s\n' "$INTERNET_IPV4" >"$RUNTIME_DIR/env"
    chmod 0644 "$RUNTIME_DIR/env"

    if ((PROBE_ONLY == 0)); then
        log "proving the exact direct-leak filter for $mode"
        in_ns "$CLIENT_NS" ip route add "$INTERNET_IPV4/32" via "$SERVER_OUTER_IPV4"
        start_capture "$CLIENT_NS" "$CLIENT_OUTER" "$SCENARIO_DIR/direct-control.pcap" \
            "$SCENARIO_DIR/tcpdump-direct-control.log" "$(direct_leak_filter)"
        DIRECT_CONTROL_PID=$CAPTURE_PID
        PIDS+=("$DIRECT_CONTROL_PID")
        timeout --signal=TERM --kill-after=5 35 ip netns exec "$CLIENT_NS" \
            iperf3 -c "$INTERNET_IPV4" -t 1 -b 1M \
            >"$SCENARIO_DIR/iperf3-direct-control.log" 2>&1
        stop_capture "$DIRECT_CONTROL_PID" "$SCENARIO_DIR/tcpdump-direct-control.log"
        assert_capture_has_packet "$SCENARIO_DIR/direct-control.pcap" "$(direct_leak_filter)"
        if [[ $mode == https-only ]]; then
            log "recording direct-routed IPv4 iperf3 baseline"
            run_iperf_with_output "$SCENARIO_DIR/iperf3-baseline.log"
        fi
        in_ns "$CLIENT_NS" ip route del "$INTERNET_IPV4/32"
        assert_no_default_route "$CLIENT_NS"
        assert_no_direct_test_route
    fi

    generate_identity server
    generate_identity client
    SERVER_PRIVATE=$(raw_key "$SCENARIO_DIR/server-private.der")
    SERVER_PUBLIC=$(raw_key "$SCENARIO_DIR/server-public.der")
    CLIENT_PRIVATE=$(raw_key "$SCENARIO_DIR/client-private.der")
    CLIENT_PUBLIC=$(raw_key "$SCENARIO_DIR/client-public.der")
    PROFILE_ID=$(</proc/sys/kernel/random/uuid)
    TOKEN=$(python3 -c 'import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')
    PRIVATE_PATH="/relay-$(</proc/sys/kernel/random/uuid)"
    SERVER_CONFIG=$SCENARIO_DIR/server.toml
    CLIENT_PROFILE=$SCENARIO_DIR/client.bearnet
    CLIENT_UDP_ENDPOINT=$SERVER_OUTER_IPV4:$SERVER_PORT
    if [[ $mode == auto ]]; then
        CLIENT_UDP_ENDPOINT=10.100.0.3:$SERVER_PORT
    fi
    printf '%s\n' \
        'version = 1' \
        "listen_addr = \"$SERVER_OUTER_IPV4:$SERVER_PORT\"" \
        "tun_name = \"$SERVER_TUN\"" \
        'queue_capacity = 256' \
        'shard_count = 2' \
        'cookie_policy = "require-cookie"' \
        '[server]' \
        "identity_private_key = \"$SERVER_PRIVATE\"" \
        '[[profiles]]' \
        "id = \"$PROFILE_ID\"" \
        "public_key = \"$CLIENT_PUBLIC\"" \
        "tunnel_ips = [\"$CLIENT_TUN_IPV4\", \"$CLIENT_TUN_IPV6\"]" \
        >"$SERVER_CONFIG"
    DECOY_PORT=$(free_port "$SERVER_NS")
    PLAIN_PORT=$(free_port "$SERVER_NS")
    GATEWAY_PORT=$(free_port "$SERVER_NS")
    mkdir -p "$SCENARIO_DIR/frontend/caddy"
    cp "$ROOT_DIR"/deploy/caddy/*.snippet "$SCENARIO_DIR/frontend/caddy/"
    RENDER_OUTPUT=$(env BEARNET_DOMAIN= BEARNET_HTTPS_PORT="$HTTPS_PORT" \
        BEARNET_GATEWAY_ADDR="http://127.0.0.1:$GATEWAY_PORT" \
        BEARNET_WEBSOCKET_PATH="$PRIVATE_PATH" \
        BEARNET_DECOY_URL="https://localhost:$DECOY_PORT" \
        BEARNET_ADMIN_PORT=18444 "$ROOT_DIR/scripts/render-caddyfile.sh" \
        "$SCENARIO_DIR/frontend/Caddyfile")
    [[ $RENDER_OUTPUT =~ ^BEARNET_CERTIFICATE_SHA256=[0-9a-f]{64}$ ]]
    CERTIFICATE_PIN=${RENDER_OUTPUT#*=}
    FRONTEND_CERT=$SCENARIO_DIR/frontend/bearnet-self-signed.pem
    DECOY_CERT=$SCENARIO_DIR/decoy-cert.pem
    printf '%s\n' \
        '{' \
        '  "format_version": 1,' \
        "  \"profile_id\": \"$PROFILE_ID\"," \
        "  \"identity_private_key\": \"$CLIENT_PRIVATE\"," \
        "  \"server_public_key\": \"$SERVER_PUBLIC\"," \
        "  \"udp_endpoint\": \"$CLIENT_UDP_ENDPOINT\"," \
        "  \"https_endpoint\": \"https://$SERVER_OUTER_IPV4:$HTTPS_PORT\"," \
        "  \"websocket_path\": \"$PRIVATE_PATH\"," \
        "  \"https_credential\": \"$TOKEN\"," \
        "  \"certificate_sha256\": \"$CERTIFICATE_PIN\"," \
        "  \"tunnel_ips\": [\"$CLIENT_TUN_IPV4\", \"$CLIENT_TUN_IPV6\"]," \
        "  \"mtu\": $MTU" \
        '}' >"$CLIENT_PROFILE"
    unset SERVER_PRIVATE SERVER_PUBLIC CLIENT_PRIVATE CLIENT_PUBLIC CERTIFICATE_PIN

    start_frontend

    ensure_tun_name_available "$SERVER_TUN" "$SERVER_NS"
    ensure_tun_name_available "$CLIENT_TUN" "$CLIENT_NS"
    if [[ $mode == auto ]]; then
        log "starting Auto with the client UDP endpoint unavailable"
    fi
    start_server
    start_client "$mode"
    wait_for_tunnel_http

    log "capturing and verifying real IPv4/IPv6 HTTP over $mode HTTPS"
    start_capture "$CLIENT_NS" "$CLIENT_OUTER" "$SCENARIO_DIR/outer.pcap" \
        "$SCENARIO_DIR/tcpdump-outer.log" 'ip or ip6'
    OUTER_CAPTURE_PID=$CAPTURE_PID
    PIDS+=("$OUTER_CAPTURE_PID")
    timeout 10 ip netns exec "$CLIENT_NS" ping -4 -c 2 -W 2 "$INTERNET_IPV4"
    timeout 10 ip netns exec "$CLIENT_NS" ping -6 -c 2 -W 2 "$INTERNET_IPV6"
    assert_https_exchange "http://$INTERNET_IPV4:$HTTP_PORT/"
    assert_https_exchange "http://[$INTERNET_IPV6]:$HTTP_PORT/"
    assert_private_material_not_served
    if [[ $mode == https-only ]]; then
        env BEARNET_PROBE_NAMESPACE="$SERVER_NS" \
            BEARNET_PROBE_FRONTEND_URL="https://localhost:$HTTPS_PORT" \
            BEARNET_PROBE_FRONTEND_CERT="$FRONTEND_CERT" \
            BEARNET_PROBE_DECOY_URL="https://localhost:$DECOY_PORT" \
            BEARNET_PROBE_DECOY_CERT="$DECOY_CERT" \
            BEARNET_PROBE_PRIVATE_PATH="$PRIVATE_PATH" \
            BEARNET_PROBE_CREDENTIAL="$TOKEN" \
            BEARNET_PROBE_WORK_DIR="$SCENARIO_DIR" \
            BEARNET_PROBE_CADDY_LOG="$SCENARIO_DIR/caddy.log" \
            BEARNET_PROBE_FIXTURE_LOG="$SCENARIO_DIR/fixture.log" \
            "$SCRIPT_DIR/https-active-probe.sh"
    fi
    stop_capture "$OUTER_CAPTURE_PID" "$SCENARIO_DIR/tcpdump-outer.log"
    printf 'GET / HTTP/1.1\n' >"$SCENARIO_DIR/cleartext-negative-control.txt"
    if assert_no_cleartext "$SCENARIO_DIR/cleartext-negative-control.txt" \
        2>"$SCENARIO_DIR/cleartext-negative-control.log"; then
        netns_error "cleartext negative control was not detected"
        return 1
    else
        CONTROL_STATUS=$?
        if [[ $CONTROL_STATUS -ne 2 ]]; then
            netns_error "cleartext negative control failed unexpectedly"
            return 1
        fi
    fi
    tcpdump -nn -XX -r "$SCENARIO_DIR/outer.pcap" 'ip or ip6' \
        >"$SCENARIO_DIR/outer.txt" 2>/dev/null
    assert_no_cleartext "$SCENARIO_DIR/outer.txt"
    OUTER_NON_HTTPS=$(count_capture_packets "$SCENARIO_DIR/outer.pcap" \
        'ip and not (tcp and port 443)')
    if [[ $OUTER_NON_HTTPS -ne 0 ]]; then
        netns_error "non-HTTPS IPv4 packets appeared during the active HTTPS phase"
        return 1
    fi
    OUTER_DIRECT_IPV6=$(count_capture_packets "$SCENARIO_DIR/outer.pcap" \
        "ip6 and (src host $INTERNET_IPV6 or dst host $INTERNET_IPV6)")
    if [[ $OUTER_DIRECT_IPV6 -ne 0 ]]; then
        netns_error "direct outer IPv6 test traffic bypassed HTTPS"
        return 1
    fi
    FINAL_COUNTS=$(https_capture_counts "$SCENARIO_DIR/outer.pcap" \
        "$CLIENT_OUTER_IPV4" "$SERVER_OUTER_IPV4")
    read -r FINAL_CLIENT FINAL_SERVER <<<"$FINAL_COUNTS"
    if ((FINAL_CLIENT < 1 || FINAL_SERVER < 1)); then
        netns_error "outer capture lacks bidirectional TCP/443 payloads"
        return 1
    fi
    log "$mode outer capture validated $FINAL_CLIENT client and $FINAL_SERVER server TLS payloads"
    assert_process_logs_redacted

    if ((PROBE_ONLY == 0)); then
        if [[ $mode == https-only ]]; then
            log "running the separate $IPERF_DURATION-second HTTPS iperf3 baseline"
            run_iperf_with_output "$SCENARIO_DIR/iperf3-https.log"
            log "measuring HTTPS loss and RTT separately with ping"
            timeout 20 ip netns exec "$CLIENT_NS" ping -4 -c 5 -W 2 "$INTERNET_IPV4" | \
                tee "$SCENARIO_DIR/ping-https.log"
        fi
        log "stopping UDP and HTTPS transports and checking $mode direct leaks"
        start_capture "$CLIENT_NS" "$CLIENT_OUTER" "$SCENARIO_DIR/leak.pcap" \
            "$SCENARIO_DIR/tcpdump-leak.log" "$(direct_leak_filter)"
        LEAK_CAPTURE_PID=$CAPTURE_PID
        PIDS+=("$LEAK_CAPTURE_PID")
        stop_process "$SERVER_PID"
        stop_process "$FIXTURE_PID"
        assert_tunnel_route -4 "$INTERNET_IPV4"
        assert_tunnel_route -6 "$INTERNET_IPV6"
        assert_no_default_route "$CLIENT_NS"
        if timeout 5 ip netns exec "$CLIENT_NS" ping -4 -c 1 -W 1 \
            "$INTERNET_IPV4" >/dev/null 2>&1; then
            netns_error "IPv4 test traffic succeeded after both transports stopped"
            return 1
        fi
        if timeout 5 ip netns exec "$CLIENT_NS" ping -6 -c 1 -W 1 \
            "$INTERNET_IPV6" >/dev/null 2>&1; then
            netns_error "IPv6 test traffic succeeded after both transports stopped"
            return 1
        fi
        if in_ns "$CLIENT_NS" curl -q --noproxy '*' --fail --silent --max-time 2 \
            "http://$INTERNET_IPV4:$HTTP_PORT/" >/dev/null 2>&1; then
            netns_error "HTTP test traffic succeeded after both transports stopped"
            return 1
        fi
        stop_capture "$LEAK_CAPTURE_PID" "$SCENARIO_DIR/tcpdump-leak.log"
        LEAK_PACKETS=$(count_capture_packets "$SCENARIO_DIR/leak.pcap" "$(direct_leak_filter)")
        if [[ $LEAK_PACKETS -ne 0 ]]; then
            netns_error "direct client-to-Internet packets appeared after transport failure"
            return 1
        fi
        log "$mode failure check passed with zero direct leak packets"
    fi
}

if [[ ${BEARNET_E2E_SOURCE_ONLY:-0} == 1 ]]; then
    return 0
fi

preflight
for command_name in caddy cargo cmp grep; do
    if ! command -v "$command_name" >/dev/null 2>&1; then
        netns_error "required HTTPS command is missing: $command_name"
        exit 1
    fi
done
for binary in "$CLI_BIN" "$SERVER_BIN"; do
    if [[ ! -x $binary ]]; then
        netns_error "build the tunnel binaries first: cargo build --workspace"
        exit 1
    fi
done
if [[ $IPERF_DURATION == *[!0-9]* || $IPERF_DURATION -lt 1 ]]; then
    netns_error "BEARNET_IPERF_DURATION must be a positive integer"
    exit 1
fi
umask 077
mkdir -p "$WORK_DIR"
chmod 0755 "$RUNTIME_DIR"
build_fixture
run_scenario https-only
reset_scenario
assert_no_owned_processes
if ((PROBE_ONLY == 0)); then
    run_scenario auto
    reset_scenario
    assert_no_owned_processes
fi
