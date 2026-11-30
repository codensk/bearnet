#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd -- "$SCRIPT_DIR/../.." && pwd)
# shellcheck source=tests/e2e/lib/netns.sh
source "$SCRIPT_DIR/lib/netns.sh"

CLIENT_NS=bn7-client-$$
SERVER_NS=bn7-server-$$
INTERNET_NS=bn7-internet-$$
CLIENT_OUTER=bn7c-out
SERVER_OUTER=bn7s-out
SERVER_INNER=bn7s-net
INTERNET_INNER=bn7i-net
CLIENT_TUN=bn7ctun
SERVER_TUN=bn7stun
SERVER_PORT=51820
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
WORK_DIR=$RUNTIME_DIR/work-$$
PIDS=()
ROOT_LINKS=()

log() {
    printf '[e2e] %s\n' "$*"
}

in_ns() {
    local namespace=$1
    shift
    ip netns exec "$namespace" "$@"
}

cleanup() {
    local status=$?
    local pid namespace link
    trap - EXIT INT TERM
    for pid in "${PIDS[@]}"; do
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
        fi
    done
    for pid in "${PIDS[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
    for namespace in "$CLIENT_NS" "$SERVER_NS" "$INTERNET_NS"; do
        ip netns del "$namespace" 2>/dev/null || true
    done
    for link in "${ROOT_LINKS[@]}"; do
        ip link del "$link" 2>/dev/null || true
    done
    if [[ -n $WORK_DIR && $WORK_DIR == "$RUNTIME_DIR"/work-* ]]; then
        rm -rf -- "$WORK_DIR"
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_for_link() {
    local namespace=$1
    local name=$2
    local owner_pid=$3
    for _ in {1..100}; do
        if in_ns "$namespace" ip link show dev "$name" >/dev/null 2>&1; then
            return 0
        fi
        if ! kill -0 "$owner_pid" 2>/dev/null; then
            netns_error "tunnel process exited before creating $name"
            return 1
        fi
        sleep 0.05
    done
    netns_error "timed out waiting for TUN device $name"
    return 1
}

wait_for_http() {
    for _ in {1..100}; do
        if in_ns "$SERVER_NS" curl --noproxy '*' --fail --silent --max-time 1 \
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

stop_process() {
    local pid=$1
    local signal=${2:-TERM}
    if kill -0 "$pid" 2>/dev/null; then
        kill "-$signal" "$pid" 2>/dev/null || true
    fi
    wait "$pid" 2>/dev/null || true
}

raw_key() {
    local der_file=$1
    tail -c 32 "$der_file" | od -An -tx1 -v | tr -d ' \n'
}

generate_identity() {
    local name=$1
    openssl genpkey -algorithm X25519 -outform DER \
        -out "$WORK_DIR/$name-private.der" >/dev/null 2>&1
    openssl pkey -inform DER -in "$WORK_DIR/$name-private.der" \
        -pubout -outform DER -out "$WORK_DIR/$name-public.der" >/dev/null 2>&1
}

assert_tunnel_route() {
    local family=$1
    local destination=$2
    local route
    route=$(in_ns "$CLIENT_NS" ip "$family" route get "$destination")
    if [[ $route != *"dev $CLIENT_TUN"* ]]; then
        netns_error "route to $destination does not use $CLIENT_TUN: $route"
        return 1
    fi
}

assert_no_default_route() {
    if in_ns "$CLIENT_NS" ip route show default | grep -q .; then
        netns_error "client namespace unexpectedly has an IPv4 default route"
        return 1
    fi
    if in_ns "$CLIENT_NS" ip -6 route show default | grep -q .; then
        netns_error "client namespace unexpectedly has an IPv6 default route"
        return 1
    fi
}

assert_http() {
    local url=$1
    local response
    response=$(in_ns "$CLIENT_NS" curl --noproxy '*' --fail --silent --show-error \
        --max-time 5 "$url")
    if [[ $response != "bearnet-tunnel-ok" ]]; then
        netns_error "unexpected HTTP response through tunnel"
        return 1
    fi
}

run_iperf() {
    local output=$1
    shift
    timeout --signal=TERM --kill-after=5 "$((IPERF_DURATION + 30))" \
        ip netns exec "$CLIENT_NS" iperf3 -c "$BEARNET_TEST_ENDPOINT" \
        -t "$IPERF_DURATION" "$@" >"$output" 2>&1
}

preflight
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
printf 'bearnet-tunnel-ok\n' >"$WORK_DIR/index.html"

log "creating isolated client, server, and Internet namespaces"
ip netns add "$CLIENT_NS"
ip netns add "$SERVER_NS"
ip netns add "$INTERNET_NS"
for namespace in "$CLIENT_NS" "$SERVER_NS" "$INTERNET_NS"; do
    in_ns "$namespace" ip link set dev lo up
done

ip link add "$CLIENT_OUTER" type veth peer name "$SERVER_OUTER"
ROOT_LINKS+=("$CLIENT_OUTER")
ip link set "$CLIENT_OUTER" netns "$CLIENT_NS"
ip link set "$SERVER_OUTER" netns "$SERVER_NS"
ip link add "$SERVER_INNER" type veth peer name "$INTERNET_INNER"
ROOT_LINKS+=("$SERVER_INNER")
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
    --directory "$WORK_DIR" >"$RUNTIME_DIR/http.log" 2>&1 &
PIDS+=("$!")
ip netns exec "$INTERNET_NS" iperf3 -s --bind "$INTERNET_IPV4" >"$RUNTIME_DIR/iperf3-server.log" 2>&1 &
PIDS+=("$!")
wait_for_http
wait_for_iperf

printf 'BEARNET_TEST_ENDPOINT=%s\n' "$INTERNET_IPV4" >"$RUNTIME_DIR/env"
chmod 0644 "$RUNTIME_DIR/env"
# shellcheck disable=SC1091
source "$RUNTIME_DIR/env"

log "recording direct-routed IPv4 iperf3 baseline"
in_ns "$CLIENT_NS" ip route add "$INTERNET_IPV4/32" via "$SERVER_OUTER_IPV4"
run_iperf "$RUNTIME_DIR/iperf3-baseline.log"
in_ns "$CLIENT_NS" ip route del "$INTERNET_IPV4/32"
assert_no_default_route
if in_ns "$CLIENT_NS" ip route get "$INTERNET_IPV4" >/dev/null 2>&1; then
    netns_error "direct test route remained after baseline cleanup"
    exit 1
fi

generate_identity server
generate_identity client
SERVER_PRIVATE=$(raw_key "$WORK_DIR/server-private.der")
SERVER_PUBLIC=$(raw_key "$WORK_DIR/server-public.der")
CLIENT_PRIVATE=$(raw_key "$WORK_DIR/client-private.der")
CLIENT_PUBLIC=$(raw_key "$WORK_DIR/client-public.der")
PROFILE_ID=$(</proc/sys/kernel/random/uuid)
SERVER_CONFIG=$WORK_DIR/server.toml
CLIENT_PROFILE=$WORK_DIR/client.bearnet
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
printf '%s\n' \
    '{' \
    '  "format_version": 1,' \
    "  \"profile_id\": \"$PROFILE_ID\"," \
    "  \"identity_private_key\": \"$CLIENT_PRIVATE\"," \
    "  \"server_public_key\": \"$SERVER_PUBLIC\"," \
    "  \"udp_endpoint\": \"$SERVER_OUTER_IPV4:$SERVER_PORT\"," \
    "  \"tunnel_ips\": [\"$CLIENT_TUN_IPV4\", \"$CLIENT_TUN_IPV6\"]," \
    "  \"mtu\": $MTU" \
    '}' >"$CLIENT_PROFILE"
unset SERVER_PRIVATE SERVER_PUBLIC CLIENT_PRIVATE CLIENT_PUBLIC

ensure_tun_name_available "$SERVER_TUN" "$SERVER_NS"
ensure_tun_name_available "$CLIENT_TUN" "$CLIENT_NS"

log "starting BearNet with only $INTERNET_IPV4 and $INTERNET_IPV6 routed through TUN"
ip netns exec "$CLIENT_NS" tcpdump -i "$CLIENT_OUTER" -nn -s0 -w "$RUNTIME_DIR/outer.pcap" \
    'ip' >"$RUNTIME_DIR/tcpdump-outer.log" 2>&1 &
OUTER_CAPTURE_PID=$!
PIDS+=("$OUTER_CAPTURE_PID")
ip netns exec "$SERVER_NS" "$SERVER_BIN" run --config "$SERVER_CONFIG" \
    >"$RUNTIME_DIR/server.log" 2>&1 &
SERVER_PID=$!
PIDS+=("$SERVER_PID")
wait_for_link "$SERVER_NS" "$SERVER_TUN" "$SERVER_PID"
in_ns "$SERVER_NS" ip addr add "$SERVER_TUN_IPV4/32" dev "$SERVER_TUN"
in_ns "$SERVER_NS" ip -6 addr add "$SERVER_TUN_IPV6/128" dev "$SERVER_TUN" nodad
in_ns "$SERVER_NS" ip link set dev "$SERVER_TUN" up
in_ns "$SERVER_NS" ip route add "$CLIENT_TUN_IPV4/32" dev "$SERVER_TUN"
in_ns "$SERVER_NS" ip -6 route add "$CLIENT_TUN_IPV6/128" dev "$SERVER_TUN"

ip netns exec "$CLIENT_NS" "$CLI_BIN" connect --profile "$CLIENT_PROFILE" --tun "$CLIENT_TUN" \
    >"$RUNTIME_DIR/client.log" 2>&1 &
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
assert_no_default_route

log "verifying IPv4 and IPv6 ping and TCP HTTP through the tunnel"
timeout 10 ip netns exec "$CLIENT_NS" ping -4 -c 2 -W 2 "$INTERNET_IPV4"
timeout 10 ip netns exec "$CLIENT_NS" ping -6 -c 2 -W 2 "$INTERNET_IPV6"
assert_http "http://$INTERNET_IPV4:$HTTP_PORT/"
assert_http "http://[$INTERNET_IPV6]:$HTTP_PORT/"
stop_process "$OUTER_CAPTURE_PID" INT
tcpdump -nn -XX -r "$RUNTIME_DIR/outer.pcap" 'ip' >"$RUNTIME_DIR/outer.txt" 2>/dev/null
if grep -E -q 'GET /|bearnet-tunnel-ok|HTTP/1\.[01]' "$RUNTIME_DIR/outer.txt"; then
    netns_error "cleartext inner HTTP data appeared on the outer interface"
    exit 1
fi
OUTER_NON_UDP=$(tcpdump -nn -r "$RUNTIME_DIR/outer.pcap" \
    'ip and not (udp and port 51820)' 2>/dev/null | wc -l)
if [[ $OUTER_NON_UDP -ne 0 ]]; then
    netns_error "non-BearNet IPv4 packets appeared on the tunnel-phase outer interface"
    exit 1
fi
OUTER_UDP=$(tcpdump -nn -r "$RUNTIME_DIR/outer.pcap" \
    'ip and udp and port 51820' 2>/dev/null | wc -l)
if [[ $OUTER_UDP -lt 4 ]]; then
    netns_error "outer capture does not contain enough BearNet datagrams"
    exit 1
fi
log "outer capture contains $OUTER_UDP encrypted UDP datagrams and no inner HTTP cleartext"

log "running required iperf3 command through the live harness"
run_iperf "$RUNTIME_DIR/iperf3-tunnel.log"
run_iperf "$RUNTIME_DIR/iperf3-tunnel-reverse.log" --reverse

log "killing the server and checking that test traffic cannot bypass the tunnel"
ip netns exec "$CLIENT_NS" tcpdump -i "$CLIENT_OUTER" -nn -s0 -w "$RUNTIME_DIR/leak.pcap" \
    "(ip and src host $CLIENT_OUTER_IPV4 and dst host $INTERNET_IPV4) or (ip6 and src host fd00:100::1 and dst host $INTERNET_IPV6)" \
    >"$RUNTIME_DIR/tcpdump-leak.log" 2>&1 &
LEAK_CAPTURE_PID=$!
PIDS+=("$LEAK_CAPTURE_PID")
stop_process "$SERVER_PID"
assert_tunnel_route -4 "$INTERNET_IPV4"
assert_tunnel_route -6 "$INTERNET_IPV6"
assert_no_default_route
if timeout 5 ip netns exec "$CLIENT_NS" ping -4 -c 1 -W 1 "$INTERNET_IPV4" >/dev/null 2>&1; then
    netns_error "IPv4 test traffic succeeded after the server died"
    exit 1
fi
if timeout 5 ip netns exec "$CLIENT_NS" ping -6 -c 1 -W 1 "$INTERNET_IPV6" >/dev/null 2>&1; then
    netns_error "IPv6 test traffic succeeded after the server died"
    exit 1
fi
if in_ns "$CLIENT_NS" curl --noproxy '*' --fail --silent --max-time 2 \
    "http://$INTERNET_IPV4:$HTTP_PORT/" >/dev/null 2>&1; then
    netns_error "HTTP test traffic succeeded after the server died"
    exit 1
fi
stop_process "$LEAK_CAPTURE_PID" INT
LEAK_PACKETS=$(tcpdump -nn -r "$RUNTIME_DIR/leak.pcap" 2>/dev/null | wc -l)
if [[ $LEAK_PACKETS -ne 0 ]]; then
    netns_error "direct client-to-Internet packets appeared after server failure"
    exit 1
fi
log "failure check passed: no direct route and zero direct leak packets"
log "PASS: real IPv4/IPv6 tunnel, HTTP, ciphertext capture, iperf3, and leak checks"
