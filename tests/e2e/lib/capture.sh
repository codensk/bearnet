#!/usr/bin/env bash

CAPTURE_READY_TIMEOUT=5
PROCESS_TERM_TIMEOUT=2

assert_no_cleartext() {
    local file=$1
    if [[ ! -r $file ]]; then
        netns_error "cannot read cleartext detector input: $file"
        return 1
    fi
    local status
    if grep -E -q 'GET /|bearnet-tunnel-ok|HTTP/1\.[01]' "$file"; then
        netns_error "cleartext inner HTTP data appeared on the outer interface"
        return 2
    else
        status=$?
    fi
    if [[ $status -ne 1 ]]; then
        netns_error "cleartext detector failed with status $status"
        return 1
    fi
}

assert_no_default_route() {
    local namespace=$1
    local routes
    if ! routes=$(ip netns exec "$namespace" ip route show default 2>&1); then
        netns_error "cannot inspect IPv4 default route in $namespace: $routes"
        return 1
    fi
    if [[ -n $routes ]]; then
        netns_error "client namespace unexpectedly has an IPv4 default route"
        return 1
    fi
    if ! routes=$(ip netns exec "$namespace" ip -6 route show default 2>&1); then
        netns_error "cannot inspect IPv6 default route in $namespace: $routes"
        return 1
    fi
    if [[ -n $routes ]]; then
        netns_error "client namespace unexpectedly has an IPv6 default route"
        return 1
    fi
}

wait_capture_ready() {
    local pid=$1
    local log_file=$2
    local timeout_seconds=$3
    local attempts=$((timeout_seconds * 20))
    local status
    ((attempts > 0)) || attempts=1
    for ((attempt = 0; attempt < attempts; attempt++)); do
        if ! kill -0 "$pid" 2>/dev/null; then
            netns_error "packet capture exited before becoming ready"
            return 1
        fi
        if [[ ! -e $log_file ]]; then
            sleep 0.05
            continue
        fi
        if [[ ! -r $log_file ]]; then
            netns_error "cannot read packet capture log: $log_file"
            return 1
        fi
        if grep -q 'listening on' "$log_file"; then
            return 0
        else
            status=$?
        fi
        if [[ $status -ne 1 ]]; then
            netns_error "cannot inspect packet capture readiness"
            return 1
        fi
        sleep 0.05
    done
    netns_error "packet capture did not become ready within $timeout_seconds seconds"
    return 1
}

process_alive() {
    local pid=$1
    local state
    kill -0 "$pid" 2>/dev/null || return 1
    state=$(ps -o stat= -p "$pid" 2>/dev/null) || return 1
    [[ $state != Z* ]]
}

stop_process() {
    local pid=$1
    local signal=${2:-TERM}
    local target=$pid
    local session_id
    session_id=$(ps -o sid= -p "$pid" 2>/dev/null | tr -d '[:space:]')
    if [[ $session_id == "$pid" ]]; then
        target="-$pid"
    fi
    if ! process_alive "$pid"; then
        wait "$pid" 2>/dev/null || true
        return 0
    fi
    if ! kill "-$signal" "$target" 2>/dev/null; then
        netns_error "cannot send $signal to process $pid"
        return 1
    fi
    for ((attempt = 0; attempt < PROCESS_TERM_TIMEOUT * 10; attempt++)); do
        if ! process_alive "$pid"; then
            wait "$pid" 2>/dev/null || true
            return 0
        fi
        sleep 0.1
    done
    kill -KILL "$target" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    if process_alive "$pid"; then
        netns_error "process $pid survived TERM deadline and KILL"
        return 1
    fi
}

start_capture() {
    local namespace=$1
    local interface=$2
    local pcap_file=$3
    local log_file=$4
    local filter=$5
    ip netns exec "$namespace" tcpdump -U -i "$interface" -nn -s0 \
        -w "$pcap_file" "$filter" >"$log_file" 2>&1 &
    CAPTURE_PID=$!
    if ! wait_capture_ready "$CAPTURE_PID" "$log_file" "$CAPTURE_READY_TIMEOUT"; then
        stop_process "$CAPTURE_PID" KILL || true
        return 1
    fi
}

capture_drop_count() {
    local log_file=$1
    local count
    if [[ ! -r $log_file ]]; then
        netns_error "cannot read capture drop diagnostics: $log_file"
        return 1
    fi
    if ! count=$(awk '/packets dropped by (kernel|tcpdump)/ { found=1; total += $1 } END { if (!found) exit 1; print total + 0 }' "$log_file"); then
        netns_error "capture drop diagnostics are missing"
        return 1
    fi
    printf '%s\n' "$count"
}

assert_capture_no_drops() {
    local log_file=$1
    local dropped
    if ! dropped=$(capture_drop_count "$log_file"); then
        return 1
    fi
    if [[ $dropped -ne 0 ]]; then
        netns_error "packet capture dropped $dropped packets"
        return 1
    fi
}

stop_capture() {
    local pid=$1
    local log_file=$2
    local result=0
    if ! process_alive "$pid"; then
        netns_error "packet capture stopped unexpectedly"
        result=1
    else
        stop_process "$pid" INT || result=1
    fi
    assert_capture_no_drops "$log_file" || result=1
    return "$result"
}

count_capture_packets() {
    local pcap_file=$1
    local filter=$2
    local output
    if [[ ! -r $pcap_file ]]; then
        netns_error "cannot read packet capture: $pcap_file"
        return 1
    fi
    if ! output=$(tcpdump -nn -r "$pcap_file" "$filter" 2>/dev/null); then
        netns_error "tcpdump failed while reading $pcap_file"
        return 1
    fi
    if [[ -z $output ]]; then
        printf '0\n'
    else
        printf '%s\n' "$output" | wc -l
    fi
}

assert_capture_has_packet() {
    local pcap_file=$1
    local filter=$2
    local output
    if [[ ! -r $pcap_file ]]; then
        netns_error "cannot read positive-control capture: $pcap_file"
        return 1
    fi
    if ! output=$(tcpdump -nn -c 1 -r "$pcap_file" "$filter" 2>/dev/null); then
        netns_error "tcpdump failed while reading positive-control capture"
        return 1
    fi
    if [[ -z $output ]]; then
        netns_error "exact direct-leak filter did not see the direct baseline"
        return 1
    fi
}

validate_bearnet_frame() {
    local hex=$1
    local bytes
    [[ $hex =~ ^[0-9a-fA-F]+$ ]] || return 1
    (( ${#hex} % 2 == 0 )) || return 1
    bytes=$(( ${#hex} / 2 ))
    case "$bytes:${hex:0:2}" in
        143:01 | 175:01 | 79:02 | 111:02) return 0 ;;
    esac
    (( bytes >= 34 && bytes <= 65551 ))
}

bearnet_capture_counts() {
    local pcap_file=$1
    local client_address=$2
    local server_address=$3
    local live=${4:-}
    local server_port=${5:-51820}
    if [[ ! -r $pcap_file ]]; then
        netns_error "cannot read BearNet frame capture: $pcap_file"
        return 1
    fi
    if ! python3 - "$pcap_file" "$client_address" "$server_address" "$live" "$server_port" <<'PY'
import ipaddress
import struct
import sys

path, client, server = sys.argv[1:4]
live = len(sys.argv) > 4 and sys.argv[4] == "--live"
server_port = int(sys.argv[5]) if len(sys.argv) > 5 else 51820
data = open(path, "rb").read()
if len(data) < 24:
    raise SystemExit("truncated pcap header")
magic = data[:4]
endians = {
    b"\xd4\xc3\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\x3c\x4d": ">",
}
if magic not in endians:
    raise SystemExit("unsupported pcap magic")
endian = endians[magic]
if struct.unpack(endian + "I", data[20:24])[0] != 1:
    raise SystemExit("capture is not Ethernet")
counts = {client: 0, server: 0}
offset = 24
frames = 0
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
    if length < 14:
        raise SystemExit("truncated pcap packet")
    offset += length
    ether_type = struct.unpack("!H", packet[12:14])[0]
    if ether_type != 0x0800:
        continue
    if len(packet) < 34:
        raise SystemExit("truncated outer IPv4 packet")
    ihl = (packet[14] & 0x0f) * 4
    if ihl < 20 or len(packet) < 14 + ihl + 8 or packet[23] != 17:
        continue
    source = str(ipaddress.ip_address(packet[26:30]))
    destination = str(ipaddress.ip_address(packet[30:34]))
    udp = packet[14 + ihl:]
    source_port, destination_port, udp_length = struct.unpack("!HHH", udp[:6])
    if source_port != server_port and destination_port != server_port:
        continue
    if udp_length < 8 or udp_length > len(udp):
        raise SystemExit("invalid outer UDP length")
    payload = udp[8:udp_length]
    size = len(payload)
    hello = (size == 143 and payload[:1] == b"\x01") or \
        (size == 175 and payload[:1] == b"\x01") or \
        (size == 79 and payload[:1] == b"\x02") or \
        (size == 111 and payload[:1] == b"\x02")
    if not hello and not (34 <= size <= 65551):
        raise SystemExit(f"invalid BearNet frame shape: {size} bytes")
    if any(marker in payload for marker in markers):
        raise SystemExit("cleartext HTTP marker in BearNet UDP payload")
    if source in counts and destination in counts and source != destination:
        counts[source] += 1
        frames += 1
if frames == 0:
    raise SystemExit("no bidirectional BearNet frames in capture")
print(counts[client], counts[server])
PY
    then
        netns_error "BearNet frame validation failed for $pcap_file"
        return 1
    fi
}

direct_leak_filter() {
    printf '(ip and src host %s and dst host %s) or (ip6 and src host %s and dst host %s)' \
        "$CLIENT_OUTER_IPV4" "$INTERNET_IPV4" "fd00:100::1" "$INTERNET_IPV6"
}
