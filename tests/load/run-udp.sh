#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd -- "$SCRIPT_DIR/../.." && pwd)
# shellcheck source=/dev/null
source "$ROOT_DIR/tests/e2e/lib/netns.sh"
# shellcheck source=/dev/null
source "$ROOT_DIR/tests/e2e/lib/capture.sh"

CLIENT_NS=bn8-client-$$
SERVER_NS=bn8-server-$$
INTERNET_NS=bn8-internet-$$
CLIENT_OUTER=bn8c-out
SERVER_OUTER=bn8s-out
SERVER_INNER=bn8s-net
INTERNET_INNER=bn8i-net
SERVER_TUN=bn8stun
SERVER_OUTER_IPV4=10.100.0.2
CLIENT_OUTER_IPV4=10.100.0.1
SERVER_INNER_IPV4=10.200.0.1
INTERNET_IPV4=10.200.0.2
SERVER_TUN_IPV4=10.10.0.1
FIRST_TUNNEL_INT=168427522
CONFIG=$SCRIPT_DIR/udp-100.toml
LOAD_BIN=${BEARNET_LOAD_BIN:-$ROOT_DIR/target/debug/bearnet-load}
CLI_BIN=${BEARNET_CLI_BIN:-$ROOT_DIR/target/debug/bearnet-cli}
SERVER_BIN=${BEARNET_SERVER_BIN:-$ROOT_DIR/target/debug/bearnet-server}
RUNTIME_DIR=$SCRIPT_DIR/.runtime
RESULT_DIR=$RUNTIME_DIR/results-$$
RAW_DIR=$RESULT_DIR/raw
INTERNET_RECEIVER_DIR=$RUNTIME_DIR/internet-receiver
GENERATED_DIR=$RESULT_DIR/generated
WORK_DIR=$GENERATED_DIR/private
CLIENTS=100
DURATION=15
STREAMS=1
OFFERED_BITS_PER_SECOND=10000000
CLIENTS_SET=0
DURATION_SET=0
MODE="namespace-smoke"
FORMAL=0
ROLE=""
NIC=""
SERVER_PID=""
POLICY_IPS=()
PIDS=()
PROCESS_GROUPS=()
CLIENT_PIDS=()
ROOT_LINKS=()
CREATED_NAMESPACES=()
PASS_PENDING=0
PASS_MESSAGE=""

log() {
    printf '[load] %s\n' "$*"
}

in_ns() {
    local namespace=$1
    shift
    if [[ $namespace == "-" ]]; then
        "$@"
    else
        ip netns exec "$namespace" "$@"
    fi
}

start_group() {
    local namespace=$1
    shift
    if [[ $namespace == "-" ]]; then
        setsid "$@" &
    else
        setsid ip netns exec "$namespace" "$@" &
    fi
    TRACKED_PID=$!
    PIDS+=("$TRACKED_PID")
    PROCESS_GROUPS+=("$TRACKED_PID")
}

process_group_alive() {
    ps -eo pgid=,stat= | awk -v group="$1" '
        $1 == group && $2 !~ /^Z/ { found = 1 }
        END { exit found ? 0 : 1 }
    '
}

stop_process_group() {
    local pid=$1
    if ! process_group_alive "$pid"; then
        wait "$pid" 2>/dev/null || true
        return 0
    fi
    kill -TERM -- "-$pid" 2>/dev/null || true
    for ((attempt = 0; attempt < PROCESS_TERM_TIMEOUT * 10; attempt++)); do
        if ! process_group_alive "$pid"; then
            wait "$pid" 2>/dev/null || true
            return 0
        fi
        sleep 0.1
    done
    kill -KILL -- "-$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    if process_group_alive "$pid"; then
        netns_error "process group $pid survived TERM deadline and KILL"
        return 1
    fi
}

cleanup() {
    local status=$?
    local cleanup_failed=0
    local pid namespace link
    trap - EXIT INT TERM
    for pid in "${PROCESS_GROUPS[@]}"; do
        stop_process_group "$pid" || cleanup_failed=1
    done
    for pid in "${PIDS[@]}"; do
        stop_process "$pid" TERM || cleanup_failed=1
    done
    if [[ $MODE == distributed && $ROLE == client ]]; then
        for namespace in "${POLICY_IPS[@]}"; do
            ip rule del from "$namespace/32" 2>/dev/null || cleanup_failed=1
        done
    fi
    for namespace in "${CREATED_NAMESPACES[@]}"; do
        ip netns del "$namespace" 2>/dev/null || cleanup_failed=1
    done
    for link in "${ROOT_LINKS[@]}"; do
        if ip link show dev "$link" >/dev/null 2>&1; then
            ip link del "$link" 2>/dev/null || cleanup_failed=1
        fi
    done
    if [[ -n $WORK_DIR && ( $WORK_DIR == "$RESULT_DIR"/* || $WORK_DIR == "$RUNTIME_DIR"/work-* || $WORK_DIR == "$RUNTIME_DIR"/distributed-generated/private ) ]]; then
        rm -rf -- "$WORK_DIR" || cleanup_failed=1
    fi
    if ((status == 0 && cleanup_failed)); then
        status=1
    fi
    if ((status == 0 && cleanup_failed == 0 && PASS_PENDING)); then
        log "$PASS_MESSAGE"
    fi
    exit "$status"
}

install_traps() {
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
}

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

wait_for_iperf_ports() {
    local ready=0
    for _ in {1..100}; do
        ready=$(in_ns "$INTERNET_NS" ss -ltn | awk -v first=5201 -v count="$CLIENTS" '
            {
                split($4, address, ":")
                port = address[length(address)] + 0
                if (port >= first && port < first + count) {
                    seen[port] = 1
                }
            }
            END { print length(seen) }
        ')
        if ((ready == CLIENTS)); then
            return 0
        fi
        sleep 0.05
    done
    netns_error "not all iperf3 servers became ready ($ready/$CLIENTS)"
    return 1
}

format_ipv4() {
    local value=$1
    printf '%d.%d.%d.%d\n' \
        $(((value >> 24) & 255)) $(((value >> 16) & 255)) \
        $(((value >> 8) & 255)) $((value & 255))
}

profile_ip() {
    local index=$1
    format_ipv4 "$((FIRST_TUNNEL_INT + index))"
}

offered_rate_per_stream() {
    local divisor=$((CLIENTS * STREAMS))
    if ((divisor <= 0 || OFFERED_BITS_PER_SECOND % divisor != 0)); then
        netns_error "offered_bits_per_second must divide exactly across profiles and streams"
        return 1
    fi
    printf '%d\n' "$((OFFERED_BITS_PER_SECOND / divisor))"
}

parse_arguments() {
    local value
    while (($#)); do
        case $1 in
            --clients)
                [[ $# -ge 2 ]] || return 1
                CLIENTS=$2
                CLIENTS_SET=1
                shift 2
                ;;
            --duration)
                [[ $# -ge 2 && $2 =~ ^[1-9][0-9]*s$ ]] || return 1
                DURATION=${2%s}
                DURATION_SET=1
                shift 2
                ;;
            --config)
                [[ $# -ge 2 ]] || return 1
                CONFIG=$2
                shift 2
                ;;
            --smoke)
                MODE="namespace-smoke"
                shift
                ;;
            --distributed)
                MODE="distributed"
                shift
                ;;
            --formal)
                FORMAL=1
                shift
                ;;
            --role)
                [[ $# -ge 2 ]] || return 1
                ROLE=$2
                shift 2
                ;;
            --nic)
                [[ $# -ge 2 ]] || return 1
                NIC=$2
                shift 2
                ;;
            *)
                netns_error "unknown or incomplete argument: $1"
                return 1
                ;;
        esac
    done
    if [[ ! $CLIENTS =~ ^[1-9][0-9]*$ ]] || ((CLIENTS < 1 || CLIENTS > 100)); then
        netns_error "--clients must be in 1..=100"
        return 1
    fi
    if ((FORMAL)) && [[ $MODE != distributed ]]; then
        netns_error "formal verification requires --distributed and real hosts"
        return 1
    fi
    if [[ $MODE == distributed ]]; then
        if [[ ! $ROLE =~ ^(client|server|internet)$ || -z $NIC ]]; then
            netns_error "distributed mode requires --role client|server|internet and --nic <name>"
            return 1
        fi
    elif [[ -n $ROLE ]]; then
        netns_error "--role is valid only with --distributed"
        return 1
    fi
    value=$(awk -F= '/^profiles[[:space:]]*=/{gsub(/[[:space:]]/, "", $2); print $2}' "$CONFIG")
    if [[ ! $value =~ ^[1-9][0-9]*$ ]]; then
        netns_error "config profiles is invalid"
        return 1
    fi
    if ((CLIENTS_SET)) && [[ $value != "$CLIENTS" ]]; then
        netns_error "config profiles ($value) does not match --clients ($CLIENTS)"
        return 1
    fi
    CLIENTS=$value
    value=$(awk -F= '/^duration_seconds[[:space:]]*=/{gsub(/[[:space:]]/, "", $2); print $2}' "$CONFIG")
    if [[ ! $value =~ ^[1-9][0-9]*$ ]]; then
        netns_error "config duration_seconds is invalid"
        return 1
    fi
    if ((DURATION_SET)) && [[ $value != "$DURATION" ]]; then
        netns_error "config duration_seconds ($value) does not match --duration (${DURATION}s)"
        return 1
    fi
    DURATION=$value
    value=$(awk -F= '/^streams[[:space:]]*=/{gsub(/[[:space:]]/, "", $2); print $2}' "$CONFIG")
    if [[ ! $value =~ ^[1-9][0-9]*$ ]]; then
        netns_error "config streams is invalid"
        return 1
    fi
    STREAMS=$value
    value=$(awk -F= '/^offered_bits_per_second[[:space:]]*=/{gsub(/[[:space:]]/, "", $2); print $2}' "$CONFIG")
    if [[ ! $value =~ ^[1-9][0-9]*$ ]]; then
        netns_error "config offered_bits_per_second is invalid"
        return 1
    fi
    OFFERED_BITS_PER_SECOND=$value
    offered_rate_per_stream >/dev/null
    value=$(awk -F'"' '/^test_endpoint[[:space:]]*=/{print $2}' "$CONFIG")
    if [[ ! $value =~ ^[0-9.]+$ ]]; then
        netns_error "config test_endpoint must be an IPv4 address"
        return 1
    fi
    INTERNET_IPV4=$value
    value=$(awk -F'"' '/^first_tunnel_ipv4[[:space:]]*=/{print $2}' "$CONFIG")
    if [[ ! $value =~ ^[0-9.]+$ ]]; then
        netns_error "config first_tunnel_ipv4 must be an IPv4 address"
        return 1
    fi
    local a b c d
    IFS=. read -r a b c d <<<"$value"
    if ((10#$a > 255 || 10#$b > 255 || 10#$c > 255 || 10#$d > 255)); then
        netns_error "config first_tunnel_ipv4 has an invalid octet"
        return 1
    fi
    FIRST_TUNNEL_INT=$(((10#$a << 24) + (10#$b << 16) + (10#$c << 8) + 10#$d))
    SERVER_TUN_IPV4=$(format_ipv4 "$((FIRST_TUNNEL_INT - 1))")
}

start_iperf_servers() {
    local index port receiver_dir=$RAW_DIR
    if [[ $MODE == distributed && $ROLE == internet ]]; then
        receiver_dir=$INTERNET_RECEIVER_DIR
    fi
    for ((index = 0; index < CLIENTS; index++)); do
        port=$((5201 + index))
        start_group "$INTERNET_NS" iperf3 -s --json --bind "$INTERNET_IPV4" -p "$port" -1 \
            >"$receiver_dir/iperf-server-$index.json" 2>&1
    done
    wait_for_iperf_ports
}

sample_memory() {
    local role=$1
    local output=$2
    local limit=$3
    shift 3
    local pids=("$@")
    local elapsed=0 pid rss total host now previous next_sample remaining_us sleep_seconds
    local duration_microseconds
    host=$(hostname)
    previous=${EPOCHREALTIME//./}
    : >"$output"
    while ((limit == 0 || elapsed < limit)); do
        elapsed=$((elapsed + 1))
        next_sample=$((previous + 1000000))
        now=${EPOCHREALTIME//./}
        remaining_us=$((next_sample - now))
        if ((remaining_us > 0)); then
            printf -v sleep_seconds '%d.%06d' "$((remaining_us / 1000000))" "$((remaining_us % 1000000))"
            sleep "$sleep_seconds"
        fi
        now=${EPOCHREALTIME//./}
        duration_microseconds=$((now - previous))
        previous=$now
        total=0
        for pid in "${pids[@]}"; do
            if [[ -r /proc/$pid/status ]]; then
                rss=$(awk '/^VmRSS:/{print $2}' "/proc/$pid/status")
                total=$((total + ${rss:-0}))
            fi
        done
        printf '{"elapsed_seconds":%d,"duration_microseconds":%d,"host":"%s","role":"%s","memory_bytes":%d}\n' \
            "$elapsed" "$duration_microseconds" "$host" "$role" "$((total * 1024))" >>"$output"
    done
}

tunnel_pid_alive() {
    local pid=$1 stat
    [[ $pid =~ ^[0-9]+$ ]] || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    read -r stat 2>/dev/null <"/proc/$pid/stat" || return 1
    stat=${stat##*) }
    [[ ${stat:0:1} != [ZXx] ]]
}

monitor_tunnel_pids() {
    local output=$1 limit=$2
    local elapsed=0 index pid alive_csv server_alive remaining_us sleep_seconds next_sample
    next_sample=${EPOCHREALTIME//./}
    : >"$output"
    while ((limit == 0 || elapsed < limit)); do
        next_sample=$((next_sample + 1000000))
        remaining_us=$((next_sample - ${EPOCHREALTIME//./}))
        if ((remaining_us > 0)); then
            printf -v sleep_seconds '%d.%06d' "$((remaining_us / 1000000))" "$((remaining_us % 1000000))"
            sleep "$sleep_seconds"
        fi
        elapsed=$((elapsed + 1))
        alive_csv=""
        for index in "${!CLIENT_PIDS[@]}"; do
            pid=${CLIENT_PIDS[$index]}
            if ! tunnel_pid_alive "$pid"; then
                netns_error "tunnel profile $index exited during load (pid $pid)"
                return 1
            fi
            alive_csv+="${alive_csv:+,}$index"
        done
        server_alive=null
        if [[ -n $SERVER_PID ]]; then
            if ! tunnel_pid_alive "$SERVER_PID"; then
                netns_error "server tunnel exited during load (pid $SERVER_PID)"
                return 1
            fi
            server_alive=true
        fi
        printf '{"elapsed_seconds":%d,"alive_profile_ids":[%s],"server_alive":%s}\n' \
            "$elapsed" "$alive_csv" "$server_alive" >>"$output"
    done
}

start_profiles() {
    local index tun ip table
    for ((index = 0; index < CLIENTS; index++)); do
        tun=bn8c$index
        ip=$(profile_ip "$index")
        start_group "$CLIENT_NS" "$CLI_BIN" connect \
            --profile "$WORK_DIR/client-$(printf '%03d' "$index").bearnet" --tun "$tun" \
            >"$RAW_DIR/client-$index.log" 2>&1
        CLIENT_PIDS+=("$TRACKED_PID")
        sleep 0.05
    done
    for ((index = 0; index < CLIENTS; index++)); do
        tun=bn8c$index
        ip=$(profile_ip "$index")
        table=$((100 + index))
        wait_for_link "$CLIENT_NS" "$tun" "${CLIENT_PIDS[$index]}"
        in_ns "$CLIENT_NS" ip addr add "$ip/32" dev "$tun"
        in_ns "$CLIENT_NS" ip link set dev "$tun" up
        in_ns "$CLIENT_NS" ip rule add from "$ip/32" table "$table"
        POLICY_IPS+=("$ip")
        in_ns "$CLIENT_NS" ip route add "$INTERNET_IPV4/32" dev "$tun" table "$table"
        if [[ -n $SERVER_NS ]]; then
            in_ns "$SERVER_NS" ip route add "$ip/32" dev "$SERVER_TUN"
        fi
    done
}

check_profile_session() {
    local ip=$1
    local output=$2
    if [[ $CLIENT_NS == "-" ]]; then
        timeout 8 ping -4 -c 2 -W 2 -I "$ip" "$INTERNET_IPV4" >"$output" 2>&1
    else
        timeout 8 ip netns exec "$CLIENT_NS" ping -4 -c 2 -W 2 -I "$ip" \
            "$INTERNET_IPV4" >"$output" 2>&1
    fi
}

verify_sessions() {
    local index ip output established=0
    for ((index = 0; index < CLIENTS; index++)); do
        ip=$(profile_ip "$index")
        output=$RAW_DIR/ping-$index.log
        if check_profile_session "$ip" "$output"; then
            established=$((established + 1))
        else
            netns_error "profile $index did not establish bidirectional IP connectivity"
            return 1
        fi
    done
    printf '%d\n' "$established" >"$RAW_DIR/sessions-established"
}

collect_listener_results() {
    local index source
    if [[ $MODE != distributed ]]; then
        return 0
    fi
    rm -f -- "$RAW_DIR"/iperf-server-*.json
    if [[ -n ${BEARNET_LOAD_INTERNET_RECEIVER_DIR:-} ]]; then
        if [[ ! -d $BEARNET_LOAD_INTERNET_RECEIVER_DIR || -L $BEARNET_LOAD_INTERNET_RECEIVER_DIR ]]; then
            netns_error "verified Internet receiver directory is unavailable"
            return 1
        fi
        for ((index = 0; index < CLIENTS; index++)); do
            source=$BEARNET_LOAD_INTERNET_RECEIVER_DIR/iperf-server-$index.json
            if [[ ! -f $source || -L $source ]]; then
                netns_error "missing or unsafe listener artifact: $source"
                return 1
            fi
            cp -- "$source" "$RAW_DIR/iperf-server-$index.json"
        done
    elif [[ -n ${BEARNET_LOAD_INTERNET_SSH:-} && -n ${BEARNET_LOAD_INTERNET_ROOT:-} ]]; then
        scp -q -o BatchMode=yes -o StrictHostKeyChecking=yes -- \
            "$BEARNET_LOAD_INTERNET_SSH:$BEARNET_LOAD_INTERNET_ROOT/tests/load/.runtime/internet-receiver/iperf-server-*.json" \
            "$RAW_DIR/"
    else
        netns_error "distributed listener evidence requires BEARNET_LOAD_INTERNET_SSH/ROOT or a verified receiver directory"
        return 1
    fi
}

collect_server_memory() {
    if [[ -n ${BEARNET_LOAD_SERVER_MEMORY_FILE:-} ]]; then
        if [[ ! -f $BEARNET_LOAD_SERVER_MEMORY_FILE || -L $BEARNET_LOAD_SERVER_MEMORY_FILE ]]; then
            netns_error "unsafe or missing pre-copied server memory file"
            return 1
        fi
        cp -- "$BEARNET_LOAD_SERVER_MEMORY_FILE" "$RAW_DIR/memory-server.jsonl"
    elif [[ -n ${BEARNET_LOAD_SERVER_SSH:-} && -n ${BEARNET_LOAD_SERVER_ROOT:-} ]]; then
        scp -q -o BatchMode=yes -o StrictHostKeyChecking=yes -- \
            "$BEARNET_LOAD_SERVER_SSH:$BEARNET_LOAD_SERVER_ROOT/tests/load/.runtime/server-memory.jsonl" \
            "$RAW_DIR/memory-server.jsonl"
    else
        : >"$RAW_DIR/memory-server.jsonl"
    fi
}

run_iperf_clients() {
    local index ip port pid rate
    local load_pids=()
    rate=$(offered_rate_per_stream)
    for ((index = 0; index < CLIENTS; index++)); do
        ip=$(profile_ip "$index")
        port=$((5201 + index))
        start_group "$CLIENT_NS" timeout --signal=TERM --kill-after=5 "$((DURATION + 30))" \
            iperf3 -c "$INTERNET_IPV4" -p "$port" \
            -u -b "$rate" -P "$STREAMS" --bind "$ip" -t "$DURATION" --json \
            >"$RAW_DIR/iperf-$index.json" 2>&1
        load_pids+=("$TRACKED_PID")
    done
    monitor_tunnel_pids "$RAW_DIR/tunnel-status.jsonl" "$DURATION" &
    pid=$!
    PIDS+=("$pid")
    load_pids+=("$pid")
    sample_memory client "$RAW_DIR/memory-client.jsonl" "$DURATION" "${CLIENT_PIDS[@]}" &
    pid=$!
    PIDS+=("$pid")
    load_pids+=("$pid")
    if [[ -n $SERVER_PID ]]; then
        sample_memory server "$RAW_DIR/memory-server.jsonl" "$DURATION" "$SERVER_PID" &
        pid=$!
        PIDS+=("$pid")
        load_pids+=("$pid")
    fi
    for ((index = 0; index < CLIENTS; index++)); do
        ip=$(profile_ip "$index")
        start_group "$CLIENT_NS" timeout --signal=TERM --kill-after=5 "$((DURATION + 30))" \
            ping -4 -c "$DURATION" -i 1 -W 1 -I "$ip" "$INTERNET_IPV4" \
            >"$RAW_DIR/loaded-ping-$index.log" 2>&1
        load_pids+=("$TRACKED_PID")
    done
    local failures=0
    for pid in "${load_pids[@]}"; do
        if ! wait "$pid"; then
            failures=$((failures + 1))
        fi
    done
    if ((failures)); then
        netns_error "$failures load or measurement processes failed"
        return 1
    fi
    if [[ $MODE == distributed ]]; then
        collect_listener_results
        collect_server_memory
    fi
}

aggregate_results() {
    python3 "$SCRIPT_DIR/aggregate.py" "$RAW_DIR" "$DURATION" --expected-profiles "$CLIENTS"
    if ((FORMAL == 0)); then
        python3 - "$RAW_DIR/aggregate.json" "$DURATION" "$CLIENTS" <<'PY'
import json
import sys
report = json.load(open(sys.argv[1]))
duration = int(sys.argv[2])
profiles = int(sys.argv[3])
def bounded_activity(samples, profile_id, field):
    active = 0
    longest = 0
    current = 0
    for sample in samples:
        value = sample["profile_progress"][profile_id][field]
        present = value is not None and (field == "loaded_rtt_microseconds" or value > 0)
        if present:
            active += 1
            current = 0
        else:
            current += 1
            longest = max(longest, current)
    return active * 10 >= len(samples) * 9 and longest <= 3

complete = (
    report["sessions_established"] == profiles
    and len(report["samples"]) == duration
    and report["throughput"]["forward_status"] == "measured"
    and report["loss"]["status"] == "measured"
    and report["rtt_status"] == "measured"
    and report["memory_status"] == "measured"
    and all(
        sample["duration_microseconds"] is not None
        and sample["forward_bits_per_second"] is not None
        and sample["forward_bytes"] is not None
        and sample["memory_bytes"] is not None
        and {entry["role"] for entry in sample["memory_by_host"] if entry["memory_bytes"] is not None} == {"client", "server"}
        and len(sample["profile_progress"]) == profiles
        for sample in report["samples"]
    )
    and all(
        bounded_activity(report["samples"], profile_id, "receiver_bytes")
        and bounded_activity(report["samples"], profile_id, "loaded_rtt_microseconds")
        for profile_id in range(profiles)
    )
)
if not complete:
    raise SystemExit("smoke measurements are incomplete or unverified")
PY
    fi
    local report_args=(
        report --config "$CONFIG" --input "$RAW_DIR/aggregate.json"
        --output "$RESULT_DIR/report.json"
    )
    if ((FORMAL)); then
        report_args+=(--formal)
    fi
    if [[ $MODE == distributed ]]; then
        "$LOAD_BIN" "${report_args[@]}" --nic "$NIC"
    else
        in_ns "$CLIENT_NS" "$LOAD_BIN" "${report_args[@]}" --nic "$CLIENT_OUTER"
    fi
    python3 - "$RESULT_DIR" <<'PY'
import json
import pathlib
import sys
result = pathlib.Path(sys.argv[1])
report = json.loads((result / "report.json").read_text())
summary = (
    f"schema_version: {report['schema_version']}\n"
    f"status: {report['status']}\n"
    f"sessions_established: {report['sessions_established']}\n"
    f"offered_bits_per_second: {report['configuration']['offered_bits_per_second']}\n"
    f"receiver_forward_bits_per_second: {report['throughput']['forward_bits_per_second']}\n"
    f"receiver_reverse_bits_per_second: {report['throughput']['reverse_bits_per_second']}\n"
    f"loss_packets: {report['loss']['packets']}\n"
    f"loss_basis_points: {report['loss']['basis_points']}\n"
    f"loaded_rtt_microseconds: {report['rtt_microseconds']}\n"
    f"rtt_status: {report['rtt_status']}\n"
    f"peak_memory_bytes: {report['memory_bytes']}\n"
    f"memory_status: {report['memory_status']}\n"
    f"raw_results: {result / 'raw'}\n"
)
(result / "summary.txt").write_text(summary)
print(summary, end="")
PY
}

run_distributed() {
    local index ip binary pid failures=0
    GENERATED_DIR=$RUNTIME_DIR/distributed-generated
    WORK_DIR=$GENERATED_DIR/private
    if [[ $ROLE == client ]]; then
        CLIENT_NS="-"
        SERVER_NS=""
        INTERNET_NS=""
    elif [[ $ROLE == server ]]; then
        CLIENT_NS=""
        SERVER_NS="-"
        INTERNET_NS=""
    else
        CLIENT_NS=""
        SERVER_NS=""
        INTERNET_NS="-"
    fi
    install_traps
    preflight
    if ! command -v setsid >/dev/null 2>&1; then
        netns_error "required command is missing: setsid"
        return 1
    fi
    for binary in "$LOAD_BIN" "$CLI_BIN" "$SERVER_BIN"; do
        if [[ ! -x $binary ]]; then
            netns_error "build the load and tunnel binaries first: cargo build --workspace"
            return 1
        fi
    done
    if ((FORMAL)); then
        "$LOAD_BIN" preflight --config "$CONFIG" --nic "$NIC" --formal
    fi
    if [[ $ROLE != internet && ! -r $WORK_DIR/server.toml ]]; then
        netns_error "copy the generated bundle to $GENERATED_DIR on each dedicated real host"
        return 1
    fi
    umask 077
    mkdir -p "$RAW_DIR"
    case $ROLE in
        server)
            start_group "$SERVER_NS" "$SERVER_BIN" run --config "$WORK_DIR/server.toml" \
                >"$RAW_DIR/server.log" 2>&1
            SERVER_PID=$TRACKED_PID
            wait_for_link "$SERVER_NS" "$SERVER_TUN" "$SERVER_PID"
            in_ns "$SERVER_NS" ip addr add "$SERVER_TUN_IPV4/32" dev "$SERVER_TUN"
            in_ns "$SERVER_NS" ip link set dev "$SERVER_TUN" up
            for ((index = 0; index < CLIENTS; index++)); do
                ip=$(profile_ip "$index")
                in_ns "$SERVER_NS" ip route add "$ip/32" dev "$SERVER_TUN"
            done
            sample_memory server "$RUNTIME_DIR/server-memory.jsonl" 0 "$SERVER_PID" &
            pid=$!
            PIDS+=("$pid")
            log "server role ready on a dedicated real host; stop after the client completes"
            for pid in "${PROCESS_GROUPS[@]}"; do
                wait "$pid" || true
            done
            netns_error "server role process exited"
            return 1
            ;;
        internet)
            mkdir -p "$INTERNET_RECEIVER_DIR"
            rm -f -- "$INTERNET_RECEIVER_DIR"/iperf-server-*.json
            start_iperf_servers
            log "Internet role ready on a dedicated real host"
            for pid in "${PROCESS_GROUPS[@]}"; do
                if ! wait "$pid"; then
                    failures=$((failures + 1))
                fi
            done
            if ((failures)); then
                netns_error "$failures Internet role iperf3 servers failed"
                return 1
            fi
            log "Internet role completed all one-shot profile listeners"
            ;;
        client)
            start_profiles
            verify_sessions
            log "running $CLIENTS distributed profiles for $DURATION seconds"
            run_iperf_clients
            aggregate_results
            PASS_MESSAGE="PASS: $CLIENTS distributed profiles; report: $RESULT_DIR/report.json"
            PASS_PENDING=1
            ;;
    esac
}

main() {
    if [[ " $* " == *" --distributed "* ]]; then
        MODE="distributed"
        GENERATED_DIR=$RUNTIME_DIR/distributed-generated
        WORK_DIR=$GENERATED_DIR/private
        install_traps
    fi
    parse_arguments "$@"
    if [[ $MODE == distributed ]]; then
        run_distributed
        return
    fi
    preflight
    if ! command -v setsid >/dev/null 2>&1; then
        netns_error "required command is missing: setsid"
        return 1
    fi
    for binary in "$LOAD_BIN" "$CLI_BIN" "$SERVER_BIN"; do
        if [[ ! -x $binary ]]; then
            netns_error "build the load and tunnel binaries first: cargo build --workspace"
            return 1
        fi
    done
    umask 077
    mkdir -p "$RAW_DIR"
    install_traps
    "$LOAD_BIN" --config "$CONFIG" --output-dir "$GENERATED_DIR"

    log "creating isolated namespaces for $CLIENTS profiles"
    ip netns add "$CLIENT_NS"
    CREATED_NAMESPACES+=("$CLIENT_NS")
    ip netns add "$SERVER_NS"
    CREATED_NAMESPACES+=("$SERVER_NS")
    ip netns add "$INTERNET_NS"
    CREATED_NAMESPACES+=("$INTERNET_NS")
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
    in_ns "$CLIENT_NS" ip link set dev "$CLIENT_OUTER" up
    in_ns "$SERVER_NS" ip addr add "$SERVER_OUTER_IPV4/30" dev "$SERVER_OUTER"
    in_ns "$SERVER_NS" ip addr add "$SERVER_INNER_IPV4/30" dev "$SERVER_INNER"
    in_ns "$SERVER_NS" ip link set dev "$SERVER_OUTER" up
    in_ns "$SERVER_NS" ip link set dev "$SERVER_INNER" up
    in_ns "$SERVER_NS" sysctl -qw net.ipv4.ip_forward=1
    in_ns "$SERVER_NS" iptables -P FORWARD DROP
    in_ns "$SERVER_NS" iptables -A FORWARD -o "$SERVER_INNER" -d "$INTERNET_IPV4" -j ACCEPT
    in_ns "$SERVER_NS" iptables -A FORWARD -i "$SERVER_INNER" -s "$INTERNET_IPV4" -j ACCEPT
    in_ns "$SERVER_NS" iptables -t nat -A POSTROUTING -o "$SERVER_INNER" -j MASQUERADE
    in_ns "$INTERNET_NS" ip addr add "$INTERNET_IPV4/30" dev "$INTERNET_INNER"
    in_ns "$INTERNET_NS" ip link set dev "$INTERNET_INNER" up

    start_group "$SERVER_NS" "$SERVER_BIN" run --config "$WORK_DIR/server.toml" \
        >"$RAW_DIR/server.log" 2>&1
    SERVER_PID=$TRACKED_PID
    wait_for_link "$SERVER_NS" "$SERVER_TUN" "$SERVER_PID"
    in_ns "$SERVER_NS" ip addr add "$SERVER_TUN_IPV4/32" dev "$SERVER_TUN"
    in_ns "$SERVER_NS" ip link set dev "$SERVER_TUN" up
    start_iperf_servers
    start_profiles
    verify_sessions
    assert_no_default_route "$CLIENT_NS"
    log "running $CLIENTS profiles for $DURATION seconds"
    run_iperf_clients
    aggregate_results
    PASS_MESSAGE="PASS: $CLIENTS isolated profiles; report: $RESULT_DIR/report.json"
    PASS_PENDING=1
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
