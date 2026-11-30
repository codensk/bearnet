#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=tests/e2e/lib/netns.sh
source "$SCRIPT_DIR/netns.sh"
# shellcheck source=tests/e2e/lib/capture.sh
source "$SCRIPT_DIR/capture.sh"

TEST_TMP=$(mktemp -d)
PIDS=()
PASS=0
FAIL=0
cleanup_tests() {
    local pid
    trap - EXIT
    for pid in "${PIDS[@]}"; do
        kill -KILL "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    rm -rf -- "$TEST_TMP"
}
trap cleanup_tests EXIT

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    return 1
}

expect_failure() {
    if "$@"; then
        fail "expected failure: $*"
    fi
}

run_test() {
    local name=$1
    shift
    if "$@"; then
        printf 'ok - %s\n' "$name"
        PASS=$((PASS + 1))
    else
        printf 'not ok - %s\n' "$name" >&2
        FAIL=$((FAIL + 1))
    fi
}

test_cleartext_negative_control() {
    local clean=$TEST_TMP/clean.txt
    local marked=$TEST_TMP/marked.txt
    printf 'encrypted frame bytes\n' >"$clean"
    printf 'GET / HTTP/1.1\n' >"$marked"
    assert_no_cleartext "$clean" || return 1
    expect_failure assert_no_cleartext "$marked" || return 1
    expect_failure assert_no_cleartext "$TEST_TMP/missing.txt"
}

test_route_command_failures_are_not_absence() {
    local bin=$TEST_TMP/bin
    mkdir -p "$bin"
    # shellcheck disable=SC2016
    printf '%s\n' '#!/usr/bin/env bash' 'case ${FAKE_IP_MODE:-empty} in' \
        '  empty) exit 0 ;;' '  default) printf "default via 192.0.2.1\\n" ;;' \
        '  failure) exit 2 ;;' 'esac' >"$bin/ip"
    chmod +x "$bin/ip"
    local PATH="$bin:$PATH"
    FAKE_IP_MODE=empty assert_no_default_route bn-test || return 1
    FAKE_IP_MODE=default expect_failure assert_no_default_route bn-test || return 1
    FAKE_IP_MODE=failure expect_failure assert_no_default_route bn-test
}

test_capture_readiness_and_read_errors() {
    local log=$TEST_TMP/ready.log
    printf 'tcpdump: listening on bn-test, link-type EN10MB\n' >"$log"
    sleep 5 &
    local pid=$!
    PIDS+=("$pid")
    wait_capture_ready "$pid" "$log" 0 || return 1
    expect_failure wait_capture_ready "$pid" "$TEST_TMP/missing.log" 0 || return 1
    : >"$log"
    expect_failure wait_capture_ready "$pid" "$log" 0 || return 1
    expect_failure count_capture_packets "$TEST_TMP/missing.pcap" 'ip'
}

test_capture_drop_diagnostics() {
    local log=$TEST_TMP/drops.log
    printf '0 packets dropped by kernel\n' >"$log"
    [[ $(capture_drop_count "$log") == 0 ]] || return 1
    printf '2 packets dropped by kernel\n' >"$log"
    expect_failure assert_capture_no_drops "$log" || return 1
    printf 'no diagnostics\n' >"$log"
    expect_failure capture_drop_count "$log"
}

test_bearnet_frame_shapes() {
    local valid_data valid_hello
    valid_data=$(printf '00%.0s' {1..34})
    valid_hello="01$(printf '00%.0s' {1..142})"
    validate_bearnet_frame "$valid_data" || return 1
    validate_bearnet_frame "$valid_hello" || return 1
    expect_failure validate_bearnet_frame "$(printf '00%.0s' {1..33})" || return 1
    expect_failure validate_bearnet_frame 'not-hex'
}

test_term_deadline_escalates_to_kill() {
    bash -c 'trap "" TERM; while :; do sleep 1; done' &
    local pid=$!
    PIDS+=("$pid")
    sleep 0.1
    SECONDS=0
    stop_process "$pid" TERM || return 1
    ((SECONDS <= 4)) || fail "TERM to KILL took $SECONDS seconds"
    ! kill -0 "$pid" 2>/dev/null
}

run_test 'cleartext detector rejects marker and read errors' test_cleartext_negative_control
run_test 'route command failure is not treated as no default route' test_route_command_failures_are_not_absence
run_test 'capture readiness and read failures are explicit' test_capture_readiness_and_read_errors
run_test 'capture drop diagnostics are mandatory' test_capture_drop_diagnostics
run_test 'BearNet frame shape validation rejects malformed payloads' test_bearnet_frame_shapes
run_test 'process TERM deadline escalates to KILL' test_term_deadline_escalates_to_kill

printf 'capture tests: %s passed, %s failed\n' "$PASS" "$FAIL"
((FAIL == 0))
