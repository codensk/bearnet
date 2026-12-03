#!/usr/bin/env bats

setup() {
    export ARTIFACT_ROOT="$BATS_TEST_TMPDIR/artifacts"
    export CANARY_FILE="$BATS_TEST_TMPDIR/canaries.txt"
    mkdir -p "$ARTIFACT_ROOT/one"
    printf 'ALPHA_CANARY_ONE\nBETA_CANARY_TWO\n' > "$CANARY_FILE"
    local artifact
    for artifact in installer.log terminal-output pty-output redacted; do
        printf 'safe output\n' > "$ARTIFACT_ROOT/one/$artifact"
    done
}

teardown() {
    rm -rf "$ARTIFACT_ROOT"
}

run_scan() {
    local expected_logs=${1:-1}
    local expected_canaries=${2:-2}
    run python3 "$BATS_TEST_DIRNAME/canary_scan.py" \
        --root "$ARTIFACT_ROOT" \
        --canaries "$CANARY_FILE" \
        --expected-logs "$expected_logs" \
        --expected-canaries "$expected_canaries"
}

@test "canary scan accepts a complete enumerated clean artifact set" {
    run_scan
    [ "$status" -eq 0 ]
    printf '%s' "$output" > "$BATS_TEST_TMPDIR/report.json"
    python3 - "$BATS_TEST_TMPDIR/report.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as report_file:
    report = json.load(report_file)
assert report["counts"] == {
    "installer_logs": 1,
    "terminal_outputs": 1,
    "pty_outputs": 1,
    "redact_stream_outputs": 1,
    "canaries": 2,
}
assert report["leaks"] == []
for category in (
    "installer_logs",
    "terminal_outputs",
    "pty_outputs",
    "redact_stream_outputs",
):
    assert len(report["files"][category]) == 1
    assert report["files"][category][0]["bytes"] == 12
    assert len(report["files"][category][0]["sha256"]) == 64
PY
}

@test "canary scan rejects a zero actual installer log set" {
    rm "$ARTIFACT_ROOT/one/installer.log"
    run_scan
    [ "$status" -eq 1 ]
    [[ $output == *'"code": "LOG_COUNT_MISMATCH"'* ]]
    [[ $output == *'"installer_logs": 0'* ]]
    [[ $output == *'"leaks": []'* ]]
}

@test "canary scan detects raw canary bytes in every output category" {
    local artifact
    for artifact in installer.log terminal-output pty-output redacted; do
        printf '\377prefixALPHA_CANARY_ONEsuffix' > "$ARTIFACT_ROOT/one/$artifact"
        run_scan
        [ "$status" -eq 1 ] || return 1
        [[ $output == *'"canary_index": 0'* ]] || return 1
        [[ $output == *"\"path\": \"one/$artifact\""* ]] || return 1
        printf 'safe output\n' > "$ARTIFACT_ROOT/one/$artifact"
    done
}

@test "canary scan checks numbered terminal captures" {
    rm "$ARTIFACT_ROOT/one/terminal-output"
    printf '\377prefixALPHA_CANARY_ONEsuffix' > "$ARTIFACT_ROOT/one/terminal-output.2"
    run_scan
    [ "$status" -eq 1 ]
    [[ $output == *'"canary_index": 0'* ]]
    [[ $output == *'"path": "one/terminal-output.2"'* ]]
}

@test "canary scan rejects an unexpected canary manifest count" {
    run_scan 1 3
    [ "$status" -eq 1 ]
    [[ $output == *'"code": "CANARY_COUNT_MISMATCH"'* ]]
    [[ $output == *'"canaries": 2'* ]]
}
