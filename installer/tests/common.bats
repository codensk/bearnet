#!/usr/bin/env bats

load test_helper

@test "strict runtime traps command errors without leaking the failing command and cleans temporary files" {
    make_script <<'SCRIPT'
log_init
touch "$BATS_TEST_TMPDIR/stale.tmp"
register_cleanup_file "$BATS_TEST_TMPDIR/stale.tmp"
fail_with_canary() {
    return 37
}
fail_with_canary "DO_NOT_LOG_COMMAND_CANARY"
touch "$BATS_TEST_TMPDIR/unreachable"
SCRIPT
    run_script
    [ "$status" -eq 37 ]
    [ ! -e "$BATS_TEST_TMPDIR/stale.tmp" ]
    [ ! -e "$BATS_TEST_TMPDIR/unreachable" ]
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "Ошибка"
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" "DO_NOT_LOG_COMMAND_CANARY"
}

@test "pipefail triggers the error trap and interrupt-safe cleanup" {
    make_script <<'SCRIPT'
log_init
touch "$BATS_TEST_TMPDIR/pipeline-stale.tmp"
register_cleanup_file "$BATS_TEST_TMPDIR/pipeline-stale.tmp"
false | cat
touch "$BATS_TEST_TMPDIR/unreachable"
SCRIPT
    run_script
    [ "$status" -ne 0 ]
    [ ! -e "$BATS_TEST_TMPDIR/pipeline-stale.tmp" ]
    [ ! -e "$BATS_TEST_TMPDIR/unreachable" ]
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "Ошибка"
}

@test "SIGINT exits with 130 and removes registered temporary files" {
    make_script <<'SCRIPT'
log_init
touch "$BATS_TEST_TMPDIR/interrupted.tmp"
register_cleanup_file "$BATS_TEST_TMPDIR/interrupted.tmp"
kill -INT $$
touch "$BATS_TEST_TMPDIR/unreachable"
SCRIPT
    run_script
    [ "$status" -eq 130 ]
    [ ! -e "$BATS_TEST_TMPDIR/interrupted.tmp" ]
    [ ! -e "$BATS_TEST_TMPDIR/unreachable" ]
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "прервана"
}

@test "runtime roots default to the specified system paths" {
    make_script <<'SCRIPT'
unset BEARNET_STATE_ROOT BEARNET_CONFIG_ROOT BEARNET_LOG_ROOT
source "$INSTALLER_LIB_DIR/common.sh"
printf '%s\n%s\n%s\n' "$BEARNET_STATE_ROOT" "$BEARNET_CONFIG_ROOT" "$BEARNET_LOG_ROOT"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [ "${lines[0]}" = "/var/lib/bearnet/installer" ]
    [ "${lines[1]}" = "/etc/bearnet" ]
    [ "${lines[2]}" = "/var/log/bearnet" ]
}

@test "rerun preserves service access to the existing configuration directory" {
    mkdir -p "$BEARNET_CONFIG_ROOT"
    chmod 750 "$BEARNET_CONFIG_ROOT"
    touch "$BEARNET_CONFIG_ROOT/control.toml"
    make_script <<'SCRIPT'
runtime_init
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    assert_mode 750 "$BEARNET_CONFIG_ROOT"
}

@test "main initializes redirected roots with restrictive permissions and a UTC log" {
    run bash "$INSTALLER_ENTRYPOINT"
    [ "$status" -eq 0 ]
    [ -d "$BEARNET_STATE_ROOT" ]
    [ -d "$BEARNET_CONFIG_ROOT" ]
    [ -d "$BEARNET_LOG_ROOT" ]
    assert_mode 700 "$BEARNET_STATE_ROOT"
    assert_mode 700 "$BEARNET_CONFIG_ROOT"
    assert_mode 700 "$BEARNET_LOG_ROOT"
    assert_mode 600 "$BEARNET_LOG_ROOT/installer.log"
    local log_text
    log_text="$(<"$BEARNET_LOG_ROOT/installer.log")"
    [[ $log_text =~ [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z ]]
}

@test "state round-trips shell substitutions spaces newlines backslashes and globs as inert data" {
    make_script <<'SCRIPT'
value="\$(touch $BATS_TEST_TMPDIR/state-pwned)  * ? [abc] \\literal
вторая строка  "
printf '%s' "$value" > "$BATS_TEST_TMPDIR/expected"
state_set "answers.domain" "$value"
state_get "answers.domain" > "$BATS_TEST_TMPDIR/actual"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    assert_file_equals "$BATS_TEST_TMPDIR/expected" "$BATS_TEST_TMPDIR/actual"
    [ ! -e "$BATS_TEST_TMPDIR/state-pwned" ]
}

@test "missing state fails cleanly and traversal keys are rejected" {
    make_script <<'SCRIPT'
if state_get "missing" > "$BATS_TEST_TMPDIR/missing-output"; then
    exit 90
fi
state_set "../escaped" "bad"
SCRIPT
    run_script
    [ "$status" -eq 2 ]
    [ ! -s "$BATS_TEST_TMPDIR/missing-output" ]
    [ ! -e "$BATS_TEST_TMPDIR/escaped" ]
}

@test "state files and directories stay private even under a permissive caller umask" {
    make_script <<'SCRIPT'
umask 022
state_set "permissions" "value"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    assert_mode 700 "$BEARNET_STATE_ROOT"
    assert_mode 700 "$BEARNET_STATE_ROOT/state"
    assert_mode 600 "$BEARNET_STATE_ROOT/state/permissions"
}

@test "concurrent state writers and readers observe only complete values and no temporary files" {
    make_script <<'SCRIPT'
printf -v alpha '%064d' 0
printf -v beta '%064d' 0
alpha=${alpha//0/A}
beta=${beta//0/B}
state_set "atomic" "$alpha"
pids=()
for round in 1 2 3 4; do
    (
        for iteration in 1 2 3 4 5 6 7 8 9 10; do
            state_set "atomic" "$alpha"
            state_set "atomic" "$beta"
        done
    ) &
    pids+=("$!")
done
(
    for iteration in {1..200}; do
        current="$(state_get "atomic")"
        if [[ $current != "$alpha" && $current != "$beta" ]]; then
            exit 91
        fi
    done
) &
reader=$!
for pid in "${pids[@]}"; do
    wait "$pid"
done
wait "$reader"
state_get "atomic" > "$BATS_TEST_TMPDIR/atomic-final"
shopt -s nullglob
temporary=("$BEARNET_STATE_ROOT/state"/.atomic.*)
((${#temporary[@]} == 0))
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [ "$(wc -c < "$BATS_TEST_TMPDIR/atomic-final")" -eq 64 ]
}

@test "run_stage executes a named stage once and records stable stage logs" {
    make_script <<'SCRIPT'
log_init
stage_probe() {
    printf 'run\n' >> "$BATS_TEST_TMPDIR/stage-runs"
}
run_stage "probe"
run_stage "probe"
state_get "stage.probe" > "$BATS_TEST_TMPDIR/stage-state"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [ "$(wc -l < "$BATS_TEST_TMPDIR/stage-runs")" -eq 1 ]
    [ "$(<"$BATS_TEST_TMPDIR/stage-state")" = "completed" ]
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "[stage=probe]"
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "уже выполнен"
}

@test "a failed stage is not marked complete and can be retried" {
    make_script <<'SCRIPT'
log_init
stage_retry() {
    return 42
}
run_stage "retry"
SCRIPT
    run_script
    [ "$status" -eq 42 ]
    [ ! -e "$BEARNET_STATE_ROOT/state/stage.retry" ]

    make_script <<'SCRIPT'
log_init
stage_retry() {
    printf 'completed\n' > "$BATS_TEST_TMPDIR/retried"
}
run_stage "retry"
state_get "stage.retry" > "$BATS_TEST_TMPDIR/retry-state"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [ -e "$BATS_TEST_TMPDIR/retried" ]
    [ "$(<"$BATS_TEST_TMPDIR/retry-state")" = "completed" ]
}

@test "run_stage direct stops on an intermediate failing command" {
    make_script <<'SCRIPT'
log_init
stage_intermediate_failure() {
    false
    touch "$BATS_TEST_TMPDIR/intermediate-marker"
}
run_stage "intermediate_failure"
SCRIPT
    run_script
    [ "$status" -eq 1 ]
    [ ! -e "$BATS_TEST_TMPDIR/intermediate-marker" ]
    [ ! -e "$BEARNET_STATE_ROOT/state/stage.intermediate_failure" ]
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "[stage=intermediate_failure] Этап начат."
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "Ошибка установки (код 1)"
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" "Этап завершён"
}

@test "run_stage conditional if returns failure without recording completion" {
    make_script <<'SCRIPT'
log_init
stage_conditional_if() {
    return 42
}
if run_stage "conditional_if"; then
    printf 'success\n' > "$BATS_TEST_TMPDIR/conditional-result"
else
    printf 'failure:%s\n' "$?" > "$BATS_TEST_TMPDIR/conditional-result"
fi
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [ "$(<"$BATS_TEST_TMPDIR/conditional-result")" = "failure:42" ]
    [ ! -e "$BEARNET_STATE_ROOT/state/stage.conditional_if" ]
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" "Этап завершён"
}

@test "run_stage conditional OR returns failure without recording completion" {
    make_script <<'SCRIPT'
log_init
stage_conditional_or() {
    return 42
}
result=0
run_stage "conditional_or" || result=$?
printf '%s\n' "$result" > "$BATS_TEST_TMPDIR/conditional-result"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [ "$(<"$BATS_TEST_TMPDIR/conditional-result")" = "42" ]
    [ ! -e "$BEARNET_STATE_ROOT/state/stage.conditional_or" ]
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" "Этап завершён"
}

@test "run_stage rejects unsafe names without executing a command" {
    make_script <<'SCRIPT'
log_init
run_stage "probe;touch $BATS_TEST_TMPDIR/stage-pwned"
SCRIPT
    run_script
    [ "$status" -eq 2 ]
    [ ! -e "$BATS_TEST_TMPDIR/stage-pwned" ]
}
