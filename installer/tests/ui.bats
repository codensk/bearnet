#!/usr/bin/env bats

load test_helper

@test "ask_string preserves malicious shell text spaces backslashes and glob characters" {
    local input="\$(touch $BATS_TEST_TMPDIR/ui-pwned)  * ? [abc] \\literal"
    printf '%s\n' "$input" > "$BATS_TEST_TMPDIR/input"
    printf '%s\n' "$input" > "$BATS_TEST_TMPDIR/expected"
    make_script <<'SCRIPT'
ask_string "Введите значение" < "$BATS_TEST_TMPDIR/input" > "$BATS_TEST_TMPDIR/answer" 2> "$BATS_TEST_TMPDIR/prompt"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    assert_file_equals "$BATS_TEST_TMPDIR/expected" "$BATS_TEST_TMPDIR/answer"
    [ ! -e "$BATS_TEST_TMPDIR/ui-pwned" ]
    assert_file_contains "$BATS_TEST_TMPDIR/prompt" "Введите значение"
}

@test "ask_string rejects a missing non-TTY answer with a Russian error" {
    make_script <<'SCRIPT'
ask_string "Введите значение" < /dev/null
SCRIPT
    run_script
    [ "$status" -ne 0 ]
    [[ $output == *"ответ"* || $output == *"ввод"* ]]
    [[ $output == *"Ошибка:"* ]]
}

@test "prompt defaults are deterministic when input reaches EOF" {
    make_script <<'SCRIPT'
ask_string "Введите значение" "значение по умолчанию" < /dev/null > "$BATS_TEST_TMPDIR/string-answer"
ask_port "Введите порт" "443" < /dev/null > "$BATS_TEST_TMPDIR/port-answer"
ask_yes_no "Продолжить" "yes" < /dev/null
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [ "$(<"$BATS_TEST_TMPDIR/string-answer")" = "значение по умолчанию" ]
    [ "$(<"$BATS_TEST_TMPDIR/port-answer")" = "443" ]
}

@test "ask_secret does not echo or log a secret supplied without a TTY" {
    local canary='NON_TTY_SECRET_CANARY_7f3a19'
    printf '%s\n' "$canary" > "$BATS_TEST_TMPDIR/input"
    printf '%s\n' "$canary" > "$BATS_TEST_TMPDIR/expected"
    make_script <<'SCRIPT'
ask_secret "Введите пароль" < "$BATS_TEST_TMPDIR/input" > "$BATS_TEST_TMPDIR/answer" 2> "$BATS_TEST_TMPDIR/prompt"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    assert_file_equals "$BATS_TEST_TMPDIR/expected" "$BATS_TEST_TMPDIR/answer"
    [[ $output != *"$canary"* ]]
    assert_file_not_contains "$BATS_TEST_TMPDIR/prompt" "$canary"
    [ ! -e "$BEARNET_LOG_ROOT/installer.log" ]
}

@test "ask_secret disables echo on a real PTY" {
    local canary='PTY_SECRET_CANARY_91db627e'
    printf '%s' "$canary" > "$SECRET_INPUT"
    printf '%s\n' "$canary" > "$BATS_TEST_TMPDIR/expected"
    make_script <<'SCRIPT'
ask_secret "SECRET_PROMPT" > "$BATS_TEST_TMPDIR/answer"
SCRIPT
    run run_secret_pty
    [ "$status" -eq 0 ]
    assert_file_equals "$BATS_TEST_TMPDIR/expected" "$BATS_TEST_TMPDIR/answer"
    assert_file_contains "$PTY_OUTPUT" "SECRET_PROMPT"
    assert_file_not_contains "$PTY_OUTPUT" "$canary"
    [ ! -e "$BEARNET_LOG_ROOT/installer.log" ]
}

@test "ask_secret rejects EOF instead of returning an empty secret" {
    make_script <<'SCRIPT'
ask_secret "Введите пароль" < /dev/null
SCRIPT
    run_script
    [ "$status" -ne 0 ]
    [[ $output == *"Ошибка:"* ]]
}

@test "ask_yes_no accepts Russian and English answers and uses status for no" {
    make_script <<'SCRIPT'
printf 'Да\n' | ask_yes_no "Продолжить"
printf 'YES\n' | ask_yes_no "Продолжить"
if printf 'нет\n' | ask_yes_no "Продолжить"; then
    exit 91
else
    [ "$?" -eq 1 ]
fi
if printf 'no\n' | ask_yes_no "Продолжить"; then
    exit 92
else
    [ "$?" -eq 1 ]
fi
SCRIPT
    run_script
    [ "$status" -eq 0 ]
}

@test "ask_yes_no rejects invalid and missing non-TTY answers" {
    make_script <<'SCRIPT'
ask_yes_no "Продолжить" < "$BATS_TEST_TMPDIR/input"
SCRIPT
    printf 'возможно\n' > "$BATS_TEST_TMPDIR/input"
    run_script
    [ "$status" -ne 0 ]
    [[ $output == *"Ошибка:"* ]]

    make_script <<'SCRIPT'
ask_yes_no "Продолжить" < /dev/null
SCRIPT
    run_script
    [ "$status" -ne 0 ]
    [[ $output == *"Ошибка:"* ]]
}

@test "ask_port accepts an in-range port and normalizes leading zeroes" {
    printf '00443\n' > "$BATS_TEST_TMPDIR/input"
    make_script <<'SCRIPT'
ask_port "Введите порт" < "$BATS_TEST_TMPDIR/input" > "$BATS_TEST_TMPDIR/answer"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [ "$(<"$BATS_TEST_TMPDIR/answer")" = "443" ]
}

@test "ask_port rejects invalid and shell-like answers without executing them" {
    make_script <<'SCRIPT'
ask_port "Введите порт" < "$BATS_TEST_TMPDIR/input"
SCRIPT
    local answer
    for answer in 0 65536 12x '-1' '443.0' "443;touch $BATS_TEST_TMPDIR/port-pwned"; do
        printf '%s\n' "$answer" > "$BATS_TEST_TMPDIR/input"
        run_script
        [ "$status" -ne 0 ]
        [[ $output == *"Ошибка:"* ]]
    done
    [ ! -e "$BATS_TEST_TMPDIR/port-pwned" ]
}
