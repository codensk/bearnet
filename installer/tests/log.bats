#!/usr/bin/env bats

load test_helper

@test "log_info and log_error mirror messages and persist UTC timestamps and levels" {
    make_script <<'SCRIPT'
log_init
log_info "Информационное сообщение"
log_error "Сообщение об ошибке"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [[ $output == *"Информационное сообщение"* ]]
    [[ $output == *"Сообщение об ошибке"* ]]
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "INFO"
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "ERROR"
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "Информационное сообщение"
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "Сообщение об ошибке"
    local log_text
    log_text="$(<"$BEARNET_LOG_ROOT/installer.log")"
    [[ $log_text =~ [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z ]]
    assert_mode 700 "$BEARNET_LOG_ROOT"
    assert_mode 600 "$BEARNET_LOG_ROOT/installer.log"
}

@test "logging redacts Authorization JSON passwords TOTP values and private-key fields" {
    local auth='AUTH_TOKEN_CANARY_19f80e'
    local password='PASSWORD_CANARY_688e42'
    local totp='TOTP_SECRET_CANARY_72ac09'
    local otpauth='OTPAUTH_SECRET_CANARY_35db1a'
    local private='PRIVATE_KEY_FIELD_CANARY_04ea77'
    local private_camel='PRIVATE_KEY_CAMEL_CANARY_51cf'
    local totp_camel='TOTP_CAMEL_SECRET_CANARY_2b78'
    local generic_secret='GENERIC_SECRET_CANARY_7a31'
    make_script <<'SCRIPT'
log_init
log_info "Authorization: Bearer AUTH_TOKEN_CANARY_19f80e"
log_error '{"password":"PASSWORD_CANARY_688e42","totp_secret":"TOTP_SECRET_CANARY_72ac09","private_key":"PRIVATE_KEY_FIELD_CANARY_04ea77","privateKey":"PRIVATE_KEY_CAMEL_CANARY_51cf","totpSecret":"TOTP_CAMEL_SECRET_CANARY_2b78","secret":"GENERIC_SECRET_CANARY_7a31","public":"visible"}'
log_info "otpauth://totp/BearNet?secret=OTPAUTH_SECRET_CANARY_35db1a&issuer=BearNet"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [[ $output != *"$auth"* ]]
    [[ $output != *"$password"* ]]
    [[ $output != *"$totp"* ]]
    [[ $output != *"$otpauth"* ]]
    [[ $output != *"$private"* ]]
    [[ $output != *"$private_camel"* ]]
    [[ $output != *"$totp_camel"* ]]
    [[ $output != *"$generic_secret"* ]]
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" "$auth"
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" "$password"
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" "$totp"
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" "$otpauth"
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" "$private"
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" "$private_camel"
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" "$totp_camel"
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" "$generic_secret"
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "Authorization"
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "public"
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "visible"
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "[REDACTED]"
}

@test "logging redacts compact JSON Authorization credentials" {
    local auth='JSON_AUTHORIZATION_CANARY_64bd20'
    make_script <<'SCRIPT'
log_init
log_info '{"Authorization":"Bearer JSON_AUTHORIZATION_CANARY_64bd20","public":"visible"}'
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [[ $output != *"$auth"* ]]
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" "$auth"
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" '"Authorization":"Bearer [REDACTED]'
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" '"public":"visible"'
}

@test "multiline PEM blocks are removed from terminal output and saved logs" {
    local key_one='PRIVATE_KEY_LINE_ONE_CANARY_9a0c'
    local key_two='PRIVATE_KEY_LINE_TWO_CANARY_81bd'
    make_script <<'SCRIPT'
log_init
log_info "before
-----BEGIN PRIVATE KEY-----
PRIVATE_KEY_LINE_ONE_CANARY_9a0c
PRIVATE_KEY_LINE_TWO_CANARY_81bd
-----END PRIVATE KEY-----
after"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [[ $output != *"$key_one"* ]]
    [[ $output != *"$key_two"* ]]
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" "$key_one"
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" "$key_two"
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "before"
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "after"
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "[REDACTED PRIVATE KEY]"
}

@test "redact_stream reads literal multiline and glob-like secrets from a file descriptor" {
    local secret
    secret="\$(touch $BATS_TEST_TMPDIR/redact-pwned) *?[abc] \\first
SECOND_LINE_SECRET_CANARY_630bd"
    printf '%s\0' "$secret" > "$BATS_TEST_TMPDIR/secrets"
    {
        printf 'public-before\n'
        printf '%s' "$secret"
        printf '\npublic-after\n'
    } > "$BATS_TEST_TMPDIR/payload"
    make_script <<'SCRIPT'
redact_stream 3 < "$BATS_TEST_TMPDIR/payload" 3< "$BATS_TEST_TMPDIR/secrets" > "$BATS_TEST_TMPDIR/redacted"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    assert_file_not_contains "$BATS_TEST_TMPDIR/redacted" "SECOND_LINE_SECRET_CANARY_630bd"
    assert_file_not_contains "$BATS_TEST_TMPDIR/redacted" "touch $BATS_TEST_TMPDIR/redact-pwned"
    assert_file_contains "$BATS_TEST_TMPDIR/redacted" "public-before"
    assert_file_contains "$BATS_TEST_TMPDIR/redacted" "public-after"
    assert_file_contains "$BATS_TEST_TMPDIR/redacted" "[REDACTED]"
    [ ! -e "$BATS_TEST_TMPDIR/redact-pwned" ]
}

@test "redact_stream fails closed on an unterminated final FD secret" {
    local secret='UNTERMINATED_FD_SECRET_CANARY_42ce91'
    printf '%s' "$secret" > "$BATS_TEST_TMPDIR/secrets"
    {
        printf 'public-before\n'
        printf '%s' "$secret"
        printf '\npublic-after\n'
    } > "$BATS_TEST_TMPDIR/payload"
    make_script <<'SCRIPT'
redact_stream 3 < "$BATS_TEST_TMPDIR/payload" 3< "$BATS_TEST_TMPDIR/secrets" > "$BATS_TEST_TMPDIR/redacted"
SCRIPT
    run_script
    [ "$status" -eq 2 ]
    [ ! -s "$BATS_TEST_TMPDIR/redacted" ]
    [[ $output != *"$secret"* ]]
    assert_file_not_contains "$BEARNET_LOG_ROOT/installer.log" "$secret"
}

@test "log messages containing newlines substitutions and globs remain inert data" {
    make_script <<'SCRIPT'
log_init
message="prefix \$(touch $BATS_TEST_TMPDIR/log-pwned) *?[abc]
вторая строка \\literal"
log_info "$message"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [ ! -e "$BATS_TEST_TMPDIR/log-pwned" ]
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "touch $BATS_TEST_TMPDIR/log-pwned"
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "*?[abc]"
    assert_file_contains "$BEARNET_LOG_ROOT/installer.log" "вторая строка \\literal"
}
