#!/usr/bin/env bats

TASK4_WITH_TLS=1
load task4_helper

run_collect() {
    make_task4_script <<'SCRIPT'
ip() { printf '[{"prefsrc":"%s"}]\n' "${TEST_ROUTE_SOURCE:-192.168.1.2}"; }
collect_configuration < "$BATS_TEST_TMPDIR/input" > "$BATS_TEST_TMPDIR/answers" 2> "$BATS_TEST_TMPDIR/prompts"
SCRIPT
    run_script
}

@test "no-domain flow requires acknowledgement and stores all install answers" {
    printf '51820\n18443\n19443\n1.1.1.10\n2606:4700:4700::10\n\ny\n%s/\n' "$FIXTURE_URL" >"$BATS_TEST_TMPDIR/input"
    run_collect
    [ "$status" -eq 0 ]
    assert_file_contains "$BATS_TEST_TMPDIR/answers" 'udp_port=51820'
    assert_file_contains "$BATS_TEST_TMPDIR/answers" 'https_port=18443'
    assert_file_contains "$BATS_TEST_TMPDIR/answers" 'admin_port=19443'
    assert_file_contains "$BATS_TEST_TMPDIR/answers" 'domain='
    assert_file_contains "$BATS_TEST_TMPDIR/answers" 'ipv4=1.1.1.10'
    assert_file_contains "$BATS_TEST_TMPDIR/answers" 'ipv6=2606:4700:4700::10'
    assert_file_contains "$BATS_TEST_TMPDIR/answers" 'no_domain_ack=yes'
    assert_file_contains "$BATS_TEST_TMPDIR/prompts" 'самоподпис'
    assert_file_contains "$BATS_TEST_TMPDIR/prompts" 'маскиров'
    assert_file_contains "$BATS_TEST_TMPDIR/prompts" '[y/n]'
    assert_file_not_contains "$BATS_TEST_TMPDIR/prompts" '192.168.1.2'
}

@test "declining the no-domain warning aborts before asking for a decoy" {
    printf '51820\n18443\n19443\n1.1.1.10\n\n\nn\n' >"$BATS_TEST_TMPDIR/input"
    run_collect
    [ "$status" -ne 0 ]
    assert_file_not_contains "$BATS_TEST_TMPDIR/prompts" 'сайт'
}

@test "the discovered public IPv4 is displayed and accepted with Enter" {
    export TEST_ROUTE_SOURCE=1.1.1.10
    printf '51820\n18443\n19443\n\n\n\ny\n%s/\n' "$FIXTURE_URL" >"$BATS_TEST_TMPDIR/input"
    run_collect
    [ "$status" -eq 0 ]
    assert_file_contains "$BATS_TEST_TMPDIR/prompts" '[1.1.1.10]'
    assert_file_contains "$BATS_TEST_TMPDIR/answers" 'ipv4=1.1.1.10'
}

@test "the entered public IPv4 overrides the suggested address" {
    export TEST_ROUTE_SOURCE=1.1.1.10
    printf '51820\n18443\n19443\n1.1.1.20\n\n\ny\n%s/\n' "$FIXTURE_URL" >"$BATS_TEST_TMPDIR/input"
    run_collect
    [ "$status" -eq 0 ]
    assert_file_contains "$BATS_TEST_TMPDIR/prompts" '[1.1.1.10]'
    assert_file_contains "$BATS_TEST_TMPDIR/answers" 'ipv4=1.1.1.20'
}

@test "incorrect DNS is corrected by retrying only the domain stage" {
    printf '%s\n' '{"vpn.test":{"A_sequence":[["1.1.1.99"],["1.1.1.10"]],"AAAA":["2606:4700:4700::10"]}}' >"$DNS_ZONE_FILE"
    printf '51820\n18443\n19443\n1.1.1.10\n2606:4700:4700::10\nvpn.test\nда\nда\n%s/\n' "$FIXTURE_URL" >"$BATS_TEST_TMPDIR/input"
    run_collect
    [ "$status" -eq 0 ]
    assert_file_contains "$BATS_TEST_TMPDIR/answers" 'domain=vpn.test'
    assert_file_contains "$BATS_TEST_TMPDIR/prompts" 'A '
    assert_file_contains "$BATS_TEST_TMPDIR/prompts" 'AAAA '
    assert_file_contains "$BATS_TEST_TMPDIR/prompts" '80'
    assert_file_contains "$BATS_TEST_TMPDIR/prompts" '443'
    [ "$(grep -c 'UDP-порт' "$BATS_TEST_TMPDIR/prompts")" -eq 1 ]
    [ "$(grep -c 'Домен' "$BATS_TEST_TMPDIR/prompts")" -eq 1 ]
}

@test "invalid and conflicting port answers retry ports without reaching DNS" {
    printf '0\n51820\n65536\n18443\n18443\n19443\n1.1.1.10\n\n\nнет\n' >"$BATS_TEST_TMPDIR/input"
    run_collect
    [ "$status" -ne 0 ]
    [ "$(grep -c 'UDP-порт' "$BATS_TEST_TMPDIR/prompts")" -ge 2 ]
    assert_file_not_contains "$BATS_TEST_TMPDIR/prompts" 'DNS-записи'
}

@test "occupied UDP accepts a corrected port without repeating later stages" {
    start_socket_holder ipv4 udp
    local replacement="$(free_port)"
    printf '%s\n18443\n19443\n1.1.1.10\n\n%s\n\nда\n%s/\n' \
        "$HELD_PORT" "$replacement" "$FIXTURE_URL" >"$BATS_TEST_TMPDIR/input"
    run_collect
    [ "$status" -eq 0 ]
    assert_file_contains "$BATS_TEST_TMPDIR/answers" "udp_port=$replacement"
    assert_file_contains "$BATS_TEST_TMPDIR/answers" 'https_port=18443'
    assert_file_contains "$BATS_TEST_TMPDIR/answers" 'admin_port=19443'
    [ "$(grep -c 'UDP-порт' "$BATS_TEST_TMPDIR/prompts")" -eq 2 ]
    [ "$(grep -c 'Публичный HTTPS-порт' "$BATS_TEST_TMPDIR/prompts")" -eq 1 ]
    [ "$(grep -c 'сайта-прикрытия' "$BATS_TEST_TMPDIR/prompts")" -eq 1 ]
}

@test "occupied HTTPS accepts a corrected port without repeating later stages" {
    start_socket_holder ipv4 tcp
    local replacement="$(free_port)"
    printf '51820\n%s\n19443\n1.1.1.10\n\n%s\n\nда\n%s/\n' \
        "$HELD_PORT" "$replacement" "$FIXTURE_URL" >"$BATS_TEST_TMPDIR/input"
    run_collect
    [ "$status" -eq 0 ]
    assert_file_contains "$BATS_TEST_TMPDIR/answers" 'udp_port=51820'
    assert_file_contains "$BATS_TEST_TMPDIR/answers" "https_port=$replacement"
    assert_file_contains "$BATS_TEST_TMPDIR/answers" 'admin_port=19443'
    [ "$(grep -c 'UDP-порт' "$BATS_TEST_TMPDIR/prompts")" -eq 1 ]
    [ "$(grep -c 'Публичный HTTPS-порт' "$BATS_TEST_TMPDIR/prompts")" -eq 2 ]
    [ "$(grep -c 'сайта-прикрытия' "$BATS_TEST_TMPDIR/prompts")" -eq 1 ]
}

@test "occupied admin accepts a corrected port without repeating later stages" {
    start_socket_holder ipv4 tcp
    local replacement="$(free_port)"
    printf '51820\n18443\n%s\n1.1.1.10\n\n%s\n\nда\n%s/\n' \
        "$HELD_PORT" "$replacement" "$FIXTURE_URL" >"$BATS_TEST_TMPDIR/input"
    run_collect
    [ "$status" -eq 0 ]
    assert_file_contains "$BATS_TEST_TMPDIR/answers" 'udp_port=51820'
    assert_file_contains "$BATS_TEST_TMPDIR/answers" 'https_port=18443'
    assert_file_contains "$BATS_TEST_TMPDIR/answers" "admin_port=$replacement"
    [ "$(grep -c 'UDP-порт' "$BATS_TEST_TMPDIR/prompts")" -eq 1 ]
    [ "$(grep -c 'Публичный HTTPS-порт' "$BATS_TEST_TMPDIR/prompts")" -eq 1 ]
    [ "$(grep -c 'HTTPS-порт панели администратора' "$BATS_TEST_TMPDIR/prompts")" -eq 2 ]
    [ "$(grep -c 'сайта-прикрытия' "$BATS_TEST_TMPDIR/prompts")" -eq 1 ]
}

@test "an origin redirect is rejected and retries only the decoy question" {
    printf '51820\n18443\n19443\n1.1.1.10\n\n\nда\n%s/redirect-origin\n%s/\n' \
        "$FIXTURE_URL" "$FIXTURE_URL" >"$BATS_TEST_TMPDIR/input"
    run_collect
    [ "$status" -eq 0 ]
    [ "$(grep -c 'сайта-прикрытия' "$BATS_TEST_TMPDIR/prompts")" -eq 2 ]
    [ "$(grep -c 'UDP-порт' "$BATS_TEST_TMPDIR/prompts")" -eq 1 ]
}

@test "relative decoy redirects remain suitable" {
    make_task4_script <<'SCRIPT'
configure_decoy "$FIXTURE_URL/redirect-relative"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
}

@test "malicious domain decoy and port input cannot execute shell commands" {
    printf '51820\n18443\n19443\n1.1.1.10\n\nvpn.test;touch %s\n' \
        "$BATS_TEST_TMPDIR/questions-pwned" >"$BATS_TEST_TMPDIR/input"
    run_collect
    [ "$status" -ne 0 ]
    [ ! -e "$BATS_TEST_TMPDIR/questions-pwned" ]

    make_task4_script <<'SCRIPT'
configure_decoy 'https://localhost/;touch /tmp/decoy-pwned'
SCRIPT
    run_script
    [ "$status" -ne 0 ]
    [ ! -e /tmp/decoy-pwned ]
}
