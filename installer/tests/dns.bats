#!/usr/bin/env bats

load task4_helper

check_domain_fixture() {
    make_task4_script <<'SCRIPT'
check_domain "$CHECK_NAME" "$CHECK_IPV4" "$CHECK_IPV6"
SCRIPT
    run env CHECK_NAME="$1" CHECK_IPV4="$2" CHECK_IPV6="$3" bash "$TEST_SCRIPT"
}

@test "A-only public DNS resolution accepts the matching IPv4 address" {
    printf '%s\n' '{"vpn.test":{"A":["192.0.2.10"],"AAAA":[]}}' >"$DNS_ZONE_FILE"
    check_domain_fixture vpn.test 192.0.2.10 ''
    [ "$status" -eq 0 ]
}

@test "AAAA-only public DNS resolution accepts the matching IPv6 address" {
    printf '%s\n' '{"vpn6.test":{"A":[],"AAAA":["2001:db8::10"]}}' >"$DNS_ZONE_FILE"
    check_domain_fixture vpn6.test '' 2001:db8::10
    [ "$status" -eq 0 ]
}

@test "A and AAAA records must both match when dual-stack is selected" {
    printf '%s\n' '{"dual.test":{"A":["192.0.2.20"],"AAAA":["2001:db8::20"]}}' >"$DNS_ZONE_FILE"
    check_domain_fixture dual.test 192.0.2.20 2001:db8::20
    [ "$status" -eq 0 ]
}

@test "wrong public IP fails with a corrective Russian message and never changes DNS" {
    local zone='{"wrong.test":{"A":["192.0.2.99"],"AAAA":["2001:db8::99"]}}'
    printf '%s\n' "$zone" >"$DNS_ZONE_FILE"
    check_domain_fixture wrong.test 192.0.2.10 2001:db8::10
    [ "$status" -ne 0 ]
    [[ $output == *"192.0.2.10"* ]]
    [[ $output == *"2001:db8::10"* ]]
    [[ $output =~ [А-Яа-я] ]]
    [ "$(<"$DNS_ZONE_FILE")" = "$zone" ]
}

@test "a failed DNS check can be retried after the real fixture record is corrected" {
    printf '%s\n' '{"retry.test":{"A_sequence":[["192.0.2.99"],["192.0.2.30"]],"AAAA":[]}}' >"$DNS_ZONE_FILE"
    check_domain_fixture retry.test 192.0.2.30 ''
    [ "$status" -ne 0 ]
    check_domain_fixture retry.test 192.0.2.30 ''
    [ "$status" -eq 0 ]
}

@test "malformed domains and shell metacharacters stay inert and are rejected" {
    local malicious="vpn.test;touch $BATS_TEST_TMPDIR/dns-pwned"
    check_domain_fixture "$malicious" 192.0.2.10 ''
    [ "$status" -ne 0 ]
    [ ! -e "$BATS_TEST_TMPDIR/dns-pwned" ]
    check_domain_fixture 'bad..vpn.test' 192.0.2.10 ''
    [ "$status" -ne 0 ]
    check_domain_fixture 'vpn.test' '192.0.2.10;true' ''
    [ "$status" -ne 0 ]
}
