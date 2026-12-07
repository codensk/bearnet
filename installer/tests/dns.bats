#!/usr/bin/env bats

load task4_helper

check_domain_fixture() {
    make_task4_script <<'SCRIPT'
check_domain "$CHECK_NAME" "$CHECK_IPV4" "$CHECK_IPV6"
SCRIPT
    run env CHECK_NAME="$1" CHECK_IPV4="$2" CHECK_IPV6="$3" bash "$TEST_SCRIPT"
}

@test "A-only public DNS resolution accepts the matching IPv4 address" {
    printf '%s\n' '{"vpn.test":{"A":["1.1.1.10"],"AAAA":[]}}' >"$DNS_ZONE_FILE"
    check_domain_fixture vpn.test 1.1.1.10 ''
    [ "$status" -eq 0 ]
}

@test "AAAA-only public DNS resolution accepts the matching IPv6 address" {
    printf '%s\n' '{"vpn6.test":{"A":[],"AAAA":["2606:4700:4700::10"]}}' >"$DNS_ZONE_FILE"
    check_domain_fixture vpn6.test '' 2606:4700:4700::10
    [ "$status" -eq 0 ]
}

@test "A and AAAA records must both match when dual-stack is selected" {
    printf '%s\n' '{"dual.test":{"A":["1.1.1.20"],"AAAA":["2606:4700:4700::20"]}}' >"$DNS_ZONE_FILE"
    check_domain_fixture dual.test 1.1.1.20 2606:4700:4700::20
    [ "$status" -eq 0 ]
}

@test "wrong public IP fails with a corrective Russian message and never changes DNS" {
    local zone='{"wrong.test":{"A":["1.1.1.99"],"AAAA":["2606:4700:4700::99"]}}'
    printf '%s\n' "$zone" >"$DNS_ZONE_FILE"
    check_domain_fixture wrong.test 1.1.1.10 2606:4700:4700::10
    [ "$status" -ne 0 ]
    [[ $output == *"1.1.1.10"* ]]
    [[ $output == *"2606:4700:4700::10"* ]]
    [[ $output == *"Ошибка:"* ]]
    [ "$(<"$DNS_ZONE_FILE")" = "$zone" ]
}

@test "a failed DNS check can be retried after the real fixture record is corrected" {
    printf '%s\n' '{"retry.test":{"A_sequence":[["1.1.1.99"],["1.1.1.30"]],"AAAA":[]}}' >"$DNS_ZONE_FILE"
    check_domain_fixture retry.test 1.1.1.30 ''
    [ "$status" -ne 0 ]
    check_domain_fixture retry.test 1.1.1.30 ''
    [ "$status" -eq 0 ]
}

@test "private reserved and documentation IPv4 addresses are not accepted as public" {
    local address
    for address in 10.0.0.10 100.64.0.10 192.0.2.10 198.51.100.10 203.0.113.10 240.0.0.1; do
        printf '{"non-global.test":{"A":["%s"],"AAAA":[]}}\n' "$address" >"$DNS_ZONE_FILE"
        check_domain_fixture non-global.test "$address" ''
        [ "$status" -ne 0 ]
    done
}

@test "private and documentation IPv6 addresses are not accepted as public" {
    local address
    for address in fd12::10 2001:db8::10 2001:2::10; do
        printf '{"non-global6.test":{"A":[],"AAAA":["%s"]}}\n' "$address" >"$DNS_ZONE_FILE"
        check_domain_fixture non-global6.test '' "$address"
        [ "$status" -ne 0 ]
    done
}

@test "malformed domains and shell metacharacters stay inert and are rejected" {
    local malicious="vpn.test;touch $BATS_TEST_TMPDIR/dns-pwned"
    check_domain_fixture "$malicious" 1.1.1.10 ''
    [ "$status" -ne 0 ]
    [ ! -e "$BATS_TEST_TMPDIR/dns-pwned" ]
    check_domain_fixture 'bad..vpn.test' 1.1.1.10 ''
    [ "$status" -ne 0 ]
    check_domain_fixture 'vpn.test' '1.1.1.10;true' ''
    [ "$status" -ne 0 ]
}
