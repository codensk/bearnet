#!/usr/bin/env bash

prepare_ipv6_only() {
    [[ -z $(ip -4 -o address show scope global) ]]
    [[ -z $(ip -4 route show default) ]]
    local interface
    interface=$(ip -6 route get fec0::2 | awk 'NR == 1 { for (i = 1; i < NF; i++) if ($i == "dev") { print $(i+1); exit } }')
    [[ -n $interface ]]
    # Router advertisements must remain enabled after BearNet turns on forwarding.
    printf '2\n' >"/proc/sys/net/ipv6/conf/$interface/accept_ra"
    local url
    for url in "https://$VM_FIXTURE_HOST:8443/0.1.0/manifest.json" \
        'https://dl.cloudsmith.io/public/caddy/stable/gpg.key'; do
        if ! curl -q -6 --silent --fail --max-time 10 --proto '=https' \
            --output /dev/null "$url"; then
            printf 'VM_PREREQUISITE=unavailable\n'
            return 22
        fi
    done
    printf '51820\n443\n9443\n\n%s\n\nДа\nhttps://%s:8444\n' \
        "$VM_PUBLIC_IPV6" "$VM_FIXTURE_HOST" >"$PRIVATE/ipv6-only-input"
    # The guest harness reads this path after preparing the scenario.
    # shellcheck disable=SC2034
    VM_INSTALL_INPUT=$PRIVATE/ipv6-only-input
    printf 'VM_STAGE=ipv6-only-network\n'
}

verify_ipv6_only() {
    [[ -z $(ip -4 -o address show scope global) ]]
    [[ -z $(ip -4 route show default) ]]
    curl -q -6 --silent --fail --max-time 10 --cacert /etc/bearnet/bearnet-self-signed.pem \
        --resolve "localhost:9443:[$VM_PUBLIC_IPV6]" https://localhost:9443/ --output /dev/null
    printf 'VM_STAGE=ipv6-only-endpoint-ok\n'
}
