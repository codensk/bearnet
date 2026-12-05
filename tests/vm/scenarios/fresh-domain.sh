#!/usr/bin/env bash

VM_DOMAIN=vm.bearnet.test

domain_inputs() {
    local correct_dns=$1
    local initial_answer=$VM_PUBLIC_ADDRESS
    local dns_port
    if [[ $correct_dns == yes ]]; then initial_answer=8.8.4.4; fi
    printf '{"%s":{"A_sequence":[["%s"],["%s"]]}}\n' \
        "$VM_DOMAIN" "$initial_answer" "$VM_PUBLIC_ADDRESS" >"$PRIVATE/dns.json"
    python3 /mnt/bearnet/installer/tests/fixtures/dns_server.py \
        --port-file "$PRIVATE/dns-port" --zone-file "$PRIVATE/dns.json" &
    PIDS+=("$!")
    wait_for_fixture "$PRIVATE/dns-port"
    dns_port=$(<"$PRIVATE/dns-port")
    export BEARNET_DNS_SERVER=127.0.0.1 BEARNET_DNS_PORT=$dns_port
    printf '%s %s\n' "$VM_PUBLIC_ADDRESS" "$VM_DOMAIN" >>/etc/hosts
    {
        printf '51820\n443\n9443\n%s\n\n%s\nДа\n' "$VM_PUBLIC_ADDRESS" "$VM_DOMAIN"
        if [[ $correct_dns == yes ]]; then printf 'Да\n'; fi
        printf 'https://%s:8444\n' "$VM_FIXTURE_HOST"
    } >"$PRIVATE/domain-input"
    # The guest harness reads this path after preparing the scenario.
    # shellcheck disable=SC2034
    VM_INSTALL_INPUT=$PRIVATE/domain-input

    install -m 644 /mnt/bearnet/tests/vm/acme/certs/pebble.minica.pem \
        /usr/local/share/ca-certificates/bearnet-pebble-api.crt
    update-ca-certificates >/dev/null
}

start_local_acme() {
    local fixture=/mnt/bearnet/tests/vm/acme
    "$fixture/pebble-challtestsrv" -dnsserver 127.0.0.1:15353 \
        -defaultIPv4 "$VM_PUBLIC_ADDRESS" -defaultIPv6 '' \
        -http01 '' -https01 '' -tlsalpn01 '' -management '' \
        >"$PRIVATE/acme-dns.log" 2>&1 &
    PIDS+=("$!")
    cat >"$PRIVATE/pebble.json" <<JSON
{"pebble":{"listenAddress":"127.0.0.1:14000","managementListenAddress":"127.0.0.1:15000",
"certificate":"$fixture/certs/localhost/cert.pem","privateKey":"$fixture/certs/localhost/key.pem",
"httpPort":80,"tlsPort":443,"externalAccountBindingRequired":false}}
JSON
    PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 PEBBLE_AUTHZREUSE=0 \
        "$fixture/pebble" -config "$PRIVATE/pebble.json" -dnsserver 127.0.0.1:15353 \
        >"$PRIVATE/pebble.log" 2>&1 &
    PIDS+=("$!")
    local _attempt
    for _attempt in {1..100}; do
        if curl -q --noproxy '*' --fail --silent --max-time 2 \
            --resolve localhost:15000:127.0.0.1 https://localhost:15000/roots/0 \
            --output "$PRIVATE/pebble-root.pem"; then break; fi
        sleep 0.1
    done
    validate_fixture_ca
    install -m 644 "$PRIVATE/pebble-root.pem" /usr/local/share/ca-certificates/bearnet-pebble-issuer.crt
    update-ca-certificates >/dev/null
}

validate_fixture_ca() {
    if ! openssl x509 -in "$PRIVATE/pebble-root.pem" -noout >/dev/null 2>&1; then
        printf 'VM_PREREQUISITE=unavailable\n'
        return 22
    fi
}

verify_domain_certificate() {
    local port
    [[ ! -e /etc/bearnet/bearnet-self-signed.pem ]]
    for port in 443 9443; do
        timeout 10s openssl s_client -connect "$VM_PUBLIC_ADDRESS:$port" -servername "$VM_DOMAIN" \
            -verify_hostname "$VM_DOMAIN" -verify_return_error -CAfile "$PRIVATE/pebble-root.pem" \
            </dev/null >/dev/null 2>&1
    done
    printf 'VM_STAGE=domain-certificate-ok\n'
}
