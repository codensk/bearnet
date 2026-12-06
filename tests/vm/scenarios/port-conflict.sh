#!/usr/bin/env bash

hold_admin_port() {
    python3 /mnt/bearnet/installer/tests/fixtures/socket_holder.py \
        --family ipv4 --protocol tcp --port 9443 --port-file "$PRIVATE/held-port" &
    VM_FOREIGN_PID=$!
    PIDS+=("$VM_FOREIGN_PID")
    wait_for_fixture "$PRIVATE/held-port"
    printf '51820\n443\n9443\n%s\n\n9444\n\nДа\nhttps://%s:8444\n' \
        "$VM_PUBLIC_ADDRESS" "$VM_FIXTURE_HOST" >"$PRIVATE/port-conflict-input"
    # The guest harness reads this path after preparing the scenario.
    # shellcheck disable=SC2034
    VM_INSTALL_INPUT=$PRIVATE/port-conflict-input
}

verify_port_conflict() {
    grep -Fq 'Введите другой порт панели' "$PRIVATE/install-output.log"
    kill -0 "$VM_FOREIGN_PID"
    ss -H -lntp 'sport = :9443' | grep -F "pid=$VM_FOREIGN_PID," >/dev/null
    ss -H -lntp 'sport = :9444' | grep -F '("caddy",' >/dev/null
    printf 'VM_STAGE=port-conflict-preserved-listener\n'
}
