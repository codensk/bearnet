#!/usr/bin/env bash

assert_failed_acme_install() {
    local status=0
    # Keep the ACME server offline for the first attempt.
    timeout --kill-after=10s "${VM_INSTALL_BUDGET:-480}s" \
        /bin/bash /mnt/bearnet/installer/install.sh <"$VM_INSTALL_INPUT" \
        >"$PRIVATE/failed-acme-install.log" 2>&1 || status=$?
    [[ $status -eq 1 ]]
    grep -Fq 'Caddy HTTPS endpoint недоступен' "$PRIVATE/failed-acme-install.log"
    journalctl -u caddy.service -b --output=cat --no-pager >"$PRIVATE/caddy-acme-failure.log"
    grep -Fq 'localhost:14000/dir' "$PRIVATE/caddy-acme-failure.log"
    [[ ! -e /etc/bearnet/control.toml && ! -e /root/bearnet-bootstrap && ! -e /opt/bearnet/VERSION ]]
    [[ ! -e /var/lib/bearnet/control/control.db ]]
    if systemctl is-active --quiet bearnet-control.service; then return 1; fi
    printf 'VM_STAGE=acme-failure-contained\n'
}
