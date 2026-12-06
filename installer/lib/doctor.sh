#!/usr/bin/env bash

maintenance_health() {
    local unit
    for unit in "${MAINTENANCE_UNITS[@]}"; do
        if ! "$BEARNET_SYSTEMCTL_BIN" is-active --quiet "$unit"; then
            printf 'Service inactive: %s\n' "$unit" >&2
            return 1
        fi
    done
    local helper="$BEARNET_INSTALL_ROOT/libexec/bearnet-maintenance-client" response
    if ! response=$(timeout 5 "$helper" --client <<< '{"operation":"status"}') ||
        ! python3 -c 'import json,sys; sys.exit(json.load(sys.stdin)["state"] != "healthy")' <<<"$response"; then
        printf '%s\n' 'Helper socket health check failed.' >&2
        return 1
    fi

    local control="$BEARNET_INSTALL_ROOT/bin/bearnet-control" probes
    probes=$("$control" --maintenance-info "$BEARNET_CONFIG_ROOT/control.toml") || return 1
    python3 - "$BEARNET_CONFIG_ROOT" "${MAINTENANCE_PROBE_ATTEMPTS:-15}" 3<<<"$probes" <<'PY'
import http.client
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from urllib.parse import urlsplit

config_root, attempts = sys.argv[1:]
with os.fdopen(3) as stream:
    probes = json.load(stream)


def port(address):
    return address.rsplit(":", 1)[1]


def listeners():
    for address, name, protocol in [
        (probes["direct_udp_listen"], "bearnet-server", "-u"),
        (probes["relay_listen"], "bearnet-server", "-u"),
        (probes["gateway_listen"], "bearnet-gateway", "-t"),
        (f"caddy:{urlsplit(probes['vpn_url']).port or 443}", "caddy", "-t"),
    ]:
        listing = subprocess.check_output(
            ["ss", "-H", "-lnp", protocol, f"sport = :{port(address)}"], text=True
        )
        if f'("{name}",pid=' not in listing:
            raise RuntimeError("a data-plane listener is missing")


def panel():
    endpoint = urlsplit(probes["panel_url"])
    context = ssl.create_default_context()
    if probes["self_signed"]:
        context.load_verify_locations(os.path.join(config_root, "bearnet-self-signed.pem"))
        name = "localhost"
    else:
        name = endpoint.hostname
    addresses = ["127.0.0.1", *probes["public_addresses"]]
    for address in dict.fromkeys(addresses):
        try:
            with socket.create_connection((ipaddress.ip_address(address).compressed, endpoint.port or 443), 2) as plain:
                with context.wrap_socket(plain, server_hostname=name) as tls:
                    tls.sendall(
                        (f"GET /api/v1/auth/session HTTP/1.1\r\nHost: {name}\r\n"
                         "Connection: close\r\n\r\n").encode("ascii")
                    )
                    response = http.client.HTTPResponse(tls)
                    response.begin()
                    if response.status == 401 and b"authentication required" in response.read(4096):
                        return
        except (OSError, http.client.HTTPException):
            continue
    raise RuntimeError("the HTTPS panel did not reach Control")


for attempt in range(int(attempts)):
    try:
        listeners()
        panel()
        sys.exit(0)
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError):
        if attempt + 1 < int(attempts):
            time.sleep(0.2)
sys.exit("BearNet listener or HTTPS panel health check failed.")
PY
}

maintenance_status() {
    local version=unknown unit
    if [[ -r $BEARNET_INSTALL_ROOT/VERSION ]]; then
        version=$(<"$BEARNET_INSTALL_ROOT/VERSION")
    fi
    printf 'Version: %s\nRelease channel: beta\nSecurity audit: unaudited\n' "$version"
    for unit in "${MAINTENANCE_UNITS[@]}"; do
        if "$BEARNET_SYSTEMCTL_BIN" is-active --quiet "$unit"; then
            printf '%s active\n' "$unit"
        else
            printf '%s inactive\n' "$unit"
        fi
    done
    maintenance_read_state || return 1
    if [[ $MAINTENANCE_PENDING != - ]]; then
        printf '%s\n' 'Recovery: pending'
    fi
    if [[ $MAINTENANCE_PREVIOUS != - ]]; then
        printf '%s\n' 'Rollback: available'
    fi
    if [[ -r $BEARNET_MAINTENANCE_ROOT/audit.log ]]; then
        printf 'Last maintenance event: '
        tail -n 1 "$BEARNET_MAINTENANCE_ROOT/audit.log"
    fi
}
