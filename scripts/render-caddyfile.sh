#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf 'render-caddyfile: invalid configuration\n' >&2
    exit 1
}

[[ $# -eq 1 ]] || fail
OUTPUT=$1
[[ $OUTPUT != *'"'* && $OUTPUT != *$'\r'* && $OUTPUT != *$'\n'* ]] || fail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
TEMPLATE="$ROOT_DIR/deploy/Caddyfile.template"
DOMAIN=${BEARNET_DOMAIN:-}
HTTPS_PORT=${BEARNET_HTTPS_PORT:-443}
ADMIN_HTTPS_PORT=${BEARNET_ADMIN_HTTPS_PORT:-}
GATEWAY_ADDR=${BEARNET_GATEWAY_ADDR:-}
WEBSOCKET_PATH=${BEARNET_WEBSOCKET_PATH:-}
DECOY_URL=${BEARNET_DECOY_URL:-}
ADMIN_PORT=${BEARNET_ADMIN_PORT:-8443}
BIND_ADDRESSES=${BEARNET_BIND_ADDRESSES:-}
ACME_CA=${BEARNET_ACME_CA:-}
ACME_CA_ROOT=${BEARNET_ACME_CA_ROOT:-}

valid_port() {
    local value=$1
    [[ $value =~ ^[0-9]+$ && ${#value} -le 5 ]] || return 1
    (( 10#$value >= 1 && 10#$value <= 65535 ))
}
valid_port "$HTTPS_PORT" || fail
valid_port "$ADMIN_PORT" || fail
(( 10#$HTTPS_PORT != 10#$ADMIN_PORT )) || fail
if [[ -n $ADMIN_HTTPS_PORT ]]; then
    valid_port "$ADMIN_HTTPS_PORT" || fail
    (( 10#$HTTPS_PORT != 10#$ADMIN_HTTPS_PORT )) || fail
fi

if [[ -n $DOMAIN ]]; then
    [[ $DOMAIN =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]] || fail
    [[ $DOMAIN != *..* && $DOMAIN != *.-* && $DOMAIN != *-.* ]] || fail
fi

GATEWAY_PATTERN='^(http://)?(127(\.[0-9]{1,3}){3}|\[::1\]):[0-9]+$'
[[ $GATEWAY_ADDR =~ $GATEWAY_PATTERN ]] || fail
GATEWAY_PORT=${GATEWAY_ADDR##*:}
valid_port "$GATEWAY_PORT" || fail
GATEWAY_HOSTPORT=${GATEWAY_ADDR#http://}
if [[ $GATEWAY_HOSTPORT == 127.* ]]; then
    GATEWAY_HOST=${GATEWAY_HOSTPORT%:*}
    IFS=. read -r -a GATEWAY_OCTETS <<< "$GATEWAY_HOST"
    for OCTET in "${GATEWAY_OCTETS[@]:1}"; do
        [[ $OCTET =~ ^(0|[1-9][0-9]{0,2})$ ]] || fail
        (( 10#$OCTET <= 255 )) || fail
    done
fi

PATH_PATTERN="^/[A-Za-z0-9._~!\$'()*+,;=:@%/-]+$"
[[ $WEBSOCKET_PATH =~ $PATH_PATTERN ]] || fail

DECOY_PATTERN='^https://(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+)(:[0-9]+)?/?$'
[[ $DECOY_URL =~ $DECOY_PATTERN ]] || fail
if [[ -n ${BASH_REMATCH[2]} ]]; then
    valid_port "${BASH_REMATCH[2]#:}" || fail
fi

case $BIND_ADDRESSES in
    '') BIND_CONFIG= ;;
    '0.0.0.0') BIND_CONFIG=$'\tbind tcp4/0.0.0.0' ;;
    '::') BIND_CONFIG=$'\tbind tcp6/::' ;;
    '0.0.0.0 ::'|':: 0.0.0.0')
        BIND_CONFIG=$'\tbind tcp4/0.0.0.0 tcp6/::'
        ;;
    *)
        BIND_CONFIG=$'\tbind'
        read -r -a BIND_LIST <<< "$BIND_ADDRESSES"
        for ADDRESS in "${BIND_LIST[@]}"; do
            NORMALIZED=$(python3 - "$ADDRESS" <<'PY'
import ipaddress
import sys

try:
    address = ipaddress.ip_address(sys.argv[1])
except ValueError:
    raise SystemExit(1)
print(f"tcp{address.version}/{address.compressed}")
PY
) || fail
            BIND_CONFIG+=" $NORMALIZED"
        done
        ;;
esac

ACME_CONFIG=
if [[ -n $ACME_CA ]]; then
    ACME_PATTERN="^https://(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+)(:[0-9]+)?(/[A-Za-z0-9._~!\$'()*+,;=:@%/-]*)?$"
    [[ $ACME_CA =~ $ACME_PATTERN ]] || fail
    ACME_CONFIG=$'\tacme_ca "'"$ACME_CA"$'"'
fi
if [[ -n $ACME_CA_ROOT ]]; then
    [[ $ACME_CA_ROOT == /* && $ACME_CA_ROOT != *'"'* && $ACME_CA_ROOT != *"\\"* && \
        $ACME_CA_ROOT != *'{'* && $ACME_CA_ROOT != *'}'* && \
        $ACME_CA_ROOT != *$'\r'* && $ACME_CA_ROOT != *$'\n'* ]] || fail
    ACME_CONFIG+=$'\n\tacme_ca_root "'"$ACME_CA_ROOT"$'"'
fi

OUTPUT_DIR=$(dirname -- "$OUTPUT")
mkdir -p -- "$OUTPUT_DIR"
umask 077
if [[ -n $DOMAIN ]]; then
    SITE_ADDRESS="https://$DOMAIN:$HTTPS_PORT"
    TLS_CONFIG=$'tls {\n        protocols tls1.3 tls1.3\n    }'
    FINGERPRINT=
else
    SITE_ADDRESS="https://:$HTTPS_PORT"
    CERTIFICATE=${BEARNET_CERTIFICATE_PATH:-"$OUTPUT_DIR/bearnet-self-signed.pem"}
    PRIVATE_KEY=${BEARNET_PRIVATE_KEY_PATH:-"$OUTPUT_DIR/bearnet-self-signed.key"}
    CERTIFICATE_OUTPUT=${BEARNET_CERTIFICATE_OUTPUT:-$CERTIFICATE}
    PRIVATE_KEY_OUTPUT=${BEARNET_PRIVATE_KEY_OUTPUT:-$PRIVATE_KEY}
    for TLS_PATH in "$CERTIFICATE" "$PRIVATE_KEY" "$CERTIFICATE_OUTPUT" "$PRIVATE_KEY_OUTPUT"; do
        [[ -n $TLS_PATH && $TLS_PATH != *'"'* && $TLS_PATH != *"\\"* && \
            $TLS_PATH != *'{'* && $TLS_PATH != *'}'* && \
            $TLS_PATH != *$'\r'* && $TLS_PATH != *$'\n'* ]] || fail
    done
    mkdir -p -- "$(dirname -- "$CERTIFICATE_OUTPUT")" "$(dirname -- "$PRIVATE_KEY_OUTPUT")"
    if [[ -e $CERTIFICATE_OUTPUT || -e $PRIVATE_KEY_OUTPUT ]]; then
        [[ -f $CERTIFICATE_OUTPUT && -f $PRIVATE_KEY_OUTPUT ]] || fail
    else
        openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes \
            -subj "/CN=localhost" \
            -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
            -addext "basicConstraints=critical,CA:TRUE" \
            -addext "extendedKeyUsage=serverAuth" \
            -keyout "$PRIVATE_KEY_OUTPUT" -out "$CERTIFICATE_OUTPUT" >/dev/null 2>&1 || fail
    fi
    chmod 600 "$PRIVATE_KEY_OUTPUT" "$CERTIFICATE_OUTPUT"
    if ! FINGERPRINT=$(openssl x509 -in "$CERTIFICATE_OUTPUT" -outform DER 2>/dev/null | \
        openssl dgst -sha256 -hex 2>/dev/null | awk '{print $NF}'); then
        fail
    fi
    [[ $FINGERPRINT =~ ^[0-9a-f]{64}$ ]] || fail
    TLS_CONFIG="tls \"{\$BEARNET_TLS_CERT:$CERTIFICATE}\" \"{\$BEARNET_TLS_KEY:$PRIVATE_KEY}\" {"
    TLS_CONFIG+=$'\n        protocols tls1.3 tls1.3\n    }'
fi

ADMIN_SITE=
if [[ -n $ADMIN_HTTPS_PORT ]]; then
    if [[ -n $DOMAIN ]]; then
        ADMIN_SITE_ADDRESS="https://$DOMAIN:$ADMIN_HTTPS_PORT"
    else
        ADMIN_SITE_ADDRESS="https://:$ADMIN_HTTPS_PORT"
    fi
    ADMIN_SITE="$ADMIN_SITE_ADDRESS {"$'\n\t'"$TLS_CONFIG"
    if [[ -n $BIND_CONFIG ]]; then
        ADMIN_SITE+=$'\n'"$BIND_CONFIG"
    fi
    ADMIN_SITE+=$'\n\timport bearnet_admin\n}'
fi

CONTENT=$(<"$TEMPLATE")
CONTENT=${CONTENT//'@BEARNET_SITE_ADDRESS@'/$SITE_ADDRESS}
CONTENT=${CONTENT//'@BEARNET_TLS_CONFIG@'/$TLS_CONFIG}
CONTENT=${CONTENT//'@BEARNET_BIND_CONFIG@'/$BIND_CONFIG}
CONTENT=${CONTENT//'@BEARNET_ACME_CONFIG@'/$ACME_CONFIG}
CONTENT=${CONTENT//'@BEARNET_GATEWAY_ADDR@'/$GATEWAY_ADDR}
CONTENT=${CONTENT//'@BEARNET_WEBSOCKET_PATH@'/$WEBSOCKET_PATH}
CONTENT=${CONTENT//'@BEARNET_DECOY_URL@'/$DECOY_URL}
CONTENT=${CONTENT//'@BEARNET_ADMIN_SITE@'/$ADMIN_SITE}
printf '%s\n' "$CONTENT" >"$OUTPUT"
chmod 600 "$OUTPUT"

if [[ -z $DOMAIN ]]; then
    printf 'BEARNET_CERTIFICATE_SHA256=%s\n' "$FINGERPRINT"
fi
