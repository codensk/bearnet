#!/usr/bin/env bash
set -euo pipefail

fail() {
    local code=$1
    local message=$2
    printf 'check-decoy: %s\n' "$message" >&2
    exit "$code"
}

[[ $# -eq 1 ]] || fail 12 "expected exactly one HTTPS URL"
URL=$1
[[ $URL == https://* ]] || fail 12 "only HTTPS decoy URLs are supported"
[[ $URL != *[[:space:]]* ]] || fail 12 "invalid HTTPS URL"
[[ $URL != *'#'* ]] || fail 12 "URL fragments are unsupported"
AUTHORITY=${URL#https://}
AUTHORITY=${AUTHORITY%%[/?#]*}
[[ -n $AUTHORITY && $AUTHORITY != *'@'* ]] || fail 12 "invalid or credentialed HTTPS URL"

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
umask 077
WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/bearnet-decoy-check.XXXXXX")
trap 'rm -rf -- "$WORK_DIR"' EXIT
trap 'exit 12' INT TERM
HEADERS="$WORK_DIR/headers"
BODY="$WORK_DIR/root-body"

set +e
STATUS=$(curl -q --noproxy '*' --silent --output "$BODY" \
    --dump-header "$HEADERS" --connect-timeout 3 --max-time 5 \
    --max-filesize 16777216 --proto '=https' --request GET \
    --write-out '%{http_code}' -- "$URL" 2>/dev/null)
CURL_STATUS=$?
set -e

case "$CURL_STATUS" in
    0) ;;
    6|35|51|53|54|58|59|60|64|66|77|80|82|83|90|91)
        fail 10 "DNS or TLS validation failed"
        ;;
    *)
        fail 12 "target did not provide a usable proxy response"
        ;;
esac
[[ $STATUS =~ ^[0-9]{3}$ ]] || fail 12 "target returned an invalid HTTP status"

STATUS_NUMBER=$((10#$STATUS))
LOCATION=
UPGRADE_PRESENT=false
CONNECTION=
CONTENT_TYPE=
shopt -s nocasematch
while IFS= read -r line || [[ -n $line ]]; do
    line=${line%$'\r'}
    if [[ $line =~ ^Location:[[:space:]]*(.*)$ ]]; then
        LOCATION=${BASH_REMATCH[1]}
    elif [[ $line =~ ^Upgrade:[[:space:]]* ]]; then
        UPGRADE_PRESENT=true
    elif [[ $line =~ ^Connection:[[:space:]]*(.*)$ ]]; then
        CONNECTION=${BASH_REMATCH[1]}
    elif [[ $line =~ ^Content-Type:[[:space:]]*(.*)$ ]]; then
        CONTENT_TYPE=${BASH_REMATCH[1]}
    fi
done <"$HEADERS"

if (( STATUS_NUMBER == 101 )) || [[ $UPGRADE_PRESENT == true ]] || \
    [[ $CONNECTION == *upgrade* ]]; then
    fail 12 "protocol-switching or upgrade responses are unsupported"
fi

if (( STATUS_NUMBER >= 300 && STATUS_NUMBER < 400 )); then
    case "$STATUS_NUMBER" in
        300|301|302|303|307|308) ;;
        *) fail 12 "unsupported redirect response" ;;
    esac
    [[ -n $LOCATION ]] || fail 12 "redirect has no destination"
    NORMALIZED_LOCATION=${LOCATION//\\//}
    if [[ $NORMALIZED_LOCATION == //* || $NORMALIZED_LOCATION =~ ^https?:// ]]; then
        fail 11 "decoy redirects a browser to an absolute origin"
    elif [[ $NORMALIZED_LOCATION =~ ^[a-z][a-z0-9+.-]*: ]]; then
        fail 12 "redirect uses an unsupported scheme"
    fi
    exit 0
fi

(( STATUS_NUMBER >= 200 && STATUS_NUMBER < 300 )) || \
    fail 12 "target rejected the proxy-style request"
if [[ $CONTENT_TYPE =~ ^text/html([[:space:]]*;.*)?$ ]]; then
    command -v python3 >/dev/null || fail 12 "HTML resource checking requires Python 3"
    if ! python3 "$SCRIPT_DIR/check_decoy_resources.py" "$URL" "$BODY"; then
        fail 12 "same-origin main resource check failed"
    fi
fi
exit 0
