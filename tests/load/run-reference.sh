#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
config=''
nic=''
role=''
clients=100
duration=900
transport=udp
dry_run=false

unverified() { printf 'UNVERIFIED: %s\n' "$1" >&2; exit 1; }
while (($#)); do
    case "$1" in
        --dry-run) dry_run=true; shift; continue ;;
        --config|--nic|--role|--clients|--duration|--transport)
            [[ $# -ge 2 ]] || unverified "missing value for $1" ;;
        *) unverified "unknown reference option" ;;
    esac
    case "$1" in
        --config) config=$2 ;;
        --nic) nic=$2 ;;
        --role) role=$2 ;;
        --clients) clients=$2 ;;
        --duration) duration=$2 ;;
        --transport) transport=$2 ;;
    esac
    shift 2
done

[[ $(uname -s) == Linux ]] || unverified 'a dedicated Linux reference host is required'
[[ "$transport" != https ]] || unverified 'the distributed HTTPS runner is pending'
[[ "$transport" == udp ]] || unverified 'unknown transport'
[[ "$clients" == 100 && "$duration" == 900 ]] || unverified 'UDP requires 100 profiles and 900 seconds'
[[ -r "$config" ]] || unverified 'supply the distributed TOML using --config'
[[ "$nic" =~ ^[a-zA-Z0-9_.-]+$ && -d /sys/class/net/$nic ]] || unverified 'supply the reference NIC using --nic'
[[ "$role" =~ ^(client|server|internet)$ ]] || unverified 'supply a reference role using --role'
[[ $(timedatectl show --property=NTPSynchronized --value 2>/dev/null || true) == yes ]] ||
    unverified 'the reference host clock must be synchronized'
loader=${BEARNET_LOAD_BIN:-$root/target/debug/bearnet-load}
[[ -x "$loader" ]] || unverified 'build bearnet-load for this host'
"$loader" preflight --config "$config" --nic "$nic" --formal
if $dry_run; then
    echo 'Reference preflight completed. Throughput remains UNVERIFIED.'
    exit 0
fi
exec "$root/tests/load/run-udp.sh" --config "$config" --clients "$clients" \
    --duration "${duration}s" --distributed --nic "$nic" --role "$role" --formal
