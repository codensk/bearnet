#!/usr/bin/env bash

netns_error() {
    printf 'error: %s\n' "$*" >&2
}

require_root() {
    local effective_uid=$1
    if ((effective_uid != 0)); then
        netns_error "root privileges are required for isolated namespace setup"
        return 1
    fi
}

require_capabilities() {
    local effective=${1^^}
    if (((16#$effective & 4096) == 0)); then
        netns_error "missing required capability CAP_NET_ADMIN"
        return 1
    fi
    if (((16#$effective & 8192) == 0)); then
        netns_error "missing required capability CAP_NET_RAW"
        return 1
    fi
    if (((16#$effective & 2097152) == 0)); then
        netns_error "missing required capability CAP_SYS_ADMIN"
        return 1
    fi
}

effective_capabilities() {
    local key value
    while read -r key value _; do
        if [[ $key == "CapEff:" ]]; then
            printf '%s\n' "$value"
            return 0
        fi
    done </proc/self/status
    netns_error "cannot determine effective capabilities"
    return 1
}

require_ipv6_enabled() {
    local disable_file=$1
    if [[ ! -r $disable_file ]]; then
        netns_error "IPv6 is unavailable"
        return 1
    fi
    if [[ $(<"$disable_file") != "0" ]]; then
        netns_error "IPv6 is disabled; the dual-stack namespace test requires it"
        return 1
    fi
}

ensure_tun_name_available() {
    local name=$1
    local namespace=$2
    if ip netns exec "$namespace" ip link show dev "$name" >/dev/null 2>&1; then
        netns_error "TUN name $name already exists in namespace $namespace"
        return 1
    fi
}

preflight() {
    local command_name
    require_root "$EUID"
    require_capabilities "$(effective_capabilities)"
    for command_name in ip iptables ip6tables tcpdump ping curl python3 iperf3 openssl sysctl ss timeout ps awk; do
        if ! command -v "$command_name" >/dev/null 2>&1; then
            netns_error "required command is missing: $command_name"
            return 1
        fi
    done
    if [[ ! -c /dev/net/tun ]]; then
        netns_error "/dev/net/tun is unavailable"
        return 1
    fi
    require_ipv6_enabled /proc/sys/net/ipv6/conf/all/disable_ipv6
}
