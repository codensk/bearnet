#!/usr/bin/env bash

: "${BEARNET_NFTABLES_PATH:=/etc/nftables.d/bearnet.nft}"
: "${BEARNET_FIREWALL_SYSCTL_PATH:=/etc/sysctl.d/bearnet.conf}"
: "${BEARNET_NFT_BIN:=nft}"
: "${BEARNET_SYSCTL_BIN:=sysctl}"

apply_firewall() (
    if [[ $# -ne 0 ]]; then
        return 2
    fi
    umask 077
    local work
    work=$(mktemp -d "${TMPDIR:-/tmp}/bearnet-firewall.XXXXXXXX") || return 1
    trap 'rm -rf -- "$work"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    local previous_table=0
    if "$BEARNET_NFT_BIN" list table inet bearnet >"$work/previous-table.nft" 2>/dev/null; then
        previous_table=1
    fi
    local previous_nft=0
    local previous_sysctl=0
    if [[ -f $BEARNET_NFTABLES_PATH && ! -L $BEARNET_NFTABLES_PATH ]]; then
        cp -- "$BEARNET_NFTABLES_PATH" "$work/previous-nft-file"
        previous_nft=1
    fi
    if [[ -f $BEARNET_FIREWALL_SYSCTL_PATH && ! -L $BEARNET_FIREWALL_SYSCTL_PATH ]]; then
        cp -- "$BEARNET_FIREWALL_SYSCTL_PATH" "$work/previous-sysctl-file"
        previous_sysctl=1
    fi
    local old_ipv4 old_ipv6
    if ! old_ipv4=$("$BEARNET_SYSCTL_BIN" -n net.ipv4.ip_forward) ||
        ! old_ipv6=$("$BEARNET_SYSCTL_BIN" -n net.ipv6.conf.all.forwarding) ||
        [[ ! $old_ipv4 =~ ^[01]$ || ! $old_ipv6 =~ ^[01]$ ]]; then
        log_error "Ошибка: не удалось прочитать исходные значения forwarding."
        return 1
    fi
    printf 'net.ipv4.ip_forward = %s\nnet.ipv6.conf.all.forwarding = %s\n' \
        "$old_ipv4" "$old_ipv6" >"$work/restore-live.conf"

    mkdir -p -- "$(dirname -- "$BEARNET_NFTABLES_PATH")" \
        "$(dirname -- "$BEARNET_FIREWALL_SYSCTL_PATH")"
    printf '%s\n' \
        'add table inet bearnet' \
        'flush table inet bearnet' \
        'add chain inet bearnet forward { type filter hook forward priority 20; policy accept; }' \
        'add rule inet bearnet forward ct state established,related accept' \
        'add rule inet bearnet forward ip saddr 10.10.0.0/16 accept' \
        'add rule inet bearnet forward ip6 saddr fd00:10::/64 accept' \
        'add chain inet bearnet postrouting { type nat hook postrouting priority 100; policy accept; }' \
        'add rule inet bearnet postrouting ip saddr 10.10.0.0/16 masquerade' \
        'add rule inet bearnet postrouting ip6 saddr fd00:10::/64 masquerade' \
        >"$work/bearnet.nft"
    printf '%s\n' \
        'net.ipv4.ip_forward = 1' \
        'net.ipv6.conf.all.forwarding = 1' \
        >"$work/bearnet-sysctl.conf"
    chmod 600 "$work/bearnet.nft" "$work/bearnet-sysctl.conf"

    firewall_rollback() {
        local rollback_status=0
        {
            printf '%s\n' 'add table inet bearnet' 'delete table inet bearnet'
            if [[ $previous_table -eq 1 ]]; then
                cat -- "$work/previous-table.nft"
            fi
        } >"$work/restore-table.nft"
        if ! "$BEARNET_NFT_BIN" -f "$work/restore-table.nft" >/dev/null 2>&1; then
            rollback_status=1
        fi
        if [[ $previous_nft -eq 1 ]]; then
            if ! cp -- "$work/previous-nft-file" "$BEARNET_NFTABLES_PATH"; then
                rollback_status=1
            fi
        elif ! rm -f -- "$BEARNET_NFTABLES_PATH"; then
            rollback_status=1
        fi
        if [[ $previous_sysctl -eq 1 ]]; then
            if ! cp -- "$work/previous-sysctl-file" "$BEARNET_FIREWALL_SYSCTL_PATH"; then
                rollback_status=1
            fi
        elif ! rm -f -- "$BEARNET_FIREWALL_SYSCTL_PATH"; then
            rollback_status=1
        fi
        if ! "$BEARNET_SYSCTL_BIN" -p "$work/restore-live.conf" >/dev/null 2>&1; then
            rollback_status=1
        fi
        return "$rollback_status"
    }

    if ! "$BEARNET_NFT_BIN" -f "$work/bearnet.nft" >/dev/null 2>&1; then
        firewall_rollback || log_error "Ошибка: не удалось восстановить прежнюю owned nftables table."
        log_error "Ошибка: declarative nftables конфигурация отклонена; owned изменения откачены."
        return 1
    fi
    if ! "$BEARNET_SYSCTL_BIN" -p "$work/bearnet-sysctl.conf" >/dev/null 2>&1; then
        firewall_rollback || log_error "Ошибка: не удалось восстановить прежнюю owned nftables table."
        log_error "Ошибка: owned forwarding sysctl отклонены; прежняя конфигурация восстановлена."
        return 1
    fi
    if ! mv -f -- "$work/bearnet.nft" "$BEARNET_NFTABLES_PATH" ||
        ! mv -f -- "$work/bearnet-sysctl.conf" "$BEARNET_FIREWALL_SYSCTL_PATH" ||
        ! chmod 600 "$BEARNET_NFTABLES_PATH" "$BEARNET_FIREWALL_SYSCTL_PATH"; then
        firewall_rollback || log_error "Ошибка: не удалось восстановить прежнюю owned nftables table."
        log_error "Ошибка: не удалось завершить owned файлы; live и файловая конфигурация откачены."
        return 1
    fi
)
