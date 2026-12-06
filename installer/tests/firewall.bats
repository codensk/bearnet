#!/usr/bin/env bats

load test_helper

make_firewall_script() {
    make_script <<'SCRIPT'
source "$INSTALLER_LIB_DIR/firewall.sh"
SCRIPT
    cat >>"$TEST_SCRIPT"
}

make_system_fixtures() {
    export BEARNET_NFTABLES_PATH="$BATS_TEST_TMPDIR/bearnet.nft"
    export BEARNET_FIREWALL_SYSCTL_PATH="$BATS_TEST_TMPDIR/bearnet-sysctl.conf"
    export BEARNET_NFT_BIN="$BATS_TEST_TMPDIR/nft"
    export BEARNET_SYSCTL_BIN="$BATS_TEST_TMPDIR/sysctl"
    export NFT_STATE="$BATS_TEST_TMPDIR/nft-state"
    export NFT_LOG="$BATS_TEST_TMPDIR/nft.log"
    export SYSCTL_LOG="$BATS_TEST_TMPDIR/sysctl.log"
    cat >"$BEARNET_NFT_BIN" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
printf '%s\n' "$*" >>"$NFT_LOG"
case "${1-}" in
    -f)
        if [[ ${FAIL_NEW_NFT:-0} == 1 ]] && grep -q 'masquerade' "$2"; then
            exit 1
        fi
        if grep -q '^previous-table$' "$2"; then
            printf 'previous-table\n' >"$NFT_STATE"
        else
            cp -- "$2" "$NFT_STATE"
        fi
        ;;
    list)
        [[ -f $NFT_STATE ]] && cat "$NFT_STATE"
        ;;
    delete)
        rm -f -- "$NFT_STATE"
        ;;
    *) exit 2 ;;
esac
EOF
    cat >"$BEARNET_SYSCTL_BIN" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
printf '%s\n' "$*" >>"$SYSCTL_LOG"
if [[ ${1-} == -n ]]; then
    printf '0\n'
    exit 0
fi
if [[ ${FAIL_NEW_SYSCTL:-0} == 1 && ${1-} == -p ]] && grep -q 'forwarding = 1' "$2"; then
    exit 1
fi
EOF
    chmod 755 "$BEARNET_NFT_BIN" "$BEARNET_SYSCTL_BIN"
}

@test "declarative dual-stack firewall is idempotent and applies only owned sysctl" {
    make_system_fixtures
    make_firewall_script <<'SCRIPT'
apply_firewall
apply_firewall
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [ "$(grep -c 'table inet bearnet' "$NFT_STATE")" -eq 2 ]
    [ "$(grep -c 'ip saddr 10.10.0.0/16' "$NFT_STATE")" -eq 2 ]
    [ "$(grep -c 'ip6 saddr fd00:10::/64' "$NFT_STATE")" -eq 2 ]
    [ "$(grep -c 'masquerade' "$NFT_STATE")" -eq 2 ]
    [ "$(grep -c '^-p ' "$SYSCTL_LOG")" -eq 2 ]
    [ "$(stat -c '%a' "$BEARNET_NFTABLES_PATH")" = 600 ]
    [ "$(stat -c '%a' "$BEARNET_FIREWALL_SYSCTL_PATH")" = 600 ]
}

@test "failed owned sysctl restores the previous table and owned files" {
    make_system_fixtures
    printf 'previous-table\n' >"$NFT_STATE"
    printf 'previous-nft-file\n' >"$BEARNET_NFTABLES_PATH"
    printf 'previous-sysctl-file\n' >"$BEARNET_FIREWALL_SYSCTL_PATH"
    export FAIL_NEW_SYSCTL=1
    make_firewall_script <<'SCRIPT'
apply_firewall
SCRIPT
    run_script
    [ "$status" -ne 0 ]
    [ "$(<"$BEARNET_NFTABLES_PATH")" = previous-nft-file ]
    [ "$(<"$BEARNET_FIREWALL_SYSCTL_PATH")" = previous-sysctl-file ]
    [ "$(<"$NFT_STATE")" = previous-table ]
    [ -f "$NFT_LOG" ]
    [ "$(grep -c '^-f ' "$NFT_LOG")" -eq 2 ]
    [ "$(tail -n 1 "$SYSCTL_LOG")" != "-p $BEARNET_FIREWALL_SYSCTL_PATH" ]
}
