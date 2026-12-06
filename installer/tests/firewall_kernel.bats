#!/usr/bin/env bats

load test_helper

make_kernel_fixture() {
    export BEARNET_NFTABLES_PATH="$BATS_TEST_TMPDIR/bearnet.nft"
    export BEARNET_FIREWALL_SYSCTL_PATH="$BATS_TEST_TMPDIR/bearnet.conf"
    export BEARNET_NFT_BIN=nft
    export BEARNET_SYSCTL_BIN="$BATS_TEST_TMPDIR/sysctl"
    cat >"$BEARNET_SYSCTL_BIN" <<'EOF'
#!/usr/bin/env bash
if [[ ${1-} == -n ]]; then
    printf '0\n'
elif [[ ${FAIL_NEW_SYSCTL:-0} == 1 ]] && grep -q 'forwarding = 1' "$2"; then
    exit 1
fi
EOF
    chmod 755 "$BEARNET_SYSCTL_BIN"
    nft -f - <<'NFT'
add table inet bearnet
add chain inet bearnet forward { type filter hook forward priority 20; policy accept; }
add rule inet bearnet forward ip saddr 192.0.2.0/24 accept
add chain inet bearnet custom
NFT
    nft list table inet bearnet >"$BATS_TEST_TMPDIR/before"
}

@test "real kernel rollback exactly replaces the pre-existing table after sysctl failure" {
    make_kernel_fixture
    export FAIL_NEW_SYSCTL=1
    make_script <<'SCRIPT'
source "$INSTALLER_LIB_DIR/firewall.sh"
apply_firewall
SCRIPT
    run_script
    [ "$status" -ne 0 ]
    nft list table inet bearnet >"$BATS_TEST_TMPDIR/after"
    cmp "$BATS_TEST_TMPDIR/before" "$BATS_TEST_TMPDIR/after"
}

@test "real kernel rollback covers a post-live file replacement failure" {
    make_kernel_fixture
    mkdir "$BATS_TEST_TMPDIR/fake-bin"
    cat >"$BATS_TEST_TMPDIR/fake-bin/mv" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
    chmod 755 "$BATS_TEST_TMPDIR/fake-bin/mv"
    export PATH="$BATS_TEST_TMPDIR/fake-bin:$PATH"
    make_script <<'SCRIPT'
source "$INSTALLER_LIB_DIR/firewall.sh"
apply_firewall
SCRIPT
    run_script
    [ "$status" -ne 0 ]
    nft list table inet bearnet >"$BATS_TEST_TMPDIR/after"
    cmp "$BATS_TEST_TMPDIR/before" "$BATS_TEST_TMPDIR/after"
}
