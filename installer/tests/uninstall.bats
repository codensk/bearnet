#!/usr/bin/env bats

load test_helper

setup() {
    if (( EUID != 0 )); then skip 'requires root for bearnetctl'; fi
    export CTL="$BATS_TEST_DIRNAME/../bearnetctl.sh"
    export BEARNET_INSTALL_ROOT="$BATS_TEST_TMPDIR/opt"
    export BEARNET_CTL_PATH="$BATS_TEST_TMPDIR/bearnetctl"
    export BEARNET_CONFIG_ROOT="$BATS_TEST_TMPDIR/config"
    export BEARNET_DATABASE_PATH="$BATS_TEST_TMPDIR/control.db"
    export BEARNET_LOG_ROOT="$BATS_TEST_TMPDIR/log"
    export BEARNET_MAINTENANCE_ROOT="$BATS_TEST_TMPDIR/maintenance"
    export BEARNET_SYSTEMD_ROOT="$BATS_TEST_TMPDIR/systemd"
    export BEARNET_CADDY_DROPIN_ROOT="$BEARNET_SYSTEMD_ROOT/caddy.service.d"
    export BEARNET_SYSCTL_ROOT="$BATS_TEST_TMPDIR/sysctl.d"
    export BEARNET_LOGROTATE_ROOT="$BATS_TEST_TMPDIR/logrotate.d"
    export BEARNET_FIREWALL_SYSCTL_PATH="$BEARNET_SYSCTL_ROOT/bearnet.conf"
    export BEARNET_NFTABLES_PATH="$BATS_TEST_TMPDIR/bearnet.nft"
    export BEARNET_SYSTEMCTL_BIN="$BATS_TEST_TMPDIR/systemctl"
    export BEARNET_NFT_BIN="$BATS_TEST_TMPDIR/nft"
    export EVENTS="$BATS_TEST_TMPDIR/events"
    mkdir -p -- "$BEARNET_INSTALL_ROOT"/{bin,installer} "$BEARNET_CONFIG_ROOT" "$BEARNET_LOG_ROOT" \
        "$BEARNET_CADDY_DROPIN_ROOT" "$BEARNET_SYSCTL_ROOT" "$BEARNET_LOGROTATE_ROOT"
    cp -a -- "$BATS_TEST_DIRNAME/../lib" "$CTL" "$BEARNET_INSTALL_ROOT/installer/"
    ln -s -- "$BEARNET_INSTALL_ROOT/installer/bearnetctl.sh" "$BEARNET_CTL_PATH"
    touch -- "$BEARNET_INSTALL_ROOT/VERSION" "$BEARNET_INSTALL_ROOT/bin/bearnet-server" \
        "$BEARNET_CONFIG_ROOT/control.toml" "$BEARNET_DATABASE_PATH" "$BEARNET_LOG_ROOT/installer.log" \
        "$BEARNET_NFTABLES_PATH" "$BEARNET_FIREWALL_SYSCTL_PATH" "$BEARNET_LOGROTATE_ROOT/bearnet" \
        "$BEARNET_SYSTEMD_ROOT"/bearnet-{server,gateway,control,helper,recovery}.service \
        "$BEARNET_CADDY_DROPIN_ROOT"/{bearnet,local}.conf
    cat >"$BEARNET_SYSTEMCTL_BIN" <<'SH'
#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >>"$EVENTS"
case $1 in
    is-active) [[ ${CADDY_ACTIVE:-1} == 1 ]] ;;
    restart)
        [[ $2 == caddy.service && ! -e $BEARNET_CADDY_DROPIN_ROOT/bearnet.conf && ${FAIL_RESTART:-0} == 0 ]]
        ;;
esac
SH
    cat >"$BEARNET_NFT_BIN" <<'SH'
#!/usr/bin/env bash
[[ $* == '-f -' ]] && cat >>"$EVENTS"
SH
    chmod +x "$BEARNET_SYSTEMCTL_BIN" "$BEARNET_NFT_BIN"
}

@test "uninstall stops BearNet and restores Caddy while retaining server data" {
    run bash "$BEARNET_CTL_PATH" uninstall --yes
    [ "$status" -eq 0 ]
    assert_file_contains "$EVENTS" 'systemctl disable --now bearnet-server.service bearnet-gateway.service bearnet-control.service bearnet-helper.service'
    assert_file_contains "$EVENTS" 'systemctl restart caddy.service'
    assert_file_contains "$EVENTS" 'delete table inet bearnet'
    [ ! -e "$BEARNET_INSTALL_ROOT" ]
    [ ! -L "$BEARNET_CTL_PATH" ]
    [ ! -e "$BEARNET_SYSTEMD_ROOT/bearnet-server.service" ]
    [ ! -e "$BEARNET_NFTABLES_PATH" ]
    [ -f "$BEARNET_CADDY_DROPIN_ROOT/local.conf" ]
    [ -f "$BEARNET_CONFIG_ROOT/control.toml" ]
    [ -f "$BEARNET_DATABASE_PATH" ]
    [ -f "$BEARNET_LOG_ROOT/installer.log" ]
    run bash "$CTL" uninstall --yes
    [ "$status" -eq 0 ]
    [[ $output == *'уже удалён'* ]]
}

@test "uninstall decline leaves installed services untouched" {
    run bash "$CTL" uninstall <<< n
    [ "$status" -ne 0 ]
    [ ! -e "$EVENTS" ]
    [ -f "$BEARNET_INSTALL_ROOT/VERSION" ]
    [ -f "$BEARNET_CADDY_DROPIN_ROOT/bearnet.conf" ]
}

@test "uninstall retries the Caddy restart after failure" {
    run env FAIL_RESTART=1 bash "$CTL" uninstall --yes
    [ "$status" -ne 0 ]
    [ -f "$BEARNET_CADDY_DROPIN_ROOT/bearnet.conf.uninstall" ]
    [ -f "$BEARNET_INSTALL_ROOT/VERSION" ]
    run env CADDY_ACTIVE=0 bash "$CTL" uninstall --yes
    [ "$status" -eq 0 ]
    [ "$(grep -c 'systemctl restart caddy.service' "$EVENTS")" -eq 2 ]
    [ ! -e "$BEARNET_CADDY_DROPIN_ROOT/bearnet.conf.uninstall" ]
}
