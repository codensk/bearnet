#!/usr/bin/env bash

uninstall_bearnet() {
    local confirmation=$1 suffix unit
    local caddy_dropin="$BEARNET_CADDY_DROPIN_ROOT/bearnet.conf"
    local caddy_restart_pending="$BEARNET_CADDY_DROPIN_ROOT/bearnet.conf.uninstall"
    local -a units=()

    if [[ ! -f $BEARNET_INSTALL_ROOT/VERSION && ! -L $BEARNET_CTL_PATH &&
        ! -f $caddy_dropin && ! -f $caddy_restart_pending ]]; then
        printf 'Сервер BearNet уже удалён.\n'
        return 0
    fi
    if [[ $confirmation != --yes ]]; then
        ask_yes_no 'Удалить сервер BearNet, сохранив базу и настройки? [y/n]: ' || return "$?"
    fi
    maintenance_lock && maintenance_recover live || return 1

    for suffix in server gateway control helper; do
        unit="bearnet-$suffix.service"
        if [[ -f $BEARNET_SYSTEMD_ROOT/$unit ]]; then
            units+=("$unit")
        fi
    done
    if ((${#units[@]})); then
        "$BEARNET_SYSTEMCTL_BIN" disable --now "${units[@]}" || return 1
    fi

    if [[ -f $caddy_dropin ]]; then
        if "$BEARNET_SYSTEMCTL_BIN" is-active --quiet caddy.service; then
            # Keep a marker so a retry also restarts Caddy after a failed restart.
            mv -fT -- "$caddy_dropin" "$caddy_restart_pending" || return 1
        else
            rm -f -- "$caddy_dropin" || return 1
        fi
    fi
    "$BEARNET_SYSTEMCTL_BIN" daemon-reload || return 1
    if [[ -f $caddy_restart_pending ]]; then
        "$BEARNET_SYSTEMCTL_BIN" restart caddy.service || return 1
        rm -f -- "$caddy_restart_pending" || return 1
    fi

    if [[ -f $BEARNET_SYSTEMD_ROOT/bearnet-recovery.service ]]; then
        "$BEARNET_SYSTEMCTL_BIN" stop bearnet-recovery.service || return 1
    fi
    # Adding and deleting in one batch also succeeds when the table is absent.
    printf '%s\n' 'add table inet bearnet' 'delete table inet bearnet' |
        "$BEARNET_NFT_BIN" -f - || return 1
    rm -f -- "$BEARNET_NFTABLES_PATH" "$BEARNET_FIREWALL_SYSCTL_PATH" \
        "$BEARNET_SYSCTL_ROOT/bearnet.conf" "$BEARNET_LOGROTATE_ROOT/bearnet" \
        "$BEARNET_SYSTEMD_ROOT"/bearnet-{server,gateway,control,helper,recovery}.service || return 1
    "$BEARNET_SYSTEMCTL_BIN" daemon-reload || return 1

    rm -rf -- "${BEARNET_INSTALL_ROOT:?}/"{bin,installer,libexec,scripts,deploy} || return 1
    if [[ $(readlink -- "$BEARNET_CTL_PATH" || :) == "$BEARNET_INSTALL_ROOT/installer/bearnetctl.sh" ]]; then
        rm -f -- "$BEARNET_CTL_PATH" || return 1
    fi
    rm -f -- "$BEARNET_INSTALL_ROOT/VERSION" || return 1
    rmdir -- "$BEARNET_INSTALL_ROOT" 2>/dev/null || true
    printf 'Сервер BearNet удалён. База, настройки и журналы сохранены.\n'
}
