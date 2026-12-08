#!/usr/bin/env bash

set -Eeuo pipefail
umask 077
readonly RELEASE_VERSION=''
readonly RELEASE_BASE_URL='https://github.com/codensk/bearnet/releases/download'
readonly INSTALLER_SHA256=''

main() (
    if [[ -z $RELEASE_VERSION || -z $RELEASE_BASE_URL || -z $INSTALLER_SHA256 ]]; then
        printf 'Ошибка: публичная установка BearNet beta недоступна: расположение релиза и production trust еще не настроены (unprovisioned/unavailable).\n' >&2
        return 1
    fi
    if [[ ( $# -ne 0 && ( $# -ne 1 || $1 != --uninstall ) ) || $(id -u) -ne 0 || $(uname -s) != Linux ]]; then
        printf 'Запустите установщик на Linux через sudo. Для удаления добавьте --uninstall.\n' >&2
        return 2
    fi
    local directory tty_fd
    if ! { exec {tty_fd}</dev/tty; } 2>/dev/null; then
        printf 'Откройте интерактивный SSH-сеанс с TTY для установки BearNet.\n' >&2
        return 2
    fi
    directory=$(mktemp -d /tmp/bearnet-public.XXXXXXXX)
    # shellcheck disable=SC2064
    trap "rm -rf -- '$directory'" EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    installer_payload | base64 --decode >"$directory/installer.tar.gz"
    printf '%s  %s\n' "$INSTALLER_SHA256" "$directory/installer.tar.gz" | sha256sum --check --status
    tar -xzf "$directory/installer.tar.gz" -C "$directory" --no-same-owner
    local entrypoint="$directory/installer/install.sh"
    local -a arguments=()
    if [[ ${1:-} == --uninstall ]]; then
        entrypoint="$directory/installer/bearnetctl.sh"
        arguments=(uninstall)
    fi
    env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root TERM="${TERM:-dumb}" \
        BEARNET_RELEASE_VERSION="$RELEASE_VERSION" BEARNET_RELEASE_BASE_URL="$RELEASE_BASE_URL" \
        /bin/bash "$entrypoint" "${arguments[@]}" <&"$tty_fd"
)

installer_payload() {
    cat <<'BEARNET_INSTALLER_PAYLOAD'
BEARNET_INSTALLER_PAYLOAD
}

if [[ ${BASH_SOURCE[0]:-$0} == "$0" ]]; then
    main "$@"
fi
