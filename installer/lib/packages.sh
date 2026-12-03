#!/usr/bin/env bash

BEARNET_APT_PACKAGES=(ca-certificates curl gpgv iproute2 nftables)

install_packages() {
    if [[ $# -ne 0 ]]; then
        printf 'Ошибка: install_packages не принимает произвольные пакеты.\n' >&2
        return 2
    fi
    if ! command -v apt-get >/dev/null 2>&1; then
        log_error "Ошибка: apt-get не найден; установите объявленные зависимости BearNet в поддерживаемой Ubuntu или Debian."
        return 22
    fi

    log_info "Обновление метаданных apt и установка объявленных зависимостей BearNet."
    if ! DEBIAN_FRONTEND=noninteractive apt-get update; then
        log_error "Ошибка: не удалось обновить метаданные apt. Проверьте репозитории и сетевой доступ."
        return 22
    fi
    if ! DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${BEARNET_APT_PACKAGES[@]}"; then
        log_error "Ошибка: не удалось установить объявленные зависимости BearNet через apt."
        return 22
    fi
}
