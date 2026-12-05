#!/usr/bin/env bash

BEARNET_HTTPS_PROBE_URL=https://raw.githubusercontent.com/

preflight_https_family() {
    local family=$1
    local probe_url=$BEARNET_HTTPS_PROBE_URL
    if [[ -n ${BEARNET_RELEASE_BASE_URL:-} && -n ${BEARNET_RELEASE_VERSION:-} ]]; then
        probe_url="${BEARNET_RELEASE_BASE_URL%/}/$BEARNET_RELEASE_VERSION/manifest.json"
    fi
    curl -q "$family" \
        --fail \
        --silent \
        --show-error \
        --connect-timeout 5 \
        --max-time 15 \
        --head \
        --location --max-redirs 4 \
        --proto '=https' --proto-redir '=https' \
        --output /dev/null \
        --url "$probe_url"
}

preflight_network() {
    if ! command -v curl >/dev/null 2>&1; then
        log_error "Ошибка: curl не найден; установка объявленных зависимостей должна предшествовать проверке HTTPS."
        return 22
    fi

    if preflight_https_family -4; then
        log_info "Исходящий HTTPS доступен по IPv4."
        return 0
    fi
    log_info "Исходящий HTTPS по IPv4 недоступен; проверяется IPv6."
    if preflight_https_family -6; then
        log_info "Исходящий HTTPS доступен по IPv6."
        return 0
    fi

    log_error "Ошибка: исходящий HTTPS недоступен по IPv4 и IPv6. Проверьте DNS, маршруты и правила firewall; установщик не отключает защиту ОС."
    return 22
}
