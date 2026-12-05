#!/usr/bin/env bash

BEARNET_APT_PACKAGES=(age ca-certificates curl gpg gpg-agent gpgv iproute2 nftables openssl python3)
BEARNET_CADDY_VERSION=2.10.2
: "${BEARNET_CADDY_KEYRING_PATH:=/usr/share/keyrings/caddy-stable-archive-keyring.gpg}"
: "${BEARNET_CADDY_SOURCE_PATH:=/etc/apt/sources.list.d/caddy-stable.list}"

# shellcheck disable=SC2120
install_caddy() (
    local key_parent
    local source_parent
    local work=''
    local key_temporary=''
    local source_temporary=''

    # shellcheck disable=SC2317
    caddy_cleanup() {
        if [[ -n $work && -d $work && ! -L $work ]]; then
            rm -rf -- "$work"
        fi
        if [[ -n $key_temporary ]]; then
            rm -f -- "$key_temporary"
        fi
        if [[ -n $source_temporary ]]; then
            rm -f -- "$source_temporary"
        fi
    }

    trap caddy_cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    if [[ $# -ne 0 ]]; then
        printf 'Ошибка: install_caddy не принимает произвольные пакеты или источники.\n' >&2
        return 2
    fi
    if ! command -v apt-get >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1 || ! command -v gpg >/dev/null 2>&1; then
        log_error "Ошибка: для установки Caddy требуются apt-get, curl и gpg."
        return 22
    fi
    if [[ $BEARNET_CADDY_KEYRING_PATH != /* || $BEARNET_CADDY_KEYRING_PATH == / ||
        $BEARNET_CADDY_SOURCE_PATH != /* || $BEARNET_CADDY_SOURCE_PATH == / ||
        -L $BEARNET_CADDY_KEYRING_PATH || -L $BEARNET_CADDY_SOURCE_PATH ]]; then
        log_error "Ошибка: пути доверенного ключа и источника Caddy недопустимы."
        return 22
    fi
    key_parent=$(dirname -- "$BEARNET_CADDY_KEYRING_PATH")
    source_parent=$(dirname -- "$BEARNET_CADDY_SOURCE_PATH")
    if ! mkdir -p -- "$key_parent" "$source_parent"; then
        log_error "Ошибка: не удалось подготовить каталоги источника Caddy."
        return 22
    fi
    work=$(mktemp -d "${TMPDIR:-/tmp}/bearnet-caddy.XXXXXXXX") || {
        log_error "Ошибка: не удалось создать временный каталог источника Caddy."
        return 22
    }
    chmod 700 "$work" || return 22
    if ! curl -q --silent --fail \
        --proto '=https' --proto-redir '=https' \
        --connect-timeout 5 --max-time 30 --max-filesize 65536 \
        --output "$work/caddy-key.asc" \
        --url "https://dl.cloudsmith.io/public/caddy/stable/gpg.key" >/dev/null 2>&1; then
        log_error "Ошибка: не удалось загрузить аутентифицированный ключ официального репозитория Caddy."
        return 22
    fi
    if [[ ! -s $work/caddy-key.asc || -L $work/caddy-key.asc ]] ||
        ! gpg --batch --quiet --yes --dearmor \
            --output "$work/caddy-keyring.gpg" "$work/caddy-key.asc" >/dev/null 2>&1 ||
        [[ ! -s $work/caddy-keyring.gpg || -L $work/caddy-keyring.gpg ]]; then
        log_error "Ошибка: ключ официального репозитория Caddy имеет недопустимый формат."
        return 22
    fi

    key_temporary=$(mktemp "$key_parent/.caddy-keyring.XXXXXXXX") || return 22
    source_temporary=$(mktemp "$source_parent/.caddy-source.XXXXXXXX") || return 22
    if ! cp -- "$work/caddy-keyring.gpg" "$key_temporary" ||
        ! printf 'deb [signed-by=%s] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main\n' \
            "$BEARNET_CADDY_KEYRING_PATH" > "$source_temporary" ||
        ! chmod 644 "$key_temporary" "$source_temporary"; then
        log_error "Ошибка: не удалось подготовить файлы официального репозитория Caddy."
        return 22
    fi
    if ! mv -fT -- "$key_temporary" "$BEARNET_CADDY_KEYRING_PATH"; then
        log_error "Ошибка: не удалось атомарно установить ключ Caddy."
        return 22
    fi
    key_temporary=''
    if ! mv -fT -- "$source_temporary" "$BEARNET_CADDY_SOURCE_PATH"; then
        log_error "Ошибка: не удалось атомарно установить источник Caddy."
        return 22
    fi
    source_temporary=''

    log_info "Установка Caddy $BEARNET_CADDY_VERSION из подписанного официального APT-репозитория."
    if ! DEBIAN_FRONTEND=noninteractive apt-get update; then
        log_error "Ошибка: не удалось обновить метаданные официального репозитория Caddy."
        return 22
    fi
    if ! DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "caddy=$BEARNET_CADDY_VERSION"; then
        log_error "Ошибка: закрепленная версия Caddy недоступна в официальном APT-репозитории."
        return 22
    fi
)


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
    # shellcheck disable=SC2119
    if ! install_caddy; then
        log_error "Ошибка: не удалось настроить объявленный источник и пакет Caddy."
        return 22
    fi
}
