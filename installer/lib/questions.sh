#!/usr/bin/env bash

detect_public_ipv4() {
    local address
    address=$(ip -4 -j route get 1.1.1.1 2>/dev/null |
        python3 -c 'import json, sys; print((json.load(sys.stdin) or [{}])[0].get("prefsrc", ""))' 2>/dev/null) ||
        return 1
    dns_normalize_ip "$address" 4
}

collect_configuration() {
    declare -gA InstallAnswers=()
    local udp https admin ipv4 ipv6 domain decoy normalized port_status

    while ! udp=$(ask_port 'UDP-порт BearNet [51820]: ' '51820'); do
        printf 'Повторите ввод UDP-порта.\n' >&2
    done
    while ! https=$(ask_port 'Публичный HTTPS-порт [443]: ' '443'); do
        printf 'Повторите ввод HTTPS-порта.\n' >&2
    done
    while true; do
        while ! admin=$(ask_port 'HTTPS-порт панели администратора [9443]: ' '9443'); do
            printf 'Повторите ввод порта панели.\n' >&2
        done
        if ((10#$https == 10#$admin)); then
            printf 'Ошибка: HTTPS-порт и порт панели должны различаться.\n' >&2
            continue
        fi
        break
    done
    local default_ipv4=${BEARNET_PUBLIC_IPV4:-} ipv4_prompt
    if [[ -z $default_ipv4 ]]; then
        default_ipv4=$(detect_public_ipv4) || default_ipv4=''
    fi
    if [[ -n $default_ipv4 ]]; then
        ipv4_prompt="Публичный IPv4 сервера [$default_ipv4] (Enter — принять, другой адрес — ввести, '-' — пропустить): "
    else
        ipv4_prompt='Публичный IPv4 сервера (пусто, если не используется): '
    fi
    while true; do
        if ! ipv4=$(ask_string "$ipv4_prompt" "$default_ipv4"); then
            return 2
        fi
        if [[ -z $ipv4 || $ipv4 == - ]]; then
            ipv4=''
            break
        fi
        if normalized=$(dns_normalize_ip "$ipv4" 4); then
            ipv4=$normalized
            break
        fi
        printf 'Ошибка: введите корректный публичный IPv4 или «-», чтобы пропустить.\n' >&2
    done
    while true; do
        if ! ipv6=$(ask_string 'Публичный IPv6 сервера (пусто, если не используется): ' "${BEARNET_PUBLIC_IPV6:-}"); then
            return 2
        fi
        if [[ -z $ipv6 ]]; then
            break
        fi
        if normalized=$(dns_normalize_ip "$ipv6" 6); then
            ipv6=$normalized
            break
        fi
        printf 'Ошибка: введите корректный публичный IPv6 или оставьте поле пустым.\n' >&2
    done
    if [[ -z $ipv4 && -z $ipv6 ]]; then
        printf 'Ошибка: необходим хотя бы один публичный IPv4 или IPv6.\n' >&2
        return 2
    fi

    while true; do
        if check_ports "$udp" "$https" "$admin" "$ipv4" "$ipv6"; then
            break
        else
            port_status=$?
        fi
        case $port_status in
            10)
                printf 'Введите другое значение для UDP; IP-адреса и остальные ответы сохранены.\n' >&2
                while ! udp=$(ask_port 'UDP-порт BearNet [51820]: ' '51820'); do
                    printf 'Повторите ввод UDP-порта.\n' >&2
                done
                ;;
            11)
                printf 'Введите другой HTTPS-порт; IP-адреса и остальные ответы сохранены.\n' >&2
                while true; do
                    while ! https=$(ask_port 'Публичный HTTPS-порт [443]: ' '443'); do
                        printf 'Повторите ввод HTTPS-порта.\n' >&2
                    done
                    if ((10#$https == 10#$admin)); then
                        printf 'Ошибка: HTTPS-порт и порт панели должны различаться.\n' >&2
                        continue
                    fi
                    break
                done
                ;;
            12)
                printf 'Введите другой порт панели; IP-адреса и остальные ответы сохранены.\n' >&2
                while true; do
                    while ! admin=$(ask_port 'HTTPS-порт панели администратора [9443]: ' '9443'); do
                        printf 'Повторите ввод порта панели.\n' >&2
                    done
                    if ((10#$https == 10#$admin)); then
                        printf 'Ошибка: HTTPS-порт и порт панели должны различаться.\n' >&2
                        continue
                    fi
                    break
                done
                ;;
            *)
                return "$port_status"
                ;;
        esac
    done
    InstallAnswers[udp_port]=$((10#$udp))
    InstallAnswers[https_port]=$((10#$https))
    InstallAnswers[admin_port]=$((10#$admin))
    InstallAnswers[ipv4]=$ipv4
    InstallAnswers[ipv6]=$ipv6

    while true; do
        if ! domain=$(ask_string 'Домен для HTTPS (пусто — самоподписанный сертификат): ' "${BEARNET_DOMAIN:-}"); then
            return 2
        fi
        if [[ -z $domain ]] || dns_validate_domain "$domain"; then
            break
        fi
        printf 'Ошибка: домен содержит недопустимые символы. Повторите только ввод домена.\n' >&2
    done
    InstallAnswers[domain]=$domain
    if [[ -n $domain ]]; then
        InstallAnswers[no_domain_ack]=no
        printf 'Настройте DNS-записи перед продолжением:\n' >&2
        if [[ -n $ipv4 ]]; then
            printf '  A %s → %s\n' "$domain" "$ipv4" >&2
        fi
        if [[ -n $ipv6 ]]; then
            printf '  AAAA %s → %s\n' "$domain" "$ipv6" >&2
        fi
        printf 'Для ACME HTTP-01 и TLS-ALPN-01 должны быть доступны TCP/80 и TCP/443; открытый HTTP для панели не создаётся.\n' >&2
        if ! ask_yes_no 'DNS-записи настроены и порты 80/443 доступны для ACME? [y/n]: '; then
            return 1
        fi
        while ! check_domain "$domain" "$ipv4" "$ipv6"; do
            printf 'Исправьте DNS у провайдера. Порты и остальные ответы повторно запрашиваться не будут.\n' >&2
            if ! ask_yes_no 'Повторить проверку DNS после исправления? [y/n]: '; then
                return 1
            fi
        done
    else
        printf 'Внимание: без домена используется самоподписанный HTTPS. Доверенной ACME-маскировки не будет; проверка SHA-256 отпечатка обязательна. Открытый HTTP для панели не поддерживается.\n' >&2
        if ! ask_yes_no 'Продолжить установку без домена? [y/n]: '; then
            InstallAnswers[no_domain_ack]=no
            return 1
        fi
        InstallAnswers[no_domain_ack]=yes
    fi

    while true; do
        if [[ -n ${BEARNET_DECOY_URL:-} ]]; then
            if ! decoy=$(ask_string 'HTTPS URL сайта-прикрытия: ' "$BEARNET_DECOY_URL"); then
                return 2
            fi
        else
            if ! decoy=$(ask_string 'HTTPS URL сайта-прикрытия: '); then
                return 2
            fi
        fi
        if configure_decoy "$decoy"; then
            break
        fi
        printf 'Сайт-прикрытие не прошёл проверку. Выберите другой HTTPS URL; повторяется только этот этап.\n' >&2
    done
    InstallAnswers[decoy_url]=$decoy

    local key
    local keys=(udp_port https_port admin_port ipv4 ipv6 domain no_domain_ack decoy_url)
    for key in "${keys[@]}"; do
        state_set "answers.$key" "${InstallAnswers[$key]}"
    done
    for key in "${keys[@]}"; do
        printf '%s=%s\n' "$key" "${InstallAnswers[$key]}"
    done
}
