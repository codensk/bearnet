#!/usr/bin/env bash

: "${BEARNET_HELPER_SOCKET:=/run/bearnet/helper.sock}"
: "${BEARNET_BOOTSTRAP_PATH:=/root/bearnet-bootstrap}"
: "${BEARNET_RUNTIME_PATH:=/var/lib/bearnet-runtime/runtime.json}"
: "${BEARNET_CADDY_URL:=https://127.0.0.1:9443/}"
: "${BEARNET_CURL_BIN:=curl}"
: "${BEARNET_SYSTEMCTL_BIN:=systemctl}"

configure_verification() {
    local https_port public_host domain verify_host verify_address
    https_port=$(state_get answers.https_port)
    public_host=$(state_get answers.ipv4)
    if [[ -z $public_host ]]; then
        public_host=$(state_get answers.ipv6)
    fi
    domain=$(state_get answers.domain)
    if [[ -n $domain ]]; then
        verify_host=$domain
    else
        verify_host=localhost
    fi
    if [[ $public_host == *:* ]]; then
        verify_address="[$public_host]"
    else
        verify_address=$public_host
    fi
    export BEARNET_CADDY_URL="https://$verify_host:$https_port/"
    export BEARNET_CADDY_RESOLVE="$verify_host:$https_port:$verify_address"
    if [[ -z $domain ]]; then
        export BEARNET_CADDY_CERTIFICATE="$BEARNET_CONFIG_ROOT/bearnet-self-signed.pem"
    else
        unset BEARNET_CADDY_CERTIFICATE
    fi
}

verify_install_services() {
    local service
    for service in bearnet-helper.service bearnet-control.service bearnet-server.service \
        bearnet-gateway.service caddy.service; do
        if ! "$BEARNET_SYSTEMCTL_BIN" is-active "$service" >/dev/null 2>&1; then
            log_error "Ошибка: production service $service не активен."
            return 1
        fi
    done
    if ! python3 - "$BEARNET_HELPER_SOCKET" "$BEARNET_RUNTIME_PATH" </dev/null >/dev/null 2>&1 <<'PY'
import json
import os
import stat
import sys

socket_path, runtime_path = sys.argv[1:]
metadata = os.lstat(socket_path)
if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) != 0o600:
    raise ValueError("unsafe helper socket")
with open(runtime_path, encoding="utf-8") as stream:
    snapshot = json.load(stream)
if type(snapshot) is not dict or set(snapshot) != {"revision", "profiles"}:
    raise ValueError("runtime schema")
if type(snapshot["revision"]) is not int or snapshot["revision"] < 0 or type(snapshot["profiles"]) is not list:
    raise ValueError("runtime schema")
PY
    then
        log_error "Ошибка: helper socket или runtime snapshot недопустимы."
        return 1
    fi
    log_info "BearNet services, root-only socket и runtime snapshot проверены."
}

verify_install_https() {
    local -a trust=()
    if [[ -n ${BEARNET_CADDY_CERTIFICATE:-} ]]; then
        trust+=(--cacert "$BEARNET_CADDY_CERTIFICATE")
    fi
    if [[ -n ${BEARNET_CADDY_RESOLVE:-} ]]; then
        trust+=(--resolve "$BEARNET_CADDY_RESOLVE")
    fi
    if ! "$BEARNET_CURL_BIN" -q --noproxy '*' --silent --fail \
        --connect-timeout 3 --max-time 10 --retry 20 --retry-all-errors --retry-max-time 30 --retry-delay 1 \
        "${trust[@]}" --output /dev/null "$BEARNET_CADDY_URL" >/dev/null 2>&1; then
        log_error "Ошибка: Caddy HTTPS endpoint недоступен."
        return 1
    fi
    log_info "BearNet HTTPS проверен."
}

verify_install_bootstrap() {
    if ! python3 - "$BEARNET_BOOTSTRAP_PATH" <<'PY_BOOTSTRAP' >/dev/null 2>&1
import os
import stat
import sys

metadata = os.lstat(sys.argv[1])
if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) != 0o600:
    raise ValueError("unsafe bootstrap file")
PY_BOOTSTRAP
    then
        log_error "Ошибка: файл первичной настройки недоступен или имеет неверные права."
        return 1
    fi
}

verify_install() {
    verify_install_services && verify_install_https && verify_install_bootstrap
}

print_install_summary() {
    log_info "Сервер BearNet установлен. Службы проверены."
    local panel_url
    if panel_url=$(python3 - "$BEARNET_CONFIG_ROOT/control.toml" <<'PY'
import sys
import tomllib

with open(sys.argv[1], "rb") as config:
    print(tomllib.load(config)["settings"]["panel_url"])
PY
    ); then
        printf 'Веб-панель доступна по адресу %s/\n' "${panel_url%/}"
    fi
    if [[ -f $BEARNET_BOOTSTRAP_PATH ]]; then
        printf 'Для первого входа добавьте totp_secret из %s в аутентификатор.\n' "$BEARNET_BOOTSTRAP_PATH"
        printf '%s\n' 'Задайте пароль командой bearnetctl confirm-bootstrap и войдите как admin.'
    fi
}
