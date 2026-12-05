#!/usr/bin/env bash

: "${BEARNET_BOOTSTRAP_PATH:=/root/bearnet-bootstrap}"
: "${BEARNET_CONTROL_URL:=http://127.0.0.1:9443}"
: "${BEARNET_CURL_BIN:=curl}"

# shellcheck disable=SC2120
bootstrap_request() (
    if [[ $# -ne 0 ]]; then
        return 2
    fi
    umask 077
    local parent
    parent=$(dirname -- "$BEARNET_BOOTSTRAP_PATH")
    mkdir -p -- "$parent"
    chmod 700 "$parent"
    if [[ -e $BEARNET_BOOTSTRAP_PATH && ! -f $BEARNET_BOOTSTRAP_PATH ]] ||
        [[ -L $BEARNET_BOOTSTRAP_PATH ]]; then
        log_error "Ошибка: путь bootstrap-секрета не является обычным файлом."
        return 1
    fi
    local response
    response=$(mktemp "$parent/.bearnet-bootstrap.XXXXXXXX") || return 1
    register_cleanup_file "$response"
    if ! "$BEARNET_CURL_BIN" -q --silent --fail \
        --connect-timeout 5 --max-time 15 \
        --retry 20 --retry-connrefused --retry-delay 0 \
        --header 'x-forwarded-proto: https' \
        --header 'x-bearnet-client-ip: 127.0.0.1' \
        --header 'content-type: application/json' \
        --data '{"username":"admin"}' \
        --output "$response" \
        "$BEARNET_CONTROL_URL/api/v1/auth/bootstrap/begin" >/dev/null 2>&1; then
        log_error "Ошибка: Control не выдал bootstrap-секрет; содержимое ответа не выводится."
        return 1
    fi
    if ! validate_bootstrap_file "$response" fresh; then
        log_error "Ошибка: Control вернул недопустимый bootstrap-ответ; он не сохранён и не выводится."
        return 1
    fi
    chmod 600 "$response"
    mv -f -- "$response" "$BEARNET_BOOTSTRAP_PATH"
    chmod 600 "$BEARNET_BOOTSTRAP_PATH"
    log_info "Bootstrap-секрет сохранён в $BEARNET_BOOTSTRAP_PATH с режимом 0600; значение не выводится."
)

validate_bootstrap_file() {
    python3 - "$1" "$2" >/dev/null 2>&1 <<'PY'
import json
import re
import sys
from datetime import datetime, timezone


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


with open(sys.argv[1], "rb") as stream:
    raw = stream.read(32 * 1024 + 1)
if len(raw) > 32 * 1024:
    raise ValueError("oversized response")
value = json.loads(raw, object_pairs_hook=unique_object)
expected = {"bootstrap_token", "username", "password", "totp_secret", "totp_uri", "expires_at"}
if not isinstance(value, dict) or set(value) != expected:
    raise ValueError("schema")
if value["username"] != "admin":
    raise ValueError("identity")
for key in expected - {"username", "expires_at"}:
    if not isinstance(value[key], str) or not 1 <= len(value[key]) <= 4096:
        raise ValueError("secret")
timestamp = re.sub(
    r"\.([0-9]{1,9})(?=(?:Z|[+-][0-9]{2}:[0-9]{2})$)",
    lambda match: "." + match[1][:6].ljust(6, "0"),
    value["expires_at"],
)
expiry = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
if expiry.tzinfo is None:
    raise ValueError("timezone")
if expiry <= datetime.now(timezone.utc):
    sys.exit(3 if sys.argv[2] == "existing" else 1)
PY
}

bootstrap_admin() {
    if [[ -f $BEARNET_BOOTSTRAP_PATH && ! -L $BEARNET_BOOTSTRAP_PATH ]]; then
        chmod 600 "$BEARNET_BOOTSTRAP_PATH"
        local status=0
        validate_bootstrap_file "$BEARNET_BOOTSTRAP_PATH" existing || status=$?
        case "$status" in
            0) ;;
            3) log_info "Срок сохранённого bootstrap-секрета истёк. Повторная установка его не перевыпускает." ;;
            *) log_error "Ошибка: сохранённый bootstrap-файл повреждён; содержимое не выводится."
               return 1 ;;
        esac
        return 0
    fi
    bootstrap_request "$@"
}

reissue_bootstrap() {
    bootstrap_request "$@"
}

configure_bootstrap_endpoint() {
    local port
    port=$(state_get answers.admin_port) || return 1
    if [[ ! $port =~ ^[0-9]{1,5}$ ]] || ((10#$port < 1 || 10#$port > 65535)); then
        log_error "Ошибка: порт локальной службы Control недопустим."
        return 1
    fi
    BEARNET_CONTROL_URL="http://127.0.0.1:$((10#$port))"
}

confirm_bootstrap() {
    if [[ ! -f $BEARNET_BOOTSTRAP_PATH || -L $BEARNET_BOOTSTRAP_PATH ]] ||
        ! validate_bootstrap_file "$BEARNET_BOOTSTRAP_PATH" fresh; then
        log_error "Ошибка: первичные данные недоступны или устарели. Проверьте состояние узла."
        return 1
    fi
    configure_bootstrap_endpoint || return 1
    python3 - "$BEARNET_BOOTSTRAP_PATH" "$BEARNET_CONTROL_URL" <<'PY_CONFIRM'
import getpass
import http.client
import json
import os
import re
import sys
from urllib.parse import urlsplit

if not os.path.exists("/dev/tty"):
    sys.exit("Для подтверждения нужен интерактивный терминал.")
try:
    with open("/dev/tty", encoding="utf-8") as tty:
        if not tty.isatty():
            sys.exit("Для подтверждения нужен интерактивный терминал.")
except OSError:
    sys.exit("Для подтверждения нужен интерактивный терминал.")

with os.fdopen(os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW), encoding="utf-8") as stream:
    bootstrap = json.load(stream)
new_password = getpass.getpass("Новый пароль администратора: ")
if not 12 <= len(new_password.encode()) <= 128 or new_password == bootstrap["password"]:
    sys.exit("Новый пароль должен содержать 12–128 байт и отличаться от одноразового.")
if new_password != getpass.getpass("Повторите новый пароль: "):
    sys.exit("Пароли не совпадают.")
totp = getpass.getpass("Код TOTP из приложения: ")
if not re.fullmatch(r"[0-9]{6}", totp):
    sys.exit("Код TOTP должен содержать шесть цифр.")

endpoint = urlsplit(sys.argv[2])
payload = json.dumps({
    "bootstrap_token": bootstrap["bootstrap_token"],
    "password": bootstrap["password"],
    "new_password": new_password,
    "totp": totp,
})
connection = http.client.HTTPConnection("127.0.0.1", endpoint.port, timeout=10)
try:
    connection.request("POST", "/api/v1/auth/bootstrap/confirm", payload, {
        "Content-Type": "application/json",
        "X-Forwarded-Proto": "https",
        "X-BearNet-Client-IP": "127.0.0.1",
    })
    if connection.getresponse().status != 204:
        sys.exit("Control не подтвердил настройку. Проверьте код TOTP и срок первичных данных.")
except (OSError, http.client.HTTPException):
    sys.exit("Control не ответил. Проверьте состояние службы и попробуйте войти через панель.")
finally:
    connection.close()
print("Администратор настроен. Войдите в HTTPS-панель с новым паролем и кодом TOTP.")
PY_CONFIRM
}
