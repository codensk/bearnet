#!/usr/bin/env bash

caddy_attempt_acme() {
    local config=$1
    local domain=$2
    local https_port=$3
    local log_file=$4
    local caddy=${BEARNET_CADDY_BIN:-caddy}
    local timeout=${BEARNET_ACME_TIMEOUT:-60}
    if [[ ! $timeout =~ ^[0-9]+$ ]] || ((timeout < 1 || timeout > 300)); then
        printf 'Ошибка: некорректный таймаут ACME.\n' >&2
        return 2
    fi
    local admin_port=${BEARNET_ADMIN_PORT:-8443}
    local probe_address=127.0.0.1
    if [[ -n ${BEARNET_BIND_ADDRESSES:-} ]]; then
        read -r probe_address _ <<<"$BEARNET_BIND_ADDRESSES"
        case $probe_address in
            0.0.0.0) probe_address=127.0.0.1 ;;
            ::) probe_address='[::1]' ;;
            *:*) probe_address="[$probe_address]" ;;
        esac
    fi
    local -a trust_args=()
    if [[ -n ${BEARNET_ACME_CA_ROOT:-} ]]; then
        trust_args=(-CAfile "$BEARNET_ACME_CA_ROOT")
    fi
    BEARNET_ADMIN_PORT="$admin_port" XDG_DATA_HOME="${XDG_DATA_HOME:-/var/lib}" \
        XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-/var/lib}" \
        timeout --signal=TERM "${timeout}s" \
        "$caddy" run --config "$config" >"$log_file" 2>&1 &
    local pid=$!
    local probe="${log_file}.certificate"
    local deadline=$((SECONDS + timeout))
    local verified=1
    while ((SECONDS < deadline)); do
        if ! kill -0 "$pid" 2>/dev/null; then
            break
        fi
        if openssl s_client -connect "$probe_address:$https_port" -servername "$domain" \
            -showcerts -verify_return_error -verify_hostname "$domain" \
            "${trust_args[@]}" </dev/null >"$probe" 2>/dev/null; then
            if openssl x509 -in "$probe" -outform PEM >/dev/null 2>&1; then
                verified=0
                break
            fi
        fi
        sleep 0.2
    done
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    if ((verified == 0)); then
        return 0
    fi
    printf 'Ошибка: ACME не выдал доверенный сертификат для %s. Проверьте DNS и TCP/80, TCP/443. Прежняя конфигурация и сертификат сохранены.\n' \
        "$domain" >&2
    return 1
}

caddy_apply_candidate() {
    local candidate=$1
    local output=$2
    local lib_dir
    lib_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
    local root_dir
    root_dir=$(cd -- "$lib_dir/../.." && pwd)
    local output_dir
    output_dir=$(dirname -- "$output")
    local final_certificate="$output_dir/bearnet-self-signed.pem"
    local final_private_key="$output_dir/bearnet-self-signed.key"
    local candidate_certificate="$candidate/bearnet-self-signed.pem"
    local candidate_private_key="$candidate/bearnet-self-signed.key"
    local certificate_source=${BEARNET_CERTIFICATE_SOURCE:-$final_certificate}
    local private_key_source=${BEARNET_PRIVATE_KEY_SOURCE:-$final_private_key}
    local caddy=${BEARNET_CADDY_BIN:-caddy}

    if [[ -e $certificate_source || -e $private_key_source ]]; then
        if [[ ! -f $certificate_source || ! -f $private_key_source ]]; then
            printf 'Ошибка: прежняя пара сертификат/ключ повреждена; файлы не изменены.\n' >&2
            return 1
        fi
        cp -- "$certificate_source" "$candidate_certificate"
        cp -- "$private_key_source" "$candidate_private_key"
    fi
    mkdir -p -- "$candidate/caddy"
    cp -- "$root_dir"/deploy/caddy/*.snippet "$candidate/caddy/"
    local admin_snippet="$candidate/caddy/admin.snippet"
    local admin_content
    admin_content=$(<"$admin_snippet")
    # shellcheck disable=SC2016
    admin_content=${admin_content//'{$BEARNET_ADMIN_PORT:8443}'/${BEARNET_ADMIN_PORT:-8443}}
    printf '%s\n' "$admin_content" >"$admin_snippet"

    if ! BEARNET_CERTIFICATE_PATH="$final_certificate" \
        BEARNET_PRIVATE_KEY_PATH="$final_private_key" \
        BEARNET_CERTIFICATE_OUTPUT="$candidate_certificate" \
        BEARNET_PRIVATE_KEY_OUTPUT="$candidate_private_key" \
        "$root_dir/scripts/render-caddyfile.sh" "$candidate/Caddyfile" \
        >"$candidate/render.out" 2>"$candidate/render.log"; then
        printf 'Ошибка: не удалось подготовить конфигурацию Caddy. Прежние файлы сохранены.\n' >&2
        cat -- "$candidate/render.log" >&2
        return 1
    fi

    if ! BEARNET_TLS_CERT="$candidate_certificate" \
        BEARNET_TLS_KEY="$candidate_private_key" \
        "$caddy" validate --config "$candidate/Caddyfile" --adapter caddyfile \
        >"$candidate/validate.log" 2>&1; then
        printf 'Ошибка: caddy validate отклонил candidate-конфигурацию. Прежние файлы сохранены.\n' >&2
        cat -- "$candidate/validate.log" >&2
        return 1
    fi

    if [[ -n ${BEARNET_DOMAIN:-} && ${BEARNET_VALIDATE_CADDY_ONLY:-0} != 1 ]]; then
        if ! caddy_attempt_acme "$candidate/Caddyfile" "$BEARNET_DOMAIN" \
            "${BEARNET_HTTPS_PORT:-443}" "$candidate/acme.log"; then
            return 1
        fi
    fi

    mkdir -p -- "$output_dir/caddy"
    local snippet target temporary
    for snippet in "$candidate"/caddy/*.snippet; do
        target="$output_dir/caddy/${snippet##*/}"
        temporary=$(mktemp "$output_dir/caddy/.snippet.XXXXXX")
        cp -- "$snippet" "$temporary"
        chmod 600 "$temporary"
        mv -f -- "$temporary" "$target"
    done
    if [[ -z ${BEARNET_DOMAIN:-} ]]; then
        mv -f -- "$candidate_certificate" "$final_certificate"
        mv -f -- "$candidate_private_key" "$final_private_key"
        chmod 600 "$final_certificate" "$final_private_key"
    fi
    mv -f -- "$candidate/Caddyfile" "$output"
    chmod 600 "$output"
    cat -- "$candidate/render.out"
}

render_and_validate_caddy() {
    if [[ $# -ne 1 || -z $1 || $1 == *$'\r'* || $1 == *$'\n'* ]]; then
        printf 'Ошибка: render_and_validate_caddy требует безопасный путь к Caddyfile.\n' >&2
        return 2
    fi
    local output=$1
    local output_dir
    output_dir=$(dirname -- "$output")
    umask 077
    mkdir -p -- "$output_dir"
    local candidate
    candidate=$(mktemp -d "$output_dir/.bearnet-caddy.XXXXXX")
    local status
    if caddy_apply_candidate "$candidate" "$output"; then
        status=0
    else
        status=$?
    fi
    rm -rf -- "$candidate"
    return "$status"
}
