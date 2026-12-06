#!/usr/bin/env bash

configure_decoy() {
    if [[ $# -ne 1 ]]; then
        printf 'Ошибка: configure_decoy требует один HTTPS URL.\n' >&2
        return 12
    fi
    local lib_dir
    lib_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
    local checker=${BEARNET_DECOY_CHECKER:-$lib_dir/../../scripts/check-decoy.sh}
    if [[ ! -x $checker ]]; then
        printf 'Ошибка: проверка сайта-прикрытия недоступна.\n' >&2
        return 12
    fi
    "$checker" "$1"
}
