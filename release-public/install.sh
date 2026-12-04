#!/usr/bin/env bash

set -Eeuo pipefail
umask 077

main() {
    printf 'Ошибка: публичная установка BearNet beta недоступна: расположение релиза и production trust еще не настроены (unprovisioned/unavailable).\n' >&2
    return 1
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
