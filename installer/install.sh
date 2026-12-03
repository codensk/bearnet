#!/usr/bin/env bash

set -Eeuo pipefail

INSTALLER_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/common.sh"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/redact.sh"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/log.sh"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/state.sh"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/ui.sh"

main() {
    if [[ $# -ne 0 ]]; then
        printf 'Ошибка: аргументы командной строки пока не поддерживаются.\n' >&2
        return 2
    fi
    runtime_init
    log_info "Основа установщика BearNet готова."
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
