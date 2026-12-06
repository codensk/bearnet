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
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/os.sh"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/preflight.sh"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/packages.sh"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/network.sh"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/download.sh"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/dns.sh"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/ports.sh"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/decoy.sh"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/questions.sh"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/services.sh"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/firewall.sh"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/bootstrap.sh"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/verify_install.sh"
# shellcheck source=/dev/null
source "$INSTALLER_DIR/lib/rollback.sh"

main() {
    if [[ $# -ne 0 ]]; then
        printf 'Ошибка: аргументы командной строки пока не поддерживаются.\n' >&2
        return 2
    fi
    runtime_init
    if [[ -z ${BEARNET_RELEASE_VERSION:-} ]]; then
        log_info "Основа установщика BearNet готова; production установка требует явный BEARNET_RELEASE_VERSION."
        return 0
    fi
    preflight_root
    maintenance_lock
    if [[ $MAINTENANCE_PENDING != - ]]; then
        log_error "Pending release recovery. Run bearnetctl before reinstalling."
        return 1
    fi
    if [[ -f $BEARNET_INSTALL_ROOT/VERSION &&
        $(<"$BEARNET_INSTALL_ROOT/VERSION") != "$BEARNET_RELEASE_VERSION" ]]; then
        log_error "Use bearnetctl update --version to replace the installed release."
        return 1
    fi
    detect_platform
    install_packages
    preflight_resources
    preflight_network
    if [[ ! -f $BEARNET_CONFIG_ROOT/control.toml ]]; then
        collect_configuration
    fi

    local download_directory="$BEARNET_STATE_ROOT/release"
    mkdir -p -- "$download_directory"
    download_verified_release "$BEARNET_RELEASE_VERSION" "$download_directory"
    local archive="$download_directory/bearnet-linux-$BEARNET_ARCH.tar.gz"
    install_production "$archive" "$BEARNET_RELEASE_VERSION"
    state_set release.base-url "$BEARNET_RELEASE_BASE_URL"
    if [[ -f $BEARNET_CONFIG_ROOT/bearnet-self-signed.pem ]] &&
        grep -q '^certificate_sha256 = "[0-9a-f]\{64\}"$' "$BEARNET_CONFIG_ROOT/control.toml"; then
        local certificate_digest
        certificate_digest=$(openssl x509 -in "$BEARNET_CONFIG_ROOT/bearnet-self-signed.pem" -outform DER |
            sha256sum)
        log_info "BEARNET_CERTIFICATE_SHA256=${certificate_digest%% *}"
    fi
    log_info "BearNet production services установлены и проверены; bootstrap-секрет находится только в $BEARNET_BOOTSTRAP_PATH."
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
