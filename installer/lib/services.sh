#!/usr/bin/env bash

BEARNET_SERVICES_LIB_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
BEARNET_SERVICES_PROJECT_ROOT=$(cd -- "$BEARNET_SERVICES_LIB_DIR/../.." && pwd -P)
: "${BEARNET_INSTALL_ROOT:=/opt/bearnet}"
: "${BEARNET_CTL_PATH:=/usr/local/sbin/bearnetctl}"
: "${BEARNET_SYSTEMD_ROOT:=/etc/systemd/system}"
: "${BEARNET_SYSCTL_ROOT:=/etc/sysctl.d}"
: "${BEARNET_LOGROTATE_ROOT:=/etc/logrotate.d}"
: "${BEARNET_CADDY_DROPIN_ROOT:=/etc/systemd/system/caddy.service.d}"
: "${BEARNET_SYSTEMCTL_BIN:=systemctl}"
: "${BEARNET_CONTROL_GROUP:=bearnet-control}"
: "${BEARNET_NFTABLES_PATH:=/etc/nftables.d/bearnet.nft}"
: "${BEARNET_FIREWALL_SYSCTL_PATH:=/etc/sysctl.d/bearnet.conf}"

create_service_users() {
    local group user
    for group in bearnet-config bearnet-runtime bearnet-server bearnet-gateway bearnet-control; do
        if ! getent group "$group" >/dev/null; then
            groupadd --system "$group"
        fi
    done
    for user in bearnet-server bearnet-gateway bearnet-control; do
        if ! id -u "$user" >/dev/null 2>&1; then
            useradd --system --gid "$user" --home-dir /nonexistent --shell /usr/sbin/nologin "$user"
        fi
    done
    if ! id -u caddy >/dev/null 2>&1; then
        log_error "Ошибка: подписанный пакет Caddy не создал служебного пользователя caddy."
        return 22
    fi

    mkdir -p -- /etc/bearnet /var/lib/bearnet/control /var/lib/bearnet-runtime \
        /var/lib/caddy /var/log/bearnet "$BEARNET_INSTALL_ROOT/bin"
    chown root:root "$BEARNET_INSTALL_ROOT" "$BEARNET_INSTALL_ROOT/bin"
    chmod 755 "$BEARNET_INSTALL_ROOT" "$BEARNET_INSTALL_ROOT/bin"
    chown root:bearnet-config /etc/bearnet
    chmod 750 /etc/bearnet
    chown root:root /var/lib/bearnet
    chmod 755 /var/lib/bearnet
    chown bearnet-control:bearnet-control /var/lib/bearnet/control
    chmod 750 /var/lib/bearnet/control
    chown bearnet-control:bearnet-runtime /var/lib/bearnet-runtime
    chmod 750 /var/lib/bearnet-runtime
    chown caddy:caddy /var/lib/caddy
    chmod 750 /var/lib/caddy
    chown root:root /var/log/bearnet
    chmod 700 /var/log/bearnet
}

install_service_definitions() {
    local unit
    mkdir -p -- "$BEARNET_SYSTEMD_ROOT" "$BEARNET_SYSCTL_ROOT" "$BEARNET_LOGROTATE_ROOT" \
        "$BEARNET_CADDY_DROPIN_ROOT" "$BEARNET_INSTALL_ROOT/libexec" \
        "$BEARNET_INSTALL_ROOT/installer/lib" "$BEARNET_INSTALL_ROOT/scripts" \
        "$BEARNET_INSTALL_ROOT/deploy/maintenance"
    for unit in bearnet-server bearnet-gateway bearnet-control bearnet-helper bearnet-recovery; do
        install -m 644 "$BEARNET_SERVICES_PROJECT_ROOT/deploy/systemd/$unit.service" \
            "$BEARNET_SYSTEMD_ROOT/$unit.service"
    done
    install -m 644 "$BEARNET_SERVICES_PROJECT_ROOT/deploy/sysctl.d/bearnet.conf" \
        "$BEARNET_SYSCTL_ROOT/bearnet.conf"
    install -m 644 "$BEARNET_SERVICES_PROJECT_ROOT/deploy/logrotate.d/bearnet" \
        "$BEARNET_LOGROTATE_ROOT/bearnet"
    install -m 644 "$BEARNET_SERVICES_PROJECT_ROOT/deploy/caddy/bearnet.service.conf" \
        "$BEARNET_CADDY_DROPIN_ROOT/bearnet.conf"
    install -m 644 "$BEARNET_SERVICES_LIB_DIR"/*.sh "$BEARNET_INSTALL_ROOT/installer/lib/"
    install -m 700 "$BEARNET_SERVICES_LIB_DIR/../bearnetctl.sh" \
        "$BEARNET_INSTALL_ROOT/installer/bearnetctl.sh"
    if [[ -d $BEARNET_SERVICES_LIB_DIR/../keys ]]; then
        cp -a -- "$BEARNET_SERVICES_LIB_DIR/../keys" "$BEARNET_INSTALL_ROOT/installer/"
    fi
    mkdir -p -- "${BEARNET_CTL_PATH%/*}"
    ln -sfnT -- "$BEARNET_INSTALL_ROOT/installer/bearnetctl.sh" "$BEARNET_CTL_PATH"
    install -m 700 "$BEARNET_SERVICES_PROJECT_ROOT/scripts/render-caddyfile.sh" \
        "$BEARNET_INSTALL_ROOT/scripts/render-caddyfile.sh"
    local artifact
    for artifact in bearnet-update bearnet-rollback bearnet-caddy-apply; do
        install -m 700 "$BEARNET_SERVICES_PROJECT_ROOT/deploy/maintenance/$artifact" \
            "$BEARNET_INSTALL_ROOT/libexec/$artifact"
    done
    mkdir -p -- "$BEARNET_INSTALL_ROOT/deploy/caddy"
    install -m 644 "$BEARNET_SERVICES_PROJECT_ROOT/deploy/Caddyfile.template" \
        "$BEARNET_INSTALL_ROOT/deploy/Caddyfile.template"
    install -m 644 "$BEARNET_SERVICES_PROJECT_ROOT"/deploy/caddy/*.snippet \
        "$BEARNET_INSTALL_ROOT/deploy/caddy/"
}

install_maintenance_client() {
    local client_directory="$BEARNET_INSTALL_ROOT/libexec"
    [[ ! -L $client_directory ]] || return 1
    install -d -o root -g "$BEARNET_CONTROL_GROUP" -m 0710 -- "$client_directory" || return 1
    install -o root -g "$BEARNET_CONTROL_GROUP" -m 4750 \
        "$BEARNET_INSTALL_ROOT/bin/bearnet-helper" \
        "$client_directory/bearnet-maintenance-client"
}

activate_bearnet_services() {
    "$BEARNET_SYSTEMCTL_BIN" daemon-reload
    "$BEARNET_SYSTEMCTL_BIN" enable \
        bearnet-helper.service bearnet-control.service bearnet-server.service \
        bearnet-gateway.service caddy.service
    "$BEARNET_SYSTEMCTL_BIN" restart caddy.service || return 1
    # Verify the TLS entry point before Control initializes persistent settings.
    verify_install_https || return 1
    "$BEARNET_SYSTEMCTL_BIN" restart \
        bearnet-helper.service bearnet-control.service bearnet-server.service \
        bearnet-gateway.service
}


extract_release_binaries() {
    local archive=$1 staging=$2
    if ! python3 - "$archive" "$staging" </dev/null >/dev/null 2>&1 <<'PY'
import os
import sys
import tarfile

archive, staging = sys.argv[1:]
expected = {f"bearnet/bearnet-{name}" for name in ("server", "control", "gateway", "helper")}
try:
    with tarfile.open(archive, "r:gz") as bundle:
        members = bundle.getmembers()
        if len(members) != 4 or {member.name for member in members} != expected:
            raise ValueError("release members")
        total = 0
        for member in members:
            if not member.isfile() or member.mode & 0o111 == 0:
                raise ValueError("release member type")
            total += member.size
            if member.size > 512 * 1024 * 1024 or total > 1024 * 1024 * 1024:
                raise ValueError("release size")
            name = member.name.rsplit("/", 1)[1]
            source = bundle.extractfile(member)
            if source is None:
                raise ValueError("release member data")
            descriptor = os.open(
                os.path.join(staging, name),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o755,
            )
            with os.fdopen(descriptor, "wb") as output:
                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    output.write(chunk)
            os.chmod(os.path.join(staging, name), 0o755)
except (OSError, tarfile.TarError, ValueError):
    raise SystemExit(1)
PY
    then
        log_error "Ошибка: release archive не содержит ровно четыре допустимых binary; прежний набор сохранён."
        return 1
    fi
}

install_release_binaries() (
    if [[ $# -ne 2 || $BEARNET_INSTALL_ROOT != /* || $BEARNET_INSTALL_ROOT == / ]]; then
        return 2
    fi
    local archive=$1
    local version=$2
    local semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
    if [[ ! $version =~ $semver || ! -f $archive || -L $archive ]]; then
        return 1
    fi
    mkdir -p -- "$BEARNET_INSTALL_ROOT"
    chown root:root "$BEARNET_INSTALL_ROOT"
    chmod 755 "$BEARNET_INSTALL_ROOT"
    local staging
    staging=$(mktemp -d "$BEARNET_INSTALL_ROOT/.bin.XXXXXXXX") || return 1
    chown root:root "$staging"
    chmod 755 "$staging"
    trap 'rm -rf -- "$staging"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    extract_release_binaries "$archive" "$staging" || return 1

    local previous="$BEARNET_INSTALL_ROOT/.bin.previous.$$"
    local had_binaries=0
    local had_version=0
    local had_client=0
    if [[ -e $BEARNET_INSTALL_ROOT/bin ]]; then
        if [[ ! -d $BEARNET_INSTALL_ROOT/bin || -L $BEARNET_INSTALL_ROOT/bin || -e $previous ]]; then
            return 1
        fi
        had_binaries=1
    fi
    if [[ -f $BEARNET_INSTALL_ROOT/VERSION && ! -L $BEARNET_INSTALL_ROOT/VERSION ]]; then
        cp -- "$BEARNET_INSTALL_ROOT/VERSION" "$staging-version"
        had_version=1
    fi
    if [[ -f $BEARNET_INSTALL_ROOT/libexec/bearnet-maintenance-client &&
        ! -L $BEARNET_INSTALL_ROOT/libexec/bearnet-maintenance-client ]]; then
        cp -a -- "$BEARNET_INSTALL_ROOT/libexec/bearnet-maintenance-client" "$staging-client"
        had_client=1
    fi
    printf '%s\n' "$version" >"$staging.version-new"
    chmod 600 "$staging.version-new"

    release_rollback() {
        if [[ -e $BEARNET_INSTALL_ROOT/bin ]]; then
            rm -rf -- "${BEARNET_INSTALL_ROOT:?}/bin"
        fi
        if [[ $had_binaries -eq 1 ]]; then
            mv -- "$previous" "$BEARNET_INSTALL_ROOT/bin" 2>/dev/null || true
        fi
        if [[ $had_version -eq 1 ]]; then
            cp -- "$staging-version" "$BEARNET_INSTALL_ROOT/VERSION" 2>/dev/null || true
        else
            rm -f -- "$BEARNET_INSTALL_ROOT/VERSION"
        fi
        if [[ $had_client -eq 1 ]]; then
            cp -a -- "$staging-client" "$BEARNET_INSTALL_ROOT/libexec/bearnet-maintenance-client" 2>/dev/null || true
        else
            rm -f -- "$BEARNET_INSTALL_ROOT/libexec/bearnet-maintenance-client"
        fi
    }

    if [[ $had_binaries -eq 1 ]] && ! mv -- "$BEARNET_INSTALL_ROOT/bin" "$previous"; then
        return 1
    fi
    if ! mv -- "$staging" "$BEARNET_INSTALL_ROOT/bin"; then
        release_rollback
        return 1
    fi
    if ! mv -f -- "$staging.version-new" "$BEARNET_INSTALL_ROOT/VERSION"; then
        release_rollback
        return 1
    fi
    if ! install_maintenance_client; then
        release_rollback
        return 1
    fi
    if [[ $had_binaries -eq 1 ]]; then
        rm -rf -- "$previous"
    fi
)

# shellcheck disable=SC2120
prepare_static_control_config() (
    if [[ $# -ne 0 ]]; then
        return 2
    fi
    : "${BEARNET_RUNTIME_PATH:=/var/lib/bearnet-runtime/runtime.json}"
    if [[ -e $BEARNET_CONFIG_ROOT/control.toml ]]; then
        if [[ ! -f $BEARNET_CONFIG_ROOT/control.toml || -L $BEARNET_CONFIG_ROOT/control.toml ]]; then
            return 1
        fi
        chmod 640 "$BEARNET_CONFIG_ROOT/control.toml"
        return 0
    fi
    local udp_port https_port admin_port ipv4 ipv6 domain decoy_url
    udp_port=$(state_get answers.udp_port)
    https_port=$(state_get answers.https_port)
    admin_port=$(state_get answers.admin_port)
    ipv4=$(state_get answers.ipv4)
    ipv6=$(state_get answers.ipv6)
    domain=$(state_get answers.domain)
    decoy_url=$(state_get answers.decoy_url)
    local port
    for port in "$udp_port" "$https_port" "$admin_port"; do
        if [[ ! $port =~ ^[0-9]+$ ]] || ((10#$port < 1 || 10#$port > 65535)); then
            return 1
        fi
    done
    if [[ -z $ipv4 && -z $ipv6 ]]; then
        return 1
    fi
    if [[ $domain == *'"'* || $domain == *$'\r'* || $domain == *$'\n'* ||
        $decoy_url == *'"'* || $decoy_url == *$'\r'* || $decoy_url == *$'\n'* ]]; then
        return 1
    fi

    local private_der
    private_der=$(mktemp "$BEARNET_STATE_ROOT/server-identity.XXXXXXXX") || return 1
    register_cleanup_file "$private_der"
    if ! openssl genpkey -algorithm X25519 -outform DER -out "$private_der" >/dev/null 2>&1; then
        return 1
    fi
    local identity service_token websocket_path
    identity=$(tail -c 32 "$private_der" | od -An -tx1 -v | tr -d ' \n')
    service_token=$(openssl rand -hex 32)
    websocket_path="/relay-$(</proc/sys/kernel/random/uuid)"
    if [[ ${#identity} -ne 64 || ${#service_token} -ne 64 ]]; then
        return 1
    fi
    rm -f -- "$private_der"

    local public_host public_url_host direct_listen public_udp_endpoint
    if [[ -n $ipv4 ]]; then
        public_host=$ipv4
        public_url_host=$ipv4
        public_udp_endpoint="$ipv4:$udp_port"
    else
        public_host=$ipv6
        public_url_host="[$ipv6]"
        public_udp_endpoint="[$ipv6]:$udp_port"
    fi
    if [[ -n $ipv6 ]]; then
        direct_listen="[::]:$udp_port"
    else
        direct_listen="0.0.0.0:$udp_port"
    fi
    if [[ -z $domain ]]; then
        domain=$public_host
    else
        domain=${domain,,}
        public_url_host=$domain
    fi
    local panel_url="https://$public_url_host:$admin_port"
    local vpn_url="https://$public_url_host:$https_port"
    mkdir -p -- "$BEARNET_CONFIG_ROOT" "$(dirname -- "$BEARNET_RUNTIME_PATH")"

    if [[ ! -e $BEARNET_RUNTIME_PATH ]]; then
        local runtime_temporary
        runtime_temporary=$(mktemp "$(dirname -- "$BEARNET_RUNTIME_PATH")/.runtime.XXXXXXXX") || return 1
        printf '{"revision":0,"profiles":[]}\n' >"$runtime_temporary"
        chmod 640 "$runtime_temporary"
        chown bearnet-control:bearnet-runtime "$runtime_temporary"
        mv -f -- "$runtime_temporary" "$BEARNET_RUNTIME_PATH"
    fi

    BEARNET_PREPARE_IDENTITY="$identity" \
    BEARNET_PREPARE_TOKEN="$service_token" \
    BEARNET_PREPARE_WEBSOCKET="$websocket_path" \
    BEARNET_PREPARE_DOMAIN="$domain" \
    BEARNET_PREPARE_PANEL="$panel_url" \
    BEARNET_PREPARE_VPN="$vpn_url" \
    BEARNET_PREPARE_DECOY="$decoy_url" \
    BEARNET_PREPARE_PUBLIC_UDP="$public_udp_endpoint" \
    BEARNET_PREPARE_DIRECT="$direct_listen" \
    BEARNET_PREPARE_ADMIN="$admin_port" \
    BEARNET_PREPARE_IPV4="$ipv4" \
    BEARNET_PREPARE_IPV6="$ipv6" \
        python3 - "$BEARNET_CONFIG_ROOT/control.toml" </dev/null >/dev/null 2>&1 <<'PY'
import json
import os
import sys

path = sys.argv[1]
directory = os.path.dirname(path)
temporary = os.path.join(directory, ".control.toml.prepare")
def q(value):
    return json.dumps(value, ensure_ascii=True)
def line(key, value):
    return f"{key} = {q(value)}"
public = [value for value in (os.environ["BEARNET_PREPARE_IPV4"], os.environ["BEARNET_PREPARE_IPV6"]) if value]
lines = [
    "version = 1",
    line("database_path", "/var/lib/bearnet/control/control.db"),
    line("runtime_path", "/var/lib/bearnet-runtime/runtime.json"),
    line("service_token", os.environ["BEARNET_PREPARE_TOKEN"]),
    line("server_identity_private_key", os.environ["BEARNET_PREPARE_IDENTITY"]),
    line("maintenance_socket", "/run/bearnet/helper.sock"),
    line("server_config_path", "/etc/bearnet/server.toml"),
    line("gateway_config_path", "/etc/bearnet/gateway.toml"),
    line("caddy_config_path", "/etc/bearnet/Caddyfile"),
    "public_addresses = [" + ", ".join(q(value) for value in public) + "]",
    "",
    "[settings]",
    f"admin_port = {int(os.environ['BEARNET_PREPARE_ADMIN'])}",
    line("domain", os.environ["BEARNET_PREPARE_DOMAIN"]),
    line("panel_url", os.environ["BEARNET_PREPARE_PANEL"]),
    line("vpn_url", os.environ["BEARNET_PREPARE_VPN"]),
    line("decoy_url", os.environ["BEARNET_PREPARE_DECOY"]),
    line("public_udp_endpoint", os.environ["BEARNET_PREPARE_PUBLIC_UDP"]),
    line("direct_udp_listen", os.environ["BEARNET_PREPARE_DIRECT"]),
    line("relay_listen", "127.0.0.1:51821"),
    line("gateway_listen", "127.0.0.1:18443"),
    line("gateway_upstream", "127.0.0.1:51821"),
    'dns_servers = ["1.1.1.1", "2606:4700:4700::1111"]',
    "mtu = 1420",
    "retention_days = 30",
    line("websocket_path", os.environ["BEARNET_PREPARE_WEBSOCKET"]),
]
descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as output:
    output.write("\n".join(lines) + "\n")
    output.flush()
    os.fsync(descriptor)
os.chmod(temporary, 0o640)
os.chown(temporary, 0, __import__("grp").getgrnam("bearnet-control").gr_gid)
os.replace(temporary, path)
directory_descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
try:
    os.fsync(directory_descriptor)
finally:
    os.close(directory_descriptor)
PY
    unset identity service_token
)


install_transaction_begin() {
    BEARNET_TXN=$(mktemp -d "$BEARNET_STATE_ROOT/install-transaction.XXXXXXXX") || return 1
    mkdir -p -- "$BEARNET_TXN/files" "$BEARNET_TXN/absent"
    BEARNET_TXN_KEYS=()
    BEARNET_TXN_PATHS=()
    local unit
    for unit in bearnet-server bearnet-gateway bearnet-control bearnet-helper bearnet-recovery; do
        install_transaction_track "unit-$unit" "$BEARNET_SYSTEMD_ROOT/$unit.service"
    done
    for unit in bearnet-server bearnet-gateway bearnet-control bearnet-helper caddy; do
        install_transaction_track "enabled-$unit" "$BEARNET_SYSTEMD_ROOT/multi-user.target.wants/$unit.service"
    done
    install_transaction_track binaries "$BEARNET_INSTALL_ROOT/bin"
    install_transaction_track version "$BEARNET_INSTALL_ROOT/VERSION"
    install_transaction_track libexec "$BEARNET_INSTALL_ROOT/libexec"
    install_transaction_track installer-assets "$BEARNET_INSTALL_ROOT/installer"
    install_transaction_track cli "$BEARNET_CTL_PATH"
    install_transaction_track renderer-assets "$BEARNET_INSTALL_ROOT/scripts"
    install_transaction_track deployment-assets "$BEARNET_INSTALL_ROOT/deploy"
    install_transaction_track sysctl "$BEARNET_SYSCTL_ROOT/bearnet.conf"
    install_transaction_track logrotate "$BEARNET_LOGROTATE_ROOT/bearnet"
    install_transaction_track caddy-dropin "$BEARNET_CADDY_DROPIN_ROOT/bearnet.conf"
    install_transaction_track config "$BEARNET_CONFIG_ROOT"
    install_transaction_track bootstrap "$BEARNET_BOOTSTRAP_PATH"
    install_transaction_track nft-file "$BEARNET_NFTABLES_PATH"
    install_transaction_track sysctl-file "$BEARNET_FIREWALL_SYSCTL_PATH"

    : >"$BEARNET_TXN/active-services"
    local service
    for service in bearnet-helper.service bearnet-control.service bearnet-server.service bearnet-gateway.service caddy.service bearnet-recovery.service; do
        if "$BEARNET_SYSTEMCTL_BIN" is-active --quiet "$service" >/dev/null 2>&1; then
            printf '%s\n' "$service" >>"$BEARNET_TXN/active-services"
        fi
    done
    if "$BEARNET_NFT_BIN" list table inet bearnet >"$BEARNET_TXN/previous-table.nft" 2>/dev/null; then
        touch "$BEARNET_TXN/had-table"
    fi
    local old_ipv4 old_ipv6
    old_ipv4=$("$BEARNET_SYSCTL_BIN" -n net.ipv4.ip_forward)
    old_ipv6=$("$BEARNET_SYSCTL_BIN" -n net.ipv6.conf.all.forwarding)
    if [[ ! $old_ipv4 =~ ^[01]$ || ! $old_ipv6 =~ ^[01]$ ]]; then
        return 1
    fi
    printf 'net.ipv4.ip_forward = %s\nnet.ipv6.conf.all.forwarding = %s\n' \
        "$old_ipv4" "$old_ipv6" >"$BEARNET_TXN/restore-sysctl.conf"
}

install_transaction_track() {
    local key=$1
    local path=$2
    if [[ $path != /* || $path == / ]]; then
        return 1
    fi
    BEARNET_TXN_KEYS+=("$key")
    BEARNET_TXN_PATHS+=("$path")
    if [[ -e $path || -L $path ]]; then
        cp -a -- "$path" "$BEARNET_TXN/files/$key"
    else
        touch "$BEARNET_TXN/absent/$key"
    fi
}

install_transaction_restore_files() {
    local index key path status=0
    for ((index = 0; index < ${#BEARNET_TXN_KEYS[@]}; index++)); do
        key=${BEARNET_TXN_KEYS[$index]}
        path=${BEARNET_TXN_PATHS[$index]}
        if ! rm -rf -- "$path"; then
            status=1
            continue
        fi
        if [[ ! -e $BEARNET_TXN/absent/$key ]]; then
            mkdir -p -- "$(dirname -- "$path")"
            if ! cp -a -- "$BEARNET_TXN/files/$key" "$path"; then
                status=1
            fi
        fi
    done
    return "$status"
}

install_transaction_rollback() {
    local status=0
    local service
    for service in bearnet-helper.service bearnet-control.service bearnet-server.service bearnet-gateway.service caddy.service bearnet-recovery.service; do
        if ! grep -F -q -x "$service" "$BEARNET_TXN/active-services" &&
            "$BEARNET_SYSTEMCTL_BIN" is-active --quiet "$service" >/dev/null 2>&1; then
            if ! "$BEARNET_SYSTEMCTL_BIN" stop "$service"; then
                status=1
            fi
        fi
    done
    if ! install_transaction_restore_files; then
        status=1
    fi
    if ! "$BEARNET_SYSTEMCTL_BIN" daemon-reload; then
        status=1
    fi
    local -a active=()
    while IFS= read -r service; do
        [[ -n $service ]] && active+=("$service")
    done <"$BEARNET_TXN/active-services"
    if ((${#active[@]} > 0)) && ! "$BEARNET_SYSTEMCTL_BIN" restart "${active[@]}"; then
        status=1
    fi
    # Restarting a previous server may also load its saved rules. Restore the live snapshot last.
    {
        printf '%s\n' 'add table inet bearnet' 'delete table inet bearnet'
        if [[ -f $BEARNET_TXN/had-table ]]; then
            cat -- "$BEARNET_TXN/previous-table.nft"
        fi
    } >"$BEARNET_TXN/restore-table.nft"
    if ! "$BEARNET_NFT_BIN" -f "$BEARNET_TXN/restore-table.nft" >/dev/null 2>&1; then
        status=1
    fi
    if ! "$BEARNET_SYSCTL_BIN" -p "$BEARNET_TXN/restore-sysctl.conf" >/dev/null 2>&1; then
        status=1
    fi
    return "$status"
}

install_transaction_commit() {
    if [[ -z ${BEARNET_TXN:-} || $BEARNET_TXN != "$BEARNET_STATE_ROOT"/install-transaction.* ]]; then
        return 1
    fi
    rm -rf -- "$BEARNET_TXN"
}

install_production_error() {
    local status=$1
    trap - ERR INT TERM
    if ! install_transaction_rollback; then
        log_error "Ошибка: rollback production install был неполным; узел требует ручной проверки."
    fi
    exit "$status"
}

install_production() (
    if [[ $# -ne 2 ]]; then
        return 2
    fi
    install_transaction_begin
    trap 'install_production_error "$?"' ERR
    trap 'install_production_error 130' INT
    trap 'install_production_error 143' TERM
    local archive=$1
    local version=$2
    create_service_users
    install_release_binaries "$archive" "$version"
    install_service_definitions
    # shellcheck disable=SC2119
    prepare_static_control_config
    "$BEARNET_INSTALL_ROOT/bin/bearnet-control" --render-install
    apply_firewall
    configure_verification
    activate_bearnet_services
    verify_install_services
    configure_bootstrap_endpoint
    bootstrap_admin
    verify_install_bootstrap
    install_transaction_commit
    trap - ERR INT TERM
)
