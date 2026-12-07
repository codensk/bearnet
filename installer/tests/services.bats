#!/usr/bin/env bats

load test_helper

setup() {
    export INSTALLER_LIB_DIR="$BATS_TEST_DIRNAME/../lib"
    export INSTALLER_ENTRYPOINT="$BATS_TEST_DIRNAME/../install.sh"
    export BEARNET_STATE_ROOT="$BATS_TEST_TMPDIR/state"
    export BEARNET_CONFIG_ROOT="$BATS_TEST_TMPDIR/config"
    export BEARNET_LOG_ROOT="$BATS_TEST_TMPDIR/log"
    export TEST_SCRIPT="$BATS_TEST_TMPDIR/script.sh"
    export SECRET_INPUT="$BATS_TEST_TMPDIR/secret-input"
    export PTY_OUTPUT="$BATS_TEST_TMPDIR/pty-output"
    export TERMINAL_OUTPUT_INDEX=0
    umask 077
    export BEARNET_CTL_PATH="$BATS_TEST_TMPDIR/sbin/bearnetctl"
    export BEARNET_INSTALL_ROOT="$BATS_TEST_TMPDIR/opt-bearnet"
    export BEARNET_SYSTEMD_ROOT="$BATS_TEST_TMPDIR/systemd"
    export BEARNET_SYSCTL_ROOT="$BATS_TEST_TMPDIR/sysctl.d"
    export BEARNET_LOGROTATE_ROOT="$BATS_TEST_TMPDIR/logrotate.d"
    export BEARNET_CADDY_DROPIN_ROOT="$BATS_TEST_TMPDIR/caddy.service.d"
    export BEARNET_CONTROL_GROUP=root
    export BEARNET_RUNTIME_PATH="$BATS_TEST_TMPDIR/runtime.json"
}

make_services_script() {
    make_script <<'SCRIPT'
source "$INSTALLER_LIB_DIR/services.sh"
SCRIPT
    cat >>"$TEST_SCRIPT"
}

@test "service installation emits hardened units and a narrowly fixed maintenance client" {
    make_services_script <<'SCRIPT'
install_service_definitions
mkdir -p "$BEARNET_INSTALL_ROOT/bin"
printf 'fixture\n' >"$BEARNET_INSTALL_ROOT/bin/bearnet-helper"
chmod 755 "$BEARNET_INSTALL_ROOT/bin/bearnet-helper"
install_maintenance_client
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    local unit
    for unit in bearnet-server bearnet-gateway bearnet-control bearnet-helper; do
        [ -f "$BEARNET_SYSTEMD_ROOT/$unit.service" ]
        if command -v systemd-analyze >/dev/null 2>&1; then
            systemd-analyze verify "$BEARNET_SYSTEMD_ROOT/$unit.service"
        fi
    done
    [ -f "$BEARNET_SYSTEMD_ROOT/bearnet-recovery.service" ]
    [ -L "$BEARNET_CTL_PATH" ]
    assert_mode 700 "$BEARNET_INSTALL_ROOT/installer/bearnetctl.sh"
    [ -f "$BEARNET_SYSCTL_ROOT/bearnet.conf" ]
    [ -f "$BEARNET_LOGROTATE_ROOT/bearnet" ]
    [ -f "$BEARNET_CADDY_DROPIN_ROOT/bearnet.conf" ]
    assert_mode 710 "$BEARNET_INSTALL_ROOT/libexec"
    assert_mode 4750 "$BEARNET_INSTALL_ROOT/libexec/bearnet-maintenance-client"
    assert_mode 700 "$BEARNET_INSTALL_ROOT/libexec/bearnet-update"
    assert_mode 700 "$BEARNET_INSTALL_ROOT/libexec/bearnet-rollback"
    assert_file_contains "$BEARNET_SYSTEMD_ROOT/bearnet-server.service" \
        'ExecStartPre=+/usr/sbin/nft -f /etc/nftables.d/bearnet.nft'
    bash -n "$BEARNET_INSTALL_ROOT/libexec/bearnet-update"
    bash -n "$BEARNET_INSTALL_ROOT/libexec/bearnet-rollback"
}

@test "root tests contain no production-path writes or recursive deletion" {
    python3 - "$BATS_TEST_DIRNAME/../../crates/control/tests/settings_maintenance.rs" <<'PY'
import sys
source = open(sys.argv[1], encoding="utf-8").read()
assert "/opt/bearnet" not in source
assert "remove_dir_all(\"/" not in source
PY
}

@test "Control can back up the dependent server config without Caddy private material" {
    make_services_script <<'SCRIPT'
install_service_definitions
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    python3 - "$BEARNET_SYSTEMD_ROOT/bearnet-control.service" <<'PY'
import configparser
import sys
unit = configparser.ConfigParser()
unit.read(sys.argv[1])
groups = unit["Service"]["SupplementaryGroups"].split()
assert "bearnet-server" in groups
assert "caddy" not in groups
PY
}

@test "dependent listener activation waits for Control readiness notification" {
    make_services_script <<'SCRIPT'
install_service_definitions
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    python3 - "$BEARNET_SYSTEMD_ROOT" <<'PY'
import configparser
import pathlib
import sys
root = pathlib.Path(sys.argv[1])
control = configparser.ConfigParser(strict=False)
control.read(root / "bearnet-control.service")
assert control["Service"]["Type"] == "notify"
for name in ("bearnet-server", "bearnet-gateway"):
    unit = configparser.ConfigParser(strict=False)
    unit.read(root / f"{name}.service")
    assert "bearnet-control.service" in unit["Unit"]["After"].split()
PY
}

@test "server configures IPv4 when IPv6 is disabled on the TUN interface" {
    local unit="$BATS_TEST_DIRNAME/../../deploy/systemd/bearnet-server.service"
    local ipv6_flag="$BATS_TEST_TMPDIR/disable_ipv6"
    local configure_tun
    configure_tun=$(python3 - "$unit" "$ipv6_flag" <<'PY'
import shlex
import sys
from pathlib import Path

unit = Path(sys.argv[1]).read_text().replace("\\\n", " ")
line = next(line for line in unit.splitlines() if line.startswith("ExecStartPost="))
command = shlex.split(line.split("=", 1)[1])[-1]
print(command.replace("$$", "$").replace(
    "/proc/sys/net/ipv6/conf/bearnet0/disable_ipv6", sys.argv[2]))
PY
    )
    export IP_LOG="$BATS_TEST_TMPDIR/ip.log"
    export PATH="$BATS_TEST_TMPDIR:$PATH"
    cat >"$BATS_TEST_TMPDIR/ip" <<'SCRIPT'
#!/bin/sh
printf '%s\n' "$*" >>"$IP_LOG"
SCRIPT
    chmod +x "$BATS_TEST_TMPDIR/ip"

    echo 1 >"$ipv6_flag"
    run /bin/sh -ec "$configure_tun"
    [ "$status" -eq 0 ]
    assert_file_contains "$IP_LOG" 'route replace 10.10.0.0/16 dev bearnet0'
    ! grep -q '^\-6 ' "$IP_LOG"

    echo 0 >"$ipv6_flag"
    run /bin/sh -ec "$configure_tun"
    [ "$status" -eq 0 ]
    assert_file_contains "$IP_LOG" '-6 addr replace fd00:10::1/64 dev bearnet0 nodad'
    assert_file_contains "$IP_LOG" '-6 route replace fd00:10::/64 dev bearnet0'
}

@test "service activation uses fixed units and never disables the existing firewall" {
    make_services_script <<'SCRIPT'
verify_install_https() { :; }
activate_bearnet_services
activate_bearnet_services
SCRIPT
    export BEARNET_SYSTEMCTL_BIN="$BATS_TEST_TMPDIR/systemctl"
    cat >"$BEARNET_SYSTEMCTL_BIN" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$SYSTEMCTL_LOG"
EOF
    chmod 755 "$BEARNET_SYSTEMCTL_BIN"
    export SYSTEMCTL_LOG="$BATS_TEST_TMPDIR/systemctl.log"
    run_script
    [ "$status" -eq 0 ]
    [ "$(wc -l < "$SYSTEMCTL_LOG")" -eq 8 ]
    [ "$(grep -c '^enable bearnet-helper.service bearnet-control.service bearnet-server.service bearnet-gateway.service caddy.service$' "$SYSTEMCTL_LOG")" -eq 2 ]
    [ "$(grep -c '^restart caddy.service$' "$SYSTEMCTL_LOG")" -eq 2 ]
    [ "$(grep -c '^restart bearnet-helper.service bearnet-control.service bearnet-server.service bearnet-gateway.service$' "$SYSTEMCTL_LOG")" -eq 2 ]
    ! grep -Eq 'disable|mask|nftables|firewalld|ufw' "$SYSTEMCTL_LOG"
}

@test "service activation restarts an already active Caddy to load the installed dropin" {
    make_services_script <<'SCRIPT'
verify_install_https() { :; }
activate_bearnet_services
SCRIPT
    export BEARNET_SYSTEMCTL_BIN="$BATS_TEST_TMPDIR/systemctl"
    export SYSTEMCTL_LOG="$BATS_TEST_TMPDIR/systemctl.log"
    export SYSTEMCTL_RELOADED="$BATS_TEST_TMPDIR/reloaded"
    export CADDY_CONFIG_GENERATION="$BATS_TEST_TMPDIR/caddy-config-generation"
    printf 'old-config\n' >"$CADDY_CONFIG_GENERATION"
    cat >"$BEARNET_SYSTEMCTL_BIN" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$SYSTEMCTL_LOG"
case "${1-}" in
    daemon-reload)
        touch "$SYSTEMCTL_RELOADED"
        ;;
    restart)
        if [[ $* == 'restart caddy.service' ]]; then
            [[ -e $SYSTEMCTL_RELOADED ]] || exit 3
            printf 'new-config\n' >"$CADDY_CONFIG_GENERATION"
        fi
        ;;
esac
EOF
    chmod 755 "$BEARNET_SYSTEMCTL_BIN"
    run_script
    [ "$status" -eq 0 ]
    [ "$(<"$CADDY_CONFIG_GENERATION")" = new-config ]
}

@test "failed TLS verification keeps the Control database uninitialized on first install" {
    make_services_script <<'SCRIPT'
verify_install_https() { return 1; }
activate_bearnet_services
SCRIPT
    export BEARNET_SYSTEMCTL_BIN="$BATS_TEST_TMPDIR/systemctl"
    export SYSTEMCTL_LOG="$BATS_TEST_TMPDIR/systemctl.log"
    cat >"$BEARNET_SYSTEMCTL_BIN" <<'EOF_SYSTEMCTL'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$SYSTEMCTL_LOG"
EOF_SYSTEMCTL
    chmod 755 "$BEARNET_SYSTEMCTL_BIN"
    run_script
    [ "$status" -ne 0 ]
    grep -Fxq 'restart caddy.service' "$SYSTEMCTL_LOG"
    ! grep -Eq '^restart .*bearnet-control.service' "$SYSTEMCTL_LOG"
}

make_release_archive() {
    local archive=$1
    local omit=${2:-}
    python3 - "$archive" "$omit" <<'PY'
import os
import sys
import tarfile

archive, omit = sys.argv[1:]
with tarfile.open(archive, "w:gz") as bundle:
    for name in ("server", "control", "gateway", "helper"):
        if name == omit:
            continue
        data = f"release-{name}\n".encode()
        member = tarfile.TarInfo(f"bearnet/bearnet-{name}")
        member.size = len(data)
        member.mode = 0o755
        bundle.addfile(member, __import__("io").BytesIO(data))
PY
}

@test "release executables are traversable and the helper runtime directory is managed by systemd" {
    make_services_script <<'SCRIPT'
install_release_binaries "$BATS_TEST_TMPDIR/release.tar.gz" 0.2.0
install_service_definitions
SCRIPT
    make_release_archive "$BATS_TEST_TMPDIR/release.tar.gz"
    run_script
    [ "$status" -eq 0 ]
    assert_mode 755 "$BEARNET_INSTALL_ROOT"
    assert_mode 755 "$BEARNET_INSTALL_ROOT/bin"
    python3 - "$BEARNET_SYSTEMD_ROOT/bearnet-helper.service" <<'PY'
import configparser
import sys
unit = configparser.ConfigParser()
unit.read(sys.argv[1])
assert unit["Service"]["RuntimeDirectory"] == "bearnet"
assert unit["Service"]["RuntimeDirectoryMode"] == "0755"
PY
}

@test "incomplete release cannot replace the previous working binary set" {
    make_services_script <<'SCRIPT'
install_release_binaries "$BATS_TEST_TMPDIR/first.tar.gz" 0.1.0
install_release_binaries "$BATS_TEST_TMPDIR/incomplete.tar.gz" 0.2.0
SCRIPT
    make_release_archive "$BATS_TEST_TMPDIR/first.tar.gz"
    make_release_archive "$BATS_TEST_TMPDIR/incomplete.tar.gz" gateway
    run bash -c 'source "$INSTALLER_LIB_DIR/common.sh"; source "$INSTALLER_LIB_DIR/log.sh"; source "$INSTALLER_LIB_DIR/redact.sh"; source "$INSTALLER_LIB_DIR/services.sh"; install_release_binaries "$1" 0.1.0' _ "$BATS_TEST_TMPDIR/first.tar.gz"
    if [[ $status -ne 0 ]]; then
        printf 'release fixture failed: %s\n' "$output" >&2
    fi
    [ "$status" -eq 0 ]
    sha256sum "$BEARNET_INSTALL_ROOT/bin"/* >"$BATS_TEST_TMPDIR/before.sha256"
    run bash -c 'source "$INSTALLER_LIB_DIR/common.sh"; source "$INSTALLER_LIB_DIR/log.sh"; source "$INSTALLER_LIB_DIR/redact.sh"; source "$INSTALLER_LIB_DIR/services.sh"; install_release_binaries "$1" 0.2.0' _ "$BATS_TEST_TMPDIR/incomplete.tar.gz"
    [ "$status" -ne 0 ]
    run sha256sum --check "$BATS_TEST_TMPDIR/before.sha256"
    [ "$status" -eq 0 ]
    [ "$(<"$BEARNET_INSTALL_ROOT/VERSION")" = 0.1.0 ]
}

@test "static Control preparation is private and preserves identity across rerun" {
    make_services_script <<'SCRIPT'
state_set answers.udp_port 51820
state_set answers.https_port 443
state_set answers.admin_port 9443
state_set answers.ipv4 192.0.2.20
state_set answers.ipv6 ''
state_set answers.domain ''
state_set answers.decoy_url https://decoy.example/
prepare_static_control_config
prepare_static_control_config
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [ -f "$BEARNET_CONFIG_ROOT/control.toml" ]
    assert_mode 640 "$BEARNET_CONFIG_ROOT/control.toml"
    assert_mode 640 "$BATS_TEST_TMPDIR/runtime.json"
    python3 - "$BEARNET_CONFIG_ROOT/control.toml" "$BATS_TEST_TMPDIR/identity-one" <<'PY'
import hashlib
import sys
import tomllib
with open(sys.argv[1], "rb") as stream:
    config = tomllib.load(stream)
assert config["database_path"] == "/var/lib/bearnet/control/control.db"
assert config["runtime_path"] == "/var/lib/bearnet-runtime/runtime.json"
assert config["maintenance_socket"] == "/run/bearnet/helper.sock"
assert config["server_config_path"] == "/etc/bearnet/server.toml"
assert config["gateway_config_path"] == "/etc/bearnet/gateway.toml"
assert config["caddy_config_path"] == "/etc/bearnet/Caddyfile"
assert config["settings"]["mtu"] == 1420
with open(sys.argv[2], "w") as output:
    output.write(hashlib.sha256((config["service_token"] + config["server_identity_private_key"]).encode()).hexdigest())
PY
    make_services_script <<'SCRIPT'
prepare_static_control_config
SCRIPT
    run_script
    python3 - "$BEARNET_CONFIG_ROOT/control.toml" "$BATS_TEST_TMPDIR/identity-one" <<'PY'
import hashlib
import sys
import tomllib
with open(sys.argv[1], "rb") as stream:
    config = tomllib.load(stream)
actual = hashlib.sha256((config["service_token"] + config["server_identity_private_key"]).encode()).hexdigest()
with open(sys.argv[2]) as stream:
    assert actual == stream.read()
PY
}

@test "workers keep the runtime directory read-only and see atomically rotated snapshots" {
    local unit
    for unit in bearnet-server bearnet-gateway; do
        local path="$BATS_TEST_DIRNAME/../../deploy/systemd/$unit.service"
        grep -Fxq 'ReadOnlyPaths=/var/lib/bearnet-runtime' "$path"
        ! grep -Fxq 'ReadOnlyPaths=/var/lib/bearnet-runtime/runtime.json' "$path"
        grep -Fxq 'ProtectSystem=strict' "$path"
    done
}
