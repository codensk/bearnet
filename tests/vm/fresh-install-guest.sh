#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
STATE=/var/lib/bearnet-vm
PRIVATE=/root/bearnet-vm
CLIENT_NS=vm-client
INTERNET_NS=vm-internet
PIDS=()
ROOT_LINKS=()
CURRENT_STAGE=boot
DIAGNOSTICS_CAPTURED=0
ACTIVE_CLIENT_MODE=
ACTIVE_CLIENT_PID=
SCENARIO=${BEARNET_VM_SCENARIO:-fresh-install}
VM_PUBLIC_ADDRESS=8.8.8.8
VM_PUBLIC_IPV6=2606:4700:4700::1111
VM_FIXTURE_HOST=${BEARNET_VM_FIXTURE_HOST:-10.0.2.2}
VM_INSTALL_INPUT=/root/bearnet-install-input

stage_process_snapshot() {
    local stage=$1
    local line service state
    printf 'VM_HEALTH=stage:%s\n' "$stage"
    if timeout 3s ps -eo pid=,ppid=,stat=,etimes=,times=,pcpu=,comm=,wchan= --sort=-pcpu 2>/dev/null |
        head -n 20 |
        while IFS= read -r line; do printf 'VM_PROCESS=%s\n' "$line"; done; then
        :
    else
        timeout 3s ps -eo pid=,ppid=,stat=,etime=,time=,pcpu=,comm= 2>/dev/null |
            head -n 20 |
            while IFS= read -r line; do printf 'VM_PROCESS=%s\n' "$line"; done || true
    fi
    for service in bearnet-helper bearnet-control bearnet-server bearnet-gateway caddy; do
        state=$(timeout 2s systemctl is-active "$service.service" 2>/dev/null || true)
        printf 'VM_SERVICE=%s:%s\n' "$service" "${state:-unknown}"
    done
}

stage_process_monitor() {
    local stage=$1
    while :; do
        stage_process_snapshot "$stage"
        sleep "${VM_HEARTBEAT_INTERVAL:-15}"
    done
}

network_probe() {
    local label=$1
    local line
    shift
    if timeout 3s "$@" 2>/dev/null |
        while IFS= read -r line || [[ -n ${line:-} ]]; do printf '%s=%s\n' "$label" "$line"; done; then
        return 0
    fi
    printf '%s=UNAVAILABLE\n' "$label"
}

stage_baseline_counters() {
    network_probe VM_CLIENT_BASELINE ip netns exec "$CLIENT_NS" sh -c 'ip -s link show dev vm-tun; ip -s link show dev vmc-peer'
    network_probe VM_ROOT_BASELINE sh -c 'ip -s link show dev bearnet0; ip -s link show dev vmc-root; ip -s link show dev vmi-root'
}

stage_network_snapshot() {
    local stage=$1
    local alive=no
    local udp_bytes https_bytes
    if [[ -n $ACTIVE_CLIENT_PID ]] && kill -0 "$ACTIVE_CLIENT_PID" 2>/dev/null; then
        alive=yes
    fi
    udp_bytes=$(stat -c %s "$PRIVATE/client-udp-only.log" 2>/dev/null || printf 'missing')
    https_bytes=$(stat -c %s "$PRIVATE/client-https-only.log" 2>/dev/null || printf 'missing')
    printf 'VM_NETWORK=stage:%s\n' "$stage"
    printf 'VM_CLIENT_STATE=mode:%s alive:%s udp-log-bytes:%s https-log-bytes:%s\n' \
        "${ACTIVE_CLIENT_MODE:-none}" "$alive" "$udp_bytes" "$https_bytes"
    network_probe VM_CLIENT_COUNTERS ip netns exec "$CLIENT_NS" sh -c 'ip -s link show dev vm-tun; ip -s link show dev vmc-peer'
    network_probe VM_ROOT_COUNTERS sh -c 'ip -s link show dev bearnet0; ip -s link show dev vmc-root; ip -s link show dev vmi-root'
    network_probe VM_CLIENT_NET ip netns exec "$CLIENT_NS" sh -c 'ip -brief addr; ip route'
    network_probe VM_ROOT_NET sh -c 'ip -brief addr show dev bearnet0; ip -brief addr show dev vmc-root; ip -brief addr show dev vmi-root; ip route show 10.10.0.0/16; ip route show 192.0.2.0/30; ip route show 203.0.113.0/30'
    network_probe VM_UDP_LISTENERS sh -c 'ss -H -lun "sport = :51820"; ss -H -lun "sport = :51821"'
    network_probe VM_TCP_LISTENERS sh -c 'ss -H -ltn "sport = :443"; ss -H -ltn "sport = :9443"; ss -H -ltn "sport = :18443"'
    network_probe VM_TARGET_LISTENER ip netns exec "$INTERNET_NS" ss -H -ltn 'sport = :8080'
    network_probe VM_NFT nft -a list table inet bearnet
    network_probe VM_FORWARD sysctl -n net.ipv4.ip_forward net.ipv6.conf.all.forwarding
    network_probe VM_ROOT_TO_TARGET curl -q --noproxy '*' --fail --silent --max-time 2 \
        http://203.0.113.2:8080/
}

capture_failure_diagnostics() {
    local status=$1
    printf 'VM_DIAGNOSTIC=stage:%s status:%s\n' "$CURRENT_STAGE" "$status"
    stage_process_snapshot "$CURRENT_STAGE"
    if [[ ${VM_TOPOLOGY_READY:-0} == 1 ]]; then
        stage_network_snapshot "$CURRENT_STAGE"
    fi
    if [[ -s $PRIVATE/session.json ]]; then
        timeout 10s python3 /mnt/bearnet/tests/vm/guest-control.py diagnose 2>/dev/null || true
        if [[ $CURRENT_STAGE == settings-apply ]]; then
            local control_pid control_nnp client_mount client_nosuid=unknown
            control_pid=$(timeout 2s systemctl show --property=MainPID --value bearnet-control.service 2>/dev/null || true)
            if [[ $control_pid =~ ^[1-9][0-9]*$ ]]; then
                control_nnp=$(awk '/^NoNewPrivs:/ { print $2 }' "/proc/$control_pid/status" 2>/dev/null || true)
                if client_mount=$(timeout 2s findmnt --task "$control_pid" --target /opt/bearnet/libexec/bearnet-maintenance-client --noheadings --output VFS-OPTIONS 2>/dev/null); then
                    client_nosuid=no
                    if [[ ,$client_mount, == *,nosuid,* ]]; then
                        client_nosuid=yes
                    fi
                fi
                if [[ ! $control_nnp =~ ^[01]$ ]]; then
                    control_nnp=unknown
                fi
                printf 'VM_MAINTENANCE_UNIT=no-new-privs:%s client-mount-nosuid:%s\n' "$control_nnp" "$client_nosuid"
            fi
            timeout 10s python3 /mnt/bearnet/tests/vm/guest-control.py diagnose-maintenance 2>/dev/null || true
        fi
    fi
    local verify_dir="$PRIVATE/verify"
    mkdir -p -- "$verify_dir/home"
    chmod 700 "$verify_dir/home"
    if curl -q --silent --fail --connect-timeout 2 --max-time 5 \
        --output "$verify_dir/manifest.json" https://10.0.2.2:8443/0.1.0/manifest.json &&
        curl -q --silent --fail --connect-timeout 2 --max-time 5 \
            --output "$verify_dir/manifest.json.asc" https://10.0.2.2:8443/0.1.0/manifest.json.asc; then
        # shellcheck disable=SC2016
        if ! timeout 15s env BEARNET_RELEASE_TEST_MODE=1 \
            BEARNET_RELEASE_KEYRING=/root/bearnet-test-release.asc \
            BEARNET_RELEASE_FINGERPRINT="$(</root/bearnet-test-release.fingerprint)" \
            bash -c 'source /mnt/bearnet/installer/lib/verify.sh; verify_manifest "$1" "$2"' \
            _ "$verify_dir/manifest.json" "$verify_dir/manifest.json.asc"; then
            timeout 10s python3 -m json.tool "$verify_dir/manifest.json" || true
            timeout 10s gpg --homedir "$verify_dir/home" --batch --quiet --import \
                /root/bearnet-test-release.asc || true
            timeout 10s gpg --homedir "$verify_dir/home" --batch --verify \
                "$verify_dir/manifest.json.asc" "$verify_dir/manifest.json" || true
        fi
    fi
    timeout 10s journalctl --no-pager -u bearnet-server.service -u bearnet-control.service \
        -u bearnet-gateway.service -u bearnet-helper.service -u caddy.service \
        >"$PRIVATE/failure-services.log" 2>/dev/null || true
    if [[ -s $PRIVATE/install-output.log || -s $PRIVATE/failure-services.log ||
        -s $PRIVATE/client-udp-only.log || -s $PRIVATE/client-https-only.log ]]; then
        if ! timeout 20s python3 - "$PRIVATE/install-output.log" "$PRIVATE/failure-services.log" \
            "$PRIVATE/client-udp-only.log" "$PRIVATE/client-https-only.log" <<'PY'
import json
import os
import re
import sys
try:
    import tomllib
except ImportError:
    import tomli as tomllib

paths = sys.argv[1:]
secrets = []
try:
    with open("/etc/bearnet/control.toml", "rb") as stream:
        config = tomllib.load(stream)
    secrets.extend((config["service_token"], config["server_identity_private_key"]))
except (OSError, KeyError, ValueError):
    pass
for filename in ("/root/bearnet-bootstrap", "/root/bearnet-vm/session.json"):
    try:
        with open(filename, encoding="utf-8") as stream:
            value = json.load(stream)
        for key in ("bootstrap_token", "password", "totp_secret", "cookie", "csrf"):
            if isinstance(value.get(key), str):
                secrets.append(value[key])
    except (OSError, ValueError):
        pass
try:
    with open("/root/bearnet-vm/client.bearnet", encoding="utf-8") as stream:
        profile = json.load(stream)
    for key in ("identity_private_key", "https_credential"):
        if isinstance(profile.get(key), str):
            secrets.append(profile[key])
except (OSError, ValueError):
    pass
for path in paths:
    if not os.path.exists(path):
        continue
    with open(path, encoding="utf-8", errors="replace") as stream:
        text = stream.read()
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[redacted]")
    text = re.sub(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,}(?![0-9A-Fa-f])", "[redacted]", text)
    for line in text.splitlines():
        print("INSTALL_LOG_SAFE:" + line, flush=True)
PY
        then
            printf 'VM_DIAGNOSTIC=sanitizer-failed\n' >&2
        fi
    fi
}

run_bounded_stage() {
    local stage=$1
    local budget=$2
    shift 2
    if [[ ! $stage =~ ^[a-z0-9-]+$ || ! $budget =~ ^[0-9]+$ || $budget -lt 1 || $# -lt 1 ]]; then
        return 2
    fi
    CURRENT_STAGE=$stage
    DIAGNOSTICS_CAPTURED=0
    printf 'VM_STAGE=%s-start\n' "$stage"
    stage_process_monitor "$stage" &
    local monitor_pid=$!
    local status
    if timeout --signal=TERM --kill-after=10s "${budget}s" "$@"; then
        status=0
    else
        status=$?
    fi
    kill "$monitor_pid" 2>/dev/null || true
    wait "$monitor_pid" 2>/dev/null || true
    if [[ $status -eq 124 ]]; then
        printf 'VM_STAGE=%s-timeout\n' "$stage"
    elif [[ $status -ne 0 ]]; then
        printf 'VM_STAGE=%s-failed:%s\n' "$stage" "$status"
    fi
    if [[ $status -ne 0 ]]; then
        capture_failure_diagnostics "$status"
        DIAGNOSTICS_CAPTURED=1
        return "$status"
    fi
    printf 'VM_STAGE=%s-ok\n' "$stage"
}

cleanup() {
    local status=$?
    trap - EXIT INT TERM
    set +e
    if [[ $status -ne 0 && ! -e $STATE/complete && $DIAGNOSTICS_CAPTURED -eq 0 ]]; then
        capture_failure_diagnostics "$status"
    fi
    local pid link
    for pid in "${PIDS[@]}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    ip netns del "$CLIENT_NS" 2>/dev/null || true
    ip netns del "$INTERNET_NS" 2>/dev/null || true
    for link in "${ROOT_LINKS[@]}"; do
        ip link del "$link" 2>/dev/null || true
    done
    if [[ $status -ne 0 && ! -e $STATE/complete ]]; then
        printf 'VM_ACCEPTANCE=FAIL (guest status %s; stage %s; sanitized diagnostics above)\n' \
            "$status" "$CURRENT_STAGE" >&2
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_for_link() {
    local namespace=$1
    local name=$2
    local pid=$3
    for _ in {1..400}; do
        if ip netns exec "$namespace" ip link show dev "$name" >/dev/null 2>&1; then
            return 0
        fi
        kill -0 "$pid" 2>/dev/null || return 1
        sleep 0.05
    done
    return 1
}

wait_for_target() {
    for _ in {1..200}; do
        if ip netns exec "$INTERNET_NS" python3 - <<'PY'
import socket
try:
    with socket.create_connection(("203.0.113.2", 8080), timeout=0.1):
        pass
except OSError:
    raise SystemExit(1)
PY
        then
            return 0
        fi
        sleep 0.05
    done
    return 1
}

setup_topology() {
    ip netns add "$CLIENT_NS"
    ip netns add "$INTERNET_NS"
    ip netns exec "$CLIENT_NS" ip link set dev lo up
    ip netns exec "$INTERNET_NS" ip link set dev lo up
    ip link add vmc-root type veth peer name vmc-peer
    ROOT_LINKS+=(vmc-root)
    ip link set vmc-peer netns "$CLIENT_NS"
    ip link add vmi-root type veth peer name vmi-peer
    ROOT_LINKS+=(vmi-root)
    ip link set vmi-peer netns "$INTERNET_NS"
    ip addr add 192.0.2.1/30 dev vmc-root
    ip addr add 203.0.113.1/30 dev vmi-root
    ip link set dev vmc-root up
    ip link set dev vmi-root up
    ip netns exec "$CLIENT_NS" ip addr add 192.0.2.2/30 dev vmc-peer
    ip netns exec "$CLIENT_NS" ip link set dev vmc-peer up
    if [[ $SCENARIO == ipv6-only ]]; then
        ip -6 address add 2001:db8:63::1/64 dev vmc-root nodad
        ip netns exec "$CLIENT_NS" ip -6 address add 2001:db8:63::2/64 dev vmc-peer nodad
        ip netns exec "$CLIENT_NS" ip -6 route add "$VM_PUBLIC_IPV6/128" via 2001:db8:63::1
    else
        ip netns exec "$CLIENT_NS" ip route add "$VM_PUBLIC_ADDRESS/32" via 192.0.2.1
    fi
    ip netns exec "$INTERNET_NS" ip addr add 203.0.113.2/30 dev vmi-peer
    ip netns exec "$INTERNET_NS" ip link set dev vmi-peer up
    mkdir -p -- "$PRIVATE/http"
    printf 'vm-ip-ok' >"$PRIVATE/http/index.html"
    ip netns exec "$INTERNET_NS" python3 -m http.server 8080 \
        --bind 203.0.113.2 --directory "$PRIVATE/http" >"$PRIVATE/http.log" 2>&1 &
    PIDS+=("$!")
    wait_for_target
}

assert_ip_traffic() {
    local mode=$1
    ip netns exec "$CLIENT_NS" /mnt/bearnet/bearnet-cli connect \
        --profile "$PRIVATE/client.bearnet" --tun vm-tun --mode "$mode" \
        >"$PRIVATE/client-$mode.log" 2>&1 &
    local client_pid=$!
    PIDS+=("$client_pid")
    ACTIVE_CLIENT_MODE=$mode
    ACTIVE_CLIENT_PID=$client_pid
    wait_for_link "$CLIENT_NS" vm-tun "$client_pid"
    local ipv4 ipv6
    read -r ipv4 ipv6 < <(python3 - "$PRIVATE/client.bearnet" <<'PY'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as stream:
    profile = json.load(stream)
print(profile["tunnel_ips"][0], profile["tunnel_ips"][1])
PY
)
    ip netns exec "$CLIENT_NS" ip addr add "$ipv4/32" dev vm-tun
    ip netns exec "$CLIENT_NS" ip -6 addr add "$ipv6/128" dev vm-tun nodad
    ip netns exec "$CLIENT_NS" ip link set dev vm-tun up
    ip netns exec "$CLIENT_NS" ip route add 203.0.113.2/32 dev vm-tun
    stage_baseline_counters
    local response=''
    for _ in {1..200}; do
        if response=$(ip netns exec "$CLIENT_NS" curl -q --noproxy '*' --fail --silent \
            --max-time 2 http://203.0.113.2:8080/ 2>/dev/null); then
            if [[ $response == vm-ip-ok ]]; then
                break
            fi
        fi
        kill -0 "$client_pid" 2>/dev/null || return 1
        sleep 0.05
    done
    [[ $response == vm-ip-ok ]] || return 1
    kill "$client_pid" 2>/dev/null || true
    wait "$client_pid" 2>/dev/null || true
    ACTIVE_CLIENT_PID=
    printf 'VM_TRAFFIC=%s-IP-OK\n' "$mode"
}

assert_services() {
    local service
    for service in bearnet-helper bearnet-control bearnet-server bearnet-gateway caddy; do
        systemctl is-active --quiet "$service.service"
    done
    python3 - <<'PY'
import os
import stat
metadata = os.lstat("/run/bearnet/helper.sock")
assert stat.S_ISSOCK(metadata.st_mode)
assert metadata.st_uid == 0
assert stat.S_IMODE(metadata.st_mode) == 0o600
PY
    ss -H -lun 'sport = :51820' | grep -F ':51820 ' >/dev/null
    ss -H -lun 'sport = :51821' | grep -F '127.0.0.1:51821 ' >/dev/null
    ss -H -ltn 'sport = :443' | grep -F ':443 ' >/dev/null
    ss -H -ltn 'sport = :18443' | grep -F '127.0.0.1:18443 ' >/dev/null
}

assert_published_profile_snapshot() {
    local snapshot=/var/lib/bearnet-runtime/runtime.json
    local published service pid
    published=$(stat -Lc '%d:%i' "$snapshot")
    for service in bearnet-server bearnet-gateway; do
        pid=$(systemctl show --property=MainPID --value "$service.service")
        [[ $pid =~ ^[1-9][0-9]*$ ]]
        [[ $(stat -Lc '%d:%i' "/proc/$pid/root$snapshot") == "$published" ]]
    done
    python3 - "$PRIVATE/client.bearnet" <<'PY_PATH'
import json
import sys
try:
    import tomllib
except ImportError:
    import tomli as tomllib
with open(sys.argv[1], encoding="utf-8") as stream:
    profile = json.load(stream)
with open("/etc/bearnet/gateway.toml", "rb") as stream:
    gateway = tomllib.load(stream)
if profile.get("websocket_path") != gateway.get("websocket_path"):
    sys.exit("The issued profile and Gateway have different WebSocket paths.")
PY_PATH
    printf 'VM_STAGE=runtime-profiles-visible\n'
}

assert_web_panel() {
    local address=$VM_PUBLIC_ADDRESS host=localhost port=9443
    local -a trust=(--cacert /etc/bearnet/bearnet-self-signed.pem)
    case $SCENARIO in
        fresh-domain|acme-retry) host=$VM_DOMAIN; trust=(--cacert "$PRIVATE/pebble-root.pem") ;;
        port-conflict) port=9444 ;;
        ipv6-only) address="[$VM_PUBLIC_IPV6]" ;;
    esac
    local endpoint="https://$host:$port"
    local asset status
    local -a args=(-q --noproxy '*' --max-time 10 --silent --show-error
        --resolve "$host:$port:$address" "${trust[@]}")
    curl "${args[@]}" --fail --output "$PRIVATE/panel.html" "$endpoint/"
    asset=$(sed -n 's/.*src="\(\/assets\/[A-Za-z0-9_.-]*\.js\)".*/\1/p' "$PRIVATE/panel.html")
    [[ $asset =~ ^/assets/[A-Za-z0-9._-]+\.js$ ]]
    curl "${args[@]}" --fail --output "$PRIVATE/panel.js" "$endpoint$asset"
    [[ -s $PRIVATE/panel.js ]]
    status=$(curl "${args[@]}" --output /dev/null --write-out '%{http_code}' \
        --request POST "$endpoint/api/v1/auth/bootstrap/begin")
    [[ $status == 404 ]]
    printf 'VM_STAGE=admin-web-assets-ok\n'
}

assert_real_release_binaries() {
    python3 - <<'PY'
import os
import platform
import struct
architecture = {"x86_64": 62, "aarch64": 183}[platform.machine()]
for name in ("server", "control", "gateway", "helper"):
    path = f"/opt/bearnet/bin/bearnet-{name}"
    assert os.path.isfile(path) and os.access(path, os.X_OK)
    with open(path, "rb") as stream:
        header = stream.read(20)
    assert header[:5] == b"\x7fELF\x02"
    assert struct.unpack("<H", header[18:20])[0] == architecture
PY
}

assert_no_secrets_in_logs() {
    journalctl --no-pager -u bearnet-helper.service -u bearnet-control.service \
        -u bearnet-server.service -u bearnet-gateway.service -u caddy.service \
        >"$PRIVATE/services.journal" 2>/dev/null || true
    python3 - <<'PY'
import glob
import json
import os
try:
    import tomllib
except ImportError:
    import tomli as tomllib

secrets = []
with open("/root/bearnet-bootstrap", encoding="utf-8") as stream:
    bootstrap = json.load(stream)
secrets.extend(bootstrap[key] for key in ("bootstrap_token", "password", "totp_secret"))
previous_bootstrap = "/root/bearnet-vm/original-bootstrap.json"
if os.path.exists(previous_bootstrap):
    with open(previous_bootstrap, encoding="utf-8") as stream:
        old = json.load(stream)
    secrets.extend(old[key] for key in ("bootstrap_token", "password", "totp_secret"))
with open("/etc/bearnet/control.toml", "rb") as stream:
    config = tomllib.load(stream)
secrets.extend((config["service_token"], config["server_identity_private_key"]))
session_path = "/root/bearnet-vm/session.json"
if os.path.exists(session_path):
    with open(session_path, encoding="utf-8") as stream:
        session = json.load(stream)
    secrets.extend(session[key] for key in ("password", "totp_secret", "cookie", "csrf"))
profile_path = "/root/bearnet-vm/client.bearnet"
if os.path.exists(profile_path):
    with open(profile_path, encoding="utf-8") as stream:
        profile = json.load(stream)
    secrets.extend(profile[key] for key in ("identity_private_key", "https_credential") if key in profile)
paths = glob.glob("/root/bearnet-vm/*.log") + ["/root/bearnet-vm/services.journal", "/var/log/bearnet/installer.log"]
for path in paths:
    if not os.path.exists(path):
        continue
    with open(path, "rb") as stream:
        data = stream.read()
    for secret in secrets:
        if secret and secret.encode() in data:
            raise SystemExit("secret detected in disposable VM logs")
PY
}

run_traffic() {
    if [[ ${VM_TOPOLOGY_READY:-0} == 0 ]]; then
        setup_topology
        VM_TOPOLOGY_READY=1
    fi
    assert_ip_traffic udp-only
    assert_ip_traffic https-only
}

wait_for_fixture() {
    for _ in {1..100}; do
        if [[ -s $1 ]]; then return 0; fi
        sleep 0.05
    done
    printf 'VM_PREREQUISITE=unavailable\n'
    return 22
}

assert_guest_target() {
    local wanted=${BEARNET_VM_TARGET:-debian-13/x86_64}
    local actual
    actual=$(python3 - <<'PY_TARGET'
import platform
release = platform.freedesktop_os_release()
arch = {"aarch64": "arm64", "x86_64": "x86_64"}[platform.machine()]
print(f"{release['ID']}-{release['VERSION_ID']}/{arch}")
PY_TARGET
)
    [[ $actual == "$wanted" ]] || return 1
    printf 'VM_TARGET=%s\n' "$actual"
}

if [[ ${BEARNET_VM_GUEST_SOURCE_ONLY:-0} == 1 ]]; then
    return 0
fi
mkdir -p -- "$STATE" "$PRIVATE"
chmod 700 "$STATE" "$PRIVATE"

if [[ ! -e $STATE/rebooted ]]; then
    printf 'VM_STAGE=clean-install-start\n'
    assert_guest_target
    printf 'VM_TRUST=ephemeral-test-only-not-production\n'
    export BEARNET_RELEASE_VERSION=0.1.0
    export BEARNET_RELEASE_BASE_URL="https://$VM_FIXTURE_HOST:8443"
    export BEARNET_RELEASE_TEST_MODE=1
    export BEARNET_RELEASE_KEYRING=/root/bearnet-test-release.asc
    BEARNET_RELEASE_FINGERPRINT=$(</root/bearnet-test-release.fingerprint)
    export BEARNET_RELEASE_FINGERPRINT
    case $SCENARIO in
        fresh-no-domain|fresh-domain|acme-retry|port-conflict|ipv6-only|restore)
            # shellcheck source=/dev/null
            source "/mnt/bearnet/tests/vm/scenarios/$SCENARIO.sh"
            ;;
    esac
    case $SCENARIO in
        fresh-domain) domain_inputs yes; start_local_acme ;;
        acme-retry)
            # shellcheck source=/dev/null
            source /mnt/bearnet/tests/vm/scenarios/fresh-domain.sh
            domain_inputs no
            assert_failed_acme_install
            start_local_acme
            ;;
        port-conflict) hold_admin_port ;;
        ipv6-only) prepare_ipv6_only ;;
    esac
    # shellcheck disable=SC2016
    run_bounded_stage install "${VM_INSTALL_BUDGET:-480}" \
        /bin/bash -c 'exec /bin/bash /mnt/bearnet/installer/install.sh >"$1/install-output.log" 2>&1' \
        _ "$PRIVATE" <"$VM_INSTALL_INPUT"
    CURRENT_STAGE=initial-services
    assert_real_release_binaries
    assert_services
    printf 'VM_STAGE=initial-services-ok\n'
    if [[ $SCENARIO != fresh-install && $SCENARIO != update-rollback ]]; then
        assert_web_panel
    fi
    case $SCENARIO in
        fresh-no-domain) verify_no_domain ;;
        fresh-domain)
            grep -Fq 'Исправьте DNS у провайдера' "$PRIVATE/install-output.log"
            printf 'VM_STAGE=dns-corrected\n'
            verify_domain_certificate
            ;;
        acme-retry) verify_domain_certificate; printf 'VM_STAGE=acme-retry-ok\n' ;;
        port-conflict) verify_port_conflict ;;
        ipv6-only) verify_ipv6_only ;;
    esac
    if [[ $SCENARIO == update-rollback || $SCENARIO == restore ]]; then
        CURRENT_STAGE=reissue-pending-bootstrap
        cp -- /root/bearnet-bootstrap "$PRIVATE/original-bootstrap.json"
        /usr/local/sbin/bearnetctl reissue-bootstrap
        if cmp -s "$PRIVATE/original-bootstrap.json" /root/bearnet-bootstrap; then
            exit 1
        fi
        chmod 600 "$PRIVATE/original-bootstrap.json"
        printf 'UPDATE_STAGE=pending-bootstrap-reissued\n'
    fi
    run_bounded_stage bootstrap 120 \
        python3 /mnt/bearnet/tests/vm/guest-control.py bootstrap
    run_bounded_stage issue-profile 120 \
        python3 /mnt/bearnet/tests/vm/guest-control.py issue
    assert_published_profile_snapshot
    sha256sum /opt/bearnet/bin/bearnet-* "$PRIVATE/client.bearnet" \
        >"$PRIVATE/before-maintenance.sha256"
    CURRENT_STAGE=initial-traffic
    printf 'VM_STAGE=initial-traffic-start\n'
    run_traffic
    printf 'VM_STAGE=initial-traffic-ok\n'
    if [[ $SCENARIO == fresh-no-domain ]]; then
        verify_rerun
        CURRENT_STAGE=post-rerun-traffic
        run_traffic
        printf 'VM_STAGE=post-rerun-traffic-ok\n'
    fi
    if [[ $SCENARIO == update-rollback ]]; then
        # shellcheck source=/dev/null
        source /mnt/bearnet/tests/vm/update-rollback.sh
        run_update_rollback
        exit 0
    fi
    case $SCENARIO in
        restore) run_restore_scenario; exit 0 ;;
        fresh-domain|acme-retry|port-conflict|ipv6-only)
            assert_no_secrets_in_logs
            touch "$STATE/complete"
            printf 'VM_ACCEPTANCE=PASS\n'
            exit 0
            ;;
    esac
    run_bounded_stage settings-apply 180 \
        python3 /mnt/bearnet/tests/vm/guest-control.py apply
    CURRENT_STAGE=post-settings-services
    assert_services
    sha256sum --check "$PRIVATE/before-maintenance.sha256" >/dev/null
    printf 'VM_STAGE=post-settings-services-ok\n'
    CURRENT_STAGE=post-settings-traffic
    printf 'VM_STAGE=post-settings-traffic-start\n'
    run_traffic
    printf 'VM_STAGE=post-settings-traffic-ok\n'
    CURRENT_STAGE=initial-secret-scan
    assert_no_secrets_in_logs
    printf 'VM_STAGE=initial-secret-scan-ok\n'
    printf 'VM_STAGE=settings-and-restart-ok\n'
    touch "$STATE/rebooted" "$STATE/reboot-required"
    exit 0
fi

rm -f -- "$STATE/reboot-required"
CURRENT_STAGE=rebooted
printf 'VM_STAGE=rebooted\n'
for _ in {1..300}; do
    if systemctl is-active --quiet bearnet-control.service &&
        systemctl is-active --quiet bearnet-server.service &&
        systemctl is-active --quiet bearnet-gateway.service &&
        systemctl is-active --quiet caddy.service; then
        break
    fi
    sleep 0.1
done
CURRENT_STAGE=post-reboot-services
assert_services
nft list chain inet bearnet postrouting >/dev/null
[[ $(sysctl -n net.ipv4.ip_forward) == 1 ]]
[[ $(sysctl -n net.ipv6.conf.all.forwarding) == 1 ]]
printf 'VM_STAGE=post-reboot-services-ok\n'
CURRENT_STAGE=post-reboot-traffic
printf 'VM_STAGE=post-reboot-traffic-start\n'
run_traffic
printf 'VM_STAGE=post-reboot-traffic-ok\n'
sha256sum --check "$PRIVATE/before-maintenance.sha256" >/dev/null
CURRENT_STAGE=post-reboot-secret-scan
assert_no_secrets_in_logs
printf 'VM_STAGE=post-reboot-secret-scan-ok\n'
touch "$STATE/complete"
printf 'VM_ACCEPTANCE=PASS\n'
