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
    export VM_RUNNER="$BATS_TEST_DIRNAME/../../tests/vm/run-single.sh"
    export VM_GUEST="$BATS_TEST_DIRNAME/../../tests/vm/fresh-install-guest.sh"
    export VM_INNER="$BATS_TEST_DIRNAME/../../tests/vm/run-qemu-inner.sh"
    export VM_LOG="$BATS_TEST_TMPDIR/console.log"
    umask 077
}

write_valid_log() {
    cat >"$VM_LOG" <<'EOF'
VM_STAGE=clean-install-start
CONTROL_STAGE=bootstrap-login-ok
CONTROL_STAGE=profile-issued
VM_STAGE=initial-traffic-ok
CONTROL_STAGE=settings-restart-ok
VM_STAGE=post-settings-traffic-ok
VM_STAGE=rebooted
VM_STAGE=post-reboot-traffic-ok
VM_TRAFFIC=udp-only-IP-OK
VM_TRAFFIC=https-only-IP-OK
VM_TRAFFIC=udp-only-IP-OK
VM_TRAFFIC=https-only-IP-OK
VM_TRAFFIC=udp-only-IP-OK
VM_TRAFFIC=https-only-IP-OK
VM_ACCEPTANCE=PASS
EOF
}

check_log() {
    make_script <<'SCRIPT'
export BEARNET_VM_RUNNER_SOURCE_ONLY=1
source "$VM_RUNNER"
declare -F validate_console >"$BATS_TEST_TMPDIR/validate-function"
validate_console "$VM_LOG"
SCRIPT
    run_script
}

@test "VM acceptance accepts a complete exact single-PASS console" {
    write_valid_log
    check_log
    [ "$status" -eq 0 ]
}

@test "VM acceptance accepts a terminal capability query before an exact marker" {
    write_valid_log
    { printf '\033P+q6E616D65\033\134'; cat "$VM_LOG"; } >"$VM_LOG.with-query"
    mv "$VM_LOG.with-query" "$VM_LOG"
    check_log
    [ "$status" -eq 0 ]
}

@test "VM acceptance rejects substring duplicate FAIL and incomplete markers" {
    write_valid_log
    python3 - "$VM_LOG" <<'PY'
import sys
path = sys.argv[1]
data = open(path).read().replace("VM_ACCEPTANCE=PASS\n", "VM_ACCEPTANCE=PASS_EXTRA\n")
open(path, "w").write(data)
PY
    check_log
    [ -s "$BATS_TEST_TMPDIR/validate-function" ]
    [ "$status" -ne 0 ]

    write_valid_log
    printf 'VM_ACCEPTANCE=PASS\n' >>"$VM_LOG"
    check_log
    [ -s "$BATS_TEST_TMPDIR/validate-function" ]
    [ "$status" -ne 0 ]

    write_valid_log
    printf 'VM_ACCEPTANCE=FAIL\n' >>"$VM_LOG"
    check_log
    [ -s "$BATS_TEST_TMPDIR/validate-function" ]
    [ "$status" -ne 0 ]

    write_valid_log
    python3 - "$VM_LOG" <<'PY'
import sys
path = sys.argv[1]
lines = open(path).read().splitlines()
lines.remove("VM_STAGE=post-reboot-traffic-ok")
open(path, "w").write("\n".join(lines) + "\n")
PY
    check_log
    [ -s "$BATS_TEST_TMPDIR/validate-function" ]
    [ "$status" -ne 0 ]
}

@test "stalled guest stage preserves its exact stage and emits sanitized diagnostics before timeout" {
    make_script <<'SCRIPT'
export BEARNET_VM_GUEST_SOURCE_ONLY=1
export VM_HEARTBEAT_INTERVAL=0.1
source "$VM_GUEST"
trap - EXIT INT TERM ERR
STATE="$BATS_TEST_TMPDIR/guest-state"
PRIVATE="$BATS_TEST_TMPDIR/guest-private"
mkdir -p "$STATE" "$PRIVATE"
secret=0123456789abcdef0123456789abcdef
printf 'install-stalled %s\n' "$secret" >"$PRIVATE/install-output.log"
set +e
stage_output=$(run_bounded_stage install-stall 1 sleep 5)
stage_status=$?
set -e
printf 'STAGE_STATUS=%s\n' "$stage_status"
[[ $stage_status -eq 124 ]] || exit 1
[[ $stage_output == *'VM_STAGE=install-stall-start'* ]] || exit 1
[[ $stage_output == *'VM_STAGE=install-stall-timeout'* ]] || exit 1
[[ $stage_output == *'VM_PROCESS='* ]] || exit 1
[[ $stage_output == *'INSTALL_LOG_SAFE:install-stalled [redacted]'* ]] || exit 1
[[ $stage_output != *"$secret"* ]] || exit 1
SCRIPT
    run_script
    if [[ $status -ne 0 ]]; then
        printf '%s\n' "$output" >&2
    fi
    [ "$status" -eq 0 ]
}

@test "failure diagnostics sanitize client transport logs before printing" {
    make_script <<'SCRIPT'
export BEARNET_VM_GUEST_SOURCE_ONLY=1
source "$VM_GUEST"
trap - EXIT INT TERM ERR
STATE="$BATS_TEST_TMPDIR/guest-state"
PRIVATE="$BATS_TEST_TMPDIR/guest-private"
mkdir -p "$STATE" "$PRIVATE"
secret=0123456789abcdef0123456789abcdef
printf 'client-timeout %s\n' "$secret" >"$PRIVATE/client-udp-only.log"
set +e
diagnostic_output=$(capture_failure_diagnostics 1)
diagnostic_status=$?
set -e
printf 'DIAGNOSTIC_STATUS=%s\n' "$diagnostic_status"
[[ $diagnostic_status -eq 0 ]] || exit 1
[[ $diagnostic_output == *'INSTALL_LOG_SAFE:client-timeout [redacted]'* ]] || exit 1
[[ $diagnostic_output != *"$secret"* ]] || exit 1
SCRIPT
    run_script
    if [[ $status -ne 0 ]]; then
        printf '%s\n' "$output" >&2
    fi
    [ "$status" -eq 0 ]
}

@test "failure network diagnostics expose only bounded fixed-topology state" {
    make_script <<'SCRIPT'
export BEARNET_VM_GUEST_SOURCE_ONLY=1
source "$VM_GUEST"
trap - EXIT INT TERM ERR
PRIVATE="$BATS_TEST_TMPDIR/guest-private"
mkdir -p "$PRIVATE" "$BATS_TEST_TMPDIR/bin"
: >"$PRIVATE/client-udp-only.log"
: >"$PRIVATE/client-https-only.log"
cat >"$BATS_TEST_TMPDIR/bin/probe" <<'EOF'
#!/usr/bin/env bash
case "${0##*/}" in
    ip) printf 'fixture-ip %s\n' "$*" ;;
    ss) printf 'fixture-listener %s\n' "$*" ;;
    nft) printf 'counter packets 0 bytes 0\n' ;;
    sysctl) printf '1\n1\n' ;;
    curl) printf 'vm-ip-ok' ;;
esac
EOF
chmod 755 "$BATS_TEST_TMPDIR/bin/probe"
for tool in ip ss nft sysctl curl; do
    ln -s probe "$BATS_TEST_TMPDIR/bin/$tool"
done
PATH="$BATS_TEST_TMPDIR/bin:$PATH"
ACTIVE_CLIENT_MODE=udp-only
ACTIVE_CLIENT_PID=$$
baseline_output=$(stage_baseline_counters)
printf '%s\n' "$baseline_output"
[[ $baseline_output == *'VM_CLIENT_BASELINE=fixture-ip netns exec vm-client sh -c ip -s link show dev vm-tun'* ]] || exit 1
[[ $baseline_output == *'VM_ROOT_BASELINE=fixture-ip -s link show dev bearnet0'* ]] || exit 1
[[ $baseline_output == *'VM_CLIENT_BASELINE=fixture-ip netns exec vm-client sh -c ip -s link show dev vm-tun; ip -s link show dev vmc-peer'* ]] || exit 1
[[ $baseline_output != *VM_ROOT_TO_TARGET* ]] || exit 1
network_output=$(stage_network_snapshot initial-traffic)
printf '%s\n' "$network_output"
[[ $network_output == *'VM_CLIENT_STATE=mode:udp-only alive:yes udp-log-bytes:0 https-log-bytes:0'* ]] || exit 1
[[ $network_output == *'VM_CLIENT_COUNTERS=fixture-ip netns exec vm-client sh -c ip -s link show dev vm-tun'* ]] || exit 1
[[ $network_output == *'VM_CLIENT_COUNTERS=fixture-ip netns exec vm-client sh -c ip -s link show dev vm-tun; ip -s link show dev vmc-peer'* ]] || exit 1
[[ $network_output == *'VM_ROOT_COUNTERS=fixture-ip -s link show dev bearnet0'* ]] || exit 1
[[ $network_output == *'VM_CLIENT_NET=fixture-ip netns exec vm-client'* ]] || exit 1
[[ $network_output == *'VM_ROOT_NET=fixture-ip -brief addr show dev bearnet0'* ]] || exit 1
[[ $network_output == *'VM_NFT=counter packets 0 bytes 0'* ]] || exit 1
[[ $network_output == *'VM_ROOT_TO_TARGET=vm-ip-ok'* ]] || exit 1
[[ $network_output == *'VM_FORWARD=1'* ]] || exit 1
python3 - "$VM_GUEST" <<'PY'
import sys
source = open(sys.argv[1], encoding="utf-8").read()
start = source.index("assert_ip_traffic()")
end = source.index("\nassert_services()", start)
body = source[start:end]
assert body.count("stage_baseline_counters") == 1
assert body.index("stage_baseline_counters") < body.index("local response=")
PY
SCRIPT
    run_script
    if [[ $status -ne 0 ]]; then
        printf '%s\n' "$output" >&2
    fi
    [ "$status" -eq 0 ]
}

@test "Control diagnostics expose only aggregate session counters" {
    python3 - "$BATS_TEST_DIRNAME/../../tests/vm/guest-control.py" <<'PY'
import sys
source = open(sys.argv[1], encoding="utf-8").read()
namespace = {}
exec(source.split("\nos.makedirs(ROOT", 1)[0], namespace)
format_summary = namespace["format_diagnostic_summary"]
value = {
    "active_sessions": 1,
    "udp_sessions": 1,
    "https_sessions": 0,
    "reconnects": 0,
    "handshake_errors": 0,
    "cookie": "must-not-be-printed",
}
assert format_summary(value) == "CONTROL_DIAGNOSTIC=active_sessions:1 udp_sessions:1 https_sessions:0 reconnects:0 handshake_errors:0"
assert "must-not-be-printed" not in format_summary(value)
for key in ("active_sessions", "udp_sessions", "https_sessions", "reconnects", "handshake_errors"):
    invalid = dict(value)
    invalid[key] = -1
    try:
        format_summary(invalid)
    except ValueError:
        pass
    else:
        raise AssertionError(key)
PY
}

@test "Control diagnostics report only the error category without session material" {
    python3 - "$BATS_TEST_DIRNAME/../../tests/vm/guest-control.py" "$BATS_TEST_TMPDIR" <<'PY'
import contextlib
import io
import json
import os
import sys
source = open(sys.argv[1], encoding="utf-8").read()
namespace = {}
exec(source.split("\nos.makedirs(ROOT", 1)[0], namespace)
session_path = os.path.join(sys.argv[2], "session.json")
with open(session_path, "w", encoding="utf-8") as stream:
    json.dump({"cookie": "synthetic-cookie", "csrf": "synthetic-csrf"}, stream)
namespace["SESSION_PATH"] = session_path
def failing_request(*_args):
    raise TimeoutError("synthetic detail must not be printed")
namespace["request"] = failing_request
output = io.StringIO()
with contextlib.redirect_stdout(output):
    namespace["diagnose"]()
assert output.getvalue() == "CONTROL_DIAGNOSTIC=unavailable:TimeoutError\n"
assert "synthetic-cookie" not in output.getvalue()
assert "synthetic detail" not in output.getvalue()
PY
}

@test "settings failures report only allowlisted Control error codes" {
    python3 - "$BATS_TEST_DIRNAME/../../tests/vm/guest-control.py" <<'PY'
import sys
source = open(sys.argv[1], encoding="utf-8").read()
namespace = {}
exec(source.split("\nos.makedirs(ROOT", 1)[0], namespace)
namespace["admin_port"] = lambda: 9443

class Response:
    status = 503
    def __init__(self, payload):
        self.payload = payload.encode()
    def read(self, _limit):
        return self.payload
    def getheader(self, _name):
        return None

class Connection:
    payload = ""
    def __init__(self, _host, _port, timeout):
        pass
    def request(self, _method, _path, body=None, headers=None):
        pass
    def getresponse(self):
        return Response(self.payload)
    def close(self):
        pass

def error_for(payload):
    Connection.payload = payload
    namespace["http"].client.HTTPConnection = Connection
    try:
        namespace["request"](
            "PUT",
            "/api/v1/settings",
            {},
            200,
            {"cookie": "synthetic-cookie", "csrf": "synthetic-csrf"},
        )
    except RuntimeError as error:
        return str(error)
    raise AssertionError("expected a Control error")

for code in ("maintenance_unavailable", "settings_recovery_required"):
    message = error_for(
        '{"code":"' + code + '","message":"synthetic-secret","operation_id":"sensitive-id"}'
    )
    assert message == "Control returned status 503: " + code, message
    assert "synthetic-secret" not in message
    assert "sensitive-id" not in message
message = error_for('{"code":"sensitive-id","message":"synthetic-secret"}')
assert message == "Control returned status 503: http-503", message
assert "synthetic-secret" not in message
assert "sensitive-id" not in message
PY
}

@test "settings maintenance diagnostics expose only receipt outcomes and transaction markers" {
    python3 - "$BATS_TEST_DIRNAME/../../tests/vm/guest-control.py" "$BATS_TEST_TMPDIR" <<'PY'
import json
import os
import sys
source = open(sys.argv[1], encoding="utf-8").read()
namespace = {}
exec(source.split("\nos.makedirs(ROOT", 1)[0], namespace)
root = sys.argv[2]
apply_id = "3c0aac01-9539-59f0-949d-485dd186e810"
rollback_id = "52253925-5009-55e4-88e0-61eb9f3cd7b6"
os.makedirs(os.path.join(root, "helper"))
for operation, operation_id, outcome in (
    ("apply_update", apply_id, "failed"),
    ("rollback", rollback_id, "completed"),
):
    with open(os.path.join(root, "helper", operation_id + ".json"), "w", encoding="utf-8") as stream:
        json.dump({
            "operation_id": operation_id,
            "operation": operation,
            "outcome": outcome,
            "secret": "must-not-be-printed",
        }, stream)
transaction = os.path.join(root, "settings", apply_id)
os.makedirs(transaction)
for marker in ("backup-complete", "activation-started"):
    open(os.path.join(transaction, marker), "wb").close()
value = namespace["maintenance_diagnostic"](root, 2)
assert value == "MAINTENANCE_DIAGNOSTIC=revision:2 apply_update:failed rollback:completed transaction:present backup-complete:yes activation-started:yes activated:no", value
assert apply_id not in value
assert rollback_id not in value
assert "must-not-be-printed" not in value
PY
}

@test "settings apply checks maintenance status before creating a revision" {
    python3 - "$BATS_TEST_DIRNAME/../../tests/vm/guest-control.py" "$BATS_TEST_TMPDIR" <<'PY'
import json
import os
import sys
source = open(sys.argv[1], encoding="utf-8").read()
namespace = {}
exec(source.split("\nos.makedirs(ROOT", 1)[0], namespace)
session_path = os.path.join(sys.argv[2], "session.json")
with open(session_path, "w", encoding="utf-8") as stream:
    json.dump({"cookie": "synthetic-cookie", "csrf": "synthetic-csrf"}, stream)
namespace["SESSION_PATH"] = session_path
calls = []
def unavailable_status(*args):
    calls.append(args)
    if args[1] == "/api/v1/maintenance/status":
        raise RuntimeError("Control returned status 503: maintenance_unavailable")
    raise AssertionError("maintenance status was not checked first")
namespace["request"] = unavailable_status
try:
    namespace["apply"]()
except RuntimeError as error:
    assert str(error) == "Control returned status 503: maintenance_unavailable"
else:
    raise AssertionError("maintenance preflight unexpectedly succeeded")
assert len(calls) == 1
assert calls[0][0] == "GET"
assert calls[0][1] == "/api/v1/maintenance/status"
PY
}

@test "maintenance client diagnostics classify fixed errors without raw output" {
    python3 - "$BATS_TEST_DIRNAME/../../tests/vm/guest-control.py" <<'PY'
import sys
source = open(sys.argv[1], encoding="utf-8").read()
namespace = {}
exec(source.split("\nos.makedirs(ROOT", 1)[0], namespace)
calls = []
class Result:
    def __init__(self, status, stdout, stderr):
        self.returncode = status
        self.stdout = stdout
        self.stderr = stderr

def fake_run(*args, **kwargs):
    calls.append((args, kwargs))
    return Result(
        1,
        b"must-not-be-printed",
        b"bearnet-helper client: maintenance socket or peer is not root-only\nsecret-detail",
    )
namespace["subprocess"].run = fake_run
value = namespace["maintenance_client_diagnostic"]()
assert value == "MAINTENANCE_CLIENT=exit:1 class:permission", value
assert "must-not-be-printed" not in value
assert "secret-detail" not in value
args, kwargs = calls[0]
assert args[0] == [
    "/usr/bin/setpriv",
    "--reuid=bearnet-control",
    "--regid=bearnet-control",
    "--clear-groups",
    "/opt/bearnet/libexec/bearnet-maintenance-client",
    "--client",
]
assert kwargs["input"] == b'{"operation":"status"}\n'
assert kwargs["timeout"] == 5
PY
}

@test "Control diagnostics request a valid one-hour metrics range" {
    python3 - "$BATS_TEST_DIRNAME/../../tests/vm/guest-control.py" "$BATS_TEST_TMPDIR" <<'PY'
import contextlib
import io
import json
import os
import sys
source = open(sys.argv[1], encoding="utf-8").read()
namespace = {}
exec(source.split("\nos.makedirs(ROOT", 1)[0], namespace)
session_path = os.path.join(sys.argv[2], "session.json")
with open(session_path, "w", encoding="utf-8") as stream:
    json.dump({"cookie": "synthetic-cookie", "csrf": "synthetic-csrf"}, stream)
namespace["SESSION_PATH"] = session_path
calls = []
def successful_request(*args):
    calls.append(args)
    return ({
        "active_sessions": 1,
        "udp_sessions": 1,
        "https_sessions": 0,
        "reconnects": 0,
        "handshake_errors": 0,
    }, None)
namespace["request"] = successful_request
output = io.StringIO()
with contextlib.redirect_stdout(output):
    namespace["diagnose"]()
assert calls[0][1] == "/api/v1/metrics/summary?range=1h"
assert calls[0][0] == "GET"
assert output.getvalue() == "CONTROL_DIAGNOSTIC=active_sessions:1 udp_sessions:1 https_sessions:0 reconnects:0 handshake_errors:0\n"
assert "synthetic-cookie" not in output.getvalue()
PY
}

@test "VM unit writes markers to the captured serial TTY without extending the outer QEMU budget" {
    python3 - "$VM_INNER" <<'PY'
import configparser
import re
import sys
source = open(sys.argv[1], encoding="utf-8").read()
match = re.search(r"cat >\"\$WORK/vm-test.service\" <<'EOF'\n(.*?)\nEOF\n", source, re.DOTALL)
assert match
unit = configparser.ConfigParser(strict=False)
unit.read_string(match.group(1))
assert unit["Service"]["StandardOutput"] == "tty"
assert unit["Service"]["StandardError"] == "tty"
assert unit["Service"]["TTYPath"] == "/dev/ttyS0"
assert "journal+console" not in source
assert "timeout --signal=TERM --kill-after=30s 2400s" in source
PY
}

@test "guest diagnostics bound process and service evidence collection" {
    python3 - "$VM_GUEST" <<'PY'
import sys
source = open(sys.argv[1], encoding="utf-8").read()
assert "timeout 3s ps -eo" in source
assert "timeout 2s systemctl is-active" in source
assert "timeout 10s journalctl" in source
assert "timeout 20s python3" in source
PY
}

@test "traffic phases reuse one topology per boot and recreate only after reboot" {
    make_script <<'SCRIPT'
export BEARNET_VM_GUEST_SOURCE_ONLY=1
source "$VM_GUEST"
SETUP_COUNT=0
TRAFFIC_COUNT=0
setup_topology() {
    SETUP_COUNT=$((SETUP_COUNT + 1))
}
assert_ip_traffic() {
    TRAFFIC_COUNT=$((TRAFFIC_COUNT + 1))
}
run_traffic
run_traffic
printf 'before-reboot setups=%s traffic=%s\n' "$SETUP_COUNT" "$TRAFFIC_COUNT"
[[ $SETUP_COUNT -eq 1 && $TRAFFIC_COUNT -eq 4 ]]
VM_TOPOLOGY_READY=0
run_traffic
printf 'after-reboot setups=%s traffic=%s\n' "$SETUP_COUNT" "$TRAFFIC_COUNT"
[[ $SETUP_COUNT -eq 2 && $TRAFFIC_COUNT -eq 6 ]]
SCRIPT
    run_script
    if [[ $status -ne 0 ]]; then
        printf '%s\n' "$output" >&2
    fi
    [ "$status" -eq 0 ]
}

@test "update VM acceptance requires recovery, original profile, quota and restore checkpoints" {
    cat >"$VM_LOG" <<'LOG'
VM_STAGE=clean-install-start
UPDATE_STAGE=pending-bootstrap-reissued
CONTROL_STAGE=bootstrap-login-ok
CONTROL_STAGE=profile-issued
VM_STAGE=initial-traffic-ok
UPDATE_STAGE=preflight-ok
UPDATE_STAGE=migration-recovery-ok
UPDATE_STAGE=health-recovery-ok
UPDATE_STAGE=updated-profile-and-quota-ok
UPDATE_STAGE=rolled-back-profile-and-quota-ok
UPDATE_STAGE=restored-profile-and-quota-ok
VM_ACCEPTANCE=PASS
LOG
    for _ in {1..4}; do
        printf '%s\n' VM_TRAFFIC=udp-only-IP-OK VM_TRAFFIC=https-only-IP-OK >>"$VM_LOG"
    done
    make_script <<'SH'
export BEARNET_VM_RUNNER_SOURCE_ONLY=1
source "$VM_RUNNER"
validate_console "$VM_LOG" update-rollback
SH
    run_script
    [ "$status" -eq 0 ]
    sed -i '/^UPDATE_STAGE=health-recovery-ok$/d' "$VM_LOG"
    run_script
    [ "$status" -ne 0 ]
}

@test "VM matrix preflight records every required check without claiming a PASS" {
    local matrix="$BATS_TEST_DIRNAME/../../tests/vm/run-matrix.sh"
    export BEARNET_VM_REPORT_ROOT="$BATS_TEST_TMPDIR/reports"
    run "$matrix" --preflight
    [ "$status" -eq 22 ]
    local reports=("$BEARNET_VM_REPORT_ROOT"/matrix.*/results.tsv)
    [ "${#reports[@]}" -eq 1 ]
    python3 - "${reports[0]}" <<'PY'
import csv
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    rows = list(csv.DictReader(stream, delimiter="\t"))
targets = {
    f"{os_version}/{arch}"
    for os_version in ("ubuntu-24.04", "debian-13")
    for arch in ("x86_64", "arm64")
}
checks = set("fresh-install rerun no-domain reboot fresh-domain dns-correction acme-retry port-conflict update rollback restore".split())
assert {(row["target"], row["check"]) for row in rows} == {(t, c) for t in targets for c in checks}
assert len(rows) == len(targets) * len(checks)
assert all(row["result"] == "UNVERIFIED" for row in rows)
PY

    run "$matrix" --preflight --target debian-13/arm64 --target debian-13/arm64
    [ "$status" -eq 2 ]
    run "$matrix" --preflight --target ubuntu-22.04/x86_64
    [ "$status" -eq 2 ]
    run "$matrix" --preflight --target ubuntu-26.04/arm64
    [ "$status" -eq 2 ]
}

@test "VM matrix never counts evidence for another architecture or without DNS correction" {
    cat >"$VM_LOG" <<'LOG'
VM_TARGET=debian-13/arm64
VM_TRUST=ephemeral-test-only-not-production
VM_STAGE=clean-install-start
CONTROL_STAGE=bootstrap-login-ok
CONTROL_STAGE=profile-issued
VM_STAGE=dns-corrected
VM_STAGE=domain-certificate-ok
VM_STAGE=admin-web-assets-ok
VM_STAGE=runtime-profiles-visible
VM_STAGE=initial-traffic-ok
VM_TRAFFIC=udp-only-IP-OK
VM_TRAFFIC=https-only-IP-OK
VM_ACCEPTANCE=PASS
LOG
    make_script <<'SCRIPT'
export BEARNET_VM_RUNNER_SOURCE_ONLY=1
source "$VM_RUNNER"
validate_console "$VM_LOG" fresh-domain debian-13/arm64
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    sed -i '/VM_STAGE=dns-corrected/d' "$VM_LOG"
    run_script
    [ "$status" -ne 0 ]
    printf 'VM_STAGE=dns-corrected\n' >>"$VM_LOG"
    sed -i 's|debian-13/arm64|debian-13/x86_64|' "$VM_LOG"
    run_script
    [ "$status" -ne 0 ]
}

@test "a runner killed after guest startup reports missing evidence instead of a guest failure" {
    local prepared="$BATS_TEST_TMPDIR/prepared"
    local bin="$BATS_TEST_TMPDIR/bin"
    mkdir -p "$prepared" "$bin"
    printf 'sha256:%064d\n' 1 >"$prepared/image-id"
    cat >"$bin/docker" <<'DOCKER'
#!/usr/bin/env bash
printf 'VM_STAGE=clean-install-start\n'
if [[ ${REPORT_GUEST_FAILURE:-0} == 1 ]]; then
    printf 'VM_ACCEPTANCE=FAIL\n'
fi
exit 137
DOCKER
    chmod 755 "$bin/docker"
    run env PATH="$bin:$PATH" "$VM_RUNNER" --scenario fresh-no-domain --prepared "$prepared"
    [ "$status" -eq 22 ]
    [[ $output == *'UNVERIFIED: VM runner stopped'* ]]

    run env PATH="$bin:$PATH" REPORT_GUEST_FAILURE=1 "$VM_RUNNER" \
        --scenario fresh-no-domain --prepared "$prepared"
    [ "$status" -eq 1 ]
    [[ $output == *'FAIL: acceptance did not complete'* ]]
}
