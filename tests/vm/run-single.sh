#!/usr/bin/env bash
set -Eeuo pipefail

validate_console() {
    python3 - "$1" "${2:-fresh-install}" <<'PY'
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    lines = stream.read().splitlines()
required = [
    "VM_STAGE=clean-install-start",
    "CONTROL_STAGE=bootstrap-login-ok",
    "CONTROL_STAGE=profile-issued",
    "VM_STAGE=initial-traffic-ok",
]
if sys.argv[2] == "update-rollback":
    required += [
        "UPDATE_STAGE=pending-bootstrap-reissued",
        "UPDATE_STAGE=preflight-ok",
        "UPDATE_STAGE=migration-recovery-ok",
        "UPDATE_STAGE=health-recovery-ok",
        "UPDATE_STAGE=updated-profile-and-quota-ok",
        "UPDATE_STAGE=rolled-back-profile-and-quota-ok",
        "UPDATE_STAGE=restored-profile-and-quota-ok",
    ]
    traffic_count = 4
else:
    required += [
        "CONTROL_STAGE=settings-restart-ok",
        "VM_STAGE=post-settings-traffic-ok",
        "VM_STAGE=rebooted",
        "VM_STAGE=post-reboot-traffic-ok",
    ]
    traffic_count = 3
if any(lines.count(marker) != 1 for marker in required):
    raise SystemExit("required VM stage marker is missing or duplicated")
for transport in ("udp", "https"):
    if lines.count(f"VM_TRAFFIC={transport}-only-IP-OK") != traffic_count:
        raise SystemExit("required traffic markers are incomplete")
if lines.count("VM_ACCEPTANCE=PASS") != 1:
    raise SystemExit("exactly one exact VM_ACCEPTANCE=PASS line is required")
if any("VM_ACCEPTANCE=FAIL" in line for line in lines):
    raise SystemExit("VM reported FAIL")
PY
}

if [[ ${BEARNET_VM_RUNNER_SOURCE_ONLY:-0} == 1 ]]; then
    return 0
fi

if [[ $# -ne 2 || $1 != --scenario || ( $2 != fresh-install && $2 != update-rollback ) ]]; then
    printf 'usage: %s --scenario fresh-install|update-rollback\n' "$0" >&2
    exit 2
fi
command -v docker >/dev/null 2>&1 || {
    printf 'UNVERIFIED: local Docker is required for disposable QEMU TCG\n' >&2
    exit 22
}
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
REPORT_DIR="$ROOT/.superpowers/sdd/2026-11-30-bearnet-04-installer-releases"
mkdir -p -- "$REPORT_DIR"
SCENARIO=$2
BUILD_LOG="$REPORT_DIR/vm-$SCENARIO-build.log"
CONSOLE_LOG="$REPORT_DIR/vm-$SCENARIO.log"
if [[ $SCENARIO == fresh-install ]]; then
    CONSOLE_LOG="$REPORT_DIR/vm-task6-fresh-install.log"
fi
IMAGE=bearnet-task6-vm:local

printf 'VM_SETUP: bounded dependency/image build and actual x86_64 Rust release build\n'
if ! docker build --progress plain --tag "$IMAGE" \
    --file "$ROOT/tests/vm/Dockerfile" "$ROOT" >"$BUILD_LOG" 2>&1; then
    printf 'UNVERIFIED: VM image setup failed; see %s\n' "$BUILD_LOG" >&2
    exit 1
fi

set +e
docker run --rm --name "bearnet-task6-vm-$$" \
    --network bridge --read-only --cap-drop ALL --security-opt no-new-privileges \
    --pids-limit 512 --cpus 2 \
    --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m,mode=1777 \
    --tmpfs /work:rw,exec,nosuid,nodev,size=8g,mode=700 \
    --env HOME=/tmp --env "BEARNET_VM_SCENARIO=$SCENARIO" \
    "$IMAGE" /usr/local/bin/run-bearnet-vm >"$CONSOLE_LOG" 2>&1
status=$?
set -e
if [[ $status -ne 0 ]]; then
    printf 'UNVERIFIED: QEMU exited with status %s before a verified PASS; see %s\n' \
        "$status" "$CONSOLE_LOG" >&2
    exit "$status"
fi
if ! validate_console "$CONSOLE_LOG" "$SCENARIO"; then
    printf 'UNVERIFIED: VM scenario marker matrix is invalid; see %s\n' "$CONSOLE_LOG" >&2
    exit 1
fi
printf 'VM_ACCEPTANCE=PASS (local x86_64 QEMU TCG; not public-release evidence)\n'
