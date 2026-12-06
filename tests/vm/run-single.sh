#!/usr/bin/env bash
set -Eeuo pipefail

console_text() {
    # QEMU may capture a terminal capability query immediately before a marker.
    LC_ALL=C sed -E $'s/^\033P\\+q[[:xdigit:]]+\033\\\\//' <"$1"
}

validate_console() {
    python3 - <(console_text "$1") "${2:-fresh-install}" "${3:-}" <<'PY'
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    lines = stream.read().splitlines()
required = [
    "VM_STAGE=clean-install-start",
    "CONTROL_STAGE=bootstrap-login-ok",
    "CONTROL_STAGE=profile-issued",
    "VM_STAGE=initial-traffic-ok",
]
scenario, target = sys.argv[2:4]
if target:
    required += [f"VM_TARGET={target}", "VM_TRUST=ephemeral-test-only-not-production"]
    if scenario not in ("fresh-install", "update-rollback"):
        required += ["VM_STAGE=admin-web-assets-ok", "VM_STAGE=runtime-profiles-visible"]
if scenario in ("update-rollback", "restore"):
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
elif scenario in ("fresh-install", "fresh-no-domain"):
    traffic_count = 3
    if scenario == "fresh-no-domain":
        required += ["VM_STAGE=rerun-ok", "VM_STAGE=no-domain-fingerprint-ok", "VM_STAGE=post-rerun-traffic-ok"]
        traffic_count = 4
    required += [
        "CONTROL_STAGE=settings-restart-ok",
        "VM_STAGE=post-settings-traffic-ok",
        "VM_STAGE=rebooted",
        "VM_STAGE=post-reboot-traffic-ok",
    ]
else:
    markers = {
        "fresh-domain": ["dns-corrected", "domain-certificate-ok"],
        "acme-retry": ["acme-failure-contained", "acme-retry-ok", "domain-certificate-ok"],
        "port-conflict": ["port-conflict-preserved-listener"],
        "ipv6-only": ["ipv6-only-network", "ipv6-only-endpoint-ok"],
    }
    if scenario not in markers:
        raise SystemExit("unknown scenario")
    required += [f"VM_STAGE={marker}" for marker in markers[scenario]]
    traffic_count = 1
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

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
# shellcheck source=/dev/null
source "$ROOT/tests/vm/matrix-config.sh"
target=debian-13/x86_64
if [[ ${1:-} == --target && $# -ge 2 ]]; then
    target=$2
    shift 2
fi
matrix_target "$target" || { printf 'Invalid VM target\n' >&2; exit 2; }

scenario=
mode=build-and-run
report=
if [[ $# -eq 2 && $1 == --prepare ]]; then
    mode=prepare
    report=$2
elif [[ $# -ge 2 && $1 == --scenario ]]; then
    scenario=$2
    shift 2
    if [[ $scenario != fresh-install ]]; then
        matrix_checks "$scenario" >/dev/null || exit 2
    fi
    if [[ $# -eq 2 && $1 == --prepared ]]; then
        mode=prepared
        report=$2
    elif [[ $# -ne 0 ]]; then
        exit 2
    fi
else
    printf 'Usage: %s [--target OS-VERSION/ARCH] --scenario NAME [--prepared REPORT_DIR]\n' "$0" >&2
    exit 2
fi

if ! command -v docker >/dev/null || ! command -v python3 >/dev/null; then
    printf 'UNVERIFIED: Docker and Python 3 are required\n' >&2
    exit 22
fi
if [[ -z $report ]]; then
    report_parent=${BEARNET_VM_REPORT_ROOT:-"$ROOT/.superpowers/sdd/2026-11-30-bearnet-04-installer-releases"}
    mkdir -p "$report_parent"
    report=$(mktemp -d "$report_parent/single.XXXXXXXX")
fi
umask 077
printf 'VM_SETUP: %s (%s)\n' "$target" "$report"
if [[ $mode != prepared ]]; then
    mkdir -p -- "$report"
    if ! docker build --progress plain --iidfile "$report/image-id" \
        --build-arg "VM_ARCH=$VM_ARCH" --build-arg "VM_IMAGE_URL=$VM_IMAGE_URL" \
        --build-arg "VM_IMAGE_FILE=$VM_IMAGE_FILE" --build-arg "VM_IMAGE_CHECKSUM=$VM_IMAGE_CHECKSUM" \
        --file "$ROOT/tests/vm/Dockerfile" "$ROOT" >"$report/build.log" 2>&1; then
        printf 'UNVERIFIED: image/artifact setup failed; see %s/build.log\n' "$report" >&2
        exit 22
    fi
fi
if [[ $mode == prepare ]]; then exit 0; fi

console="$report/$scenario.log"
image=$(cat "$report/image-id") || exit 22
[[ $image =~ ^sha256:[a-f0-9]{64}$ ]] || exit 22
status=0
docker run --rm --name "bearnet-matrix-vm-$$" \
    --network bridge --read-only --cap-drop ALL --security-opt no-new-privileges \
    --pids-limit 512 --cpus 2 \
    --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m,mode=1777 \
    --tmpfs /work:rw,exec,nosuid,nodev,size=8g,mode=700 \
    --env HOME=/tmp --env "BEARNET_VM_SCENARIO=$scenario" --env "BEARNET_VM_TARGET=$target" \
    "$image" /usr/local/bin/run-bearnet-vm >"$console" 2>&1 || status=$?

if [[ $status == 0 ]] && validate_console "$console" "$scenario" "$target"; then
    printf 'VM_ACCEPTANCE=PASS (%s %s; ephemeral trust)\n' "$target" "$scenario"
    exit 0
fi
if ! console_text "$console" | tr -d '\r' | grep -Fx 'VM_STAGE=clean-install-start' >/dev/null; then
    printf 'UNVERIFIED: guest did not start acceptance; see %s\n' "$console" >&2
    exit 22
fi
if [[ $status == 124 || $status -ge 128 ]] &&
    ! grep -F 'VM_ACCEPTANCE=FAIL' "$console" >/dev/null; then
    printf 'UNVERIFIED: VM runner stopped before recording a verdict; see %s\n' "$console" >&2
    exit 22
fi
if console_text "$console" | tr -d '\r' | grep -Fx 'VM_PREREQUISITE=unavailable' >/dev/null; then
    printf 'UNVERIFIED: guest fixture prerequisite unavailable; see %s\n' "$console" >&2
    exit 22
fi
printf 'FAIL: acceptance did not complete; see %s\n' "$console" >&2
exit 1
