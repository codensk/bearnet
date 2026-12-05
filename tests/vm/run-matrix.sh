#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
# shellcheck source=/dev/null
source "$ROOT/tests/vm/matrix-config.sh"
scenarios=(fresh-no-domain fresh-domain acme-retry port-conflict ipv6-only restore)
targets=()
run=1
while (($#)); do
    case $1 in
        --target)
            if [[ $# -lt 2 ]] || ! matrix_target "$2"; then
                printf 'Invalid matrix target\n' >&2
                exit 2
            fi
            if [[ -n ${targets[0]:-} ]]; then
                for selected in "${targets[@]}"; do
                    if [[ $selected == "$2" ]]; then
                        printf 'Duplicate matrix target: %s\n' "$2" >&2
                        exit 2
                    fi
                done
            fi
            targets+=("$2")
            shift 2
            ;;
        --preflight) run=0; shift ;;
        *) printf 'Usage: %s [--preflight] [--target OS-VERSION/ARCH ...]\n' "$0" >&2; exit 2 ;;
    esac
done
if [[ -z ${targets[0]:-} ]]; then
    for arch in x86_64 arm64; do
        for version in "${BEARNET_SUPPORTED_UBUNTU_VERSIONS[@]}"; do
            targets+=("ubuntu-$version/$arch")
        done
        for version in "${BEARNET_SUPPORTED_DEBIAN_VERSIONS[@]}"; do
            targets+=("debian-$version/$arch")
        done
    done
fi
report_parent=${BEARNET_VM_REPORT_ROOT:-"$ROOT/.superpowers/sdd/2026-11-30-bearnet-04-installer-releases"}
mkdir -p -- "$report_parent"
report=$(mktemp -d "$report_parent/matrix.XXXXXXXX")
printf 'VM_REPORT=%s\n' "$report" >&2
{
    printf 'target\tcheck\tresult\tevidence\n'
    for target in "${targets[@]}"; do
        for scenario in "${scenarios[@]}"; do
            while IFS= read -r check; do
                printf '%s\t%s\tUNVERIFIED\tnot-run\n' "$target" "$check"
            done < <(matrix_checks "$scenario")
        done
    done
} >"$report/results.tsv"
ready=1
reason=
runner="$ROOT/tests/vm/run-single.sh"
if [[ $run == 0 ]]; then
    ready=0
    reason=preflight-only
elif ! command -v python3 >/dev/null || ! command -v docker >/dev/null; then
    ready=0
    reason=missing-runner
elif ! docker info --format '{{.ServerVersion}}' >"$report/docker.log" 2>&1; then
    ready=0
    reason=docker-unavailable
fi

if [[ $ready == 1 ]]; then
    snapshot=$(mktemp -d "${TMPDIR:-/tmp}/bearnet-matrix-source.XXXXXXXX")
    trap 'rm -rf -- "$snapshot"' EXIT
    tar -C "$ROOT" --exclude='./web/node_modules' --exclude='./web/dist' -cf - \
        ./.dockerignore ./Cargo.toml ./Cargo.lock ./rust-toolchain.toml \
        ./crates ./deploy ./installer ./scripts ./tests ./web | tar -C "$snapshot" -xf -
    runner="$snapshot/tests/vm/run-single.sh"
fi

for target in "${targets[@]}"; do
    target_dir="$report/${target//\//-}"
    mkdir -p "$target_dir"
    target_ready=$ready
    target_reason=$reason
    if [[ $target_ready == 1 ]]; then
        if ! "$runner" --target "$target" --prepare "$target_dir" >&2; then
            target_ready=0
            target_reason=image-or-artifact-unavailable
        fi
    fi
    for scenario in "${scenarios[@]}"; do
        if [[ $target_ready == 0 ]]; then
            result=UNVERIFIED
            evidence=$target_reason
        else
            status=0
            "$runner" --target "$target" --scenario "$scenario" \
                --prepared "$target_dir" >&2 || status=$?
            case $status in
                0) result=PASS ;;
                22) result=UNVERIFIED ;;
                *) result=FAIL ;;
            esac
            evidence="${target//\//-}/$scenario.log"
        fi
        checks=$(matrix_checks "$scenario")
        awk -F '\t' -v target="$target" -v checks="${checks//$'\n'/ }" -v result="$result" -v evidence="$evidence" '
            BEGIN { OFS = FS; split(checks, labels, " "); for (i in labels) selected[labels[i]] = 1 }
            $1 == target && ($2 in selected) { $3 = result; $4 = evidence }
            { print }
        ' "$report/results.tsv" >"$report/results.next.tsv"
        mv -f "$report/results.next.tsv" "$report/results.tsv"
        while IFS= read -r check; do
            printf '%s\t%s\t%s\t%s\n' "$target" "$check" "$result" "$evidence"
        done <<<"$checks"
    done
done
if grep -q $'\tFAIL\t' "$report/results.tsv"; then exit 1; fi
if grep -q $'\tUNVERIFIED\t' "$report/results.tsv"; then exit 22; fi
