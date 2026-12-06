#!/usr/bin/env bash

set -Eeuo pipefail
umask 077

PROJECT_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
WORK=''
GNUPG_WORK=''

cleanup() {
    if [[ -n $GNUPG_WORK && -d $GNUPG_WORK && ! -L $GNUPG_WORK ]]; then
        gpgconf --homedir "$GNUPG_WORK" --kill gpg-agent >/dev/null 2>&1 || true
        rm -rf -- "$GNUPG_WORK"
    fi
    if [[ -n $WORK && -d $WORK && ! -L $WORK ]]; then
        rm -rf -- "$WORK"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
    printf 'Ошибка: %s\n' "$1" >&2
    return 1
}

usage() {
    printf '%s\n' 'Использование: sign-manifest.sh --version VERSION --artifacts DIR --output NEW_DIR' >&2
}

validate_version() {
    local version=$1
    local semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
    [[ ${#version} -le 64 && $version =~ $semver ]]
}

sign_detached() {
    local fingerprint=$1
    local input=$2
    local output=$3
    if ! printf '%s\n' "$RELEASE_SIGNING_PASSPHRASE" |
        gpg --homedir "$GNUPG_WORK" --batch --quiet --yes \
            --pinentry-mode loopback --passphrase-fd 0 \
            --local-user "$fingerprint" --armor --detach-sign \
            --output "$output" "$input" >/dev/null 2>&1; then
        fail "не удалось создать отсоединенную подпись"
        return 1
    fi
}

main() {
    local version=''
    local artifacts=''
    local output=''
    local parent
    local public
    local artifact
    local fingerprint
    local secret_key_count
    : "${SOURCE_DATE_EPOCH:=0}"
    export SOURCE_DATE_EPOCH

    while [[ $# -gt 0 ]]; do
        case $1 in
            --version|--artifacts|--output)
                [[ $# -ge 2 ]] || { usage; return 2; }
                case $1 in
                    --version) version=$2 ;;
                    --artifacts) artifacts=$2 ;;
                    --output) output=$2 ;;
                esac
                shift 2
                ;;
            *)
                usage
                return 2
                ;;
        esac
    done
    if ! validate_version "$version" || [[ -z $artifacts || -z $output || $output != /* || $output == / ]]; then
        usage
        return 2
    fi
    if [[ ! $SOURCE_DATE_EPOCH =~ ^[0-9]+$ ]]; then
        fail "SOURCE_DATE_EPOCH должен быть неотрицательным целым числом"
        return 2
    fi
    if [[ -z ${RELEASE_SIGNING_KEY:-} ]]; then
        fail "RELEASE_SIGNING_KEY не настроен"
        return 1
    fi
    if [[ -z ${RELEASE_SIGNING_PASSPHRASE:-} ]]; then
        fail "RELEASE_SIGNING_PASSPHRASE не настроен"
        return 1
    fi
    if [[ ! -d $artifacts || -L $artifacts ]]; then
        fail "каталог артефактов недопустим"
        return 1
    fi
    if [[ -e $output || -L $output ]]; then
        fail "каталог подписанного релиза уже существует"
        return 1
    fi
    command -v gpg >/dev/null 2>&1 || { fail "gpg не найден"; return 1; }
    command -v python3 >/dev/null 2>&1 || { fail "python3 не найден"; return 1; }
    for artifact in bearnet-linux-x86_64.tar.gz bearnet-linux-arm64.tar.gz; do
        if [[ ! -f $artifacts/$artifact || -L $artifacts/$artifact ]]; then
            fail "отсутствует обязательный артефакт $artifact"
            return 1
        fi
    done
    if [[ -e $artifacts/bearnet-macos-universal.tar.gz &&
        ( ! -f $artifacts/bearnet-macos-universal.tar.gz || -L $artifacts/bearnet-macos-universal.tar.gz ) ]]; then
        fail "universal macOS артефакт недопустим"
        return 1
    fi

    parent=$(dirname -- "$output")
    mkdir -p -- "$parent"
    WORK=$(mktemp -d "$parent/.bearnet-sign.XXXXXXXX") || return 1
    chmod 700 "$WORK"
    GNUPG_WORK=$(mktemp -d /tmp/bearnet-sign-gpg.XXXXXXXX) || return 1
    chmod 700 "$GNUPG_WORK"
    mkdir -p "$WORK/public/keys"
    public="$WORK/public"

    if ! printf '%s' "$RELEASE_SIGNING_KEY" |
        gpg --homedir "$GNUPG_WORK" --batch --quiet --import >/dev/null 2>&1; then
        fail "не удалось импортировать RELEASE_SIGNING_KEY"
        return 1
    fi
    secret_key_count=$(gpg --homedir "$GNUPG_WORK" --batch --with-colons --list-secret-keys 2>/dev/null |
        awk -F: '$1 == "sec" { count += 1 } END { print count + 0 }')
    fingerprint=$(gpg --homedir "$GNUPG_WORK" --batch --with-colons --list-secret-keys 2>/dev/null |
        awk -F: '$1 == "fpr" { print $10; exit }')
    if [[ $secret_key_count != 1 || ! $fingerprint =~ ^[A-F0-9]{40}$ ]]; then
        fail "RELEASE_SIGNING_KEY должен содержать ровно один секретный ключ"
        return 1
    fi

    for artifact in bearnet-linux-x86_64.tar.gz bearnet-linux-arm64.tar.gz; do
        cp -- "$artifacts/$artifact" "$public/$artifact"
    done
    if [[ -f $artifacts/bearnet-macos-universal.tar.gz ]]; then
        cp -- "$artifacts/bearnet-macos-universal.tar.gz" "$public/bearnet-macos-universal.tar.gz"
    fi
    python3 "$PROJECT_ROOT/scripts/release/embed-installer.py" \
        "$version" "$fingerprint" "$public/install.sh"
    cp -- "$PROJECT_ROOT/release-public/README.md" "$public/README.md"
    chmod 755 "$public/install.sh"
    chmod 644 "$public/README.md" "$public"/*.tar.gz

    python3 - "$public" "$version" <<'PY'
import datetime
import hashlib
import json
import os
import sys
from pathlib import Path

root = Path(sys.argv[1])
version = sys.argv[2]
epoch = int(os.environ["SOURCE_DATE_EPOCH"])
released_at = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
artifacts = []
for arch in ("x86_64", "arm64"):
    path = root / f"bearnet-linux-{arch}.tar.gz"
    data = path.read_bytes()
    artifacts.append({
        "name": path.name,
        "os": "linux",
        "arch": arch,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
    })
manifest = {
    "version": version,
    "channel": "beta",
    "released_at": released_at,
    "artifacts": artifacts,
}
(root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
PY
    chmod 644 "$public/manifest.json"
    sign_detached "$fingerprint" "$public/manifest.json" "$public/manifest.json.asc" || return 1
    gpg --homedir "$GNUPG_WORK" --batch --quiet --armor --export "$fingerprint" \
        > "$public/keys/bearnet-release-public.asc" 2>/dev/null
    chmod 644 "$public/manifest.json.asc" "$public/keys/bearnet-release-public.asc"

    python3 - "$public" <<'PY'
import hashlib
import sys
from pathlib import Path

root = Path(sys.argv[1])
names = [path.name for path in root.glob("*.tar.gz")]
names += [
    "README.md",
    "install.sh",
    "keys/bearnet-release-public.asc",
    "manifest.json",
]
lines = []
for name in sorted(names):
    path = root / name
    if not path.is_file() or path.is_symlink():
        sys.exit(1)
    lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}\n")
(root / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")
PY
    chmod 644 "$public/SHA256SUMS"
    sign_detached "$fingerprint" "$public/SHA256SUMS" "$public/SHA256SUMS.asc" || return 1
    chmod 644 "$public/SHA256SUMS.asc"

    mv -T -- "$public" "$output"
    printf 'Подписанный beta-релиз %s подготовлен в приватном staging.\n' "$version"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
