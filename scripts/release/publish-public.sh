#!/usr/bin/env bash

set -Eeuo pipefail
umask 077

PROJECT_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
# shellcheck source=/dev/null
source "$PROJECT_ROOT/installer/lib/verify.sh"
WORK=''
GNUPG_WORK=''
FINAL_RELEASE=''
RELEASE_INSTALLED=0
PUBLISHED=0

cleanup() {
    local status=$?
    if [[ -n $GNUPG_WORK && -d $GNUPG_WORK && ! -L $GNUPG_WORK ]]; then
        gpgconf --homedir "$GNUPG_WORK" --kill gpg-agent >/dev/null 2>&1 || true
        rm -rf -- "$GNUPG_WORK"
    fi
    if [[ -n $WORK && -d $WORK && ! -L $WORK ]]; then
        rm -rf -- "$WORK"
    fi
    if [[ $RELEASE_INSTALLED -eq 1 && $PUBLISHED -eq 0 && -n $FINAL_RELEASE && -d $FINAL_RELEASE && ! -L $FINAL_RELEASE ]]; then
        rm -rf -- "$FINAL_RELEASE"
    fi
    return "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 131' QUIT
trap 'exit 143' TERM

fail() {
    printf 'Ошибка: %s\n' "$1" >&2
    return 1
}

usage() {
    printf '%s\n' 'Использование: publish-public.sh --dry-run --staging DIR --public-root DIR' >&2
}

verify_checksums() {
    local trusted_keyring
    local manifest_fingerprint
    local checksums_fingerprint
    local public_files=("$@")

    if [[ ${BEARNET_RELEASE_TEST_MODE:-} == 1 ]]; then
        trusted_keyring=${BEARNET_RELEASE_KEYRING:-}
    else
        trusted_keyring="$PROJECT_ROOT/installer/keys/bearnet-release-public.asc"
    fi
    if [[ -z $trusted_keyring || ! -f $trusted_keyring || -L $trusted_keyring ]]; then
        fail "доверенный ключ checksums не настроен"
        return 1
    fi
    GNUPG_WORK=$(mktemp -d /tmp/bearnet-publish-gpg.XXXXXXXX) || return 1
    chmod 700 "$GNUPG_WORK"
    if ! gpg --homedir "$GNUPG_WORK" --batch --quiet --no-default-keyring \
        --keyring "$GNUPG_WORK/trustedkeys.kbx" --import "$trusted_keyring" >/dev/null 2>&1; then
        fail "не удалось подготовить доверенный ключ checksums"
        return 1
    fi

    detached_signer() {
        local input=$1
        local signature=$2
        local status_file=$3
        local fingerprint
        if ! gpgv --homedir "$GNUPG_WORK" --status-fd 3 -- "$signature" "$input" \
            3> "$status_file" >/dev/null 2>&1; then
            return 1
        fi
        fingerprint=$(awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" { print $3 }' "$status_file")
        [[ $fingerprint =~ ^[A-F0-9]{40}$ ]] || return 1
        printf '%s\n' "$fingerprint"
    }

    if ! manifest_fingerprint=$(detached_signer \
        "$WORK/protected/manifest.json" "$WORK/protected/manifest.json.asc" "$WORK/manifest.status") ||
        ! checksums_fingerprint=$(detached_signer \
            "$WORK/protected/SHA256SUMS" "$WORK/protected/SHA256SUMS.asc" "$WORK/checksums.status") ||
        [[ $manifest_fingerprint != "$checksums_fingerprint" ]]; then
        fail "подпись SHA256SUMS не принадлежит доверенному подписанту манифеста"
        return 1
    fi
    python3 - "$WORK/protected/SHA256SUMS" "$WORK/release" "${public_files[@]}" <<'PY'
import hashlib
import re
import sys
from pathlib import Path

checksums = Path(sys.argv[1])
release = Path(sys.argv[2])
expected = set(sys.argv[3:]) - {"manifest.json.asc", "SHA256SUMS", "SHA256SUMS.asc"}
actual = {}
try:
    lines = checksums.read_text(encoding="utf-8").splitlines()
except (OSError, UnicodeError):
    sys.exit(1)
for line in lines:
    match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._/-]*)", line)
    if match is None:
        sys.exit(1)
    digest, name = match.groups()
    if name.startswith("/") or ".." in Path(name).parts or name in actual:
        sys.exit(1)
    actual[name] = digest
if set(actual) != expected:
    sys.exit(1)
for name, digest in actual.items():
    path = release / name
    if not path.is_file() or path.is_symlink():
        sys.exit(1)
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        sys.exit(1)
PY
}

main() {
    local dry_run=0
    local staging=''
    local public_root=''
    local public_files=(
        README.md
        install.sh
        manifest.json
        manifest.json.asc
        SHA256SUMS
        SHA256SUMS.asc
        bearnet-linux-x86_64.tar.gz
        bearnet-linux-arm64.tar.gz
        keys/bearnet-release-public.asc
    )
    local path
    local version
    local input_size
    local interrupted=0

    while [[ $# -gt 0 ]]; do
        case $1 in
            --dry-run)
                dry_run=1
                shift
                ;;
            --staging|--public-root)
                [[ $# -ge 2 ]] || { usage; return 2; }
                if [[ $1 == --staging ]]; then
                    staging=$2
                else
                    public_root=$2
                fi
                shift 2
                ;;
            *)
                usage
                return 2
                ;;
        esac
    done
    if [[ $dry_run -ne 1 ]]; then
        fail "разрешен только явный локальный --dry-run; публикация не выполняется"
        return 2
    fi
    if [[ -z ${RELEASE_UPLOAD_TOKEN:-} ]]; then
        fail "RELEASE_UPLOAD_TOKEN не настроен; публикация не выполняется"
        return 1
    fi
    if [[ -z $staging || -z $public_root || $staging != /* || $public_root != /* || $public_root == / ]]; then
        usage
        return 2
    fi
    if [[ ! -d $staging || -L $staging ]]; then
        fail "приватный staging должен быть обычным каталогом"
        return 1
    fi
    if [[ -f $staging/bearnet-macos-universal.tar.gz && ! -L $staging/bearnet-macos-universal.tar.gz ]]; then
        public_files+=(bearnet-macos-universal.tar.gz)
    fi
    python3 - "$staging" "${public_files[@]}" <<'PY'
import os
import stat
import sys

root = os.path.abspath(sys.argv[1])
allowed = set(sys.argv[2:])
required = allowed - {"bearnet-macos-universal.tar.gz"}
actual = set()
for directory, subdirectories, files in os.walk(root, followlinks=False):
    relative_directory = os.path.relpath(directory, root)
    for name in subdirectories:
        path = os.path.join(directory, name)
        if os.path.islink(path):
            sys.exit(1)
        relative = os.path.normpath(os.path.join(relative_directory, name))
        if relative not in {"keys", "."}:
            sys.exit(1)
    for name in files:
        path = os.path.join(directory, name)
        relative = os.path.normpath(os.path.join(relative_directory, name))
        mode = os.lstat(path).st_mode
        if not stat.S_ISREG(mode) or relative not in allowed:
            sys.exit(1)
        actual.add(relative)
if not required.issubset(actual) or actual != allowed:
    sys.exit(1)
PY

    if [[ -e $public_root/current && ! -L $public_root/current ]]; then
        fail "current должен быть символической ссылкой или отсутствовать"
        return 1
    fi
    mkdir -p -- "$public_root"
    if [[ ! -d $public_root || -L $public_root ]]; then
        fail "локальный public-root недопустим"
        return 1
    fi
    if [[ -e $public_root/releases && ( ! -d $public_root/releases || -L $public_root/releases ) ]]; then
        fail "каталог releases недопустим"
        return 1
    fi
    mkdir -p -- "$public_root/releases"
    WORK=$(mktemp -d "$public_root/.bearnet-publish.XXXXXXXX") || return 1
    chmod 700 "$WORK"
    mkdir -p "$WORK/release/keys" "$WORK/protected"
    for path in "${public_files[@]}"; do
        cp -- "$staging/$path" "$WORK/release/$path"
    done
    chmod 755 "$WORK/release/install.sh"
    chmod 644 "$WORK/release/README.md" "$WORK/release/SHA256SUMS" \
        "$WORK/release"/*.tar.gz "$WORK/release/keys/bearnet-release-public.asc"

    if ! head -c 65537 -- "$WORK/release/manifest.json" > "$WORK/protected/manifest.json" ||
        ! head -c 65537 -- "$WORK/release/manifest.json.asc" > "$WORK/protected/manifest.json.asc" ||
        ! head -c 65537 -- "$WORK/release/SHA256SUMS" > "$WORK/protected/SHA256SUMS" ||
        ! head -c 65537 -- "$WORK/release/SHA256SUMS.asc" > "$WORK/protected/SHA256SUMS.asc"; then
        fail "не удалось защитить копии манифеста, checksums и подписей"
        return 1
    fi
    chmod 600 "$WORK/protected/manifest.json" "$WORK/protected/manifest.json.asc" \
        "$WORK/protected/SHA256SUMS" "$WORK/protected/SHA256SUMS.asc"
    for path in manifest.json manifest.json.asc SHA256SUMS SHA256SUMS.asc; do
        input_size=$(wc -c < "$WORK/protected/$path")
        [[ $input_size -le 65536 ]] || { fail "подписанные метаданные превышают допустимый размер"; return 1; }
    done
    if ! verify_manifest "$WORK/protected/manifest.json" "$WORK/protected/manifest.json.asc" >/dev/null 2>&1; then
        fail "подпись или схема манифеста не прошла проверку"
        return 1
    fi
    version=$(python3 - "$WORK/protected/manifest.json" "$WORK/release" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

protected = Path(sys.argv[1])
release = Path(sys.argv[2])
with protected.open(encoding="utf-8") as stream:
    manifest = json.load(stream)
for artifact in manifest["artifacts"]:
    path = release / artifact["name"]
    data = path.read_bytes()
    if len(data) != artifact["size"] or hashlib.sha256(data).hexdigest() != artifact["sha256"]:
        sys.exit(1)
print(manifest["version"])
PY
    ) || { fail "целостность скопированных артефактов не подтверждена"; return 1; }
    verify_checksums "${public_files[@]}" || {
        fail "целостность публичных файлов не подтверждена"
        return 1
    }
    FINAL_RELEASE="$public_root/releases/$version"
    if [[ -e $FINAL_RELEASE || -L $FINAL_RELEASE ]]; then
        fail "эта версия уже существует в локальном назначении"
        return 1
    fi

    mv -T -- "$WORK/release" "$FINAL_RELEASE"
    RELEASE_INSTALLED=1
    ln -s "releases/$version" "$WORK/current"
    trap 'interrupted=129' HUP
    trap 'interrupted=130' INT
    trap 'interrupted=131' QUIT
    trap 'interrupted=143' TERM
    mv -fT -- "$WORK/current" "$public_root/current"
    PUBLISHED=1
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 131' QUIT
    trap 'exit 143' TERM
    if [[ $interrupted -ne 0 ]]; then
        return "$interrupted"
    fi
    printf 'Локальная dry-run копия beta-релиза %s подготовлена; внешняя публикация не выполнялась.\n' "$version"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
