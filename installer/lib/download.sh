#!/usr/bin/env bash

BEARNET_DOWNLOAD_LIB_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=/dev/null
source "$BEARNET_DOWNLOAD_LIB_DIR/verify.sh"

download_verified_release() (
    local version=${1-}
    local destination=${2-}
    local base_url=${BEARNET_RELEASE_BASE_URL-}
    local architecture=${BEARNET_ARCH-}
    local semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
    local work=''
    local incoming_manifest
    local incoming_signature
    local protected_manifest
    local protected_signature
    local input_size
    local metadata
    local artifact_name
    local artifact_sha256
    local artifact_size
    local artifact_temporary
    local artifact_destination
    local actual_size
    local actual_sha256

    download_error() {
        printf 'Ошибка: %s\n' "$1" >&2
    }

    # shellcheck disable=SC2317
    download_cleanup() {
        if [[ -n $work && $work == "$destination"/.bearnet-download.* && -d $work && ! -L $work ]]; then
            rm -rf -- "$work"
        fi
    }

    download_file() {
        local url=$1
        local output=$2
        local maximum_size=$3
        if ! curl -q --silent --fail \
            --proto '=https' --proto-redir '=https' \
            --connect-timeout 5 --max-time 60 \
            --speed-limit 1 --speed-time 30 \
            --max-filesize "$maximum_size" \
            --output "$output" --url "$url" >/dev/null 2>&1; then
            download_error "не удалось безопасно загрузить файл релиза"
            return 1
        fi
        if [[ ! -f $output || -L $output ]]; then
            download_error "загруженный файл не является обычным файлом"
            return 1
        fi
    }

    trap download_cleanup EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 131' QUIT
    trap 'exit 143' TERM

    if [[ $# -ne 2 ]]; then
        download_error "ожидаются версия и существующий каталог назначения"
        return 2
    fi
    if [[ ${#version} -gt 64 || ! $version =~ $semver ]]; then
        download_error "недопустимая версия релиза"
        return 2
    fi
    if [[ -z $destination || $destination != /* || $destination == / || ! -d $destination || -L $destination || ! -w $destination ]]; then
        download_error "каталог назначения должен быть существующим абсолютным путем без символической ссылки"
        return 2
    fi
    if [[ $architecture != x86_64 && $architecture != arm64 ]]; then
        download_error "сначала определите нормализованную архитектуру x86_64 или arm64"
        return 20
    fi
    if ! command -v curl >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1 || ! command -v sha256sum >/dev/null 2>&1; then
        download_error "для загрузки требуются curl, python3 и sha256sum"
        return 1
    fi
    if ! base_url=$(python3 - "$base_url" 2>/dev/null <<'PY'
import sys
from urllib.parse import urlsplit

raw = sys.argv[1]
try:
    if not 1 <= len(raw) <= 2048 or any(ord(character) < 32 or ord(character) == 127 for character in raw):
        raise ValueError("invalid URL")
    if "\\" in raw or any(character.isspace() for character in raw):
        raise ValueError("invalid URL")
    parsed = urlsplit(raw)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("HTTPS required")
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise ValueError("invalid URL authority")
    _ = parsed.port
    if any(segment in (".", "..") for segment in parsed.path.split("/")):
        raise ValueError("invalid URL path")
except ValueError:
    sys.exit(1)
print(raw.rstrip("/"))
PY
    ); then
        download_error "не настроен безопасный HTTPS адрес релиза"
        return 1
    fi

    work=$(mktemp -d "$destination/.bearnet-download.XXXXXXXX") || {
        download_error "не удалось создать временный каталог в файловой системе назначения"
        return 1
    }
    chmod 700 "$work" || return 1
    mkdir -m 700 "$work/incoming" "$work/protected" || return 1
    incoming_manifest="$work/incoming/manifest.json"
    incoming_signature="$work/incoming/manifest.json.asc"
    protected_manifest="$work/protected/manifest.json"
    protected_signature="$work/protected/manifest.json.asc"

    download_file "$base_url/$version/manifest.json" "$incoming_manifest" 65536 || return 1
    download_file "$base_url/$version/manifest.json.asc" "$incoming_signature" 65536 || return 1
    if ! head -c 65537 -- "$incoming_manifest" > "$protected_manifest" 2>/dev/null ||
        ! head -c 65537 -- "$incoming_signature" > "$protected_signature" 2>/dev/null; then
        download_error "не удалось создать защищенные копии манифеста и подписи"
        return 1
    fi
    chmod 600 "$protected_manifest" "$protected_signature" || return 1
    input_size=$(wc -c < "$protected_manifest") || return 1
    if ((input_size > 65536)); then
        download_error "манифест превышает допустимый размер"
        return 1
    fi
    input_size=$(wc -c < "$protected_signature") || return 1
    if ((input_size > 65536)); then
        download_error "подпись превышает допустимый размер"
        return 1
    fi

    if ! verify_manifest "$protected_manifest" "$protected_signature" >/dev/null 2>&1; then
        download_error "подпись или схема манифеста не прошла проверку"
        return 1
    fi
    if ! metadata=$(python3 - "$protected_manifest" "$version" "$architecture" 2>/dev/null <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    manifest = json.load(stream)
if manifest["version"] != sys.argv[2]:
    sys.exit(1)
artifacts = [
    artifact
    for artifact in manifest["artifacts"]
    if artifact["os"] == "linux" and artifact["arch"] == sys.argv[3]
]
if len(artifacts) != 1:
    sys.exit(1)
artifact = artifacts[0]
print(f'{artifact["name"]}\t{artifact["sha256"]}\t{artifact["size"]}')
PY
    ); then
        download_error "подписанный манифест не содержит запрошенную версию и архитектуру"
        return 1
    fi
    IFS=$'\t' read -r artifact_name artifact_sha256 artifact_size <<< "$metadata"
    artifact_destination="$destination/$artifact_name"
    if [[ -L $artifact_destination || ( -e $artifact_destination && ! -f $artifact_destination ) ]]; then
        download_error "назначение артефакта должно быть обычным файлом без символических ссылок"
        return 1
    fi

    artifact_temporary="$work/artifact"
    download_file "$base_url/$version/$artifact_name" "$artifact_temporary" "$artifact_size" || return 1
    actual_size=$(wc -c < "$artifact_temporary") || return 1
    if [[ $actual_size != "$artifact_size" ]]; then
        download_error "размер загруженного артефакта не совпадает с подписанным манифестом"
        return 1
    fi
    actual_sha256=$(sha256sum -- "$artifact_temporary") || return 1
    actual_sha256=${actual_sha256%% *}
    if [[ $actual_sha256 != "$artifact_sha256" ]]; then
        download_error "SHA-256 загруженного артефакта не совпадает с подписанным манифестом"
        return 1
    fi
    if ! chmod 600 "$artifact_temporary" || ! mv -fT -- "$artifact_temporary" "$artifact_destination"; then
        download_error "не удалось атомарно установить проверенный артефакт"
        return 1
    fi
    return 0
)
