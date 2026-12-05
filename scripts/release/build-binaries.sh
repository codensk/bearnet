#!/usr/bin/env bash

set -Eeuo pipefail
umask 077

PROJECT_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
PACKAGES=(bearnet-server bearnet-control bearnet-gateway bearnet-helper)
WORK=''

cleanup() {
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
    printf '%s\n' 'Использование: build-binaries.sh --platform PLATFORM --output DIR --version VERSION [--x86_64-dir DIR --arm64-dir DIR]' >&2
}

validate_version() {
    local version=$1
    local semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
    [[ ${#version} -le 64 && $version =~ $semver ]]
}

package_binaries() {
    local binary_directory=$1
    local archive=$2
    python3 - "$binary_directory" "$archive" <<'PY'
import gzip
import os
import sys
import tarfile

binary_directory, archive = sys.argv[1:]
epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
names = sorted([
    "bearnet-server",
    "bearnet-control",
    "bearnet-gateway",
    "bearnet-helper",
])
with open(archive, "wb") as raw:
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=epoch) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as bundle:
            for name in names:
                path = os.path.join(binary_directory, name)
                member = tarfile.TarInfo("bearnet/" + name)
                member.size = os.stat(path).st_size
                member.mtime = epoch
                member.mode = 0o755
                member.uid = member.gid = 0
                member.uname = member.gname = ""
                with open(path, "rb") as stream:
                    bundle.addfile(member, stream)
PY
}

replace_path() {
    python3 - "$1" "$2" <<'PY'
import os
import sys

os.replace(sys.argv[1], sys.argv[2])
PY
}

build_native() {
    local target=$1
    local destination=$2
    local package
    local source
    command -v cargo >/dev/null 2>&1 || fail "cargo не найден" || return 1
    if [[ $target == *-linux-gnu ]]; then
        if [[ -z ${BEARNET_WEB_DIST:-} ]]; then
            command -v npm >/dev/null 2>&1 || fail "npm нужен для сборки панели" || return 1
            npm --prefix web ci --no-audit --no-fund && npm --prefix web run build || return 1
            BEARNET_WEB_DIST="$PROJECT_ROOT/web/dist"
        fi
        [[ -f $BEARNET_WEB_DIST/index.html && -d $BEARNET_WEB_DIST/assets ]] ||
            fail "в Linux-релиз не включена сборка панели" || return 1
        export BEARNET_WEB_DIST
    fi
    if ! cargo build --locked --release \
        --target "$target" --target-dir "$WORK/cargo-target" \
        -p bearnet-server -p bearnet-control -p bearnet-gateway -p bearnet-helper; then
        fail "сборка четырех компонентов для $target завершилась ошибкой"
        return 1
    fi
    mkdir -p "$destination"
    for package in "${PACKAGES[@]}"; do
        source="$WORK/cargo-target/$target/release/$package"
        if [[ ! -f $source || -L $source || ! -x $source ]]; then
            fail "сборка не создала исполняемый артефакт $package"
            return 1
        fi
        cp -- "$source" "$destination/$package"
        chmod 755 "$destination/$package"
    done
}

main() {
    local version=''
    local platform=''
    local output=''
    local x86_directory=''
    local arm64_directory=''
    local target=''
    local artifact_name
    local final_artifact
    local package
    : "${SOURCE_DATE_EPOCH:=0}"
    export SOURCE_DATE_EPOCH
    if [[ ! $SOURCE_DATE_EPOCH =~ ^[0-9]+$ ]]; then
        fail "SOURCE_DATE_EPOCH должен быть неотрицательным целым числом"
        return 2
    fi

    while [[ $# -gt 0 ]]; do
        case $1 in
            --version|--platform|--output|--x86_64-dir|--arm64-dir)
                if [[ $# -lt 2 ]]; then
                    usage
                    return 2
                fi
                case $1 in
                    --version) version=$2 ;;
                    --platform) platform=$2 ;;
                    --output) output=$2 ;;
                    --x86_64-dir) x86_directory=$2 ;;
                    --arm64-dir) arm64_directory=$2 ;;
                esac
                shift 2
                ;;
            *)
                usage
                return 2
                ;;
        esac
    done
    if ! validate_version "$version" || [[ -z $output || $output != /* || $output == / ]]; then
        usage
        return 2
    fi
    case $platform in
        linux-x86_64) target=x86_64-unknown-linux-gnu ;;
        linux-arm64) target=aarch64-unknown-linux-gnu ;;
        macos-x86_64) target=x86_64-apple-darwin ;;
        macos-arm64) target=aarch64-apple-darwin ;;
        macos-universal) ;;
        *)
            usage
            return 2
            ;;
    esac
    if [[ $platform == macos-universal ]]; then
        if [[ -z $x86_directory || -z $arm64_directory ||
            $x86_directory != /* || $arm64_directory != /* ]]; then
            usage
            return 2
        fi
    elif [[ -n $x86_directory || -n $arm64_directory ]]; then
        usage
        return 2
    fi
    command -v python3 >/dev/null 2>&1 || fail "python3 не найден" || return 1
    cd "$PROJECT_ROOT"
    mkdir -p -- "$output"
    if [[ ! -d $output || -L $output ]]; then
        fail "каталог результата должен быть обычным абсолютным каталогом"
        return 2
    fi
    WORK=$(mktemp -d "$output/.bearnet-build.XXXXXXXX") || return 1
    chmod 700 "$WORK"
    mkdir "$WORK/binaries"

    if [[ $platform == macos-universal ]]; then
        command -v lipo >/dev/null 2>&1 || fail "для universal macOS упаковки требуется lipo на macOS" || return 1
        for directory in "$x86_directory" "$arm64_directory"; do
            if [[ ! -d $directory || -L $directory ]]; then
                fail "каталоги native macOS артефактов недопустимы"
                return 1
            fi
        done
        for package in "${PACKAGES[@]}"; do
            if [[ ! -f $x86_directory/$package || -L $x86_directory/$package ||
                ! -f $arm64_directory/$package || -L $arm64_directory/$package ]]; then
                fail "отсутствует native macOS компонент $package"
                return 1
            fi
            if ! lipo -create "$x86_directory/$package" "$arm64_directory/$package" \
                -output "$WORK/binaries/$package"; then
                fail "не удалось объединить universal macOS компонент $package"
                return 1
            fi
            chmod 755 "$WORK/binaries/$package"
        done
    else
        build_native "$target" "$WORK/binaries" || return 1
        if [[ $platform == macos-* ]]; then
            if [[ -e $output/$platform || -L $output/$platform ]]; then
                fail "каталог native macOS результата уже существует"
                return 1
            fi
            cp -R -- "$WORK/binaries" "$WORK/$platform"
        fi
    fi

    artifact_name="bearnet-$platform.tar.gz"
    final_artifact="$output/$artifact_name"
    if [[ -L $final_artifact || ( -e $final_artifact && ! -f $final_artifact ) ]]; then
        fail "назначение архива недопустимо"
        return 1
    fi
    package_binaries "$WORK/binaries" "$WORK/$artifact_name"
    chmod 644 "$WORK/$artifact_name"
    if [[ $platform == macos-x86_64 || $platform == macos-arm64 ]]; then
        replace_path "$WORK/$platform" "$output/$platform"
    fi
    replace_path "$WORK/$artifact_name" "$final_artifact"
    printf 'Подготовлен воспроизводимый архив %s\n' "$artifact_name"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
