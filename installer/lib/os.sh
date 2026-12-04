#!/usr/bin/env bash

BEARNET_SUPPORTED_UBUNTU_VERSIONS=(22.04 24.04 26.04)
BEARNET_SUPPORTED_DEBIAN_VERSIONS=(13)

bearnet_os_release_value() {
    local release_file=$1
    local wanted_key=$2
    local line key value
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%$'\r'}
        if [[ -z $line || $line == \#* || $line != *=* ]]; then
            continue
        fi
        key=${line%%=*}
        if [[ $key != "$wanted_key" ]]; then
            continue
        fi
        value=${line#*=}
        if [[ ${#value} -ge 2 && $value == \"*\" && ${value: -1} == \" ]]; then
            value=${value:1:${#value}-2}
        elif [[ ${#value} -ge 2 && $value == \'*\' && ${value: -1} == \' ]]; then
            value=${value:1:${#value}-2}
        fi
        printf '%s\n' "$value"
        return 0
    done < "$release_file"
    return 1
}

bearnet_version_allowed() {
    local wanted=$1
    shift
    local version
    for version in "$@"; do
        if [[ $version == "$wanted" ]]; then
            return 0
        fi
    done
    return 1
}

detect_platform() {
    local release_file=${1:-/etc/os-release}
    local machine=${2-}
    local os_id=''
    local os_version=''
    local supported=0

    if [[ ! -r $release_file ]]; then
        log_error "Ошибка: неподдерживаемая ОС; не удалось прочитать $release_file. Поддерживаются Ubuntu 22.04/24.04/26.04 LTS и Debian 13 stable."
        return 21
    fi
    if ! os_id="$(bearnet_os_release_value "$release_file" ID)"; then
        log_error "Ошибка: неподдерживаемая ОС; в $release_file отсутствует ID."
        return 21
    fi
    if ! os_version="$(bearnet_os_release_value "$release_file" VERSION_ID)"; then
        log_error "Ошибка: неподдерживаемая ОС; в $release_file отсутствует VERSION_ID."
        return 21
    fi

    case $os_id in
        ubuntu)
            if bearnet_version_allowed "$os_version" "${BEARNET_SUPPORTED_UBUNTU_VERSIONS[@]}"; then
                supported=1
            fi
            ;;
        debian)
            if bearnet_version_allowed "$os_version" "${BEARNET_SUPPORTED_DEBIAN_VERSIONS[@]}"; then
                supported=1
            fi
            ;;
    esac
    if ((supported == 0)); then
        log_error "Ошибка: неподдерживаемая ОС $os_id $os_version. Поддерживаются Ubuntu 22.04/24.04/26.04 LTS и Debian 13 stable."
        return 21
    fi

    if [[ -z $machine ]]; then
        if ! machine="$(uname -m)"; then
            log_error "Ошибка: не удалось определить архитектуру процессора."
            return 20
        fi
    fi
    case $machine in
        x86_64|amd64)
            BEARNET_ARCH=x86_64
            ;;
        aarch64|arm64)
            BEARNET_ARCH=arm64
            ;;
        *)
            log_error "Ошибка: неподдерживаемая архитектура $machine. Требуются x86_64 или arm64."
            return 20
            ;;
    esac

    BEARNET_OS=$os_id
    BEARNET_OS_VERSION=$os_version
    export BEARNET_OS BEARNET_OS_VERSION BEARNET_ARCH
    log_info "Обнаружена платформа: $BEARNET_OS $BEARNET_OS_VERSION ($BEARNET_ARCH)."
}
