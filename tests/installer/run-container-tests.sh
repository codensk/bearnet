#!/usr/bin/env bash

set -Eeuo pipefail

if [[ $# -ne 2 ]]; then
    printf 'Использование: %s <ubuntu|debian> <версия>\n' "$0" >&2
    exit 2
fi

os_name=$1
os_version=$2
case "$os_name:$os_version" in
    ubuntu:22.04|ubuntu:24.04|ubuntu:26.04|debian:13)
        ;;
    *)
        printf 'Ошибка: неподдерживаемая ОС %s %s; разрешены Ubuntu 22.04/24.04/26.04 и Debian 13.\n' \
            "$os_name" "$os_version" >&2
        exit 21
        ;;
esac

if ! command -v docker >/dev/null 2>&1; then
    printf 'Ошибка: для контейнерных тестов требуется Docker.\n' >&2
    exit 22
fi

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
image_tag="bearnet-installer-shell:plan4-${os_name}${os_version}"

docker build \
    --tag "$image_tag" \
    --build-arg "BASE_IMAGE=$os_name:$os_version" \
    --build-arg "EXPECTED_OS=$os_name" \
    --build-arg "EXPECTED_VERSION=$os_version" \
    --file - "$repo_root/installer" <<'DOCKERFILE'
ARG BASE_IMAGE=ubuntu:24.04
FROM $BASE_IMAGE
ARG EXPECTED_OS
ARG EXPECTED_VERSION
ENV DEBIAN_FRONTEND=noninteractive
SHELL ["/bin/bash", "-Eeuo", "pipefail", "-c"]
RUN apt-get update \
    && apt-get install -y --no-install-recommends bats shellcheck \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/bearnet
COPY install.sh /opt/bearnet/installer/install.sh
COPY lib /opt/bearnet/installer/lib
COPY tests /opt/bearnet/installer/tests
RUN export BEARNET_STATE_ROOT=/tmp/bearnet-build-state \
        BEARNET_CONFIG_ROOT=/tmp/bearnet-build-config \
        BEARNET_LOG_ROOT=/tmp/bearnet-build-log \
    && source installer/lib/common.sh \
    && source installer/lib/redact.sh \
    && source installer/lib/log.sh \
    && source installer/lib/state.sh \
    && source installer/lib/ui.sh \
    && source installer/lib/os.sh \
    && source installer/lib/preflight.sh \
    && source installer/lib/packages.sh \
    && detect_platform \
    && preflight_root \
    && [[ $BEARNET_OS == "$EXPECTED_OS" ]] \
    && [[ $BEARNET_OS_VERSION == "$EXPECTED_VERSION" ]] \
    && case $(uname -m) in \
        x86_64|amd64) [[ $BEARNET_ARCH == x86_64 ]] ;; \
        aarch64|arm64) [[ $BEARNET_ARCH == arm64 ]] ;; \
        *) exit 20 ;; \
    esac \
    && install_packages \
    && command -v curl >/dev/null \
    && command -v gpgv >/dev/null \
    && command -v ip >/dev/null \
    && command -v nft >/dev/null \
    && [[ -r /etc/ssl/certs/ca-certificates.crt ]] \
    && rm -rf /var/lib/apt/lists/* \
    && printf 'CONTAINER_PACKAGE_SETUP=%s/%s/%s\n' "$BEARNET_OS" "$BEARNET_OS_VERSION" "$BEARNET_ARCH"
USER 10001:10001
ENV HOME=/tmp
DOCKERFILE

docker run --rm \
    --network none \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --pids-limit 128 \
    --user 10001:10001 \
    --tmpfs /tmp:rw,nosuid,nodev,size=128m,mode=1777 \
    "$image_tag" \
    bash -Eeuo pipefail -c '
        bats installer/tests/os.bats installer/tests/preflight.bats
        shellcheck installer/install.sh installer/lib/*.sh

        export BEARNET_STATE_ROOT=/tmp/bearnet-runtime-state
        export BEARNET_CONFIG_ROOT=/tmp/bearnet-runtime-config
        export BEARNET_LOG_ROOT=/tmp/bearnet-runtime-log
        source installer/lib/common.sh
        source installer/lib/redact.sh
        source installer/lib/log.sh
        source installer/lib/state.sh
        source installer/lib/ui.sh
        source installer/lib/os.sh
        detect_platform
        [[ $BEARNET_OS == "$1" ]]
        [[ $BEARNET_OS_VERSION == "$2" ]]
        printf "CONTAINER_PLATFORM=%s/%s/%s\n" "$BEARNET_OS" "$BEARNET_OS_VERSION" "$BEARNET_ARCH"
    ' _ "$os_name" "$os_version"
