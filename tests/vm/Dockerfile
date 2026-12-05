FROM node:24-alpine AS web-build
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web .
RUN npm run build

FROM rust:1.100.1-bookworm AS release-build
SHELL ["/bin/bash", "-Eeuo", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
ENV CARGO_BUILD_JOBS=2
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc
ENV CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
WORKDIR /src
COPY rust-toolchain.toml /src/
ARG VM_ARCH=x86_64
RUN case "$VM_ARCH" in \
        x86_64) target=x86_64; packages=(gcc-x86-64-linux-gnu libc6-dev-amd64-cross);; \
        arm64) target=aarch64; packages=(gcc-aarch64-linux-gnu libc6-dev-arm64-cross);; \
        *) exit 2;; \
    esac \
    && if [[ $(uname -m) != "$target" ]]; then \
        apt-get update && apt-get install -y --no-install-recommends "${packages[@]}" \
        && rm -rf /var/lib/apt/lists/*; \
    fi \
    && rustup target add "$target-unknown-linux-gnu"
COPY Cargo.toml Cargo.lock /src/
COPY crates /src/crates
COPY scripts/release /src/scripts/release
COPY --from=web-build /src/web/dist /src/web/dist
ENV BEARNET_WEB_DIST=/src/web/dist
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/tmp/bearnet-target,sharing=locked \
    target=${VM_ARCH/arm64/aarch64}-unknown-linux-gnu \
    && cargo build --locked --release --target "$target" --target-dir /tmp/bearnet-target \
        -p bearnet-server -p bearnet-control -p bearnet-gateway -p bearnet-helper -p bearnet-cli \
    && mkdir -p /out \
    && source scripts/release/build-binaries.sh \
    && package_binaries "/tmp/bearnet-target/$target/release" "/out/bearnet-linux-$VM_ARCH.tar.gz" \
    && cp "/tmp/bearnet-target/$target/release/bearnet-cli" /out/bearnet-cli

FROM scratch AS linux-release
COPY --from=release-build /out/bearnet-linux-*.tar.gz /

FROM golang:1.25-bookworm AS acme
ARG VM_ARCH=x86_64
RUN set -eu; \
    case "$VM_ARCH" in x86_64) arch=amd64;; arm64) arch=arm64;; *) exit 2;; esac; \
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go install \
        github.com/letsencrypt/pebble/v2/cmd/pebble@v2.6.0 \
        github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@v2.6.0; \
    mkdir -p /out/certs; \
    find /go/bin -type f \( -name pebble -o -name pebble-challtestsrv \) -exec cp '{}' /out/ \;; \
    test -x /out/pebble && test -x /out/pebble-challtestsrv; \
    cp /go/pkg/mod/github.com/letsencrypt/pebble/v2@v2.6.0/test/certs/pebble.minica.pem /out/certs/; \
    cp -R /go/pkg/mod/github.com/letsencrypt/pebble/v2@v2.6.0/test/certs/localhost /out/certs/

FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl gpg gpg-agent qemu-system-x86 qemu-system-arm qemu-efi-aarch64 \
        qemu-utils xorriso python3 python3-tomli openssl \
    && rm -rf /var/lib/apt/lists/*
ARG VM_IMAGE_URL
ARG VM_IMAGE_FILE
ARG VM_IMAGE_CHECKSUM
RUN set -eu; \
    mkdir /vm; cd /vm; \
    curl -q -fsSL --proto '=https' --proto-redir '=https' --max-time 60 \
        --output sums "$VM_IMAGE_URL/$VM_IMAGE_CHECKSUM"; \
    curl -q -fsSL --proto '=https' --proto-redir '=https' --max-time 600 --max-filesize 1500000000 \
        --output "$VM_IMAGE_FILE" "$VM_IMAGE_URL/$VM_IMAGE_FILE"; \
    awk -v file="$VM_IMAGE_FILE" '$2 == file || $2 == "*" file { print }' sums > selected; \
    test "$(wc -l <selected)" -eq 1; \
    case "$VM_IMAGE_CHECKSUM" in SHA512SUMS) sha512sum -c selected;; SHA256SUMS) sha256sum -c selected;; *) exit 2;; esac; \
    qemu-img check -f qcow2 "$VM_IMAGE_FILE"; \
    mv "$VM_IMAGE_FILE" cloud.qcow2; rm sums selected
COPY . /opt/bearnet/src
COPY --from=release-build /out /opt/bearnet/out
COPY --from=acme /out /opt/bearnet/acme
COPY tests/vm/run-qemu-inner.sh /usr/local/bin/run-bearnet-vm
RUN chmod 700 /usr/local/bin/run-bearnet-vm
