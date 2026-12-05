FROM rust:1.100.1-bookworm AS release-build
SHELL ["/bin/bash", "-Eeuo", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
ENV CARGO_BUILD_JOBS=1
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc-x86-64-linux-gnu libc6-dev-amd64-cross \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY rust-toolchain.toml /src/
RUN rustup target add x86_64-unknown-linux-gnu
COPY Cargo.toml Cargo.lock /src/
COPY crates /src/crates
COPY scripts/release /src/scripts/release
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/tmp/bearnet-target,sharing=locked \
    cargo build --locked --release --target x86_64-unknown-linux-gnu \
        --target-dir /tmp/bearnet-target \
        -p bearnet-server -p bearnet-control -p bearnet-gateway -p bearnet-helper -p bearnet-cli \
    && mkdir -p /out \
    && source scripts/release/build-binaries.sh \
    && package_binaries /tmp/bearnet-target/x86_64-unknown-linux-gnu/release /out/bearnet-linux-x86_64.tar.gz \
    && cp /tmp/bearnet-target/x86_64-unknown-linux-gnu/release/bearnet-cli /out/bearnet-cli

FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl gpg gpg-agent qemu-system-x86 qemu-utils xorriso python3 openssl \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /vm \
    && curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 60 \
        --output /vm/SHA512SUMS \
        https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS \
    && curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 600 --max-filesize 1500000000 \
        --output /vm/debian-13-generic-amd64.qcow2 \
        https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2 \
    && cd /vm \
    && grep -F 'debian-13-generic-amd64.qcow2' SHA512SUMS | sha512sum -c -
COPY . /opt/bearnet/src
COPY --from=release-build /out /opt/bearnet/out
COPY tests/vm/run-qemu-inner.sh /usr/local/bin/run-bearnet-vm
RUN chmod 700 /usr/local/bin/run-bearnet-vm
