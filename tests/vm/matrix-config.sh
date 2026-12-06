#!/usr/bin/env bash
# Source-only profile values are consumed by run-single.sh.
# shellcheck disable=SC2034

# shellcheck source=/dev/null
source "$ROOT/installer/lib/os.sh"

matrix_target() {
    VM_ARCH=${1##*/}
    local platform=${1%/*}
    VM_OS=${platform%-*}
    VM_VERSION=${platform##*-}
    case $VM_ARCH in
        x86_64) VM_IMAGE_ARCH=amd64 ;;
        arm64) VM_IMAGE_ARCH=arm64 ;;
        *) return 2 ;;
    esac
    case $VM_OS in
        ubuntu)
            bearnet_version_allowed "$VM_VERSION" "${BEARNET_SUPPORTED_UBUNTU_VERSIONS[@]}" || return 2
            VM_IMAGE_URL="https://cloud-images.ubuntu.com/releases/$VM_VERSION/release"
            VM_IMAGE_FILE="ubuntu-$VM_VERSION-server-cloudimg-$VM_IMAGE_ARCH.img"
            VM_IMAGE_CHECKSUM=SHA256SUMS
            ;;
        debian)
            bearnet_version_allowed "$VM_VERSION" "${BEARNET_SUPPORTED_DEBIAN_VERSIONS[@]}" || return 2
            VM_IMAGE_URL='https://cloud.debian.org/images/cloud/trixie/latest'
            VM_IMAGE_FILE="debian-$VM_VERSION-generic-$VM_IMAGE_ARCH.qcow2"
            VM_IMAGE_CHECKSUM=SHA512SUMS
            ;;
        *) return 2 ;;
    esac
    [[ $1 == "$VM_OS-$VM_VERSION/$VM_ARCH" ]]
}

matrix_checks() {
    case $1 in
        fresh-no-domain) printf '%s\n' fresh-install rerun no-domain reboot ;;
        fresh-domain) printf '%s\n' fresh-domain dns-correction ;;
        acme-retry|port-conflict|ipv6-only) printf '%s\n' "$1" ;;
        restore|update-rollback) printf '%s\n' update rollback restore ;;
        *) return 2 ;;
    esac
}
