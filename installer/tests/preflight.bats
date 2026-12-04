#!/usr/bin/env bats

load test_helper

prepare_preflight_test_tmpdir() {
    if [[ -z ${BATS_TEST_TMPDIR-} ]]; then
        export BATS_TEST_TMPDIR="${BATS_TMPDIR:-/tmp}/bearnet-preflight-$BATS_TEST_NUMBER"
        mkdir -p "$BATS_TEST_TMPDIR"
        setup
    fi
}

make_preflight_script() {
    prepare_preflight_test_tmpdir
    make_script </dev/null
    {
        printf '%s\n' \
            'source "$INSTALLER_LIB_DIR/preflight.sh"' \
            'source "$INSTALLER_LIB_DIR/packages.sh"' \
            'source "$INSTALLER_LIB_DIR/network.sh"'
        cat
    } >> "$TEST_SCRIPT"
}

setup_healthy_resources() {
    prepare_preflight_test_tmpdir
    export BEARNET_SYSTEMD_RUN_DIR="$BATS_TEST_TMPDIR/run-systemd"
    export BEARNET_MEMINFO_FILE="$BATS_TEST_TMPDIR/meminfo"
    export BEARNET_DISK_PATH="$BATS_TEST_TMPDIR"
    export BEARNET_TEST_NOW=1893456000
    export BEARNET_TEST_DISK_KB=8388608
    mkdir -p "$BEARNET_SYSTEMD_RUN_DIR" "$BATS_TEST_TMPDIR/bin"
    printf 'MemTotal: 4194304 kB\n' > "$BEARNET_MEMINFO_FILE"
    printf '#!/bin/sh\nexit 0\n' > "$BATS_TEST_TMPDIR/bin/systemctl"
    chmod 755 "$BATS_TEST_TMPDIR/bin/systemctl"
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

make_resource_script() {
    make_preflight_script <<'SCRIPT'
date() {
    printf '%s\n' "$BEARNET_TEST_NOW"
}
df() {
    printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\n'
    printf '/dev/root 16777216 1048576 %s 13%% /\n' "$BEARNET_TEST_DISK_KB"
}
preflight_resources
SCRIPT
}

make_network_script() {
    make_preflight_script <<'SCRIPT'
curl() {
    printf '%s\n' "$*" >> "$BATS_TEST_TMPDIR/curl-args"
    local family=''
    local argument
    for argument in "$@"; do
        case $argument in
            -4|-6) family=$argument ;;
        esac
    done
    if [[ $family == -4 && ( $BEARNET_TEST_NETWORK == ipv4 || $BEARNET_TEST_NETWORK == both ) ]]; then
        return 0
    fi
    if [[ $family == -6 && ( $BEARNET_TEST_NETWORK == ipv6 || $BEARNET_TEST_NETWORK == both ) ]]; then
        return 0
    fi
    return 1
}
preflight_network
SCRIPT
}

@test "root privilege passes and missing root exits with preflight status 22" {
    make_preflight_script <<'SCRIPT'
id() { printf '0\n'; }
preflight_root
SCRIPT
    run_script
    [ "$status" -eq 0 ]

    make_preflight_script <<'SCRIPT'
id() { printf '1000\n'; }
preflight_root
SCRIPT
    run_script
    [ "$status" -eq 22 ]
    [[ $output == *"root"* && $output == *"sudo"* ]]
}

@test "healthy systemd clock disk and memory pass resource preflight" {
    setup_healthy_resources
    make_resource_script
    run_script
    [ "$status" -eq 0 ]
    [[ $output != *"Предупреждение"* ]]
}

@test "missing systemd exits with preflight status 22" {
    setup_healthy_resources
    export BEARNET_SYSTEMD_RUN_DIR="$BATS_TEST_TMPDIR/missing-systemd"
    make_resource_script
    run_script
    [ "$status" -eq 22 ]
    [[ $output == *"systemd"* ]]
}

@test "a clock older than the installer release baseline exits with status 22" {
    setup_healthy_resources
    export BEARNET_TEST_NOW=946684800
    make_resource_script
    run_script
    [ "$status" -eq 22 ]
    [[ $output == *"врем"* || $output == *"час"* ]]
}

@test "low disk and RAM emit warnings without disabling safety checks" {
    setup_healthy_resources
    export BEARNET_TEST_DISK_KB=524288
    printf 'MemTotal: 262144 kB\n' > "$BEARNET_MEMINFO_FILE"
    make_resource_script
    run_script
    [ "$status" -eq 0 ]
    [[ $output == *"Предупреждение"* ]]
    [[ $output == *"диск"* ]]
    [[ $output == *"памят"* ]]
}

@test "IPv4-only outbound HTTPS passes without requiring IPv6" {
    export BEARNET_TEST_NETWORK=ipv4
    make_network_script
    run_script
    [ "$status" -eq 0 ]
    assert_file_contains "$BATS_TEST_TMPDIR/curl-args" "-4"
    assert_file_not_contains "$BATS_TEST_TMPDIR/curl-args" "-6"
}

@test "IPv6-only outbound HTTPS passes after IPv4 fails" {
    export BEARNET_TEST_NETWORK=ipv6
    make_network_script
    run_script
    [ "$status" -eq 0 ]
    assert_file_contains "$BATS_TEST_TMPDIR/curl-args" "-4"
    assert_file_contains "$BATS_TEST_TMPDIR/curl-args" "-6"
}

@test "missing outbound HTTPS on both families exits with status 22" {
    export BEARNET_TEST_NETWORK=none
    make_network_script
    run_script
    [ "$status" -eq 22 ]
    [[ $output == *"HTTPS"* ]]
    assert_file_contains "$BATS_TEST_TMPDIR/curl-args" "-4"
    assert_file_contains "$BATS_TEST_TMPDIR/curl-args" "-6"
}

@test "package setup refreshes metadata and installs only declared apt dependencies twice safely" {
    make_preflight_script <<'SCRIPT'
apt-get() {
    if [[ ${DEBIAN_FRONTEND-} != noninteractive ]]; then
        return 99
    fi
    printf '%s\n' "$*" >> "$BATS_TEST_TMPDIR/apt-args"
}
install_packages
install_packages
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    printf '%s\n' \
        update \
        'install -y --no-install-recommends ca-certificates curl gpgv iproute2 nftables' \
        update \
        'install -y --no-install-recommends ca-certificates curl gpgv iproute2 nftables' \
        > "$BATS_TEST_TMPDIR/expected-apt"
    assert_file_equals "$BATS_TEST_TMPDIR/expected-apt" "$BATS_TEST_TMPDIR/apt-args"
}

@test "apt metadata failure returns status 22 before installing packages" {
    make_preflight_script <<'SCRIPT'
apt-get() {
    printf '%s\n' "$*" >> "$BATS_TEST_TMPDIR/apt-args"
    return 1
}
install_packages
SCRIPT
    run_script
    [ "$status" -eq 22 ]
    assert_file_contains "$BATS_TEST_TMPDIR/apt-args" update
    assert_file_not_contains "$BATS_TEST_TMPDIR/apt-args" install
}

@test "package setup does not accept undeclared package arguments" {
    make_preflight_script <<'SCRIPT'
apt-get() {
    printf '%s\n' "$*" >> "$BATS_TEST_TMPDIR/apt-args"
}
install_packages unattended-upgrades
SCRIPT
    run_script
    [ "$status" -eq 2 ]
    [ ! -e "$BATS_TEST_TMPDIR/apt-args" ]
}
