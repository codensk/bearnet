#!/usr/bin/env bats
# shellcheck disable=SC2016,SC2030,SC2031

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
install_caddy() {
    printf '%s\n' caddy >> "$BATS_TEST_TMPDIR/caddy-calls"
}
install_packages
install_packages
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    printf '%s\n' \
        update \
        'install -y --no-install-recommends age ca-certificates curl gpg gpg-agent gpgv iproute2 nftables openssl python3' \
        update \
        'install -y --no-install-recommends age ca-certificates curl gpg gpg-agent gpgv iproute2 nftables openssl python3' \
        > "$BATS_TEST_TMPDIR/expected-apt"
    assert_file_equals "$BATS_TEST_TMPDIR/expected-apt" "$BATS_TEST_TMPDIR/apt-args"
    printf 'caddy\ncaddy\n' > "$BATS_TEST_TMPDIR/expected-caddy"
    assert_file_equals "$BATS_TEST_TMPDIR/expected-caddy" "$BATS_TEST_TMPDIR/caddy-calls"
}

@test "Caddy uses an authenticated pinned supervised apt source idempotently" {
    make_preflight_script <<'SCRIPT'
export BEARNET_CADDY_KEYRING_PATH="$BATS_TEST_TMPDIR/keyrings/caddy-stable-archive-keyring.gpg"
export BEARNET_CADDY_SOURCE_PATH="$BATS_TEST_TMPDIR/sources/caddy-stable.list"
curl() {
    local output=''
    local previous=''
    printf '%s\n' "$*" >> "$BATS_TEST_TMPDIR/caddy-curl-args"
    for argument in "$@"; do
        if [[ $previous == --output ]]; then
            output=$argument
        fi
        previous=$argument
    done
    [[ -n $output ]] || return 98
    printf 'armored-caddy-key\n' > "$output"
}
gpg() {
    local output=''
    local previous=''
    for argument in "$@"; do
        if [[ $previous == --output ]]; then
            output=$argument
        fi
        previous=$argument
    done
    [[ -n $output ]] || return 97
    printf 'dearmored-caddy-key\n' > "$output"
}
apt-get() {
    if [[ ${DEBIAN_FRONTEND-} != noninteractive ]]; then
        return 99
    fi
    printf '%s\n' "$*" >> "$BATS_TEST_TMPDIR/caddy-apt-args"
}
install_caddy
install_caddy
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [ "$(cat "$BATS_TEST_TMPDIR/keyrings/caddy-stable-archive-keyring.gpg")" = "dearmored-caddy-key" ]
    [ "$(cat "$BATS_TEST_TMPDIR/sources/caddy-stable.list")" = "deb [signed-by=$BATS_TEST_TMPDIR/keyrings/caddy-stable-archive-keyring.gpg] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main" ]
    printf '%s\n' \
        update \
        'install -y --no-install-recommends caddy=2.10.2' \
        update \
        'install -y --no-install-recommends caddy=2.10.2' \
        > "$BATS_TEST_TMPDIR/expected-caddy-apt"
    assert_file_equals "$BATS_TEST_TMPDIR/expected-caddy-apt" "$BATS_TEST_TMPDIR/caddy-apt-args"
    assert_file_contains "$BATS_TEST_TMPDIR/caddy-curl-args" --fail
    assert_file_contains "$BATS_TEST_TMPDIR/caddy-curl-args" --connect-timeout
    assert_file_contains "$BATS_TEST_TMPDIR/caddy-curl-args" --max-time
    assert_file_contains "$BATS_TEST_TMPDIR/caddy-curl-args" https://dl.cloudsmith.io/public/caddy/stable/gpg.key
    assert_file_not_contains "$BATS_TEST_TMPDIR/caddy-curl-args" --insecure
}

@test "Caddy source download failure preserves existing source and key before apt runs" {
    make_preflight_script <<'SCRIPT'
export BEARNET_CADDY_KEYRING_PATH="$BATS_TEST_TMPDIR/keyrings/caddy-stable-archive-keyring.gpg"
export BEARNET_CADDY_SOURCE_PATH="$BATS_TEST_TMPDIR/sources/caddy-stable.list"
mkdir -p "$(dirname "$BEARNET_CADDY_KEYRING_PATH")" "$(dirname "$BEARNET_CADDY_SOURCE_PATH")"
printf 'existing-key\n' > "$BEARNET_CADDY_KEYRING_PATH"
printf 'existing-source\n' > "$BEARNET_CADDY_SOURCE_PATH"
curl() { return 28; }
apt-get() { printf '%s\n' "$*" >> "$BATS_TEST_TMPDIR/unexpected-caddy-apt"; }
install_caddy
SCRIPT
    run_script
    [ "$status" -eq 22 ]
    [ "$(cat "$BATS_TEST_TMPDIR/keyrings/caddy-stable-archive-keyring.gpg")" = "existing-key" ]
    [ "$(cat "$BATS_TEST_TMPDIR/sources/caddy-stable.list")" = "existing-source" ]
    [ ! -e "$BATS_TEST_TMPDIR/unexpected-caddy-apt" ]
}

@test "Caddy setup does not accept arbitrary package or repository arguments" {
    make_preflight_script <<'SCRIPT'
install_caddy caddy=latest
SCRIPT
    run_script
    [ "$status" -eq 2 ]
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
