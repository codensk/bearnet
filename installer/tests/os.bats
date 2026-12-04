#!/usr/bin/env bats

load test_helper

prepare_os_test_tmpdir() {
    if [[ -z ${BATS_TEST_TMPDIR-} ]]; then
        export BATS_TEST_TMPDIR="${BATS_TMPDIR:-/tmp}/bearnet-os-$BATS_TEST_NUMBER"
        mkdir -p "$BATS_TEST_TMPDIR"
        setup
    fi
}

make_os_script() {
    prepare_os_test_tmpdir
    export BATS_TEST_DIRNAME
    make_script </dev/null
    {
        printf '%s\n' 'source "$INSTALLER_LIB_DIR/os.sh"'
        cat
    } >> "$TEST_SCRIPT"
}

assert_supported_os() {
    local fixture=$1
    local expected_os=$2
    local expected_version=$3
    make_os_script <<SCRIPT
detect_platform "\$BATS_TEST_DIRNAME/fixtures/os-release/$fixture" "x86_64"
printf '%s\n%s\n%s\n' "\$BEARNET_OS" "\$BEARNET_OS_VERSION" "\$BEARNET_ARCH" > "\$BATS_TEST_TMPDIR/platform"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    printf '%s\n%s\n%s\n' "$expected_os" "$expected_version" x86_64 > "$BATS_TEST_TMPDIR/expected"
    assert_file_equals "$BATS_TEST_TMPDIR/expected" "$BATS_TEST_TMPDIR/platform"
}

assert_rejected_os() {
    local fixture=$1
    make_os_script <<SCRIPT
detect_platform "\$BATS_TEST_DIRNAME/fixtures/os-release/$fixture" "x86_64"
SCRIPT
    run_script
    [ "$status" -eq 21 ]
    [[ $output == *"неподдерживаемая ОС"* ]]
}

@test "Ubuntu 22.04 LTS is an explicit supported target" {
    assert_supported_os ubuntu-22.04 ubuntu 22.04
}

@test "Ubuntu 24.04 LTS is an explicit supported target" {
    assert_supported_os ubuntu-24.04 ubuntu 24.04
}

@test "Ubuntu 26.04 LTS is an explicit supported target" {
    assert_supported_os ubuntu-26.04 ubuntu 26.04
}

@test "Debian 13 stable is an explicit supported target" {
    assert_supported_os debian-13 debian 13
}

@test "aarch64 normalizes to the arm64 release architecture" {
    make_os_script <<'SCRIPT'
detect_platform "$BATS_TEST_DIRNAME/fixtures/os-release/ubuntu-24.04" "aarch64"
printf '%s\n' "$BEARNET_ARCH" > "$BATS_TEST_TMPDIR/arch"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [ "$(<"$BATS_TEST_TMPDIR/arch")" = arm64 ]
}

@test "unsupported CPU exits with architecture status 20" {
    make_os_script <<'SCRIPT'
detect_platform "$BATS_TEST_DIRNAME/fixtures/os-release/ubuntu-24.04" "riscv64"
SCRIPT
    run_script
    [ "$status" -eq 20 ]
    [[ $output == *"архитектур"* ]]
}

@test "non-LTS Ubuntu is rejected with OS status 21" {
    assert_rejected_os ubuntu-26.10
}

@test "Ubuntu 20.04 outside standard maintenance is rejected" {
    assert_rejected_os ubuntu-20.04
}

@test "an arbitrary future LTS label does not bypass the allowlist" {
    assert_rejected_os ubuntu-28.04
}

@test "oldstable Debian 12 is not accepted as current stable" {
    assert_rejected_os debian-12
}

@test "old Debian 11 is rejected with OS status 21" {
    assert_rejected_os debian-11
}

@test "unknown OS is rejected with OS status 21" {
    assert_rejected_os unknown
}

@test "os-release shell text is parsed as inert data and never sourced" {
    prepare_os_test_tmpdir
    cp "$BATS_TEST_DIRNAME/fixtures/os-release/ubuntu-24.04" "$BATS_TEST_TMPDIR/os-release"
    printf 'PAYLOAD="$(touch %s/os-release-pwned)"\n' "$BATS_TEST_TMPDIR" >> "$BATS_TEST_TMPDIR/os-release"
    make_os_script <<'SCRIPT'
detect_platform "$BATS_TEST_TMPDIR/os-release" "x86_64"
SCRIPT
    run_script
    [ "$status" -eq 0 ]
    [ ! -e "$BATS_TEST_TMPDIR/os-release-pwned" ]
}
