#!/usr/bin/env bats

setup() {
    scan="$BATS_TEST_DIRNAME/../../scripts/security/artifact-scan.sh"
    release="$BATS_TEST_TMPDIR/release"
    mkdir "$release"
    printf 'BearNet beta\n' >"$release/README.md"
}

@test 'the public allowlist rejects an unexpected file' {
    run "$scan" --public "$release"
    [ "$status" -eq 0 ]
    touch "$release/main.rs"
    run "$scan" --public "$release"
    [ "$status" -eq 1 ]
    [[ "$output" == *'unexpected file'* ]]
}

@test 'a private profile canary is rejected without printing its value' {
    cp "$BATS_TEST_DIRNAME/fixtures/fake-secret-profile.bearnet" "$release/README.md"
    run "$scan" --public "$release"
    [ "$status" -eq 1 ]
    [[ "$output" == *'profile private key'* ]]
    [[ "$output" != *'BEARNET_TEST_PRIVATE_KEY'* ]]
}

@test 'bearer credentials, TOTP seeds and source IP fields fail diagnostics' {
    diagnostic="$BATS_TEST_TMPDIR/diagnostic.txt"
    printf 'Transport: UDP\n' >"$diagnostic"
    run "$scan" --diagnostics "$diagnostic"
    [ "$status" -eq 0 ]

    printf 'Authorization: Bearer BEARNET_TEST_CREDENTIAL\n' >"$diagnostic"
    run "$scan" --diagnostics "$diagnostic"
    [ "$status" -eq 1 ]
    [[ "$output" == *'bearer credential'* ]]
    printf 'totp_secret: BEARNET_TEST_TOTP\n' >"$diagnostic"
    run "$scan" --diagnostics "$diagnostic"
    [ "$status" -eq 1 ]
    [[ "$output" == *'TOTP seed'* ]]
    printf 'source_ip: 192.0.2.15\n' >"$diagnostic"
    run "$scan" --diagnostics "$diagnostic"
    [ "$status" -eq 1 ]
    [[ "$output" == *'address in diagnostics'* ]]
}

@test 'the archive scanner reads allowed binaries and rejects unexpected members' {
    mkdir "$BATS_TEST_TMPDIR/bearnet"
    for name in server control gateway helper; do
        printf '\177ELFfake-test\n' >"$BATS_TEST_TMPDIR/bearnet/bearnet-$name"
    done
    archive="$release/bearnet-linux-x86_64.tar.gz"
    COPYFILE_DISABLE=1 tar -czf "$archive" -C "$BATS_TEST_TMPDIR" \
        bearnet/bearnet-server bearnet/bearnet-control bearnet/bearnet-gateway bearnet/bearnet-helper
    run "$scan" --public "$release"
    [ "$status" -eq 0 ]
    tar -czf "$archive" -C "$BATS_TEST_TMPDIR" bearnet
    run "$scan" --public "$release"
    [ "$status" -eq 1 ]
    [[ "$output" == *'unexpected archive member'* ]]
}
