#!/usr/bin/env bats

load maintenance_helper

@test "update requires confirmation before downloading or stopping services" {
    run bash "$TEST_SCRIPT" update --version 1.1.0 </dev/null
    [ "$status" -ne 0 ]
    [ ! -e "$EVENTS" ]
}

@test "confirmed current version is a no-op" {
    run bash "$TEST_SCRIPT" update --version 1.0.0 --yes
    [ "$status" -eq 0 ]
    [ ! -e "$EVENTS" ]
}

@test "signature, unavailable artifact and interrupted download leave the live release alone" {
    local failure
    for failure in signature unavailable interrupted; do
        run env FAILURE="$failure" bash "$TEST_SCRIPT" update --version 1.1.0 --yes
        [ "$status" -ne 0 ]
    done
    [ "$(cat "$BEARNET_INSTALL_ROOT/VERSION")" = 1.0.0 ]
    [ "$(sort -u "$EVENTS")" = download:1.1.0 ]
}

@test "verified binaries are extracted before downtime and the rollback archive is encrypted" {
    run bash "$TEST_SCRIPT" update --version 1.1.0 --yes
    [ "$status" -eq 0 ]
    [ "$(head -n 3 "$EVENTS")" = $'download:1.1.0\nextract\nstop' ]
    [ "$(cat "$BEARNET_INSTALL_ROOT/VERSION")" = 1.1.0 ]
    local snapshot
    snapshot=$(head -n1 "$BEARNET_MAINTENANCE_ROOT/state")
    [ "$(head -n1 "$BEARNET_MAINTENANCE_ROOT/$snapshot/snapshot.age")" = 'age-encryption.org/v1' ]
    assert_mode 600 "$BEARNET_MAINTENANCE_ROOT/identity"
    assert_file_contains "$BEARNET_MAINTENANCE_ROOT/audit.log" 'update 1.1.0 committed'
}
