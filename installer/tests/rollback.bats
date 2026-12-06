#!/usr/bin/env bats

load maintenance_helper

@test "migration failure automatically restores identity, database and binaries" {
    run env FAILURE=migration bash "$TEST_SCRIPT" update --version 1.1.0 --yes
    [ "$status" -ne 0 ]
    check_previous
    [[ $output == *'Database migration failed.'* ]]
    assert_file_contains "$EVENTS" start
}

@test "service health failure automatically restores identity, database and binaries" {
    run env FAILURE=health bash "$TEST_SCRIPT" update --version 1.1.0 --yes
    [ "$status" -ne 0 ]
    check_previous
    [[ $output == *'Service health check failed.'* ]]
    assert_file_contains "$BEARNET_MAINTENANCE_ROOT/audit.log" 'recovery completed'
}

@test "confirmed rollback preserves the live database on a compatible schema" {
    run bash "$TEST_SCRIPT" update --version 1.1.0 --yes
    [ "$status" -eq 0 ]
    printf 'latest quota\n' >"$BEARNET_DATABASE_PATH"
    run bash "$TEST_SCRIPT" rollback </dev/null
    [ "$status" -ne 0 ]
    [ "$(cat "$BEARNET_INSTALL_ROOT/VERSION")" = 1.1.0 ]
    run bash "$TEST_SCRIPT" rollback --yes
    [ "$status" -eq 0 ]
    [ "$(cat "$BEARNET_INSTALL_ROOT/VERSION")" = 1.0.0 ]
    assert_file_contains "$BEARNET_DATABASE_PATH" 'latest quota'
}

@test "snapshot rollback restores the pre-update database and configuration when explicitly requested" {
    run bash "$TEST_SCRIPT" update --version 1.1.0 --yes
    [ "$status" -eq 0 ]
    printf 'latest database\n' >"$BEARNET_DATABASE_PATH"
    printf 'latest identity\n' >"$BEARNET_CONFIG_ROOT/control.toml"
    run bash "$TEST_SCRIPT" rollback --restore-snapshot --yes
    [ "$status" -eq 0 ]
    check_previous
}

@test "boot recovery restores an interrupted transaction before starting services" {
    make_script <<'SH'
source "$CTL"
maintenance_lock
attempt=$(mktemp -d "$BEARNET_MAINTENANCE_ROOT/txn.XXXXXXXX")
maintenance_snapshot "$attempt"
maintenance_write_state - "${attempt##*/}"
printf '1.1.0\n' >"$BEARNET_INSTALL_ROOT/VERSION"
printf 'incomplete database\n' >"$BEARNET_DATABASE_PATH"
printf 'incomplete config\n' >"$BEARNET_CONFIG_ROOT/control.toml"
SH
    run bash "$TEST_SCRIPT"
    [ "$status" -eq 0 ]
    run bash "$CTL" __recover-boot
    [ "$status" -eq 0 ]
    check_previous
    [ ! -e "$EVENTS" ]
}
