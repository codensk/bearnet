#!/usr/bin/env bash

# Retain the signed update and rollback sequence so restore proves that the
# original profile and counters survive the same installation lifecycle.
run_restore_scenario() {
    # shellcheck source=/dev/null
    source /mnt/bearnet/tests/vm/update-rollback.sh
    run_update_rollback
}
