#!/usr/bin/env bash
set -euo pipefail

duration=60
if [[ $# -ne 0 ]]; then
    if [[ $# -ne 2 || $1 != --time-per-target || ! $2 =~ ^[1-9][0-9]{0,3}$ ]]; then
        echo "Usage: $0 [--time-per-target SECONDS]" >&2
        exit 2
    fi
    duration=$2
fi

cd "$(dirname "${BASH_SOURCE[0]}")/.."
umask 077
python3 fuzz/seeds/generate.py
cargo +nightly fuzz --version
rustc +nightly --version
host_target=$(rustc +nightly --version --verbose | sed -n 's/^host: //p')
[[ -n $host_target ]]
lock_checksum=$(shasum -a 256 fuzz/Cargo.lock)
for target in client_hello server_hello data_frame noise_handshake websocket_message profile_file session_state; do
    case "$target" in
        data_frame|websocket_message) max_len=65567 ;;
        profile_file) max_len=8192 ;;
        session_state) max_len=513 ;;
        *) max_len=1496 ;;
    esac
    echo "Fuzzing $target for $duration seconds"
    mkdir -p "fuzz/artifacts/$target"
    cargo +nightly fuzz run --target "$host_target" "$target" "fuzz/corpus/$target" -- \
        -max_total_time="$duration" -timeout=5 -rss_limit_mb=1024 \
        -malloc_limit_mb=16 -max_len="$max_len" \
        >"fuzz/artifacts/$target/run.log" 2>&1 || {
        tail -n 35 "fuzz/artifacts/$target/run.log" >&2
        echo "Fuzz run failed, see fuzz/artifacts/$target/run.log" >&2
        exit 1
    }
    if [[ $(shasum -a 256 fuzz/Cargo.lock) != "$lock_checksum" ]]; then
        echo 'fuzz/Cargo.lock changed. Refresh it against the workspace lockfile before running fuzz tests.' >&2
        exit 1
    fi
    tail -n 1 "fuzz/artifacts/$target/run.log"
done
