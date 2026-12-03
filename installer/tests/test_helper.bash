#!/usr/bin/env bash

setup() {
    export INSTALLER_LIB_DIR="$BATS_TEST_DIRNAME/../lib"
    export INSTALLER_ENTRYPOINT="$BATS_TEST_DIRNAME/../install.sh"
    export BEARNET_STATE_ROOT="$BATS_TEST_TMPDIR/state"
    export BEARNET_CONFIG_ROOT="$BATS_TEST_TMPDIR/config"
    export BEARNET_LOG_ROOT="$BATS_TEST_TMPDIR/log"
    export TEST_SCRIPT="$BATS_TEST_TMPDIR/script.sh"
    export SECRET_INPUT="$BATS_TEST_TMPDIR/secret-input"
    export PTY_OUTPUT="$BATS_TEST_TMPDIR/pty-output"
    TERMINAL_OUTPUT_INDEX=0
    umask 077
}

make_script() {
    # shellcheck disable=SC2016
    {
        printf '%s\n' \
            '#!/usr/bin/env bash' \
            'source "$INSTALLER_LIB_DIR/common.sh"' \
            'source "$INSTALLER_LIB_DIR/redact.sh"' \
            'source "$INSTALLER_LIB_DIR/log.sh"' \
            'source "$INSTALLER_LIB_DIR/state.sh"' \
            'source "$INSTALLER_LIB_DIR/ui.sh"'
        cat
    } > "$TEST_SCRIPT"
}

run_script() {
    run bash "$TEST_SCRIPT"
    TERMINAL_OUTPUT_INDEX=$((TERMINAL_OUTPUT_INDEX + 1))
    # shellcheck disable=SC2154
    printf '%s' "$output" > "$BATS_TEST_TMPDIR/terminal-output.$TERMINAL_OUTPUT_INDEX"
}

assert_file_equals() {
    local expected=$1
    local actual=$2
    if ! cmp -s -- "$expected" "$actual"; then
        printf 'Файлы различаются: %s и %s\n' "$expected" "$actual" >&2
        diff -u -- "$expected" "$actual" >&2 || true
        return 1
    fi
}

assert_file_contains() {
    local file=$1
    local text=$2
    if ! grep -F -q -- "$text" "$file"; then
        printf 'В файле %s не найдено: %s\n' "$file" "$text" >&2
        return 1
    fi
}

assert_file_not_contains() {
    local file=$1
    local text=$2
    if grep -F -q -- "$text" "$file"; then
        printf 'В файле %s найден запрещённый текст: %s\n' "$file" "$text" >&2
        return 1
    fi
}

assert_mode() {
    local expected=$1
    local path=$2
    local actual
    actual="$(stat -c '%a' "$path")"
    if [[ $actual != "$expected" ]]; then
        printf 'Режим %s: ожидался %s, получен %s\n' "$path" "$expected" "$actual" >&2
        return 1
    fi
}

run_secret_pty() {
    python3 - <<'PY'
import errno
import os
import pty
import select
import signal
import sys
import time

script = os.environ["TEST_SCRIPT"]
with open(os.environ["SECRET_INPUT"], "rb") as secret_file:
    secret = secret_file.read()

pid, master = pty.fork()
if pid == 0:
    os.execv("/bin/bash", ["bash", script])

output = bytearray()
sent = False
deadline = time.monotonic() + 10
status = None
try:
    while time.monotonic() < deadline:
        ready, _, _ = select.select([master], [], [], 0.1)
        if ready:
            try:
                chunk = os.read(master, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                chunk = b""
            if not chunk:
                break
            output.extend(chunk)
            if not sent and b"SECRET_PROMPT" in output:
                os.write(master, secret + b"\n")
                sent = True
        waited, raw_status = os.waitpid(pid, os.WNOHANG)
        if waited == pid:
            status = raw_status
            break
    if status is None:
        waited, raw_status = os.waitpid(pid, os.WNOHANG)
        if waited == pid:
            status = raw_status
        else:
            os.kill(pid, signal.SIGTERM)
            os.waitpid(pid, 0)
            raise RuntimeError("PTY test timed out")
finally:
    os.close(master)

with open(os.environ["PTY_OUTPUT"], "wb") as pty_output:
    pty_output.write(output)
if not sent:
    raise RuntimeError("Secret prompt was not observed")
if os.WIFEXITED(status):
    sys.exit(os.WEXITSTATUS(status))
sys.exit(128 + os.WTERMSIG(status))
PY
}
