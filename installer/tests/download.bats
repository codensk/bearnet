#!/usr/bin/env bats
# shellcheck disable=SC2030,SC2031

setup_file() {
  export PROJECT_ROOT
  PROJECT_ROOT=$(cd "$BATS_TEST_DIRNAME/../.." && pwd)
  export DOWNLOAD_LIB="$PROJECT_ROOT/installer/lib/download.sh"
  export TEST_SIGNING_HOME="$BATS_FILE_TMPDIR/signing-home"
  export TEST_WRONG_SIGNING_HOME="$BATS_FILE_TMPDIR/wrong-signing-home"
  export TEST_KEYRING="$BATS_FILE_TMPDIR/trusted-public.asc"
  export WEB_ROOT="$BATS_FILE_TMPDIR/web"
  export CA_CERT="$BATS_FILE_TMPDIR/ca.crt"
  export SERVER_CERT="$BATS_FILE_TMPDIR/server.crt"
  export SERVER_KEY="$BATS_FILE_TMPDIR/server.key"
  export PORT_FILE="$BATS_FILE_TMPDIR/port"

  generate_test_key "$TEST_SIGNING_HOME" "BearNet Download Test"
  generate_test_key "$TEST_WRONG_SIGNING_HOME" "BearNet Download Wrong Key"
  export TEST_FINGERPRINT TEST_WRONG_FINGERPRINT
  TEST_FINGERPRINT=$(key_fingerprint "$TEST_SIGNING_HOME")
  TEST_WRONG_FINGERPRINT=$(key_fingerprint "$TEST_WRONG_SIGNING_HOME")
  gpg --homedir "$TEST_SIGNING_HOME" --batch --quiet --armor --export \
    "$TEST_FINGERPRINT" > "$TEST_KEYRING"

  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$BATS_FILE_TMPDIR/ca.key" -out "$CA_CERT" \
    -subj "/CN=BearNet Test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$SERVER_KEY" -out "$BATS_FILE_TMPDIR/server.csr" \
    -subj "/CN=localhost" >/dev/null 2>&1
  printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' \
    > "$BATS_FILE_TMPDIR/server.ext"
  openssl x509 -req -days 1 -in "$BATS_FILE_TMPDIR/server.csr" \
    -CA "$CA_CERT" -CAkey "$BATS_FILE_TMPDIR/ca.key" -CAcreateserial \
    -extfile "$BATS_FILE_TMPDIR/server.ext" -out "$SERVER_CERT" >/dev/null 2>&1

  mkdir -p "$WEB_ROOT"
  cat > "$BATS_FILE_TMPDIR/https_server.py" <<'PY'
import functools
import http.server
import os
import ssl
import sys

root, cert, key, port_file = sys.argv[1:]
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=root)
handler.log_message = lambda *args: None
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
server.socket = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).wrap_socket(
    server.socket, server_side=True
)
server.socket.context.load_cert_chain(cert, key)
with open(port_file, "w", encoding="ascii") as stream:
    stream.write(str(server.server_address[1]))
server.serve_forever()
PY
  python3 "$BATS_FILE_TMPDIR/https_server.py" \
    "$WEB_ROOT" "$SERVER_CERT" "$SERVER_KEY" "$PORT_FILE" \
    > "$BATS_FILE_TMPDIR/https-server.log" 2>&1 &
  export TEST_SERVER_PID=$!
  for _ in {1..100}; do
    [ -s "$PORT_FILE" ] && break
    sleep 0.05
  done
  [ -s "$PORT_FILE" ]
  export TEST_BASE_URL
  TEST_BASE_URL="https://localhost:$(cat "$PORT_FILE")"
  export TEST_CA_BUNDLE="$CA_CERT"
  export TEST_NO_PROXY="localhost,127.0.0.1"
}

teardown_file() {
  if [[ -n ${TEST_SERVER_PID-} ]]; then
    kill "$TEST_SERVER_PID" 2>/dev/null || true
    wait "$TEST_SERVER_PID" 2>/dev/null || true
  fi
  rm -rf -- "$TEST_SIGNING_HOME" "$TEST_WRONG_SIGNING_HOME"
}

setup() {
  TEST_VERSION="1.2.3"
  TEST_ARCH="x86_64"
  TEST_DEST="$BATS_TEST_TMPDIR/destination"
  TEST_RELEASE="$WEB_ROOT/$TEST_VERSION"
  TEST_MANIFEST="$TEST_RELEASE/manifest.json"
  TEST_SIG="$TEST_RELEASE/manifest.json.asc"
  X86_NAME="bearnet-linux-x86_64.tar.gz"
  ARM_NAME="bearnet-linux-arm64.tar.gz"
  mkdir -p "$TEST_DEST"
  if [ -L "$TEST_RELEASE" ]; then
    rm -- "$TEST_RELEASE"
  elif [ -e "$TEST_RELEASE" ]; then
    rm -rf -- "$TEST_RELEASE"
  fi
  mkdir -p "$TEST_RELEASE"
  printf 'verified x86 artifact\n' > "$TEST_RELEASE/$X86_NAME"
  printf 'verified arm64 artifact\n' > "$TEST_RELEASE/$ARM_NAME"
  write_release_manifest
  sign_manifest_with "$TEST_SIGNING_HOME" "$TEST_MANIFEST" "$TEST_SIG"
}

generate_test_key() {
  local home=$1
  local name=$2
  mkdir -p "$home"
  chmod 700 "$home"
  gpg --homedir "$home" --batch --quiet --generate-key <<EOF
%no-protection
Key-Type: EDDSA
Key-Curve: ed25519
Key-Usage: sign
Name-Real: $name
Expire-Date: 0
%commit
EOF
}

key_fingerprint() {
  gpg --homedir "$1" --batch --with-colons --list-keys |
    awk -F: '$1 == "fpr" { print $10; exit }'
}

write_release_manifest() {
  local x86_sha x86_size arm_sha arm_size
  x86_sha=$(sha256sum "$TEST_RELEASE/$X86_NAME" | awk '{print $1}')
  x86_size=$(wc -c < "$TEST_RELEASE/$X86_NAME" | tr -d ' ')
  arm_sha=$(sha256sum "$TEST_RELEASE/$ARM_NAME" | awk '{print $1}')
  arm_size=$(wc -c < "$TEST_RELEASE/$ARM_NAME" | tr -d ' ')
  cat > "$TEST_MANIFEST" <<EOF
{
  "version": "$TEST_VERSION",
  "channel": "beta",
  "released_at": "2026-11-30T12:34:56Z",
  "artifacts": [
    {
      "name": "$X86_NAME",
      "os": "linux",
      "arch": "x86_64",
      "sha256": "$x86_sha",
      "size": $x86_size
    },
    {
      "name": "$ARM_NAME",
      "os": "linux",
      "arch": "arm64",
      "sha256": "$arm_sha",
      "size": $arm_size
    }
  ]
}
EOF
}

sign_manifest_with() {
  local home=$1
  local manifest=$2
  local signature=$3
  if [ -L "$signature" ]; then
    rm -- "$signature"
  fi
  gpg --homedir "$home" --batch --quiet --yes --armor --detach-sign \
    --output "$signature" "$manifest"
}

set_manifest_version() {
  python3 - "$TEST_MANIFEST" "$1" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
manifest = json.loads(path.read_text(encoding="utf-8"))
manifest["version"] = sys.argv[2]
path.write_text(json.dumps(manifest), encoding="utf-8")
PY
}

set_artifact_field() {
  python3 - "$TEST_MANIFEST" "$1" "$2" "$3" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
manifest = json.loads(path.read_text(encoding="utf-8"))
manifest["artifacts"][int(sys.argv[2])][sys.argv[3]] = json.loads(sys.argv[4])
path.write_text(json.dumps(manifest), encoding="utf-8")
PY
}

run_download() {
  [ -f "$DOWNLOAD_LIB" ]
  # shellcheck disable=SC2016
  run env -u HTTPS_PROXY -u HTTP_PROXY -u ALL_PROXY \
    -u https_proxy -u http_proxy -u all_proxy \
    BEARNET_RELEASE_TEST_MODE=1 \
    BEARNET_RELEASE_KEYRING="$TEST_KEYRING" \
    BEARNET_RELEASE_FINGERPRINT="$TEST_FINGERPRINT" \
    BEARNET_RELEASE_BASE_URL="$TEST_BASE_URL" \
    BEARNET_ARCH="$TEST_ARCH" \
    CURL_CA_BUNDLE="$TEST_CA_BUNDLE" \
    NO_PROXY="$TEST_NO_PROXY" no_proxy="$TEST_NO_PROXY" \
    bash -c 'source "$1" && download_verified_release "$2" "$3"' \
    _ "$DOWNLOAD_LIB" "$TEST_VERSION" "$TEST_DEST"
}

preserve_working_artifact() {
  printf 'known-good-working-installation\n' > "$TEST_DEST/$X86_NAME"
}

assert_no_download_temporary_files_under() {
  local entries
  entries=$(compgen -G "$1/.bearnet-download.*" || true)
  [ -z "$entries" ]
}

assert_no_download_temporary_files() {
  assert_no_download_temporary_files_under "$TEST_DEST"
}

assert_download_failure() {
  [ "$status" -ne 0 ]
  [[ "$output" == Ошибка:* ]]
  [ "${#output}" -le 240 ]
  if [ -e "$TEST_DEST/$X86_NAME" ] && [ ! -L "$TEST_DEST/$X86_NAME" ]; then
    [ "$(cat "$TEST_DEST/$X86_NAME")" = "known-good-working-installation" ]
  fi
  assert_no_download_temporary_files
}

@test "downloads and atomically installs the verified x86_64 artifact only" {
  printf 'keep-this-file\n' > "$TEST_DEST/existing-config"
  run_download
  [ "$status" -eq 0 ]
  [ "$(cat "$TEST_DEST/$X86_NAME")" = "verified x86 artifact" ]
  [ "$(cat "$TEST_DEST/existing-config")" = "keep-this-file" ]
  [ ! -e "$TEST_DEST/$ARM_NAME" ]
  [ ! -e "$TEST_DEST/manifest.json" ]
  [ "$(stat -c '%a' "$TEST_DEST/$X86_NAME")" = "600" ]
  assert_no_download_temporary_files
}

@test "selects the normalized arm64 artifact from Task 2" {
  TEST_ARCH="arm64"
  run_download
  [ "$status" -eq 0 ]
  [ "$(cat "$TEST_DEST/$ARM_NAME")" = "verified arm64 artifact" ]
  [ ! -e "$TEST_DEST/$X86_NAME" ]
}

@test "rejects invalid versions destinations and unnormalized architectures" {
  local version
  for version in "" "1.2" "v1.2.3" "01.2.3" "1.2.3\$(id)" "1.2.3/4"; do
    TEST_VERSION=$version
    run_download
    assert_download_failure
  done

  TEST_VERSION="1.2.3"
  TEST_ARCH="aarch64"
  run_download
  assert_download_failure

  TEST_ARCH="x86_64"
  TEST_DEST="$BATS_TEST_TMPDIR/missing-destination"
  run_download
  assert_download_failure

  TEST_DEST="/"
  run_download
  [ "$status" -ne 0 ]
}

@test "fails closed when the release location is unprovisioned" {
  TEST_BASE_URL=""
  preserve_working_artifact
  run_download
  assert_download_failure
}

@test "rejects a signature from the wrong key without replacing a working artifact" {
  preserve_working_artifact
  sign_manifest_with "$TEST_WRONG_SIGNING_HOME" "$TEST_MANIFEST" "$TEST_SIG"
  run_download
  assert_download_failure
}

@test "rejects a manifest version modified after signing" {
  preserve_working_artifact
  set_manifest_version "9.9.9"
  run_download
  assert_download_failure
}

@test "rejects a correctly signed manifest for another requested version" {
  preserve_working_artifact
  set_manifest_version "1.2.4"
  sign_manifest_with "$TEST_SIGNING_HOME" "$TEST_MANIFEST" "$TEST_SIG"
  run_download
  assert_download_failure
}

@test "rejects an architecture modified after signing" {
  preserve_working_artifact
  set_artifact_field 0 arch '"arm64"'
  run_download
  assert_download_failure
}

@test "fails closed when the requested architecture has no signed artifact" {
  preserve_working_artifact
  python3 - "$TEST_MANIFEST" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
manifest = json.loads(path.read_text(encoding="utf-8"))
manifest["artifacts"] = manifest["artifacts"][1:]
path.write_text(json.dumps(manifest), encoding="utf-8")
PY
  sign_manifest_with "$TEST_SIGNING_HOME" "$TEST_MANIFEST" "$TEST_SIG"
  run_download
  assert_download_failure
}

@test "a missing remote artifact preserves the working installation" {
  preserve_working_artifact
  rm "$TEST_RELEASE/$X86_NAME"
  run_download
  assert_download_failure
}

@test "a truncated download preserves the working installation" {
  preserve_working_artifact
  python3 - "$TEST_RELEASE/$X86_NAME" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
data = path.read_bytes()
path.write_bytes(data[:-1])
PY
  run_download
  assert_download_failure
}

@test "an oversized download preserves the working installation" {
  preserve_working_artifact
  printf 'unexpected-extra-data' >> "$TEST_RELEASE/$X86_NAME"
  run_download
  assert_download_failure
}

@test "a same-size checksum mismatch preserves the working installation" {
  preserve_working_artifact
  python3 - "$TEST_RELEASE/$X86_NAME" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
path.write_bytes(b"X" * path.stat().st_size)
PY
  run_download
  assert_download_failure
}

@test "HTTP untrusted TLS and DNS failures never install bytes" {
  preserve_working_artifact
  TEST_BASE_URL="http://localhost:$(cat "$PORT_FILE")"
  run_download
  assert_download_failure

  TEST_BASE_URL="https://localhost:$(cat "$PORT_FILE")"
  TEST_CA_BUNDLE="/etc/ssl/certs/ca-certificates.crt"
  run_download
  assert_download_failure

  TEST_BASE_URL="https://bearnet.invalid"
  TEST_CA_BUNDLE="$CA_CERT"
  TEST_NO_PROXY="*"
  run_download
  assert_download_failure
}

@test "malicious signed filenames remain inert and cannot escape the destination" {
  local marker="$BATS_TEST_TMPDIR/manifest-code-executed"
  local payload="bearnet\$(touch $marker)"
  local name
  preserve_working_artifact
  for name in "../escaped" "/tmp/bearnet-absolute" "$payload"; do
    set_artifact_field 0 name "$(python3 -c 'import json, sys; print(json.dumps(sys.argv[1]))' "$name")"
    sign_manifest_with "$TEST_SIGNING_HOME" "$TEST_MANIFEST" "$TEST_SIG"
    run_download
    assert_download_failure
    [ ! -e "$BATS_TEST_TMPDIR/escaped" ]
    [ ! -e "$marker" ]
    [[ "$output" != *"$name"* ]]
  done
}

@test "destination and artifact symlinks are rejected without changing their targets" {
  local actual="$BATS_TEST_TMPDIR/actual-destination"
  local target="$BATS_TEST_TMPDIR/symlink-target"
  mkdir "$actual"
  printf 'do-not-change\n' > "$target"
  TEST_DEST="$BATS_TEST_TMPDIR/destination-link"
  ln -s "$actual" "$TEST_DEST"
  run_download
  [ "$status" -ne 0 ]
  [ -z "$(ls -A "$actual")" ]

  TEST_DEST="$BATS_TEST_TMPDIR/destination"
  rm "$TEST_DEST/$X86_NAME" 2>/dev/null || true
  ln -s "$target" "$TEST_DEST/$X86_NAME"
  run_download
  [ "$status" -ne 0 ]
  [ -L "$TEST_DEST/$X86_NAME" ]
  [ "$(cat "$target")" = "do-not-change" ]
  assert_no_download_temporary_files
}

@test "canonical destination validation rejects parent traversal to root explicitly" {
  TEST_DEST="/tmp/.."
  run_download
  [ "$status" -eq 2 ]
  [[ "$output" == *"канон"* || "$output" == *"canonical"* ]]
}

@test "an ancestor symlink is rejected before any download or target write" {
  local root="$BATS_TEST_TMPDIR/ancestor-validation"
  local actual="$root/actual"
  local target="$root/target"
  mkdir -p "$actual/destination" "$target/destination"
  printf 'actual-must-not-change\n' > "$actual/destination/$X86_NAME"
  printf 'target-must-not-change\n' > "$target/destination/$X86_NAME"
  ln -s "$actual" "$root/linked-ancestor"
  TEST_DEST="$root/linked-ancestor/destination"
  run_download
  [ "$status" -ne 0 ]
  [ "$(cat "$actual/destination/$X86_NAME")" = "actual-must-not-change" ]
  [ "$(cat "$target/destination/$X86_NAME")" = "target-must-not-change" ]
  assert_no_download_temporary_files_under "$actual/destination"
  assert_no_download_temporary_files_under "$target/destination"
}

@test "coordinated ancestor substitution cannot redirect downloads cleanup or final rename" {
  local root="$BATS_TEST_TMPDIR/ancestor-race"
  local wrapper="$BATS_TEST_TMPDIR/curl-ancestor-race"
  mkdir -p "$root/ancestor/destination" "$root/target/destination" "$wrapper"
  printf 'known-good-original\n' > "$root/ancestor/destination/$X86_NAME"
  printf 'target-must-not-change\n' > "$root/target/destination/$X86_NAME"
  cat > "$wrapper/curl" <<'EOF'
#!/usr/bin/env bash
artifact=0
for argument in "$@"; do
  case $argument in
    *bearnet-linux-x86_64.tar.gz) artifact=1 ;;
  esac
done
if [ "$artifact" -eq 1 ]; then
  work=$(compgen -G "$ATTACK_ANCESTOR/destination/.bearnet-download.*")
  [ -n "$work" ]
  cp -R -- "$work" "$ATTACK_TARGET/destination/"
  target_work="$ATTACK_TARGET/destination/$(basename "$work")"
  printf 'target-cleanup-must-not-run\n' > "$target_work/cleanup-sentinel"
  printf '%s' "$target_work" > "$ATTACK_TARGET_WORK_FILE"
  mv -- "$ATTACK_ANCESTOR" "$ATTACK_MOVED"
  ln -s "$ATTACK_TARGET" "$ATTACK_ANCESTOR"
  : > "$ATTACK_MARKER"
fi
exec "$REAL_CURL" "$@"
EOF
  chmod 755 "$wrapper/curl"
  export REAL_CURL
  REAL_CURL=$(command -v curl)
  export ATTACK_ANCESTOR="$root/ancestor"
  export ATTACK_TARGET="$root/target"
  export ATTACK_MOVED="$root/ancestor-moved"
  export ATTACK_MARKER="$root/substitution-complete"
  export ATTACK_TARGET_WORK_FILE="$root/target-work-path"
  export PATH="$wrapper:$PATH"
  TEST_DEST="$root/ancestor/destination"
  run_download
  [ "$status" -ne 0 ]
  [ -e "$ATTACK_MARKER" ]
  [ "$(cat "$root/target/destination/$X86_NAME")" = "target-must-not-change" ]
  [ "$(cat "$root/ancestor-moved/destination/$X86_NAME")" = "known-good-original" ]
  [ "$(cat "$(cat "$ATTACK_TARGET_WORK_FILE")/cleanup-sentinel")" = "target-cleanup-must-not-run" ]
  assert_no_download_temporary_files_under "$root/ancestor-moved/destination"
}

@test "verification and parsing use the same protected manifest snapshot" {
  local attack_dir="$BATS_TEST_TMPDIR/attack"
  local wrapper="$BATS_TEST_TMPDIR/wrapper"
  local evil_name="bearnet-linux-x86_64-evil.tar.gz"
  mkdir "$attack_dir" "$wrapper"
  printf 'attacker controlled artifact\n' > "$TEST_RELEASE/$evil_name"
  cp "$TEST_MANIFEST" "$attack_dir/manifest.json"
  python3 - "$attack_dir/manifest.json" "$TEST_RELEASE/$evil_name" "$evil_name" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
artifact = Path(sys.argv[2])
manifest = json.loads(path.read_text(encoding="utf-8"))
manifest["artifacts"][0]["name"] = sys.argv[3]
manifest["artifacts"][0]["sha256"] = hashlib.sha256(artifact.read_bytes()).hexdigest()
manifest["artifacts"][0]["size"] = artifact.stat().st_size
path.write_text(json.dumps(manifest), encoding="utf-8")
PY
  sign_manifest_with "$TEST_SIGNING_HOME" "$attack_dir/manifest.json" "$attack_dir/manifest.json.asc"
  cat > "$wrapper/gpgv" <<'EOF'
#!/usr/bin/env bash
"$REAL_GPGV" "$@"
rc=$?
if [ "$rc" -eq 0 ]; then
  for manifest in "$TEST_DEST"/.bearnet-download.*/incoming/manifest.json; do
    if [ -f "$manifest" ]; then
      cp "$ATTACK_DIR/manifest.json" "$manifest"
      cp "$ATTACK_DIR/manifest.json.asc" "${manifest%.json}.json.asc"
    fi
  done
fi
exit "$rc"
EOF
  chmod 755 "$wrapper/gpgv"
  export REAL_GPGV
  REAL_GPGV=$(command -v gpgv)
  export ATTACK_DIR="$attack_dir"
  export PATH="$wrapper:$PATH"
  run_download
  [ "$status" -eq 0 ]
  [ "$(cat "$TEST_DEST/$X86_NAME")" = "verified x86 artifact" ]
  [ ! -e "$TEST_DEST/$evil_name" ]
  assert_no_download_temporary_files
}

@test "interruption during an artifact download removes temporary data and preserves the old file" {
  local wrapper="$BATS_TEST_TMPDIR/curl-interrupt"
  mkdir "$wrapper"
  preserve_working_artifact
  cat > "$wrapper/curl" <<'EOF'
#!/usr/bin/env bash
artifact=0
output=""
previous=""
for argument in "$@"; do
  if [ "$previous" = "--output" ]; then
    output=$argument
  fi
  case $argument in
    *bearnet-linux-x86_64.tar.gz) artifact=1 ;;
  esac
  previous=$argument
done
if [ "$artifact" -eq 1 ]; then
  if [ "$output" = "-" ]; then
    printf 'partial-unverified-data\n'
  else
    printf 'partial-unverified-data\n' > "$output"
  fi
  kill -TERM "$PPID"
  exit 0
fi
exec "$REAL_CURL" "$@"
EOF
  chmod 755 "$wrapper/curl"
  export REAL_CURL
  REAL_CURL=$(command -v curl)
  export PATH="$wrapper:$PATH"
  run_download
  [ "$status" -ne 0 ]
  [ "$(cat "$TEST_DEST/$X86_NAME")" = "known-good-working-installation" ]
  assert_no_download_temporary_files
}

@test "HTTPS curl calls are bounded and never disable certificate verification" {
  local wrapper="$BATS_TEST_TMPDIR/curl-log"
  mkdir "$wrapper"
  cat > "$wrapper/curl" <<'EOF'
#!/usr/bin/env bash
printf '<%s>\n' "$@" >> "$CURL_ARGUMENT_LOG"
exec "$REAL_CURL" "$@"
EOF
  chmod 755 "$wrapper/curl"
  export REAL_CURL
  REAL_CURL=$(command -v curl)
  export CURL_ARGUMENT_LOG="$BATS_TEST_TMPDIR/curl-arguments"
  export PATH="$wrapper:$PATH"
  run_download
  [ "$status" -eq 0 ]
  grep -F -x -q '<-q>' "$CURL_ARGUMENT_LOG"
  grep -F -x -q '<--fail>' "$CURL_ARGUMENT_LOG"
  grep -F -x -q '<--proto>' "$CURL_ARGUMENT_LOG"
  grep -F -x -q '<=https>' "$CURL_ARGUMENT_LOG"
  grep -F -x -q '<--connect-timeout>' "$CURL_ARGUMENT_LOG"
  grep -F -x -q '<--max-time>' "$CURL_ARGUMENT_LOG"
  grep -F -x -q '<--max-filesize>' "$CURL_ARGUMENT_LOG"
  if grep -F -x -q '<--insecure>' "$CURL_ARGUMENT_LOG" ||
    grep -F -x -q '<-k>' "$CURL_ARGUMENT_LOG" ||
    grep -F -q '<http://' "$CURL_ARGUMENT_LOG"; then
    printf 'curl вызван с запрещенным ослаблением HTTPS\n' >&2
    return 1
  fi
}
