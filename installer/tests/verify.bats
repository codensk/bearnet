#!/usr/bin/env bats

setup_file() {
  export PROJECT_ROOT
  PROJECT_ROOT=$(cd "$BATS_TEST_DIRNAME/../.." && pwd)
  export VERIFY_LIB="$PROJECT_ROOT/installer/lib/verify.sh"
  export TEST_SIGNING_HOME="$BATS_FILE_TMPDIR/signing-home"
  export TEST_WRONG_SIGNING_HOME="$BATS_FILE_TMPDIR/wrong-signing-home"
  export TEST_KEYRING="$BATS_FILE_TMPDIR/trusted-public.asc"
  export TEST_WRONG_KEYRING="$BATS_FILE_TMPDIR/wrong-public.asc"

  generate_test_key "$TEST_SIGNING_HOME" "BearNet Verifier Test"
  generate_test_key "$TEST_WRONG_SIGNING_HOME" "BearNet Wrong Key Test"

  export TEST_FINGERPRINT
  TEST_FINGERPRINT=$(key_fingerprint "$TEST_SIGNING_HOME")
  export TEST_WRONG_FINGERPRINT
  TEST_WRONG_FINGERPRINT=$(key_fingerprint "$TEST_WRONG_SIGNING_HOME")

  gpg --homedir "$TEST_SIGNING_HOME" --batch --quiet --armor --export \
    "$TEST_FINGERPRINT" > "$TEST_KEYRING"
  gpg --homedir "$TEST_WRONG_SIGNING_HOME" --batch --quiet --armor --export \
    "$TEST_WRONG_FINGERPRINT" > "$TEST_WRONG_KEYRING"
}

teardown_file() {
  rm -rf -- "$TEST_SIGNING_HOME" "$TEST_WRONG_SIGNING_HOME"
}

setup() {
  TEST_MANIFEST="$BATS_TEST_TMPDIR/manifest.json"
  TEST_SIG="$BATS_TEST_TMPDIR/manifest.json.asc"
  write_valid_manifest
  sign_with "$TEST_SIGNING_HOME"
}

generate_test_key() {
  local home=$1
  local name=$2
  mkdir -p -m 700 "$home"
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

write_valid_manifest() {
  if [ -L "$TEST_MANIFEST" ]; then
    rm -- "$TEST_MANIFEST"
  fi
  cat > "$TEST_MANIFEST" <<'EOF'
{
  "version": "1.2.3",
  "channel": "beta",
  "released_at": "2026-11-30T12:34:56Z",
  "artifacts": [
    {
      "name": "bearnet-linux-x86_64.tar.gz",
      "os": "linux",
      "arch": "x86_64",
      "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "size": 12345
    },
    {
      "name": "bearnet-linux-arm64.tar.gz",
      "os": "linux",
      "arch": "arm64",
      "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "size": 67890
    }
  ]
}
EOF
}

sign_with() {
  if [ -L "$TEST_SIG" ]; then
    rm -- "$TEST_SIG"
  fi
  gpg --homedir "$1" --batch --quiet --yes --armor --detach-sign \
    --output "$TEST_SIG" "$TEST_MANIFEST"
}

mutate_manifest() {
  python3 - "$TEST_MANIFEST" "$@" <<'PY'
import copy
import json
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
manifest = json.loads(path.read_text(encoding="utf-8"))


def tokens(value):
    return re.findall(r"[A-Za-z_][A-Za-z0-9_]*|\[[0-9]+\]", value)


def get_value(root, value):
    for token in tokens(value):
        root = root[int(token[1:-1])] if token.startswith("[") else root[token]
    return root


def set_value(root, value, item):
    parts = tokens(value)
    for token in parts[:-1]:
        root = root[int(token[1:-1])] if token.startswith("[") else root[token]
    token = parts[-1]
    if token.startswith("["):
        root[int(token[1:-1])] = item
    else:
        root[token] = item


def delete_value(root, value):
    parts = tokens(value)
    for token in parts[:-1]:
        root = root[int(token[1:-1])] if token.startswith("[") else root[token]
    token = parts[-1]
    if token.startswith("["):
        del root[int(token[1:-1])]
    else:
        del root[token]


if len(sys.argv) == 4:
    set_value(manifest, sys.argv[2], sys.argv[3])
else:
    operation = sys.argv[2]
    if operation == '.artifacts += [.artifacts[0] | .name = "third"]':
        artifact = copy.deepcopy(manifest["artifacts"][0])
        artifact["name"] = "third"
        manifest["artifacts"].append(artifact)
    elif operation.startswith("del(") and operation.endswith(")"):
        delete_value(manifest, operation[4:-1])
    else:
        for assignment in operation.split(" | "):
            target, source = assignment.split(" = ", 1)
            value = get_value(manifest, source) if source.startswith(".") else json.loads(source)
            set_value(manifest, target, value)

next_path = Path(str(path) + ".next")
if next_path.is_symlink():
    next_path.unlink()
next_path.write_text(json.dumps(manifest), encoding="utf-8")
next_path.replace(path)
PY
}

run_verify() {
  run env -u BEARNET_RELEASE_TEST_MODE -u BEARNET_RELEASE_KEYRING \
    -u BEARNET_RELEASE_FINGERPRINT \
    BEARNET_RELEASE_TEST_MODE=1 \
    BEARNET_RELEASE_KEYRING="$TEST_KEYRING" \
    BEARNET_RELEASE_FINGERPRINT="$TEST_FINGERPRINT" \
    bash -c 'source "$1" && verify_manifest "$2" "$3"' \
    _ "$VERIFY_LIB" "$TEST_MANIFEST" "$TEST_SIG"
}

assert_verify_failure() {
  [ "$status" -ne 0 ]
  [[ "$output" == Ошибка:* ]]
  [ "${#output}" -le 240 ]
}

assert_signed_rejection() {
  sign_with "$TEST_SIGNING_HOME"
  run_verify
  assert_verify_failure
}

@test "accepts a valid signed Linux manifest with both architectures" {
  run_verify
  [ "$status" -eq 0 ]
  [ -z "$output" ]
}

@test "accepts bounded semver metadata and fractional UTC RFC3339" {
  mutate_manifest '.version = "1.2.3-beta.1+build.5" | .released_at = "2026-11-30T12:34:56.123456789Z"'
  sign_with "$TEST_SIGNING_HOME"
  run_verify
  [ "$status" -eq 0 ]
  [ -z "$output" ]
}

@test "production fails closed when trust is not provisioned" {
  run env -u BEARNET_RELEASE_TEST_MODE -u BEARNET_RELEASE_KEYRING \
    -u BEARNET_RELEASE_FINGERPRINT \
    bash -c 'source "$1" && verify_manifest "$2" "$3"' \
    _ "$VERIFY_LIB" "$TEST_MANIFEST" "$TEST_SIG"
  assert_verify_failure
}

@test "production cannot use test keyring and fingerprint overrides" {
  run env -u BEARNET_RELEASE_TEST_MODE \
    BEARNET_RELEASE_KEYRING="$TEST_KEYRING" \
    BEARNET_RELEASE_FINGERPRINT="$TEST_FINGERPRINT" \
    bash -c 'source "$1" && verify_manifest "$2" "$3"' \
    _ "$VERIFY_LIB" "$TEST_MANIFEST" "$TEST_SIG"
  assert_verify_failure
}

@test "test mode requires keyring and expected fingerprint together" {
  local keyring fingerprint
  for keyring in "" "$TEST_KEYRING"; do
    if [ -n "$keyring" ]; then
      fingerprint=""
    else
      fingerprint="$TEST_FINGERPRINT"
    fi
    run env BEARNET_RELEASE_TEST_MODE=1 \
      BEARNET_RELEASE_KEYRING="$keyring" \
      BEARNET_RELEASE_FINGERPRINT="$fingerprint" \
      bash -c 'source "$1" && verify_manifest "$2" "$3"' \
      _ "$VERIFY_LIB" "$TEST_MANIFEST" "$TEST_SIG"
    assert_verify_failure
  done
}

@test "rejects a signature made by an untrusted wrong key" {
  sign_with "$TEST_WRONG_SIGNING_HOME"
  run_verify
  assert_verify_failure
}

@test "requires the actual signer full fingerprint even in a combined keyring" {
  cat "$TEST_KEYRING" "$TEST_WRONG_KEYRING" > "$BATS_TEST_TMPDIR/combined.asc"
  sign_with "$TEST_WRONG_SIGNING_HOME"
  run env BEARNET_RELEASE_TEST_MODE=1 \
    BEARNET_RELEASE_KEYRING="$BATS_TEST_TMPDIR/combined.asc" \
    BEARNET_RELEASE_FINGERPRINT="$TEST_FINGERPRINT" \
    bash -c 'source "$1" && verify_manifest "$2" "$3"' \
    _ "$VERIFY_LIB" "$TEST_MANIFEST" "$TEST_SIG"
  assert_verify_failure
}

@test "rejects short partial lowercase and malformed expected fingerprints" {
  local fingerprint
  for fingerprint in "${TEST_FINGERPRINT:0:39}" "${TEST_FINGERPRINT,,}" \
    "not-a-fingerprint" "${TEST_FINGERPRINT}0"; do
    run env BEARNET_RELEASE_TEST_MODE=1 \
      BEARNET_RELEASE_KEYRING="$TEST_KEYRING" \
      BEARNET_RELEASE_FINGERPRINT="$fingerprint" \
      bash -c 'source "$1" && verify_manifest "$2" "$3"' \
      _ "$VERIFY_LIB" "$TEST_MANIFEST" "$TEST_SIG"
    assert_verify_failure
  done
}

@test "rejects a manifest whose version changed after signing" {
  mutate_manifest '.version = "9.9.9"'
  run_verify
  assert_verify_failure
}

@test "rejects a manifest whose architecture changed after signing" {
  mutate_manifest '.artifacts[0].arch = "arm64"'
  run_verify
  assert_verify_failure
}

@test "rejects a missing manifest and a missing signature" {
  rm "$TEST_MANIFEST"
  run_verify
  assert_verify_failure

  write_valid_manifest
  rm "$TEST_SIG"
  run_verify
  assert_verify_failure
}

@test "rejects a malformed detached signature" {
  printf 'not an OpenPGP signature\n' > "$TEST_SIG"
  run_verify
  assert_verify_failure
}

@test "checks the signature before attempting to parse manifest JSON" {
  printf '{ definitely not JSON $(touch should-not-exist)\n' > "$TEST_MANIFEST"
  printf 'not a signature\n' > "$TEST_SIG"
  run_verify
  assert_verify_failure
  [ "$output" = "Ошибка: проверка подписи не пройдена" ]
}

@test "rejects symlink manifest and signature substitution" {
  local manifest_target="$BATS_TEST_TMPDIR/manifest-target"
  local signature_target="$BATS_TEST_TMPDIR/signature-target"
  printf 'manifest-target-must-not-change\n' > "$manifest_target"
  printf 'signature-target-must-not-change\n' > "$signature_target"

  rm "$TEST_MANIFEST"
  ln -s "$manifest_target" "$TEST_MANIFEST"
  run_verify
  assert_verify_failure
  [ "$(cat "$manifest_target")" = "manifest-target-must-not-change" ]

  rm "$TEST_MANIFEST"
  write_valid_manifest
  rm "$TEST_SIG"
  ln -s "$signature_target" "$TEST_SIG"
  run_verify
  assert_verify_failure
  [ "$(cat "$signature_target")" = "signature-target-must-not-change" ]
}

@test "rejects non-regular manifest and signature inputs" {
  rm "$TEST_MANIFEST"
  mkdir "$TEST_MANIFEST"
  run_verify
  assert_verify_failure

  rmdir "$TEST_MANIFEST"
  write_valid_manifest
  rm "$TEST_SIG"
  mkdir "$TEST_SIG"
  run_verify
  assert_verify_failure
}

@test "rejects an oversized otherwise valid manifest before parsing" {
  printf '%*s' 65537 '' >> "$TEST_MANIFEST"
  assert_signed_rejection
}

@test "rejects an oversized detached signature" {
  printf '%*s' 65537 '' >> "$TEST_SIG"
  run_verify
  assert_verify_failure
}

@test "rejects malformed JSON even with a valid signature" {
  printf '{"version":"1.2.3", broken\n' > "$TEST_MANIFEST"
  assert_signed_rejection
}

@test "rejects unknown top-level and artifact fields" {
  mutate_manifest '.unexpected = true'
  assert_signed_rejection

  write_valid_manifest
  mutate_manifest '.artifacts[0].download_url = "https://example.invalid/artifact"'
  assert_signed_rejection
}

@test "requires every top-level release field" {
  local field
  for field in version channel released_at artifacts; do
    write_valid_manifest
    mutate_manifest "del(.$field)"
    assert_signed_rejection
  done
}

@test "requires every artifact field" {
  local field
  for field in name os arch sha256 size; do
    write_valid_manifest
    mutate_manifest "del(.artifacts[0].$field)"
    assert_signed_rejection
  done
}

@test "enforces strict top-level JSON types" {
  local filter
  for filter in '.version = 1' '.channel = 1' '.released_at = 1' '.artifacts = {}'; do
    write_valid_manifest
    mutate_manifest "$filter"
    assert_signed_rejection
  done
}

@test "enforces strict artifact JSON types including boolean sizes" {
  local filter
  for filter in '.artifacts[0].name = 1' '.artifacts[0].os = 1' \
    '.artifacts[0].arch = 1' '.artifacts[0].sha256 = 1' \
    '.artifacts[0].size = "12345"' '.artifacts[0].size = true'; do
    write_valid_manifest
    mutate_manifest "$filter"
    assert_signed_rejection
  done
}

@test "rejects invalid unbounded or unsafe release versions" {
  local long_version version
  long_version="1.2.3-$(printf 'a%.0s' {1..70})"
  for version in "" "1" "1.2" "v1.2.3" "01.2.3" "1.2.3-" \
    "1.2.3.." "1.2.3 beta" '1.2.3$(id)' "$long_version"; do
    write_valid_manifest
    mutate_manifest '.version' "$version"
    assert_signed_rejection
  done
}

@test "allows only the beta channel until audit" {
  local channel
  for channel in stable alpha nightly BETA; do
    write_valid_manifest
    mutate_manifest '.channel' "$channel"
    assert_signed_rejection
  done
}

@test "requires a real UTC RFC3339 release timestamp" {
  local released_at
  for released_at in "2026-11-30T12:34:56+00:00" "2026-02-30T00:00:00Z" \
    "2026-11-30 12:34:56Z" "2026-11-30T25:00:00Z" \
    "2026-11-30T12:34:56z" "2026-11-30T12:34:56Zjunk"; do
    write_valid_manifest
    mutate_manifest '.released_at' "$released_at"
    assert_signed_rejection
  done
}

@test "requires at least one and at most two Linux artifacts" {
  mutate_manifest '.artifacts = []'
  assert_signed_rejection

  write_valid_manifest
  mutate_manifest '.artifacts += [.artifacts[0] | .name = "third"]'
  assert_signed_rejection
}

@test "rejects traversal absolute shell whitespace glob and control artifact names" {
  local long_name name
  long_name=$(printf 'a%.0s' {1..129})
  for name in '../bearnet' '/tmp/bearnet' '..\bearnet' '..' \
    'bear net' 'bearnet$(id)' 'bearnet`id`' 'bearnet*' 'bearnet[0]' \
    $'bearnet\nlinux' 'bearnet;id' "$long_name"; do
    write_valid_manifest
    mutate_manifest '.artifacts[0].name' "$name"
    assert_signed_rejection
    [[ "$output" != *"$name"* ]]
  done
}

@test "rejects explicit NUL and escaped control characters in artifact names" {
  local codepoint
  for codepoint in 0 8 7 10; do
    write_valid_manifest
    python3 - "$TEST_MANIFEST" "$codepoint" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
manifest = json.loads(path.read_text(encoding="utf-8"))
manifest["artifacts"][0]["name"] = "bearnet" + chr(int(sys.argv[2])) + "bad"
path.write_text(json.dumps(manifest), encoding="utf-8")
PY
    assert_signed_rejection
  done
}

@test "treats shell substitution in signed manifest data as inert" {
  local marker="$BATS_TEST_TMPDIR/manifest-was-executed"
  local payload="bearnet\$(touch $marker)"
  mutate_manifest '.artifacts[0].name' "$payload"
  assert_signed_rejection
  [ ! -e "$marker" ]
  [[ "$output" != *"$payload"* ]]
}

@test "allows only Linux and the two exact architecture identifiers" {
  local filter
  for filter in '.artifacts[0].os = "darwin"' '.artifacts[0].os = "Linux"' \
    '.artifacts[0].arch = "amd64"' '.artifacts[0].arch = "aarch64"'; do
    write_valid_manifest
    mutate_manifest "$filter"
    assert_signed_rejection
  done
}

@test "requires exactly 64 lowercase hexadecimal SHA-256 characters" {
  local upper_sha value
  upper_sha=$(printf 'A%.0s' {1..64})
  for value in "$upper_sha" "abc123" \
    "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg" \
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; do
    write_valid_manifest
    mutate_manifest '.artifacts[0].sha256' "$value"
    assert_signed_rejection
  done
}

@test "requires positive safe integer artifact sizes" {
  local filter
  for filter in '.artifacts[0].size = 0' '.artifacts[0].size = -1' \
    '.artifacts[0].size = 1.5' '.artifacts[0].size = 9007199254740992'; do
    write_valid_manifest
    mutate_manifest "$filter"
    assert_signed_rejection
  done
}

@test "rejects duplicate artifact names" {
  mutate_manifest '.artifacts[1].name = .artifacts[0].name'
  assert_signed_rejection
}

@test "rejects duplicate OS and architecture identities" {
  mutate_manifest '.artifacts[1].arch = .artifacts[0].arch'
  assert_signed_rejection
}

@test "rejects duplicate JSON keys at release and artifact levels" {
  cat > "$TEST_MANIFEST" <<'EOF'
{"version":"1.2.3","version":"2.0.0","channel":"beta","released_at":"2026-11-30T12:34:56Z","artifacts":[{"name":"bearnet","os":"linux","arch":"x86_64","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":1}]}
EOF
  assert_signed_rejection

  cat > "$TEST_MANIFEST" <<'EOF'
{"version":"1.2.3","channel":"beta","released_at":"2026-11-30T12:34:56Z","artifacts":[{"name":"bearnet","name":"other","os":"linux","arch":"x86_64","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":1}]}
EOF
  assert_signed_rejection
}

@test "verifies and parses one protected copy during concurrent substitution" {
  local attack_bin="$BATS_TEST_TMPDIR/attack-bin"
  local swap_manifest="$BATS_TEST_TMPDIR/swapped-manifest.json"
  local attack_started="$BATS_TEST_TMPDIR/attack-started"
  local attack_done="$BATS_TEST_TMPDIR/attack-done"
  local attacker
  mkdir "$attack_bin"
  cp "$TEST_MANIFEST" "$swap_manifest"
  (
    TEST_MANIFEST="$swap_manifest"
    mutate_manifest '.released_at = "not-a-time"'
  )

  cat > "$attack_bin/gpgv" <<'EOF'
#!/bin/sh
"$REAL_GPGV" "$@"
rc=$?
: > "$ATTACK_STARTED"
attempt=0
while [ ! -e "$ATTACK_DONE" ] && [ "$attempt" -lt 500 ]; do
  sleep 0.01
  attempt=$((attempt + 1))
done
exit "$rc"
EOF
  chmod 755 "$attack_bin/gpgv"

  export REAL_GPGV
  REAL_GPGV=$(command -v gpgv)
  export ATTACK_STARTED="$attack_started" ATTACK_DONE="$attack_done"
  (
    for _ in {1..500}; do
      [ -e "$attack_started" ] && break
      sleep 0.01
    done
    [ -e "$attack_started" ] || exit 1
    mv -f -- "$swap_manifest" "$TEST_MANIFEST"
    : > "$attack_done"
  ) &
  attacker=$!
  export PATH="$attack_bin:$PATH"
  run_verify
  wait "$attacker"

  [ -e "$attack_done" ]
  [ "$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["released_at"])' "$TEST_MANIFEST")" = "not-a-time" ]
  [ "$status" -eq 0 ]
  [ -z "$output" ]
}

@test "accepts dash-prefixed relative manifest and signature paths" {
  local dash_dir="$BATS_TEST_TMPDIR/dash-paths"
  mkdir "$dash_dir"
  cp "$TEST_MANIFEST" "$dash_dir/-manifest.json"
  cp "$TEST_SIG" "$dash_dir/-signature.asc"

  run env BEARNET_RELEASE_TEST_MODE=1 \
    BEARNET_RELEASE_KEYRING="$TEST_KEYRING" \
    BEARNET_RELEASE_FINGERPRINT="$TEST_FINGERPRINT" \
    bash -c 'cd "$1" && source "$2" && verify_manifest "$3" "$4"' \
    _ "$dash_dir" "$VERIFY_LIB" "-manifest.json" "-signature.asc"
  [ "$status" -eq 0 ]
  [ -z "$output" ]
}

@test "fixture writers replace symlinks without changing harmless targets" {
  local target="$BATS_TEST_TMPDIR/fixture-target"
  printf 'fixture-target-must-not-change\n' > "$target"

  rm "$TEST_MANIFEST"
  ln -s "$target" "$TEST_MANIFEST"
  write_valid_manifest
  [ ! -L "$TEST_MANIFEST" ]
  [ "$(cat "$target")" = "fixture-target-must-not-change" ]

  rm "$TEST_SIG"
  ln -s "$target" "$TEST_SIG"
  sign_with "$TEST_SIGNING_HOME"
  [ ! -L "$TEST_SIG" ]
  [ "$(cat "$target")" = "fixture-target-must-not-change" ]
}

@test "removes temporary GPG homes after success and verification failure" {
  export TMPDIR="$BATS_TEST_TMPDIR/temp-root"
  mkdir "$TMPDIR"

  run_verify
  [ "$status" -eq 0 ]
  [ -z "$(ls -A "$TMPDIR")" ]

  printf 'bad signature\n' > "$TEST_SIG"
  run_verify
  assert_verify_failure
  [ -z "$(ls -A "$TMPDIR")" ]
}

@test "removes temporary GPG home when terminated during verification" {
  local signal_bin="$BATS_TEST_TMPDIR/signal-bin"
  mkdir "$signal_bin"
  cat > "$signal_bin/gpgv" <<'EOF'
#!/bin/sh
"$REAL_GPGV" "$@"
rc=$?
kill -TERM "$PPID"
exit "$rc"
EOF
  chmod 755 "$signal_bin/gpgv"
  export REAL_GPGV
  REAL_GPGV=$(command -v gpgv)
  export PATH="$signal_bin:$PATH"
  export TMPDIR="$BATS_TEST_TMPDIR/signal-temp-root"
  mkdir "$TMPDIR"

  run_verify
  [ "$status" -ne 0 ]
  [ -z "$(ls -A "$TMPDIR")" ]
}

@test "test-only keyring rejection does not pollute shared trust fixture" {
  local test_keyring="$BATS_TEST_TMPDIR/untrusted-keyring.asc"
  ln -s "$TEST_WRONG_KEYRING" "$test_keyring"
  run env BEARNET_RELEASE_TEST_MODE=1 \
    BEARNET_RELEASE_KEYRING="$test_keyring" \
    BEARNET_RELEASE_FINGERPRINT="$TEST_FINGERPRINT" \
    bash -c 'source "$1" && verify_manifest "$2" "$3"' \
    _ "$VERIFY_LIB" "$TEST_MANIFEST" "$TEST_SIG"
  assert_verify_failure
  [ -f "$TEST_KEYRING" ]
  [ ! -L "$TEST_KEYRING" ]

  run_verify
  [ "$status" -eq 0 ]
  [ -z "$output" ]
}

@test "manifest schema validates representative manifests when a validator is available" {
  python3 - "$PROJECT_ROOT/installer/manifest.schema.json" "$TEST_MANIFEST" <<'PY'
import copy
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    schema = json.load(stream)
with open(sys.argv[2], encoding="utf-8") as stream:
    manifest = json.load(stream)
try:
    import jsonschema
except ImportError:
    pass
else:
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema)
    validator.validate(manifest)

    prerelease = copy.deepcopy(manifest)
    prerelease["version"] = "1.2.3-beta.1+build.5"
    prerelease["released_at"] = "2026-11-30T12:34:56.123456789Z"
    validator.validate(prerelease)

    unsafe_name = copy.deepcopy(manifest)
    unsafe_name["artifacts"][0]["name"] = "../bearnet"
    assert list(validator.iter_errors(unsafe_name))
PY
}
