#!/usr/bin/env bash

set -Eeuo pipefail
umask 077

PROJECT_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
BUILD_SCRIPT="$PROJECT_ROOT/scripts/release/build-binaries.sh"
PUBLISH_SCRIPT="$PROJECT_ROOT/scripts/release/publish-public.sh"
PUBLIC_INSTALLER="$PROJECT_ROOT/release-public/install.sh"
VERIFY_LIB="$PROJECT_ROOT/installer/lib/verify.sh"
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/bearnet-release-pipeline.XXXXXXXX")
SIGN_SOURCE="$TEST_ROOT/sign-source"
SIGN_SCRIPT="$SIGN_SOURCE/scripts/release/sign-manifest.sh"
TEST_SIGNING_HOME="$TEST_ROOT/signing-home"
TEST_PUBLIC_KEY="$TEST_ROOT/test-public.asc"
TEST_PASSPHRASE="ephemeral-pipeline-passphrase"
TEST_UPLOAD_TOKEN="ephemeral-upload-token"
TEST_COUNT=0
TEST_FAILURES=0

cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT

# Keep the disposable signing identity independent of the production pin.
mkdir -p "$SIGN_SOURCE/scripts/release" "$SIGN_SOURCE/installer/lib"
cp "$PROJECT_ROOT/scripts/release/"{sign-manifest.sh,embed-installer.py} "$SIGN_SOURCE/scripts/release/"
cp -R "$PROJECT_ROOT/release-public" "$SIGN_SOURCE/release-public"
sed -E 's/production_fingerprint="[A-F0-9]*"/production_fingerprint=""/' \
    "$VERIFY_LIB" > "$SIGN_SOURCE/installer/lib/verify.sh"

mkdir -p "$TEST_SIGNING_HOME"
chmod 700 "$TEST_SIGNING_HOME"
gpg --homedir "$TEST_SIGNING_HOME" --batch --quiet --generate-key <<EOF
Key-Type: EDDSA
Key-Curve: ed25519
Key-Usage: sign
Name-Real: BearNet Pipeline Test
Expire-Date: 0
Passphrase: $TEST_PASSPHRASE
%commit
EOF
TEST_FINGERPRINT=$(gpg --homedir "$TEST_SIGNING_HOME" --batch --with-colons --list-keys 2>/dev/null |
    awk -F: '$1 == "fpr" { print $10; exit }')
gpg --homedir "$TEST_SIGNING_HOME" --batch --quiet --armor --export \
    "$TEST_FINGERPRINT" > "$TEST_PUBLIC_KEY"
TEST_PRIVATE_KEY=$(printf '%s\n' "$TEST_PASSPHRASE" |
    gpg --homedir "$TEST_SIGNING_HOME" --batch --quiet --pinentry-mode loopback \
        --passphrase-fd 0 --armor --export-secret-keys "$TEST_FINGERPRINT")

new_case() {
    CASE="$TEST_ROOT/$1"
    mkdir -p "$CASE"
}

make_fake_cargo() {
    mkdir -p "$CASE/fake-bin" "$CASE/web-dist/assets"
    printf '<html lang="ru"></html>\n' >"$CASE/web-dist/index.html"
    printf '"synthetic web asset";\n' >"$CASE/web-dist/assets/test.js"
    export BEARNET_WEB_DIST="$CASE/web-dist"
    cat > "$CASE/fake-bin/cargo" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
[ -f Cargo.toml ] || { printf 'Cargo.toml not found in build cwd\n' >&2; exit 2; }
target_dir=''
target=''
packages=()
locked=0
release=0
while [ "$#" -gt 0 ]; do
    case $1 in
        build) ;;
        --locked) locked=1 ;;
        --release) release=1 ;;
        --target-dir)
            target_dir=$2
            shift
            ;;
        --target)
            target=$2
            shift
            ;;
        -p)
            packages+=("$2")
            shift
            ;;
        *)
            printf 'unexpected cargo argument\n' >&2
            exit 2
            ;;
    esac
    shift
done
[ "$locked" -eq 1 ] && [ "$release" -eq 1 ] && [ -n "$target_dir" ] && [ -n "$target" ]
expected='bearnet-server bearnet-control bearnet-gateway bearnet-helper'
[ "${packages[*]}" = "$expected" ]
for package in "${packages[@]}"; do
    if [[ ${BEARNET_TEST_OMIT_BINARY-} == "$package" ]]; then
        continue
    fi
    binary="$target_dir/$target/release/$package"
    mkdir -p "$(dirname "$binary")"
    printf 'fixture-binary package=%s target=%s\n' "$package" "$target" > "$binary"
    chmod 755 "$binary"
done
EOF
    chmod 755 "$CASE/fake-bin/cargo"
    export PATH="$CASE/fake-bin:$PATH"
}

make_release_artifacts() {
    local directory=$1
    local flavor=${2:-one}
    mkdir -p "$directory"
    printf 'linux-x86_64-%s\n' "$flavor" > "$directory/bearnet-linux-x86_64.tar.gz"
    printf 'linux-arm64-%s\n' "$flavor" > "$directory/bearnet-linux-arm64.tar.gz"
    printf 'macos-universal-%s\n' "$flavor" > "$directory/bearnet-macos-universal.tar.gz"
}

sign_release() {
    local version=$1
    local artifacts=$2
    local output=$3
    env RELEASE_SIGNING_KEY="$TEST_PRIVATE_KEY" \
        RELEASE_SIGNING_PASSPHRASE="$TEST_PASSPHRASE" \
        RELEASE_UPLOAD_TOKEN="$TEST_UPLOAD_TOKEN" \
        SOURCE_DATE_EPOCH=1893456000 \
        "$SIGN_SCRIPT" --version "$version" --artifacts "$artifacts" --output "$output"
}

publish_release() {
    local staging=$1
    local public_root=$2
    env RELEASE_UPLOAD_TOKEN="$TEST_UPLOAD_TOKEN" \
        BEARNET_RELEASE_TEST_MODE=1 \
        BEARNET_RELEASE_KEYRING="$TEST_PUBLIC_KEY" \
        BEARNET_RELEASE_FINGERPRINT="$TEST_FINGERPRINT" \
        "$PUBLISH_SCRIPT" --dry-run --staging "$staging" --public-root "$public_root"
}

assert_text_absent() {
    local needle=$1
    local path
    local status
    shift
    for path in "$@"; do
        [ -e "$path" ]
    done
    if grep -R -F -q -- "$needle" "$@"; then
        printf 'Обнаружен запрещенный секрет или признак ложного успеха\n' >&2
        return 1
    else
        status=$?
    fi
    [ "$status" -eq 1 ]
}

assert_public_allowlist() {
    python3 - "$1" <<'PY'
import os
import sys
from pathlib import Path

root = Path(sys.argv[1])
current = root / "current"
assert current.is_symlink()
release = root / "releases" / os.readlink(current).split("/")[-1]
actual = sorted(
    str(path.relative_to(release))
    for path in release.rglob("*")
    if path.is_file()
)
expected = sorted([
    "README.md",
    "SHA256SUMS",
    "SHA256SUMS.asc",
    "bearnet-linux-arm64.tar.gz",
    "bearnet-linux-x86_64.tar.gz",
    "bearnet-macos-universal.tar.gz",
    "install.sh",
    "keys/bearnet-release-public.asc",
    "manifest.json",
    "manifest.json.asc",
])
assert actual == expected, (actual, expected)
for path in release.rglob("*"):
    assert not path.is_symlink(), path
PY
}

test_reproducible_linux_packaging() {
    new_case reproducible-linux
    make_fake_cargo
    cd "$CASE"
    mkdir "$CASE/first" "$CASE/second"
    SOURCE_DATE_EPOCH=1700000000 "$BUILD_SCRIPT" \
        --version 1.2.3 --platform linux-x86_64 --output "$CASE/first"
    SOURCE_DATE_EPOCH=1700000000 "$BUILD_SCRIPT" \
        --version 1.2.3 --platform linux-x86_64 --output "$CASE/second"
    cmp "$CASE/first/bearnet-linux-x86_64.tar.gz" \
        "$CASE/second/bearnet-linux-x86_64.tar.gz"
    python3 - "$CASE/first/bearnet-linux-x86_64.tar.gz" <<'PY'
import io
import sys
import tarfile

expected = [
    "bearnet/bearnet-control",
    "bearnet/bearnet-gateway",
    "bearnet/bearnet-helper",
    "bearnet/bearnet-server",
]
with tarfile.open(sys.argv[1], "r:gz") as archive:
    members = archive.getmembers()
    assert [member.name for member in members] == expected
    for member in members:
        assert member.isfile()
        assert member.mode == 0o755
        assert member.uid == member.gid == 0
        assert member.uname == member.gname == ""
        assert member.mtime == 1700000000
        package = member.name.rsplit("-", 1)[-1]
        if member.name.endswith("bearnet-server"):
            package = "server"
        data = archive.extractfile(member).read().decode()
        assert data == (
            "fixture-binary package=bearnet-" + package +
            " target=x86_64-unknown-linux-gnu\n"
        ), (member.name, data)
PY
}

test_missing_build_binary_is_not_packaged() {
    new_case missing-build-binary
    make_fake_cargo
    mkdir "$CASE/output"
    set +e
    BEARNET_TEST_OMIT_BINARY=bearnet-helper "$BUILD_SCRIPT" \
        --version 1.2.3 --platform linux-arm64 --output "$CASE/output" \
        > "$CASE/output.log" 2>&1
    local status=$?
    set -e
    [ "$status" -ne 0 ]
    grep -F -q 'bearnet-helper' "$CASE/output.log"
    [ ! -e "$CASE/output/bearnet-linux-arm64.tar.gz" ]
    [ -z "$(ls -A "$CASE/output")" ]
}

test_universal_macos_packaging_is_separate() {
    new_case universal-macos
    local package
    for package in bearnet-server bearnet-control bearnet-gateway bearnet-helper; do
        mkdir -p "$CASE/x86_64" "$CASE/arm64"
        printf 'x86_64:%s\n' "$package" > "$CASE/x86_64/$package"
        printf 'arm64:%s\n' "$package" > "$CASE/arm64/$package"
        chmod 755 "$CASE/x86_64/$package" "$CASE/arm64/$package"
    done
    mkdir -p "$CASE/fake-bin"
    cat > "$CASE/fake-bin/lipo" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
[ "$1" = -create ]
shift
inputs=()
while [ "$#" -gt 0 ]; do
    if [ "$1" = -output ]; then
        output=$2
        break
    fi
    inputs+=("$1")
    shift
done
[ "${#inputs[@]}" -eq 2 ]
cat -- "${inputs[@]}" > "$output"
chmod 755 "$output"
EOF
    chmod 755 "$CASE/fake-bin/lipo"
    export PATH="$CASE/fake-bin:$PATH"
    mkdir "$CASE/output"
    SOURCE_DATE_EPOCH=1700000000 "$BUILD_SCRIPT" \
        --version 1.2.3 --platform macos-universal \
        --x86_64-dir "$CASE/x86_64" --arm64-dir "$CASE/arm64" \
        --output "$CASE/output"
    python3 - "$CASE/output/bearnet-macos-universal.tar.gz" <<'PY'
import sys
import tarfile

with tarfile.open(sys.argv[1], "r:gz") as archive:
    assert len(archive.getmembers()) == 4
    for member in archive.getmembers():
        package = member.name.split("/")[-1]
        expected = "x86_64:" + package + "\narm64:" + package + "\n"
        assert archive.extractfile(member).read().decode() == expected
PY
    [ ! -e "$CASE/output/manifest.json" ]
}

test_signed_release_manifest_and_checksums() {
    new_case signed-release
    make_release_artifacts "$CASE/artifacts"
    sign_release 1.2.3 "$CASE/artifacts" "$CASE/staging" > "$CASE/sign.log" 2>&1
    python3 - "$CASE/staging" "$TEST_FINGERPRINT" <<'PY'
import hashlib
import json
import os
import sys
from pathlib import Path

root = Path(sys.argv[1])
manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
assert set(manifest) == {"version", "channel", "released_at", "artifacts"}
assert manifest["version"] == "1.2.3"
assert manifest["channel"] == "beta"
assert manifest["released_at"] == "2030-01-01T00:00:00Z"
assert len(manifest["artifacts"]) == 2
for artifact, arch in zip(manifest["artifacts"], ["x86_64", "arm64"]):
    path = root / ("bearnet-linux-" + arch + ".tar.gz")
    assert set(artifact) == {"name", "os", "arch", "sha256", "size"}
    assert artifact["name"] == path.name
    assert artifact["os"] == "linux"
    assert artifact["arch"] == arch
    assert artifact["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert artifact["size"] == path.stat().st_size
assert all("macos" not in artifact["name"] for artifact in manifest["artifacts"])
lines = (root / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
actual = {line.split("  ", 1)[1] for line in lines}
expected = {
    "README.md",
    "bearnet-linux-arm64.tar.gz",
    "bearnet-linux-x86_64.tar.gz",
    "bearnet-macos-universal.tar.gz",
    "install.sh",
    "keys/bearnet-release-public.asc",
    "manifest.json",
}
assert actual == expected, actual
for line in lines:
    digest, name = line.split("  ", 1)
    assert digest == hashlib.sha256((root / name).read_bytes()).hexdigest()
assert not any("macos" in artifact["os"] for artifact in manifest["artifacts"])
PY
    # shellcheck disable=SC2016
    env BEARNET_RELEASE_TEST_MODE=1 \
        BEARNET_RELEASE_KEYRING="$TEST_PUBLIC_KEY" \
        BEARNET_RELEASE_FINGERPRINT="$TEST_FINGERPRINT" \
        bash -c 'source "$1" && verify_manifest "$2" "$3"' \
        _ "$VERIFY_LIB" "$CASE/staging/manifest.json" "$CASE/staging/manifest.json.asc"
    mkdir -p "$CASE/verify-home"
    chmod 700 "$CASE/verify-home"
    gpg --homedir "$CASE/verify-home" --batch --quiet \
        --no-default-keyring --keyring "$CASE/verify-home/trustedkeys.kbx" \
        --import "$CASE/staging/keys/bearnet-release-public.asc"
    gpgv --homedir "$CASE/verify-home" \
        "$CASE/staging/SHA256SUMS.asc" "$CASE/staging/SHA256SUMS" 2>/dev/null
    assert_text_absent "$TEST_PASSPHRASE" "$CASE/staging" "$CASE/sign.log"
    assert_text_absent "$TEST_UPLOAD_TOKEN" "$CASE/staging" "$CASE/sign.log"
    assert_text_absent 'BEGIN PGP PRIVATE KEY BLOCK' "$CASE/staging" "$CASE/sign.log"
}

test_signing_requires_secrets_and_both_linux_artifacts() {
    new_case signing-fail-closed
    make_release_artifacts "$CASE/artifacts"
    set +e
    env -u RELEASE_SIGNING_KEY -u RELEASE_SIGNING_PASSPHRASE \
        "$SIGN_SCRIPT" --version 1.2.3 --artifacts "$CASE/artifacts" --output "$CASE/no-key" \
        > "$CASE/no-key.log" 2>&1
    local status=$?
    set -e
    [ "$status" -ne 0 ]
    grep -F -q 'RELEASE_SIGNING_KEY' "$CASE/no-key.log"
    [ ! -e "$CASE/no-key" ]

    rm "$CASE/artifacts/bearnet-linux-arm64.tar.gz"
    set +e
    sign_release 1.2.3 "$CASE/artifacts" "$CASE/incomplete" > "$CASE/incomplete.log" 2>&1
    status=$?
    set -e
    [ "$status" -ne 0 ]
    grep -F -q 'bearnet-linux-arm64.tar.gz' "$CASE/incomplete.log"
    [ ! -e "$CASE/incomplete" ]
    assert_text_absent "$TEST_PASSPHRASE" "$CASE/no-key.log" "$CASE/incomplete.log"
}

test_local_dry_run_publish_has_only_public_allowlist() {
    new_case local-publish
    make_release_artifacts "$CASE/artifacts"
    sign_release 1.2.3 "$CASE/artifacts" "$CASE/staging"
    publish_release "$CASE/staging" "$CASE/public"
    [ "$(readlink "$CASE/public/current")" = "releases/1.2.3" ]
    assert_public_allowlist "$CASE/public"
    assert_text_absent "$TEST_PASSPHRASE" "$CASE/public"
    assert_text_absent "$TEST_UPLOAD_TOKEN" "$CASE/public"
    assert_text_absent 'BEGIN PGP PRIVATE KEY BLOCK' "$CASE/public"
}

test_publish_rejects_private_and_unrelated_staging_files() {
    new_case private-allowlist
    make_release_artifacts "$CASE/artifacts" old
    sign_release 1.2.3 "$CASE/artifacts" "$CASE/staging-old"
    publish_release "$CASE/staging-old" "$CASE/public"

    make_release_artifacts "$CASE/artifacts-new" new
    sign_release 2.0.0 "$CASE/artifacts-new" "$CASE/staging-new"
    printf 'private-source\n' > "$CASE/staging-new/Cargo.toml"
    mkdir "$CASE/staging-new/private-profiles"
    printf 'private-profile\n' > "$CASE/staging-new/private-profiles/admin.json"
    printf 'CI log\n' > "$CASE/staging-new/ci.log"
    printf 'private key\n' > "$CASE/staging-new/private.asc"
    set +e
    publish_release "$CASE/staging-new" "$CASE/public" > "$CASE/publish.log" 2>&1
    local status=$?
    set -e
    [ "$status" -ne 0 ]
    [ "$(readlink "$CASE/public/current")" = "releases/1.2.3" ]
    [ ! -e "$CASE/public/releases/2.0.0" ]
    [ ! -e "$CASE/public/releases/1.2.3/Cargo.toml" ]
    [ ! -e "$CASE/public/releases/1.2.3/private.asc" ]
    assert_public_allowlist "$CASE/public"
}

test_tampered_checksums_cannot_publish_a_modified_macos_artifact() {
    new_case tampered-checksums
    make_release_artifacts "$CASE/artifacts" old
    sign_release 1.2.3 "$CASE/artifacts" "$CASE/staging-old"
    publish_release "$CASE/staging-old" "$CASE/public"
    make_release_artifacts "$CASE/artifacts-new" new
    sign_release 2.0.0 "$CASE/artifacts-new" "$CASE/staging-new"
    printf 'tampered-macos-artifact\n' > "$CASE/staging-new/bearnet-macos-universal.tar.gz"
    python3 - "$CASE/staging-new" <<'PY'
import hashlib
import sys
from pathlib import Path

root = Path(sys.argv[1])
name = "bearnet-macos-universal.tar.gz"
digest = hashlib.sha256((root / name).read_bytes()).hexdigest()
lines = []
for line in (root / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
    old_digest, entry = line.split("  ", 1)
    lines.append((digest if entry == name else old_digest) + "  " + entry + "\n")
(root / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")
PY
    set +e
    publish_release "$CASE/staging-new" "$CASE/public" > "$CASE/tampered.log" 2>&1
    local status=$?
    set -e
    [ "$status" -ne 0 ]
    [ "$(readlink "$CASE/public/current")" = "releases/1.2.3" ]
    [ ! -e "$CASE/public/releases/2.0.0" ]
    assert_public_allowlist "$CASE/public"
}

test_interrupted_publish_never_switches_current_to_partial_release() {
    new_case interrupted-publish
    make_release_artifacts "$CASE/artifacts" old
    sign_release 1.2.3 "$CASE/artifacts" "$CASE/staging-old"
    publish_release "$CASE/staging-old" "$CASE/public"
    make_release_artifacts "$CASE/artifacts-new" new
    sign_release 2.0.0 "$CASE/artifacts-new" "$CASE/staging-new"

    mkdir "$CASE/fake-bin"
    cat > "$CASE/fake-bin/cp" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
destination=${!#}
case $destination in
    "$PUBLIC_ROOT"/*/manifest.json.asc|"$PUBLIC_ROOT"/*/*/manifest.json.asc)
        "$REAL_CP" "$@"
        kill -TERM "$PPID"
        exit 0
        ;;
esac
exec "$REAL_CP" "$@"
EOF
    chmod 755 "$CASE/fake-bin/cp"
    export REAL_CP
    REAL_CP=$(command -v cp)
    export PUBLIC_ROOT="$CASE/public"
    export PATH="$CASE/fake-bin:$PATH"
    set +e
    publish_release "$CASE/staging-new" "$CASE/public" > "$CASE/interrupted.log" 2>&1
    local status=$?
    set -e
    [ "$status" -ne 0 ]
    [ "$(readlink "$CASE/public/current")" = "releases/1.2.3" ]
    [ ! -e "$CASE/public/releases/2.0.0" ]
    [ -z "$(compgen -G "$CASE/public/.bearnet-publish.*" || true)" ]
    assert_public_allowlist "$CASE/public"
}

test_signal_at_current_switch_cannot_leave_a_dangling_release() {
    new_case commit-point-signal
    make_release_artifacts "$CASE/artifacts" old
    sign_release 1.2.3 "$CASE/artifacts" "$CASE/staging-old"
    publish_release "$CASE/staging-old" "$CASE/public"
    make_release_artifacts "$CASE/artifacts-new" new
    sign_release 2.0.0 "$CASE/artifacts-new" "$CASE/staging-new"

    mkdir "$CASE/fake-bin"
    cat > "$CASE/fake-bin/mv" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
destination=${!#}
if [ "$destination" = "$PUBLIC_ROOT/current" ]; then
    "$REAL_MV" "$@"
    kill -TERM "$PPID"
    exit 0
fi
exec "$REAL_MV" "$@"
EOF
    chmod 755 "$CASE/fake-bin/mv"
    export REAL_MV
    REAL_MV=$(command -v mv)
    export PUBLIC_ROOT="$CASE/public"
    export PATH="$CASE/fake-bin:$PATH"
    set +e
    publish_release "$CASE/staging-new" "$CASE/public" > "$CASE/commit-point.log" 2>&1
    local status=$?
    set -e
    [ "$status" -ne 0 ]
    [ -e "$CASE/public/current/manifest.json" ]
    assert_public_allowlist "$CASE/public"
    [ -z "$(compgen -G "$CASE/public/.bearnet-publish.*" || true)" ]
}

test_repeated_publish_preserves_the_existing_working_release() {
    new_case repeated-existing-release
    make_release_artifacts "$CASE/artifacts"
    sign_release 1.2.3 "$CASE/artifacts" "$CASE/staging"
    publish_release "$CASE/staging" "$CASE/public"
    local before
    before=$(sha256sum "$CASE/public/current/manifest.json" | awk '{print $1}')
    set +e
    publish_release "$CASE/staging" "$CASE/public" > "$CASE/repeated.log" 2>&1
    local status=$?
    set -e
    [ "$status" -ne 0 ]
    [ "$(readlink "$CASE/public/current")" = "releases/1.2.3" ]
    [ "$(sha256sum "$CASE/public/current/manifest.json" | awk '{print $1}')" = "$before" ]
    assert_public_allowlist "$CASE/public"
}

test_concurrent_publish_late_cleanup_cannot_remove_the_winner() {
    new_case concurrent-existing-release
    make_release_artifacts "$CASE/artifacts"
    sign_release 1.2.3 "$CASE/artifacts" "$CASE/staging"
    mkdir "$CASE/fake-bin" "$CASE/race"
    cat > "$CASE/fake-bin/mv" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
destination=${!#}
if [ "$destination" = "$PUBLIC_ROOT/releases/1.2.3" ] && [ "$PUBLISH_ROLE" = loser ]; then
    : > "$RACE_DIR/loser-at-rename"
    for _ in {1..500}; do
        [ -e "$RACE_DIR/winner-complete" ] && break
        sleep 0.01
    done
    [ -e "$RACE_DIR/winner-complete" ]
fi
exec "$REAL_MV" "$@"
EOF
    chmod 755 "$CASE/fake-bin/mv"
    export REAL_MV
    REAL_MV=$(command -v mv)
    export PUBLIC_ROOT="$CASE/public" RACE_DIR="$CASE/race"
    export PATH="$CASE/fake-bin:$PATH"
    PUBLISH_ROLE=loser publish_release "$CASE/staging" "$CASE/public" > "$CASE/loser.log" 2>&1 &
    local loser_pid=$!
    for _ in {1..500}; do
        [ -e "$CASE/race/loser-at-rename" ] && break
        sleep 0.01
    done
    [ -e "$CASE/race/loser-at-rename" ]
    PUBLISH_ROLE=winner publish_release "$CASE/staging" "$CASE/public"
    : > "$CASE/race/winner-complete"
    set +e
    wait "$loser_pid"
    local loser_status=$?
    set -e
    [ "$loser_status" -ne 0 ]
    [ "$(readlink "$CASE/public/current")" = "releases/1.2.3" ]
    [ -e "$CASE/public/current/manifest.json" ]
    [ "$(cat "$CASE/public/current/bearnet-linux-x86_64.tar.gz")" = "linux-x86_64-one" ]
    assert_public_allowlist "$CASE/public"
}

test_publish_requires_explicit_dry_run_and_upload_token_contract() {
    new_case publish-contract
    make_release_artifacts "$CASE/artifacts"
    sign_release 1.2.3 "$CASE/artifacts" "$CASE/staging"
    set +e
    "$PUBLISH_SCRIPT" --staging "$CASE/staging" --public-root "$CASE/public-one" \
        > "$CASE/not-dry-run.log" 2>&1
    local status=$?
    set -e
    [ "$status" -ne 0 ]
    grep -F -q -- '--dry-run' "$CASE/not-dry-run.log"
    [ ! -e "$CASE/public-one" ]

    set +e
    env -u RELEASE_UPLOAD_TOKEN "$PUBLISH_SCRIPT" \
        --dry-run --staging "$CASE/staging" --public-root "$CASE/public-two" \
        > "$CASE/no-token.log" 2>&1
    status=$?
    set -e
    [ "$status" -ne 0 ]
    grep -F -q 'RELEASE_UPLOAD_TOKEN' "$CASE/no-token.log"
    [ ! -e "$CASE/public-two" ]
}

test_public_installer_fails_closed_while_unprovisioned() {
    new_case public-installer
    mkdir "$CASE/destination"
    set +e
    env -u BEARNET_RELEASE_BASE_URL -u BEARNET_RELEASE_TEST_MODE \
        "$PUBLIC_INSTALLER" 1.2.3 "$CASE/destination" > "$CASE/install.log" 2>&1
    local status=$?
    set -e
    [ "$status" -ne 0 ]
    grep -E -q 'unavailable|unprovisioned|недоступ|не настроен|beta' "$CASE/install.log"
    [ -z "$(ls -A "$CASE/destination")" ]

    set +e
    env BEARNET_RELEASE_BASE_URL=https://example.invalid \
        "$PUBLIC_INSTALLER" 1.2.3 "$CASE/destination" > "$CASE/untrusted.log" 2>&1
    status=$?
    set -e
    [ "$status" -ne 0 ]
    [ -z "$(ls -A "$CASE/destination")" ]
    assert_text_absent 'installed successfully' "$CASE/untrusted.log"
    assert_text_absent 'успешно установлен' "$CASE/untrusted.log"
}

test_public_installer_bundle_uses_only_pinned_deployment_files() {
    new_case public-installer-bundle
    python3 -B - "$PROJECT_ROOT" "$CASE" <<'PY_BUNDLE'
import base64
import hashlib
import importlib.util
import io
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

root, test_root = map(Path, sys.argv[1:])
spec = importlib.util.spec_from_file_location("embed", root / "scripts/release/embed-installer.py")
embed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(embed)
embed.ROOT = test_root
embed.TEMPLATE = test_root / "release-public/install.sh"
for relative in ("installer", "deploy", "release-public", "scripts"):
    shutil.copytree(root / relative, test_root / relative)
pin = "A" * 40
trust = test_root / "installer/lib/verify.sh"
trust.write_text(re.sub(r'production_fingerprint="[A-F0-9]*"', f'production_fingerprint="{pin}"', trust.read_text()))
keys = test_root / "installer/keys"
keys.mkdir(exist_ok=True)
(keys / "bearnet-release-public.asc").write_text("synthetic-pinned-key")
embed.TEMPLATE.write_text(re.sub(
    r"RELEASE_BASE_URL='[^']*'",
    "RELEASE_BASE_URL='https://github.com/codensk/bearnet-releases/releases/download'",
    embed.TEMPLATE.read_text(),
))
try:
    embed.build("1.2.3", "B" * 40)
except ValueError:
    pass
else:
    raise AssertionError("mismatched release signer was accepted")
script = embed.build("1.2.3", pin)
assert script == embed.build("1.2.3", pin)
assert "readonly RELEASE_VERSION='1.2.3'" in script
payload = re.search(r"<<'BEARNET_INSTALLER_PAYLOAD'\n(.+?)\nBEARNET_INSTALLER_PAYLOAD", script, re.S)[1]
archive = base64.b64decode(payload)
assert hashlib.sha256(archive).hexdigest() in script
with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
    files = bundle.getnames()
    assert "installer/keys/bearnet-release-public.asc" in files
    assert "installer/bearnetctl.sh" in files
    assert "deploy/systemd/bearnet-recovery.service" in files
    assert "scripts/render-caddyfile.sh" in files
    assert all(not name.startswith(("crates/", "installer/tests/", "scripts/release/")) for name in files)
subprocess.run(["bash", "-n"], input=script, text=True, check=True)
PY_BUNDLE
}

run_test() {
    local name=$1
    local function=$2
    local log="$TEST_ROOT/$name.tap.log"
    local status
    if [[ -n ${PIPELINE_ONLY-} && $name != "$PIPELINE_ONLY" ]]; then
        return 0
    fi
    TEST_COUNT=$((TEST_COUNT + 1))
    set +e
    (
        set -Eeuo pipefail
        "$function"
    ) > "$log" 2>&1
    status=$?
    set -e
    if [ "$status" -eq 0 ]; then
        printf 'ok %d - %s\n' "$TEST_COUNT" "$name"
    else
        TEST_FAILURES=$((TEST_FAILURES + 1))
        printf 'not ok %d - %s\n' "$TEST_COUNT" "$name"
        while IFS= read -r line; do
            printf '# %s\n' "$line"
        done < "$log"
    fi
}

run_test reproducible-linux-packaging test_reproducible_linux_packaging
run_test missing-build-binary test_missing_build_binary_is_not_packaged
run_test universal-macos-packaging test_universal_macos_packaging_is_separate
run_test signed-release-manifest test_signed_release_manifest_and_checksums
run_test signing-fail-closed test_signing_requires_secrets_and_both_linux_artifacts
run_test local-publish-allowlist test_local_dry_run_publish_has_only_public_allowlist
run_test private-files-rejected test_publish_rejects_private_and_unrelated_staging_files
run_test tampered-checksums test_tampered_checksums_cannot_publish_a_modified_macos_artifact
run_test interrupted-publish test_interrupted_publish_never_switches_current_to_partial_release
run_test commit-point-signal test_signal_at_current_switch_cannot_leave_a_dangling_release
run_test repeated-existing-release test_repeated_publish_preserves_the_existing_working_release
run_test concurrent-existing-release test_concurrent_publish_late_cleanup_cannot_remove_the_winner
run_test publish-contract test_publish_requires_explicit_dry_run_and_upload_token_contract
run_test public-installer-fail-closed test_public_installer_fails_closed_while_unprovisioned
run_test public-installer-bundle test_public_installer_bundle_uses_only_pinned_deployment_files

printf '1..%d\n' "$TEST_COUNT"
printf 'PIPELINE_RESULT: %d passed, %d failed\n' "$((TEST_COUNT - TEST_FAILURES))" "$TEST_FAILURES"
[ "$TEST_FAILURES" -eq 0 ]
