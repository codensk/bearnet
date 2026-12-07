#!/usr/bin/env bash

verify_manifest() (
  local manifest=${1-}
  local signature=${2-}
  local max_input_bytes=65536
  local keyring
  local expected_fingerprint
  local production_fingerprint="6ED357E9FD15AE79DED85A7889F98DD7DE908F30"
  local script_dir
  local gnupg_home
  local status_file
  local trusted_keyring
  local signer_fingerprints
  local protected_manifest
  local protected_signature
  local manifest_size
  local signature_size

  error() {
    printf 'Ошибка: %s\n' "$1" >&2
  }

  cleanup() {
    rm -rf -- "$gnupg_home"
  }

  if [ "$#" -ne 2 ]; then
    error "ожидаются пути к манифесту и отсоединенной подписи"
    return 1
  fi

  if [[ ${BEARNET_RELEASE_TEST_MODE:-} == "1" ]]; then
    keyring=${BEARNET_RELEASE_KEYRING:-}
    expected_fingerprint=${BEARNET_RELEASE_FINGERPRINT:-}
  else
    script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" 2>/dev/null && pwd -P) || {
      error "не удалось определить корень доверия"
      return 1
    }
    keyring="$script_dir/../keys/bearnet-release-public.asc"
    expected_fingerprint=$production_fingerprint
  fi

  if [[ ! $expected_fingerprint =~ ^[A-F0-9]{40}$ ]] || [ -z "$keyring" ]; then
    error "доверенный ключ или полный отпечаток не настроены"
    return 1
  fi

  if [[ ! -f $keyring || -L $keyring ]]; then
    error "ключ доверия должен быть обычным файлом без символических ссылок"
    return 1
  fi

  if [[ ! -f $manifest || -L $manifest || ! -f $signature || -L $signature ]]; then
    error "манифест и подпись должны быть обычными файлами без символических ссылок"
    return 1
  fi

  if ! command -v gpg >/dev/null 2>&1 || ! command -v gpgv >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
    error "для проверки требуются gpg, gpgv и python3"
    return 1
  fi

  gnupg_home=$(mktemp -d "${TMPDIR:-/tmp}/bearnet-verify.XXXXXXXX") || {
    error "не удалось создать временный дом GPG"
    return 1
  }
  chmod 700 "$gnupg_home" || {
    cleanup
    error "не удалось ограничить права временного дома GPG"
    return 1
  }
  trap cleanup EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 131' QUIT
  trap 'exit 143' TERM

  protected_manifest="$gnupg_home/manifest.json"
  protected_signature="$gnupg_home/signature.asc"
  if ! head -c "$((max_input_bytes + 1))" -- "$manifest" > "$protected_manifest" 2>/dev/null; then
    error "не удалось безопасно скопировать манифест"
    return 1
  fi
  if ! head -c "$((max_input_bytes + 1))" -- "$signature" > "$protected_signature" 2>/dev/null; then
    error "не удалось безопасно скопировать подпись"
    return 1
  fi
  manifest_size=$(wc -c < "$protected_manifest") || {
    error "не удалось прочитать размер манифеста"
    return 1
  }
  signature_size=$(wc -c < "$protected_signature") || {
    error "не удалось прочитать размер подписи"
    return 1
  }
  if (( manifest_size > max_input_bytes || signature_size > max_input_bytes )); then
    error "превышен допустимый размер манифеста или подписи"
    return 1
  fi

  trusted_keyring="$gnupg_home/trustedkeys.kbx"
  if ! gpg --homedir "$gnupg_home" --batch --quiet --no-default-keyring \
    --keyring "$trusted_keyring" --import -- "$keyring" >/dev/null 2>&1; then
    error "не удалось подготовить доверенный ключ"
    return 1
  fi

  status_file="$gnupg_home/status"
  if ! gpgv --homedir "$gnupg_home" \
    --status-fd 3 -- "$protected_signature" "$protected_manifest" 3> "$status_file" >/dev/null 2>&1; then
    error "проверка подписи не пройдена"
    return 1
  fi

  signer_fingerprints=$(awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" { print $3 }' "$status_file")
  if [[ $signer_fingerprints != "$expected_fingerprint" ]]; then
    error "полный отпечаток подписавшего ключа не совпадает"
    return 1
  fi

  if ! python3 - "$protected_manifest" >/dev/null 2>&1 <<'PY'; then
import json
import re
import sys
from datetime import datetime, timezone

MAX_SIZE = 9007199254740991
VERSION = re.compile(
    r"(0|[1-9][0-9]*)\."
    r"(0|[1-9][0-9]*)\."
    r"(0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
TIMESTAMP = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T"
    r"([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]{1,9})?Z"
)
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
SHA256 = re.compile(r"[0-9a-f]{64}")
RELEASE_KEYS = {"version", "channel", "released_at", "artifacts"}
ARTIFACT_KEYS = {"name", "os", "arch", "sha256", "size"}


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate key")
        value[key] = item
    return value


def invalid_constant(_value):
    raise ValueError("non-standard JSON constant")


def fail():
    sys.exit(1)


try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        manifest = json.load(
            stream,
            object_pairs_hook=unique_object,
            parse_constant=invalid_constant,
        )
except (OSError, UnicodeError, ValueError, RecursionError):
    fail()

if type(manifest) is not dict or set(manifest) != RELEASE_KEYS:
    fail()
if any(type(manifest[key]) is not str for key in ("version", "channel", "released_at")):
    fail()
if not 1 <= len(manifest["version"]) <= 64 or not VERSION.fullmatch(manifest["version"]):
    fail()
if manifest["channel"] != "beta":
    fail()
released_at = manifest["released_at"]
match = TIMESTAMP.fullmatch(released_at) if len(released_at) <= 30 else None
if match is None:
    fail()
try:
    datetime(*(int(part) for part in match.groups()), tzinfo=timezone.utc)
except ValueError:
    fail()

artifacts = manifest["artifacts"]
if type(artifacts) is not list or not 1 <= len(artifacts) <= 2:
    fail()
names = set()
identities = set()
for artifact in artifacts:
    if type(artifact) is not dict or set(artifact) != ARTIFACT_KEYS:
        fail()
    if any(type(artifact[key]) is not str for key in ("name", "os", "arch", "sha256")):
        fail()
    if type(artifact["size"]) is not int:
        fail()
    name = artifact["name"]
    if not 1 <= len(name) <= 128 or not NAME.fullmatch(name):
        fail()
    if artifact["os"] != "linux" or artifact["arch"] not in ("x86_64", "arm64"):
        fail()
    if not SHA256.fullmatch(artifact["sha256"]):
        fail()
    if not 1 <= artifact["size"] <= MAX_SIZE:
        fail()
    identity = (artifact["os"], artifact["arch"])
    if name in names or identity in identities:
        fail()
    names.add(name)
    identities.add(identity)
PY
    error "манифест не соответствует строгой схеме"
    return 1
  fi

  return 0
)
