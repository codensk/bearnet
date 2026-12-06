#!/usr/bin/env bash

BEARNET_DOWNLOAD_LIB_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=/dev/null
source "$BEARNET_DOWNLOAD_LIB_DIR/verify.sh"

validate_release_version() {
    local version=${1-}
    local semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
    [[ ${#version} -le 64 && $version =~ $semver ]]
}

download_verified_release() (
    local version=${1-}
    local destination=${2-}
    local architecture=${BEARNET_ARCH-}

    if [[ $# -ne 2 ]]; then
        printf 'Ошибка: ожидаются версия и существующий каталог назначения\n' >&2
        return 2
    fi
    if ! validate_release_version "$version"; then
        printf 'Ошибка: недопустимая версия релиза\n' >&2
        return 2
    fi
    if [[ $architecture != x86_64 && $architecture != arm64 ]]; then
        printf 'Ошибка: сначала определите нормализованную архитектуру x86_64 или arm64\n' >&2
        return 20
    fi
    if ! command -v curl >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
        printf 'Ошибка: для загрузки требуются curl и python3\n' >&2
        return 1
    fi

    BEARNET_DOWNLOAD_VERIFY_LIB="$BEARNET_DOWNLOAD_LIB_DIR/verify.sh" \
        python3 - "$version" "$destination" "$architecture" <<'PY'
import hashlib
import json
import os
import secrets
import shutil
import signal
import stat
import subprocess
import sys
from urllib.parse import urlsplit

MAX_METADATA_SIZE = 65536
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


class Failure(Exception):
    def __init__(self, message, status=1):
        super().__init__(message)
        self.message = message
        self.status = status


class SignalExit(Exception):
    def __init__(self, signum):
        super().__init__(signum)
        self.signum = signum


def fail(message, status=1):
    raise Failure(message, status)


def signal_exit(signum, _frame):
    raise SignalExit(signum)


def open_canonical_destination(path):
    if not path or not path.startswith("/") or path.startswith("//"):
        fail("каталог назначения должен быть абсолютным каноническим путем", 2)
    canonical = os.path.normpath(path)
    if canonical != path or canonical == "/":
        fail("каталог назначения должен быть каноническим путем и не корнем файловой системы", 2)
    try:
        descriptor = os.open("/", DIRECTORY_FLAGS)
    except OSError:
        fail("не удалось безопасно открыть корень назначения", 2)
    try:
        for component in canonical.split("/")[1:]:
            next_descriptor = os.open(component, DIRECTORY_FLAGS, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
    except OSError:
        os.close(descriptor)
        fail("canonical destination содержит symlink, отсутствующий компонент или не каталог", 2)
    return descriptor


class Downloader:
    def __init__(self, version, destination, architecture):
        self.version = version
        self.destination = destination
        self.architecture = architecture
        self.base_url = ""
        self.destination_fd = None
        self.work_name = None
        self.work_fd = None
        self.fds = set()

    def open_directory(self, parent_fd, name):
        descriptor = os.open(name, DIRECTORY_FLAGS, dir_fd=parent_fd)
        self.fds.add(descriptor)
        return descriptor

    def close_directory(self, descriptor):
        if descriptor is not None and descriptor in self.fds:
            self.fds.remove(descriptor)
            os.close(descriptor)

    def open_file(self, directory_fd, name, write=False):
        if write:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            return os.open(name, flags, 0o600, dir_fd=directory_fd)
        return os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory_fd)

    def create_work_directory(self):
        for _ in range(100):
            name = ".bearnet-download." + secrets.token_hex(8)
            try:
                os.mkdir(name, 0o700, dir_fd=self.destination_fd)
            except FileExistsError:
                continue
            self.work_name = name
            self.work_fd = self.open_directory(self.destination_fd, name)
            return
        fail("не удалось создать уникальный временный каталог назначения")

    def validate_base_url(self):
        raw = os.environ.get("BEARNET_RELEASE_BASE_URL", "")
        try:
            if not 1 <= len(raw) <= 2048:
                raise ValueError("invalid URL")
            if any(ord(character) < 32 or ord(character) == 127 for character in raw):
                raise ValueError("invalid URL")
            if "\\" in raw or any(character.isspace() for character in raw):
                raise ValueError("invalid URL")
            parsed = urlsplit(raw)
            if parsed.scheme != "https" or not parsed.hostname:
                raise ValueError("HTTPS required")
            if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
                raise ValueError("invalid URL authority")
            _ = parsed.port
            if any(segment in (".", "..") for segment in parsed.path.split("/")):
                raise ValueError("invalid URL path")
        except ValueError:
            fail("не настроен безопасный HTTPS адрес релиза")
        self.base_url = raw.rstrip("/")

    def download_file(self, directory_fd, name, url, maximum_size):
        descriptor = self.open_file(directory_fd, name, write=True)
        try:
            with os.fdopen(descriptor, "wb", closefd=True) as output:
                result = subprocess.run(
                    [
                        "curl", "-q", "--silent", "--fail", "--location", "--max-redirs", "4",
                        "--proto", "=https", "--proto-redir", "=https",
                        "--connect-timeout", "5", "--max-time", "60",
                        "--speed-limit", "1", "--speed-time", "30",
                        "--max-filesize", str(maximum_size),
                        "--output", "-", "--url", url,
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=output,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
        except (OSError, subprocess.SubprocessError):
            fail("не удалось безопасно загрузить файл релиза")
        if result.returncode != 0:
            fail("не удалось безопасно загрузить файл релиза")
        try:
            metadata = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except OSError:
            fail("загруженный файл недоступен")
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > maximum_size:
            fail("загруженный файл не соответствует ограничениям")

    def copy_protected(self, incoming_fd, protected_fd, name):
        try:
            source_descriptor = self.open_file(incoming_fd, name)
            destination_descriptor = self.open_file(protected_fd, name, write=True)
            with os.fdopen(source_descriptor, "rb", closefd=True) as source:
                data = source.read(MAX_METADATA_SIZE + 1)
            if len(data) > MAX_METADATA_SIZE:
                fail("манифест или подпись превышают допустимый размер")
            with os.fdopen(destination_descriptor, "wb", closefd=True) as destination:
                destination.write(data)
        except OSError:
            fail("не удалось создать защищенные копии манифеста и подписи")

    def verify(self, protected_fd):
        manifest = f"/proc/self/fd/{protected_fd}/manifest.json"
        signature = f"/proc/self/fd/{protected_fd}/manifest.json.asc"
        try:
            result = subprocess.run(
                [
                    "bash", "-c",
                    'source "$1" && verify_manifest "$2" "$3"',
                    "_", os.environ["BEARNET_DOWNLOAD_VERIFY_LIB"], manifest, signature,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                pass_fds=(protected_fd,),
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            fail("не удалось запустить проверку подписи")
        if result.returncode != 0:
            fail("подпись или схема манифеста не прошла проверку")

    def selected_artifact(self, protected_fd):
        try:
            descriptor = self.open_file(protected_fd, "manifest.json")
            with os.fdopen(descriptor, "r", encoding="utf-8", closefd=True) as stream:
                manifest = json.load(stream)
        except (OSError, UnicodeError, ValueError):
            fail("не удалось разобрать защищенный манифест")
        if manifest["version"] != self.version:
            fail("подписанный манифест не соответствует запрошенной версии")
        artifacts = [
            artifact for artifact in manifest["artifacts"]
            if artifact["os"] == "linux" and artifact["arch"] == self.architecture
        ]
        if len(artifacts) != 1:
            fail("подписанный манифест не содержит запрошенную архитектуру")
        return artifacts[0]

    def validate_artifact_destination(self, name):
        try:
            metadata = os.stat(name, dir_fd=self.destination_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        except OSError:
            fail("не удалось проверить назначение артефакта")
        if not stat.S_ISREG(metadata.st_mode):
            fail("назначение артефакта должно быть обычным файлом без символических ссылок")

    def confirm_destination(self):
        current_fd = open_canonical_destination(self.destination)
        try:
            original = os.fstat(self.destination_fd)
            current = os.fstat(current_fd)
        finally:
            os.close(current_fd)
        if (original.st_dev, original.st_ino) != (current.st_dev, current.st_ino):
            fail("canonical destination был заменен во время загрузки")

    def verify_artifact(self, name, expected_size, expected_sha256):
        try:
            metadata = os.stat(name, dir_fd=self.work_fd, follow_symlinks=False)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size != expected_size:
                fail("размер загруженного артефакта не совпадает с подписанным манифестом")
            descriptor = self.open_file(self.work_fd, name)
            digest = hashlib.sha256()
            with os.fdopen(descriptor, "rb", closefd=True) as stream:
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk:
                        break
                    digest.update(chunk)
        except OSError:
            fail("не удалось прочитать загруженный артефакт")
        if digest.hexdigest() != expected_sha256:
            fail("SHA-256 загруженного артефакта не совпадает с подписанным манифестом")

    def cleanup(self):
        for descriptor in list(self.fds):
            try:
                os.close(descriptor)
            except OSError:
                pass
        self.fds.clear()
        self.work_fd = None
        if self.work_name is not None and self.destination_fd is not None:
            try:
                # Linux keeps the validated parent accessible through this open
                # descriptor even if its original pathname is moved. Python
                # 3.10 does not support the dir_fd parameter on shutil.rmtree.
                shutil.rmtree(f"/proc/self/fd/{self.destination_fd}/{self.work_name}")
            except (FileNotFoundError, NotADirectoryError):
                pass
            except OSError:
                pass
        if self.destination_fd is not None:
            try:
                os.close(self.destination_fd)
            except OSError:
                pass
            self.destination_fd = None

    def run(self):
        try:
            self.destination_fd = open_canonical_destination(self.destination)
            self.validate_base_url()
            self.create_work_directory()
            os.mkdir("incoming", 0o700, dir_fd=self.work_fd)
            os.mkdir("protected", 0o700, dir_fd=self.work_fd)
            incoming_fd = self.open_directory(self.work_fd, "incoming")
            protected_fd = self.open_directory(self.work_fd, "protected")
            self.download_file(
                incoming_fd, "manifest.json",
                f"{self.base_url}/{self.version}/manifest.json", MAX_METADATA_SIZE,
            )
            self.download_file(
                incoming_fd, "manifest.json.asc",
                f"{self.base_url}/{self.version}/manifest.json.asc", MAX_METADATA_SIZE,
            )
            self.copy_protected(incoming_fd, protected_fd, "manifest.json")
            self.copy_protected(incoming_fd, protected_fd, "manifest.json.asc")
            self.verify(protected_fd)
            artifact = self.selected_artifact(protected_fd)
            self.validate_artifact_destination(artifact["name"])
            self.download_file(
                self.work_fd, "artifact",
                f'{self.base_url}/{self.version}/{artifact["name"]}', artifact["size"],
            )
            self.verify_artifact("artifact", artifact["size"], artifact["sha256"])
            self.confirm_destination()
            try:
                os.rename(
                    "artifact", artifact["name"],
                    src_dir_fd=self.work_fd, dst_dir_fd=self.destination_fd,
                )
            except OSError:
                fail("не удалось атомарно установить проверенный артефакт")
            self.close_directory(incoming_fd)
            self.close_directory(protected_fd)
        finally:
            for caught_signal in (signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGTERM):
                signal.signal(caught_signal, signal.SIG_IGN)
            self.cleanup()


def main():
    for caught_signal in (signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGTERM):
        signal.signal(caught_signal, signal_exit)
    try:
        Downloader(sys.argv[1], sys.argv[2], sys.argv[3]).run()
        return 0
    except Failure as error:
        print(f"Ошибка: {error.message}", file=sys.stderr)
        return error.status
    except SignalExit as error:
        print("Ошибка: загрузка прервана сигналом", file=sys.stderr)
        return 128 + error.signum
    except (OSError, ValueError, KeyError, TypeError):
        print("Ошибка: безопасная загрузка релиза завершилась неудачей", file=sys.stderr)
        return 1


sys.exit(main())
PY
)
