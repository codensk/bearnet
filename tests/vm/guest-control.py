import base64
import hashlib
import hmac
import http.client
import json
import os
import pty
import secrets
import select
import signal
import subprocess
import sys
import time
try:
    import tomllib
except ImportError:
    import tomli as tomllib
import uuid
from http.cookies import SimpleCookie

ROOT = "/root/bearnet-vm"
SESSION_PATH = os.path.join(ROOT, "session.json")
PROFILE_PATH = os.path.join(ROOT, "client.bearnet")


def private_write(path, contents):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as output:
        output.write(contents)
        output.flush()
        os.fsync(output.fileno())
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def totp(secret, at=None):
    key = base64.b32decode(secret)
    step = int((time.time() if at is None else at) // 30)
    digest = hmac.new(key, step.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[19] & 15
    value = int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff
    return f"{value % 1000000:06d}"


def admin_port():
    with open("/etc/bearnet/control.toml", "rb") as stream:
        return tomllib.load(stream)["settings"]["admin_port"]


def request(method, path, payload, expected, session=None):
    body = None if payload is None else json.dumps(payload)
    headers = {
        "x-forwarded-proto": "https",
        "x-bearnet-client-ip": "127.0.0.1",
    }
    if body is not None:
        headers["content-type"] = "application/json"
    if session is not None:
        headers["cookie"] = "bearnet_admin_session=" + session["cookie"]
        headers["x-csrf-token"] = session["csrf"]
    connection = http.client.HTTPConnection("127.0.0.1", admin_port(), timeout=200)
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        data = response.read(1024 * 1024)
        if response.status != expected:
            diagnostic = f"http-{response.status}"
            try:
                error = json.loads(data)
            except ValueError:
                error = None
            if isinstance(error, dict) and error.get("code") in {
                "maintenance_unavailable",
                "settings_recovery_required",
            }:
                diagnostic = error["code"]
            raise RuntimeError(f"Control returned status {response.status}: {diagnostic}")
        value = json.loads(data) if data else None
        set_cookie = response.getheader("set-cookie")
        return value, set_cookie
    finally:
        connection.close()


def login(session):
    response, set_cookie = request(
        "POST",
        "/api/v1/auth/login",
        {
            "username": "admin",
            "password": session["password"],
            "totp": totp(session["totp_secret"], time.time() + 30),
        },
        200,
    )
    cookie = SimpleCookie()
    cookie.load(set_cookie)
    session["cookie"] = cookie["bearnet_admin_session"].value
    session["csrf"] = response["csrf_token"]
    private_write(SESSION_PATH, json.dumps(session))
    return session


def confirm_with_bearnetctl(password, totp_secret):
    command = "/usr/local/sbin/bearnetctl"
    pid, terminal = pty.fork()
    if pid == 0:
        os.execl(command, command, "confirm-bootstrap")
    prompts = [
        ("Новый пароль администратора: ", lambda: password),
        ("Повторите новый пароль: ", lambda: password),
        ("Код TOTP из приложения: ", lambda: totp(totp_secret)),
    ]
    output = bytearray()
    passed = False
    try:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if not select.select([terminal], [], [], max(0, deadline - time.monotonic()))[0]:
                break
            try:
                data = os.read(terminal, 4096)
            except OSError:
                break
            if not data:
                break
            output.extend(data)
            if prompts and prompts[0][0].encode() in output:
                _, value = prompts.pop(0)
                os.write(terminal, (value() + "\n").encode())
                output.clear()
            if not prompts and "Администратор настроен".encode() in output:
                passed = True
        if not passed:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
    finally:
        os.close(terminal)
        _, status = os.waitpid(pid, 0)
    if prompts or not passed or status:
        raise RuntimeError("bearnetctl failed to confirm the first administrator")


def bootstrap():
    with open("/root/bearnet-bootstrap", encoding="utf-8") as stream:
        initial = json.load(stream)
    new_password = secrets.token_urlsafe(32)
    confirm_with_bearnetctl(new_password, initial["totp_secret"])
    session = {
        "password": new_password,
        "totp_secret": initial["totp_secret"],
    }
    login(session)
    print("CONTROL_STAGE=bootstrap-login-ok", flush=True)


def issue():
    with open(SESSION_PATH, encoding="utf-8") as stream:
        session = json.load(stream)
    quota = 16_777_216 if os.environ.get("BEARNET_VM_SCENARIO") in ("update-rollback", "restore") else None
    user, _ = request(
        "POST",
        "/api/v1/users",
        {"name": "Disposable VM", "expires_at": None, "quota_bytes": quota, "max_sessions": 2},
        201,
        session,
    )
    issued, _ = request(
        "POST",
        "/api/v1/profiles",
        {"user_id": user["id"]},
        201,
        session,
    )
    private_write(PROFILE_PATH, issued["download"]["contents"])
    private_write(os.path.join(ROOT, "user-id"), user["id"])
    print("CONTROL_STAGE=profile-issued", flush=True)


def reset_quota():
    with open(SESSION_PATH, encoding="utf-8") as stream:
        session = json.load(stream)
    with open(os.path.join(ROOT, "user-id"), encoding="utf-8") as stream:
        user_id = str(uuid.UUID(stream.read()))
    request("POST", f"/api/v1/users/{user_id}/reset-quota", {}, 204, session)


def apply():
    with open(SESSION_PATH, encoding="utf-8") as stream:
        session = json.load(stream)
    request("GET", "/api/v1/maintenance/status", None, 200, session)
    current, _ = request("GET", "/api/v1/settings", None, 200, session)
    changed = current["settings"]
    changed["mtu"] = 1400 if changed["mtu"] != 1400 else 1420
    expected_revision = current["revision"] + 1
    applied, _ = request(
        "PUT",
        "/api/v1/settings",
        {"expected_revision": current["revision"], "settings": changed},
        200,
        session,
    )
    if not applied["restart_required"]:
        raise RuntimeError("settings apply did not request a restart")
    for _ in range(150):
        try:
            active, _ = request("GET", "/api/v1/settings", None, 200, session)
            if active["revision"] == expected_revision and active["settings"]["mtu"] == changed["mtu"]:
                print("CONTROL_STAGE=settings-restart-ok", flush=True)
                return
        except (OSError, RuntimeError):
            pass
        time.sleep(0.1)
    raise RuntimeError("Control did not return with the new active settings")


def settings_operation_id(revision, operation):
    namespace = uuid.UUID("6f9619ff-8b86-4d01-b42d-5b5b7a6f54e1")
    operation = {"apply_update": "apply", "rollback": "rollback"}[operation]
    digest = hashlib.sha1(namespace.bytes + f"{operation}:{revision}".encode()).digest()
    value = bytearray(digest[:16])
    value[6] = (value[6] & 0x0f) | 0x50
    value[8] = (value[8] & 0x3f) | 0x80
    return str(uuid.UUID(bytes=bytes(value)))


def maintenance_diagnostic(root, revision):
    outcomes = []
    apply_id = None
    for operation in ("apply_update", "rollback"):
        operation_id = settings_operation_id(revision, operation)
        if operation == "apply_update":
            apply_id = operation_id
        path = os.path.join(root, "helper", operation_id + ".json")
        try:
            with open(path, "rb") as stream:
                data = stream.read(4097)
        except FileNotFoundError:
            outcomes.append(operation + ":absent")
            continue
        if len(data) > 4096:
            raise ValueError("oversized maintenance receipt")
        receipt = json.loads(data)
        if not isinstance(receipt, dict) or receipt.get("operation_id") != operation_id:
            raise ValueError("maintenance receipt identity")
        if receipt.get("operation") != operation:
            raise ValueError("maintenance receipt operation")
        outcome = receipt.get("outcome")
        if outcome not in {"accepted", "completed", "failed", "not_received"}:
            raise ValueError("maintenance receipt outcome")
        outcomes.append(operation + ":" + outcome)
    transaction = os.path.join(root, "settings", apply_id)
    if not os.path.isdir(transaction):
        outcomes.append("transaction:absent")
    else:
        outcomes.append("transaction:present")
        for marker in ("backup-complete", "activation-started", "activated"):
            outcomes.append(marker + (":yes" if os.path.exists(os.path.join(transaction, marker)) else ":no"))
    return f"MAINTENANCE_DIAGNOSTIC=revision:{revision} " + " ".join(outcomes)


def maintenance_client_diagnostic():
    try:
        result = subprocess.run(
            [
                "/usr/bin/setpriv",
                "--reuid=bearnet-control",
                "--regid=bearnet-control",
                "--clear-groups",
                "/opt/bearnet/libexec/bearnet-maintenance-client",
                "--client",
            ],
            input=b'{"operation":"status"}\n',
            capture_output=True,
            timeout=5,
        )
    except subprocess.TimeoutExpired:
        return "MAINTENANCE_CLIENT=class:timeout"
    except OSError:
        return "MAINTENANCE_CLIENT=class:spawn"

    classification = "unknown"
    if result.returncode == 0:
        classification = "ok"
    elif result.stderr.startswith(b"bearnet-helper client: maintenance socket or peer is not root-only\n"):
        classification = "permission"
    elif result.stderr.startswith(b"bearnet-helper client: maintenance socket I/O failed:"):
        classification = "socket-io"
    elif result.stderr.startswith(b"bearnet-helper client: invalid maintenance protocol message\n"):
        classification = "protocol"
    elif result.stderr.startswith(b"setpriv: failed to execute "):
        classification = "exec"
    return f"MAINTENANCE_CLIENT=exit:{result.returncode} class:{classification}"


def diagnose_maintenance():
    print(maintenance_client_diagnostic(), flush=True)
    try:
        with open(SESSION_PATH, encoding="utf-8") as stream:
            session = json.load(stream)
        current, _ = request("GET", "/api/v1/settings", None, 200, session)
        revision = current["revision"]
        if type(revision) is not int or revision < 1:
            raise ValueError("invalid settings revision")
        print(maintenance_diagnostic("/var/lib/bearnet", revision + 1), flush=True)
    except Exception as error:
        print(f"MAINTENANCE_DIAGNOSTIC=unavailable:{type(error).__name__}", flush=True)


def format_diagnostic_summary(value):
    keys = ("active_sessions", "udp_sessions", "https_sessions", "reconnects", "handshake_errors")
    counters = []
    for key in keys:
        item = value.get(key)
        if type(item) is not int or item < 0:
            raise ValueError(f"invalid {key}")
        counters.append(f"{key}:{item}")
    return "CONTROL_DIAGNOSTIC=" + " ".join(counters)


def diagnose():
    try:
        with open(SESSION_PATH, encoding="utf-8") as stream:
            session = json.load(stream)
        summary, _ = request("GET", "/api/v1/metrics/summary?range=1h", None, 200, session)
        print(format_diagnostic_summary(summary), flush=True)
    except Exception as error:
        print(f"CONTROL_DIAGNOSTIC=unavailable:{type(error).__name__}", flush=True)


os.makedirs(ROOT, mode=0o700, exist_ok=True)
commands = {
    "bootstrap": bootstrap,
    "issue": issue,
    "apply": apply,
    "reset-quota": reset_quota,
    "diagnose": diagnose,
    "diagnose-maintenance": diagnose_maintenance,
}
if len(sys.argv) != 2 or sys.argv[1] not in commands:
    raise SystemExit(2)
commands[sys.argv[1]]()
