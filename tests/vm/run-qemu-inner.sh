#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
WORK=/work/bearnet-vm
SERVER_PIDS=()
cleanup() {
    trap - EXIT INT TERM
    local pid
    for pid in "${SERVER_PIDS[@]}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    rm -rf -- "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p "$WORK/public/0.1.0" "$WORK/decoy" "$WORK/gpg" "$WORK/payload"
chmod 700 "$WORK/gpg"
printf '<!doctype html><html lang="en"><title>Test website</title><body>BearNet VM fixture</body></html>\n' \
    >"$WORK/decoy/index.html"
cp -- /opt/bearnet/out/bearnet-linux-x86_64.tar.gz "$WORK/public/0.1.0/"
cp -a -- /opt/bearnet/src/. "$WORK/payload/"
cp -- /opt/bearnet/out/bearnet-cli "$WORK/payload/bearnet-cli"
python3 - "$WORK/public/0.1.0" <<'PY'
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

root = sys.argv[1]
name = "bearnet-linux-x86_64.tar.gz"
path = os.path.join(root, name)
with open(path, "rb") as stream:
    data = stream.read()
manifest = {
    "version": "0.1.0",
    "channel": "beta",
    "released_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "artifacts": [{
        "name": name,
        "os": "linux",
        "arch": "x86_64",
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
    }],
}
with open(os.path.join(root, "manifest.json"), "w", encoding="utf-8") as output:
    json.dump(manifest, output, separators=(",", ":"))
PY

gpg --homedir "$WORK/gpg" --batch --quiet --generate-key <<'EOF'
Key-Type: EDDSA
Key-Curve: ed25519
Key-Usage: sign
Name-Real: BearNet Disposable VM Trust
Expire-Date: 0
%no-protection
%commit
EOF
FINGERPRINT=$(gpg --homedir "$WORK/gpg" --batch --with-colons --list-keys |
    awk -F: '$1 == "fpr" { print $10; exit }')
gpg --homedir "$WORK/gpg" --batch --quiet --armor --export "$FINGERPRINT" \
    >"$WORK/release-public.asc"
gpg --homedir "$WORK/gpg" --batch --quiet --yes --local-user "$FINGERPRINT" \
    --armor --detach-sign --output "$WORK/public/0.1.0/manifest.json.asc" \
    "$WORK/public/0.1.0/manifest.json"
printf '%s' "$FINGERPRINT" >"$WORK/release-fingerprint"
# shellcheck disable=SC2016
if ! env BEARNET_RELEASE_TEST_MODE=1 \
    BEARNET_RELEASE_KEYRING="$WORK/release-public.asc" \
    BEARNET_RELEASE_FINGERPRINT="$FINGERPRINT" \
    bash -c 'source /opt/bearnet/src/installer/lib/verify.sh; verify_manifest "$1" "$2"' \
    _ "$WORK/public/0.1.0/manifest.json" "$WORK/public/0.1.0/manifest.json.asc"; then
    gpg --homedir "$WORK/gpg" --batch --verify \
        "$WORK/public/0.1.0/manifest.json.asc" "$WORK/public/0.1.0/manifest.json"
    exit 1
fi
unset FINGERPRINT
openssl req -x509 -newkey rsa:2048 -sha256 -days 1 -nodes \
    -subj '/CN=10.0.2.2' -addext 'subjectAltName=IP:10.0.2.2' \
    -keyout "$WORK/release-tls.key" -out "$WORK/release-tls.crt" >/dev/null 2>&1

cat >"$WORK/vm-fixture-address.service" <<'EOF'
[Unit]
Description=Restore the BearNet VM fixture address at boot
Wants=network-online.target
After=network-online.target
Before=caddy.service bearnet-vm-test.service

[Service]
Type=oneshot
ExecStart=/usr/bin/ip address replace 8.8.8.8/32 dev enp0s3
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
cat >"$WORK/vm-test.service" <<'EOF'
[Unit]
Description=Disposable BearNet fresh-install acceptance
After=network-online.target
Wants=network-online.target
ConditionPathExists=!/var/lib/bearnet-vm/complete

[Service]
Type=oneshot
ExecStartPre=/bin/mkdir -p /mnt/bearnet
ExecStartPre=/bin/mount -o ro /dev/disk/by-label/BEARNET /mnt/bearnet
ExecStart=/bin/bash /mnt/bearnet/tests/vm/fresh-install-guest.sh
ExecStopPost=/bin/sh -c 'if [ -f /var/lib/bearnet-vm/reboot-required ]; then /bin/systemctl reboot; else /bin/systemctl poweroff; fi'
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
TimeoutStartSec=0

[Install]
WantedBy=multi-user.target
EOF
python3 - "$WORK" <<'PY'
import base64
import json
import os
import sys

work = sys.argv[1]
def encoded(name):
    with open(os.path.join(work, name), "rb") as stream:
        return base64.b64encode(stream.read()).decode()
config = {
    "hostname": "bearnet-fresh-install",
    "write_files": [
        {"path": "/etc/systemd/system/bearnet-vm-test.service", "encoding": "b64", "content": encoded("vm-test.service")},
        {"path": "/etc/systemd/system/bearnet-vm-fixture-address.service", "encoding": "b64", "content": encoded("vm-fixture-address.service")},
        {"path": "/usr/local/share/ca-certificates/bearnet-test-release.crt", "encoding": "b64", "content": encoded("release-tls.crt")},
        {"path": "/root/bearnet-test-release.asc", "encoding": "b64", "content": encoded("release-public.asc"), "permissions": "0600"},
        {"path": "/root/bearnet-test-release.fingerprint", "content": open(os.path.join(work, "release-fingerprint"), encoding="ascii").read(), "permissions": "0600"},
        {"path": "/root/bearnet-install-input", "content": "51820\n443\n9443\n8.8.8.8\n\n\nДа\nhttps://10.0.2.2:8444\n", "permissions": "0600"},
    ],
    "runcmd": [
        "/usr/sbin/update-ca-certificates",
        "/bin/systemctl mask --now serial-getty@ttyS0.service",
        "/bin/systemctl daemon-reload",
        "/bin/systemctl enable bearnet-vm-fixture-address.service bearnet-vm-test.service",
        "/bin/systemctl start bearnet-vm-fixture-address.service",
        "/bin/systemctl start --no-block bearnet-vm-test.service",
    ],
}
with open(os.path.join(work, "user-data"), "w", encoding="utf-8") as output:
    output.write("#cloud-config\n" + json.dumps(config))
with open(os.path.join(work, "meta-data"), "w", encoding="ascii") as output:
    output.write("instance-id: bearnet-task5b-once\nlocal-hostname: bearnet-fresh-install\n")
PY
xorriso -as mkisofs -quiet -output "$WORK/seed.iso" -volid cidata -joliet -rock \
    "$WORK/user-data" "$WORK/meta-data"
xorriso -as mkisofs -quiet -output "$WORK/payload.iso" -volid BEARNET -joliet -rock \
    "$WORK/payload"
qemu-img create -q -f qcow2 -F qcow2 -b /vm/debian-13-generic-amd64.qcow2 \
    "$WORK/fresh.qcow2" 12G

python3 /opt/bearnet/src/tests/vm/release_server.py \
    --directory "$WORK/public" --certificate "$WORK/release-tls.crt" \
    --private-key "$WORK/release-tls.key" --port 8443 &
SERVER_PIDS+=("$!")
python3 /opt/bearnet/src/tests/vm/release_server.py \
    --directory "$WORK/decoy" --certificate "$WORK/release-tls.crt" \
    --private-key "$WORK/release-tls.key" --port 8444 &
SERVER_PIDS+=("$!")
python3 - <<'PY'
import socket
import time
for port in (8443, 8444):
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                break
        except OSError:
            time.sleep(0.05)
    else:
        raise SystemExit(f"VM HTTPS fixture did not start on port {port}")
PY

timeout --signal=TERM --kill-after=30s 2400s \
    qemu-system-x86_64 -machine q35,accel=tcg -cpu qemu64 -m 2048 -smp 2 \
    -device virtio-rng-pci \
    -drive file="$WORK/fresh.qcow2",if=virtio,format=qcow2 \
    -drive file="$WORK/seed.iso",media=cdrom,readonly=on,format=raw \
    -drive file="$WORK/payload.iso",media=cdrom,readonly=on,format=raw \
    -netdev user,id=bearnet0 -device virtio-net-pci,netdev=bearnet0 \
    -boot order=c -nographic -monitor none
