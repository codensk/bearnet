#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
WORK=/work/bearnet-vm
SCENARIO=${BEARNET_VM_SCENARIO:-fresh-install}
TARGET=${BEARNET_VM_TARGET:-debian-13/x86_64}
ARCH=${TARGET##*/}
case "$ARCH" in x86_64) SERIAL=ttyS0 ;; arm64) SERIAL=ttyAMA0 ;; *) exit 2 ;; esac
INSTALL_BUDGET=480
# needrestart scans installed kernels after APT, which is slow under ARM TCG.
case "$TARGET" in
    ubuntu-24.04/arm64) INSTALL_BUDGET=900 ;;
    ubuntu-26.04/arm64) INSTALL_BUDGET=1440 ;;
esac
case "$SCENARIO" in
    fresh-install|update-rollback|fresh-no-domain|fresh-domain|acme-retry|port-conflict|ipv6-only|restore) ;;
    *) exit 2 ;;
esac
FIXTURE_HOST=10.0.2.2
NETWORK=bearnet0
if [[ $SCENARIO == ipv6-only ]]; then
    FIXTURE_HOST='[fec0::2]'
    NETWORK=bearnet0,ipv4=off
fi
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
cp -- "/opt/bearnet/out/bearnet-linux-$ARCH.tar.gz" "$WORK/public/0.1.0/"
cp -a -- /opt/bearnet/src/. "$WORK/payload/"
cp -- /opt/bearnet/out/bearnet-cli "$WORK/payload/bearnet-cli"
python3 /opt/bearnet/src/tests/vm/release_fixtures.py "$WORK/public" "$SCENARIO" "$ARCH"
mkdir -p "$WORK/payload/tests/vm/python"
cp -a /usr/lib/python3/dist-packages/tomli "$WORK/payload/tests/vm/python/"
if [[ $SCENARIO == fresh-domain || $SCENARIO == acme-retry ]]; then
    cp -a /opt/bearnet/acme "$WORK/payload/tests/vm/acme"
    chmod -R u+rwX "$WORK/payload/tests/vm/acme"
    # Use the same production Caddy service and cert verification with a disposable CA.
    python3 - "$WORK/payload/deploy/Caddyfile.template" <<'PY_FIXTURE'
from pathlib import Path
import sys

template = Path(sys.argv[1])
template.write_text(template.read_text().replace(
    "@BEARNET_ACME_CONFIG@",
    "\tacme_ca https://localhost:14000/dir\n"
    "\tacme_ca_root /usr/local/share/ca-certificates/bearnet-pebble-api.crt",
))
PY_FIXTURE
fi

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
for release in "$WORK/public"/*; do
    gpg --homedir "$WORK/gpg" --batch --quiet --yes --local-user "$FINGERPRINT" \
        --armor --detach-sign --output "$release/manifest.json.asc" "$release/manifest.json"
done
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
    -subj '/CN=10.0.2.2' -addext 'subjectAltName=IP:10.0.2.2,IP:fec0::2' \
    -keyout "$WORK/release-tls.key" -out "$WORK/release-tls.crt" >/dev/null 2>&1

cat >"$WORK/vm-fixture-address.service" <<'EOF'
[Unit]
Description=Restore the BearNet VM fixture address at boot
Wants=network-online.target
After=network-online.target
Before=caddy.service bearnet-vm-test.service

[Service]
Type=oneshot
ExecStart=/usr/bin/ip address replace @FIXTURE_ADDRESS@ dev lo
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
Environment=BEARNET_VM_SCENARIO=@SCENARIO@
Environment=BEARNET_VM_TARGET=@TARGET@
Environment=BEARNET_VM_FIXTURE_HOST=@FIXTURE_HOST@
Environment=VM_INSTALL_BUDGET=@INSTALL_BUDGET@
Environment=PYTHONPATH=/mnt/bearnet/tests/vm/python
ExecStart=/bin/bash /mnt/bearnet/tests/vm/fresh-install-guest.sh
ExecStopPost=/bin/sh -c 'if [ -f /var/lib/bearnet-vm/reboot-required ]; then /bin/systemctl reboot; else /bin/systemctl poweroff; fi'
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
TimeoutStartSec=0

[Install]
WantedBy=multi-user.target
EOF
fixture_address=8.8.8.8/32
if [[ $SCENARIO == ipv6-only ]]; then fixture_address=2606:4700:4700::1111/128; fi
sed -i "s|@FIXTURE_ADDRESS@|$fixture_address|" "$WORK/vm-fixture-address.service"
sed -i -e "s|@SCENARIO@|$SCENARIO|" -e "s|@TARGET@|$TARGET|" \
    -e "s|@FIXTURE_HOST@|$FIXTURE_HOST|" -e "s|@INSTALL_BUDGET@|$INSTALL_BUDGET|" \
    -e "s|/dev/ttyS0|/dev/$SERIAL|" "$WORK/vm-test.service"
python3 - "$WORK" "$SERIAL" <<'PY'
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
        f"/bin/systemctl mask --now serial-getty@{sys.argv[2]}.service",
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
qemu-img create -q -f qcow2 -F qcow2 -b /vm/cloud.qcow2 \
    "$WORK/fresh.qcow2" 12G

python3 /opt/bearnet/src/tests/vm/release_server.py \
    --directory "$WORK/public" --certificate "$WORK/release-tls.crt" \
    --private-key "$WORK/release-tls.key" --ipv6 --port 8443 &
SERVER_PIDS+=("$!")
python3 /opt/bearnet/src/tests/vm/release_server.py \
    --directory "$WORK/decoy" --certificate "$WORK/release-tls.crt" \
    --private-key "$WORK/release-tls.key" --ipv6 --port 8444 &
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

if [[ $ARCH == arm64 ]]; then
    emulator=(qemu-system-aarch64 -machine "virt,accel=tcg" -cpu cortex-a72
        -drive "file=$WORK/fresh.qcow2,if=virtio,format=qcow2"
        -bios /usr/share/qemu-efi-aarch64/QEMU_EFI.fd
        -drive "file=$WORK/seed.iso,if=virtio,readonly=on,format=raw"
        -drive "file=$WORK/payload.iso,if=virtio,readonly=on,format=raw")
else
    emulator=(qemu-system-x86_64 -machine "q35,accel=tcg" -cpu qemu64
        -drive "file=$WORK/fresh.qcow2,if=virtio,format=qcow2"
        -drive "file=$WORK/seed.iso,media=cdrom,readonly=on,format=raw"
        -drive "file=$WORK/payload.iso,media=cdrom,readonly=on,format=raw"
        -boot order=c)
fi

timeout --signal=TERM --kill-after=30s 2400s \
    "${emulator[@]}" -m 2048 -smp 2 -device virtio-rng-pci \
    -netdev "user,id=$NETWORK" -device virtio-net-pci,netdev=bearnet0 \
    -nographic -monitor none
