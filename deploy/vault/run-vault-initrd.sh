#!/usr/bin/env bash
# Supervised launcher for the measured sealed-vault initrd (T1).
#
# Runs QEMU in the foreground; systemd restarts it on failure and captures logs.
# The guest's serial console goes to VAULT_SERIAL_LOG.
#
# Required files in VAULT_DIR:
#   sealed-vault-initrd.img, vmlinuz, AMDSEV.fd, kernel-cmdline.txt, env.disk
set -euo pipefail

D="${VAULT_DIR:-/opt/sealed-vault-initrd}"
TAP="${VAULT_TAP:-tap-sv0}"
BRIDGE="${VAULT_BRIDGE:-nat_virbr0}"
QEMU="${QEMU:-/opt/kata/bin/qemu-system-x86_64}"
SERIAL_LOG="${VAULT_SERIAL_LOG:-/var/log/sealed-vault-initrd.log}"
MAC="${VAULT_MAC:-}"

for f in sealed-vault-initrd.img vmlinuz AMDSEV.fd kernel-cmdline.txt env.disk; do
  [[ -f "$D/$f" ]] || { echo "missing $D/$f" >&2; exit 1; }
done

if ! ip link show "$TAP" >/dev/null 2>&1; then
  ip tuntap add dev "$TAP" mode tap
  ip link set "$TAP" master "$BRIDGE" up
fi

APPEND="$(tr -d '\n' < "$D/kernel-cmdline.txt")"
STATE_ARGS=()
if [[ -f "$D/state.disk" ]]; then
  STATE_ARGS=(
    -drive "file=$D/state.disk,if=none,format=raw,id=nqstate"
    -device "virtio-blk-pci,drive=nqstate,serial=nexqloud-state"
  )
fi
NET_DEV_SPEC="virtio-net-pci,netdev=net0"
if [[ -n "$MAC" ]]; then NET_DEV_SPEC="virtio-net-pci,netdev=net0,mac=$MAC"; fi

exec "$QEMU" \
  -machine q35,accel=kvm,kernel_irqchip=split,confidential-guest-support=snp \
  -cpu EPYC-v4,pmu=off -smp 1,cores=1,threads=1 -m 2048M \
  -object memory-backend-ram,id=mem0,size=2048M -numa node,memdev=mem0 \
  -object sev-snp-guest,id=snp,cbitpos=51,reduced-phys-bits=1,kernel-hashes=on,policy=196608 \
  -bios "$D/AMDSEV.fd" -kernel "$D/vmlinuz" -initrd "$D/sealed-vault-initrd.img" \
  -append "$APPEND" \
  -drive "file=$D/env.disk,if=none,format=raw,readonly=on,id=nqenv" \
  -device virtio-blk-pci,drive=nqenv,serial=nexqloud-env \
  "${STATE_ARGS[@]}" \
  -netdev "tap,id=net0,ifname=$TAP,script=no,downscript=no" \
  -device "$NET_DEV_SPEC" \
  -display none -serial "file:$SERIAL_LOG" -vga none --no-reboot
