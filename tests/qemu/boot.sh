#!/usr/bin/env bash
# Boot a UKI under OVMF and wait for the init to start.
# usage: boot.sh UKI.efi [OVMF_CODE.fd]
# Needs: qemu-system-x86_64, edk2-ovmf, mtools (mformat/mcopy).
# Passes if the serial log shows the kernel handing over to /init.
# The UKI cmdline must include console=ttyS0 for the log to show anything.
set -eu
UKI=$(realpath "$1")
OVMF=${2:-/usr/share/edk2/x64/OVMF_CODE.4m.fd}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
truncate -s 128M "$W/esp.img"
mformat -i "$W/esp.img" -F ::
mmd -i "$W/esp.img" ::/EFI ::/EFI/BOOT
mcopy -i "$W/esp.img" "$UKI" ::/EFI/BOOT/BOOTX64.EFI
cp "${OVMF%CODE*}VARS${OVMF#*CODE}" "$W/vars.fd" 2>/dev/null || truncate -s 528K "$W/vars.fd"
timeout 90 qemu-system-x86_64 -m 1024 -machine q35 -nographic -no-reboot \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF" \
    -drive if=pflash,format=raw,file="$W/vars.fd" \
    -drive format=raw,file="$W/esp.img" \
    -serial file:"$W/serial.log" -display none -monitor none &
QPID=$!
for _ in $(seq 90); do
    if grep -qE "Run /init as init process|booster: |Welcome to" "$W/serial.log" 2>/dev/null; then
        kill $QPID 2>/dev/null; echo "PASS: kernel started /init"; grep -m3 -E "Linux version|Run /init|booster" "$W/serial.log"; exit 0
    fi
    sleep 1
done
kill $QPID 2>/dev/null || true
echo "FAIL: no init handover"; tail -20 "$W/serial.log"; exit 1
