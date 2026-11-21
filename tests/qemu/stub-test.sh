#!/usr/bin/env bash
# Boot UKIs built on ukigen-stub under OVMF, all the way into a real root via ukigen-init.
# usage: stub-test.sh KERNEL_ROOT WORKDIR [scenario...]
#   KERNEL_ROOT: dir containing usr/lib/modules/<kver>/{vmlinuz,modules.*}
# env: QEMU, QEMU_LD (as init-test.sh), OVMF_CODE / OVMF_VARS (edk2 x64 4m images),
#      STUB (default: stub/target/x86_64-unknown-uefi/release/ukigen-stub.efi),
#      UCODE (optional microcode cpio for the ucode scenario)
#      Secure Boot scenarios: OVMF_SECBOOT_CODE (OVMF_CODE.secboot.4m.fd), VIRT_FW_VARS
#      (virt-firmware's virt-fw-vars), SBSIGN_TOOL (systemd-sbsign; test-only signer)
set -u
KROOT=$(realpath "$1"); W=$2; shift 2
REPO=$(cd "$(dirname "$0")/../.." && pwd)
QEMU=${QEMU:-qemu-system-x86_64}
OVMF_CODE=${OVMF_CODE:-/usr/share/edk2/x64/OVMF_CODE.4m.fd}
OVMF_VARS=${OVMF_VARS:-/usr/share/edk2/x64/OVMF_VARS.4m.fd}
STUB=${STUB:-$REPO/stub/target/x86_64-unknown-uefi/release/ukigen-stub.efi}
KVER=$(ls "$KROOT/usr/lib/modules" | head -1)
MODS=$KROOT/usr/lib/modules/$KVER
INIT=${INIT:-$REPO/target/x86_64-unknown-linux-musl/release/ukigen-init}
TESTROOT=$REPO/target/x86_64-unknown-linux-musl/release/ukigen-testroot
UKIGEN=$REPO/target/release/ukigen
mkdir -p "$W" && cd "$W" || exit 1
fail=0

# root disk + initramfs shared by all scenarios
rm -rf r; mkdir -p r/{sbin,proc,sys,dev,run,etc}; cp "$TESTROOT" r/sbin/init
rm -f d.img; truncate -s 64M d.img; mkfs.ext4 -q -F -L rootfs -d r d.img
printf 'compression: zstd\n' > i.yaml
"$UKIGEN" booster build --force --universal --init-binary "$INIT" --config i.yaml \
    --kernel-version "$KVER" --modules-dir "$MODS" initrd.img > /dev/null || exit 1
CMD="console=ttyS0 ignore_loglevel panic=-1 root=LABEL=rootfs rw"

uki() { # out extra-ukify-args...
    local out=$1; shift
    "$UKIGEN" ukify build --stub "$STUB" --linux "$MODS/vmlinuz" --initrd initrd.img --uname "$KVER" \
        --os-release "ID=ukigentest" "$@" --output "$out" > /dev/null 2>&1
}

efiboot() { # name esp-dir   (env SB=1: secboot firmware + sb.vars with our keys enrolled)
    local name=$1 esp=$2 code=$OVMF_CODE vars=$OVMF_VARS smm=
    if [ "${SB:-}" = 1 ]; then
        code=$OVMF_SECBOOT_CODE vars=sb.vars
        smm="-machine smm=on -global driver=cfi.pflash01,property=secure,value=on"
    fi
    cp "$vars" "$name.vars"
    LD_LIBRARY_PATH=${QEMU_LD:-} timeout "${T:-120}" "$QEMU" -enable-kvm -cpu host -machine q35 $smm -m 1024 \
        -nographic -no-reboot -net none \
        -drive if=pflash,format=raw,readonly=on,file="$code" \
        -drive if=pflash,format=raw,file="$name.vars" \
        -drive file=fat:"$esp",format=raw,if=virtio,readonly=on \
        -drive file=d.img,format=raw,if=virtio < /dev/null > "$name.log" 2>&1
}

sbsetup() { # keys + OVMF vars with PK/KEK/db = our test cert, Secure Boot on
    [ -f sb.vars ] && return 0
    [ -n "${OVMF_SECBOOT_CODE:-}" ] && [ -n "${VIRT_FW_VARS:-}" ] && [ -n "${SBSIGN_TOOL:-}" ] || return 1
    openssl req -quiet -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=ukigen test db" -keyout db.key -out db.crt 2>/dev/null
    local g=11111111-2222-3333-4444-123456789abc
    "$VIRT_FW_VARS" --input "$OVMF_VARS" --output sb.vars --set-pk $g db.crt --add-kek $g db.crt --add-db $g db.crt --secure-boot > /dev/null 2>&1
}

sbsign() { # in out
    "$SBSIGN_TOOL" sign --private-key db.key --certificate db.crt --output "$2" "$1" > /dev/null 2>&1
}

expect() { # name grep-pattern...
    local name=$1; shift
    for p in "$@"; do
        if ! grep -aqE -- "$p" "$name.log"; then
            echo "FAIL $name: missing /$p/"; grep -aE "ukigen-stub|Command line|ukigen-init|panic" "$name.log" | tail -8; fail=1; return
        fi
    done
    echo "ok   $name: $(grep -ao 'command line:.*' "$name.log" | head -1 | tr -d '\r')"
}

run() {
    case $1 in
    embedded-cmdline) # \EFI\BOOT\BOOTX64.EFI, no loader options: .cmdline is used
        rm -rf esp1; mkdir -p esp1/EFI/BOOT
        uki esp1/EFI/BOOT/BOOTX64.EFI --cmdline "$CMD ukigen.marker=embedded"
        efiboot embedded-cmdline esp1
        expect embedded-cmdline "command line:.*ukigen.marker=embedded" "UKIGEN-ROOT-OK" ;;
    ucode) # .ucode + .initrd concatenated through LoadFile2
        [ -n "${UCODE:-}" ] || { echo "skip ucode (UCODE unset)"; return; }
        rm -rf esp2; mkdir -p esp2/EFI/BOOT
        uki esp2/EFI/BOOT/BOOTX64.EFI --cmdline "$CMD" --microcode "$UCODE"
        efiboot ucode esp2
        expect ucode "UKIGEN-ROOT-OK" ;;
    loader-options) # a boot loader passes options: they replace .cmdline (no Secure Boot).
        # systemd-boot is only used here as a generic loader that sets LoadOptions.
        local sdboot=${SDBOOT:-/usr/lib/systemd/boot/efi/systemd-bootx64.efi}
        [ -f "$sdboot" ] || { echo "skip loader-options (no $sdboot)"; return; }
        rm -rf esp3; mkdir -p esp3/EFI/BOOT esp3/loader/entries
        cp "$sdboot" esp3/EFI/BOOT/BOOTX64.EFI
        uki esp3/uki.efi --cmdline "$CMD ukigen.marker=embedded"
        printf 'timeout 0\ndefault t.conf\n' > esp3/loader/loader.conf
        printf 'title t\nefi /uki.efi\noptions %s ukigen.marker=override\n' "$CMD" > esp3/loader/entries/t.conf
        efiboot loader-options esp3
        expect loader-options "command line:.*ukigen.marker=override" "UKIGEN-ROOT-OK"
        if grep -aq "command line:.*ukigen.marker=embedded" loader-options.log; then echo "FAIL loader-options: embedded cmdline used"; fail=1; fi ;;
    bare-stub) # the stub alone must explain itself, not hang or crash
        rm -rf esp4; mkdir -p esp4/EFI/BOOT; cp "$STUB" esp4/EFI/BOOT/BOOTX64.EFI
        T=25 efiboot bare-stub esp4
        expect bare-stub "ukigen-stub: no .linux section" ;;
    secureboot) # signed UKI with an unsigned embedded kernel boots; loader options are ignored
        sbsetup || { echo "skip secureboot (set OVMF_SECBOOT_CODE, VIRT_FW_VARS, SBSIGN_TOOL)"; return; }
        local sdboot=${SDBOOT:-/usr/lib/systemd/boot/efi/systemd-bootx64.efi}
        rm -rf esp5; mkdir -p esp5/EFI/BOOT esp5/loader/entries
        sbsign "$sdboot" esp5/EFI/BOOT/BOOTX64.EFI
        uki uki-sb.efi --cmdline "$CMD ukigen.marker=embedded"
        sbsign uki-sb.efi esp5/uki.efi
        printf 'timeout 0\ndefault t.conf\n' > esp5/loader/loader.conf
        printf 'title t\nefi /uki.efi\noptions %s ukigen.marker=override\n' "$CMD" > esp5/loader/entries/t.conf
        SB=1 efiboot secureboot esp5
        expect secureboot "Secure boot enabled" "command line:.*ukigen.marker=embedded" "UKIGEN-ROOT-OK" ;;
    secureboot-unsigned) # sanity: the firmware really enforces, an unsigned UKI must not start
        sbsetup || { echo "skip secureboot-unsigned"; return; }
        rm -rf esp6; mkdir -p esp6/EFI/BOOT
        uki esp6/EFI/BOOT/BOOTX64.EFI --cmdline "$CMD"
        T=30 SB=1 efiboot secureboot-unsigned esp6
        if grep -aq "UKIGEN-ROOT-OK\|Linux version" secureboot-unsigned.log; then
            echo "FAIL secureboot-unsigned: unsigned UKI was started"; fail=1
        else
            echo "ok   secureboot-unsigned: refused"
        fi ;;
    *) echo "unknown scenario $1"; fail=1 ;;
    esac
}

if [ $# -eq 0 ]; then set -- embedded-cmdline ucode loader-options bare-stub secureboot secureboot-unsigned; fi
for s in "$@"; do run "$s"; done
exit $fail
