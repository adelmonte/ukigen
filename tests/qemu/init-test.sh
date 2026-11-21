#!/usr/bin/env bash
# Boot-test ukigen-init in QEMU against real disk layouts.
# usage: init-test.sh KERNEL_ROOT WORKDIR [scenario...]
#   KERNEL_ROOT: dir containing usr/lib/modules/<kver>/{vmlinuz,modules.*} (e.g. an extracted linux pkg + depmod)
# env: QEMU (qemu-system-x86_64), QEMU_LD (LD_LIBRARY_PATH for a non-installed qemu)
set -u
KROOT=$(realpath "$1"); W=$2; shift 2
REPO=$(cd "$(dirname "$0")/../.." && pwd)
QEMU=${QEMU:-qemu-system-x86_64}
KVER=$(ls "$KROOT/usr/lib/modules" | head -1)
MODS=$KROOT/usr/lib/modules/$KVER
INIT=$REPO/target/x86_64-unknown-linux-musl/release/ukigen-init
TESTROOT=$REPO/target/x86_64-unknown-linux-musl/release/ukigen-testroot
UKIGEN=$REPO/target/release/ukigen
mkdir -p "$W" && cd "$W" || exit 1
fail=0

mkrootdir() { # dir
    rm -rf "$1"; mkdir -p "$1"/{sbin,proc,sys,dev,run,etc}
    cp "$TESTROOT" "$1/sbin/init"
}

image() { # name yaml-config
    printf "$2" > "$1.yaml"
    "$UKIGEN" booster build --force --universal --init-binary "$INIT" --config "$1.yaml" \
        --kernel-version "$KVER" --modules-dir "$MODS" "$1.img" > /dev/null
}

boot() { # name img cmdline disk-args...
    local name=$1 img=$2 cmd=$3; shift 3
    LD_LIBRARY_PATH=${QEMU_LD:-} timeout 120 "$QEMU" -enable-kvm -cpu host -m 1024 -nographic -no-reboot \
        -kernel "$MODS/vmlinuz" -initrd "$img" -append "console=ttyS0 panic=-1 $cmd" "$@" \
        < "${STDIN:-/dev/null}" > "$name.log" 2>&1
    if grep -q "UKIGEN-ROOT-OK" "$name.log"; then
        echo "ok   $name: $(grep -o 'UKIGEN-ROOT-OK.*' "$name.log" | tr -d '\r')"
    else
        echo "FAIL $name"; grep -E "booster:|Kernel panic|error" "$name.log" | tail -15; fail=1
    fi
}

run() {
    case $1 in
    ext4-uuid)
        mkrootdir r; rm -f d.img; truncate -s 64M d.img
        mkfs.ext4 -q -F -U 11111111-2222-3333-4444-555555555555 -L rootfs -d r d.img
        image plain 'compression: zstd\n'
        boot ext4-uuid plain.img "root=UUID=11111111-2222-3333-4444-555555555555 rw booster.log=debug" -drive file=d.img,format=raw,if=virtio ;;
    ext4-label)
        boot ext4-label plain.img "root=LABEL=rootfs ro" -drive file=d.img,format=raw,if=virtio ;;
    ext4-path)
        boot ext4-path plain.img "root=/dev/vda" -drive file=d.img,format=raw,if=virtio ;;
    gpt-partuuid)
        mkrootdir r; rm -f g.img p.img; truncate -s 80M g.img; truncate -s 60M p.img
        mkfs.ext4 -q -F -L gptroot -d r p.img
        printf 'label: gpt\nstart=2048, size=8192, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="esp"\nstart=10240, size=122880, type=4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709, uuid=AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE, name="myroot"\n' | sfdisk -q g.img
        dd if=p.img of=g.img bs=512 seek=10240 conv=notrunc status=none
        boot gpt-partuuid plain.img "root=PARTUUID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" -drive file=g.img,format=raw,if=virtio ;;
    gpt-partlabel)
        boot gpt-partlabel plain.img "root=PARTLABEL=myroot rootflags=noatime" -drive file=g.img,format=raw,if=virtio ;;
    gpt-partnroff)
        boot gpt-partnroff plain.img "root=PARTUUID=$(sfdisk --part-uuid g.img 1)/PARTNROFF=1" -drive file=g.img,format=raw,if=virtio ;;
    sata-byid)
        boot sata-byid plain.img "root=/dev/disk/by-path/pci-0000:00:1f.2-ata-1.0-part2 booster.log=debug" -machine q35 -drive file=g.img,format=raw,if=none,id=d0 -device ide-hd,drive=d0,bus=ide.0 ;;
    nvme)
        boot nvme plain.img "root=PARTLABEL=myroot" -drive file=g.img,format=raw,if=none,id=n0 -device nvme,drive=n0,serial=ukigen01 ;;
    initarg)
        boot initarg plain.img "root=LABEL=rootfs init=/sbin/init" -drive file=d.img,format=raw,if=virtio ;;
    timeout)
        image t 'compression: zstd\nmount_timeout: 3s\n'
        LD_LIBRARY_PATH=${QEMU_LD:-} timeout 40 "$QEMU" -enable-kvm -cpu host -m 1024 -nographic -no-reboot -kernel "$MODS/vmlinuz" -initrd t.img \
            -append "console=ttyS0 root=LABEL=nonexistent" < /dev/null > timeout.log 2>&1
        grep -q "Timeout waiting for root filesystem" timeout.log && echo "ok   timeout: reports root timeout" || { echo "FAIL timeout"; tail -5 timeout.log; fail=1; } ;;
    *) echo "unknown scenario $1"; fail=1 ;;
    esac
}

[ $# -eq 0 ] && set -- ext4-uuid ext4-label ext4-path gpt-partuuid gpt-partlabel gpt-partnroff sata-byid nvme initarg timeout
for s in "$@"; do run "$s"; done
exit $fail
