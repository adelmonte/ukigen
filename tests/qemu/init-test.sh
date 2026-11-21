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
INIT=${INIT:-$REPO/target/x86_64-unknown-linux-musl/release/ukigen-init}  # override to test a feature build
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

# LUKS container whose data area holds an ext4 root. args: name luks-args...
# Leaves NAME.img and sets LUKS_UUID / FS_UUID.
mkluks() {
    local name=$1; shift
    mkrootdir r; rm -f "$name.img" "$name.fs" "$name.vk"
    truncate -s 96M "$name.img"
    printf 'correct horse' > pass
    cryptsetup luksFormat --batch-mode --key-file pass "$@" "$name.img" > /dev/null
    cryptsetup luksDump --batch-mode --dump-volume-key --key-file pass --volume-key-file "$name.vk" "$name.img" > /dev/null
    local dump; dump=$(cryptsetup luksDump "$name.img")
    LUKS_UUID=$(echo "$dump" | awk '/^UUID:/{print $2}')
    local off cipher ss
    if echo "$dump" | grep -q "^Version:.*1"; then
        off=$(( $(echo "$dump" | awk '/Payload offset:/{print $3}') * 512 ))
        cipher="$(echo "$dump" | awk '/Cipher name:/{print $3}')-$(echo "$dump" | awk '/Cipher mode:/{print $3}')"; ss=512
    else
        off=$(echo "$dump" | awk '/offset:/{print $2; exit}')
        cipher=$(echo "$dump" | awk '/cipher:/{print $2; exit}')
        ss=$(echo "$dump" | awk '/sector:/{print $2; exit}')
    fi
    FS_UUID=$(cat /proc/sys/kernel/random/uuid)
    truncate -s $(( 96*1024*1024 - off )) "$name.fs"
    mkfs.ext4 -q -F -b 4096 -U "$FS_UUID" -L cryptfs -d r "$name.fs"
    "$REPO/target/release/examples/encrypt" "$name.img" "$name.vk" "$name.fs" "$cipher" "$off" "$ss"
    rm -f "$name.fs"
}

# Boot and type PASSPHRASES (one per prompt) on the serial console when asked.
bootpass() { # name img cmdline disk passphrases...
    local name=$1 img=$2 cmd=$3 disk=$4; shift 4
    rm -f "$name.fifo"; mkfifo "$name.fifo"
    ( LD_LIBRARY_PATH=${QEMU_LD:-} timeout 120 "$QEMU" -enable-kvm -cpu host -smp 4 -m 1536 -nographic -no-reboot \
        -kernel "$MODS/vmlinuz" -initrd "$img" -append "console=ttyS0 panic=-1 $cmd" \
        -drive file="$disk",format=raw,if=virtio ${QEXTRA:-} < "$name.fifo" > "$name.log" 2>&1 ) &
    local qpid=$!
    exec 7>"$name.fifo"
    local n=0
    for p in "$@"; do
        n=$((n+1))
        for _ in $(seq 900); do [ "$(grep -aEc 'Enter (passphrase|TPM2 PIN|FIDO2 PIN)' "$name.log" 2>/dev/null)" -ge $n ] && break; sleep 0.1; done
        printf '%s\r' "$p" >&7
    done
    wait $qpid; exec 7>&-
    if grep -q "UKIGEN-ROOT-OK" "$name.log"; then
        echo "ok   $name: $(grep -o 'UKIGEN-ROOT-OK.*' "$name.log" | tr -d '\r')"
    else
        echo "FAIL $name"; grep -E "booster:|ukigen-init|panic|passphrase" "$name.log" | tail -15; fail=1
    fi
}

# software TPM: enroll with systemd-cryptenroll through the swtpm TCTI, then hand the
# same TPM state to QEMU. env: SWTPM (binary), SWTPM_LD (its LD_LIBRARY_PATH)
swtpm_start() { # mode: server|qemu
    [ -f swtpm.pid ] && kill "$(cat swtpm.pid)" 2>/dev/null; sleep 0.3; rm -f swtpm.pid srv.sock srv.sock.ctrl qctrl.sock
    mkdir -p tpmstate
    if [ "$1" = server ]; then
        LD_LIBRARY_PATH=$SWTPM_LD "$SWTPM" socket --tpm2 --tpmstate dir="$W/tpmstate" --server type=unixio,path="$W/srv.sock" \
            --ctrl type=unixio,path="$W/srv.sock.ctrl" --flags not-need-init,startup-clear --daemon --pid file="$W/swtpm.pid"
    else
        LD_LIBRARY_PATH=$SWTPM_LD "$SWTPM" socket --tpm2 --tpmstate dir="$W/tpmstate" --ctrl type=unixio,path="$W/qctrl.sock" --daemon --pid file="$W/swtpm.pid"
    fi
    sleep 0.5
}
# tang server for clevis tests. env: TANGD (tangd binary), TANGD_KEYGEN, CLEVIS_PATH/CLEVIS_LD
tang_start() {
    [ -f tang.pid ] && return
    rm -rf tangdb; mkdir tangdb
    LD_LIBRARY_PATH=${CLEVIS_LD:-} PATH=${CLEVIS_PATH:-}:$PATH "$TANGD_KEYGEN" tangdb > /dev/null 2>&1
    cat > tangsrv.py <<'PYEOF'
import os, socket, sys, signal
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 8889)); s.listen(16)
while True:
    c, _ = s.accept()
    if os.fork() == 0:
        os.dup2(c.fileno(), 0); os.dup2(c.fileno(), 1); os.execv(sys.argv[1], [sys.argv[1], sys.argv[2]])
    c.close()
PYEOF
    LD_LIBRARY_PATH=${CLEVIS_LD:-} python3 -I tangsrv.py "$TANGD" "$W/tangdb" > /dev/null 2>&1 & echo $! > tang.pid
    sleep 0.5
    curl -sf http://127.0.0.1:8889/adv -o adv.jws || { echo "tang server did not start"; return 1; }
}
clevis_bind() { # img pin config
    LD_LIBRARY_PATH=${CLEVIS_LD:-} PATH=${CLEVIS_PATH:-}:$PATH TPM2TOOLS_TCTI="swtpm:path=$W/srv.sock" \
        clevis luks bind -y -d "$1" -k pass "$2" "$3" > "$1.bind.log" 2>&1 || { cat "$1.bind.log"; return 1; }
}
TANGCFG='{"url":"http://10.0.2.2:8889","adv":"adv.jws"}'
NETYAML='compression: zstd\nnetwork:\n  dhcp: true\n'

# FIDO2: a test-only software authenticator (softfido) runs inside the guest on uhid;
# /init is a wrapper that starts it, then execs ukigen-init. The token is written in
# systemd-fido2's JSON format with the secret softfido will derive.
FIDOBIN=$REPO/target/x86_64-unknown-linux-musl/release
fido_image() { # name
    image "$1" 'compression: zstd\nmodules: uhid\n'
    "$UKIGEN" booster build --force --universal --init-binary "$FIDOBIN/fidowrap" --config "$1.yaml" --kernel-version "$KVER" --modules-dir "$MODS" "$1.img" > /dev/null
    rm -rf stage; mkdir -p stage/usr/bin; cp "$INIT" stage/usr/bin/ukigen-init; cp "$FIDOBIN/softfido" stage/usr/bin/softfido
    # archives in an initramfs start on 4-byte boundaries; zero padding is skipped
    local sz; sz=$(stat -c %s "$1.img"); head -c $(( (4 - sz % 4) % 4 )) /dev/zero >> "$1.img"
    python3 -I - "$W/stage" >> "$1.img" <<'PYEOF'
import os, sys
root = sys.argv[1]; out = sys.stdout.buffer; ino = 100
def ent(name, mode, data=b""):
    global ino; ino += 1
    n = name.encode() + b"\0"
    h = b"070701" + b"".join(b"%08X" % v for v in (ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(n), 0))
    out.write(h + n + b"\0" * ((4 - (110 + len(n)) % 4) % 4) + data + b"\0" * ((4 - len(data) % 4) % 4))
for f in ("usr/bin/ukigen-init", "usr/bin/softfido"):
    ent(f, 0o100755, open(os.path.join(root, f), "rb").read())
ent("TRAILER!!!", 0)
PYEOF
}
fido_enroll() { # img pin-required(true|false)
    local salt; salt=$(head -c 32 /dev/urandom | base64 -w0)
    read -r cred secret < <("$FIDOBIN/softfido" enroll "$salt")
    printf '%s' "$secret" > fidopass
    cryptsetup luksAddKey --batch-mode --key-file pass "$1" fidopass > /dev/null
    local slot; slot=$(cryptsetup luksDump "$1" | awk '/^  [0-9]+: luks2/{s=$1} END{print s}' | tr -d :)
    printf '{"type":"systemd-fido2","keyslots":["%s"],"fido2-credential":"%s","fido2-salt":"%s","fido2-rp":"io.systemd.cryptsetup","fido2-clientPin-required":%s,"fido2-up-required":true,"fido2-uv-required":false}' \
        "$slot" "$cred" "$salt" "$2" | cryptsetup token import "$1" > /dev/null
}

TPMQEMU="-chardev socket,id=chrtpm,path=$W/qctrl.sock -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0"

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
    luks2-argon2id)
        mkluks l2 --type luks2 --pbkdf argon2id --pbkdf-memory 262144 --pbkdf-force-iterations 4 --pbkdf-parallel 4
        bootpass luks2-argon2id plain.img "root=UUID=$FS_UUID rd.luks.uuid=$LUKS_UUID booster.log=debug,console" l2.img "correct horse" ;;
    luks2-wrong-then-right)
        bootpass luks2-wrong-then-right plain.img "root=UUID=$FS_UUID rd.luks.uuid=$LUKS_UUID" l2.img "nope" "correct horse" ;;
    luks2-root-is-luks)
        bootpass luks2-root-is-luks plain.img "root=UUID=$LUKS_UUID rd.luks.options=discard" l2.img "correct horse" ;;
    luks1-mapper)
        mkluks l1 --type luks1 --iter-time 100
        bootpass luks1-mapper plain.img "root=/dev/mapper/cryptroot rd.luks.name=$LUKS_UUID=cryptroot" l1.img "correct horse" ;;
    luks2-crypttab-keyfile)
        mkluks l3 --type luks2 --pbkdf pbkdf2 --iter-time 100 --sector-size 4096
        printf 'correct horse' > "$W/rootkey.bin"
        printf 'cryptroot UUID=%s %s luks,x-initrd.attach,discard\n' "$LUKS_UUID" "$W/rootkey.bin" > ct
        image ctk "compression: zstd\ncrypttab_path: $W/ct\n"
        boot luks2-crypttab-keyfile ctk.img "root=/dev/mapper/cryptroot" -drive file=l3.img,format=raw,if=virtio ;;
    net-dhcp)
        # root never appears: boot waits (mount_timeout) while the network comes up
        image net "compression: zstd\nmount_timeout: 12s\nnetwork:\n  dhcp: true\n"
        LD_LIBRARY_PATH=${QEMU_LD:-} timeout 60 "$QEMU" -enable-kvm -cpu host -m 1024 -nographic -no-reboot -kernel "$MODS/vmlinuz" -initrd net.img \
            -append "console=ttyS0 root=LABEL=missing booster.log=debug,console" -nic user,model=e1000 < /dev/null > net-dhcp.log 2>&1
        grep -q "DHCP lease 10.0.2.15/24 router Some(10.0.2.2)" net-dhcp.log && echo "ok   net-dhcp: lease 10.0.2.15/24 via 10.0.2.2" || { echo "FAIL net-dhcp: no lease"; grep -i "dhcp\|network\|eth\|enp" net-dhcp.log | tail -5; fail=1; } ;;
    net-static)
        image nets "compression: zstd\nmount_timeout: 8s\nnetwork:\n  ip: 10.0.2.20/24\n  gateway: 10.0.2.2\n  dns_servers: 10.0.2.3\n"
        LD_LIBRARY_PATH=${QEMU_LD:-} timeout 60 "$QEMU" -enable-kvm -cpu host -m 1024 -nographic -no-reboot -kernel "$MODS/vmlinuz" -initrd nets.img \
            -append "console=ttyS0 root=LABEL=missing booster.log=debug,console" -nic user,model=e1000 < /dev/null > net-static.log 2>&1
        grep -q "network configured" net-static.log && echo "ok   net-static: configured" || { echo "FAIL net-static"; grep -i "network\|eth" net-static.log | tail -5; fail=1; } ;;
    tpm2)
        rm -rf tpmstate; mkluks lt --type luks2 --pbkdf pbkdf2 --iter-time 100
        swtpm_start server
        systemd-cryptenroll --unlock-key-file=pass --tpm2-device=swtpm:path="$W/srv.sock" --tpm2-pcrs= lt.img > /dev/null 2>&1 || { echo "FAIL tpm2: enroll"; fail=1; return; }
        swtpm_start qemu
        # no passphrase is typed: only the TPM can unlock it
        QEXTRA="$TPMQEMU" bootpass tpm2 plain.img "root=UUID=$FS_UUID rd.luks.uuid=$LUKS_UUID booster.log=debug,console" lt.img
        grep -aq "unlocked via TPM2" tpm2.log || { echo "FAIL tpm2: not unlocked by the TPM"; fail=1; }
        [ -f swtpm.pid ] && kill "$(cat swtpm.pid)" 2>/dev/null; true ;;
    tpm2-pin)
        rm -rf tpmstate; mkluks lp --type luks2 --pbkdf pbkdf2 --iter-time 100
        swtpm_start server
        NEWPIN=1234 systemd-cryptenroll --unlock-key-file=pass --tpm2-device=swtpm:path="$W/srv.sock" --tpm2-pcrs= --tpm2-with-pin=yes lp.img > /dev/null 2>&1 || { echo "FAIL tpm2-pin: enroll"; fail=1; return; }
        swtpm_start qemu
        # wrong PIN first, then the right one
        QEXTRA="$TPMQEMU -m 4096" bootpass tpm2-pin plain.img "root=UUID=$FS_UUID rd.luks.uuid=$LUKS_UUID booster.log=debug,console" lp.img 9999 1234
        grep -aq "unlocked via TPM2" tpm2-pin.log || { echo "FAIL tpm2-pin: not unlocked by the TPM"; fail=1; }
        [ -f swtpm.pid ] && kill "$(cat swtpm.pid)" 2>/dev/null; true ;;
    clevis-tang)
        tang_start || { fail=1; return; }
        mkluks ct --type luks2 --pbkdf pbkdf2 --iter-time 100
        clevis_bind ct.img tang "$TANGCFG" || { echo "FAIL clevis-tang: bind"; fail=1; return; }
        image cnet "$NETYAML"
        QEXTRA="-nic user,model=e1000" bootpass clevis-tang cnet.img "root=UUID=$FS_UUID rd.luks.uuid=$LUKS_UUID booster.log=debug,console" ct.img
        grep -aq "unlocked via clevis" clevis-tang.log || { echo "FAIL clevis-tang: not unlocked by clevis"; fail=1; } ;;
    clevis-tang-luks1)
        tang_start || { fail=1; return; }
        mkluks c1 --type luks1 --iter-time 100
        clevis_bind c1.img tang "$TANGCFG" || { echo "FAIL clevis-tang-luks1: bind"; fail=1; return; }
        image cnet "$NETYAML"
        QEXTRA="-nic user,model=e1000" bootpass clevis-tang-luks1 cnet.img "root=UUID=$FS_UUID rd.luks.uuid=$LUKS_UUID booster.log=debug,console" c1.img
        grep -aq "unlocked via clevis" clevis-tang-luks1.log || { echo "FAIL clevis-tang-luks1: not unlocked by clevis"; fail=1; } ;;
    clevis-tpm2)
        rm -rf tpmstate; mkluks cp --type luks2 --pbkdf pbkdf2 --iter-time 100
        swtpm_start server
        clevis_bind cp.img tpm2 '{}' || { echo "FAIL clevis-tpm2: bind"; fail=1; return; }
        swtpm_start qemu
        QEXTRA="$TPMQEMU" bootpass clevis-tpm2 plain.img "root=UUID=$FS_UUID rd.luks.uuid=$LUKS_UUID booster.log=debug,console" cp.img
        grep -aq "unlocked via clevis" clevis-tpm2.log || { echo "FAIL clevis-tpm2: not unlocked by clevis"; fail=1; }
        [ -f swtpm.pid ] && kill "$(cat swtpm.pid)" 2>/dev/null; true ;;
    clevis-sss)
        tang_start || { fail=1; return; }
        rm -rf tpmstate; mkluks cs --type luks2 --pbkdf pbkdf2 --iter-time 100
        swtpm_start server
        clevis_bind cs.img sss "{\"t\":2,\"pins\":{\"tang\":[$TANGCFG],\"tpm2\":{}}}" || { echo "FAIL clevis-sss: bind"; fail=1; return; }
        swtpm_start qemu
        image cnet "$NETYAML"
        QEXTRA="$TPMQEMU -nic user,model=e1000" bootpass clevis-sss cnet.img "root=UUID=$FS_UUID rd.luks.uuid=$LUKS_UUID booster.log=debug,console" cs.img
        grep -aq "unlocked via clevis" clevis-sss.log || { echo "FAIL clevis-sss: not unlocked by clevis"; fail=1; }
        [ -f swtpm.pid ] && kill "$(cat swtpm.pid)" 2>/dev/null; true ;;
    fido2)
        mkluks lf --type luks2 --pbkdf pbkdf2 --iter-time 100
        fido_enroll lf.img false
        fido_image fido
        bootpass fido2 fido.img "root=UUID=$FS_UUID rd.luks.uuid=$LUKS_UUID booster.log=debug,console" lf.img
        grep -aq "unlocked via FIDO2" fido2.log || { echo "FAIL fido2: not unlocked by FIDO2"; fail=1; } ;;
    fido2-pin)
        mkluks lfp --type luks2 --pbkdf pbkdf2 --iter-time 100
        fido_enroll lfp.img true
        fido_image fido
        bootpass fido2-pin fido.img "root=UUID=$FS_UUID rd.luks.uuid=$LUKS_UUID booster.log=debug,console" lfp.img 0000 1234
        grep -aq "unlocked via FIDO2" fido2-pin.log || { echo "FAIL fido2-pin: not unlocked by FIDO2"; fail=1; } ;;
    ssh-unlock)
        mkluks ls --type luks2 --pbkdf pbkdf2 --iter-time 100
        rm -f hostkey hostkey.pub clientkey clientkey.pub
        ssh-keygen -q -t ed25519 -N '' -f hostkey && chmod 600 hostkey
        ssh-keygen -q -t ed25519 -N '' -f clientkey
        image sshimg "compression: zstd\nnetwork:\n  dhcp: true\n  ssh_host_key: $W/hostkey\n  ssh_authorized_keys: $W/clientkey.pub\n"
        LD_LIBRARY_PATH=${QEMU_LD:-} timeout 120 "$QEMU" -enable-kvm -cpu host -m 1024 -nographic -no-reboot -kernel "$MODS/vmlinuz" -initrd sshimg.img \
            -append "console=ttyS0 panic=-1 root=UUID=$FS_UUID rd.luks.uuid=$LUKS_UUID booster.log=debug,console" \
            -drive file=ls.img,format=raw,if=virtio -nic user,model=e1000,hostfwd=tcp:127.0.0.1:2222-:22 < /dev/null > ssh-unlock.log 2>&1 &
        local qpid=$!
        for _ in $(seq 300); do grep -aq "ssh: listening" ssh-unlock.log && grep -aq "Enter passphrase" ssh-unlock.log && break; sleep 0.1; done
        sleep 1
        # wrong key first must be rejected, then the right key unlocks
        printf 'correct horse\n' | timeout 20 ssh -T -p 2222 -i hostkey -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes root@127.0.0.1 unlock > ssh-bad.out 2>&1
        printf 'nope\ncorrect horse\n' | timeout 30 ssh -T -p 2222 -i clientkey -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@127.0.0.1 unlock > ssh.out 2>&1
        wait $qpid
        if grep -aq "UKIGEN-ROOT-OK" ssh-unlock.log && grep -q "Unlocked:" ssh.out && grep -q "did not unlock" ssh.out && grep -q "Permission denied" ssh-bad.out; then
            echo "ok   ssh-unlock: wrong key refused, wrong passphrase rejected, right one unlocked over SSH"
        else
            echo "FAIL ssh-unlock"; cat ssh-bad.out ssh.out; grep -aE "ssh|booster:" ssh-unlock.log | tail -8; fail=1
        fi ;;
    *) echo "unknown scenario $1"; fail=1 ;;
    esac
}

# always rebuild the base image so every scenario boots the current ukigen-init
image plain 'compression: zstd\n'
[ $# -eq 0 ] && set -- ext4-uuid ext4-label ext4-path gpt-partuuid gpt-partlabel gpt-partnroff sata-byid nvme initarg timeout \
    luks2-argon2id luks2-wrong-then-right luks2-root-is-luks luks1-mapper luks2-crypttab-keyfile net-dhcp net-static tpm2 tpm2-pin clevis-tang clevis-tang-luks1 clevis-tpm2 clevis-sss fido2 fido2-pin ssh-unlock
for s in "$@"; do run "$s"; done
[ -f tang.pid ] && kill "$(cat tang.pid)" 2>/dev/null && rm -f tang.pid
exit $fail
