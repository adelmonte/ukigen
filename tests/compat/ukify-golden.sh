#!/usr/bin/env bash
# Golden test: run upstream ukify.py and ukigen (as `eukify`) with identical arguments
# and require byte-identical output files and stdout.
#
# usage: ukify-golden.sh UKIFY_PY PYTHON KERNEL UCODE WORKDIR
set -u
UKIFY_PY=$(realpath "$1") PY=$(realpath -s "$2") K=$(realpath "$3") UCODE=$(realpath "$4") W=$5
BIN=${UKIGEN:-$(cd "$(dirname "$0")/../.." && pwd)/target/release/ukigen}
mkdir -p "$W" && cd "$W" || exit 1
ln -sf "$(realpath "$BIN")" eukify
head -c 3000001 /dev/urandom > i1.img
head -c 1234567 /dev/urandom > i2.img
printf 'quiet splash\nrw\n' > cmdline.txt
printf '[UKI]\nLinux = %s\nInitrd = i1.img\n   i2.img\nCmdline = root=LABEL=x  # comment\nUname = 9.9.9-test\n' "$K" > ukify.conf
fail=0
run() {
    local name=$1; shift
    "$PY" "$UKIFY_PY" "$@" > "ref.$name.out" 2> "ref.$name.err"; local rc1=$?
    ./eukify "$@" > "our.$name.out" 2> "our.$name.err"; local rc2=$?
    [ $rc1 -eq $rc2 ] || { echo "FAIL $name: exit $rc1 vs $rc2"; cat "our.$name.err"; fail=1; return; }
    cmp -s "ref.$name.out" "our.$name.out" || { echo "FAIL $name: stdout differs"; diff "ref.$name.out" "our.$name.out" | head; fail=1; return; }
    echo "ok   $name"
}
both() { # build twice with different -o and compare files
    local name=$1; shift
    "$PY" "$UKIFY_PY" "$@" -o "ref.$name.efi" > /dev/null 2> "ref.$name.err"; local rc1=$?
    ./eukify "$@" -o "our.$name.efi" > /dev/null 2> "our.$name.err"; local rc2=$?
    [ $rc1 -eq $rc2 ] || { echo "FAIL $name: exit $rc1 vs $rc2"; cat "ref.$name.err" "our.$name.err"; fail=1; return; }
    [ $rc1 -ne 0 ] && { echo "ok   $name (both failed)"; return; }
    cmp -s "ref.$name.efi" "our.$name.efi" || { echo "FAIL $name: images differ"; fail=1; return; }
    echo "ok   $name"
}
both basic build --linux "$K" --initrd i1.img --microcode "$UCODE" --cmdline "root=UUID=abc rw  quiet" --splash /usr/share/systemd/bootctl/splash-arch.bmp
both multi-initrd build --linux "$K" --initrd i1.img --initrd i2.img --cmdline @cmdline.txt --uname 1.2.3
both osrel-text build --linux "$K" --os-release "ID=foo
NAME=Foo" --section .test:hello --section .file:@cmdline.txt
both no-osrel build --linux "$K" --os-release "" --sbat "sbat,1,x
extra,1,E,e,1,https://e"
both addon build --cmdline "debug" --stub /usr/lib/systemd/boot/efi/addonx64.efi.stub
both config build --config ukify.conf
both legacy-positional "$K" i1.img
both dup-section build --linux "$K" --section .cmdline:x --cmdline y
both missing-file build --linux /nonexistent
# PCR signing (needs systemd-measure in PATH for the reference, and ukigen built with
# --features systemd; the default build must refuse with a clear message instead)
if ./eukify build --linux "$K" --cmdline x --measure --output nosd.efi 2>&1 | grep -q 'built without the `systemd` feature'; then
    echo "ok   pcr-refused (ukigen built without the systemd feature; PCR cases skipped)"
elif command -v systemd-measure >/dev/null || [ -x /usr/lib/systemd/systemd-measure ]; then
    export PATH=$PATH:/usr/lib/systemd
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out pcr.key 2>/dev/null
    openssl pkey -in pcr.key -pubout -out pcr.pub
    both pcr-sign build --linux "$K" --initrd i1.img --cmdline x --uname 1.2.3 --pcr-private-key pcr.key --pcr-public-key pcr.pub
    both pcr-derived build --linux "$K" --cmdline x --pcr-private-key pcr.key
    both pcr-phases build --linux "$K" --cmdline x --pcr-private-key pcr.key --pcr-banks sha256,sha384 --phases "enter-initrd enter-initrd:leave-initrd" --policyref myref
    both pcr-two-keys build --linux "$K" --cmdline x --pcr-private-key pcr.key --phases enter-initrd --pcr-private-key pcr.key --phases enter-initrd:leave-initrd:sysinit:ready
    both pcr-initrd build --linux "$K" --cmdline x --pcr-private-key pcr.key --sign-initrd-pcrs
    both policy-digest build --linux "$K" --cmdline x --pcr-public-key pcr.pub --policy-digest
    run measure build --linux "$K" --cmdline x --measure --output m.efi
    run policy-digest-out build --linux "$K" --cmdline x --pcr-public-key pcr.pub --policy-digest --output pd.efi
fi
run inspect inspect ref.basic.efi
run inspect-json inspect ref.basic.efi --json=pretty
run inspect-short inspect ref.multi-initrd.efi --json short --all
run inspect-section inspect ref.osrel-text.efi --section .test:text --section .file:text
exit $fail
