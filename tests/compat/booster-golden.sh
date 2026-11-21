#!/usr/bin/env bash
# Golden test: real booster vs ukigen-as-booster, same args; uncompressed images must be
# byte-identical, compressed images must unpack to identical content, ls/cat output identical.
# usage: booster-golden.sh REAL_BOOSTER INIT_BINARY KVER MODULES_DIR WORKDIR
set -u
REAL=$(realpath "$1") INIT=$(realpath "$2") KVER=$3 MODS=$(realpath "$4") W=$5
BIN=${UKIGEN:-$(cd "$(dirname "$0")/../.." && pwd)/target/release/ukigen}
mkdir -p "$W" && cd "$W" || exit 1
ln -sf "$(realpath "$BIN")" booster
fail=0
cfg() { printf "$2" > "$1.yaml"; }
cfg plain 'compression: none\n'
cfg net 'compression: none\nnetwork:\n  interfaces: 00:11:22:33:44:55,aa:bb:cc:dd:ee:ff\n  dhcp: true\nmodules_force_load: nvme,ext4\nmount_timeout: 1m30s\nserialize_tokens:\n  enabled: true\n  tpm2_timeout: 20s\ntoken_timeout: 5s\n'
cfg static 'compression: none\nnetwork:\n  ip: 10.0.2.15/24\n  gateway: 10.0.2.2\n  dns_servers: 1.1.1.1, 8.8.8.8\nmodules: -nvme,virtio_net\nappend_all_modaliases: true\n'
cfg extra 'compression: none\nextra_files: /etc/hostname,ls\nuniversal: true\n'
cfg zstd 'compression: zstd\n'
cfg gzip 'compression: gzip\n'
cfg xz 'compression: xz\n'
cfg lz4 'compression: lz4\n'
cfg bad 'mount_timeout: 10\n'
cfg dhcpip 'network:\n  dhcp: true\n  ip: 1.2.3.4\n'
# keep images needed by the ls/cat checks below, drop the rest (they are big)
cleanup() { case $1 in plain|zstd|xz|lz4|gzip) ;; *) rm -f "ref-$1.img" "our-$1.img";; esac; }
build() { # name config [extra flags]
    local n=$1 c=$2; shift 2
    "$REAL" build --force --init-binary "$INIT" --config "$c.yaml" --kernel-version "$KVER" --modules-dir "$MODS" "$@" "ref-$n.img" > "ref-$n.log" 2>&1; local r1=$?
    ./booster build --force --init-binary "$INIT" --config "$c.yaml" --kernel-version "$KVER" --modules-dir "$MODS" "$@" "our-$n.img" > "our-$n.log" 2>&1; local r2=$?
    if [ $r1 -ne $r2 ]; then echo "FAIL $n: exit $r1 vs $r2"; cat "our-$n.log"; fail=1; return; fi
    if [ $r1 -ne 0 ]; then
        diff <(sed 's/^[0-9/]* [0-9:]* //' "ref-$n.log") <(sed 's/^[0-9/]* [0-9:]* //' "our-$n.log") > /dev/null \
            && echo "ok   $n (same error)" || { echo "FAIL $n: error text differs"; cat "ref-$n.log" "our-$n.log"; fail=1; }
        return
    fi
    if cmp -s "ref-$n.img" "our-$n.img"; then echo "ok   $n (byte-identical)"; cleanup "$n"; return; fi
    # compressed: compare the decompressed cpio streams
    dec() { case $(head -c4 "$1" | od -An -tx1 | tr -d ' ') in
        28b52ffd) zstd -dc "$1";; 1f8b*) gzip -dc "$1";; fd377a58) xz -dc "$1";; 02214c18) lz4 -dc "$1";; *) cat "$1";; esac; }
    if cmp -s <(dec "ref-$n.img") <(dec "our-$n.img"); then echo "ok   $n (identical after decompression)"; else echo "FAIL $n: content differs"; fail=1; fi
    cleanup "$n"
}
build plain plain
build universal plain --universal
build net net
build static static
build extra extra
build zstd zstd
build gzip gzip
build xz xz
build lz4 lz4
build strip plain --strip
build cli-compress zstd --compression none
build bad-timeout bad
build dhcp-ip dhcpip
build bad-module plain --kernel-version 0.0.0-none
for img in ref-plain.img ref-zstd.img ref-xz.img ref-lz4.img ref-gzip.img; do
    diff <("$REAL" ls "$img") <(./booster ls "$img") > /dev/null && echo "ok   ls $img" || { echo "FAIL ls $img"; fail=1; }
    cmp -s <("$REAL" cat "$img" etc/booster.init.yaml) <(./booster cat "$img" etc/booster.init.yaml) && echo "ok   cat $img" || { echo "FAIL cat $img"; fail=1; }
done
"$REAL" cat ref-plain.img nope 2>/dev/null; r1=$?; ./booster cat ref-plain.img nope 2>/dev/null; r2=$?
[ $r1 -eq $r2 ] && echo "ok   cat missing (exit $r1)" || { echo "FAIL cat missing $r1 vs $r2"; fail=1; }
"$REAL" build >/dev/null 2>&1; r1=$?; ./booster build >/dev/null 2>&1; r2=$?
[ $r1 -eq $r2 ] && echo "ok   missing output arg (exit $r1)" || { echo "FAIL missing output $r1 vs $r2"; fail=1; }
"$REAL" build --compression=bogus x >/dev/null 2>&1; r1=$?; ./booster build --compression=bogus x >/dev/null 2>&1; r2=$?
[ $r1 -eq $r2 ] && echo "ok   bad compression (exit $r1)" || { echo "FAIL bad compression $r1 vs $r2"; fail=1; }
touch exists.img
"$REAL" build --init-binary "$INIT" --config plain.yaml --kernel-version "$KVER" --modules-dir "$MODS" exists.img >/dev/null 2>&1; r1=$?
./booster build --init-binary "$INIT" --config plain.yaml --kernel-version "$KVER" --modules-dir "$MODS" exists.img >/dev/null 2>&1; r2=$?
[ $r1 -eq $r2 ] && echo "ok   refuses overwrite without --force (exit $r1)" || { echo "FAIL overwrite $r1 vs $r2"; fail=1; }
exit $fail
