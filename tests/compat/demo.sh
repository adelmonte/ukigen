#!/usr/bin/env bash
# Stand-in for the user's hook script: booster then eukify, with their flag set.
# Run it twice, once with the real tools and once with ukigen symlinks first in PATH,
# and compare the outputs:
#   PATH=/path/to/real/tools:$PATH  demo.sh OUTDIR_REAL
#   PATH=/path/to/ukigen-links:$PATH demo.sh OUTDIR_OURS
# Inputs come from env so it can run against a scratch root:
#   KVER MODULES_DIR VMLINUZ UCODE INIT_BINARY BOOSTER_CONFIG STUB SPLASH CMDLINE_FILE
set -eu
OUT=$1
mkdir -p "$OUT"
booster build --force \
    --kernel-version "$KVER" --modules-dir "$MODULES_DIR" \
    --init-binary "$INIT_BINARY" --config "$BOOSTER_CONFIG" \
    "$OUT/booster-linux.img"
eukify build \
    --linux="$VMLINUZ" \
    --initrd="$OUT/booster-linux.img" \
    --microcode="$UCODE" \
    --splash="$SPLASH" \
    --uname="$KVER" \
    --cmdline="@$CMDLINE_FILE" \
    --stub="$STUB" \
    --output="$OUT/arch-linux.efi"
