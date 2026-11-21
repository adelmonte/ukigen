# ukigen

Builds unified kernel images (UKIs) and initramfs images. One Rust binary that does the work of **ukify/eukify** and **booster**, with the same flags and the same output. No Python and no Go, and it's faster.

```sh
ukigen                 # every installed kernel: initramfs + UKI straight onto the ESP
ukigen list            # what it would build, and where
eukify build ...       # symlink: byte-identical output to ukify
booster build ...      # symlink: byte-identical images to booster 0.13
```

Speed on the same inputs:

| | original | ukigen |
|---|---|---|
| initramfs, host-only, zstd | 0.62 s (booster) | 0.23 s |
| initramfs, universal, zstd | 1.09 s (booster) | 0.41 s |
| booster + eukify script | 1.25 s | 0.22 s |
| UKI assembly | ~1 s (ukify) | 0.035 s |

<details>
<summary>What it does</summary>

- `ukify build` / `inspect` with ukify's full flag set, `ukify.conf` and legacy positional syntax. Output is byte-identical to upstream ukify (golden-tested).
- `booster build` / `ls` / `cat` / `unpack` with booster's flags and `/etc/booster.yaml`. Images are byte-identical to booster 0.13 (golden-tested for host-only, universal, network, extra files and every compression type).
- Native mode: finds kernels in `/usr/lib/modules`, builds the initramfs in memory and writes `ESP/EFI/Linux/<os>-<pkgbase>.efi` atomically. There's an optional universal fallback preset.
- Microcode: auto (this CPU), all or none. It goes in `.ucode` when the stub supports that, otherwise in front of the initrd.
- Configured in `/etc/ukigen.toml` (defaults, per-kernel overrides, presets).
- pacman hooks and a kernel-install plugin.
- Secure Boot signing through sbsign, pesign or systemd-sbsign, same as ukify.

</details>

<details>
<summary>Not there yet</summary>

- **Own init binary.** Images still use booster's `/usr/lib/booster/init`, so keep the booster package installed for that one file. A Rust init (`ukigen-init`) is next.
- PCR measurement/signing (`--measure`, `--pcr-*`, `--policy-digest`), `genkey`, shell completion. Each one errors clearly instead of being ignored.
- Native Authenticode signing. It shells out to sbsign or pesign like ukify does.
- QEMU boot test is scripted (`tests/qemu/boot.sh`) but not wired into CI.

</details>

<details>
<summary>Build and test</summary>

```sh
cargo build --release
cargo test
tests/compat/ukify-golden.sh   ref/ukify.py <python-with-pefile> <vmlinuz> <ucode> <workdir>
tests/compat/booster-golden.sh <real-booster> <booster-init> <kver> <modules-dir> <workdir>
```

`ref/` holds upstream sources for comparison and is not committed.

</details>
