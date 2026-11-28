# ukigen

Builds unified kernel images (UKIs) and initramfs images. It's one Rust binary that does the work of **ukify/eukify** and **booster** with the same flags and the same output, plus its own initramfs init and UEFI stub. It needs no Python, no Go and no systemd, and it's faster.

```sh
ukigen                 # every installed kernel: initramfs + UKI straight onto the ESP
ukigen list            # what it would build, and where
eukify build ...       # symlink: byte-identical output to ukify
booster build ...      # symlink: byte-identical images to booster 0.13
```

Your existing `eukify build …` / `booster build …` commands and `/etc/booster.yaml` work unchanged. Put the symlinks on PATH and nothing else needs to change.

Speed on the same inputs (Intel Core Ultra laptop, warm cache, host-only, uncompressed):

| | original | ukigen |
|---|---|---|
| initramfs | 0.26 s (booster) | 0.19 s |
| UKI assembly | 0.5 s (ukify) | 0.05 s |
| initramfs + UKI written to a vfat ESP | | 0.23 s |

The init ukigen puts into the image is 1.5 MB instead of booster's 18 MB, so the UKI is about 20 MB smaller.

Out of the box it does passphrase/keyfile LUKS, LVM, mdraid and any normal root. TPM, FIDO2, clevis, SSH unlock, networking, plymouth, ZFS, keymaps and everything systemd-specific are **optional build features, all off by default**.

<details>
<summary>Install</summary>

Arch/Artix, from the repo checkout:

```sh
rustup target add x86_64-unknown-linux-musl x86_64-unknown-uefi
cd packaging/arch && makepkg -si
```

This installs:

| Path | What |
|---|---|
| `/usr/bin/ukigen` | the tool |
| `/usr/bin/{eukify,ukify,booster}` | symlinks; ukigen picks its behaviour from the name it was called by |
| `/usr/lib/ukigen/init` | ukigen-init, the initramfs PID 1 (static musl) |
| `/usr/lib/ukigen/linuxx64.efi.stub` | ukigen-stub, the UEFI stub UKIs are built on |
| `/etc/ukigen.toml` | settings for native mode (everything commented out = defaults) |
| `/usr/share/libalpm/hooks/*ukigen*` | pacman hooks: rebuild on kernel/module/firmware/microcode/ukigen updates, delete UKIs of removed kernels |

It conflicts with `eukify`, `booster` and `systemd-ukify`, because it provides their commands. It also provides `initramfs`, so kernel packages that depend on an initramfs generator are satisfied.

To turn on optional features, edit `_init_features` / `_host_features` at the top of the PKGBUILD (see "Optional features"). To install ukigen alongside the originals, or to drive it from your own script, build with `UKIGEN_COMPAT_SYMLINKS=0` (no ukify/eukify/booster symlinks, no conflicts) and/or `UKIGEN_NATIVE_HOOKS=0` (no pacman hooks). It always provides `initramfs`.

Without the package:

```sh
cargo build --release -p ukigen
cargo build --release -p ukigen-init --target x86_64-unknown-linux-musl
(cd stub && cargo build --release)              # -> stub/target/x86_64-unknown-uefi/release/ukigen-stub.efi
install -Dm755 target/release/ukigen /usr/local/bin/ukigen
for n in eukify ukify booster; do ln -sf ukigen /usr/local/bin/$n; done
install -Dm755 target/x86_64-unknown-linux-musl/release/ukigen-init /usr/lib/ukigen/init
install -Dm644 stub/target/x86_64-unknown-uefi/release/ukigen-stub.efi /usr/lib/ukigen/linuxx64.efi.stub
```

Build needs: rustup (stable), clang (some crates compile C for musl). Runtime needs: nothing beyond glibc. The init and stub are self-contained.

</details>

<details>
<summary>Usage</summary>

**Native mode** (what the pacman hook runs):

```sh
ukigen                    # build initramfs + UKI for every kernel in /usr/lib/modules
ukigen -k linux-lts       # one kernel (pkgbase or version), repeatable
ukigen -n -v              # dry run: show inputs and output paths
ukigen list               # kernels found and where their UKIs go
```

For each kernel it builds the initramfs in memory from `/etc/booster.yaml`, so no `.img` touches the disk. It embeds that initramfs together with microcode, cmdline and os-release, and writes `ESP/EFI/Linux/<os-id>-<pkgbase>.efi` atomically. That is the BLS Type 2 location, which systemd-boot and rEFInd find on their own. If the ESP fills up mid-write, the old UKI stays intact.

**eukify / ukify**: `eukify build|inspect|genkey …` takes ukify's full flag set, `--config` INI files (`/etc/kernel/uki.conf` style) and the legacy positional syntax (`eukify LINUX INITRD…`). Output files are byte-identical to upstream ukify, and stdout and exit codes match.

**booster**: `booster build|ls|cat|unpack …` takes booster 0.13's flags (`--force --universal --kernel-version --config --compression --strip --init-binary --modules-dir`, output positional). Images are byte-identical to booster's when built with booster's init. The default `--init-binary` stays `/usr/lib/booster/init` for compatibility. If that file doesn't exist (booster uninstalled), ukigen-init is used.

**Subcommands**: `ukigen build …` = `eukify build …`, `ukigen ukify …` and `ukigen booster …` take the full command lines, `ukigen inspect FILE` shows sections. `ukigen hook` and `ukigen remove [--finish|--now]` are the pacman/kernel-install entry points.

</details>

<details>
<summary>Driving it from your own script</summary>

If you already build UKIs from a pacman hook script, keep it and call ukigen directly instead of native mode. Build the package without symlinks or hooks so it installs next to (or instead of) booster and ukify:

```sh
cd packaging/arch && UKIGEN_COMPAT_SYMLINKS=0 UKIGEN_NATIVE_HOOKS=0 makepkg -si
```

The booster config can live inside the script:

```bash
#!/bin/bash
set -euo pipefail
KVER=$(grep -lx linux /usr/lib/modules/*/pkgbase | head -1 | cut -d/ -f5)
CONFIG='universal: false
compression: none
extra_files: busybox
'
INITRD=$(mktemp /boot/.initrd-XXXXXX); trap 'rm -f "$INITRD"' EXIT
ukigen booster build --force --kernel-version "$KVER" --init-binary /usr/lib/ukigen/init \
  --config <(printf '%s' "$CONFIG") "$INITRD"
ukigen build --output=/boot/linux.efi --linux="/usr/lib/modules/$KVER/vmlinuz" --uname="$KVER" \
  --microcode=/boot/intel-ucode.img --initrd="$INITRD" --cmdline="root=UUID=... rw quiet"
```

`ukigen microcode /boot/intel-ucode.img OUT` writes the Intel microcode image cut down to this CPU's updates (a few hundred KB instead of ~16 MB), for `--microcode=OUT`. Run it again after changing the CPU.

Pass `--init-binary /usr/lib/ukigen/init` explicitly: while booster is still installed, the default is booster's own init. The output is written atomically, so a failed build leaves the previous UKI in place. Test a new setup with a one-time boot entry first: `efibootmgr -C … -l '\test.efi'` then `efibootmgr -n XXXX`. The firmware boots it once and goes back to the normal entry on the next reboot.

</details>

<details>
<summary>Configuration: /etc/ukigen.toml</summary>

Only used by native mode. Every key is optional. `[kernel.<pkgbase>]` overrides `[defaults]` for one kernel, and each `[preset.<name>]` builds an extra image per kernel.

| Key | Default | Meaning |
|---|---|---|
| `esp` | `"auto"` | ESP mount point. `auto`: `$ESP`, then `/efi`, `/boot`, `/boot/efi` (checked to be vfat with an `EFI/` dir) |
| `output_dir` | `"EFI/Linux"` | directory under the ESP |
| `name` | `"{os_id}-{pkgbase}{suffix}.efi"` | file name; also `{kver}` |
| `cmdline` | `/etc/kernel/cmdline`, else `/usr/lib/kernel/cmdline`, else `/proc/cmdline` minus `BOOT_IMAGE=`/`initrd=` | text or `@file` |
| `splash` | none | BMP for `.splash`, shown centred on a black screen (24/32-bit uncompressed with ukigen-stub) |
| `microcode` | `"auto"` | `auto` (this CPU's vendor), `all`, `none`, `host` (`auto`, with Intel microcode cut down to this CPU's updates); from `/boot/*-ucode.img` |
| `initrd` | `"builtin"` | `builtin` = generate in memory; or a file template like `"/boot/booster-{pkgbase}.img"` to use another generator's image |
| `extra_initrd` | `[]` | more initrd files appended after the main one |
| `booster_config` | `"/etc/booster.yaml"` | generator config |
| `init_binary` | `/usr/lib/ukigen/init`, else booster's | init put into builtin images |
| `stub` | `/usr/lib/ukigen/linux<arch>.efi.stub`, else systemd's | UEFI stub |
| `os_release` | `/etc/os-release`, else `/usr/lib/os-release` | `.osrel` content |
| `sbat` | `[]` | extra SBAT lines |
| `universal` | `false` | universal (all-hardware) initramfs |
| `keep_backup` | `false` | keep the previous UKI as `*.efi.bak` |

Example with a rescue image:

```toml
[defaults]
cmdline = "root=UUID=... rw quiet"

[preset.fallback]       # arch-linux-fallback.efi, works on any hardware
universal = true

[kernel.linux-lts]
cmdline = "root=UUID=... rw"
```

</details>

<details>
<summary>Configuration: booster.yaml and the kernel command line</summary>

`/etc/booster.yaml` is read exactly as booster reads it, and an existing file works as-is. Supported keys: `modules`, `modules_force_load`, `universal`, `append_all_modaliases`, `compression` (zstd, gzip, xz, lz4, none), `strip`, `extra_files`, `mount_timeout`, `enable_lvm`, `enable_mdraid`, `mdraid_config_path`, `crypttab_path`, `enable_fido2`, `serialize_tokens`, `token_timeout`, `pin_delay`, `password_echo`, `prompt_after_force_load` (ukigen-only), `password_prompt`, `password_caps_warning`, `password_layout`, `password_lockout`, `password_lockout_time` (ukigen-only), `firmware` (ukigen-only), `enable_virtual_console`, `vconsole`, `enable_zfs`, `zfs_import_params`, `zfs_cache_path`, `enable_plymouth`, `network` (`interfaces`, `dhcp`, `ip`, `gateway`, `dns_servers`, `ssh_host_key`, `ssh_authorized_keys`, `ssh_listen`).

`/etc/crypttab` entries marked `x-initrd.attach` are included. ukigen-init honours `keyfile`, `keyfile-offset`, `keyfile-size`, `header=`, `key-slot=`, `tries=`, `nofail`, `discard`, `no-read-workqueue`, `no-write-workqueue`, `same-cpu-crypt`, `submit-from-crypt-cpus` and `token-timeout=`.

Kernel command line understood by ukigen-init:

| Parameter | Meaning |
|---|---|
| `root=` | `UUID=`, `LABEL=`, `PARTUUID=` (optionally `/PARTNROFF=n`), `PARTLABEL=`, `/dev/…`, `/dev/disk/by-*`; omitted: GPT auto-discovery |
| `rootfstype=`, `rootflags=`, `ro`, `rw` | how root is mounted |
| `init=` | real init (default `/sbin/init`); OpenRC, runit, s6, dinit and systemd all work |
| `resume=` | resume from hibernation (swap signature checked) |
| `rd.luks.uuid=`, `rd.luks.name=UUID=name`, `rd.luks.key=`, `rd.luks.options=`, `rd.luks.header=` | LUKS devices to unlock (also found automatically when root sits on LUKS) |
| `rd.modules_force_load=`, `<module>.<param>=` | extra modules, module parameters |
| `booster.log=` (`debug`, `info`, `warning`, `console`), `booster.debug`, `quiet` | logging |

Passphrase prompt: keys are typed raw; Backspace deletes a character, Ctrl-U clears the line, and Tab cycles the echo mode through `password_echo` (default `asterisks,silent,plaintext`; the first entry is the starting mode).

Prompt options (all ukigen-only, all off by default):

| Key | Effect |
|---|---|
| `password_prompt` | Prompt text, default `Enter passphrase for {name}:`. `{name}` is the mapping name, `{label}` the LUKS2 label (the mapping name when the header has none). E.g. `password_prompt: "Unlock:"` |
| `password_caps_warning` | Shows `[CAPS LOCK]` in front of the prompt while Caps Lock is on (also for TPM2/FIDO2 PIN prompts) |
| `password_layout` | Shows the console keymap in front of the prompt, e.g. `[de]`: `KEYMAP` from `/etc/vconsole.conf` with `vconsole: true`, otherwise `us` |
| `password_lockout` | After this many wrong passphrases in a row the prompt is blocked for `password_lockout_time`, then you can try again. The prompt counts down the attempts left (`(2 left)`) after the first wrong one. `rd.luks.tries` still caps the total |
| `password_lockout_time` | Lockout duration, default `30s` |

With `prompt_after_force_load: true` the prompt waits (up to 10 s) for `modules_force_load` to finish loading. Force-load a DRM driver such as `xe`, `i915` or `amdgpu` and it takes over the framebuffer before the prompt is drawn instead of blanking it mid-typing, and its probe is done by the time you press Enter. Off by default.

`firmware` limits the module firmware that goes into the image to the files matching a comma-separated list of patterns (`*` and `?` don't cross `/`). GPU drivers declare firmware for every generation they support, so on a known machine e.g. `firmware: xe/ptl_*, i915/xe3lpd_dmc*` keeps only what an Intel Panther Lake GPU loads. Firmware left out can't be loaded from the initramfs, so check `dmesg` for firmware errors after the first boot. Unset: all of it.

Images are written 0600 (booster uses 0644), because they can contain keyfiles and SSH host keys.

</details>

<details>
<summary>Optional features (all off by default)</summary>

The default build covers passphrase/keyfile LUKS1/LUKS2, LVM, mdraid, every normal filesystem, resume and fsck. Everything else has to be compiled in. If a config asks for a feature the init wasn't built with, the generator warns at build time and the init warns at boot and falls back to the passphrase. `enable_zfs` is the one hard error, because the root can't be mounted without it.

ukigen-init (`cargo build -p ukigen-init --features …`, or `_init_features` in the PKGBUILD):

| Feature | Adds | Extra deps |
|---|---|---|
| `tpm2` | `systemd-tpm2` LUKS tokens (PCR policy, PIN, systemd 257+ Argon2id PIN) | hmac |
| `fido2` | `systemd-fido2` tokens: pure-Rust CTAP2 over hidraw, PIN, touch | ukigen-ctap, p256 |
| `clevis` | clevis tang / tpm2 / sss pins (LUKS2 tokens and LUKS1 luksmeta) | aes-gcm, p256/384/521 |
| `network` | DHCPv4 / static IP from `network:` | — |
| `ssh` | remote unlock over SSH (public-key only) | russh, tokio |
| `plymouth` | boot splash and password prompts through plymouthd | — |
| `zfs` | ZFS root via zpool/zfs, like booster | — |
| `vconsole` | keymap and console font | — |
| `systemd-handoff` | passes the initrd timestamp to systemd when it is the real init | — |
| `systemd` | = `tpm2` + `fido2` + `systemd-handoff` | |
| `extras` | = `clevis` + `ssh` + `network` + `plymouth` + `zfs` + `vconsole` | |
| `full` | everything | |

The default init is 1.5 MB. `full` is 4.5 MB.

ukigen (`cargo build -p ukigen --features systemd`, or `_host_features=(systemd)`):

| Feature | Adds |
|---|---|
| `systemd` | eukify PCR measurement/signing (`--measure`, `--pcr-private-key`, `--policy-digest`, `--pcrsig`/`--join-pcrsig` …, byte-identical to systemd-measure), `genkey`, `--signtool=systemd-sbsign`, ESP lookup via `bootctl`, the kernel-install plugin |

Without it, those flags still parse (so scripts don't break on usage errors) and fail with a one-line "built without the `systemd` feature" message. Secure Boot signing through `sbsign` or `pesign` works in every build.

</details>

<details>
<summary>ukigen-stub (the UEFI stub)</summary>

A UKI is a UEFI stub with the kernel, initramfs and cmdline appended as PE sections. ukigen ships its own stub (`stub/`, no_std Rust, 24 KB), so building and booting UKIs needs nothing from systemd. It is the default whenever `/usr/lib/ukigen/linux<arch>.efi.stub` exists. Pass `--stub` (or `stub =`) to use systemd-stub instead.

At boot it:
- reads its own `.linux`, `.initrd`, `.ucode`, `.cmdline` and `.dtb` sections. In a multi-profile UKI it uses the base sections plus the first profile.
- uses `.cmdline`. Options passed by a boot loader replace it only while Secure Boot is **off**. With Secure Boot on, the signed `.cmdline` always wins.
- hands `.ucode` + `.initrd` to the kernel through the standard LINUX_EFI_INITRD_MEDIA LoadFile2 protocol (needs Linux 5.8 or newer).
- installs `.dtb` as the devicetree.
- draws `.splash` centred on a black screen, as systemd-stub does.
- loads the embedded kernel from memory and starts it. Under Secure Boot the kernel itself doesn't need a signature, because it's part of the signed UKI. The stub tells the firmware to accept that exact buffer and nothing else.

It doesn't do systemd-stub's extras: TPM measurements, credentials, sysext/confext, `.dtbauto`/`.hwids` matching, profile selection menus or systemd's EFI variables.

Tested under OVMF on x86_64, including Secure Boot with enrolled keys. The aarch64 build compiles but hasn't been boot-tested.

</details>

<details>
<summary>UKI or a plain efibootmgr entry?</summary>

Both boot the same kernel. A plain entry (`efibootmgr --loader /vmlinuz-linux --unicode 'root=… initrd=\initramfs.img'`) keeps the kernel, initramfs and cmdline as separate files, with the cmdline stored in an NVRAM variable.

A UKI puts all of them into one file, which brings:
- **Secure Boot covers everything.** With a plain entry only the kernel is signed, so anyone with disk access can swap the initramfs or the cmdline (for example `init=/bin/sh`). In a signed UKI all of it is verified.
- **One atomic file.** You can't end up with a kernel from one update and an initramfs from another.
- **Found automatically.** systemd-boot and rEFInd list `EFI/Linux/*.efi` without entries. The firmware can also boot a UKI directly, so efibootmgr can point at it too: `efibootmgr -c -d /dev/nvme0n1 -p 1 -L Linux -l '\EFI\Linux\artix-linux.efi'`. Leave out `-u` and the stub uses the embedded cmdline.
- **No NVRAM cmdline** to get lost on a firmware reset or update.

The costs: about 50 MB per image on the ESP, and changing the cmdline means a rebuild (or, with Secure Boot off, passing options from the boot loader). Without Secure Boot the security benefit is gone, and what's left is convenience.

</details>

<details>
<summary>Compatibility status</summary>

✅ works and is tested · 🔧 needs an optional feature · 🚧 not implemented

| Feature | Generator (image build) | ukigen-init (boot) |
|---|---|---|
| `modules`, `modules_force_load`, `universal`, `append_all_modaliases`, `strip`, `extra_files`, `compression` | ✅ byte-identical to booster | ✅ |
| `mount_timeout` | ✅ | ✅ |
| `enable_lvm`, `enable_mdraid`, `mdraid_config_path` | ✅ | ✅ (via lvm/mdadm, like booster) |
| `crypttab_path` / `/etc/crypttab` | ✅ | ✅ |
| LUKS passphrase / keyfile (LUKS1, LUKS2, PBKDF2, Argon2i/id on every core, 512 and 4096-byte sectors) | — | ✅ QEMU-tested, dm table checked against cryptsetup |
| root by UUID / LABEL / PARTUUID / PARTLABEL / PARTNROFF / by-path / by-id / GPT auto-discovery, SATA, NVMe, virtio | — | ✅ QEMU-tested |
| ext4, btrfs (multi-device wait), xfs, f2fs, vfat, iso9660, erofs, swap resume, fsck | — | ✅ |
| `vconsole` | ✅ | 🔧 `vconsole` (unit-tested only) |
| `enable_zfs` | ✅ | 🔧 `zfs` (not QEMU-tested: no ZFS in the test kernel) |
| `network` (dhcp, static) | ✅ | 🔧 `network`, QEMU-tested |
| `network.ssh_*` remote unlock | ✅ | 🔧 `ssh`, QEMU-tested with OpenSSH |
| `systemd-tpm2` tokens | — | 🔧 `tpm2`, QEMU + swtpm with real systemd-cryptenroll tokens |
| `systemd-tpm2` signed PCR policies and pcrlock | — | 🚧 falls back to the passphrase (booster lacks these too) |
| `systemd-fido2` tokens, `enable_fido2` | ✅ | 🔧 `fido2`, QEMU-tested against a software authenticator |
| `clevis` tokens (tang, tpm2, sss) | — | 🔧 `clevis`, QEMU-tested with real clevis and tang |
| `serialize_tokens`, `token_timeout`, `pin_delay` | ✅ | ✅ |
| `password_echo` (asterisks/silent/plaintext, Tab cycles) | ✅ byte-identical to booster-git | ✅ |
| `enable_plymouth` | ✅ | 🔧 `plymouth` (protocol unit-tested; not boot-tested) |
| eukify build/inspect, all non-PCR flags, Secure Boot via sbsign/pesign | ✅ byte-identical to ukify | — |
| eukify PCR signing, `genkey`, systemd-sbsign | 🔧 host `systemd`, byte-identical (RSA; EC P-256 also works) | — |
| eukify OpenSSL engines/providers for PCR keys | 🚧 clear error; use PEM files | — |

</details>

<details>
<summary>Security notes</summary>

- Images are written 0600 and atomically, through a temporary file in the target directory and a rename. A failed write never leaves a half-written UKI or initramfs.
- On upgrade, a UKI is only deleted when no installed kernel still builds it. Removal is two-phase (record before the transaction, delete after).
- Crafted disks are handled defensively. Unauthenticated LUKS2 metadata can't select `cipher_null` or unknown ciphers/flags. Keyslot and segment areas may not overlap the header. Oversized headers, GPTs, keyfiles (8 MiB) and Argon2 memory costs (capped at RAM, max 4 GiB) are refused.
- uevents are only accepted from the kernel (netlink pid 0).
- Passphrases, keys and volume keys are zeroized after use.
- The SSH unlock server allows public-key auth only, limits attempts and stops before switch_root.
- `network.ssh_host_key` files readable by group or others are reported, because the key is copied into the initramfs.
- booster.yaml values are escaped when written into the image's init config, so YAML injection can't add keys.
- ukigen-stub only bypasses the Secure Boot check for the one kernel buffer embedded in its own signed image.

</details>

<details>
<summary>Not there yet</summary>

- eukify: OpenSSL engines/providers for PCR signing keys (use PEM files).
- ukigen-init: `systemd-tpm2` tokens with signed PCR policies (`tpm2_pubkey`) or pcrlock fall back to the passphrase.
- ukigen-stub: no TPM measurements, `.dtbauto`/`.hwids` matching or profile menu. The aarch64 build is not boot-tested, and booting through shim is untested.
- Booted on real hardware so far: one x86_64 laptop (Intel, NVMe, LUKS2 with 4K sectors, ext4, dinit). Everything else is QEMU-tested only; reports welcome.
- Not boot-tested: plymouth (no plymouth on the build host), ZFS root (no ZFS in the test kernel), vconsole (unit tests only), real FIDO2 hardware (tested against a software authenticator).
- No native Authenticode signer; Secure Boot signing calls sbsign or pesign, like ukify does.

</details>

<details>
<summary>Build and test</summary>

```sh
cargo build --release                       # host tool (default features)
cargo test --workspace                      # unit + cryptsetup interop tests
cargo test --workspace --all-features       # same with every optional feature
cargo clippy --workspace --all-targets --all-features
(cd stub && cargo build --release)          # UEFI stub (x86_64; add --target aarch64-unknown-uefi)
```

Golden tests compare against the real tools and require identical output:

```sh
# ukify: upstream ukify.py + a Python with pefile; PCR cases run when ukigen has --features systemd
tests/compat/ukify-golden.sh   ref/ukify.py <python> <vmlinuz> <ucode.img> <workdir>
# booster: a real booster 0.13 binary and init
tests/compat/booster-golden.sh <booster> <booster-init> <kver> <modules-dir> <workdir>
```

Boot tests in QEMU/KVM. KERNEL_ROOT is an extracted kernel package with `depmod` run:

```sh
# ukigen-init: 26 scenarios (root lookup, LUKS, net, tpm2, clevis, fido2, ssh).
# INIT= picks the init build; feature scenarios need a --features full init.
# env: QEMU QEMU_LD SWTPM SWTPM_LD TANGD TANGD_KEYGEN CLEVIS_PATH CLEVIS_LD
tests/qemu/init-test.sh <KERNEL_ROOT> <workdir> [scenario...]

# ukigen-stub under OVMF into a real root: embedded cmdline, ucode, loader options,
# bare stub, Secure Boot (signed UKI boots, unsigned refused).
# env: QEMU QEMU_LD OVMF_CODE OVMF_VARS UCODE; Secure Boot: OVMF_SECBOOT_CODE VIRT_FW_VARS SBSIGN_TOOL
tests/qemu/stub-test.sh <KERNEL_ROOT> <workdir> [scenario...]
```

The test scripts use systemd-boot, systemd-sbsign and cryptsetup as reference tools. ukigen itself doesn't need them. `ref/` holds upstream sources for comparison and is not committed.

Layout: `crates/pe` (PE reader/appender), `crates/core` (ukify), `crates/initrd` (booster generator), `crates/luks` (LUKS + device-mapper), `crates/ctap` (FIDO2), `bins/ukigen`, `bins/ukigen-init`, `stub/`, `packaging/`, `tests/`.

</details>

## License

LGPL-2.1-or-later (see `LICENSE`). Parts are ported from [booster](https://github.com/anatol/booster) (MIT, `LICENSES/booster-MIT.txt`) and from systemd's ukify and systemd-measure (LGPL-2.1-or-later).
