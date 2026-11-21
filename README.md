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
- `ukigen-init`: its own static 1.4 MB PID 1 (`/usr/lib/ukigen/init`), reading booster's image format. It finds root by UUID, LABEL, PARTUUID, PARTLABEL, PARTNROFF, by-path, by-id or GPT auto-discovery. It unlocks LUKS1/LUKS2 (PBKDF2, Argon2 on every core) from a passphrase or keyfile, honours crypttab and `rd.luks.*`, assembles LVM and mdraid, then runs fsck and resume and switch_roots (including to systemd). Boot-tested in QEMU.
- Hardened against crafted disks: unauthenticated LUKS2 metadata can't swap in `cipher_null`, oversized headers and GPTs are refused, and uevents are only accepted from the kernel.

</details>

<details>
<summary>Compatibility status (booster.yaml, kernel cmdline, LUKS)</summary>

✅ works and is tested · 🚧 not implemented yet

| Feature | Generator (image build) | ukigen-init (boot) |
|---|---|---|
| `modules`, `modules_force_load`, `universal`, `append_all_modaliases`, `strip`, `extra_files`, `compression` | ✅ byte-identical to booster | ✅ |
| `mount_timeout` | ✅ | ✅ |
| `enable_lvm`, `enable_mdraid`, `mdraid_config_path` | ✅ | ✅ (via lvm/mdadm, like booster) |
| `crypttab_path` / `/etc/crypttab` (`x-initrd.attach`) | ✅ | ✅ keyfile, keyfile-offset/size, header=, key-slot=, tries=, nofail, discard... |
| LUKS passphrase / keyfile (LUKS1, LUKS2, PBKDF2, Argon2i/id) | — | ✅ |
| `rd.luks.uuid/name/key/options/header`, `root=`, `resume=`, `rootflags`, `rootfstype`, `ro/rw`, `init=`, `booster.log`, `booster.debug`, `quiet`, module params | — | ✅ |
| root by UUID / LABEL / PARTUUID / PARTLABEL / PARTNROFF / by-path / by-id / GPT auto-discovery | — | ✅ |
| ext4, btrfs (multi-device wait), xfs, f2fs, vfat, iso9660, erofs, swap resume, fsck | — | ✅ |
| `vconsole` (keymap, font) | ✅ | ✅ (unit-tested; not QEMU-tested) |
| `enable_zfs`, `zfs_import_params`, `zfs_cache_path` | ✅ | ✅ via zpool/zfs like booster (not QEMU-tested: no ZFS in the test kernel) |
| `network` (dhcp, static ip, interfaces) | ✅ | ✅ |
| `network.ssh_*` (remote unlock over SSH: public-key auth, passphrase offered to every waiting device) | ✅ | ✅ QEMU-tested with OpenSSH (wrong key refused, wrong passphrase rejected) |
| LUKS token `systemd-tpm2` (PCR policy, PIN incl. systemd 257+ Argon2id PIN, persisted or created SRK) | — | ✅ QEMU + swtpm with real systemd-cryptenroll tokens |
| `systemd-tpm2` signed PCR policies (`tpm2_pubkey`) and pcrlock | — | 🚧 falls back to passphrase (booster lacks these too) |
| LUKS token `systemd-fido2`, `enable_fido2` (PIN, touch, PIN protocols 1 and 2) | ✅ | ✅ pure-Rust CTAP2; QEMU-tested against a software authenticator (no hardware key in CI) |
| LUKS token `clevis` (tang, tpm2, sss; LUKS2 tokens and LUKS1 luksmeta) | — | ✅ QEMU-tested with real `clevis luks bind` and a real tang server |
| `serialize_tokens`, `token_timeout`, `pin_delay`, `rd.luks.options=token-timeout=` | ✅ | ✅ concurrent and serialized modes like booster |
| `enable_plymouth` (splash, password prompts, messages, newroot/quit) | ✅ | ✅ protocol unit-tested against a fake plymouthd; not boot-tested (plymouth not installed on the build host) |
| eukify: PCR measurement/signing (`--measure`, `--pcr-private-key/public-key/certificate`, `--phases`, `--pcr-banks`, `--policyref`, `--sign-initrd-pcrs`, `--policy-digest`, `--pcrsig`/`--join-pcrsig`), `genkey` | ✅ byte-identical to ukify + systemd-measure (RSA); EC P-256 keys supported | — |
| eukify: OpenSSL engines/providers for PCR or Secure Boot keys | 🚧 clear error (use PEM files; SB signing via sbsign still honours `--signing-engine`) | — |

Images are written 0600 (booster uses 0644) because they can contain keyfiles and SSH host keys.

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
