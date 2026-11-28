//! Initramfs generation flow, a port of booster's generateInitRamfs.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::config::{UserConfig, parse_comma_list, parse_duration};
use crate::extras;
use crate::image::{FIRMWARE_DIR, Image, dir};
use crate::initcfg::{InitConfig, InitNetwork};
use crate::kmod::{self, HostInfo, Kmod};
use crate::log::{debug, warning};
use crate::{Error, cpio, strerror};

pub const DEFAULT_MODULES: &[&str] = &[
    "kernel/fs/",
    "kernel/arch/x86/crypto/",
    "kernel/crypto/",
    "kernel/drivers/input/serio/",
    "kernel/drivers/input/keyboard/",
    "kernel/drivers/md/",
    "kernel/drivers/char/tpm/",
    "kernel/drivers/usb/host/",
    "kernel/drivers/hid/",
    "kernel/drivers/ata/",
    "kernel/drivers/scsi/",
    "hid_generic",
    "usbhid",
    "sd_mod",
    "ahci",
    "sdhci",
    "sdhci_acpi",
    "sdhci_pci",
    "mmc_block",
    "nvme",
    "usb_storage",
    "uas",
    "efivarfs",
    "virtio_pci",
    "virtio_blk",
    "virtio_scsi",
    "virtio_crypto",
    "mptspi",
    "vmd",
];

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum NetType {
    Off,
    Dhcp,
    Static,
}

/// Command-line overrides (booster `build` flags).
#[derive(Debug, Clone, Default)]
pub struct BuildFlags {
    pub force: bool,
    pub init_binary: String,
    pub compression: String,
    pub kernel_version: String,
    pub modules_dir: String,
    pub config_file: String,
    pub universal: bool,
    pub strip: bool,
    pub crypttab: String,
    pub output: String,
}

#[derive(Debug, Clone)]
pub struct GenConfig {
    pub net_type: NetType,
    pub net_ip: String,
    pub net_gateway: String,
    pub net_dns: String,
    pub net_interfaces: Vec<[u8; 6]>,
    pub ssh_host_key: String,
    pub ssh_authorized_keys: String,
    pub ssh_listen: String,
    pub universal: bool,
    pub modules: Vec<String>,
    pub modules_force_load: Vec<String>,
    pub append_all_modaliases: bool,
    pub compression: String,
    pub timeout_secs: i64,
    pub extra_files: Vec<String>,
    pub output: String,
    pub force: bool,
    pub init_binary: String,
    pub kernel_version: String,
    pub modules_dir: PathBuf,
    pub strip: bool,
    pub enable_lvm: bool,
    pub enable_mdraid: bool,
    pub mdraid_config_path: String,
    pub enable_zfs: bool,
    pub zfs_import_params: String,
    pub zfs_cache_path: String,
    pub enable_plymouth: bool,
    pub enable_virtual_console: bool,
    pub vconsole_path: String,
    pub locale_path: String,
    pub crypttab_file: String,
    pub enable_fido2: bool,
    pub serialize_tokens: bool,
    pub token_timeout: i64,
    pub pin_delay: i64,
    pub clevis_timeout: i64,
    pub tpm2_timeout: i64,
    pub fido2_timeout: i64,
    pub password_echo: String,
    pub prompt_after_force_load: bool,
    pub password_prompt: String,
    pub password_caps_warning: bool,
    pub password_layout: bool,
    pub password_lockout: u32,
    pub password_lockout_time: i64,
    /// Patterns for the module firmware to add; empty adds all of it.
    pub firmware: Vec<String>,
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut m = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return None;
        }
        m[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(m)
}

fn iface_mac(name: &str) -> Option<[u8; 6]> {
    let s = std::fs::read_to_string(format!("/sys/class/net/{name}/address")).ok()?;
    parse_mac(s.trim())
}

pub fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn read_config(flags: &BuildFlags) -> Result<GenConfig, Error> {
    let mut u = UserConfig::default();
    if !flags.config_file.is_empty() {
        let data = std::fs::read_to_string(&flags.config_file)
            .map_err(|e| Error::msg(format!("open {}: {}", flags.config_file, strerror(&e))))?;
        u = UserConfig::parse(&data)?;
        if let Some(n) = &u.network {
            if n.dhcp && (!n.ip.is_empty() || !n.gateway.is_empty()) {
                return Err(Error::msg(
                    "config: option network.(ip|gateway) cannot be used together with network.dhcp",
                ));
            }
            if !n.ssh_host_key.is_empty() || !n.ssh_authorized_keys.is_empty() {
                if n.ssh_host_key.is_empty() || n.ssh_authorized_keys.is_empty() {
                    return Err(Error::msg(
                        "config: network.ssh_host_key and network.ssh_authorized_keys must both be set",
                    ));
                }
                if !n.dhcp && n.ip.is_empty() {
                    return Err(Error::msg(
                        "config: network.ssh_* requires network.dhcp or network.ip",
                    ));
                }
            }
        }
    }
    let mut c = GenConfig {
        net_type: NetType::Off,
        net_ip: String::new(),
        net_gateway: String::new(),
        net_dns: String::new(),
        net_interfaces: Vec::new(),
        ssh_host_key: String::new(),
        ssh_authorized_keys: String::new(),
        ssh_listen: String::new(),
        universal: u.universal || flags.universal,
        modules: parse_comma_list(&u.modules),
        modules_force_load: parse_comma_list(&u.modules_force_load),
        append_all_modaliases: u.append_all_modaliases,
        compression: u.compression.clone(),
        timeout_secs: 0,
        extra_files: parse_comma_list(&u.extra_files),
        output: flags.output.clone(),
        force: flags.force,
        init_binary: flags.init_binary.clone(),
        kernel_version: String::new(),
        modules_dir: PathBuf::new(),
        strip: u.strip_binaries || flags.strip,
        enable_lvm: u.enable_lvm,
        enable_mdraid: u.enable_mdraid,
        mdraid_config_path: u.mdraid_config_path.clone(),
        enable_zfs: u.enable_zfs,
        zfs_import_params: u.zfs_import_params.clone(),
        zfs_cache_path: u.zfs_cache_path.clone(),
        enable_plymouth: u.enable_plymouth,
        enable_virtual_console: u.enable_virtual_console,
        vconsole_path: String::new(),
        locale_path: String::new(),
        crypttab_file: if flags.crypttab.is_empty() {
            u.crypttab_path.clone()
        } else {
            flags.crypttab.clone()
        },
        enable_fido2: u.enable_fido2,
        serialize_tokens: false,
        token_timeout: 0,
        pin_delay: 0,
        clevis_timeout: 0,
        tpm2_timeout: 0,
        fido2_timeout: 0,
        password_echo: u.password_echo.clone(),
        prompt_after_force_load: u.prompt_after_force_load,
        password_prompt: u.password_prompt.clone(),
        password_caps_warning: u.password_caps_warning,
        password_layout: u.password_layout,
        password_lockout: 0,
        password_lockout_time: 0,
        firmware: parse_comma_list(&u.firmware),
    };
    validate_password_echo(&c.password_echo)?;
    if !u.password_lockout.is_empty() {
        c.password_lockout = u.password_lockout.trim().parse().map_err(|_| {
            Error::msg(format!(
                "config: password_lockout must be a number of attempts, got {:?}",
                u.password_lockout
            ))
        })?;
    }
    if c.password_lockout > 0 {
        let t = if u.password_lockout_time.is_empty() { "30s" } else { &u.password_lockout_time };
        let d = parse_duration(t).map_err(|e| {
            Error::msg(format!("config: unable to parse password_lockout_time value {t:?}: {e}"))
        })?;
        if d < 1_000_000_000 {
            return Err(Error::msg(format!(
                "config: password_lockout_time must be at least 1s, got {t:?}"
            )));
        }
        c.password_lockout_time = (d / 1_000_000_000) as i64;
    }
    for p in &c.firmware {
        if crate::glob::matches(p, "").is_err() {
            return Err(Error::msg(format!("config: invalid firmware pattern {p:?}")));
        }
    }
    if let Some(n) = &u.network {
        if n.dhcp {
            c.net_type = NetType::Dhcp;
        } else {
            c.net_type = NetType::Static;
            c.net_ip = n.ip.clone();
            c.net_gateway = n.gateway.clone();
            c.net_dns = parse_comma_list(&n.dns_servers).join(",");
        }
        for iface in parse_comma_list(&n.interfaces) {
            if let Some(m) = parse_mac(&iface) {
                c.net_interfaces.push(m);
                continue;
            }
            let m = iface_mac(&iface)
                .ok_or_else(|| Error::msg(format!("invalid network interface: {iface}")))?;
            c.net_interfaces.push(m);
        }
        if !n.ssh_authorized_keys.is_empty() {
            if let Ok(md) = std::fs::metadata(&n.ssh_host_key) {
                let perm = md.permissions().mode() & 0o777;
                if perm & 0o077 != 0 {
                    warning(&format!(
                        "network.ssh_host_key: {} is accessible by group/other (mode {perm:#o}) — this SSH host private key gets embedded in the initramfs; tighten it to 0600",
                        n.ssh_host_key
                    ));
                }
            }
            c.ssh_host_key = std::fs::read_to_string(&n.ssh_host_key).map_err(|e| {
                Error::msg(format!(
                    "network.ssh_host_key: open {}: {}",
                    n.ssh_host_key,
                    strerror(&e)
                ))
            })?;
            let ak = std::fs::read_to_string(&n.ssh_authorized_keys).map_err(|e| {
                Error::msg(format!(
                    "network.ssh_authorized_keys: open {}: {}",
                    n.ssh_authorized_keys,
                    strerror(&e)
                ))
            })?;
            validate_authorized_keys(&ak)
                .map_err(|e| Error::msg(format!("network.ssh_authorized_keys: {} {e}", n.ssh_authorized_keys)))?;
            c.ssh_authorized_keys = ak;
            c.ssh_listen = n.ssh_listen.clone();
        }
    }
    if !u.mount_timeout.is_empty() {
        let d = parse_duration(&u.mount_timeout)
            .map_err(|e| Error::msg(format!("Unable to parse mount timeout value: {e}")))?;
        c.timeout_secs = (d / 1_000_000_000) as i64;
    }
    if !flags.compression.is_empty() {
        c.compression = flags.compression.clone();
    }
    if c.compression.is_empty() {
        c.compression = "zstd".into();
    }
    c.kernel_version = if flags.kernel_version.is_empty() {
        kernel_release()
    } else {
        flags.kernel_version.clone()
    };
    c.modules_dir = if flags.modules_dir.is_empty() {
        PathBuf::from(format!("/usr/lib/modules/{}", c.kernel_version))
    } else {
        PathBuf::from(&flags.modules_dir)
    };
    if c.enable_virtual_console {
        c.vconsole_path = "/etc/vconsole.conf".into();
        c.locale_path = "/etc/locale.conf".into();
    }
    if let Some(st) = &u.serialize_tokens {
        c.serialize_tokens = st.enabled;
    }
    let st = u.serialize_tokens.clone().unwrap_or_default();
    for (name, val, dst) in [
        ("token_timeout", &u.token_timeout, &mut c.token_timeout),
        ("pin_delay", &u.pin_delay, &mut c.pin_delay),
        (
            "serialize_tokens.clevis_timeout",
            &st.clevis_timeout,
            &mut c.clevis_timeout,
        ),
        (
            "serialize_tokens.tpm2_timeout",
            &st.tpm2_timeout,
            &mut c.tpm2_timeout,
        ),
        (
            "serialize_tokens.fido2_timeout",
            &st.fido2_timeout,
            &mut c.fido2_timeout,
        ),
    ] {
        if val.is_empty() {
            continue;
        }
        let d = parse_duration(val).map_err(|e| {
            Error::msg(format!("config: unable to parse {name} value {val:?}: {e}"))
        })?;
        if d <= 0 {
            return Err(Error::msg(format!(
                "config: {name} must be positive, got {val:?}"
            )));
        }
        if d < 1_000_000_000 {
            return Err(Error::msg(format!(
                "config: {name} must be at least 1s, got {val:?}"
            )));
        }
        *dst = (d / 1_000_000_000) as i64;
    }
    Ok(c)
}

/// password_echo: an ordered, comma-separated list of unique prompt echo modes.
fn validate_password_echo(val: &str) -> Result<(), Error> {
    if val.is_empty() {
        return Ok(());
    }
    let mut seen = Vec::new();
    for mode in val.split(',').map(str::trim) {
        if !matches!(mode, "asterisks" | "silent" | "plaintext") {
            return Err(Error::msg(format!(
                "config: invalid password_echo mode {mode:?}, expected a comma-separated list of: asterisks, silent, plaintext"
            )));
        }
        if seen.contains(&mode) {
            return Err(Error::msg(format!(
                "config: password_echo lists mode {mode:?} twice"
            )));
        }
        seen.push(mode);
    }
    Ok(())
}

const SSH_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ssh-dss",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

fn b64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Every non-comment line must be a well-formed public key (like gossh.ParseAuthorizedKey,
/// which booster uses): a known type, then base64 whose embedded type string matches.
pub fn validate_authorized_keys(text: &str) -> Result<(), String> {
    let mut n = 0;
    for (lineno, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = l.split_whitespace().collect();
        let Some(ti) = fields.iter().position(|f| SSH_KEY_TYPES.contains(f)) else {
            return Err(format!("line {}: no parseable SSH public key found", lineno + 1));
        };
        let blob = fields.get(ti + 1).and_then(|b| b64(b)).ok_or_else(|| format!("line {}: invalid key data", lineno + 1))?;
        let len = blob.get(..4).map(|b| u32::from_be_bytes(b.try_into().unwrap()) as usize).unwrap_or(usize::MAX);
        if blob.get(4..4usize.saturating_add(len)) != Some(fields[ti].as_bytes()) {
            return Err(format!("line {}: key data does not match key type {}", lineno + 1, fields[ti]));
        }
        n += 1;
    }
    if n == 0 {
        return Err("contains no SSH public keys".into());
    }
    Ok(())
}

fn find_fw_file(fw: &str) -> Result<Option<String>, Error> {
    for ext in ["", ".xz", ".zst"] {
        let p = format!("{FIRMWARE_DIR}{fw}{ext}");
        match std::fs::metadata(&p) {
            Ok(_) => return Ok(Some(p)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(Error::msg(format!("stat {p}: {}", strerror(&e)))),
        }
    }
    Ok(None)
}

fn append_firmware<W: Write>(
    img: &mut Image<W>,
    module: &str,
    fws: &[String],
    filter: &[String],
) -> Result<(), Error> {
    for fw in fws {
        if !filter.is_empty() && !filter.iter().any(|p| crate::glob::matches(p, fw) == Ok(true)) {
            debug(&format!("module {module}: firmware {fw} left out (firmware filter)"));
            continue;
        }
        match find_fw_file(fw)? {
            None => debug(&format!(
                "module {module} depends on firmware {fw} but the firmware file does not exist"
            )),
            Some(p) => img.append_file(&p)?,
        }
    }
    Ok(())
}

fn add_modules_to_image<W: Write>(
    k: &Kmod,
    img: &mut Image<W>,
    fw_filter: &[String],
) -> Result<(), Error> {
    let builtin_fw = k.builtin_firmware()?;
    let mut builtin: Vec<&String> = k
        .required
        .iter()
        .filter(|m| k.builtin.contains(*m))
        .collect();
    let mut loadable: Vec<&String> = k
        .required
        .iter()
        .filter(|m| !k.builtin.contains(*m))
        .collect();
    builtin.sort();
    loadable.sort();
    for m in &builtin {
        if let Some(f) = builtin_fw.get(*m) {
            append_firmware(img, m, f, fw_filter)?;
        }
    }

    // Decompress loadable modules in parallel; write in sorted order.
    let n = loadable.len();
    type Slot = std::sync::Mutex<Option<Result<(Vec<u8>, Vec<String>), Error>>>;
    let results: Vec<Slot> =
        (0..n).map(|_| std::sync::Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map(|x| x.get())
        .unwrap_or(4)
        .min(n.max(1));
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= n {
                        break;
                    }
                    let r = k.read_module(loadable[i]);
                    *results[i].lock().unwrap() = Some(r);
                }
            });
        }
    });
    for (i, m) in loadable.iter().enumerate() {
        let (content, fws) = results[i].lock().unwrap().take().unwrap()?;
        img.append_content(&format!("/usr/lib/modules/{m}.ko"), 0o644, &content)?;
        append_firmware(img, m, &fws, fw_filter)?;
    }
    for m in &k.host_modules {
        if !k.required.contains(m) {
            debug(&format!(
                "module '{m}' currently used at the host but was not added to the image"
            ));
        }
    }
    Ok(())
}

fn append_compat_symlinks<W: Write>(img: &mut Image<W>) -> Result<(), Error> {
    for (src, target) in [
        ("/lib", "usr/lib"),
        ("/usr/local/lib", "../lib"),
        ("/usr/sbin", "bin"),
        ("/bin", "usr/bin"),
        ("/sbin", "usr/bin"),
        ("/usr/local/bin", "../bin"),
        ("/usr/local/sbin", "../bin"),
        ("/var/run", "../run"),
        ("/usr/lib64", "lib"),
        ("/lib64", "usr/lib"),
    ] {
        img.append_dir_entry(&crate::image::join(&dir(src), target))?;
        img.append_entry(src, cpio::TYPE_SYMLINK | 0o777, target.as_bytes())?;
    }
    Ok(())
}

fn read_file_err(p: &str) -> Result<Vec<u8>, Error> {
    std::fs::read(p).map_err(|e| Error::msg(format!("open {p}: {}", strerror(&e))))
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// ukigen-init carries `ukigen-init-feature:<name>;` markers for its optional features.
/// Warn (never fail: the passphrase still works) when booster.yaml asks for something the
/// selected init was built without. Other inits (booster's) have no marker and are skipped.
fn check_init_features(init: &[u8], conf: &GenConfig) {
    if !contains(init, b"ukigen-init-features;") {
        return;
    }
    let has = |f: &str| contains(init, format!("ukigen-init-feature:{f};").as_bytes());
    let mut want: Vec<(&str, &str)> = Vec::new();
    if conf.net_type != NetType::Off {
        want.push(("network", "network"));
    }
    if !conf.ssh_authorized_keys.is_empty() {
        want.push(("ssh", "network.ssh_*"));
    }
    if conf.enable_plymouth {
        want.push(("plymouth", "enable_plymouth"));
    }
    if conf.enable_zfs {
        want.push(("zfs", "enable_zfs"));
    }
    if conf.enable_virtual_console {
        want.push(("vconsole", "enable_virtual_console"));
    }
    if conf.enable_fido2 {
        want.push(("fido2", "enable_fido2 / crypttab fido2-device"));
    }
    for (feature, option) in want {
        if !has(feature) {
            let what = if feature == "zfs" { "the image will not boot a ZFS root" } else { "it will be ignored at boot" };
            warning(&format!(
                "{option}: {} was built without the `{feature}` feature; {what} (rebuild ukigen with --features {feature})",
                conf.init_binary
            ));
        }
    }
}

/// Build the image into `w`. Returns the writer (after compression is finished).
pub fn generate<W: Write>(conf: &mut GenConfig, w: W) -> Result<W, Error> {
    let mut img = Image::new(w, &conf.compression, conf.strip)?;
    append_compat_symlinks(&mut img)?;

    let init = std::fs::read(&conf.init_binary).map_err(|e| {
        Error::msg(format!(
            "{}: open {}: {}",
            conf.init_binary,
            conf.init_binary,
            strerror(&e)
        ))
    })?;
    img.append_content("/init", 0o755, &init)?;

    let explicit = !conf.crypttab_file.is_empty();
    let crypttab = if explicit {
        conf.crypttab_file.clone()
    } else {
        "/etc/crypttab".into()
    };
    match extras::append_crypttab(&mut img, &crypttab) {
        Ok(true) => conf.enable_fido2 = true,
        Ok(false) => {}
        Err(e) if explicit => return Err(Error::msg(format!("open {crypttab}: {}", strerror(&e)))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => warning(&format!(
            "crypttab: {crypttab} exists but is unreadable (open {crypttab}: {}) — image will lack /etc/crypttab-derived LUKS unlock specs; re-run with sufficient privileges to include them",
            strerror(&e)
        )),
        Err(e) => return Err(Error::msg(e.to_string())),
    }
    if conf.extra_files.iter().any(|f| {
        Path::new(f)
            .file_name()
            .is_some_and(|n| n == "fido2-assert")
    }) {
        warning(
            "extra_files: fido2-assert is deprecated — use enable_fido2: true in /etc/booster.yaml instead",
        );
        conf.enable_fido2 = true;
    }
    check_init_features(&init, conf);
    if conf.enable_fido2 {
        // booster's init needs its libfido2 plugin; ukigen-init speaks CTAP2 itself
        let plugin = crate::image::join(&dir(&conf.init_binary), "fido2plugin.so");
        match std::fs::read(&plugin) {
            Ok(content) => img
                .append_content("/usr/lib/booster/fido2plugin.so", 0o755, &content)
                .map_err(|e| Error::msg(format!("fido2 plugin: {e}")))?,
            Err(_) if !conf.init_binary.ends_with("/booster/init") => debug(&format!("{plugin} not found; not needed by this init")),
            Err(e) => return Err(Error::msg(format!("fido2 plugin {plugin}: open {plugin}: {}", strerror(&e)))),
        }
    }
    img.append_extra_files(&conf.extra_files)?;

    // booster reads host modules even in universal mode (filtering is skipped later)
    let host = HostInfo {
        host_modules: kmod::read_host_modules(&conf.kernel_version)?,
        modprobe_options: kmod::read_modprobe_options()?,
    };
    let mut k = Kmod::new(
        conf.universal,
        &conf.kernel_version,
        &conf.modules_dir,
        host,
    )?;
    k.activate_modules(true, false, DEFAULT_MODULES)?;
    k.activate_modules(false, true, &conf.modules)?;
    k.activate_modules(false, true, &conf.modules_force_load)?;
    k.add_extra_dep("encrypted_keys", &["cbc"]);

    if conf.net_type != NetType::Off {
        k.activate_modules(true, false, &["kernel/drivers/net/ethernet/"])?;
    }
    if conf.enable_lvm {
        k.activate_modules(
            false,
            false,
            &[
                "dm_mod",
                "dm_snapshot",
                "dm_mirror",
                "dm_cache",
                "dm_cache_smq",
                "dm_thin_pool",
            ],
        )?;
        conf.modules_force_load.push("dm_mod".into());
        img.append_extra_files(&["lvm"])?;
    }
    if conf.enable_mdraid {
        k.activate_modules(true, true, &["kernel/drivers/md/"])?;
        conf.modules_force_load.push("md_mod".into());
        img.append_extra_files(&["mdadm"])?;
        let p = if conf.mdraid_config_path.is_empty() {
            "/etc/mdadm.conf".to_string()
        } else {
            conf.mdraid_config_path.clone()
        };
        let content = read_file_err(&p)?;
        img.append_content("/etc/mdadm.conf", 0o644, &content)?;
    }
    if conf.enable_plymouth {
        let drm = ["simpledrm", "drm", "drm_kms_helper"];
        k.activate_modules(true, false, &drm)?;
        for m in drm {
            if k.required.contains(m) {
                conf.modules_force_load.push(m.into());
            }
        }
        if !conf.universal {
            let gpu = extras::detect_host_gpu_modules();
            let missing: Vec<&String> = gpu
                .iter()
                .filter(|m| !conf.modules_force_load.contains(m))
                .collect();
            if !missing.is_empty() {
                warning(&format!(
                    "plymouth: GPU driver(s) [{}] detected but not in modules_force_load — disabling Plymouth to prevent boot hang. Add to modules_force_load in booster.yaml to enable Plymouth.",
                    missing
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(" ")
                ));
                conf.enable_plymouth = false;
            }
        }
    }
    if conf.enable_zfs {
        k.activate_modules(false, true, &["zfs"])?;
        conf.modules_force_load.push("zfs".into());
        img.append_extra_files(&["zpool", "zfs"])?;
        let p = if conf.zfs_cache_path.is_empty() {
            "/etc/zfs/zpool.cache".to_string()
        } else {
            conf.zfs_cache_path.clone()
        };
        let content = read_file_err(&p)?;
        img.append_content("/etc/zfs/zpool.cache", 0o644, &content)?;
        match img.append_file("/etc/default/zfs") {
            Err(e) if e.0.contains("no such file or directory") => {
                debug(&format!("Adding /etc/default/zfs to the image: {e}"))
            }
            other => other?,
        }
    }
    if conf.enable_fido2 {
        k.activate_modules(false, false, &["usbhid", "hid_generic"])?;
    }

    k.resolve_dependencies()?;
    add_modules_to_image(&k, &mut img, &conf.firmware)?;

    let aliases = if conf.append_all_modaliases {
        k.aliases.clone()
    } else {
        let dev = if conf.universal {
            Default::default()
        } else {
            kmod::read_device_aliases()?
        };
        k.filter_aliases_for_required(&dev)?
    };
    let mut aliases = aliases;
    aliases.sort_by(|a, b| a.pattern.cmp(&b.pattern).then(a.module.cmp(&b.module)));
    let mut buf = String::new();
    for a in &aliases {
        buf.push_str(&a.pattern);
        buf.push(' ');
        buf.push_str(&a.module);
        buf.push('\n');
    }
    img.append_content("/usr/lib/modules/booster.alias", 0o644, buf.as_bytes())?;
    k.filter_modprobe_for_required();

    let vconsole = if conf.enable_virtual_console {
        Some(extras::enable_virtual_console(
            &mut img,
            &conf.vconsole_path,
            &conf.locale_path,
        )?)
    } else {
        None
    };

    // the console falls back to the kernel's built-in keymap (us) without a vconsole KEYMAP
    let password_layout = if conf.password_layout {
        vconsole
            .as_ref()
            .map(|v| v.keymap.clone())
            .filter(|k| !k.is_empty())
            .unwrap_or_else(|| "us".into())
    } else {
        String::new()
    };
    let mut ic = InitConfig {
        mount_timeout: conf.timeout_secs,
        kernel: conf.kernel_version.clone(),
        module_dependencies: k
            .dependencies
            .iter()
            .map(|(a, b)| (a.clone(), b.clone()))
            .collect(),
        module_post_dependencies: k
            .post_dependencies
            .iter()
            .map(|(a, b)| (a.clone(), b.clone()))
            .collect(),
        modules_force_load: k.select_non_builtin(&conf.modules_force_load),
        modprobe_options: k
            .modprobe_options
            .iter()
            .map(|(a, b)| (a.clone(), b.clone()))
            .collect::<BTreeMap<_, _>>(),
        builtin_modules: k.builtin.iter().cloned().collect(),
        virtual_console: vconsole,
        enable_lvm: conf.enable_lvm,
        enable_mdraid: conf.enable_mdraid,
        enable_zfs: conf.enable_zfs,
        zfs_import_params: conf.zfs_import_params.clone(),
        enable_plymouth: conf.enable_plymouth,
        serialize_tokens: conf.serialize_tokens,
        token_timeout: conf.token_timeout,
        pin_delay: conf.pin_delay,
        clevis_timeout: conf.clevis_timeout,
        tpm2_timeout: conf.tpm2_timeout,
        fido2_timeout: conf.fido2_timeout,
        password_echo: conf.password_echo.clone(),
        prompt_after_force_load: conf.prompt_after_force_load,
        password_prompt: conf.password_prompt.clone(),
        password_caps_warning: conf.password_caps_warning,
        password_layout,
        password_lockout: conf.password_lockout,
        password_lockout_time: conf.password_lockout_time,
        network: None,
    };
    match conf.net_type {
        NetType::Dhcp => {
            ic.network = Some(InitNetwork {
                dhcp: true,
                ..Default::default()
            })
        }
        NetType::Static => {
            ic.network = Some(InitNetwork {
                ip: conf.net_ip.clone(),
                gateway: conf.net_gateway.clone(),
                dns_servers: conf.net_dns.clone(),
                ..Default::default()
            })
        }
        NetType::Off => {}
    }
    if !conf.net_interfaces.is_empty()
        && let Some(n) = ic.network.as_mut()
    {
        n.interfaces = conf.net_interfaces.clone();
    }
    if !conf.ssh_host_key.is_empty()
        && let Some(n) = ic.network.as_mut()
    {
        n.ssh_host_key = conf.ssh_host_key.clone();
        n.ssh_authorized_keys = conf.ssh_authorized_keys.clone();
        n.ssh_listen = conf.ssh_listen.clone();
    }
    img.append_content("/etc/booster.init.yaml", 0o644, ic.to_yaml().as_bytes())?;

    if conf.enable_plymouth {
        extras::add_plymouth_support(&mut img)?;
    }
    img.append_content("/etc/initrd-release", 0o644, &[])?;
    img.finish()
}

/// booster's generateInitRamfs: refuse to overwrite without --force, write atomically.
pub fn generate_to_file(conf: &mut GenConfig) -> Result<(), Error> {
    let out_s = conf.output.clone();
    let out = Path::new(&out_s);
    if std::fs::symlink_metadata(out).is_ok() && !conf.force {
        return Err(Error::msg(format!(
            "File {} exists, please specify --force if you want to overwrite it",
            conf.output
        )));
    }
    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let name = out
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = parent.join(format!(".{name}{}", std::process::id()));
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| Error::msg(format!("open {}: {}", tmp.display(), strerror(&e))))?;
    // 0600 like mkinitcpio/dracut: images can carry LUKS keyfiles and SSH host keys
    // (booster itself writes 0644).
    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    let res = (|| {
        let w = std::io::BufWriter::with_capacity(1 << 20, f);
        let w = generate(conf, w)?;
        let f = w.into_inner().map_err(|e| Error::msg(e.to_string()))?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, out)?;
        if let Ok(d) = std::fs::File::open(&parent) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::validate_authorized_keys;

    #[test]
    fn authorized_keys() {
        let good = "# me\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGXk3j3sK1nM5n5wQ8a5Gkq3l3tq2m6l0u4WzQ1x2Y3z me@host\n";
        assert!(validate_authorized_keys(good).is_ok());
        assert!(validate_authorized_keys("from=\"10.0.0.1\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGXk3j3sK1nM5n5wQ8a5Gkq3l3tq2m6l0u4WzQ1x2Y3z\n").is_ok());
        assert!(validate_authorized_keys("ssh-ed25519 notbase64!!\n").is_err());
        assert!(validate_authorized_keys("ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIGXk\n").is_err()); // type mismatch
        assert!(validate_authorized_keys("# nothing\n").is_err());
    }
}
