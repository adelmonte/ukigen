//! ukigen-init: PID 1 for booster-format initramfs images.

mod ata;
mod blkinfo;
mod block;
#[cfg(feature = "clevis")]
mod clevis;
mod cmdline;
mod config;
mod console;
mod crypttab;
mod devref;
#[cfg(feature = "fido2")]
mod fido2;
#[path = "../../../crates/initrd/src/glob.rs"]
mod glob;
mod hwpath;
mod log;
mod luks;
mod mapping;
mod modules;
#[cfg(feature = "network")]
mod network;
pub mod plymouth;
#[cfg(feature = "ssh")]
mod ssh;
mod state;
mod sync;
mod sys;
mod tokens;
// shared by tpm2 and clevis; each uses a different subset
#[cfg(any(feature = "tpm2", feature = "clevis"))]
#[cfg_attr(not(all(feature = "tpm2", feature = "clevis")), allow(dead_code))]
mod tpm;
mod uevent;
mod util;
#[cfg(feature = "vconsole")]
mod vconsole;
#[cfg(feature = "zfs")]
mod zfs;

use std::io::{Seek, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::Duration;

use log::{debug, info, severe, warning};

/// Compiled-in optional features, one marker string each. The generator looks for
/// `ukigen-init-feature:<name>;` in the init binary to warn when booster.yaml asks for
/// something this init can't do. `ukigen-init-features;` marks a feature-aware init.
#[used]
static FEATURES_MARKER: [u8; 21] = *b"ukigen-init-features;";
#[cfg(feature = "tpm2")]
#[used]
static FEATURE_TPM2: [u8; 25] = *b"ukigen-init-feature:tpm2;";
#[cfg(feature = "fido2")]
#[used]
static FEATURE_FIDO2: [u8; 26] = *b"ukigen-init-feature:fido2;";
#[cfg(feature = "clevis")]
#[used]
static FEATURE_CLEVIS: [u8; 27] = *b"ukigen-init-feature:clevis;";
#[cfg(feature = "network")]
#[used]
static FEATURE_NETWORK: [u8; 28] = *b"ukigen-init-feature:network;";
#[cfg(feature = "ssh")]
#[used]
static FEATURE_SSH: [u8; 24] = *b"ukigen-init-feature:ssh;";
#[cfg(feature = "plymouth")]
#[used]
static FEATURE_PLYMOUTH: [u8; 29] = *b"ukigen-init-feature:plymouth;";
#[cfg(feature = "zfs")]
#[used]
static FEATURE_ZFS: [u8; 24] = *b"ukigen-init-feature:zfs;";
#[cfg(feature = "vconsole")]
#[used]
static FEATURE_VCONSOLE: [u8; 29] = *b"ukigen-init-feature:vconsole;";
#[cfg(feature = "systemd-handoff")]
#[used]
static FEATURE_SYSTEMD_HANDOFF: [u8; 36] = *b"ukigen-init-feature:systemd-handoff;";

/// Log once that the image asks for something this build doesn't include.
fn not_built(what: &str, feature: &str) {
    warning!("{what} is configured but this ukigen-init was built without the `{feature}` feature; ignoring it");
}
use state::{st, NEW_ROOT};

const DEFAULT_INIT: &str = "/sbin/init";

fn active_efi_esp() -> Result<devref::Uuid, String> {
    let p = "/sys/firmware/efi/efivars/LoaderDevicePartUUID-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";
    let d = std::fs::read(p).map_err(|e| format!("{p}: {e}"))?;
    if d.len() < 4 {
        return Err("efi variable LoaderDevicePartUUID is truncated".into());
    }
    let s = util::from_utf16le(&d[4..]).to_lowercase();
    devref::Uuid::parse(&s)
}

fn handle_uevent(ev: uevent::UEvent) {
    debug!("udev event {ev:?}");
    if let Some(alias) = ev.env.get("MODALIAS") {
        let a = alias.replace('-', "_");
        sync::go(move || modules::load_modalias(&a));
    } else if ev.get("SUBSYSTEM") == "block" {
        sync::go(move || handle_block_uevent(&ev));
    } else if ev.get("SUBSYSTEM") == "tpmrm" && ev.action == "add" {
        info!("tpm available: {}", ev.get("DEVNAME"));
        #[cfg(any(feature = "tpm2", feature = "clevis"))]
        tpm::mark_ready();
    } else if ev.get("SUBSYSTEM") == "net" && ev.action == "add" {
        #[cfg(feature = "network")]
        {
            let ifname = ev.get("INTERFACE").to_string();
            sync::go(move || network::initialize_interface(&ifname));
        }
    }
}

fn valid_dm_event(ev: &uevent::UEvent) -> bool {
    let c = ev.get("DM_COOKIE");
    if c.is_empty() {
        info!("udev event does not contain DM_COOKIE");
        return false;
    }
    let cookie = if let Some(h) = c.strip_prefix("0x") { u64::from_str_radix(h, 16).ok() } else { c.parse().ok() };
    let Some(cookie) = cookie else {
        info!("unable to parse DM_COOKIE value: {c}");
        return false;
    };
    let flags = cookie >> 16;
    if flags & 0x40 == 0 {
        info!("device mapper event: not a primary source");
        return false;
    }
    if flags & 0x1 != 0 {
        info!("device mapper event: dm rules disabled");
        return false;
    }
    true
}

fn handle_block_uevent(ev: &uevent::UEvent) -> Result<(), String> {
    let name = ev.get("DEVNAME");
    if name.starts_with("dm-") && name[3..].chars().all(|c| c.is_ascii_digit()) {
        if !valid_dm_event(ev) {
            return Ok(());
        }
        return handle_mapper_uevent(ev);
    }
    if ev.action != "add" {
        return Ok(());
    }
    let path = format!("/dev/{name}");
    let is_part = ev.get("DEVTYPE") == "partition";
    if is_part {
        let parts: Vec<&str> = ev.kobj.split('/').collect();
        if parts.len() >= 2 {
            block::wait_for_device_to_process(&format!("/dev/{}", parts[parts.len() - 2]));
        }
    }
    block::add_block_device(&path, !is_part, vec![])
}

pub fn dm_name(major: u32, minor: u32) -> Result<(String, String), String> {
    let base = format!("/sys/dev/block/{major}:{minor}/dm");
    let n = std::fs::read_to_string(format!("{base}/name")).map_err(|e| format!("{base}/name: {e}"))?;
    let u = std::fs::read_to_string(format!("{base}/uuid")).unwrap_or_default();
    Ok((n.trim().to_string(), u.trim().to_string()))
}

pub fn handle_mapper_device(dev_name: &str, major: u32, minor: u32) -> Result<(), String> {
    let (name, uuid) = dm_name(major, minor)?;
    std::fs::create_dir_all("/run/udev/data").map_err(|e| e.to_string())?;
    let db = format!("/run/udev/data/b{major}:{minor}");
    info!("writing udev state to {db}");
    std::fs::write(&db, "E:DM_UDEV_PRIMARY_SOURCE_FLAG=1\n").map_err(|e| e.to_string())?;
    let dev = format!("/dev/{dev_name}");
    let mut links = Vec::new();
    let dm_link = format!("/dev/mapper/{name}");
    let _ = std::fs::create_dir_all("/dev/mapper");
    if let Err(e) = std::os::unix::fs::symlink(&dev, &dm_link)
        && e.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(format!("symlink {dm_link}: {e}"));
        }
    links.push(dm_link);
    if uuid.starts_with("LVM-") {
        let lvm = format!("/dev/{}", name.replace('-', "/"));
        if let Some(p) = Path::new(&lvm).parent() {
            let _ = std::fs::create_dir_all(p);
        }
        if let Err(e) = std::os::unix::fs::symlink(&dev, &lvm)
            && e.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(format!("symlink {lvm}: {e}"));
            }
        links.push(lvm);
    }
    block::add_block_device(&dev, false, links)
}

fn handle_mapper_uevent(ev: &uevent::UEvent) -> Result<(), String> {
    let ma: u32 = ev.get("MAJOR").parse().map_err(|e| format!("udev['MAJOR']: {e}"))?;
    let mi: u32 = ev.get("MINOR").parse().map_err(|e| format!("udev['MINOR']: {e}"))?;
    handle_mapper_device(ev.get("DEVNAME"), ma, mi)
}

fn scan_sys_block() -> Result<(), String> {
    let rd = std::fs::read_dir("/sys/block").map_err(|e| format!("/sys/block: {e}"))?;
    for d in rd.flatten() {
        let name = d.file_name().to_string_lossy().into_owned();
        let path = format!("/dev/{name}");
        let p2 = path.clone();
        sync::go(move || block::add_block_device(&p2, true, vec![]));
        let parts = std::fs::read_dir(d.path()).map_err(|e| e.to_string())?;
        for p in parts.flatten() {
            let pn = p.file_name().to_string_lossy().into_owned();
            if !pn.starts_with(&name) {
                continue;
            }
            let parent = path.clone();
            sync::go(move || {
                block::wait_for_device_to_process(&parent);
                block::add_block_device(&format!("/dev/{pn}"), false, vec![])
            });
        }
    }
    Ok(())
}

fn scan_sys_modaliases() {
    let mut stack = vec![std::path::PathBuf::from("/sys/devices")];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                stack.push(e.path());
            } else if e.file_name() == "modalias"
                && let Ok(a) = std::fs::read_to_string(e.path()) {
                    let a = a.trim().to_string();
                    if !a.is_empty() {
                        sync::go(move || modules::load_modalias(&a));
                    }
                }
        }
    }
}

fn delete_content(path: &Path, root_dev: u64) -> Result<(), String> {
    let s = sys::lstat(path).map_err(|e| format!("lstat {}: {e}", path.display()))?;
    if s.st_dev != root_dev {
        return Ok(());
    }
    if s.st_mode & libc::S_IFMT == libc::S_IFDIR {
        let rd = std::fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))?;
        for e in rd.flatten() {
            delete_content(&e.path(), root_dev)?;
        }
    }
    if path != Path::new("/") {
        let r = if s.st_mode & libc::S_IFMT == libc::S_IFDIR { std::fs::remove_dir(path) } else { std::fs::remove_file(path) };
        r.map_err(|e| format!("remove({}): {e}", path.display()))?;
    }
    Ok(())
}

fn delete_ramfs() -> Result<(), String> {
    if sys::getpid() != 1 {
        return Err("init PID is not 1".into());
    }
    let root_dev = sys::stat(Path::new("/")).map_err(|e| e.to_string())?.st_dev;
    if sys::stat(Path::new(NEW_ROOT)).map_err(|e| e.to_string())?.st_dev == root_dev {
        return Err("new root fs is the same device as initramfs".into());
    }
    for f in ["/init", config::PATH, "/etc/initrd-release"] {
        let s = sys::stat(Path::new(f)).map_err(|e| format!("stat {f}: {e}"))?;
        if s.st_mode & libc::S_IFMT == libc::S_IFDIR {
            return Err(format!("expected that {f} is a file"));
        }
        if s.st_dev != root_dev {
            return Err(format!("file {f} is not at the initramfs"));
        }
    }
    let t = sys::statfs_type("/").map_err(|e| format!("statfs(/): {e}"))?;
    if t != 0x858458f6 && t != 0x01021994 {
        return Err("initramfs is not of ramfs/tmpfs type".into());
    }
    delete_content(Path::new("/"), root_dev)
}

fn move_mounts() -> Result<(), String> {
    for m in ["/run", "/dev", "/proc", "/sys"] {
        let target = format!("{NEW_ROOT}{m}");
        if !Path::new(&target).exists() {
            warning!("{m} does not exist at the newly mounted root filesystem");
            sys::umount(m, libc::MNT_DETACH).map_err(|e| format!("unmount({m}): {e}"))?;
            continue;
        }
        sys::mount(m, &target, "", libc::MS_MOVE, "").map_err(|e| format!("move {m} to new root: {e}"))?;
    }
    Ok(())
}

fn switch_root(start: (u64, u64)) -> Result<(), String> {
    plymouth::newroot(NEW_ROOT);
    move_mounts()?;
    delete_ramfs().map_err(|e| format!("wiping ramfs: {e}"))?;
    std::env::set_current_dir(NEW_ROOT).map_err(|e| format!("chdir: {e}"))?;
    sys::mount(".", "/", "", libc::MS_MOVE, "").map_err(|e| format!("mount dir to root: {e}"))?;
    sys::chroot(".").map_err(|e| format!("chroot: {e}"))?;
    std::env::set_current_dir("/").map_err(|e| format!("chdir: {e}"))?;
    let init = st().cmd().init.clone().unwrap_or_else(|| DEFAULT_INIT.into());
    if !Path::new(&init).exists() {
        return Err(format!("init binary {init} does not exist in the user's chroot"));
    }
    let mut args = vec![init.clone()];
    let real = std::fs::canonicalize(&init).map_err(|e| format!("realpath {init}: {e}"))?;
    let is_systemd = real.to_string_lossy().ends_with("/systemd");
    if !is_systemd {
        plymouth::quit(); // systemd takes the splash over itself
    }
    // systemd as the real init: hand it the initrd timestamp so it knows it was switched
    // into (optional; systemd boots fine without it)
    if is_systemd && cfg!(feature = "systemd-handoff") {
        let fd = sys::memfd("systemd-state").map_err(|e| format!("memfd create: {e}"))?;
        let mut f = std::fs::File::from(fd);
        writeln!(f, "initrd-timestamp={} {}", start.0, start.1).map_err(|e| e.to_string())?;
        f.rewind().map_err(|e| e.to_string())?;
        let raw = f.as_raw_fd();
        std::mem::forget(f); // must survive exec
        args.extend(["--switched-root".into(), "--system".into(), "--deserialize".into(), raw.to_string()]);
    }
    info!("Switching to the new userspace now. Да пабачэння!");
    let e = sys::execv(&init, &args);
    Err(format!("Can't run the rootfs init ({init}): {e}"))
}

#[derive(Debug)]
enum BootError {
    Msg(String),
    RootTimeout,
}

impl From<String> for BootError {
    fn from(s: String) -> Self {
        BootError::Msg(s)
    }
}

fn boost(start: (u64, u64)) -> Result<(), BootError> {
    let text = std::fs::read_to_string(config::PATH).map_err(|e| format!("open {}: {e}", config::PATH))?;
    let cfg = config::Config::parse(&text)?;
    console::set_echo_cycle(&cfg.password_echo);
    console::set_indicators(cfg.password_caps_warning, &cfg.password_layout);
    luks::set_prompt_config(&cfg.password_prompt, cfg.password_lockout, cfg.password_lockout_time);

    block::mount_dir("dev", "/dev", "devtmpfs", libc::MS_NOSUID, "mode=0755")?;
    log::open_kmsg();
    info!("Starting booster initramfs (ukigen-init {})", env!("CARGO_PKG_VERSION"));
    block::mount_dir("sys", "/sys", "sysfs", libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV, "")?;
    block::mount_dir("proc", "/proc", "proc", libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV, "")?;
    block::mount_dir("run", "/run", "tmpfs", libc::MS_NOSUID | libc::MS_NODEV | libc::MS_STRICTATIME, "mode=755")?;
    block::mount_dir("devpts", "/dev/pts", "devpts", libc::MS_NOSUID | libc::MS_NOEXEC, "gid=5,mode=0620")?;

    // SAFETY: no other thread exists yet.
    unsafe { std::env::set_var("PATH", "/usr/bin") };
    let aliases = modules::read_aliases()?;
    state::init(cfg, aliases);
    let s = st();

    if Path::new("/sys/firmware/efi").exists() {
        modules::load(&["efivarfs"]).wait();
        block::mount_dir(
            "efivarfs",
            "/sys/firmware/efi/efivars",
            "efivarfs",
            libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
            "",
        )?;
    }

    let kver = sys::uname_release();
    if kver != s.config.kernel {
        return Err(format!(
            "Linux kernel version mismatch. This initramfs image was built for version '{}' and it is incompatible with the currently running version '{kver}'. Please rebuild booster image for kernel '{kver}'.",
            s.config.kernel
        )
        .into());
    }
    std::fs::create_dir("/run/initramfs").map_err(|e| format!("mkdir /run/initramfs: {e}"))?;

    let raw = std::fs::read_to_string("/proc/cmdline").map_err(|e| format!("/proc/cmdline: {e}"))?;
    let cmd = cmdline::parse(raw.trim())?;
    {
        let mut r = s.root.lock().unwrap();
        r.root = cmd.root.clone();
        r.resume = cmd.resume.clone();
        if r.root.is_none() && !s.config.enablezfs {
            let t = devref::root_autodiscovery_gpt_type().ok_or_else(|| "root= boot option is not specified".to_string())?;
            info!("root= param is not specified. Use GPT partition autodiscovery with guid type {t}");
            r.active_esp = Some(active_efi_esp().map_err(|e| format!("unable to detect active ESP: {e}"))?);
            r.autodiscovery = true;
            r.root = Some(devref::DeviceRef::GptType(devref::Uuid::parse(t)?));
        }
    }
    {
        let mut maps = cmd.luks.clone();
        match std::fs::read_to_string("/etc/crypttab") {
            Ok(t) => match crypttab::parse(&t) {
                Ok(ct) => {
                    for c in ct {
                        match maps.iter_mut().find(|m| m.dref == c.dref) {
                            Some(m) => crypttab::merge(m, &c),
                            None => maps.push(c),
                        }
                    }
                }
                Err(e) => warning!("crypttab: {e}"),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => warning!("crypttab: {e}"),
        }
        *s.luks.lock().unwrap() = maps;
    }
    let extra_force = cmd.extra_force_load.clone();
    let _ = s.cmd.set(cmd);
    if let Some(name) = luks::unreachable_mapper_name() {
        warning!("root=/dev/mapper/{name} but no LUKS unlock spec was found for {name:?} — if this is a LUKS root, image is missing rd.luks.name=, an /etc/crypttab entry with x-initrd.attach, or a DPS-tagged LUKS root partition; if this is LVM/RAID/dm-integrity this warning is benign");
    }
    if log::LEVEL.load(std::sync::atomic::Ordering::Relaxed) >= log::DEBUG
        && let Err(e) = log::disable_kmsg_throttling() {
            info!("{e}");
        }

    // uevent listener before coldplug scans so no device is missed
    let sock = uevent::Socket::open().map_err(|e| format!("unable to connect to Netlink Kobject UEvent socket: {e}"))?;
    std::thread::spawn(move || loop {
        match sock.recv() {
            Ok(Some(ev)) => handle_uevent(ev),
            Ok(None) => {}
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => warning!("udev: {e}"),
            Err(e) => {
                warning!("udev: {e}");
                break;
            }
        }
    });

    let mut force: Vec<String> = s.config.modulesforceload.clone();
    force.extend(extra_force);
    let force_wg = modules::load(&force);
    if s.config.prompt_after_force_load {
        let _ = modules::FORCE_LOADED.set(force_wg.clone());
    }
    if s.config.enableplymouth {
        if cfg!(feature = "plymouth") {
            force_wg.wait(); // DRM drivers are force-loaded for plymouth
            plymouth::init(true);
        } else {
            not_built("plymouth (enable_plymouth)", "plymouth");
        }
    }
    if let Some(_vc) = &s.config.virtualconsole {
        #[cfg(feature = "vconsole")]
        {
            force_wg.wait(); // keyboard/console drivers first
            vconsole::configure(_vc);
        }
        #[cfg(not(feature = "vconsole"))]
        not_built("vconsole (keymap/font)", "vconsole");
    }

    for by in ["id", "partuuid", "path", "uuid"] {
        std::fs::create_dir_all(format!("/dev/disk/by-{by}")).map_err(|e| e.to_string())?;
    }
    std::thread::spawn(scan_sys_modaliases);
    sync::go(scan_sys_block);
    if let Some(_n) = &s.config.network {
        #[cfg(feature = "network")]
        network::scan_existing();
        #[cfg(not(feature = "network"))]
        not_built("network", "network");
        #[cfg(feature = "ssh")]
        ssh::start(_n);
        #[cfg(not(feature = "ssh"))]
        if !_n.ssh_authorized_keys.is_empty() {
            not_built("SSH remote unlock", "ssh");
        }
    }
    if s.config.enablezfs {
        #[cfg(feature = "zfs")]
        zfs::mount_root()?;
        #[cfg(not(feature = "zfs"))]
        return Err("ZFS root (enable_zfs) needs ukigen-init built with the `zfs` feature".to_string().into());
    }

    let timeout = s.config.mounttimeout;
    if timeout != 0 {
        if !s.root_mounted.wait_timeout(Duration::from_secs(timeout)) {
            return Err(BootError::RootTimeout);
        }
    } else {
        s.root_mounted.wait();
    }
    #[cfg(feature = "ssh")]
    ssh::shutdown();
    #[cfg(feature = "network")]
    network::shutdown();
    s.modules.total.wait();
    switch_root(start).map_err(BootError::Msg)
}

fn emergency_shell() {
    if Path::new("/usr/bin/busybox").exists() {
        if let Err(e) = sys::set_echo(true) {
            warning!("Failed to enable local echo: {e}");
        }
        let e = sys::execv("/usr/bin/busybox", &["sh".into(), "-I".into()]);
        severe!("Unable to start an emergency shell: {e}");
    }
}

fn main() {
    let start = (sys::clock_us(libc::CLOCK_REALTIME), sys::clock_us(libc::CLOCK_MONOTONIC));
    if sys::getpid() != 1 {
        eprintln!("ukigen-init: not running as PID 1");
        std::process::exit(1);
    }
    if !Path::new("/etc/initrd-release").exists() {
        panic!("initrd-release cannot be found");
    }
    if let Err(e) = boost(start) {
        let msg = match e {
            BootError::Msg(m) => m,
            BootError::RootTimeout => {
                if state::try_st().is_some() {
                    modules::print_missing();
                }
                "Timeout waiting for root filesystem".to_string()
            }
        };
        severe!("{msg}");
        // always visible on the console, whatever the log settings
        if !log::TO_CONSOLE.load(std::sync::atomic::Ordering::Relaxed) {
            console::print_line(&format!("ukigen-init: {msg}"));
        }
    }
    emergency_shell();
    console::print("Press ENTER to reboot");
    let _ = console::read_line();
    sys::reboot(libc::LINUX_REBOOT_CMD_RESTART);
}
