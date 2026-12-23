//! LUKS unlock orchestration: keyfile, keyboard passphrase (with a shared cache), then dm-crypt.
//! Tokens (TPM2 / FIDO2 / clevis) are recognised and logged; their slots stay open to the
//! keyboard so a recovery passphrase always works.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use ukigen_luks::{Device, Error as LErr, Volume};
use zeroize::Zeroizing;

use crate::blkinfo::BlkInfo;
use crate::block::wait_for_device_ref;
use crate::devref::DeviceRef;
use crate::log::{info, warning};
use crate::mapping::LuksMapping;
use crate::state::st;
use crate::util::{resolve_path_in_root, safe_path_component};
use crate::{console, modules, sys};

static PASS_CACHE: Mutex<Vec<Zeroizing<Vec<u8>>>> = Mutex::new(Vec::new());
static KEYBOARD: Mutex<()> = Mutex::new(());

const DEFAULT_PROMPT: &str = "Enter passphrase for {name}:";

/// password_prompt / password_lockout / password_lockout_time from the init config.
#[derive(Debug, Default)]
struct PromptConfig {
    template: String,
    lockout: u32,
    lockout_time: u64,
}

static PROMPT: OnceLock<PromptConfig> = OnceLock::new();

pub fn set_prompt_config(template: &str, lockout: u32, lockout_time: u64) {
    let template = if template.is_empty() { DEFAULT_PROMPT } else { template };
    let _ = PROMPT.set(PromptConfig { template: template.to_string(), lockout, lockout_time });
}

/// Expand {name} and {label} (the LUKS2 label, or the mapping name when there is none).
fn prompt_text(template: &str, name: &str, label: &str) -> String {
    let label = if label.is_empty() { name } else { label };
    template.replace("{name}", name).replace("{label}", label)
}

/// Block the prompt for `secs` with a countdown, then drop anything typed meanwhile.
/// False if another unlock method won while waiting.
fn lockout_wait(secs: u64, cancel: &AtomicBool) -> bool {
    let plymouth = crate::plymouth::enabled();
    for left in (1..=secs).rev() {
        let msg = format!("Too many attempts, try again in {left}s");
        if plymouth {
            console::status(&msg);
        } else {
            console::print(&format!("\r\x1b[K{msg}"));
        }
        for _ in 0..10 {
            if cancel.load(Ordering::Relaxed) {
                console::print("\r\x1b[K");
                return false;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    if plymouth {
        console::status("");
    } else {
        console::print("\r\x1b[K");
    }
    // SAFETY: tcflush on stdin has no memory effects.
    unsafe { libc::tcflush(0, libc::TCIFLUSH) };
    true
}

#[cfg_attr(not(any(feature = "tpm2", feature = "fido2")), allow(dead_code))]
/// Serializes everything that reads from the keyboard (passphrases, PINs).
pub fn keyboard_lock() -> std::sync::MutexGuard<'static, ()> {
    KEYBOARD.lock().unwrap()
}
static COOKIE: AtomicU32 = AtomicU32::new(1);

/// Try `pass` against `slots`; Some(volume) on success.
pub fn try_slots(d: &Device, slots: &[i32], pass: &[u8]) -> Option<Volume> {
    for &s in slots {
        match d.unseal(s, pass) {
            Ok(v) => {
                info!("unlocked {} with keyslot {s}", d.path);
                return Some(v);
            }
            Err(LErr::PassphraseMismatch) => continue,
            Err(e) => warning!("unlocking slot {s}: {e}"),
        }
    }
    None
}

pub fn cache_passphrase(p: Zeroizing<Vec<u8>>) {
    PASS_CACHE.lock().unwrap().push(p);
}

fn try_cached(d: &Device, slots: &[i32]) -> Option<Volume> {
    let cached: Vec<Zeroizing<Vec<u8>>> = PASS_CACHE.lock().unwrap().clone();
    cached.iter().find_map(|p| try_slots(d, slots, p))
}

fn keyboard(d: &Device, slots: &[i32], name: &str, max_tries: u32, cancel: &AtomicBool) -> Option<Volume> {
    if let Some(v) = try_cached(d, slots) {
        return Some(v);
    }
    let _g = KEYBOARD.lock().unwrap();
    // another device may have been unlocked while we waited for the keyboard
    if let Some(v) = try_cached(d, slots) {
        return Some(v);
    }
    if let Some(wg) = modules::FORCE_LOADED.get()
        && !wg.wait_timeout(Duration::from_secs(10)) {
            warning!("force-loaded modules still loading after 10s, showing the prompt anyway");
        }
    let cfg = PROMPT.get();
    let template = cfg.map_or(DEFAULT_PROMPT, |c| c.template.as_str());
    let lockout = cfg.map_or(0, |c| c.lockout);
    let text = prompt_text(template, name, &d.label);
    let mut attempts = 0;
    let mut failures = 0; // since the last lockout
    let mut prefix = "";
    loop {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        if max_tries > 0 && attempts >= max_tries {
            warning!("maximum passphrase attempts ({max_tries}) reached for {name}");
            return None;
        }
        let mut counter = String::new();
        if lockout > 0 && failures > 0 {
            let mut left = lockout - failures;
            if max_tries > 0 {
                left = left.min(max_tries - attempts);
            }
            counter = format!("({left} left) ");
        }
        let prompt = format!("{prefix}{counter}{text}");
        let pass = match console::ask_password_cancellable(&prompt, cancel) {
            Ok(Some(p)) => p,
            Ok(None) => return None, // a token unlocked the device meanwhile
            Err(e) => {
                warning!("reading password: {e}");
                return None;
            }
        };
        attempts += 1;
        // the prompt stays where it is while the passphrase is checked, so nothing jumps
        console::print(&format!("\r\x1b[K{prompt} checking..."));
        let volume = try_slots(d, slots, &pass);
        console::print("\r\x1b[K");
        if let Some(v) = volume {
            PASS_CACHE.lock().unwrap().push(pass);
            return Some(v);
        }
        prefix = "Incorrect passphrase — ";
        failures += 1;
        if lockout > 0 && failures >= lockout && !(max_tries > 0 && attempts >= max_tries) {
            if !lockout_wait(cfg.map_or(30, |c| c.lockout_time), cancel) {
                return None;
            }
            failures = 0;
            prefix = "";
        }
    }
}

/// Mount the filesystem behind `r` read-only at `mp`; returns an unmount guard.
struct Mounted(String);
impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = sys::umount(&self.0, libc::MNT_DETACH);
        let _ = std::fs::remove_dir(&self.0);
    }
}

fn mount_ro(r: &DeviceRef, mp: &str, timeout: Duration) -> Result<Mounted, String> {
    let b = wait_for_device_ref(r, timeout)?;
    if !b.is_fs {
        return Err(format!("device {} is not a mountable filesystem", b.path));
    }
    std::fs::create_dir_all(mp).map_err(|e| format!("mkdir {mp}: {e}"))?;
    let flags = libc::MS_RDONLY | libc::MS_NOEXEC | libc::MS_NOSUID | libc::MS_NODEV;
    sys::mount(&b.path, mp, &b.format, flags, "").map_err(|e| format!("mounting device {}: {e}", b.path))?;
    Ok(Mounted(mp.to_string()))
}

/// Resolve a file that may live on another device: (path, guard keeping it mounted).
fn acquire_file(r: Option<&DeviceRef>, mount_dir: &str, path: &str, timeout: Duration) -> Result<(String, Option<Mounted>), String> {
    match r {
        None => Ok((path.to_string(), None)),
        Some(r) => {
            let m = mount_ro(r, mount_dir, timeout)?;
            Ok((resolve_path_in_root(mount_dir, path)?, Some(m)))
        }
    }
}

fn mount_timeout() -> Duration {
    Duration::from_secs(st().config.mounttimeout)
}

fn read_keyfile(m: &LuksMapping) -> Result<Zeroizing<Vec<u8>>, String> {
    let t = if m.keyfile_timeout.is_zero() { mount_timeout() } else { m.keyfile_timeout };
    let dir = format!("/run/booster/keydev-{}", safe_path_component(&m.name));
    let (path, _guard) = acquire_file(m.keyfile_ref.as_ref(), &dir, &m.keyfile, t).map_err(|e| format!("keyfile device for {}: {e}", m.name))?;
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(&path).map_err(|e| format!("{path}: {e}"))?;
    if m.keyfile_offset > 0 {
        f.seek(SeekFrom::Start(m.keyfile_offset)).map_err(|e| format!("seeking keyfile {path}: {e}"))?;
    }
    // cryptsetup's keyfile limit; pre-size so read_to_end never reallocates key bytes
    const MAX_KEYFILE: u64 = 8 << 20;
    let want = if m.keyfile_size > 0 { m.keyfile_size.min(MAX_KEYFILE) } else { MAX_KEYFILE };
    let len = f.metadata().map(|md| md.len().saturating_sub(m.keyfile_offset)).unwrap_or(want);
    let mut buf = Zeroizing::new(Vec::with_capacity(len.min(want) as usize + 1));
    let n = f.take(want + 1).read_to_end(&mut buf).map_err(|e| format!("{path}: {e}"))?;
    if n as u64 > want && m.keyfile_size == 0 {
        return Err(format!("{path}: keyfile larger than 8 MiB"));
    }
    buf.truncate(want as usize);
    Ok(buf)
}

/// Probe a detached header stored as a file on another device.
pub fn probe_header_on_device(m: &LuksMapping) -> Option<BlkInfo> {
    let r = m.header_ref.as_ref()?;
    let hdr = st().devices().processed.iter().find(|b| b.matches(Some(r))).cloned()?;
    if !hdr.is_fs {
        return None;
    }
    // unique per probe: concurrent probes must not share (and unmount) one mountpoint
    static PROBE: AtomicU32 = AtomicU32::new(0);
    let mp = format!("/run/booster/hdrdev-probe-{}-{}", safe_path_component(&m.name), PROBE.fetch_add(1, Ordering::Relaxed));
    std::fs::create_dir_all(&mp).ok()?;
    let flags = libc::MS_RDONLY | libc::MS_NOEXEC | libc::MS_NOSUID | libc::MS_NODEV;
    if sys::mount(&hdr.path, &mp, &hdr.format, flags, "").is_err() {
        let _ = std::fs::remove_dir(&mp);
        return None;
    }
    let _g = Mounted(mp.clone());
    let p = resolve_path_in_root(&mp, &m.header).ok()?;
    crate::blkinfo::probe_luks_header(&p)
}

fn load_crypto_modules(encryption: &str) {
    let mut parts = encryption.split('-');
    let cipher = parts.next().unwrap_or("");
    let mode = parts.next().unwrap_or("");
    let mut mods = Vec::new();
    for a in [format!("crypto_{mode}"), format!("crypto_{cipher}")] {
        mods.extend(modules::match_alias(&a));
    }
    modules::load(&mods).wait();
}

fn open(dev: &str, m: &LuksMapping) -> Result<(), String> {
    let dm = modules::load(&["dm_crypt"]);
    let (hdr_path, _guard) = if m.header.is_empty() {
        (None, None)
    } else if let Some(r) = &m.header_ref {
        let dir = format!("/run/booster/hdrdev-{}", safe_path_component(&m.name));
        let (p, g) = acquire_file(Some(r), &dir, &m.header, mount_timeout())?;
        (Some(p), g)
    } else {
        if m.header.starts_with("/dev/") {
            wait_for_device_ref(&DeviceRef::Path(m.header.clone()), mount_timeout()).map_err(|e| format!("header device {}: {e}", m.header))?;
        }
        (Some(m.header.clone()), None)
    };
    let d = Device::open_with_header(dev, hdr_path.as_deref()).map_err(|e| e.to_string())?;
    let mut slots = if m.key_slot >= 0 { d.all_slots() } else { d.slots() };
    if slots.is_empty() {
        return Err(format!("device {dev} has no slots to unlock"));
    }
    if m.key_slot >= 0 {
        slots.retain(|s| *s == m.key_slot);
        if slots.is_empty() {
            return Err(format!("device {dev}: key-slot={} not found in available slots", m.key_slot));
        }
    }
    let vol = crate::tokens::unlock(&d, &slots, m, |d, slots, cancel| {
        if !m.keyfile.is_empty() {
            match read_keyfile(m) {
                Ok(k) if !k.is_empty() => {
                    if let Some(v) = try_slots(d, slots, &k) {
                        return Some(v);
                    }
                }
                Ok(_) => {}
                Err(e) => warning!("reading keyfile {}: {e}", m.keyfile),
            }
            warning!("password in keyfile {} was unable to unseal {}", m.keyfile, m.name);
        }
        keyboard(d, slots, &m.name, m.tries, cancel)
    });
    let vol = vol.ok_or_else(|| format!("failed to unlock {dev}: all unlock attempts exhausted"))?;
    load_crypto_modules(&vol.encryption);
    dm.wait();
    // DM_UDEV_PRIMARY_SOURCE_FLAG in the cookie makes the dm uevent pass valid_dm_event()
    let cookie = (0x40 << 16) | (COOKIE.fetch_add(1, Ordering::Relaxed) & 0xffff);
    let devno = vol.setup_mapper(&m.name, &m.options, cookie).map_err(|e| e.to_string())?;
    info!("mapped {dev} to /dev/mapper/{} ({}:{})", m.name, sys::major(devno), sys::minor(devno));
    Ok(())
}

fn match_mapping(blk: &BlkInfo) -> Option<LuksMapping> {
    let s = st();
    let maps = s.luks.lock().unwrap().clone();
    let mut root = s.root.lock().unwrap();
    for m in maps {
        if blk.matches(Some(&m.dref)) {
            if blk.matches(root.root.as_ref()) {
                info!("LUKS device {} matches root=, re-pointing root to /dev/mapper/{}", blk.path, m.name);
                root.root = Some(DeviceRef::Path(format!("/dev/mapper/{}", m.name)));
            }
            return Some(m);
        }
    }
    if blk.matches(root.root.as_ref()) {
        info!("LUKS device {} matches root=, unlock this device", blk.path);
        let m = LuksMapping::new(root.root.clone().unwrap(), "root".into());
        root.root = Some(DeviceRef::Path("/dev/mapper/root".into()));
        return Some(m);
    }
    None
}

pub fn handle_block_device(blk: &BlkInfo) -> Result<(), String> {
    let Some(m) = match_mapping(blk) else { return Ok(()) };
    info!("a mapping for LUKS device {} has been found", blk.path);
    match open(&blk.path, &m) {
        Err(e) if m.no_fail => {
            warning!("ignoring error unlocking LUKS device {} (nofail): {e}", blk.path);
            Ok(())
        }
        r => r,
    }
}

/// root=/dev/mapper/X with no unlock spec for X.
pub fn unreachable_mapper_name() -> Option<String> {
    let s = st();
    let root = s.root.lock().unwrap();
    let Some(DeviceRef::Path(p)) = &root.root else { return None };
    let name = p.strip_prefix("/dev/mapper/")?;
    if s.luks.lock().unwrap().iter().any(|m| m.name == name) {
        return None;
    }
    Some(name.to_string())
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_placeholders() {
        assert_eq!(prompt_text(DEFAULT_PROMPT, "root", ""), "Enter passphrase for root:");
        assert_eq!(prompt_text("Unlock:", "root", "crypt"), "Unlock:");
        assert_eq!(prompt_text("Unlock {label}:", "luks-1234", "crypt"), "Unlock crypt:");
        assert_eq!(prompt_text("Unlock {label}:", "luks-1234", ""), "Unlock luks-1234:");
    }
}
