//! Virtual console font and keymap (booster's console.go).

use std::process::Command;

use crate::config::VirtualConsole;
use crate::log::{info, warning};

const KDSKBENT: libc::c_ulong = 0x4B47;
const KDSKBMODE: libc::c_ulong = 0x4B45;
const K_XLATE: libc::c_int = 0x01;
const K_UNICODE: libc::c_int = 0x03;
const NR_KEYS: usize = 128;
const MAX_NR_KEYMAPS: usize = 256;

#[repr(C)]
struct KbEntry {
    table: u8,
    index: u8,
    value: u16,
}

fn set_font(c: &VirtualConsole) {
    if c.fontfile.is_empty() {
        info!("setfont parameters are not specified");
        return;
    }
    info!("loading font file {}", c.fontfile);
    let mut cmd = Command::new("setfont");
    cmd.arg(&c.fontfile);
    if !c.fontmapfile.is_empty() {
        cmd.arg("-m").arg(&c.fontmapfile);
    }
    if !c.fontunicodefile.is_empty() {
        cmd.arg("-u").arg(&c.fontunicodefile);
    }
    match cmd.output() {
        Ok(o) if o.status.success() => {}
        Ok(o) => warning!("setfont: {} (continuing without custom font)", String::from_utf8_lossy(&o.stderr).trim()),
        Err(e) => warning!("setfont: {e} (continuing without custom font)"),
    }
}

/// Apply a `loadkeys -b` binary keymap via KDSKBENT.
pub fn load_kmap(tty: &std::fs::File, blob: &[u8]) -> Result<(), String> {
    let rest = blob.strip_prefix(b"bkeymap").ok_or("not a valid binary keymap")?;
    let (maps, mut entries) = rest.split_at_checked(MAX_NR_KEYMAPS).ok_or("truncated binary keymap")?;
    for (i, &enabled) in maps.iter().enumerate() {
        if enabled != 1 {
            continue;
        }
        for j in 0..NR_KEYS {
            let (v, r) = entries.split_at_checked(2).ok_or("truncated binary keymap")?;
            entries = r;
            let mut ke = KbEntry { table: i as u8, index: j as u8, value: u16::from_ne_bytes([v[0], v[1]]) };
            crate::sys::ioctl_ptr(tty, KDSKBENT, &mut ke).map_err(|e| format!("KDSKBENT: {e}"))?;
        }
    }
    Ok(())
}

fn load_keymap(c: &VirtualConsole) -> Result<(), String> {
    if c.keymapfile.is_empty() {
        info!("loadkey keymap is not specified");
        return Ok(());
    }
    info!("loading keymap file {}", c.keymapfile);
    let blob = std::fs::read(&c.keymapfile).map_err(|e| format!("{}: {e}", c.keymapfile))?;
    let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty0").map_err(|e| format!("/dev/tty0: {e}"))?;
    // keyboard mode (booster uses KDSETMODE here, which is the text/graphics ioctl)
    let (mode, ctrl) = if c.utf { (K_UNICODE, "\x1b%G") } else { (K_XLATE, "\x1b%@") };
    // SAFETY: KDSKBMODE takes an int argument by value.
    if unsafe { libc::ioctl(std::os::fd::AsRawFd::as_raw_fd(&tty), KDSKBMODE as _, mode) } < 0 {
        return Err(format!("KDSKBMODE: {}", std::io::Error::last_os_error()));
    }
    use std::io::Write;
    (&tty).write_all(ctrl.as_bytes()).map_err(|e| e.to_string())?;
    load_kmap(&tty, &blob).map_err(|e| format!("{}: {e}", c.keymapfile))
}

pub fn configure(c: &VirtualConsole) {
    set_font(c);
    if let Err(e) = load_keymap(c) {
        // a broken keymap must not stop the boot; the default layout still works
        warning!("keymap: {e}");
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rejects_bad_keymaps() {
        let f = std::fs::File::open("/dev/null").unwrap();
        assert!(super::load_kmap(&f, b"nope").is_err());
        assert!(super::load_kmap(&f, b"bkeymap\x01").is_err());
        let mut b = b"bkeymap".to_vec();
        b.extend(vec![0u8; 256]); // no keymaps enabled: nothing to do
        assert!(super::load_kmap(&f, &b).is_ok());
    }
}
