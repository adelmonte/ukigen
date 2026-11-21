//! Plymouth boot splash (booster's plymouth.go / plysocket.go): start plymouthd, ask for
//! passwords through its socket, show status messages, hand over the new root.
//! Without the `plymouth` feature this module compiles to no-ops.

#[cfg(not(feature = "plymouth"))]
mod disabled {
    use std::sync::atomic::AtomicBool;
    use zeroize::Zeroizing;
    pub fn enabled() -> bool {
        false
    }
    pub fn init(_: bool) {}
    pub fn ask_password(_: &str, _: &AtomicBool) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(None)
    }
    pub fn message(_: &str) {}
    pub fn newroot(_: &str) {}
    pub fn quit() {}
}
#[cfg(not(feature = "plymouth"))]
pub use disabled::*;
#[cfg(feature = "plymouth")]
pub use real::*;

#[cfg(feature = "plymouth")]
mod real {

use std::io::{Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::log::{debug, info, warning};

static ENABLED: AtomicBool = AtomicBool::new(false);
static PASSWORD: Mutex<()> = Mutex::new(());
static SOCKET_NAME: Mutex<&'static str> = Mutex::new("/org/freedesktop/plymouthd");

const ACK: u8 = 0x06;
const ANSWER: u8 = 0x02;

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

fn dial() -> std::io::Result<UnixStream> {
    let name = *SOCKET_NAME.lock().unwrap();
    UnixStream::connect_addr(&SocketAddr::from_abstract_name(name.as_bytes())?)
}

fn frame(typ: u8, arg: &str) -> Vec<u8> {
    let mut data = arg.as_bytes().to_vec();
    data.push(0);
    data.truncate(255);
    let mut f = vec![typ, 2, data.len() as u8];
    f.extend_from_slice(&data);
    f
}

fn send_recv(frame: &[u8]) -> std::io::Result<u8> {
    let mut c = dial()?;
    c.set_read_timeout(Some(Duration::from_secs(5)))?;
    c.write_all(frame)?;
    let mut r = [0u8; 1];
    c.read_exact(&mut r)?;
    Ok(r[0])
}

fn cmd(typ: u8, arg: &str) -> Result<(), String> {
    match send_recv(&frame(typ, arg)) {
        Ok(ACK) => Ok(()),
        Ok(_) => Err(format!("plymouth NAK for {}", typ as char)),
        Err(e) => Err(e.to_string()),
    }
}

fn ping() -> bool {
    matches!(send_recv(&[b'P', 0]), Ok(ACK))
}

fn is_simpledrm(card: &str) -> bool {
    std::fs::read_link(format!("/sys/class/drm/{card}/device/driver"))
        .is_ok_and(|l| l.file_name().is_some_and(|n| n == "simple-framebuffer"))
}

fn wait_for_drm(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let mut fallback = false;
    while Instant::now() < deadline {
        let cards: Vec<String> = std::fs::read_dir("/dev/dri")
            .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("card")).collect())
            .unwrap_or_default();
        for c in &cards {
            if is_simpledrm(c) {
                fallback = true;
                continue;
            }
            debug!("plymouth: found DRM device {c}");
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    fallback
}

/// plymouthd finds DRM devices through udev's database; write the entries it looks for.
fn create_drm_udev_entries() {
    let _ = std::fs::create_dir_all("/run/udev/data");
    let Ok(rd) = std::fs::read_dir("/sys/class/drm") else { return };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        match std::fs::read_to_string(e.path().join("dev")) {
            Ok(dev) if dev.trim().contains(':') => {
                let content = if name.starts_with("render") { "I:1\nG:uaccess\n" } else { "I:1\nG:seat\nG:uaccess\n" };
                let _ = std::fs::write(format!("/run/udev/data/c{}", dev.trim()), content);
            }
            _ => {
                let _ = std::fs::write(format!("/run/udev/data/+drm:{name}"), "I:1\nG:seat\n");
            }
        }
    }
}

/// Start the splash if the image has plymouth and the cmdline says `splash`.
pub fn init(configured: bool) {
    if !configured {
        return;
    }
    if !std::fs::read_to_string("/proc/cmdline").is_ok_and(|c| c.split_whitespace().any(|w| w == "splash")) {
        debug!("plymouth configured but splash not in kernel cmdline, skipping");
        return;
    }
    if let Err(e) = std::fs::create_dir_all("/run/plymouth") {
        warning!("plymouth: failed to create /run/plymouth: {e}");
        return;
    }
    if !wait_for_drm(Duration::from_secs(5)) {
        warning!("plymouth: no DRM device found, disabling plymouth");
        return;
    }
    if crate::log::TO_CONSOLE.load(Ordering::Relaxed) {
        info!("plymouth: booster.log=console is set, reverting to details plugin (text-based fallback)");
    } else {
        create_drm_udev_entries();
    }
    let kmsg = std::fs::OpenOptions::new().write(true).open("/dev/kmsg").map(Stdio::from).unwrap_or(Stdio::null());
    let child = Command::new("plymouthd")
        .args(["--mode=boot", "--pid-file=/run/plymouth/pid", "--attach-to-session"])
        .env_clear()
        .env("PATH", "/usr/bin")
        .stderr(kmsg)
        .spawn();
    match child {
        Ok(mut c) => {
            std::thread::spawn(move || {
                let _ = c.wait();
            });
        }
        Err(e) => {
            warning!("plymouth: failed to start plymouthd: {e}");
            return;
        }
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ping() {
        if Instant::now() > deadline {
            warning!("plymouth: daemon not responding to ping after 20s");
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    if let Err(e) = cmd(b'$', "") {
        warning!("plymouth: failed to show splash: {e}");
    }
    ENABLED.store(true, Ordering::Relaxed);
    info!("plymouth splash started");
}

/// Ask for a password through plymouth. Ok(None) = cancelled.
pub fn ask_password(prompt: &str, cancel: &AtomicBool) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
    let _g = PASSWORD.lock().unwrap();
    let mut c = dial()?;
    c.write_all(&frame(b'*', prompt))?;
    c.set_read_timeout(Some(Duration::from_millis(200)))?;
    let mut hdr = [0u8; 1];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Ok(None);
        }
        match c.read(&mut hdr) {
            Ok(0) => return Err(std::io::Error::other("plymouth closed the connection")),
            Ok(_) => break,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
            Err(e) => return Err(e),
        }
    }
    if hdr[0] != ANSWER {
        return Err(std::io::Error::other(format!("plymouth: ask-password unexpected response {:#x}", hdr[0])));
    }
    c.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut sz = [0u8; 4];
    c.read_exact(&mut sz)?;
    let size = u32::from_le_bytes(sz) as usize;
    if size > 4096 {
        return Err(std::io::Error::other("plymouth: ask-password response too large"));
    }
    let mut buf = Zeroizing::new(vec![0u8; size]);
    c.read_exact(&mut buf)?;
    // plymouth answers are NUL-terminated
    while buf.last().is_some_and(|b| *b == 0 || *b == b'\n') {
        buf.pop();
    }
    Ok(Some(buf))
}

pub fn message(msg: &str) {
    if enabled() {
        let m = msg.to_string();
        std::thread::spawn(move || {
            if let Err(e) = cmd(b'M', &m) {
                debug!("plymouth: display-message failed: {e}");
            }
        });
    }
}

/// Before switch_root: clear messages and tell plymouth where the new root is.
pub fn newroot(root: &str) {
    if enabled() {
        let _ = cmd(b'M', "");
        if let Err(e) = cmd(b'R', root) {
            warning!("plymouth: update-root-fs failed: {e}");
        }
    }
}

/// Quit (keeping the splash on screen) when the real init is not systemd.
pub fn quit() {
    if enabled() {
        debug!("plymouth: sending quit");
        if let Err(e) = send_recv(&[b'Q', 2, 1, 0]) {
            warning!("plymouth: quit failed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn protocol_with_fake_daemon() {
        let name: &'static str = Box::leak(format!("/ukigen-test-plymouth-{}", std::process::id()).into_boxed_str());
        *SOCKET_NAME.lock().unwrap() = name;
        let l = UnixListener::bind_addr(&SocketAddr::from_abstract_name(name.as_bytes()).unwrap()).unwrap();
        let srv = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut c, _) = l.accept().unwrap();
                let mut h = [0u8; 2];
                c.read_exact(&mut h).unwrap();
                if h[0] == b'P' {
                    c.write_all(&[ACK]).unwrap();
                    continue;
                }
                let mut len = [0u8; 1];
                c.read_exact(&mut len).unwrap();
                let mut arg = vec![0u8; len[0] as usize];
                c.read_exact(&mut arg).unwrap();
                if h[0] == b'*' {
                    assert_eq!(&arg, b"Enter passphrase for root:\0");
                    let pw = b"hunter2\0";
                    c.write_all(&[ANSWER]).unwrap();
                    c.write_all(&(pw.len() as u32).to_le_bytes()).unwrap();
                    c.write_all(pw).unwrap();
                } else {
                    assert_eq!(h[0], b'M');
                    c.write_all(&[ACK]).unwrap();
                }
            }
        });
        assert!(ping());
        assert!(cmd(b'M', "hello").is_ok());
        let pw = ask_password("Enter passphrase for root:", &AtomicBool::new(false)).unwrap().unwrap();
        assert_eq!(&pw[..], b"hunter2");
        srv.join().unwrap();
    }
}
}
