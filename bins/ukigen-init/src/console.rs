//! Console output and passphrase input.

use std::io::{BufRead, Write};
use std::sync::Mutex;

static CONSOLE: Mutex<()> = Mutex::new(());

#[cfg_attr(not(any(feature = "fido2", feature = "ssh")), allow(dead_code))]
/// A status line (touch prompts etc.): plymouth message when the splash is up.
pub fn status(msg: &str) {
    if crate::plymouth::enabled() {
        crate::plymouth::message(msg);
    } else {
        print_line(msg);
    }
}

pub fn print_line(msg: &str) {
    let _g = CONSOLE.lock().unwrap();
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{msg}");
    let _ = o.flush();
}

pub fn print(msg: &str) {
    let _g = CONSOLE.lock().unwrap();
    let mut o = std::io::stdout().lock();
    let _ = write!(o, "{msg}");
    let _ = o.flush();
}

/// Longest passphrase accepted interactively (cryptsetup's limit).
const MAX_PASSPHRASE: usize = 512;

/// Like ask_password, but returns Ok(None) as soon as `cancel` is set (another unlock
/// method won while we were waiting for the user).
pub fn ask_password_cancellable(prompt: &str, cancel: &std::sync::atomic::AtomicBool) -> std::io::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
    use std::sync::atomic::Ordering;
    if crate::plymouth::enabled() {
        match crate::plymouth::ask_password(prompt, cancel) {
            Ok(r) => return Ok(r),
            Err(e) => crate::log::warning!("Plymouth password prompt failed: {e}, falling back to console"),
        }
    }
    {
        // hold the console only while printing; logging must not stall behind a prompt
        let _g = CONSOLE.lock().unwrap();
        let mut o = std::io::stdout().lock();
        write!(o, "{prompt} ")?;
        o.flush()?;
    }
    let _ = crate::sys::set_echo(false);
    let mut line = zeroize::Zeroizing::new(Vec::with_capacity(MAX_PASSPHRASE));
    let mut b = [0u8; 1];
    let res = loop {
        if cancel.load(Ordering::Relaxed) {
            break Ok(false);
        }
        let mut pfd = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd.
        let pr = unsafe { libc::poll(&mut pfd, 1, 100) };
        if pr == 0 {
            continue;
        }
        // SAFETY: reading one byte into a valid buffer.
        let n = unsafe { libc::read(0, b.as_mut_ptr() as *mut libc::c_void, 1) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break Err(e);
        }
        if n == 0 || b[0] == b'\n' || b[0] == b'\r' {
            break Ok(true);
        }
        if b[0] == 0x7f || b[0] == 0x08 {
            line.pop(); // backspace
        } else if line.len() < MAX_PASSPHRASE {
            line.push(b[0]);
        }
    };
    zeroize::Zeroize::zeroize(&mut b);
    let _ = crate::sys::set_echo(true);
    print_line("");
    res.map(|done| done.then_some(line))
}

pub fn read_line() -> String {
    let mut s = String::new();
    let _ = std::io::stdin().lock().read_line(&mut s);
    s
}
