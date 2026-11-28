//! Console output and passphrase input.

use std::io::{BufRead, Write};
use std::sync::{Mutex, OnceLock};

static CONSOLE: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Echo {
    Asterisks,
    Silent,
    Plaintext,
}

const DEFAULT_ECHO: &[Echo] = &[Echo::Asterisks, Echo::Silent, Echo::Plaintext];

static ECHO_CYCLE: OnceLock<Vec<Echo>> = OnceLock::new();

/// Indicators shown in front of every prompt (password_caps_warning, password_layout).
#[derive(Debug, Default)]
struct Indicators {
    caps: bool,
    layout: String,
}

static INDICATORS: OnceLock<Indicators> = OnceLock::new();

pub fn set_indicators(caps: bool, layout: &str) {
    let _ = INDICATORS.set(Indicators { caps, layout: layout.to_string() });
}

const KDGKBLED: libc::c_ulong = 0x4B64;
const LED_CAP: libc::c_char = 0x04;

/// Caps Lock state of the console keyboard (the lock flag, not the LED).
fn caps_lock_on() -> bool {
    let mut flags: libc::c_char = 0;
    // KDGKBLED writes one char into `flags`
    crate::sys::ioctl_ptr(&std::io::stdin(), KDGKBLED, &mut flags).is_ok() && flags & LED_CAP != 0
}

/// `prompt` with the configured indicators in front; also returns the Caps Lock state it used.
fn decorate(prompt: &str) -> (String, bool) {
    let Some(ind) = INDICATORS.get() else { return (prompt.to_string(), false) };
    let caps = ind.caps && caps_lock_on();
    let mut s = String::new();
    if caps {
        s.push_str("[CAPS LOCK] ");
    }
    if !ind.layout.is_empty() {
        s.push_str(&format!("[{}] ", ind.layout));
    }
    s.push_str(prompt);
    (s, caps)
}

/// password_echo from the init config: an ordered list of echo modes. The prompt starts in the
/// first one and Tab advances through the list, wrapping. Empty means asterisks,silent,plaintext.
pub fn parse_echo(val: &str) -> Option<Vec<Echo>> {
    if val.is_empty() {
        return Some(DEFAULT_ECHO.to_vec());
    }
    let mut cycle = Vec::new();
    for p in val.split(',') {
        let m = match p.trim() {
            "asterisks" => Echo::Asterisks,
            "silent" => Echo::Silent,
            "plaintext" => Echo::Plaintext,
            _ => return None,
        };
        if cycle.contains(&m) {
            return None;
        }
        cycle.push(m);
    }
    Some(cycle)
}

pub fn set_echo_cycle(val: &str) {
    let cycle = parse_echo(val).unwrap_or_else(|| {
        crate::log::warning!("invalid password_echo value {val:?}, using the default cycle");
        DEFAULT_ECHO.to_vec()
    });
    let _ = ECHO_CYCLE.set(cycle);
}

fn echo_for(line: &[u8], mode: Echo) -> String {
    match mode {
        Echo::Asterisks => "*".repeat(line.iter().filter(|&&b| b & 0xc0 != 0x80).count()),
        Echo::Silent => String::new(),
        Echo::Plaintext => String::from_utf8_lossy(line).into_owned(),
    }
}

/// Repaint the prompt line with the current feedback.
fn redraw(prompt: &str, line: &[u8], mode: Echo) {
    let _g = CONSOLE.lock().unwrap();
    let mut o = std::io::stdout().lock();
    let _ = write!(o, "\r\x1b[K{prompt} {}", echo_for(line, mode));
    let _ = o.flush();
}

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
    let (mut shown, mut caps) = decorate(prompt);
    if crate::plymouth::enabled() {
        match crate::plymouth::ask_password(&shown, cancel) {
            Ok(r) => return Ok(r),
            Err(e) => crate::log::warning!("Plymouth password prompt failed: {e}, falling back to console"),
        }
    }
    {
        // hold the console only while printing; logging must not stall behind a prompt
        let _g = CONSOLE.lock().unwrap();
        let mut o = std::io::stdout().lock();
        write!(o, "{shown} ")?;
        o.flush()?;
    }
    let cycle = ECHO_CYCLE.get().map(Vec::as_slice).unwrap_or(DEFAULT_ECHO);
    let mut mode_i = 0;
    let mut mode = cycle[0];
    let _ = crate::sys::set_password_mode(true);
    let mut line = zeroize::Zeroizing::new(Vec::with_capacity(MAX_PASSPHRASE));
    let mut b = [0u8; 1];
    let res = loop {
        if cancel.load(Ordering::Relaxed) {
            break Ok(false);
        }
        let mut pfd = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd.
        let pr = unsafe { libc::poll(&mut pfd, 1, 100) };
        if INDICATORS.get().is_some_and(|i| i.caps) && caps_lock_on() != caps {
            (shown, caps) = decorate(prompt);
            redraw(&shown, &line, mode);
        }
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
        match b[0] {
            0x7f | 0x08 => {
                // backspace: drop one UTF-8 codepoint
                while let Some(c) = line.pop() {
                    if c & 0xc0 != 0x80 {
                        break;
                    }
                }
            }
            0x15 => line.clear(), // ^U
            b'\t' => {
                mode_i = (mode_i + 1) % cycle.len();
                mode = cycle[mode_i];
            }
            c if c < 0x20 => continue,
            c if line.len() < MAX_PASSPHRASE => line.push(c),
            _ => continue,
        }
        if mode != Echo::Silent || b[0] == b'\t' {
            redraw(&shown, &line, mode);
        }
    };
    zeroize::Zeroize::zeroize(&mut b);
    let _ = crate::sys::set_password_mode(false);
    if mode == Echo::Plaintext {
        // don't leave the passphrase on screen or in scrollback-visible state
        redraw(&shown, &[], Echo::Silent);
    }
    print_line("");
    res.map(|done| done.then_some(line))
}

pub fn read_line() -> String {
    let mut s = String::new();
    let _ = std::io::stdin().lock().read_line(&mut s);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_cycle() {
        assert_eq!(parse_echo("").unwrap(), DEFAULT_ECHO);
        assert_eq!(parse_echo("silent, asterisks").unwrap(), [Echo::Silent, Echo::Asterisks]);
        assert!(parse_echo("silent,silent").is_none());
        assert!(parse_echo("silent,,asterisks").is_none());
        assert!(parse_echo("loud").is_none());
        assert_eq!(echo_for("pä*".as_bytes(), Echo::Asterisks), "***");
        assert_eq!(echo_for(b"abc", Echo::Silent), "");
    }
}
