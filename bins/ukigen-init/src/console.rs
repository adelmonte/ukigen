//! Console output and passphrase input.

use std::io::{BufRead, Write};
use std::sync::Mutex;

static CONSOLE: Mutex<()> = Mutex::new(());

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

/// Read a passphrase with echo off, straight from fd 0 into one pre-sized zeroizing buffer
/// (no std stdin buffer, no reallocations that leave copies behind).
pub fn ask_password(prompt: &str) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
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
            break Ok(());
        }
        if line.len() < MAX_PASSPHRASE {
            line.push(b[0]);
        }
    };
    zeroize::Zeroize::zeroize(&mut b);
    let _ = crate::sys::set_echo(true);
    print_line("");
    res.map(|_| line)
}

pub fn read_line() -> String {
    let mut s = String::new();
    let _ = std::io::stdin().lock().read_line(&mut s);
    s
}
