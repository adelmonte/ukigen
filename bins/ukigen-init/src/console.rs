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

/// Read a line with echo off (passphrases).
pub fn ask_password(prompt: &str) -> std::io::Result<Vec<u8>> {
    let _g = CONSOLE.lock().unwrap();
    {
        let mut o = std::io::stdout().lock();
        write!(o, "{prompt} ")?;
        o.flush()?;
    }
    let _ = crate::sys::set_echo(false);
    let mut line = Vec::new();
    let r = std::io::stdin().lock().read_until(b'\n', &mut line);
    let _ = crate::sys::set_echo(true);
    println!();
    r?;
    while line.last().is_some_and(|c| *c == b'\n' || *c == b'\r') {
        line.pop();
    }
    Ok(line)
}

pub fn read_line() -> String {
    let mut s = String::new();
    let _ = std::io::stdin().lock().read_line(&mut s);
    s
}
