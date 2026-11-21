//! Logging to /dev/kmsg (and optionally the console), booster-compatible levels.

use std::fs::File;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Mutex;

pub const NONE: u8 = 0;
pub const ERROR: u8 = 1;
pub const WARNING: u8 = 2;
pub const INFO: u8 = 3;
pub const DEBUG: u8 = 4;

pub static LEVEL: AtomicU8 = AtomicU8::new(INFO);
pub static TO_CONSOLE: AtomicBool = AtomicBool::new(false);
static KMSG: Mutex<Option<File>> = Mutex::new(None);

pub fn open_kmsg() {
    if let Ok(f) = std::fs::OpenOptions::new().write(true).open("/dev/kmsg") {
        *KMSG.lock().unwrap() = Some(f);
    }
}

pub fn print(level: u8, kernel_level: u8, msg: &str) {
    if LEVEL.load(Ordering::Relaxed) < level {
        return;
    }
    if let Some(f) = KMSG.lock().unwrap().as_mut() {
        let m = if msg.len() > 903 {
            let mut end = 900;
            while !msg.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}...", &msg[..end])
        } else {
            msg.to_string()
        };
        let _ = write!(f, "<{kernel_level}>booster: {m}\n");
    }
    if TO_CONSOLE.load(Ordering::Relaxed) {
        crate::console::print_line(msg);
    }
}

macro_rules! debug { ($($a:tt)*) => { $crate::log::print($crate::log::DEBUG, 7, &format!($($a)*)) } }
macro_rules! info { ($($a:tt)*) => { $crate::log::print($crate::log::INFO, 6, &format!($($a)*)) } }
macro_rules! warning { ($($a:tt)*) => { $crate::log::print($crate::log::WARNING, 4, &format!($($a)*)) } }
macro_rules! severe { ($($a:tt)*) => { $crate::log::print($crate::log::ERROR, 2, &format!($($a)*)) } }
pub(crate) use {debug, info, severe, warning};

pub fn disable_kmsg_throttling() -> std::io::Result<()> {
    let p = "/proc/sys/kernel/printk_devkmsg";
    if std::fs::read(p)? == b"on\n" {
        return Ok(());
    }
    std::fs::write(p, b"on\n")
}
