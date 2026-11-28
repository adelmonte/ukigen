//! Initramfs generation compatible with booster (config, CLI and image layout).

pub mod booster_cli;
pub mod compress;
pub mod config;
pub mod cpio;
pub mod elf;
pub mod extras;
pub mod generator;
pub mod glob;
pub mod image;
pub mod initcfg;
pub mod kmod;
pub mod log;
pub mod ucode;

use std::path::Path;

#[derive(Debug)]
pub struct Error(pub String);

impl Error {
    pub fn msg(m: impl Into<String>) -> Error {
        Error(m.into())
    }
    pub fn io(p: &Path, e: std::io::Error) -> Error {
        Error(format!("open {}: {}", p.display(), strerror(&e)))
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error(strerror(&e))
    }
}

/// Go-style lowercase error text ("no such file or directory").
pub fn strerror(e: &std::io::Error) -> String {
    let s = e.to_string();
    let s = match s.find(" (os error") {
        Some(i) => s[..i].to_string(),
        None => s,
    };
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().collect::<String>() + c.as_str(),
        None => s,
    }
}
