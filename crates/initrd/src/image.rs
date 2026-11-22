//! Image builder, a port of booster's generator/image.go.

use std::collections::HashSet;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::compress::Compressor;
use crate::cpio::{self, Writer};
use crate::elf::{ET_EXEC, ET_REL, Elf};
use crate::log::warning;
use crate::{Error, strerror};

pub const FIRMWARE_DIR: &str = "/usr/lib/firmware/";
const ELF_LIB_DIRS: [&str; 4] = [
    "/usr/lib",
    "/lib",
    "/usr/lib64",
    "/usr/lib/x86_64-linux-gnu",
];

/// Go's filepath.Clean.
pub fn clean(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let abs = p.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for c in Path::new(p).components() {
        match c {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                if out.last().is_some_and(|l| *l != "..") {
                    out.pop();
                } else if !abs {
                    out.push("..");
                }
            }
            Component::Normal(s) => out.push(s.to_str().unwrap_or("")),
        }
    }
    let j = out.join("/");
    match (abs, j.is_empty()) {
        (true, _) => format!("/{j}"),
        (false, true) => ".".into(),
        (false, false) => j,
    }
}

/// Go's filepath.Dir.
pub fn dir(p: &str) -> String {
    match p.rfind('/') {
        Some(i) => clean(&p[..=i]),
        None => ".".into(),
    }
}

pub fn join(a: &str, b: &str) -> String {
    clean(&format!("{a}/{b}"))
}

pub struct Image<W: Write> {
    out: Writer<Compressor<W>>,
    contains: HashSet<String>,
    strip: bool,
}

impl<W: Write> Image<W> {
    pub fn new(w: W, compression: &str, strip: bool) -> Result<Self, Error> {
        let c = Compressor::new(compression, w).map_err(|e| Error::msg(e.to_string()))?;
        Ok(Image {
            out: Writer::new(c),
            contains: HashSet::new(),
            strip,
        })
    }

    pub fn finish(self) -> Result<W, Error> {
        let c = self.out.finish()?;
        Ok(c.finish()?)
    }

    pub fn contains(&self, p: &str) -> bool {
        self.contains.contains(p)
    }

    pub fn append_dir_entry(&mut self, d: &str) -> Result<(), Error> {
        if !self.contains.insert(d.to_string()) {
            return Ok(());
        }
        if d == "/" || d == "." {
            return Ok(());
        }
        self.append_dir_entry(&dir(d))?;
        self.out
            .entry(d.trim_start_matches('/'), cpio::TYPE_DIR | 0o755, &[])?;
        Ok(())
    }

    pub fn append_entry(&mut self, dest: &str, mode: u32, content: &[u8]) -> Result<(), Error> {
        self.contains.insert(dest.to_string());
        self.append_dir_entry(&dir(dest))?;
        self.out
            .entry(dest.trim_start_matches('/'), mode, content)?;
        Ok(())
    }

    pub fn append_content(&mut self, dest: &str, mode: u32, content: &[u8]) -> Result<(), Error> {
        if self.contains.contains(dest) {
            warning(&format!(
                "trying to add file {dest} to the image but it is already there"
            ));
            return Ok(());
        }
        self.contains.insert(dest.to_string());
        self.append_dir_entry(&dir(dest))?;

        let mut owned: Option<Vec<u8>> = None;
        if content.len() >= 64 {
            match Elf::parse(content) {
                Err(e) => return Err(Error::msg(e)),
                Ok(None) => {}
                Ok(Some(ef)) => {
                    // Kernel modules (ET_REL) keep their appended signature only unstripped.
                    let do_strip =
                        self.strip && ef.ty != ET_REL && !dest.starts_with(FIRMWARE_DIR);
                    let mut libs = ef.needed();
                    if let Some(i) = ef.interp() {
                        libs.push(i);
                    }
                    if do_strip {
                        match strip_elf(content, ef.ty == ET_EXEC) {
                            Ok(s) => owned = Some(s),
                            Err(e) => warning(&format!("strip {dest}: {e} — using unstripped")),
                        }
                    }
                    for lib in libs {
                        let p = elf_path(&lib).ok_or_else(|| {
                            Error::msg(format!("unable to find path to library {lib}"))
                        })?;
                        self.append_file(&p)?;
                    }
                }
            }
        }
        let data = owned.as_deref().unwrap_or(content);
        self.append_entry(dest, (mode & 0o7777) | cpio::TYPE_REG, data)
    }

    pub fn append_file(&mut self, f: &str) -> Result<(), Error> {
        let f = clean(f);
        if self.contains.contains(&f) {
            return Ok(());
        }
        self.append_dir_entry(&dir(&f))?;
        let meta = std::fs::symlink_metadata(&f)
            .map_err(|e| Error::msg(format!("lstat {f}: {}", strerror(&e))))?;
        let perm = meta.permissions().mode() & 0o777;
        if meta.file_type().is_symlink() {
            if !self.contains.insert(f.clone()) {
                return Ok(());
            }
            let target = std::fs::read_link(&f)
                .map_err(|e| Error::msg(format!("readlink {f}: {}", strerror(&e))))?;
            let target = target.to_string_lossy().into_owned();
            self.append_entry(&f, perm | cpio::TYPE_SYMLINK, target.as_bytes())?;
            let resolved = if target.starts_with('/') {
                target
            } else {
                join(&dir(&f), &target)
            };
            self.append_file(&resolved)?;
        } else if meta.is_dir() {
            self.append_dir_entry(&f)?;
            let mut ents: Vec<_> = std::fs::read_dir(&f)
                .map_err(|e| Error::msg(format!("open {f}: {}", strerror(&e))))?
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            ents.sort();
            for e in ents {
                self.append_file(&join(&f, &e))?;
            }
        } else if meta.file_type().is_file() {
            let content =
                std::fs::read(&f).map_err(|e| Error::msg(format!("open {f}: {}", strerror(&e))))?;
            self.append_content(&f, perm, &content)?;
        } else {
            // never slurp block/char devices (a whole disk) or block on FIFOs
            return Err(Error::msg(format!("{f}: not a regular file, directory or symlink")));
        }
        Ok(())
    }

    /// booster's appendExtraFiles: bare names are looked up in the standard bin dirs.
    pub fn append_extra_files<S: AsRef<str>>(&mut self, files: &[S]) -> Result<(), Error> {
        for f in files {
            let f = f.as_ref();
            let path = if f.starts_with('/') {
                f.to_string()
            } else {
                lookup_path(f)?
            };
            self.append_file(&path)?;
        }
        Ok(())
    }
}

pub fn lookup_path(bin: &str) -> Result<String, Error> {
    for p in [
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/sbin",
        "/usr/local/bin",
        "/usr/local/sbin",
    ] {
        let f = format!("{p}/{bin}");
        match std::fs::metadata(&f) {
            Ok(_) => return Ok(f),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(Error::msg(format!("stat {f}: {}", strerror(&e)))),
        }
    }
    Err(Error::msg(format!("cannot find binary \"{bin}\" in PATH")))
}

fn elf_path(lib: &str) -> Option<String> {
    if lib.starts_with('/') {
        return Some(lib.to_string());
    }
    ELF_LIB_DIRS
        .iter()
        .map(|d| join(d, lib))
        .find(|p| std::fs::metadata(p).is_ok())
}

/// Create a fresh 0600 file in $TMPDIR with O_EXCL (never follows or reuses a planted path).
fn secure_temp_file(content: &[u8]) -> std::io::Result<PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir();
    for _ in 0..64 {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
        let p = dir.join(format!("ukigen.strip.{}.{}.{nanos:08x}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&p) {
            Ok(mut f) => {
                f.write_all(content)?;
                return Ok(p);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("could not create a unique temp file"))
}

fn strip_elf(content: &[u8], strip_all: bool) -> Result<Vec<u8>, String> {
    let tmp = secure_temp_file(content).map_err(|e| format!("temp file: {e}"))?;
    let mut cmd = Command::new("strip");
    for r in [
        ".note.*",
        ".comment",
        ".go.buildinfo",
        ".gosymtab",
        "*orc_unwind*",
        ".BTF",
    ] {
        cmd.arg("-R").arg(r);
    }
    cmd.arg(if strip_all {
        "--strip-all"
    } else {
        "--strip-unneeded"
    })
    .arg(&tmp);
    let out = cmd.output();
    let res = match out {
        Ok(o) if o.status.success() => std::fs::read(&tmp).map_err(|e| e.to_string()),
        Ok(o) => Err(format!(
            "exit status {}: {}",
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => Err(e.to_string()),
    };
    let _ = std::fs::remove_file(&tmp);
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_path_helpers() {
        assert_eq!(clean("/usr/lib/../bin"), "/usr/bin");
        assert_eq!(clean("/a//b/./c/"), "/a/b/c");
        assert_eq!(clean("/.."), "/");
        assert_eq!(dir("/usr/lib/x.so"), "/usr/lib");
        assert_eq!(dir("/init"), "/");
        assert_eq!(join("/usr/local", "../lib"), "/usr/lib");
    }

    #[test]
    fn dir_entries_once() {
        let mut img = Image::new(Vec::new(), "none", false).unwrap();
        img.append_entry("/usr/lib/a", cpio::TYPE_REG | 0o644, b"x")
            .unwrap();
        img.append_entry("/usr/lib/b", cpio::TYPE_REG | 0o644, b"y")
            .unwrap();
        let buf = img.finish().unwrap();
        let mut r = cpio::Reader::new(&buf[..]);
        let mut names = vec![];
        while let Some(h) = r.next_header().unwrap() {
            names.push(h.name);
        }
        assert_eq!(names, ["usr", "usr/lib", "usr/lib/a", "usr/lib/b"]);
    }
}
