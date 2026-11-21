//! Drop-in `booster` command line: build / ls / cat / unpack with go-flags semantics.

use std::io::Write;
use std::path::{Path, PathBuf};

use crate::cpio::{self, Reader};
use crate::generator::{self, BuildFlags};
use crate::{Error, compress, log, strerror};

pub const DEFAULT_INIT: &str = "/usr/lib/booster/init";
pub const UKIGEN_INIT: &str = "/usr/lib/ukigen/init";

const USAGE: &str = "Usage:
  booster [OPTIONS] <build | cat | ls | unpack>

Application Options:
  -v, --verbose  Enable verbose output

Help Options:
  -h, --help     Show this help message

Available commands:
  build   Build initrd image
  cat     Show content of the file inside the image
  ls      List content of the image
  unpack  Unpack image
";

const BUILD_USAGE: &str = "Usage:
  booster [OPTIONS] build [build-OPTIONS] output

Application Options:
  -v, --verbose                         Enable verbose output

Help Options:
  -h, --help                            Show this help message

[build command options]
      -f, --force                       Overwrite existing initrd file
          --init-binary=                Booster 'init' binary location (default: /usr/lib/booster/init)
          --compression=[zstd|gzip|xz|lz4|none] Output file compression
          --kernel-version=             Linux kernel version to generate initramfs for
          --modules-dir=                Directory with kernel modules, if not set then /usr/lib/modules/$kernel-version is used
          --config=                     Configuration file path (default: /etc/booster.yaml)
          --universal                   Add wide range of modules/tools to allow this image boot at different machines
          --strip                       Strip ELF files (binaries, shared libraries and kernel modules) before adding it to the image
          --crypttab=                   Path to host crypttab file (default: /etc/crypttab)

[build command arguments]
  output
";

struct CliErr(String);

fn localtime_prefix() -> String {
    #[repr(C)]
    #[derive(Default)]
    struct Tm {
        sec: i32,
        min: i32,
        hour: i32,
        mday: i32,
        mon: i32,
        year: i32,
        wday: i32,
        yday: i32,
        isdst: i32,
        gmtoff: i64,
        zone: usize,
    }
    unsafe extern "C" {
        fn time(t: *mut i64) -> i64;
        fn localtime_r(t: *const i64, tm: *mut Tm) -> *mut Tm;
    }
    let mut tm = Tm::default();
    // SAFETY: plain libc calls with valid pointers.
    unsafe {
        let t = time(std::ptr::null_mut());
        localtime_r(&t, &mut tm);
    }
    format!(
        "{:04}/{:02}/{:02} {:02}:{:02}:{:02}",
        tm.year + 1900,
        tm.mon + 1,
        tm.mday,
        tm.hour,
        tm.min,
        tm.sec
    )
}

/// Like Go's log.Fatal.
fn fatal(msg: &str) -> i32 {
    eprintln!("{} {msg}", localtime_prefix());
    1
}

pub fn main(args: &[String]) -> i32 {
    match run(args) {
        Ok(code) => code,
        Err(CliErr(m)) => {
            eprintln!("{m}");
            1
        }
    }
}

fn run(args: &[String]) -> Result<i32, CliErr> {
    let mut verbose = false;
    let mut command: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut b = BuildFlags {
        init_binary: String::new(),
        config_file: "/etc/booster.yaml".into(),
        ..Default::default()
    };
    let mut init_explicit = false;
    let mut i = 0;
    let mut only_pos = false;
    while i < args.len() {
        let a = args[i].clone();
        i += 1;
        if only_pos || a == "-" || !a.starts_with('-') {
            if command.is_none() {
                if !["build", "cat", "ls", "unpack"].contains(&a.as_str()) {
                    return Err(CliErr(format!(
                        "Unknown command `{a}'. Please specify one command of: build, cat, ls or unpack"
                    )));
                }
                command = Some(a);
            } else {
                positional.push(a);
            }
            continue;
        }
        if a == "--" {
            only_pos = true;
            continue;
        }
        // Expand combined short flags (-vf)
        let flags: Vec<(String, Option<String>)> = if let Some(long) = a.strip_prefix("--") {
            match long.split_once('=') {
                Some((n, v)) => vec![(n.to_string(), Some(v.to_string()))],
                None => vec![(long.to_string(), None)],
            }
        } else {
            a[1..].chars().map(|c| (c.to_string(), None)).collect()
        };
        for (name, inline) in flags {
            let is_build = command.as_deref() == Some("build");
            let mut value = |opt: &str| -> Result<String, CliErr> {
                if let Some(v) = inline.clone() {
                    return Ok(v);
                }
                match args.get(i) {
                    Some(v) if !v.starts_with('-') || v == "-" => {
                        i += 1;
                        Ok(v.clone())
                    }
                    _ => Err(CliErr(format!("expected argument for flag `--{opt}'"))),
                }
            };
            let is_bool = matches!(name.as_str(), "v" | "verbose" | "h" | "help" | "f" | "force" | "universal" | "strip");
            if is_bool && inline.is_some() {
                return Err(CliErr(format!("bool flag `--{name}' cannot have an argument")));
            }
            match name.as_str() {
                "v" | "verbose" => verbose = true,
                "h" | "help" => {
                    print!("{}", if is_build { BUILD_USAGE } else { USAGE });
                    return Ok(0);
                }
                "pprof.cpu" | "pprof.mem" => {
                    let _ = value(&name)?;
                }
                "f" | "force" if is_build => b.force = true,
                "init-binary" if is_build => {
                    b.init_binary = value("init-binary")?;
                    init_explicit = true;
                }
                "compression" if is_build => {
                    let v = value("compression")?;
                    if !["zstd", "gzip", "xz", "lz4", "none"].contains(&v.as_str()) {
                        return Err(CliErr(format!(
                            "Invalid value `{v}' for option `--compression'. Allowed values are: zstd, gzip, xz, lz4 or none"
                        )));
                    }
                    b.compression = v;
                }
                "kernel-version" if is_build => b.kernel_version = value("kernel-version")?,
                "modules-dir" if is_build => b.modules_dir = value("modules-dir")?,
                "config" if is_build => b.config_file = value("config")?,
                "universal" if is_build => b.universal = true,
                "strip" if is_build => b.strip = true,
                "crypttab" if is_build => b.crypttab = value("crypttab")?,
                _ => {
                    return Err(CliErr(format!("unknown flag `{name}'")));
                }
            }
        }
    }
    log::set_verbose(verbose);
    let Some(cmd) = command else {
        return Err(CliErr(
            "Please specify one command of: build, cat, ls or unpack".into(),
        ));
    };
    let need = |names: &[&str]| -> Result<(), CliErr> {
        if positional.len() < names.len() {
            let missing = &names[positional.len()..];
            if missing.len() == 1 {
                return Err(CliErr(format!(
                    "the required argument `{}` was not provided",
                    missing[0]
                )));
            }
            let list: Vec<String> = missing.iter().map(|m| format!("`{m}`")).collect();
            return Err(CliErr(format!(
                "the required arguments {} and {} were not provided",
                list[..list.len() - 1].join(", "),
                list[list.len() - 1]
            )));
        }
        Ok(())
    };
    let res: Result<(), Error> = match cmd.as_str() {
        "build" => {
            need(&["output"])?;
            b.output = positional[0].clone();
            if !init_explicit {
                b.init_binary =
                    if Path::new(DEFAULT_INIT).exists() || !Path::new(UKIGEN_INIT).exists() {
                        DEFAULT_INIT.into()
                    } else {
                        UKIGEN_INIT.into()
                    };
            }
            raise_nofile_limit();
            generator::read_config(&b).and_then(|mut c| generator::generate_to_file(&mut c))
        }
        "ls" => {
            need(&["image"])?;
            run_ls(&positional[0])
        }
        "cat" => {
            need(&["image", "file-in-image"])?;
            run_cat(&positional[0], &positional[1])
        }
        "unpack" => {
            need(&["image", "output-dir"])?;
            run_unpack(&positional[0], &positional[1])
        }
        _ => unreachable!(),
    };
    Ok(match res {
        Ok(()) => 0,
        Err(e) => fatal(&e.0),
    })
}

fn raise_nofile_limit() {
    #[repr(C)]
    struct Rlimit {
        cur: u64,
        max: u64,
    }
    unsafe extern "C" {
        fn getrlimit(res: i32, r: *mut Rlimit) -> i32;
        fn setrlimit(res: i32, r: *const Rlimit) -> i32;
    }
    const RLIMIT_NOFILE: i32 = 7;
    // SAFETY: valid pointers to a local struct.
    unsafe {
        let mut r = Rlimit { cur: 0, max: 0 };
        if getrlimit(RLIMIT_NOFILE, &mut r) == 0 && r.cur < r.max {
            r.cur = r.max;
            setrlimit(RLIMIT_NOFILE, &r);
        }
    }
}

fn open(image: &str) -> Result<Reader<Box<dyn std::io::Read>>, Error> {
    let r = compress::open_image(Path::new(image))
        .map_err(|e| Error::msg(format!("open {image}: {}", strerror(&e))))?;
    Ok(Reader::new(r))
}

fn run_ls(image: &str) -> Result<(), Error> {
    let mut r = open(image)?;
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    while let Some(h) = r.next_header()? {
        match h.mode & cpio::TYPE_MASK {
            cpio::TYPE_DIR => writeln!(out, "{}/", h.name)?,
            cpio::TYPE_SYMLINK => {
                let t = r.read_data_limited(cpio::MAX_NAME as u64)?;
                writeln!(out, "{} -> {}", h.name, String::from_utf8_lossy(&t))?
            }
            cpio::TYPE_SOCKET
            | cpio::TYPE_BLOCK
            | cpio::TYPE_CHAR
            | cpio::TYPE_FIFO
            | cpio::TYPE_REG => writeln!(out, "{}", h.name)?,
            m => log::warning(&format!("Unknown mode for file {}: {:#o}", h.name, m)),
        }
    }
    Ok(())
}

fn run_cat(image: &str, file: &str) -> Result<(), Error> {
    let mut r = open(image)?;
    while let Some(h) = r.next_header()? {
        if h.name == file {
            let mut out = std::io::stdout().lock();
            r.copy_data(&mut out)?;
            out.flush()?;
            return Ok(());
        }
    }
    Err(Error::msg("file does not exist"))
}

fn safe_join(base: &Path, name: &str) -> Result<PathBuf, Error> {
    let cleaned = crate::image::clean(name);
    if cleaned == "." || cleaned.starts_with('/') || cleaned == ".." || cleaned.starts_with("../") {
        return Err(Error::msg(format!("unsafe archive path {name:?}")));
    }
    Ok(base.join(cleaned))
}

fn ensure_dir_no_symlink(base: &Path, target: &Path) -> Result<(), Error> {
    let rel = target
        .strip_prefix(base)
        .map_err(|_| Error::msg(format!("path escapes unpack root: {}", target.display())))?;
    let mut cur = base.to_path_buf();
    for part in rel.components() {
        cur.push(part);
        match std::fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Err(e) = std::fs::create_dir(&cur)
                    && e.kind() != std::io::ErrorKind::AlreadyExists
                {
                    return Err(e.into());
                }
            }
            Err(e) => return Err(e.into()),
            Ok(m) if m.file_type().is_symlink() => {
                return Err(Error::msg(format!(
                    "refusing symlink in unpack path: {}",
                    cur.display()
                )));
            }
            Ok(m) if !m.is_dir() => {
                return Err(Error::msg(format!(
                    "path component is not a directory: {}",
                    cur.display()
                )));
            }
            Ok(_) => {}
        }
    }
    Ok(())
}

fn ensure_not_symlink(p: &Path) -> Result<(), Error> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() => Err(Error::msg(format!(
            "refusing to write via symlink path: {}",
            p.display()
        ))),
        _ => Ok(()),
    }
}

fn run_unpack(image: &str, out_dir: &str) -> Result<(), Error> {
    let base = std::path::absolute(out_dir)?;
    let mut r = open(image)?;
    while let Some(h) = r.next_header()? {
        let out = safe_join(&base, &h.name)?;
        ensure_dir_no_symlink(&base, out.parent().unwrap_or(&base))?;
        match h.mode & cpio::TYPE_MASK {
            cpio::TYPE_DIR => {
                ensure_not_symlink(&out)?;
                if let Err(e) = std::fs::create_dir(&out)
                    && e.kind() != std::io::ErrorKind::AlreadyExists
                {
                    return Err(e.into());
                }
            }
            cpio::TYPE_SYMLINK => {
                let t = r.read_data_limited(cpio::MAX_NAME as u64)?;
                std::os::unix::fs::symlink(String::from_utf8_lossy(&t).as_ref(), &out).map_err(
                    |e| Error::msg(format!("symlink {}: {}", out.display(), strerror(&e))),
                )?;
            }
            cpio::TYPE_SOCKET | cpio::TYPE_BLOCK | cpio::TYPE_CHAR | cpio::TYPE_FIFO => {
                ensure_not_symlink(&out)?;
                std::fs::File::create(&out)?;
            }
            cpio::TYPE_REG => {
                ensure_not_symlink(&out)?;
                let mut f = std::fs::File::create(&out)?;
                r.copy_data(&mut f)?;
            }
            m => log::warning(&format!("Unknown type for file {}: {:#o}", h.name, m)),
        }
    }
    Ok(())
}
