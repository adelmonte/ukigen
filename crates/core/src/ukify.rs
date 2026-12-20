//! Drop-in `ukify` / `eukify` front-end: same verbs, flags, config file and output.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;

use memmap2::Mmap;
use sha2::{Digest, Sha256};
use ukigen_pe::{Data, NewSection, Pe};

use crate::sections::{self, ADDON_SBAT, STUB_SBAT};
#[cfg(feature = "systemd")]
use crate::measure;
use crate::{decompress, uname, util};

#[cfg(not(feature = "systemd"))]
const NO_SYSTEMD: &str = "built without the `systemd` feature";

pub const VERSION: &str = concat!("ukigen ", env!("CARGO_PKG_VERSION"));
const CONFIG_DIRS: [&str; 4] = [
    "/etc/systemd",
    "/run/systemd",
    "/usr/local/lib/systemd",
    "/usr/lib/systemd",
];
const EFI_ARCHES: [&str; 8] = [
    "ia32",
    "x64",
    "arm",
    "aa64",
    "riscv32",
    "riscv64",
    "loongarch32",
    "loongarch64",
];

#[derive(Debug)]
pub struct UsageError(pub String);

/// Error carrying the process exit code (2 = argparse usage error, 1 = runtime error).
#[derive(Debug)]
pub struct Fail {
    pub code: i32,
    pub msg: String,
}

fn fail(msg: impl Into<String>) -> Fail {
    Fail {
        code: 1,
        msg: msg.into(),
    }
}
fn usage(msg: impl Into<String>) -> Fail {
    Fail {
        code: 2,
        msg: msg.into(),
    }
}

impl From<std::io::Error> for Fail {
    fn from(e: std::io::Error) -> Self {
        fail(e.to_string())
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Flag,
    Value,
    Append,
    BoolOpt,
    Version,
    Help,
    ConstJson,
}

struct Opt {
    names: &'static [&'static str],
    dest: &'static str,
    kind: Kind,
    choices: &'static [&'static str],
    config_key: Option<&'static str>,
    help: &'static str,
}

macro_rules! o {
    ($names:expr, $dest:expr, $kind:ident) => {
        Opt {
            names: $names,
            dest: $dest,
            kind: Kind::$kind,
            choices: &[],
            config_key: None,
            help: "",
        }
    };
    ($names:expr, $dest:expr, $kind:ident, $key:expr, $help:expr) => {
        Opt {
            names: $names,
            dest: $dest,
            kind: Kind::$kind,
            choices: &[],
            config_key: $key,
            help: $help,
        }
    };
    ($names:expr, $dest:expr, $kind:ident, $key:expr, $help:expr, $choices:expr) => {
        Opt {
            names: $names,
            dest: $dest,
            kind: Kind::$kind,
            choices: $choices,
            config_key: $key,
            help: $help,
        }
    };
}

static OPTS: &[Opt] = &[
    o!(&["--version"], "version", Version),
    o!(
        &["--summary"],
        "summary",
        Flag,
        None,
        "print parsed config and exit"
    ),
    o!(
        &["--config", "-c"],
        "config",
        Value,
        None,
        "configuration file"
    ),
    o!(
        &["--linux"],
        "linux",
        Value,
        Some("UKI/Linux"),
        "vmlinuz file [.linux section]"
    ),
    o!(
        &["--os-release"],
        "os_release",
        Value,
        Some("UKI/OSRelease"),
        "text or @path to os-release file [.osrel section]"
    ),
    o!(
        &["--cmdline"],
        "cmdline",
        Value,
        Some("UKI/Cmdline"),
        "kernel command line [.cmdline section]"
    ),
    o!(
        &["--initrd"],
        "initrd",
        Append,
        Some("UKI/Initrd"),
        "initrd file [part of .initrd section]"
    ),
    o!(
        &["--efifw"],
        "efifw",
        Append,
        Some("UKI/Firmware"),
        "Directory with efi firmware binary file [.efifw section]"
    ),
    o!(
        &["--microcode"],
        "microcode",
        Value,
        Some("UKI/Microcode"),
        "microcode file [.ucode section]"
    ),
    o!(
        &["--splash"],
        "splash",
        Value,
        Some("UKI/Splash"),
        "splash image bitmap file [.splash section]"
    ),
    o!(
        &["--devicetree"],
        "devicetree",
        Value,
        Some("UKI/DeviceTree"),
        "Device Tree file [.dtb section]"
    ),
    o!(
        &["--devicetree-auto"],
        "devicetree_auto",
        Append,
        Some("UKI/DeviceTreeAuto"),
        "DeviceTree file for automatic selection [.dtbauto section]"
    ),
    o!(
        &["--hwids"],
        "hwids",
        Value,
        Some("UKI/HWIDs"),
        "Directory with HWID text files [.hwids section]"
    ),
    o!(
        &["--uname"],
        "uname",
        Value,
        Some("UKI/Uname"),
        "\"uname -r\" information [.uname section]"
    ),
    o!(
        &["--sbat"],
        "sbat",
        Append,
        Some("UKI/SBAT"),
        "SBAT policy [.sbat section]"
    ),
    o!(
        &["--pcrpkey"],
        "pcrpkey",
        Value,
        Some("UKI/PCRPKey"),
        "embedded public key to seal secrets to [.pcrpkey section]"
    ),
    o!(
        &["--section"],
        "sections",
        Append,
        None,
        "section as name and contents [NAME section] or section to print"
    ),
    o!(
        &["--profile"],
        "profile",
        Value,
        Some("UKI/Profile"),
        "Profile information [.profile section]"
    ),
    o!(
        &["--join-profile"],
        "join_profiles",
        Append,
        None,
        "A PE binary containing an additional profile to add to the UKI"
    ),
    o!(
        &["--sign-profile"],
        "sign_profiles",
        Append,
        None,
        "Which profiles to sign expected PCR measurements for"
    ),
    o!(
        &["--pcrsig"],
        "pcrsig",
        Value,
        Some("UKI/PCRSig"),
        "Signed PCR policy JSON [.pcrsig section] to append to an existing UKI"
    ),
    o!(
        &["--join-pcrsig"],
        "join_pcrsig",
        Value,
        None,
        "A PE binary containing a UKI without a .pcrsig to join with --pcrsig"
    ),
    o!(
        &["--efi-arch"],
        "efi_arch",
        Value,
        Some("UKI/EFIArch"),
        "target EFI architecture",
        &EFI_ARCHES
    ),
    o!(
        &["--stub"],
        "stub",
        Value,
        Some("UKI/Stub"),
        "path to the sd-stub file [.text,.data,… sections]"
    ),
    o!(
        &["--pcr-banks"],
        "pcr_banks",
        Value,
        Some("UKI/PCRBanks"),
        ""
    ),
    o!(
        &["--signing-engine"],
        "signing_engine",
        Value,
        Some("UKI/SigningEngine"),
        "OpenSSL engine to use for signing"
    ),
    o!(
        &["--signing-provider"],
        "signing_provider",
        Value,
        Some("UKI/SigningProvider"),
        "OpenSSL provider to use for signing"
    ),
    o!(
        &["--certificate-provider"],
        "certificate_provider",
        Value,
        Some("UKI/CertificateProvider"),
        "OpenSSL provider to load certificate from"
    ),
    o!(
        &["--signtool"],
        "signtool",
        Value,
        Some("UKI/SecureBootSigningTool"),
        "whether to use sbsign or pesign",
        &["sbsign", "pesign", "systemd-sbsign"]
    ),
    o!(
        &["--secureboot-private-key"],
        "sb_key",
        Value,
        Some("UKI/SecureBootPrivateKey"),
        "Path to key file or engine/provider designation for SB signing"
    ),
    o!(
        &["--secureboot-certificate"],
        "sb_cert",
        Value,
        Some("UKI/SecureBootCertificate"),
        "Path to certificate file for SB signing"
    ),
    o!(
        &["--secureboot-certificate-common-name"],
        "sb_cert_common_name",
        Value,
        Some("UKI/SecureBootCertificateCommonName"),
        "common name of a certificate created by 'genkey'"
    ),
    o!(
        &["--secureboot-certificate-dir"],
        "sb_certdir",
        Value,
        Some("UKI/SecureBootCertificateDir"),
        "nss certificate database directory for pesign"
    ),
    o!(
        &["--secureboot-certificate-name"],
        "sb_cert_name",
        Value,
        Some("UKI/SecureBootCertificateName"),
        "nss certificate nickname for pesign"
    ),
    o!(
        &["--secureboot-certificate-validity"],
        "sb_cert_validity",
        Value,
        Some("UKI/SecureBootCertificateValidity"),
        "period of validity (in days) for a certificate created by 'genkey'"
    ),
    o!(
        &["--sign-kernel"],
        "sign_kernel",
        BoolOpt,
        Some("UKI/SignKernel"),
        "Sign the embedded kernel"
    ),
    o!(
        &["--sign-initrd-pcrs"],
        "sign_initrd_pcrs",
        BoolOpt,
        Some("UKI/SignInitrdPCRs"),
        "additionally sign PCR policies that can only be satisfied from the initrd"
    ),
    o!(
        &["--pcr-private-key"],
        "pcr_private_keys",
        Append,
        Some("PCRSignature:/PCRPrivateKey"),
        "private part of the keypair for signing PCR signatures"
    ),
    o!(
        &["--pcr-public-key"],
        "pcr_public_keys",
        Append,
        Some("PCRSignature:/PCRPublicKey"),
        "public part of the keypair for signing PCR signatures"
    ),
    o!(
        &["--pcr-certificate"],
        "pcr_certificates",
        Append,
        Some("PCRSignature:/PCRCertificate"),
        "certificate part of the keypair for signing PCR signatures"
    ),
    o!(
        &["--phases"],
        "phase_path_groups",
        Append,
        Some("PCRSignature:/Phases"),
        "phase-paths to create signatures for"
    ),
    o!(
        &["--policyref"],
        "policyrefs",
        Append,
        Some("PCRSignature:/PolicyRef"),
        "policy references to bind signatures to"
    ),
    o!(
        &["--tools"],
        "tools",
        Append,
        None,
        "Directories to search for tools (systemd-measure, …)"
    ),
    o!(
        &["--output", "-o"],
        "output",
        Value,
        None,
        "output file path"
    ),
    o!(
        &["--measure"],
        "measure",
        BoolOpt,
        None,
        "print systemd-measure output for the UKI"
    ),
    o!(
        &["--policy-digest"],
        "policy_digest",
        BoolOpt,
        None,
        "print systemd-measure policy digests for the UKI"
    ),
    o!(
        &["--json"],
        "json",
        Value,
        None,
        "generate JSON output",
        &["pretty", "short", "off"]
    ),
    o!(
        &["-j"],
        "json",
        ConstJson,
        None,
        "equivalent to --json=pretty"
    ),
    o!(&["--all"], "all", Flag, None, "print all sections"),
    o!(
        &["-h", "--help"],
        "help",
        Help,
        None,
        "show this help message and exit"
    ),
];

/// Parsed options, keyed by argparse `dest`.
#[derive(Default, Debug, Clone)]
pub struct Ns {
    vals: BTreeMap<&'static str, String>,
    lists: BTreeMap<&'static str, Vec<String>>,
    bools: BTreeMap<&'static str, bool>,
    pub positional: Vec<String>,
}

impl Ns {
    pub fn get(&self, k: &str) -> Option<&str> {
        self.vals.get(k).map(|s| s.as_str())
    }
    fn set(&mut self, k: &'static str, v: String) {
        self.vals.insert(k, v);
    }
    pub fn list(&self, k: &str) -> &[String] {
        self.lists.get(k).map(|v| v.as_slice()).unwrap_or(&[])
    }
    fn has_list(&self, k: &str) -> bool {
        self.lists.contains_key(k)
    }
    pub fn flag(&self, k: &str) -> Option<bool> {
        self.bools.get(k).copied()
    }
}

fn find_opt(name: &str) -> Option<&'static Opt> {
    OPTS.iter().find(|o| o.names.contains(&name))
}

fn check_choice(o: &Opt, v: &str) -> Result<(), Fail> {
    if !o.choices.is_empty() && !o.choices.contains(&v) {
        let list = o
            .choices
            .iter()
            .map(|c| format!("'{c}'"))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(usage(format!(
            "argument {}: invalid choice: '{v}' (choose from {list})",
            o.names.join("/")
        )));
    }
    Ok(())
}

pub enum Parsed {
    Ns(Ns),
    Exit(i32),
}

/// argparse-compatible command-line parsing (allow_abbrev=False, intermixed positionals).
pub fn parse_args(args: &[String]) -> Result<Parsed, Fail> {
    // owned so clustered short flags ("-jx") can be split into "-j" "-x"
    let mut args: Vec<String> = args.to_vec();
    let mut ns = Ns::default();
    let mut i = 0;
    let mut only_pos = false;
    while i < args.len() {
        let a = args[i].clone();
        let a = &a;
        i += 1;
        if only_pos || a == "-" || !a.starts_with('-') {
            ns.positional.push(a.clone());
            continue;
        }
        if a == "--" {
            only_pos = true;
            continue;
        }
        let (name, inline): (String, Option<String>) = if let Some(rest) = a.strip_prefix("--") {
            match rest.split_once('=') {
                Some((n, v)) => (format!("--{n}"), Some(v.to_string())),
                None => (a.clone(), None),
            }
        } else if a.len() > 2 && a.is_char_boundary(2) {
            // -oFILE / -cFILE (or a cluster like -jx, split below)
            (a[..2].to_string(), Some(a[2..].to_string()))
        } else {
            (a.clone(), None)
        };

        // --no-foo for BooleanOptionalAction
        if let Some(base) = name.strip_prefix("--no-")
            && let Some(o) = find_opt(&format!("--{base}")).filter(|o| o.kind == Kind::BoolOpt)
        {
            if let Some(v) = &inline {
                return Err(usage(format!(
                    "argument {name}: ignored explicit argument '{v}'"
                )));
            }
            ns.bools.insert(o.dest, false);
            continue;
        }
        let Some(o) = find_opt(&name) else {
            // argparse collects unknown options; ukify then reports them.
            return Err(fail(format!("Unknown option: {name}")));
        };
        // a short no-value flag with trailing chars is a cluster: "-jx" == "-j -x"
        let inline = if !name.starts_with("--")
            && matches!(o.kind, Kind::Flag | Kind::ConstJson | Kind::Help | Kind::Version)
        {
            if let Some(rest) = inline {
                args.insert(i, format!("-{rest}"));
            }
            None
        } else {
            inline
        };
        let mut take_value = || -> Result<String, Fail> {
            if let Some(v) = inline.clone() {
                return Ok(v);
            }
            // argparse: anything starting with '-' (except negative numbers) is not a value
            let is_negative_number = |v: &str| v.len() > 1 && v[1..].parse::<f64>().is_ok();
            match args.get(i) {
                Some(v) if !(v.starts_with('-') && v.len() > 1 && !is_negative_number(v)) => {
                    i += 1;
                    Ok(v.clone())
                }
                _ => Err(usage(format!(
                    "argument {}: expected one argument",
                    o.names.join("/")
                ))),
            }
        };
        match o.kind {
            Kind::Version => {
                println!("ukify {VERSION}");
                return Ok(Parsed::Exit(0));
            }
            Kind::Help => {
                print!("{}", help_text());
                return Ok(Parsed::Exit(0));
            }
            Kind::Flag | Kind::BoolOpt => {
                if let Some(v) = &inline {
                    return Err(usage(format!(
                        "argument {}: ignored explicit argument '{v}'",
                        o.names.join("/")
                    )));
                }
                ns.bools.insert(o.dest, true);
            }
            Kind::ConstJson => {
                ns.set("json", "pretty".into());
            }
            Kind::Value => {
                let v = take_value()?;
                check_choice(o, &v)?;
                ns.set(o.dest, v);
            }
            Kind::Append => {
                let v = take_value()?;
                ns.lists.entry(o.dest).or_default().push(v);
            }
        }
    }
    Ok(Parsed::Ns(ns))
}

pub fn help_text() -> String {
    let mut s = String::from(
        "usage: \n  ukify build [--linux=LINUX] [--initrd=INITRD] [options…]\n    ukify genkey [options…]\n    ukify inspect FILE… [options…]\n    ukify completion SHELL\n\nBuild and sign Unified Kernel Images\n\noptions:\n",
    );
    for o in OPTS {
        let mut n = o.names.join(", ");
        if matches!(o.kind, Kind::Value | Kind::Append) {
            n.push_str(&format!(" {}", o.dest.to_uppercase()));
        }
        if o.kind == Kind::BoolOpt {
            n = format!("{}, --no-{}", o.names[0], &o.names[0][2..]);
        }
        s.push_str(&format!("  {n:<40} {}\n", o.help));
    }
    s.push_str("\nconfig file:\n");
    let mut prev = String::new();
    for o in OPTS {
        if let Some(k) = o.config_key {
            let (sec, key) = k.split_once('/').unwrap();
            let sec = if sec.ends_with(':') {
                format!("{sec}NAME")
            } else {
                sec.to_string()
            };
            if sec != prev {
                s.push_str(&format!("  [{sec}]\n"));
            }
            prev = sec;
            s.push_str(&format!("  {key} = {}\n", o.dest.to_uppercase()));
        }
    }
    s
}

fn parse_bool(s: &str) -> Result<bool, Fail> {
    match s.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "y" | "t" | "on" => Ok(true),
        "0" | "false" | "no" | "n" | "f" | "off" => Ok(false),
        _ => Err(fail(format!("Invalid boolean literal: '{s}'"))),
    }
}

/// Minimal configparser: `[Section]`, `Key = Value`, `#` comments, indented continuation lines.
pub fn parse_ini(text: &str) -> Vec<(String, String, String)> {
    let mut out: Vec<(String, String, String)> = Vec::new();
    let mut section = String::new();
    for raw in text.lines() {
        let line = raw.trim_end();
        if line.trim_start().starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if raw.starts_with([' ', '\t']) {
            if let Some(last) = out.last_mut() {
                let cont = strip_inline_comment(line.trim());
                if !cont.is_empty() {
                    last.2.push('\n');
                    last.2.push_str(cont);
                }
            }
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = s.to_string();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim().to_string();
            let v = strip_inline_comment(v.trim()).to_string();
            // strict=False: later duplicate keys override
            if let Some(e) = out.iter_mut().find(|e| e.0 == section && e.1 == k) {
                e.2 = v;
            } else {
                out.push((section.clone(), k, v));
            }
        }
    }
    out
}

fn strip_inline_comment(v: &str) -> &str {
    // configparser inline comments need preceding whitespace
    let b = v.as_bytes();
    for i in 1..b.len() {
        if b[i] == b'#' && b[i - 1].is_ascii_whitespace() {
            return v[..i].trim_end();
        }
    }
    v
}

fn apply_config(ns: &mut Ns) -> Result<(), Fail> {
    let file = if let Some(c) = ns.get("config") {
        eprintln!("Using config file: {c}");
        PathBuf::from(c)
    } else {
        match CONFIG_DIRS
            .iter()
            .map(|d| Path::new(d).join("ukify.conf"))
            .find(|p| p.is_file())
        {
            Some(p) => {
                eprintln!("Using found config file: {}", p.display());
                p
            }
            None => return Ok(()),
        }
    };
    let text = std::fs::read_to_string(&file)
        .map_err(|_| fail(format!("Failed to read {}", file.display())))?;
    let n_priv = ns.list("pcr_private_keys").len();
    let mut groups: Vec<String> = (0..n_priv).map(|i| i.to_string()).collect();
    for (section, key, value) in parse_ini(&text) {
        let (sec_name, group) = match section.find(':') {
            Some(idx) => {
                let (a, b) = (section[..=idx].to_string(), section[idx + 1..].to_string());
                if b.is_empty() {
                    return Err(fail("Section name components cannot be empty"));
                }
                if b.contains(':') {
                    return Err(fail("Section name cannot contain more than one \":\""));
                }
                (a, Some(b))
            }
            None => (section.clone(), None),
        };
        let ck = format!("{sec_name}/{key}");
        let Some(o) = OPTS.iter().find(|o| o.config_key == Some(ck.as_str())) else {
            eprintln!("Unknown config setting [{sec_name}] {key}=");
            continue;
        };
        if let Some(g) = group {
            // config_set_group
            let idx = match groups.iter().position(|x| *x == g) {
                Some(i) => i,
                None => {
                    groups.push(g);
                    groups.len() - 1
                }
            };
            let l = ns.lists.entry(o.dest).or_default();
            while l.len() < idx {
                l.push(String::new());
            }
            l.push(value);
            continue;
        }
        match o.kind {
            Kind::Append => {
                let vals: Vec<String> = if matches!(o.dest, "initrd" | "devicetree_auto") {
                    value.split_whitespace().map(String::from).collect()
                } else {
                    vec![value]
                };
                let l = ns.lists.entry(o.dest).or_default();
                let mut nv = vals;
                nv.append(l);
                *l = nv;
            }
            Kind::BoolOpt => {
                if !ns.bools.contains_key(o.dest) {
                    ns.bools.insert(o.dest, parse_bool(&value)?);
                }
            }
            _ => {
                check_choice(o, &value)?;
                // config_set for these two, config_set_if_unset for the rest
                if matches!(o.dest, "sb_certdir" | "sb_cert_validity") || ns.get(o.dest).is_none() {
                    ns.set(o.dest, value);
                }
            }
        }
    }
    Ok(())
}

pub fn guess_efi_arch() -> Result<String, Fail> {
    let arch = std::env::consts::ARCH;
    let (efi, fallback) = match arch {
        "x86_64" => ("x64", Some("ia32")),
        "x86" => ("ia32", None),
        "aarch64" => ("aa64", None),
        "arm" => ("arm", None),
        "loongarch64" => ("loongarch64", None),
        "riscv64" => ("riscv64", None),
        "riscv32" => ("riscv32", None),
        _ => return Err(fail(format!("Unsupported architecture {arch}"))),
    };
    if let Some(fb) = fallback
        && let Ok(s) = std::fs::read_to_string("/sys/firmware/efi/fw_platform_size")
        && s.trim() == "32"
    {
        return Ok(fb.into());
    }
    Ok(efi.into())
}

/// A section's source before it is loaded.
#[derive(Debug, Clone)]
pub enum Content {
    Text(String),
    File(PathBuf),
    Bytes(Vec<u8>),
}

fn resolve_at(v: Option<&str>) -> Option<Content> {
    v.map(|s| match s.strip_prefix('@') {
        Some(p) => Content::File(PathBuf::from(p)),
        None => Content::Text(s.to_string()),
    })
}

/// Fully resolved build/inspect configuration.
#[derive(Debug, Clone, Default)]
pub struct Config {
    pub verb: String,
    pub files: Vec<String>,
    pub summary: bool,
    pub linux: Option<PathBuf>,
    pub initrd: Vec<PathBuf>,
    pub efifw: Vec<PathBuf>,
    pub microcode: Option<PathBuf>,
    pub splash: Option<PathBuf>,
    pub devicetree: Option<PathBuf>,
    pub devicetree_auto: Vec<PathBuf>,
    pub hwids: Option<String>,
    pub uname: Option<String>,
    pub os_release: Option<Content>,
    pub cmdline: Option<Content>,
    pub sbat: Vec<String>,
    pub pcrpkey: Option<PathBuf>,
    pub pcr_private_keys: Vec<String>,
    pub pcr_public_keys: Option<Vec<String>>,
    pub pcr_certificates: Option<Vec<String>>,
    pub phase_groups: Option<Vec<Vec<String>>>,
    pub policyrefs: Option<Vec<String>>,
    pub pcr_banks: Vec<String>,
    pub measure: bool,
    pub policy_digest: bool,
    pub sign_initrd_pcrs: bool,
    pub sign_profiles: Vec<String>,
    pub pcrsig: Option<String>,
    pub join_pcrsig: Option<PathBuf>,
    pub sections: Vec<String>,
    pub profile: Option<String>,
    pub join_profiles: Vec<PathBuf>,
    pub efi_arch: String,
    pub stub: Option<PathBuf>,
    pub signtool: Option<String>,
    pub sb_key: Option<String>,
    pub sb_cert: Option<String>,
    pub sb_cert_name: Option<String>,
    pub sb_cert_common_name: Option<String>,
    pub sb_cert_validity: u64,
    pub sb_certdir: String,
    pub signing_engine: Option<String>,
    pub signing_provider: Option<String>,
    pub certificate_provider: Option<String>,
    pub sign_kernel: Option<bool>,
    pub tools: Vec<PathBuf>,
    pub output: Option<PathBuf>,
    pub json: String,
    pub all: bool,
    pub quiet: bool,
    /// In-memory initrd appended after `initrd` files (native ukigen flow).
    pub initrd_mem: Option<Vec<u8>>,
    /// Write the output durably (fsync), used when writing to the ESP.
    pub durable: bool,
}

pub fn finalize(mut ns: Ns) -> Result<Config, Fail> {
    if ns.positional.iter().any(|p| p.starts_with('-') && p != "-") {
        let bad = ns.positional.iter().find(|p| p.starts_with('-')).unwrap();
        return Err(fail(format!(
            "Unknown option: {}",
            bad.split('=').next().unwrap()
        )));
    }
    apply_config(&mut ns)?;
    let mut c = Config {
        json: ns.get("json").unwrap_or("off").to_string(),
        all: ns.flag("all").unwrap_or(false),
        summary: ns.flag("summary").unwrap_or(false),
        sb_certdir: ns
            .get("sb_certdir")
            .unwrap_or("/etc/pki/pesign")
            .to_string(),
        ..Default::default()
    };
    let p = |s: &str| PathBuf::from(s);
    c.linux = ns.get("linux").map(p);
    c.initrd = ns.list("initrd").iter().map(|s| p(s)).collect();
    let verbs = ["build", "genkey", "inspect", "completion"];
    if ns.positional.first().map(String::as_str) == Some("inspect") {
        c.verb = "inspect".into();
        c.files = ns.positional[1..].to_vec();
        if c.files.is_empty() {
            return Err(fail("file(s) to inspect must be specified"));
        }
        if c.files.len() > 1 && c.json != "off" {
            return Err(fail("JSON output is not allowed with multiple files"));
        }
    } else if ns.positional.len() == 1 && verbs.contains(&ns.positional[0].as_str()) {
        c.verb = ns.positional[0].clone();
    } else if c.linux.is_some() || !c.initrd.is_empty() {
        return Err(fail(
            "--linux=/--initrd= options cannot be used with positional arguments",
        ));
    } else {
        eprintln!("Assuming obsolete command line syntax with no verb. Please use 'build'.");
        if let Some(l) = ns.positional.first() {
            c.linux = Some(p(l));
        }
        c.initrd.extend(ns.positional.iter().skip(1).map(|s| p(s)));
        c.verb = "build".into();
    }

    // PCR signing options (validated like ukify's finalize_options)
    let opt_list = |k: &str| ns.has_list(k).then(|| ns.list(k).to_vec());
    c.pcr_private_keys = ns.list("pcr_private_keys").to_vec();
    c.pcr_public_keys = opt_list("pcr_public_keys");
    c.pcr_certificates = opt_list("pcr_certificates");
    c.policyrefs = opt_list("policyrefs");
    c.measure = ns.flag("measure").unwrap_or(false);
    c.policy_digest = ns.flag("policy_digest").unwrap_or(false);
    c.sign_initrd_pcrs = ns.flag("sign_initrd_pcrs").unwrap_or(false);
    c.sign_profiles = ns.list("sign_profiles").to_vec();
    if let Some(groups) = opt_list("phase_path_groups") {
        let known = ["enter-initrd", "leave-initrd", "sysinit", "ready", "shutdown", "final"];
        let mut out = Vec::new();
        for g in groups {
            let paths: Vec<String> = g.trim().trim_end_matches(',').split([',', ' ', '\t']).filter(|p| !p.is_empty()).map(String::from).collect();
            for path in &paths {
                if let Some(ph) = path.split(':').find(|ph| !known.contains(ph)) {
                    return Err(usage(format!("argument --phases: Unknown boot phase '{ph}' (path='{path}')")));
                }
            }
            out.push(paths);
        }
        c.phase_groups = Some(out);
    }
    if let Some(b) = ns.get("pcr_banks") {
        let b = b.trim().trim_end_matches(',').trim_end();
        if !b.is_empty() {
            let v: Vec<String> = b.split(|ch: char| ch == ',' || ch.is_whitespace()).map(|x| x.trim().to_string()).collect();
            if v.iter().any(|x| x.is_empty()) && !b.contains(", ") {
                return Err(usage(format!("argument --pcr-banks: Empty entry in PCR bank list '{b}'")));
            }
            c.pcr_banks = v.into_iter().filter(|x| !x.is_empty()).collect();
        }
    }
    let n_cert = c.pcr_certificates.as_ref().map(Vec::len);
    let n_pub = c.pcr_public_keys.as_ref().map(Vec::len);
    let n_priv = ns.has_list("pcr_private_keys").then_some(c.pcr_private_keys.len());
    let n_phase = c.phase_groups.as_ref().map(Vec::len);
    let n_ref = c.policyrefs.as_ref().map(Vec::len);
    if c.policy_digest && n_priv.is_some() {
        return Err(fail("--pcr-private-key= cannot be specified with --policy-digest"));
    }
    if c.policy_digest && n_pub != Some(1) && n_cert != Some(1) {
        return Err(fail("--policy-digest requires exactly one --pcr-public-key= or --pcr-certificate="));
    }
    if n_pub.is_some() && n_priv.is_some() && n_pub != n_priv {
        return Err(fail("--pcr-public-key= specifications must match --pcr-private-key="));
    }
    if n_cert.is_some() && n_priv.is_some() && n_cert != n_priv {
        return Err(fail("--pcr-certificate= specifications must match --pcr-private-key="));
    }
    if n_pub.is_some() && n_cert.is_some() {
        return Err(fail("--pcr-public-key= and --pcr-certificate= cannot be used at the same time"));
    }
    if c.policy_digest {
        if n_phase.is_some() && n_ref.is_some() && n_phase != n_ref {
            return Err(fail("--phases= specifications must match --policyref= with --policy-digest"));
        }
    } else {
        if n_phase.is_some() && n_phase != n_priv {
            return Err(fail("--phases= specifications must match --pcr-private-key="));
        }
        if n_ref.is_some() && n_ref != n_priv {
            return Err(fail("--policyref= specifications must match --pcr-private-key="));
        }
    }
    if c.sign_initrd_pcrs && !(n_priv.is_some_and(|n| n > 0) || c.policy_digest) {
        return Err(fail("--sign-initrd-pcrs requires --pcr-private-key= or --policy-digest"));
    }
    if (ns.get("signing_engine").is_some() || ns.get("signing_provider").is_some() || ns.get("certificate_provider").is_some())
        && (n_priv.is_some() || c.policy_digest)
    {
        return Err(fail("OpenSSL engines/providers are not supported for PCR signing in ukigen; use PEM key files"));
    }
    c.join_pcrsig = ns.get("join_pcrsig").map(PathBuf::from);
    c.pcrsig = match resolve_at(ns.get("pcrsig")) {
        Some(Content::File(f)) => Some(std::fs::read_to_string(&f).map_err(|e| fail(format!("{}: {e}", f.display())))?),
        Some(Content::Text(t)) => Some(t),
        _ => None,
    };
    if c.pcrsig.is_some() != c.join_pcrsig.is_some() {
        return Err(fail(if c.pcrsig.is_some() { "--pcrsig requires --join-pcrsig" } else { "--join-pcrsig requires --pcrsig" }));
    }
    #[cfg(not(feature = "systemd"))]
    if c.measure || c.policy_digest || c.sign_initrd_pcrs || n_priv.is_some_and(|n| n > 0) || n_pub.is_some() || n_cert.is_some() || c.pcrsig.is_some() {
        return Err(fail(format!("PCR measurement/signing (systemd-measure) is not available: ukigen was {NO_SYSTEMD}")));
    }

    c.cmdline = match resolve_at(ns.get("cmdline")) {
        Some(Content::Text(t)) => Some(Content::Text(
            t.split_whitespace().collect::<Vec<_>>().join(" "),
        )),
        other => other,
    };
    c.os_release = match resolve_at(ns.get("os_release")) {
        Some(Content::Text(t)) if t.is_empty() => None,
        None if c.linux.is_some() => {
            let pp = Path::new("/etc/os-release");
            Some(Content::File(if pp.exists() {
                pp.into()
            } else {
                "/usr/lib/os-release".into()
            }))
        }
        other => other,
    };
    c.efi_arch = match ns.get("efi_arch") {
        Some(a) => a.to_string(),
        None => guess_efi_arch()?,
    };
    c.stub = Some(match ns.get("stub") {
        Some(s) => p(s),
        None => default_stub(&c.efi_arch, c.linux.is_some()),
    });
    c.signing_engine = ns.get("signing_engine").map(String::from);
    c.signing_provider = ns.get("signing_provider").map(String::from);
    c.certificate_provider = ns.get("certificate_provider").map(String::from);
    c.signtool = ns.get("signtool").map(String::from);
    c.sb_key = ns.get("sb_key").map(String::from);
    c.sb_cert = ns.get("sb_cert").map(String::from);
    c.sb_cert_name = ns.get("sb_cert_name").map(String::from);
    c.sb_cert_common_name = ns.get("sb_cert_common_name").map(String::from);
    c.sb_cert_validity = match ns.get("sb_cert_validity") {
        Some(v) => v.parse().map_err(|_| usage(format!("argument --secureboot-certificate-validity: invalid int value: '{v}'")))?,
        None => 3650,
    };
    if c.signing_engine.is_some() && c.signing_provider.is_some() {
        return Err(fail(
            "Only one of --signing-engine= and --signing-provider= may be specified",
        ));
    }
    match (c.sb_key.is_some(), c.sb_cert.is_some()) {
        (true, false) | (false, true) => {
            return Err(fail(
                "--secureboot-private-key= and --secureboot-certificate= must be specified together",
            ));
        }
        (true, true) => {
            if let Some(t) = &c.signtool {
                if t != "sbsign" && t != "systemd-sbsign" {
                    return Err(fail(format!(
                        "Cannot provide --signtool={t} with --secureboot-private-key= and --secureboot-certificate="
                    )));
                }
            } else {
                c.signtool = Some("sbsign".into());
            }
        }
        (false, false) => {
            if c.sb_cert_name.is_some() {
                if let Some(t) = &c.signtool
                    && t != "pesign"
                {
                    return Err(fail(format!(
                        "Cannot provide --signtool={t} with --secureboot-certificate-name="
                    )));
                }
                c.signtool = Some("pesign".into());
            }
        }
    }
    #[cfg(not(feature = "systemd"))]
    if c.signtool.as_deref() == Some("systemd-sbsign") {
        return Err(fail(format!("--signtool=systemd-sbsign is not available: ukigen was {NO_SYSTEMD}; use sbsign or pesign")));
    }
    if c.signing_provider.is_some() && c.signtool.as_deref() != Some("systemd-sbsign") {
        return Err(fail(
            "--signing-provider= can only be used with --signtool=systemd-sbsign",
        ));
    }
    if c.certificate_provider.is_some() && c.signtool.as_deref() != Some("systemd-sbsign") {
        return Err(fail(
            "--certificate-provider= can only be used with --signtool=systemd-sbsign",
        ));
    }
    c.sign_kernel = ns.flag("sign_kernel");
    if c.sign_kernel == Some(true) && c.sb_key.is_none() && c.sb_cert_name.is_none() {
        return Err(fail(
            "--sign-kernel requires either --secureboot-private-key= and --secureboot-certificate= (for sbsign) or --secureboot-certificate-name= (for pesign) to be specified",
        ));
    }
    c.profile = match resolve_at(ns.get("profile")) {
        Some(Content::File(f)) => {
            Some(std::fs::read_to_string(&f).map_err(|e| fail(format!("{}: {e}", f.display())))?)
        }
        Some(Content::Text(t)) => Some(t),
        _ => None,
    };
    c.join_profiles = ns.list("join_profiles").iter().map(|s| p(s)).collect();
    if !c.join_profiles.is_empty() && c.profile.is_none() {
        c.profile = Some("ID=main".into());
    }
    c.efifw = ns.list("efifw").iter().map(|s| p(s)).collect();
    c.microcode = ns.get("microcode").map(p);
    c.splash = ns.get("splash").map(p);
    c.devicetree = ns.get("devicetree").map(p);
    c.devicetree_auto = ns.list("devicetree_auto").iter().map(|s| p(s)).collect();
    c.hwids = ns.get("hwids").map(String::from);
    c.uname = ns.get("uname").map(String::from);
    c.sbat = ns.list("sbat").to_vec();
    c.pcrpkey = ns.get("pcrpkey").map(p);
    c.sections = ns.list("sections").to_vec();
    c.tools = ns.list("tools").iter().map(|s| p(s)).collect();
    c.output = ns.get("output").map(p);
    if c.pcrsig.is_some()
        && (c.linux.is_some()
            || !c.initrd.is_empty()
            || c.profile.is_some()
            || !c.join_profiles.is_empty()
            || c.microcode.is_some()
            || !c.sbat.is_empty()
            || c.uname.is_some()
            || ns.get("os_release").is_some()
            || c.cmdline.is_some()
            || c.hwids.is_some()
            || c.splash.is_some()
            || c.devicetree.is_some()
            || !c.devicetree_auto.is_empty()
            || !c.pcr_private_keys.is_empty()
            || c.pcr_public_keys.is_some()
            || c.pcr_certificates.is_some())
    {
        return Err(fail("--pcrsig and --join-pcrsig cannot be used with other sections"));
    }
    if c.verb == "build" && c.output.is_none() {
        let Some(l) = &c.linux else {
            return Err(fail("--output= must be specified when building a PE addon"));
        };
        let suffix = if c.sb_key.is_some() || c.sb_cert_name.is_some() {
            ".efi"
        } else {
            ".unsigned.efi"
        };
        let name = l
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        c.output = Some(PathBuf::from(format!("{name}{suffix}")));
    }
    Ok(c)
}

pub fn default_stub(efi_arch: &str, linux: bool) -> PathBuf {
    let kind = if linux { "linux" } else { "addon" };
    // ukigen's own stub first (no systemd needed), then systemd-stub
    let ours = PathBuf::from(format!("/usr/lib/ukigen/{kind}{efi_arch}.efi.stub"));
    if ours.exists() {
        return ours;
    }
    PathBuf::from(format!("/usr/lib/systemd/boot/efi/{kind}{efi_arch}.efi.stub"))
}

/// Loaded bytes: mmapped file or owned buffer.
pub enum Blob {
    Map(Mmap),
    Vec(Vec<u8>),
}

impl Blob {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Blob::Map(m) => m,
            Blob::Vec(v) => v,
        }
    }
}

pub fn load(path: &Path) -> Result<Blob, Fail> {
    let f = File::open(path).map_err(|e| {
        fail(format!(
            "[Errno {}] {}: '{}'",
            e.raw_os_error().unwrap_or(0),
            util::strerror(&e),
            path.display()
        ))
    })?;
    let len = f.metadata()?.len();
    if len == 0 {
        return Ok(Blob::Vec(Vec::new()));
    }
    // populate: fault every page in up front. Writing from unfaulted mapped pages makes the
    // kernel retry the copy page by page, which costs ~20x on vfat (the ESP).
    // SAFETY: inputs are not expected to change while we run; worst case is a corrupt output.
    let m = unsafe { memmap2::MmapOptions::new().populate().map(&f) }
        .map_err(|e| fail(format!("{}: {e}", path.display())))?;
    Ok(Blob::Map(m))
}

fn content_blob(c: &Content) -> Result<Blob, Fail> {
    Ok(match c {
        Content::Text(t) => Blob::Vec(t.clone().into_bytes()),
        Content::Bytes(b) => Blob::Vec(b.clone()),
        Content::File(p) => load(p)?,
    })
}

fn find_tool(name: &str, fallback: Option<&str>, tools: &[PathBuf]) -> Result<String, Fail> {
    for d in tools {
        let t = d.join(name);
        if t.exists() {
            return Ok(t.to_string_lossy().into_owned());
        }
    }
    if util::which(name).is_some() {
        return Ok(name.into());
    }
    match fallback {
        Some(f) => Ok(f.into()),
        None => Err(fail(format!(
            "{name}, required for signing, is not installed"
        ))),
    }
}

fn run(cmd: &mut Command) -> Result<(), Fail> {
    eprintln!("+ {}", util::shell_join(cmd));
    let st = cmd
        .status()
        .map_err(|e| fail(format!("{}: {e}", cmd.get_program().to_string_lossy())))?;
    if !st.success() {
        return Err(fail(format!(
            "Command '{}' returned non-zero exit status {}.",
            util::shell_join(cmd),
            st.code().unwrap_or(-1)
        )));
    }
    Ok(())
}

fn sign(c: &Config, input: &Path, output: &Path) -> Result<(), Fail> {
    match c.signtool.as_deref() {
        Some("sbsign") => {
            let tool = find_tool("sbsign", None, &c.tools)?;
            let mut cmd = Command::new(tool);
            cmd.arg("--key")
                .arg(c.sb_key.as_ref().unwrap())
                .arg("--cert")
                .arg(c.sb_cert.as_ref().unwrap());
            if let Some(e) = &c.signing_engine {
                cmd.arg("--engine").arg(e);
            }
            cmd.arg(input).arg("--output").arg(output);
            run(&mut cmd)
        }
        Some("pesign") => {
            let tool = find_tool("pesign", None, &c.tools)?;
            let mut cmd = Command::new(tool);
            cmd.args([
                "-s",
                "--force",
                "-n",
                &c.sb_certdir,
                "-c",
                c.sb_cert_name.as_ref().unwrap(),
            ]);
            cmd.arg("-i").arg(input).arg("-o").arg(output);
            run(&mut cmd)
        }
        Some("systemd-sbsign") => {
            let tool = find_tool(
                "systemd-sbsign",
                Some("/usr/lib/systemd/systemd-sbsign"),
                &c.tools,
            )?;
            let mut cmd = Command::new(tool);
            cmd.arg("sign")
                .arg("--private-key")
                .arg(c.sb_key.as_ref().unwrap())
                .arg("--certificate")
                .arg(c.sb_cert.as_ref().unwrap());
            if let Some(e) = &c.signing_engine {
                cmd.arg("--private-key-source").arg(format!("engine:{e}"));
            }
            if let Some(p) = &c.signing_provider {
                cmd.arg("--private-key-source").arg(format!("provider:{p}"));
            }
            if let Some(p) = &c.certificate_provider {
                cmd.arg("--certificate-source").arg(format!("provider:{p}"));
            }
            cmd.arg(input).arg("--output").arg(output);
            run(&mut cmd)
        }
        other => Err(fail(format!("Invalid sign tool: {other:?}"))),
    }
}

/// Is the PE unsigned (so the kernel should be signed)? Uses the security directory natively.
fn pe_is_unsigned(d: &[u8]) -> bool {
    Pe::parse(d)
        .ok()
        .and_then(|pe| pe.data_dir(d, 4).map(|(_, rva, _)| rva == 0))
        .unwrap_or(true)
}

struct Sec {
    name: String,
    blob: Blob,
}

fn add_section(list: &mut Vec<Sec>, s: Sec) -> Result<(), Fail> {
    let start = list
        .iter()
        .rposition(|x| x.name == ".profile")
        .map_or(0, |i| i + 1);
    if list[start..]
        .iter()
        .any(|x| x.name == s.name && x.name != ".dtbauto" && x.name != ".efifw")
    {
        return Err(fail(format!("Duplicate section {}", s.name)));
    }
    list.push(s);
    Ok(())
}

fn check_splash(p: &Path) -> Result<(), Fail> {
    let b = load(p)?;
    let d = b.bytes();
    if d.len() < 26 || &d[0..2] != b"BM" {
        return Err(fail(format!(
            "cannot identify image file '{}'",
            p.display()
        )));
    }
    let w = i32::from_le_bytes(d[18..22].try_into().unwrap());
    let h = i32::from_le_bytes(d[22..26].try_into().unwrap()).unsigned_abs();
    eprintln!("Splash image {} is {w}×{h} pixels", p.display());
    Ok(())
}

fn check_inputs(c: &Config) -> Result<(), Fail> {
    let mut paths: Vec<&Path> = Vec::new();
    paths.extend(c.linux.as_deref());
    paths.extend(c.initrd.iter().map(|p| p.as_path()));
    paths.extend(c.microcode.as_deref());
    paths.extend(c.splash.as_deref());
    paths.extend(c.devicetree.as_deref());
    paths.extend(c.devicetree_auto.iter().map(|p| p.as_path()));
    paths.extend(c.stub.as_deref());
    paths.extend(c.pcrpkey.as_deref());
    paths.extend(c.join_profiles.iter().map(|p| p.as_path()));
    paths.extend(c.efifw.iter().map(|p| p.as_path()));
    if let Some(Content::File(f)) = &c.os_release {
        paths.push(f);
    }
    if let Some(Content::File(f)) = &c.cmdline {
        paths.push(f);
    }
    for p in paths {
        if p.is_dir() {
            std::fs::read_dir(p).map_err(|e| fail(format!("{}: {e}", p.display())))?;
        } else {
            File::open(p).map_err(|e| {
                fail(format!(
                    "[Errno {}] {}: '{}'",
                    e.raw_os_error().unwrap_or(0),
                    util::strerror(&e),
                    p.display()
                ))
            })?;
        }
    }
    if let Some(s) = &c.splash {
        check_splash(s)?;
    }
    Ok(())
}

fn join_initrds(paths: &[PathBuf]) -> Result<Option<Blob>, Fail> {
    match paths.len() {
        0 => Ok(None),
        1 => Ok(Some(load(&paths[0])?)),
        _ => {
            let mut v = Vec::new();
            for p in paths {
                let b = load(p)?;
                v.extend_from_slice(b.bytes());
                v.resize(ukigen_pe::round_up(v.len(), 4), 0);
            }
            Ok(Some(Blob::Vec(v)))
        }
    }
}


/// Build a UKI (or addon). Returns the output path.
pub fn make_uki(c: &mut Config) -> Result<PathBuf, Fail> {
    let output = c.output.clone().expect("output set in finalize");
    let sign_args = c.sb_key.is_some() || c.sb_cert_name.is_some();
    let tmpdir = util::TempDir::new()?;

    // Kernel: decompress if not a PE (e.g. arm64 Image.gz), then optionally sign.
    let mut linux: Option<(PathBuf, Blob)> = None;
    if let Some(l) = &c.linux {
        let blob = load(l)?;
        let blob = if Pe::parse(blob.bytes()).is_err() {
            match decompress::maybe_decompress(blob.bytes()) {
                Ok(Some(d)) => {
                    eprintln!(
                        "{} is compressed and cannot be loaded by UEFI, decompressing",
                        l.display()
                    );
                    Blob::Vec(d)
                }
                Ok(None) => blob,
                Err(_) => {
                    eprintln!(
                        "{} is not a valid PE file and cannot be decompressed either",
                        l.display()
                    );
                    blob
                }
            }
        } else {
            blob
        };
        linux = Some((l.clone(), blob));
    }
    if let (Some((lpath, lblob)), true) = (&mut linux, sign_args) {
        let sign_kernel = match c.sign_kernel {
            Some(v) => v,
            None => pe_is_unsigned(lblob.bytes()),
        };
        if sign_kernel {
            let unsigned = tmpdir.path().join("linux-unsigned");
            std::fs::write(&unsigned, lblob.bytes())?;
            let signed = tmpdir.path().join("linux-signed");
            sign(c, &unsigned, &signed)?;
            *lblob = load(&signed)?;
            *lpath = signed;
        }
    }

    if c.uname.is_none()
        && let Some((_, lb)) = &linux
    {
        eprintln!("Kernel version not specified, starting autodetection 😖.");
        c.uname = uname::scrape(lb.bytes(), true);
    }

    if let (Some(sigs), Some(uki)) = (c.pcrsig.clone(), c.join_pcrsig.clone()) {
        return join_pcrsig(c, &uki, &sigs, &output);
    }
    let stub_path = c.stub.clone().expect("stub");
    let stub = load(&stub_path)?;
    let initrd = match (join_initrds(&c.initrd)?, c.initrd_mem.take()) {
        (None, None) => None,
        (Some(b), None) => Some(b),
        (None, Some(m)) => Some(Blob::Vec(m)),
        (Some(b), Some(m)) => {
            let mut v = b.bytes().to_vec();
            v.resize(ukigen_pe::round_up(v.len(), 4), 0);
            v.extend_from_slice(&m);
            Some(Blob::Vec(v))
        }
    };

    let hwids = match c.hwids.as_deref() {
        Some("") => None,
        Some(d) => Some(sections::parse_hwid_dir(Path::new(d)).map_err(fail)?),
        None => {
            let d = PathBuf::from(format!("/usr/lib/systemd/boot/hwids/{}", c.efi_arch));
            if d.is_dir() {
                eprintln!("Automatically building .hwids section from {}", d.display());
                Some(sections::parse_hwid_dir(&d).map_err(fail)?)
            } else {
                None
            }
        }
    };

    let mut secs: Vec<Sec> = Vec::new();
    if let Some(p) = c.profile.as_ref().filter(|_| c.join_profiles.is_empty()) {
        add_section(
            &mut secs,
            Sec {
                name: ".profile".into(),
                blob: Blob::Vec(p.clone().into_bytes()),
            },
        )?;
    }
    let push = |secs: &mut Vec<Sec>, name: &str, b: Option<Blob>| -> Result<(), Fail> {
        // ukify skips empty contents (falsy)
        if let Some(b) = b {
            add_section(
                secs,
                Sec {
                    name: name.into(),
                    blob: b,
                },
            )?;
        }
        Ok(())
    };
    let nonempty = |c: &Option<Content>| -> Result<Option<Blob>, Fail> {
        match c {
            Some(Content::Text(t)) if t.is_empty() => Ok(None),
            Some(x) => Ok(Some(content_blob(x)?)),
            None => Ok(None),
        }
    };
    push(&mut secs, ".osrel", nonempty(&c.os_release)?)?;
    push(&mut secs, ".cmdline", nonempty(&c.cmdline)?)?;
    push(
        &mut secs,
        ".dtb",
        c.devicetree.as_deref().map(load).transpose()?,
    )?;
    for d in &c.devicetree_auto {
        push(&mut secs, ".dtbauto", Some(load(d)?))?;
    }
    push(
        &mut secs,
        ".hwids",
        hwids.filter(|h| !h.is_empty()).map(Blob::Vec),
    )?;
    push(
        &mut secs,
        ".uname",
        c.uname
            .clone()
            .filter(|u| !u.is_empty())
            .map(|u| Blob::Vec(u.into_bytes())),
    )?;
    push(
        &mut secs,
        ".splash",
        c.splash.as_deref().map(load).transpose()?,
    )?;
    let pcrpkey: Option<Blob> = match &c.pcrpkey {
        Some(p) => Some(load(p)?),
        None => derive_pcrpkey(c)?.map(|pem| Blob::Vec(pem.into_bytes())),
    };
    push(&mut secs, ".pcrpkey", pcrpkey)?;
    let linux_path = linux.as_ref().map(|(p, _)| p.clone());
    let linux_blob = linux.map(|(_, b)| b);
    // remember where .linux lands: its .sbat is merged from the section list below
    let linux_idx = if let Some(b) = linux_blob {
        push(&mut secs, ".linux", Some(b))?;
        Some(secs.len() - 1)
    } else {
        None
    };
    push(&mut secs, ".initrd", initrd)?;
    for fw in &c.efifw {
        push(
            &mut secs,
            ".efifw",
            Some(Blob::Vec(sections::parse_efifw_dir(fw).map_err(fail)?)),
        )?;
    }
    push(
        &mut secs,
        ".ucode",
        c.microcode.as_deref().map(load).transpose()?,
    )?;

    // --section extras are not measured (systemd-measure doesn't know them)
    let n_unmeasured_start = (secs.len(), secs.len() + c.sections.len());
    for spec in &c.sections {
        let mut it = spec.split(':');
        let (name, contents) = match (it.next(), it.next(), it.next()) {
            (Some(n), Some(v), None) => (n, v),
            (Some(_), Some(_), Some(_)) => {
                return Err(fail(format!(
                    "Cannot parse section spec (extraneous parameters): '{spec}'"
                )));
            }
            _ => {
                return Err(fail(format!(
                    "Cannot parse section spec (name or contents missing): '{spec}'"
                )));
            }
        };
        if !name.is_ascii() || name.chars().any(|ch| ch.is_control()) {
            return Err(fail(format!("Bad section name: '{name}'")));
        }
        if name.len() > 8 {
            return Err(fail(format!("Section name too long: '{name}'")));
        }
        let blob = match contents.strip_prefix('@') {
            Some(p) => load(Path::new(p))?,
            None => Blob::Vec(contents.as_bytes().to_vec()),
        };
        add_section(
            &mut secs,
            Sec {
                name: name.into(),
                blob,
            },
        )?;
    }

    if !c.join_profiles.is_empty() || c.profile.is_none() {
        let (pes, default): (Vec<(&Path, &[u8])>, &str) = match linux_idx {
            Some(i) => (
                vec![
                    (stub_path.as_path(), stub.bytes()),
                    (linux_path.as_deref().unwrap(), secs[i].blob.bytes()),
                ],
                STUB_SBAT,
            ),
            None => (vec![], ADDON_SBAT),
        };
        let texts = if c.sbat.is_empty() {
            vec![default.to_string()]
        } else {
            c.sbat.clone()
        };
        let merged = sections::merge_sbat(&pes, &texts)?;
        add_section(
            &mut secs,
            Sec {
                name: ".sbat".into(),
                blob: Blob::Vec(merged.into_bytes()),
            },
        )?;
    }
    if let (Some(p), false) = (&c.profile, c.join_profiles.is_empty()) {
        add_section(
            &mut secs,
            Sec {
                name: ".profile".into(),
                blob: Blob::Vec(p.clone().into_bytes()),
            },
        )?;
    }

    // PCR measurement and signing (base profile)
    let mut combined_sigs = String::from("{}");
    let sign_this = |profile: Option<&str>| c.sign_profiles.is_empty() || profile.and_then(env_id).is_some_and(|id| c.sign_profiles.contains(&id));
    if c.pcrsig.is_none() && (!c.join_profiles.is_empty() || c.profile.is_none()) && sign_this(c.profile.as_deref()) {
        combined_sigs = measure_and_sign(c, &mut secs, 0, n_unmeasured_start, linux_idx.is_some())?;
    }

    // Additional profiles
    let mut to_import = vec![
        ".linux", ".osrel", ".cmdline", ".initrd", ".efifw", ".ucode", ".splash", ".dtb", ".uname",
        ".sbat", ".profile",
    ];
    if c.os_release.is_none() {
        to_import.retain(|n| *n != ".osrel");
    }
    for prof in &c.join_profiles {
        let prev_len = secs.len();
        let b = load(prof)?;
        let pe = Pe::parse(b.bytes()).map_err(|e| fail(format!("{}: {e}", prof.display())))?;
        let names: Vec<&str> = pe
            .sections
            .iter()
            .map(|s| s.name.as_str())
            .filter(|n| to_import.contains(n))
            .collect();
        if names.is_empty() {
            return Err(fail(format!(
                "Found no valid sections in PE profile binary {}",
                prof.display()
            )));
        }
        if names[0] != ".profile" {
            return Err(fail(format!(
                "Expected .profile section as first valid section in PE profile binary {} but got {}",
                prof.display(),
                names[0]
            )));
        }
        if names.iter().filter(|n| **n == ".profile").count() > 1 {
            return Err(fail(format!(
                "Profile PE binary {} contains multiple .profile sections",
                prof.display()
            )));
        }
        for s in pe
            .sections
            .iter()
            .filter(|s| to_import.contains(&s.name.as_str()))
        {
            let data = pe.section_data(b.bytes(), s).to_vec();
            eprintln!(
                "Copying section '{}' from '{}': {} bytes",
                s.name,
                prof.display(),
                data.len()
            );
            add_section(
                &mut secs,
                Sec {
                    name: s.name.clone(),
                    blob: Blob::Vec(data),
                },
            )?;
        }
        if !c.sign_profiles.is_empty() {
            let id = secs[prev_len..].iter().find(|s| s.name == ".profile").and_then(|s| env_id(&String::from_utf8_lossy(s.blob.bytes())));
            if !id.as_ref().is_some_and(|i| c.sign_profiles.contains(i)) {
                eprintln!("Not signing expected PCR measurements for \"{}\" profile", id.unwrap_or_default());
                continue;
            }
        }
        let sigs = measure_and_sign(c, &mut secs, prev_len, n_unmeasured_start, linux_idx.is_some())?;
        if sigs != "{}" && !sigs.is_empty() {
            let a: serde_json::Value = serde_json::from_str(&combined_sigs).unwrap_or_default();
            let b: serde_json::Value = serde_json::from_str(&sigs).unwrap_or_default();
            combined_sigs = merge_sig_json(&[a, b]);
        }
    }
    let unsigned_out = if sign_args { tmpdir.path().join("uki") } else { output.clone() };
    let new: Vec<NewSection> = secs
        .iter()
        .map(|s| NewSection::new(s.name.clone(), Data::Borrowed(s.blob.bytes())))
        .collect();
    let image =
        ukigen_pe::add_sections(stub.bytes(), new, false).map_err(|e| fail(e.to_string()))?;
    util::write_atomic(
        &unsigned_out,
        |w| image.write_to(w),
        c.durable && !sign_args,
    )?;
    drop(image);

    if sign_args {
        // sign next to the output, then rename over it: never a half-written UKI on the ESP
        let signed = util::sibling_temp(&output)?;
        let r = sign(c, &unsigned_out, &signed)
            .and_then(|_| util::chmod_exec_umask(&signed).map_err(Fail::from))
            .and_then(|_| util::commit_temp(&signed, &output, c.durable).map_err(Fail::from));
        if r.is_err() {
            let _ = std::fs::remove_file(&signed);
        }
        r?;
    }
    if c.policy_digest {
        println!("{combined_sigs}");
    }
    if !c.quiet {
        eprintln!(
            "Wrote {} {}",
            if sign_args { "signed" } else { "unsigned" },
            output.display()
        );
    }
    Ok(output)
}

fn env_id(text: &str) -> Option<String> {
    text.lines().find_map(|l| l.strip_prefix("ID=")).map(|v| v.trim().trim_matches(['"', '\'']).to_string())
}

#[cfg(not(feature = "systemd"))]
fn derive_pcrpkey(_: &Config) -> Result<Option<String>, Fail> {
    Ok(None)
}
#[cfg(not(feature = "systemd"))]
fn measure_and_sign(_: &Config, _: &mut Vec<Sec>, _: usize, _: (usize, usize), _: bool) -> Result<String, Fail> {
    Ok(String::new())
}
#[cfg(not(feature = "systemd"))]
fn join_pcrsig(_: &Config, _: &Path, _: &str, _: &Path) -> Result<PathBuf, Fail> {
    Err(fail(NO_SYSTEMD))
}
#[cfg(not(feature = "systemd"))]
fn genkey(_: &Config) -> Result<(), Fail> {
    Err(fail(format!("genkey is not available: ukigen was {NO_SYSTEMD} (use openssl to make keys)")))
}

#[cfg(feature = "systemd")]
/// .pcrpkey content when not given: the single public key/certificate, else derived from
/// the single private key (what `systemd-keyutil extract-public` prints).
fn derive_pcrpkey(c: &Config) -> Result<Option<String>, Fail> {
    let read = |p: &str| std::fs::read_to_string(p).map_err(|e| fail(format!("{p}: {e}")));
    if let Some([p]) = c.pcr_public_keys.as_deref() {
        return Ok(Some(read(p)?));
    }
    if let Some([p]) = c.pcr_certificates.as_deref() {
        return Ok(Some(measure::load_public_key(&read(p)?).map_err(fail)?.pem()));
    }
    if let [p] = c.pcr_private_keys.as_slice() {
        return Ok(Some(measure::load_private_key(&read(p)?).map_err(fail)?.public().pem()));
    }
    Ok(None)
}

#[cfg(feature = "systemd")]
const MEASURED: [&str; 12] = [".osrel", ".cmdline", ".dtb", ".dtbauto", ".hwids", ".uname", ".splash", ".pcrpkey", ".linux", ".initrd", ".ucode", ".profile"];

#[cfg(feature = "systemd")]
/// Port of ukify's call_systemd_measure: --measure / --policy-digest output and .pcrsig.
fn measure_and_sign(c: &Config, secs: &mut Vec<Sec>, profile_start: usize, extras: (usize, usize), has_linux: bool) -> Result<String, Fail> {
    let is_measured = |i: usize, name: &str| {
        if i >= profile_start && profile_start > 0 {
            return true; // imported profile sections
        }
        if (extras.0..extras.1).contains(&i) {
            return false;
        }
        MEASURED.contains(&name) || (name == ".sbat" && has_linux)
    };
    // unique sections to measure (later duplicates replace earlier ones, like a dict)
    let mut unique: Vec<(String, usize)> = Vec::new();
    for (i, sct) in secs.iter().enumerate().skip(profile_start) {
        if sct.name == ".dtbauto" || !is_measured(i, &sct.name) {
            continue;
        }
        match unique.iter_mut().find(|(n, _)| *n == sct.name) {
            Some(e) => e.1 = i,
            None => unique.push((sct.name.clone(), i)),
        }
    }
    if profile_start != 0 {
        for (i, sct) in secs.iter().enumerate() {
            if sct.name == ".profile" {
                break;
            }
            if is_measured(i, &sct.name) && sct.name != ".dtbauto" && !unique.iter().any(|(n, _)| *n == sct.name) {
                unique.push((sct.name.clone(), i));
            }
        }
    }
    let dtbautos: Vec<Option<usize>> = {
        let v: Vec<usize> = (profile_start..secs.len()).filter(|&i| secs[i].name == ".dtbauto").collect();
        if v.is_empty() { vec![None] } else { v.into_iter().map(Some).collect() }
    };
    let banks = measure::normalize_banks(&c.pcr_banks).map_err(fail)?;
    let mut combined = String::new();
    let mut new_pcrsig: Option<String> = None;

    if c.measure || c.policy_digest {
        let mut groups = Vec::new();
        for d in &dtbautos {
            let mut to: Vec<(&str, &[u8])> = unique.iter().map(|(n, i)| (n.as_str(), secs[*i].blob.bytes())).collect();
            if let Some(di) = d {
                to.push((".dtbauto", secs[*di].blob.bytes()));
            }
            let policy_groups: Vec<(Vec<String>, String)> = if c.policy_digest {
                let phases = c.phase_groups.clone().unwrap_or_else(|| vec![vec![]]);
                let refs = c.policyrefs.clone().unwrap_or_else(|| vec![String::new()]);
                let n = phases.len().max(refs.len());
                let mut g: Vec<(Vec<String>, String)> =
                    (0..n).map(|k| (phases.get(k).cloned().unwrap_or_default(), refs.get(k).cloned().unwrap_or_default())).collect();
                if c.sign_initrd_pcrs {
                    g.push((vec!["enter-initrd".into()], "initrd".into()));
                }
                g
            } else {
                vec![(c.phase_groups.clone().unwrap_or_default().concat(), String::new())]
            };
            for (phases, pref) in policy_groups {
                let phases = measure::normalize_phases(&phases);
                if c.policy_digest {
                    let pk = match (&c.pcr_public_keys, &c.pcr_certificates) {
                        (Some(k), _) | (None, Some(k)) => Some(measure::load_public_key(&std::fs::read_to_string(&k[0])?).map_err(fail)?),
                        _ => None,
                    };
                    let r = (!pref.is_empty()).then_some(pref.as_str());
                    groups.push(measure::build_policy(&to, &banks, &phases, None, pk.as_ref(), r).map_err(fail)?);
                } else {
                    let v = measure::calculate(&to, &banks, &phases);
                    if c.json == "off" {
                        let (err, out) = measure::calculate_text(&v, &banks, &phases);
                        eprint!("{err}");
                        println!("{out}");
                    } else if c.json == "pretty" {
                        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                    } else {
                        println!("{v}");
                    }
                }
            }
        }
        if c.policy_digest {
            combined = measure::combine(&groups);
            // room for signatures added offline later (up to 4 KiB per digest, rsa4096)
            let n = combined.matches("\"pol\":").count();
            combined.push_str(&" ".repeat(1024 * n)); // ukify returns (and prints) the padded text
            new_pcrsig = Some(combined.clone());
        }
    }

    if !c.pcr_private_keys.is_empty() {
        let mut groups = Vec::new();
        let n = c.pcr_private_keys.len();
        // (private key, public key, certificate, phases, policyref)
        type KeyGroup = (String, Option<String>, Option<String>, Option<Vec<String>>, Option<String>);
        let mut key_groups: Vec<KeyGroup> = (0..n)
            .map(|k| {
                (
                    c.pcr_private_keys[k].clone(),
                    c.pcr_public_keys.as_ref().and_then(|v| v.get(k).cloned()),
                    c.pcr_certificates.as_ref().and_then(|v| v.get(k).cloned()),
                    c.phase_groups.as_ref().and_then(|v| v.get(k).cloned()),
                    c.policyrefs.as_ref().and_then(|v| v.get(k).cloned()),
                )
            })
            .collect();
        if c.sign_initrd_pcrs {
            let k0 = key_groups[0].clone();
            key_groups.push((k0.0, k0.1, k0.2, Some(vec!["enter-initrd".into()]), Some("initrd".into())));
        }
        for d in &dtbautos {
            let mut to: Vec<(&str, &[u8])> = unique.iter().map(|(n, i)| (n.as_str(), secs[*i].blob.bytes())).collect();
            if let Some(di) = d {
                to.push((".dtbauto", secs[*di].blob.bytes()));
            }
            for (priv_key, pub_key, cert, phases, pref) in &key_groups {
                let key = measure::load_private_key(&std::fs::read_to_string(priv_key)?).map_err(fail)?;
                let pk = match pub_key.as_ref().or(cert.as_ref()) {
                    Some(p) => measure::load_public_key(&std::fs::read_to_string(p)?).map_err(fail)?,
                    None => key.public(),
                };
                let phases = measure::normalize_phases(phases.as_deref().unwrap_or(&[]));
                groups.push(measure::build_policy(&to, &banks, &phases, Some(&key), Some(&pk), pref.as_deref()).map_err(fail)?);
            }
        }
        combined = measure::combine(&groups);
        new_pcrsig = Some(combined.clone());
    }
    if let Some(t) = new_pcrsig {
        add_section(secs, Sec { name: ".pcrsig".into(), blob: Blob::Vec(t.into_bytes()) })?;
    }
    Ok(combined)
}

#[cfg(not(feature = "systemd"))]
fn merge_sig_json(_: &[serde_json::Value]) -> String {
    unreachable!("no PCR signatures without the systemd feature")
}
#[cfg(feature = "systemd")]
fn merge_sig_json(parts: &[serde_json::Value]) -> String {
    let mut groups: Vec<std::collections::BTreeMap<&'static str, Vec<serde_json::Value>>> = Vec::new();
    for p in parts {
        let mut g = std::collections::BTreeMap::new();
        for b in ["sha1", "sha256", "sha384", "sha512"] {
            if let Some(a) = p[b].as_array() {
                g.insert(b, a.clone());
            }
        }
        groups.push(g);
    }
    measure::combine(&groups)
}

#[cfg(feature = "systemd")]
/// --pcrsig + --join-pcrsig: put offline signatures into an existing UKI's .pcrsig.
fn join_pcrsig(c: &Config, uki: &Path, sigs: &str, output: &Path) -> Result<PathBuf, Fail> {
    let b = load(uki)?;
    let pe = Pe::parse(b.bytes()).map_err(|e| fail(format!("{}: {e}", uki.display())))?;
    let sec = pe.section(".pcrsig").ok_or_else(|| fail(format!("{} has no .pcrsig section", uki.display())))?;
    let raw = pe.section_data(b.bytes(), sec);
    let text = String::from_utf8_lossy(raw);
    let mut j: serde_json::Value = serde_json::from_str(text.trim_end_matches(['\0', ' '])).map_err(|e| fail(format!(".pcrsig: {e}")))?;
    let input: serde_json::Value = serde_json::from_str(sigs).map_err(|e| fail(format!("--pcrsig: {e}")))?;
    if let (Some(banks), Some(ibanks)) = (j.as_object_mut(), input.as_object()) {
        for (bank, pols) in banks.iter_mut() {
            let Some(ipols) = ibanks.get(bank).and_then(|v| v.as_array()) else { continue };
            for pol in pols.as_array_mut().into_iter().flatten() {
                for ip in ipols {
                    let m = if pol.get("tbs").is_some() && ip.get("tbs").is_some() {
                        pol["tbs"] == ip["tbs"]
                    } else {
                        pol["pol"] == ip["pol"] && pol.get("ref") == ip.get("ref")
                    };
                    if m {
                        pol["sig"] = ip["sig"].clone();
                    }
                }
            }
        }
    }
    let encoded = measure::py_dumps_pub(&j);
    if encoded.len() > sec.size_of_raw_data as usize {
        return Err(fail(format!(
            "Not enough space in existing section .pcrsig of size {} to append new data of size {}",
            sec.size_of_raw_data,
            encoded.len()
        )));
    }
    let image = ukigen_pe::add_sections(b.bytes(), vec![NewSection::new(".pcrsig", Data::Owned(encoded.into_bytes()))], true)
        .map_err(|e| fail(e.to_string()))?;
    util::write_atomic(output, |w| image.write_to(w), c.durable)?;
    if !c.quiet {
        eprintln!("Wrote unsigned {}", output.display());
    }
    Ok(output.to_path_buf())
}

/// Refuse to overwrite existing keys, and refuse two outputs on the same path.
fn check_keys_nonexistent(c: &Config) -> Result<(), Fail> {
    let mut paths: Vec<(String, String)> = Vec::new();
    if let (Some(k), Some(crt)) = (&c.sb_key, &c.sb_cert) {
        paths.push(("sb".into(), k.clone()));
        paths.push(("sb".into(), crt.clone()));
    }
    for (i, k) in c.pcr_private_keys.iter().enumerate() {
        let pubk = c.pcr_public_keys.as_ref().and_then(|v| v.get(i).cloned());
        let owner = format!("pcr:{k}:{}", pubk.clone().unwrap_or_default());
        paths.push((owner.clone(), k.clone()));
        if let Some(p) = pubk {
            paths.push((owner, p));
        }
    }
    let mut seen: Vec<(PathBuf, String)> = Vec::new();
    for (owner, p) in &paths {
        let abs = std::path::absolute(p).unwrap_or_else(|_| PathBuf::from(p));
        if let Some((_, o)) = seen.iter().find(|(q, _)| *q == abs)
            && (o != owner || paths.iter().filter(|(_, x)| x == p).count() > 1 && owner == "sb")
        {
            return Err(fail(format!("Conflicting key output path: {}", abs.display())));
        }
        seen.push((abs, owner.clone()));
        if Path::new(p).exists() {
            return Err(fail(format!("{p} is present")));
        }
    }
    Ok(())
}

#[cfg(feature = "systemd")]
fn write_private(path: &str, data: &[u8]) -> Result<(), Fail> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|e| fail(format!("{path}: {e}")))?;
    f.write_all(data)?;
    Ok(())
}

#[cfg(feature = "systemd")]
fn rsa2048() -> Result<rsa::RsaPrivateKey, Fail> {
    rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 2048).map_err(|e| fail(format!("RSA key generation: {e}")))
}

#[cfg(feature = "systemd")]
fn genkey(c: &Config) -> Result<(), Fail> {
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use spki::EncodePublicKey;
    let mut work = false;
    if let (Some(key_path), Some(cert_path)) = (&c.sb_key, &c.sb_cert) {
        let cn = match &c.sb_cert_common_name {
            Some(cn) if cn.is_empty() => return Err(fail("--secureboot-certificate-common-name= must not be empty")),
            Some(cn) if cn.len() > 64 => return Err(fail(format!("--secureboot-certificate-common-name= is longer than 64 bytes: '{cn}'"))),
            Some(cn) => cn.clone(),
            None => {
                let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_string();
                let cn = format!("SecureBoot signing key on host {host}");
                if cn.len() > 64 { format!("{}...", &cn[..61]) } else { cn }
            }
        };
        let key = rsa2048()?;
        let cert = self_signed_cert(&key, &cn, c.sb_cert_validity)?;
        eprintln!("Writing SecureBoot private key to {key_path}");
        write_private(key_path, key.to_pkcs1_pem(spki::der::pem::LineEnding::LF).map_err(|e| fail(e.to_string()))?.as_bytes())?;
        eprintln!("Writing SecureBoot certificate to {cert_path}");
        std::fs::write(cert_path, cert)?;
        work = true;
    }
    let mut generated: Vec<(String, Option<String>)> = Vec::new();
    for (i, k) in c.pcr_private_keys.iter().enumerate() {
        let pubk = c.pcr_public_keys.as_ref().and_then(|v| v.get(i).cloned());
        if generated.contains(&(k.clone(), pubk.clone())) {
            continue;
        }
        generated.push((k.clone(), pubk.clone()));
        let key = rsa2048()?;
        eprintln!("Writing private key for PCR signing to {k}");
        write_private(k, key.to_pkcs1_pem(spki::der::pem::LineEnding::LF).map_err(|e| fail(e.to_string()))?.as_bytes())?;
        if let Some(p) = pubk {
            eprintln!("Writing public key for PCR signing to {p}");
            std::fs::write(&p, key.to_public_key().to_public_key_pem(spki::der::pem::LineEnding::LF).map_err(|e| fail(e.to_string()))?)?;
        }
        work = true;
    }
    if !work {
        return Err(fail(
            "genkey: --secureboot-private-key=/--secureboot-certificate= or --pcr-private-key/--pcr-public-key must be specified",
        ));
    }
    Ok(())
}

#[cfg(feature = "systemd")]
/// Self-signed X.509 like ukify's: CN only, random serial, BasicConstraints ca=false (critical).
fn self_signed_cert(key: &rsa::RsaPrivateKey, cn: &str, days: u64) -> Result<String, Fail> {
    use std::str::FromStr;
    use x509_cert::builder::{Builder, CertificateBuilder, Profile};
    use x509_cert::der::EncodePem;
    let e = |x: &dyn std::fmt::Display| fail(format!("certificate: {x}"));
    let escaped: String = cn.chars().flat_map(|ch| if ",+\"\\<>;=#".contains(ch) { vec!['\\', ch] } else { vec![ch] }).collect();
    let name = x509_cert::name::Name::from_str(&format!("CN={escaped}")).map_err(|x| e(&x))?;
    let mut serial = [0u8; 20];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut serial);
    serial[0] &= 0x7f; // positive
    let serial = x509_cert::serial_number::SerialNumber::new(&serial).map_err(|x| e(&x))?;
    let validity = x509_cert::time::Validity::from_now(std::time::Duration::from_secs(days * 86400)).map_err(|x| e(&x))?;
    let spki = spki::SubjectPublicKeyInfoOwned::from_key(key.to_public_key()).map_err(|x| e(&x))?;
    let signer = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(key.clone());
    let mut b = CertificateBuilder::new(Profile::Manual { issuer: Some(name.clone()) }, serial, validity, name, spki, &signer).map_err(|x| e(&x))?;
    b.add_extension(&x509_cert::ext::pkix::BasicConstraints { ca: false, path_len_constraint: None }).map_err(|x| e(&x))?;
    let cert = b.build::<rsa::pkcs1v15::Signature>().map_err(|x| e(&x))?;
    cert.to_pem(spki::der::pem::LineEnding::LF).map_err(|x| e(&x))
}

const DEFAULT_SHOW: &[(&str, &str)] = &[
    (".linux", "binary"),
    (".initrd", "binary"),
    (".ucode", "binary"),
    (".splash", "binary"),
    (".dtb", "binary"),
    (".dtbauto", "binary"),
    (".hwids", "binary"),
    (".efifw", "binary"),
    (".cmdline", "text"),
    (".osrel", "text"),
    (".uname", "text"),
    (".pcrpkey", "text"),
    (".pcrsig", "text"),
    (".sbat", "text"),
    (".sbom", "binary"),
    (".profile", "text"),
];

struct OutSpec {
    name: String,
    mode: String,
    out: Option<PathBuf>,
}

fn parse_output_spec(s: &str) -> Result<OutSpec, Fail> {
    let err = || fail(format!("Cannot parse section spec: '{s}'"));
    let (name, rest) = s.split_once(':').ok_or_else(err)?;
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        return Err(err());
    }
    let (mode, out) = match rest.split_once('@') {
        Some((m, o)) if !o.is_empty() => (m, Some(PathBuf::from(o))),
        Some(_) => return Err(err()),
        None => (rest, None),
    };
    if mode != "text" && mode != "binary" {
        return Err(err());
    }
    Ok(OutSpec {
        name: name.into(),
        mode: mode.into(),
        out,
    })
}

fn py_json_str(s: &str) -> String {
    // Python's json.dumps uses ensure_ascii=True
    let mut o = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '\u{08}' => o.push_str("\\b"),
            '\u{0c}' => o.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    o.push_str(&format!("\\u{:04x}", u));
                }
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

#[derive(Clone)]
enum J {
    Int(usize),
    Str(String),
    Obj(Vec<(String, J)>),
    List(Vec<J>),
}

fn dump(j: &J, indent: Option<usize>, level: usize, out: &mut String) {
    let (nl, pad, pad_in, sep) = match indent {
        Some(n) => (
            "\n",
            " ".repeat(n * level),
            " ".repeat(n * (level + 1)),
            ",",
        ),
        None => ("", String::new(), String::new(), ", "),
    };
    match j {
        J::Int(i) => out.push_str(&i.to_string()),
        J::Str(s) => out.push_str(&py_json_str(s)),
        J::Obj(kv) => {
            if kv.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            out.push_str(nl);
            for (i, (k, v)) in kv.iter().enumerate() {
                if i > 0 {
                    out.push_str(sep);
                    out.push_str(nl);
                }
                out.push_str(&pad_in);
                out.push_str(&py_json_str(k));
                out.push_str(": ");
                dump(v, indent, level + 1, out);
            }
            out.push_str(nl);
            out.push_str(&pad);
            out.push('}');
        }
        J::List(l) => {
            if l.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            out.push_str(nl);
            for (i, v) in l.iter().enumerate() {
                if i > 0 {
                    out.push_str(sep);
                    out.push_str(nl);
                }
                out.push_str(&pad_in);
                dump(v, indent, level + 1, out);
            }
            out.push_str(nl);
            out.push_str(&pad);
            out.push(']');
        }
    }
}

fn add_to_profile(p: &mut Vec<(String, J)>, name: &str, desc: J) {
    let multi = name == ".dtbauto" || name == ".efifw";
    if let Some(e) = p.iter_mut().find(|(k, _)| k == name) {
        if multi {
            if let J::List(l) = &mut e.1 {
                l.push(desc);
            }
        } else {
            eprintln!("Unexpected duplicate '{name}' section, reporting all instances as a list");
            match &mut e.1 {
                J::List(l) => l.push(desc),
                other => *other = J::List(vec![other.clone(), desc]),
            }
        }
    } else if multi {
        p.push((name.into(), J::List(vec![desc])));
    } else {
        p.push((name.into(), desc));
    }
}

pub fn inspect(c: &Config) -> Result<(), Fail> {
    let specs: Vec<OutSpec> = c
        .sections
        .iter()
        .map(|s| parse_output_spec(s))
        .collect::<Result<_, _>>()?;
    let emit_json = c.json != "off";
    let indent = if c.json == "pretty" { Some(4) } else { None };
    for file in &c.files {
        let b = load(Path::new(file))?;
        let d = b.bytes();
        let pe = Pe::parse(d).map_err(|e| fail(format!("{file}: {e}")))?;
        let mut base: Vec<(String, J)> = Vec::new();
        let mut profiles: Vec<Vec<(String, J)>> = Vec::new();
        let mut in_profile = false;
        for s in &pe.sections {
            let name = s.name.as_str();
            if emit_json && name == ".profile" {
                profiles.push(Vec::new());
                in_profile = true;
            }
            let spec = specs.iter().find(|x| x.name == name);
            let default = DEFAULT_SHOW
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, m)| *m);
            let force = emit_json && name == ".profile";
            let show = force || spec.is_some() || c.all || (default.is_some() && specs.is_empty());
            if !show {
                continue;
            }
            let ttype = spec
                .map(|x| x.mode.as_str())
                .or(default)
                .unwrap_or("binary");
            let data = pe.section_data(d, s);
            let digest = hex(&Sha256::digest(data));
            let mut desc = vec![
                ("size".to_string(), J::Int(data.len())),
                ("sha256".to_string(), J::Str(digest.clone())),
            ];
            let mut text = None;
            if ttype == "text" {
                let end = data.iter().rposition(|&b| b != 0).map_or(0, |p| p + 1);
                let t = match std::str::from_utf8(&data[..end]) {
                    Ok(t) => t.replace('\0', "\\0"),
                    Err(e) => {
                        eprintln!("Section '{name}' is not valid text: {e}");
                        "(not valid UTF-8)".into()
                    }
                };
                desc.push(("text".into(), J::Str(t.clone())));
                text = Some(t);
            }
            if let Some(out) = spec.and_then(|x| x.out.as_ref()) {
                std::fs::write(out, data)?;
            }
            if !emit_json {
                println!("{name}:\n  size: {} bytes\n  sha256: {digest}", data.len());
                if let Some(t) = text {
                    let body: Vec<String> = t
                        .trim_end()
                        .lines()
                        .map(|l| {
                            if l.is_empty() {
                                String::new()
                            } else {
                                format!("    {l}")
                            }
                        })
                        .collect();
                    println!("  text:\n{}", body.join("\n"));
                }
            } else {
                let target = if in_profile {
                    profiles.last_mut().unwrap()
                } else {
                    &mut base
                };
                add_to_profile(target, name, J::Obj(desc));
            }
        }
        if emit_json {
            if !profiles.is_empty() {
                base.push((
                    "_profiles".into(),
                    J::List(profiles.into_iter().map(J::Obj).collect()),
                ));
            }
            let mut out = String::new();
            dump(&J::Obj(base), indent, 0, &mut out);
            print!("{out}");
        }
    }
    Ok(())
}

pub fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

/// Entry point for `ukify`-style invocation. Returns the process exit code.
pub fn main(prog: &str, args: &[String]) -> i32 {
    let res = (|| -> Result<i32, Fail> {
        let ns = match parse_args(args)? {
            Parsed::Exit(code) => return Ok(code),
            Parsed::Ns(ns) => ns,
        };
        if ns.positional.first().map(String::as_str) == Some("completion") {
            if ns.positional.len() != 2 {
                return Err(usage("completion requires exactly one shell: bash, zsh"));
            }
            return Err(fail(
                "shell completion is not supported in this version of ukigen",
            ));
        }
        let mut c = finalize(ns)?;
        if c.summary {
            println!("{c:#?}");
            return Ok(0);
        }
        match c.verb.as_str() {
            "build" => {
                check_inputs(&c)?;
                make_uki(&mut c)?;
            }
            "inspect" => inspect(&c)?,
            "genkey" => {
                check_keys_nonexistent(&c)?;
                genkey(&c)?;
            }
            _ => unreachable!(),
        }
        Ok(0)
    })();
    match res {
        Ok(c) => c,
        Err(f) => {
            eprintln!("{prog}: error: {}", f.msg);
            f.code
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    fn ns(v: &[&str]) -> Ns {
        match parse_args(&s(v)).ok().unwrap() {
            Parsed::Ns(n) => n,
            _ => panic!(),
        }
    }

    #[test]
    fn parses_ukify_syntax() {
        let n = ns(&[
            "build",
            "--linux=/k",
            "--initrd",
            "/a",
            "--initrd=/b",
            "-o",
            "out.efi",
            "--cmdline",
            "@/c",
            "--no-sign-kernel",
        ]);
        assert_eq!(n.positional, ["build"]);
        assert_eq!(n.get("linux"), Some("/k"));
        assert_eq!(n.list("initrd"), ["/a", "/b"]);
        assert_eq!(n.get("output"), Some("out.efi"));
        assert_eq!(n.get("cmdline"), Some("@/c"));
        assert_eq!(n.flag("sign_kernel"), Some(false));
        let n = ns(&["-oout2.efi", "build"]);
        assert_eq!(n.get("output"), Some("out2.efi"));
    }

    #[test]
    fn rejects_bad_choice_and_unknown() {
        assert!(parse_args(&s(&["--efi-arch", "z80"])).is_err());
        assert!(parse_args(&s(&["--bogus"])).is_err());
        assert!(matches!(
            parse_args(&s(&["--linux"])),
            Err(Fail { code: 2, .. })
        ));
    }

    #[test]
    fn ini_parsing() {
        let ini = "[UKI]\nLinux = /boot/vmlinuz # comment\nInitrd = /a\n  /b\n#x\n[PCRSignature:one]\nPCRPrivateKey=k\n";
        let v = parse_ini(ini);
        assert_eq!(v[0], ("UKI".into(), "Linux".into(), "/boot/vmlinuz".into()));
        assert_eq!(v[1].2, "/a\n/b");
        assert_eq!(v[2].0, "PCRSignature:one");
    }

    #[test]
    fn cmdline_whitespace_collapsed() {
        let mut n = ns(&[
            "build",
            "--linux",
            "/k",
            "--cmdline",
            "  a   b\n c ",
            "--efi-arch",
            "x64",
            "--os-release",
            "",
        ]);
        n.set("config", "/dev/null".into());
        let c = finalize(n).unwrap();
        assert!(matches!(c.cmdline, Some(Content::Text(ref t)) if t == "a b c"));
        assert!(c.os_release.is_none());
        assert_eq!(c.output.unwrap(), PathBuf::from("k.unsigned.efi"));
    }

    #[test]
    fn json_dump_matches_python() {
        let j = J::Obj(vec![
            ("a".into(), J::Int(1)),
            ("b".into(), J::Str("é\n".into())),
        ]);
        let mut o = String::new();
        dump(&j, None, 0, &mut o);
        assert_eq!(o, "{\"a\": 1, \"b\": \"\\u00e9\\n\"}");
        let mut o = String::new();
        dump(&j, Some(4), 0, &mut o);
        assert_eq!(o, "{\n    \"a\": 1,\n    \"b\": \"\\u00e9\\n\"\n}");
    }
}
