//! Native one-shot mode: for every installed kernel build the initramfs in memory and
//! embed it straight into a UKI on the ESP.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use ukigen_core::ukify::{self, Content};
use ukigen_core::uname::memfind;
use ukigen_initrd::generator::{self, BuildFlags};

pub const CONFIG_PATH: &str = "/etc/ukigen.toml";

#[derive(Debug, Default, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// ESP mount point, or "auto".
    pub esp: Option<String>,
    /// Directory under the ESP for UKIs (BLS Type 2 default).
    pub output_dir: Option<String>,
    /// File name template: {os_id} {pkgbase} {kver} {suffix}
    pub name: Option<String>,
    /// Kernel command line: text or @file.
    pub cmdline: Option<String>,
    pub splash: Option<String>,
    /// auto | all | none
    pub microcode: Option<String>,
    /// "builtin" (generate in memory) or a file path template ({pkgbase}, {kver}).
    pub initrd: Option<String>,
    pub extra_initrd: Option<Vec<String>>,
    pub booster_config: Option<String>,
    pub init_binary: Option<String>,
    pub stub: Option<String>,
    pub os_release: Option<String>,
    pub sbat: Option<Vec<String>>,
    pub universal: Option<bool>,
    pub keep_backup: Option<bool>,
}

impl Settings {
    fn merge(&self, over: &Settings) -> Settings {
        macro_rules! pick {
            ($($f:ident),*) => { Settings { $($f: over.$f.clone().or_else(|| self.$f.clone()),)* } };
        }
        pick!(
            esp,
            output_dir,
            name,
            cmdline,
            splash,
            microcode,
            initrd,
            extra_initrd,
            booster_config,
            init_binary,
            stub,
            os_release,
            sbat,
            universal,
            keep_backup
        )
    }
}

#[derive(Debug, Default, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Preset {
    pub enabled: Option<bool>,
    pub suffix: Option<String>,
    #[serde(flatten)]
    pub settings: Settings,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileConfig {
    pub defaults: Settings,
    pub preset: BTreeMap<String, Preset>,
    pub kernel: BTreeMap<String, Settings>,
}

pub fn load_config(path: &Path, explicit: bool) -> Result<FileConfig, String> {
    match std::fs::read_to_string(path) {
        Ok(t) => toml::from_str(&t).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !explicit => {
            Ok(FileConfig::default())
        }
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

#[derive(Debug, Clone)]
pub struct Kernel {
    pub kver: String,
    pub pkgbase: String,
    pub vmlinuz: PathBuf,
}

pub fn discover_kernels(modules_root: &Path) -> Vec<Kernel> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(modules_root) else {
        return out;
    };
    for e in rd.flatten() {
        let dir = e.path();
        let vmlinuz = dir.join("vmlinuz");
        if !vmlinuz.is_file() {
            continue;
        }
        let kver = e.file_name().to_string_lossy().into_owned();
        let pkgbase = std::fs::read_to_string(dir.join("pkgbase"))
            .map(|s| s.trim().to_string())
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| kver.clone());
        out.push(Kernel {
            kver,
            pkgbase,
            vmlinuz,
        });
    }
    out.sort_by(|a, b| a.pkgbase.cmp(&b.pkgbase).then(a.kver.cmp(&b.kver)));
    out
}

fn statfs_is_vfat(p: &Path) -> bool {
    #[repr(C)]
    struct Statfs {
        f_type: i64,
        rest: [u64; 15],
    }
    unsafe extern "C" {
        fn statfs(path: *const std::ffi::c_char, buf: *mut Statfs) -> i32;
    }
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    let mut s = Statfs {
        f_type: 0,
        rest: [0; 15],
    };
    // SAFETY: valid C string and buffer large enough for struct statfs on 64-bit Linux.
    let r = unsafe { statfs(c.as_ptr(), &mut s) };
    r == 0 && s.f_type == 0x4d44
}

pub fn detect_esp(cfg: Option<&str>) -> Result<PathBuf, String> {
    if let Some(e) = std::env::var_os("ESP") {
        return Ok(PathBuf::from(e));
    }
    if let Some(e) = cfg.filter(|e| *e != "auto") {
        return Ok(PathBuf::from(e));
    }
    if let Ok(o) = std::process::Command::new("bootctl")
        .arg("--print-esp-path")
        .output()
        && o.status.success()
    {
        let p = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if !p.is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    for c in ["/efi", "/boot", "/boot/efi"] {
        let p = Path::new(c);
        if statfs_is_vfat(p) && p.join("EFI").is_dir() {
            return Ok(p.to_path_buf());
        }
    }
    Err("cannot find the EFI system partition; set esp = \"/path\" in /etc/ukigen.toml or ESP=/path".into())
}

fn os_id(os_release: &Path) -> String {
    std::fs::read_to_string(os_release)
        .ok()
        .and_then(|t| {
            t.lines().find_map(|l| {
                l.strip_prefix("ID=")
                    .map(|v| v.trim_matches(['"', '\'']).to_string())
            })
        })
        .unwrap_or_else(|| "linux".into())
}

fn default_cmdline() -> Option<Content> {
    for f in ["/etc/kernel/cmdline", "/usr/lib/kernel/cmdline"] {
        if Path::new(f).is_file() {
            return Some(Content::File(f.into()));
        }
    }
    let proc = std::fs::read_to_string("/proc/cmdline").ok()?;
    let filtered: Vec<&str> = proc
        .split_whitespace()
        .filter(|a| !a.starts_with("BOOT_IMAGE=") && !a.starts_with("initrd="))
        .collect();
    Some(Content::Text(filtered.join(" ")))
}

fn microcode_files(mode: &str) -> Vec<PathBuf> {
    let intel = PathBuf::from("/boot/intel-ucode.img");
    let amd = PathBuf::from("/boot/amd-ucode.img");
    match mode {
        "none" => vec![],
        "all" => [amd, intel].into_iter().filter(|p| p.is_file()).collect(),
        _ => {
            let vendor = std::fs::read_to_string("/proc/cpuinfo")
                .ok()
                .and_then(|c| {
                    c.lines().find_map(|l| {
                        l.strip_prefix("vendor_id")
                            .map(|v| v.trim_start_matches([' ', '\t', ':']).to_string())
                    })
                })
                .unwrap_or_default();
            let p = match vendor.as_str() {
                "GenuineIntel" => intel,
                "AuthenticAMD" | "HygonGenuine" => amd,
                _ => return [amd, intel].into_iter().filter(|p| p.is_file()).collect(),
            };
            if p.is_file() { vec![p] } else { vec![] }
        }
    }
}

fn concat_files(files: &[PathBuf]) -> std::io::Result<Vec<u8>> {
    let mut v = Vec::new();
    for f in files {
        std::fs::File::open(f)?.read_to_end(&mut v)?;
        v.resize(v.len().div_ceil(4) * 4, 0);
    }
    Ok(v)
}

pub struct RunOpts {
    pub config: PathBuf,
    pub config_explicit: bool,
    pub kernels: Vec<String>,
    pub dry_run: bool,
    pub verbose: bool,
    pub modules_root: PathBuf,
}

struct Job {
    kernel: Kernel,
    preset: Option<String>,
    suffix: String,
    s: Settings,
}

pub fn run(o: &RunOpts) -> Result<(), String> {
    let fc = load_config(&o.config, o.config_explicit)?;
    let mut kernels = discover_kernels(&o.modules_root);
    if !o.kernels.is_empty() {
        kernels.retain(|k| o.kernels.iter().any(|w| *w == k.pkgbase || *w == k.kver));
        if kernels.is_empty() {
            return Err(format!(
                "no installed kernel matches {}",
                o.kernels.join(", ")
            ));
        }
    }
    if kernels.is_empty() {
        return Err(format!("no kernels found in {}", o.modules_root.display()));
    }
    let mut jobs = Vec::new();
    for k in &kernels {
        let base = fc
            .defaults
            .merge(fc.kernel.get(&k.pkgbase).unwrap_or(&Settings::default()));
        jobs.push(Job {
            kernel: k.clone(),
            preset: None,
            suffix: String::new(),
            s: base.clone(),
        });
        for (name, p) in &fc.preset {
            if p.enabled == Some(false) {
                continue;
            }
            let s = base.merge(&p.settings);
            let suffix = p.suffix.clone().unwrap_or_else(|| format!("-{name}"));
            jobs.push(Job {
                kernel: k.clone(),
                preset: Some(name.clone()),
                suffix,
                s,
            });
        }
    }
    let esp = detect_esp(fc.defaults.esp.as_deref());
    let mut failed = 0;
    for j in jobs {
        if let Err(e) = build_one(&j, esp.as_ref(), o) {
            eprintln!(
                "ukigen: {} ({}): {e}",
                j.kernel.pkgbase,
                j.preset.as_deref().unwrap_or("default")
            );
            failed += 1;
        }
    }
    if failed > 0 {
        return Err(format!("{failed} image(s) failed"));
    }
    Ok(())
}

fn build_one(j: &Job, esp: Result<&PathBuf, &String>, o: &RunOpts) -> Result<(), String> {
    let s = &j.s;
    let k = &j.kernel;
    let os_release = s.os_release.clone().map(PathBuf::from).unwrap_or_else(|| {
        if Path::new("/etc/os-release").exists() {
            "/etc/os-release".into()
        } else {
            "/usr/lib/os-release".into()
        }
    });
    let name = s
        .name
        .clone()
        .unwrap_or("{os_id}-{pkgbase}{suffix}.efi".into())
        .replace("{os_id}", &os_id(&os_release))
        .replace("{pkgbase}", &k.pkgbase)
        .replace("{kver}", &k.kver)
        .replace("{suffix}", &j.suffix);
    let out_dir = s.output_dir.clone().unwrap_or("EFI/Linux".into());
    let output = if Path::new(&out_dir).is_absolute() {
        PathBuf::from(&out_dir).join(&name)
    } else {
        esp.map_err(|e| e.clone())?.join(&out_dir).join(&name)
    };

    let efi_arch = ukify::guess_efi_arch().map_err(|e| e.msg)?;
    let stub = s
        .stub
        .clone()
        .map(PathBuf::from)
        .unwrap_or_else(|| ukify::default_stub(&efi_arch, true));
    let stub_bytes = std::fs::read(&stub).map_err(|e| format!("stub {}: {e}", stub.display()))?;
    let ucode_section = memfind(&stub_bytes, b".ucode").is_some();
    let ucode = microcode_files(s.microcode.as_deref().unwrap_or("auto"));

    let initrd_mode = s.initrd.clone().unwrap_or("builtin".into());
    if o.dry_run || o.verbose {
        println!(
            "{} {} -> {} (initrd: {initrd_mode}{}, microcode: {})",
            if o.dry_run { "would build" } else { "building" },
            k.kver,
            output.display(),
            if s.universal == Some(true) {
                ", universal"
            } else {
                ""
            },
            if ucode.is_empty() {
                "none".to_string()
            } else {
                ucode
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join("+")
            }
        );
    }
    if o.dry_run {
        return Ok(());
    }

    let mut initrd_files: Vec<PathBuf> = Vec::new();
    let mut microcode: Option<PathBuf> = None;
    let tmp = ukigen_core::util::TempDir::new().map_err(|e| e.to_string())?;
    if !ucode.is_empty() {
        if ucode_section && ucode.len() == 1 {
            microcode = Some(ucode[0].clone());
        } else if ucode_section {
            let p = tmp.path().join("ucode.img");
            std::fs::write(&p, concat_files(&ucode).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            microcode = Some(p);
        } else {
            initrd_files.extend(ucode.iter().cloned()); // old stubs: early cpio in front
        }
    }
    let mut initrd_mem = None;
    if initrd_mode == "builtin" {
        let flags = BuildFlags {
            config_file: s
                .booster_config
                .clone()
                .unwrap_or("/etc/booster.yaml".into()),
            kernel_version: k.kver.clone(),
            modules_dir: o.modules_root.join(&k.kver).to_string_lossy().into_owned(),
            universal: s.universal.unwrap_or(false),
            init_binary: s.init_binary.clone().unwrap_or_else(|| {
                use ukigen_initrd::booster_cli::{DEFAULT_INIT, UKIGEN_INIT};
                if Path::new(UKIGEN_INIT).exists() {
                    UKIGEN_INIT.into()
                } else {
                    DEFAULT_INIT.into()
                }
            }),
            ..Default::default()
        };
        if !Path::new(&flags.config_file).exists() {
            return Err(format!(
                "{} not found (needed for the builtin initramfs)",
                flags.config_file
            ));
        }
        let mut gc = generator::read_config(&flags).map_err(|e| e.0)?;
        initrd_mem = Some(generator::generate(&mut gc, Vec::new()).map_err(|e| e.0)?);
    } else {
        let p = initrd_mode
            .replace("{pkgbase}", &k.pkgbase)
            .replace("{kver}", &k.kver);
        initrd_files.push(PathBuf::from(p));
    }
    for e in s.extra_initrd.iter().flatten() {
        initrd_files.push(PathBuf::from(e));
    }

    if let Some(d) = output.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    if s.keep_backup == Some(true) && output.exists() {
        let bak = output.with_extension("efi.bak");
        std::fs::copy(&output, &bak).map_err(|e| format!("backup {}: {e}", bak.display()))?;
    }
    let cmdline = match s.cmdline.as_deref() {
        Some(c) => match c.strip_prefix('@') {
            Some(p) => Some(Content::File(p.into())),
            None => Some(Content::Text(
                c.split_whitespace().collect::<Vec<_>>().join(" "),
            )),
        },
        None => default_cmdline(),
    };
    let splash = s
        .splash
        .clone()
        .filter(|p| !p.is_empty())
        .map(PathBuf::from);
    let mut c = ukify::Config {
        verb: "build".into(),
        linux: Some(k.vmlinuz.clone()),
        uname: Some(k.kver.clone()),
        initrd: initrd_files,
        microcode,
        splash,
        os_release: Some(Content::File(os_release)),
        cmdline,
        sbat: s.sbat.clone().unwrap_or_default(),
        efi_arch,
        stub: Some(stub),
        output: Some(output.clone()),
        json: "off".into(),
        sb_certdir: "/etc/pki/pesign".into(),
        quiet: true,
        initrd_mem,
        durable: true,
        ..Default::default()
    };
    // write_atomic leaves the old image intact if the ESP fills up mid-write
    ukify::make_uki(&mut c).map_err(|e| e.msg)?;
    println!("{} -> {}", k.kver, output.display());
    Ok(())
}

/// Kernels to rebuild for pacman hook targets (one path per line on stdin).
pub fn hook_targets(stdin: &str) -> Option<Vec<String>> {
    let mut kvers = Vec::new();
    for line in stdin.lines() {
        let l = line.trim().trim_start_matches('/');
        if let Some(rest) = l.strip_prefix("usr/lib/modules/")
            && let Some(kver) = rest.strip_suffix("/vmlinuz")
        {
            kvers.push(kver.to_string());
            continue;
        }
        if !l.is_empty() {
            return None; // something global (firmware, microcode, config, ukigen) changed: rebuild all
        }
    }
    Some(kvers)
}

pub fn remove(o: &RunOpts, stdin_targets: &str) -> Result<(), String> {
    let fc = load_config(&o.config, o.config_explicit)?;
    let esp = detect_esp(fc.defaults.esp.as_deref())?;
    for line in stdin_targets.lines() {
        let l = line.trim().trim_start_matches('/');
        let Some(kver) = l
            .strip_prefix("usr/lib/modules/")
            .and_then(|r| r.strip_suffix("/vmlinuz"))
        else {
            continue;
        };
        let pkgbase = std::fs::read_to_string(o.modules_root.join(kver).join("pkgbase"))
            .map(|s| s.trim().to_string())
            .unwrap_or(kver.to_string());
        let s = fc
            .defaults
            .merge(fc.kernel.get(&pkgbase).unwrap_or(&Settings::default()));
        let os_release = s.os_release.clone().unwrap_or("/etc/os-release".into());
        let dir = esp.join(s.output_dir.clone().unwrap_or("EFI/Linux".into()));
        let mut suffixes = vec![String::new()];
        suffixes.extend(
            fc.preset
                .iter()
                .map(|(n, p)| p.suffix.clone().unwrap_or(format!("-{n}"))),
        );
        for suffix in suffixes {
            let name = s
                .name
                .clone()
                .unwrap_or("{os_id}-{pkgbase}{suffix}.efi".into())
                .replace("{os_id}", &os_id(Path::new(&os_release)))
                .replace("{pkgbase}", &pkgbase)
                .replace("{kver}", kver)
                .replace("{suffix}", &suffix);
            let p = dir.join(name);
            if p.exists() {
                if o.dry_run {
                    println!("would remove {}", p.display());
                } else {
                    std::fs::remove_file(&p).map_err(|e| format!("{}: {e}", p.display()))?;
                    println!("removed {}", p.display());
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hook_target_parsing() {
        assert_eq!(
            hook_targets("usr/lib/modules/6.1-arch1/vmlinuz\n"),
            Some(vec!["6.1-arch1".into()])
        );
        assert_eq!(hook_targets("usr/lib/firmware/x.bin\n"), None);
    }

    #[test]
    fn config_parsing() {
        let fc: FileConfig = toml::from_str(
            "[defaults]\ncmdline = \"root=LABEL=x rw\"\nmicrocode = \"all\"\n[preset.fallback]\nuniversal = true\n[kernel.linux-lts]\ncmdline = \"quiet\"\n",
        )
        .unwrap();
        assert!(fc.preset["fallback"].settings.universal.unwrap());
        let m = fc.defaults.merge(&fc.kernel["linux-lts"]);
        assert_eq!(m.cmdline.as_deref(), Some("quiet"));
        assert_eq!(m.microcode.as_deref(), Some("all"));
        assert!(toml::from_str::<FileConfig>("[defaults]\nbogus = 1\n").is_err());
    }
}
