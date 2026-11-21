//! /dev/disk/by-path and /dev/disk/by-id names, ported from booster's hwpath.go / wwid.go.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

fn sysfs_for_block(dev: &str) -> Result<PathBuf, String> {
    let name = Path::new(dev).file_name().ok_or("bad device")?.to_string_lossy().into_owned();
    std::fs::canonicalize(format!("/sys/block/{name}")).map_err(|e| format!("/sys/block/{name}: {e}"))
}

fn subsystem(p: &Path) -> String {
    std::fs::read_link(p.join("subsystem"))
        .ok()
        .and_then(|l| l.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default()
}

/// Attribute lookup walking up the sysfs tree (like booster's sysfsAttributeValue).
fn attr(mut p: &Path, name: &str) -> Option<String> {
    loop {
        if let Ok(d) = std::fs::read_to_string(p.join(name)) {
            return Some(d.trim().to_string());
        }
        p = p.parent()?;
        if p == Path::new("/") {
            return None;
        }
    }
}

fn skip_subsystem(mut p: PathBuf, s: &str) -> PathBuf {
    while p != Path::new("/") && subsystem(&p) == s {
        p = p.parent().map(Path::to_path_buf).unwrap_or_else(|| "/".into());
    }
    p
}

fn prepend(prefix: String, p: String) -> String {
    if p.is_empty() { prefix } else { format!("{prefix}-{p}") }
}

pub fn hw_path(dev: &str) -> Result<String, String> {
    let sysfs = sysfs_for_block(dev)?;
    let mut p = String::new();
    let mut parent = sysfs.clone();
    while parent != Path::new("/") {
        let sub = subsystem(&parent);
        let sysname = parent.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let mut skipped = false;
        match sub.as_str() {
            "pci" => {
                p = prepend(format!("pci-{sysname}"), p);
                parent = skip_subsystem(parent, "pci");
                skipped = true;
            }
            "scsi" => {
                let props = crate::util::parse_properties(&attr(&parent, "uevent").unwrap_or_default());
                if props.get("DEVTYPE").map(String::as_str) == Some("scsi_device") {
                    let n: Vec<i64> = sysname.split(':').filter_map(|x| x.parse().ok()).collect();
                    if n.len() == 4 {
                        let (bus, target) = (n[1], n[2]);
                        let s = parent.to_string_lossy();
                        let ata = s.find("/ata").and_then(|i| {
                            let rest = &s[i + 4..];
                            let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
                            (digits > 0 && rest[digits..].starts_with('/')).then(|| s[..i + 4 + digits].to_string())
                        });
                        if let Some(ata) = ata {
                            let base = Path::new(&ata).file_name().unwrap().to_string_lossy().into_owned();
                            let port = attr(Path::new(&format!("{ata}/ata_port/{base}")), "port_no").unwrap_or_default();
                            p = if bus != 0 { prepend(format!("ata-{port}.{bus}.0"), p) } else { prepend(format!("ata-{port}.{target}"), p) };
                        } else {
                            p = prepend(format!("scsi-{sysname}"), p);
                        }
                    }
                }
            }
            "nvme" => {
                let nsid = attr(&sysfs, "nsid").unwrap_or_default();
                p = prepend(format!("nvme-{nsid}"), p);
                parent = skip_subsystem(parent, "nvme");
                skipped = true;
            }
            "usb" => {
                let port = &sysname[sysname.find('-').map_or(0, |i| i + 1)..];
                p = prepend(format!("usb-0:{port}"), p);
                parent = skip_subsystem(parent, "usb");
                skipped = true;
            }
            _ => {}
        }
        if !skipped {
            parent = parent.parent().map(Path::to_path_buf).unwrap_or_else(|| "/".into());
        }
    }
    Ok(p)
}

fn subsystems(mut p: &Path) -> HashSet<String> {
    let mut out = HashSet::new();
    while p != Path::new("/") {
        let s = subsystem(p);
        if !s.is_empty() {
            out.insert(s);
        }
        match p.parent() {
            Some(x) => p = x,
            None => break,
        }
    }
    out
}

fn clean(s: &str) -> String {
    s.trim().replace(' ', "_")
}

pub fn wwid(dev: &str) -> Result<Vec<String>, String> {
    let name = Path::new(dev).file_name().ok_or("bad device")?.to_string_lossy().into_owned();
    let sysfs = sysfs_for_block(dev)?;
    let mut ids = Vec::new();
    if name.starts_with("nvme") {
        if let Some(eui) = attr(&sysfs, "eui").filter(|e| !e.is_empty()) {
            ids.push(format!("nvme-eui.{}", eui.replace(' ', "")));
        }
        if let (Some(m), Some(s)) = (attr(&sysfs, "model"), attr(&sysfs, "serial")) {
            ids.push(format!("nvme-{}_{}", clean(&m), clean(&s)));
        }
    } else if name.starts_with("dm-") {
        let dm = sysfs.join("dm");
        if let Some(n) = attr(&dm, "name") {
            ids.push(format!("dm-name-{n}"));
        }
        if let Some(u) = attr(&dm, "uuid").filter(|u| !u.is_empty()) {
            ids.push(format!("dm-uuid-{u}"));
        }
    } else if name.starts_with("sd") || name.starts_with("sr") {
        let dev = sysfs.join("device");
        let vendor = attr(&dev, "vendor").unwrap_or_default();
        let model = attr(&dev, "model").unwrap_or_default();
        let serial = std::fs::read(dev.join("vpd_pg80"))
            .ok()
            .map(|b| String::from_utf8_lossy(b.get(4..).unwrap_or(&[])).trim().to_string())
            .unwrap_or_default();
        // a USB bridge can report vendor "ATA"; only trust IDENTIFY on real (non-USB) ATA
        let usb = subsystems(&sysfs).contains("usb");
        if vendor.trim() == "ATA" && !usb {
            if let Some(id) = crate::ata::identify(dev_path(&name)) {
                ids.push(format!("ata-{}_{}", clean(&id.model), clean(&id.serial)));
                if id.wwn != 0 {
                    ids.push(format!("wwn-{:#018x}", id.wwn));
                }
            }
        } else if !serial.is_empty() {
            let bus = if usb { "usb" } else { "scsi" };
            ids.push(format!("{bus}-{}_{}_{}-0:0", clean(&vendor), clean(&model), clean(&serial)));
        }
    }
    Ok(ids)
}

fn dev_path(name: &str) -> String {
    format!("/dev/{name}")
}
