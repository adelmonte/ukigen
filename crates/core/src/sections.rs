//! Section payload builders: SBAT merge, .hwids and .efifw blobs (ukify-compatible).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ukigen_pe::Pe;

pub const SBAT_HEADER: &str =
    "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md";
pub const STUB_SBAT: &str = "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\nuki,1,UKI,uki,1,https://uapi-group.org/specifications/specs/unified_kernel_image/\n";
pub const ADDON_SBAT: &str = "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\nuki-addon,1,UKI Addon,addon,1,https://www.freedesktop.org/software/systemd/man/latest/systemd-stub.html\n";

/// Merge .sbat from the given PE images and text snippets (`@path` reads a file).
pub fn merge_sbat(pes: &[(&Path, &[u8])], texts: &[String]) -> std::io::Result<String> {
    let mut lines: Vec<String> = Vec::new();
    for (path, data) in pes {
        let Ok(pe) = Pe::parse(data) else {
            eprintln!(
                "{} is not a valid PE file, not extracting SBAT section.",
                path.display()
            );
            continue;
        };
        for s in pe.sections.iter().filter(|s| s.name == ".sbat") {
            let raw = pe.section_data(data, s);
            let end = raw.iter().rposition(|&b| b != 0).map_or(0, |p| p + 1);
            let text = String::from_utf8_lossy(&raw[..end]);
            let split: Vec<&str> = text.lines().collect();
            if !split.first().is_some_and(|l| l.starts_with("sbat,")) {
                eprintln!(
                    "{} does not contain a valid SBAT section, skipping.",
                    path.display()
                );
                continue;
            }
            lines.extend(split[1..].iter().map(|s| s.to_string()));
        }
    }
    for t in texts {
        let content = match t.strip_prefix('@') {
            Some(p) => std::fs::read_to_string(p)?,
            None => t.clone(),
        };
        let split: Vec<&str> = content.lines().collect();
        if !split.first().is_some_and(|l| l.starts_with("sbat,")) {
            eprintln!("{t} does not contain a valid SBAT section, skipping.");
            continue;
        }
        lines.extend(split[1..].iter().map(|s| s.to_string()));
    }
    let mut out = String::from(SBAT_HEADER);
    for l in lines {
        out.push('\n');
        out.push_str(&l);
    }
    out.push('\n');
    Ok(out)
}

fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let hex: String = s
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .replace('-', "");
    let hex = hex.strip_prefix("urn:uuid:").unwrap_or(&hex);
    if hex.len() != 32 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut b = [0u8; 16];
    for i in 0..16 {
        b[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(b)
}

fn bytes_le(u: &[u8; 16]) -> [u8; 16] {
    let mut o = *u;
    o[0..4].reverse();
    o[4..6].reverse();
    o[6..8].reverse();
    o
}

const DEVICE_STRUCT_SIZE: usize = 28;
const DEVICE_TYPE_DEVICETREE: u32 = 1;
const DEVICE_TYPE_UEFI_FW: u32 = 2;

fn walk_json(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let p = e.path();
        // like Python's rglob: do not follow directory symlinks (no loops)
        if e.file_type()?.is_dir() {
            walk_json(&p, out)?;
        } else if p.extension().is_some_and(|x| x == "json") {
            out.push(p);
        }
    }
    Ok(())
}

pub fn parse_hwid_dir(path: &Path) -> Result<Vec<u8>, String> {
    let mut files = Vec::new();
    walk_json(path, &mut files).map_err(|e| format!("{}: {e}", path.display()))?;
    files.sort();
    let mut strings: BTreeSet<String> = BTreeSet::new();
    // keep insertion order of devices like Python's dict
    let mut order: Vec<(u32, String, String)> = Vec::new();
    let mut devices: BTreeMap<(u32, String, String), BTreeSet<[u8; 16]>> = BTreeMap::new();
    for f in &files {
        let text = std::fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?;
        let v: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", f.display()))?;
        for k in ["type", "name", "hwids"] {
            if v.get(k).is_none() {
                return Err(format!(
                    "hwid description file \"{}\" does not contain \"{k}\"",
                    f.display()
                ));
            }
        }
        if v.get("compatible").is_none() && v.get("fwid").is_none() {
            return Err(format!(
                "hwid description file \"{}\" must contain one of compatible,fwid",
                f.display()
            ));
        }
        let devtype = match v["type"].as_str() {
            Some("devicetree") => DEVICE_TYPE_DEVICETREE,
            Some("uefi-fw") => DEVICE_TYPE_UEFI_FW,
            other => return Err(format!("{}: unknown type {other:?}", f.display())),
        };
        let name = v["name"].as_str().unwrap_or_default().to_string();
        for (k, kt) in [
            ("compatible", DEVICE_TYPE_DEVICETREE),
            ("fwid", DEVICE_TYPE_UEFI_FW),
        ] {
            let Some(val) = v.get(k) else { continue };
            if kt != devtype {
                return Err(format!(
                    "wrong attribute \"{k}\" for hwid description file \"{}\", device type: \"{devtype}\"",
                    f.display()
                ));
            }
            let val = val.as_str().unwrap_or_default().to_string();
            strings.insert(name.clone());
            strings.insert(val.clone());
            let key = (devtype, name.clone(), val);
            if !devices.contains_key(&key) {
                order.push(key.clone());
            }
            let set = devices.entry(key).or_default();
            for h in v["hwids"].as_array().into_iter().flatten() {
                let u = h
                    .as_str()
                    .and_then(parse_uuid)
                    .ok_or_else(|| format!("{}: bad hwid {h}", f.display()))?;
                set.insert(u);
            }
        }
    }
    let total = 1 + devices.values().map(|s| s.len()).sum::<usize>();
    let base = total * DEVICE_STRUCT_SIZE;
    let mut blob = Vec::new();
    let mut offsets = BTreeMap::new();
    for s in &strings {
        offsets.insert(s.clone(), (base + blob.len()) as u32);
        blob.extend_from_slice(s.as_bytes());
        blob.push(0);
    }
    let mut out = Vec::new();
    for key in &order {
        let (devtype, name, compat) = key;
        let desc = (DEVICE_STRUCT_SIZE as u32) | (devtype << 28);
        for chid in &devices[key] {
            out.extend_from_slice(&desc.to_le_bytes());
            out.extend_from_slice(&bytes_le(chid));
            out.extend_from_slice(&offsets[name].to_le_bytes());
            out.extend_from_slice(&offsets[compat].to_le_bytes());
        }
    }
    out.extend_from_slice(&[0u8; DEVICE_STRUCT_SIZE]);
    out.extend_from_slice(&blob);
    Ok(out)
}

pub fn parse_efifw_dir(path: &Path) -> Result<Vec<u8>, String> {
    if !path.is_dir() {
        return Err(format!(
            "{} is not a directory or it does not exist",
            path.display()
        ));
    }
    let entries: Vec<_> = std::fs::read_dir(path)
        .map_err(|e| e.to_string())?
        .filter_map(|e| e.ok())
        .collect();
    if entries.len() != 1 {
        return Err(format!(
            "{} must contain exactly one firmware image file",
            path.display()
        ));
    }
    let fw = entries[0].path();
    let payload = std::fs::read(&fw).map_err(|e| format!("{}: {e}", fw.display()))?;
    if payload.is_empty() {
        return Err(format!("{} is a zero byte file!", fw.display()));
    }
    let abs = std::path::absolute(path).map_err(|e| e.to_string())?;
    let mut fwid = abs
        .file_name()
        .map(|n| n.as_encoded_bytes().to_vec())
        .unwrap_or_default();
    fwid.push(0);
    let mut out = Vec::with_capacity(16 + fwid.len() + payload.len());
    for v in [0xFEEDDEADu32, 16, fwid.len() as u32, payload.len() as u32] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&fwid);
    out.extend_from_slice(&payload);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbat_text_merge() {
        let s = merge_sbat(&[], &[STUB_SBAT.to_string()]).unwrap();
        assert_eq!(s, STUB_SBAT);
        let s = merge_sbat(&[], &["garbage".into()]).unwrap();
        assert_eq!(s, format!("{SBAT_HEADER}\n"));
    }

    #[test]
    fn uuid_le() {
        let u = parse_uuid("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        assert_eq!(
            bytes_le(&u)[..8],
            [0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66]
        );
    }
}
