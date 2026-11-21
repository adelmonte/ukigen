//! /etc/crypttab inside the image (only x-initrd.attach entries are copied there by the generator).

use std::time::Duration;

use crate::devref::DeviceRef;
use crate::log::debug;
use crate::mapping::{self, parse_path_with_device_ref, LuksMapping};

pub fn parse_duration(s: &str) -> Result<Duration, String> {
    match s.parse::<u64>() {
        Ok(n) => Ok(Duration::from_secs(n)),
        Err(_) => crate::util::parse_go_duration(s),
    }
}

pub fn parse(text: &str) -> Result<Vec<LuksMapping>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 2 {
            continue;
        }
        let (name, dev) = (f[0], f[1]);
        let keyfile = f.get(2).copied().unwrap_or("");
        let opts = f.get(3).copied().unwrap_or("");
        let dref = DeviceRef::parse(dev).map_err(|e| format!("crypttab: entry {name:?}: invalid device {dev:?}: {e}"))?;
        let mut m = LuksMapping::new(dref, name.to_string());
        if !keyfile.is_empty() && keyfile != "none" && keyfile != "-" {
            let (p, r) = parse_path_with_device_ref(keyfile, "keyfile").map_err(|e| format!("crypttab: entry {name:?}: {e}"))?;
            m.keyfile = p;
            m.keyfile_ref = r;
        }
        let mut skip = false;
        let bad = |o: &str, v: &str| format!("crypttab: entry {name:?}: invalid {o} value {v:?}");
        for o in opts.split(',').map(str::trim).filter(|o| !o.is_empty()) {
            match o {
                "x-initrd.attach" | "luks" => {}
                "noauto" | "swap" | "tmp" | "plain" | "bitlk" | "tcrypt" => skip = true,
                "nofail" => m.no_fail = true,
                _ if mapping::rd_luks_option(o).is_some() => m.options.push(mapping::rd_luks_option(o).unwrap().into()),
                _ => {
                    let (k, v) = o.split_once('=').unwrap_or((o, ""));
                    match k {
                        "tries" => m.tries = v.parse().map_err(|_| bad("tries=", v))?,
                        "key-slot" => m.key_slot = v.parse().map_err(|_| bad("key-slot=", v))?,
                        "keyfile-offset" => m.keyfile_offset = v.parse().map_err(|_| bad("keyfile-offset=", v))?,
                        "keyfile-size" => m.keyfile_size = v.parse().map_err(|_| bad("keyfile-size=", v))?,
                        "keyfile-timeout" => m.keyfile_timeout = parse_duration(v).map_err(|_| bad("keyfile-timeout=", v))?,
                        "header" => {
                            let (p, r) = parse_path_with_device_ref(v, "header").map_err(|e| format!("crypttab: entry {name:?}: {e}"))?;
                            m.header = p;
                            m.header_ref = r;
                        }
                        "fido2-device" | "tpm2-device" => {}
                        "token-timeout" => {
                            m.token_timeout = crate::cmdline::parse_token_timeout(v).map_err(|_| bad("token-timeout=", v))?;
                            m.token_timeout_explicit = true;
                        }
                        _ => debug!("crypttab: entry {name:?}: unknown option {o:?}, ignoring"),
                    }
                }
            }
        }
        if !skip {
            out.push(m);
        }
    }
    Ok(out)
}

/// Merge a crypttab entry into a cmdline mapping for the same device (cmdline wins).
pub fn merge(dst: &mut LuksMapping, src: &LuksMapping) {
    if !dst.token_timeout_explicit && src.token_timeout_explicit {
        dst.token_timeout = src.token_timeout;
        dst.token_timeout_explicit = true;
    }
    if dst.keyfile.is_empty() && !src.keyfile.is_empty() {
        dst.keyfile = src.keyfile.clone();
        dst.keyfile_ref = src.keyfile_ref.clone();
        dst.keyfile_offset = src.keyfile_offset;
        dst.keyfile_size = src.keyfile_size;
        dst.keyfile_timeout = src.keyfile_timeout;
    }
    if dst.key_slot == -1 && src.key_slot != -1 {
        dst.key_slot = src.key_slot;
    }
    if dst.tries == 0 && src.tries != 0 {
        dst.tries = src.tries;
    }
    if dst.header.is_empty() && !src.header.is_empty() {
        dst.header = src.header.clone();
        dst.header_ref = src.header_ref.clone();
    }
    dst.options.extend(src.options.iter().cloned());
}

#[cfg(test)]
mod tests {
    #[test]
    fn crypttab() {
        let t = "# c\ncryptroot UUID=d1f6f7a0-9b4c-4a3e-8f1d-0123456789ab /k.bin luks,discard,tries=3,key-slot=1,x-initrd.attach\nswapc /dev/sdb2 /dev/urandom swap\nbad\n";
        let m = super::parse(t).unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].name, "cryptroot");
        assert_eq!((m[0].tries, m[0].key_slot), (3, 1));
        assert_eq!(m[0].options, ["allow_discards"]);
        assert_eq!(m[0].keyfile, "/k.bin");
        assert!(super::parse("x /dev/sda none tries=abc\n").is_err());
    }
}
