//! Kernel command line parsing, a port of booster's getNextParam/parseParams.

use std::collections::HashMap;
use std::time::Duration;

use crate::devref::{DeviceRef, Uuid};
use crate::log::{self, warning};
use crate::mapping::{self, LuksMapping};

#[derive(Debug, Default)]
pub struct Cmdline {
    pub root: Option<DeviceRef>,
    pub resume: Option<DeviceRef>,
    pub init: Option<String>,
    pub rootfstype: String,
    pub rootflags: String,
    pub read_only: Option<bool>,
    pub zfs: String,
    pub extra_force_load: Vec<String>,
    pub module_params: HashMap<String, Vec<String>>,
    pub luks: Vec<LuksMapping>,
}

/// Returns (key, value, next index). Handles quotes and backslash escapes like booster.
pub fn next_param(params: &str, index: usize) -> (String, String, usize) {
    let (mut key_complete, mut in_quote, mut escaping, mut copy_mode) = (false, false, false, false);
    let mut last = '\0';
    let (mut key, mut value) = (String::new(), String::new());
    for (i, r) in params[index..].char_indices() {
        let copy = |r: char, key: &mut String, value: &mut String, copy_mode: &mut bool, last: &mut char| {
            *copy_mode = true;
            *last = r;
            if !key_complete { key.push(r) } else { value.push(r) }
        };
        if copy_mode && escaping {
            copy(r, &mut key, &mut value, &mut copy_mode, &mut last);
            escaping = false;
            continue;
        }
        match r {
            '\\' => {
                copy_mode = true;
                escaping = true;
            }
            '\0' | '\n' | '\r' | '\t' | ' ' => {
                if !copy_mode {
                    continue;
                }
                if !in_quote {
                    return (key, value, index + i + 1);
                }
                copy(r, &mut key, &mut value, &mut copy_mode, &mut last);
            }
            '"' => {
                copy_mode = true;
                if in_quote {
                    in_quote = false;
                    if key_complete {
                        return (key, value, index + i + 1);
                    }
                    continue;
                }
                if (!key_complete && !key.is_empty()) || (key_complete && !value.is_empty() && last != '=') {
                    warning!("while parsing cmdline parameter unexpected \" found at {}, input may be malformed, attempting to proceed", index + i);
                    copy(r, &mut key, &mut value, &mut copy_mode, &mut last);
                    continue;
                }
                in_quote = true;
            }
            '=' => {
                if !key_complete {
                    key_complete = true;
                } else {
                    copy(r, &mut key, &mut value, &mut copy_mode, &mut last);
                }
            }
            _ => copy(r, &mut key, &mut value, &mut copy_mode, &mut last),
        }
    }
    (key, value, params.len())
}

pub fn parse_token_timeout(s: &str) -> Result<Duration, String> {
    if s.is_empty() {
        return Err("empty timeout value".into());
    }
    if s.chars().all(|c| c.is_ascii_digit()) {
        return s.parse::<u64>().map(Duration::from_secs).map_err(|e| e.to_string());
    }
    crate::util::parse_go_duration(s)
}

pub fn parse(params: &str) -> Result<Cmdline, String> {
    let mut c = Cmdline::default();
    let mut luks_options: Option<Vec<String>> = None;
    let mut token_timeout: Option<Duration> = None;
    let mut i = 0;
    while i < params.len() {
        let (key, value, n) = next_param(params, i);
        i = n;
        match key.as_str() {
            "" => warning!("attempting to parse a parameter returned a blank key, cmdline may be malformed somewhere around {i}"),
            "booster.log" | "ukigen.log" => {
                for p in value.split(',') {
                    match p {
                        "debug" => log::LEVEL.store(log::DEBUG, std::sync::atomic::Ordering::Relaxed),
                        "info" => log::LEVEL.store(log::INFO, std::sync::atomic::Ordering::Relaxed),
                        "warning" => log::LEVEL.store(log::WARNING, std::sync::atomic::Ordering::Relaxed),
                        "error" => log::LEVEL.store(log::ERROR, std::sync::atomic::Ordering::Relaxed),
                        "console" => log::TO_CONSOLE.store(true, std::sync::atomic::Ordering::Relaxed),
                        "null" => log::LEVEL.store(log::NONE, std::sync::atomic::Ordering::Relaxed),
                        other => warning!("unknown booster.log key: {other}"),
                    }
                }
            }
            "booster.debug" | "ukigen.debug" => {
                log::LEVEL.store(log::DEBUG, std::sync::atomic::Ordering::Relaxed);
                log::TO_CONSOLE.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            "quiet" => log::LEVEL.store(log::ERROR, std::sync::atomic::Ordering::Relaxed),
            "root" => c.root = Some(DeviceRef::parse(&value).map_err(|e| format!("root={value}: {e}"))?),
            "rd.modules_force_load" => {
                if !value.is_empty() {
                    c.extra_force_load.extend(value.split(',').map(String::from));
                }
            }
            "resume" => c.resume = Some(DeviceRef::parse(&value).map_err(|e| format!("resume={value}: {e}"))?),
            "init" => c.init = Some(value),
            "rootfstype" => c.rootfstype = value,
            "rootflags" => c.rootflags = value,
            "ro" => c.read_only = Some(true),
            "rw" => c.read_only = Some(false),
            "rd.luks.options" => {
                let mut opts = Vec::new();
                for o in value.split(',') {
                    if let Some(t) = o.strip_prefix("token-timeout=") {
                        token_timeout = Some(parse_token_timeout(t).map_err(|e| format!("invalid token-timeout in rd.luks.options: {e}"))?);
                        continue;
                    }
                    if o.starts_with("fido2-device=") || o.starts_with("tpm2-device=") {
                        continue;
                    }
                    let flag = mapping::rd_luks_option(o).ok_or_else(|| format!("unknown value in rd.luks.options: {o}"))?;
                    opts.push(flag.to_string());
                }
                luks_options = Some(opts);
            }
            "rd.luks.name" => {
                let parts: Vec<&str> = value.split('=').collect();
                if parts.len() != 2 {
                    return Err(format!("invalid rd.luks.name kernel parameter {value}, expected format rd.luks.name=<UUID>=<name>"));
                }
                let u = Uuid::parse(parts[0]).map_err(|e| format!("invalid UUID {} {e}", parts[0]))?;
                mapping::find_or_create(&mut c.luks, &u).name = parts[1].to_string();
            }
            "rd.luks.uuid" => {
                let u = Uuid::parse(&value).map_err(|e| format!("invalid UUID {value} in rd.luks.uuid boot param: {e}"))?;
                mapping::find_or_create(&mut c.luks, &u);
            }
            "rd.luks.key" => {
                let (u, keyfile) = match value.split_once('=') {
                    None => {
                        if c.luks.len() != 1 {
                            return Err(format!("invalid rd.luks.key kernel parameter {value}, more than 1 luks device"));
                        }
                        let DeviceRef::FsUuid(u) = &c.luks[0].dref else { return Err("rd.luks.key: mapping has no UUID".into()) };
                        (u.clone(), value.clone())
                    }
                    Some((a, b)) => (Uuid::parse(a).map_err(|e| format!("invalid UUID {value} in rd.luks.key boot param: {e}"))?, b.to_string()),
                };
                mapping::find_or_create(&mut c.luks, &u).keyfile = keyfile;
            }
            "rd.luks.header" => {
                let Some((a, path)) = value.split_once('=') else {
                    return Err(format!("invalid rd.luks.header kernel parameter {value:?}, expected format rd.luks.header=<UUID>=<path>"));
                };
                let u = Uuid::parse(a).map_err(|e| format!("invalid UUID {a} in rd.luks.header boot param: {e}"))?;
                if path.is_empty() {
                    return Err("rd.luks.header: header path is empty".into());
                }
                let (p, r) = mapping::parse_path_with_device_ref(path, "header").map_err(|e| format!("rd.luks.header: {e}"))?;
                let m = mapping::find_or_create(&mut c.luks, &u);
                m.header = p;
                m.header_ref = r;
            }
            "zfs" => c.zfs = value,
            _ => {
                if let Some(dot) = key.find('.') {
                    if !value.is_empty() {
                        let (m, p) = (key[..dot].replace('-', "_"), &key[dot + 1..]);
                        c.module_params.entry(m).or_default().push(format!("{p}={value}"));
                    }
                }
            }
        }
    }
    for m in &mut c.luks {
        if let Some(o) = &luks_options {
            m.options = o.clone();
        }
        if let Some(t) = token_timeout {
            m.token_timeout = t;
            m.token_timeout_explicit = true;
        }
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params() {
        let s = r#"root=UUID=d1f6f7a0-9b4c-4a3e-8f1d-0123456789ab rw  quiet init="/usr/lib/sys temd" i915.enable_guc=2 rootflags=subvol=@,compress=zstd"#;
        let c = parse(s).unwrap();
        assert!(matches!(c.root, Some(DeviceRef::FsUuid(_))));
        assert_eq!(c.read_only, Some(false));
        assert_eq!(c.init.as_deref(), Some("/usr/lib/sys temd"));
        assert_eq!(c.module_params["i915"], ["enable_guc=2"]);
        assert_eq!(c.rootflags, "subvol=@,compress=zstd");
    }

    #[test]
    fn luks_params() {
        let u = "d1f6f7a0-9b4c-4a3e-8f1d-0123456789ab";
        let c = parse(&format!("rd.luks.name={u}=cryptroot rd.luks.options=discard rd.luks.key=/k")).unwrap();
        assert_eq!(c.luks.len(), 1);
        assert_eq!(c.luks[0].name, "cryptroot");
        assert_eq!(c.luks[0].keyfile, "/k");
        assert_eq!(c.luks[0].options, ["allow_discards"]);
    }
}
