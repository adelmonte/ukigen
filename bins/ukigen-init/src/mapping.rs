//! LUKS unlock specs collected from the cmdline and /etc/crypttab.

use std::time::Duration;

use crate::devref::{DeviceRef, Uuid};

#[derive(Debug, Clone)]
pub struct LuksMapping {
    pub dref: DeviceRef,
    pub name: String,
    pub keyfile: String,
    pub options: Vec<String>,
    pub header: String,
    pub header_ref: Option<DeviceRef>,
    pub token_timeout: Duration,
    pub token_timeout_explicit: bool,
    pub keyfile_ref: Option<DeviceRef>,
    pub keyfile_timeout: Duration,
    pub key_slot: i32,
    pub tries: u32,
    pub no_fail: bool,
    pub keyfile_offset: u64,
    pub keyfile_size: u64,
}

impl LuksMapping {
    pub fn new(dref: DeviceRef, name: String) -> Self {
        LuksMapping {
            dref,
            name,
            keyfile: String::new(),
            options: vec![],
            header: String::new(),
            header_ref: None,
            token_timeout: Duration::from_secs(30), // systemd default
            token_timeout_explicit: false,
            keyfile_ref: None,
            keyfile_timeout: Duration::ZERO,
            key_slot: -1,
            tries: 0,
            no_fail: false,
            keyfile_offset: 0,
            keyfile_size: 0,
        }
    }
}

/// rd.luks.options value -> dm-crypt optional parameter.
pub fn rd_luks_option(o: &str) -> Option<&'static str> {
    Some(match o {
        "discard" => "allow_discards",
        "same-cpu-crypt" => "same_cpu_crypt",
        "submit-from-crypt-cpus" => "submit_from_crypt_cpus",
        "no-read-workqueue" => "no_read_workqueue",
        "no-write-workqueue" => "no_write_workqueue",
        _ => return None,
    })
}

pub fn find_or_create<'a>(list: &'a mut Vec<LuksMapping>, u: &Uuid) -> &'a mut LuksMapping {
    let target = DeviceRef::FsUuid(u.clone());
    if let Some(i) = list.iter().position(|m| m.dref == target) {
        return &mut list[i];
    }
    list.push(LuksMapping::new(target, format!("luks-{u}")));
    list.last_mut().unwrap()
}

/// "path:UUID=..." -> (path, Some(ref)); plain path -> (path, None).
pub fn parse_path_with_device_ref(raw: &str, field: &str) -> Result<(String, Option<DeviceRef>), String> {
    if let Some((before, right)) = raw.split_once(':') {
        if ["UUID=", "LABEL=", "PARTUUID=", "PARTLABEL="].iter().any(|p| right.starts_with(p)) {
            let r = DeviceRef::parse(right).map_err(|e| format!("{field} device ref {right:?}: {e}"))?;
            return Ok((before.to_string(), Some(r)));
        }
    }
    Ok((raw.to_string(), None))
}
