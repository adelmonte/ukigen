//! UUIDs and device references (root=, resume=, rd.luks.*), ported from booster.

use std::fmt;

#[derive(Clone, PartialEq, Eq, Default, Hash)]
pub struct Uuid(pub Vec<u8>);

impl Uuid {
    pub fn parse(s: &str) -> Result<Uuid, String> {
        if s.len() != 36 {
            return Err(format!("expected input length is 36, got length {}", s.len()));
        }
        let b = s.as_bytes();
        for (i, c) in b.iter().enumerate() {
            let dash = matches!(i, 8 | 13 | 18 | 23);
            if dash != (*c == b'-') || (!dash && !c.is_ascii_hexdigit()) {
                return Err("invalid UUID format".into());
            }
        }
        let hex: String = s.chars().filter(|c| *c != '-').collect();
        Ok(Uuid((0..16).map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap()).collect()))
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let u = &self.0;
        if u.len() == 16 {
            write!(f, "{}-{}-{}-{}-{}", hex(&u[0..4]), hex(&u[4..6]), hex(&u[6..8]), hex(&u[8..10]), hex(&u[10..]))
        } else {
            f.write_str(&hex(u))
        }
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum DeviceRef {
    Path(String),
    GptType(Uuid),
    GptUuid(Uuid),
    GptUuidPartoff(Uuid, i64),
    GptLabel(String),
    FsUuid(Uuid),
    FsLabel(String),
    HwPath(String),
    WwId(String),
}

impl DeviceRef {
    pub fn parse(param: &str) -> Result<DeviceRef, String> {
        let bad_uuid = |e: String| format!("unable to parse UUID parameter {param}: {e}");
        for p in ["UUID=", "/dev/disk/by-uuid/"] {
            if let Some(u) = param.strip_prefix(p) {
                return Ok(DeviceRef::FsUuid(Uuid::parse(u).map_err(bad_uuid)?));
            }
        }
        for p in ["LABEL=", "/dev/disk/by-label/"] {
            if let Some(l) = param.strip_prefix(p) {
                return Ok(DeviceRef::FsLabel(l.to_string()));
            }
        }
        if let Some(u) = param.strip_prefix("PARTUUID=") {
            if let Some(idx) = u.find("/PARTNROFF=") {
                let off = &u[idx + 11..];
                let n: i64 = off.parse().map_err(|_| format!("unable to parse PARTNROFF= value {off}"))?;
                return Ok(DeviceRef::GptUuidPartoff(Uuid::parse(&u[..idx]).map_err(bad_uuid)?, n));
            }
            return Ok(DeviceRef::GptUuid(Uuid::parse(u).map_err(bad_uuid)?));
        }
        if let Some(u) = param.strip_prefix("/dev/disk/by-partuuid/") {
            return Ok(DeviceRef::GptUuid(Uuid::parse(u).map_err(bad_uuid)?));
        }
        for p in ["PARTLABEL=", "/dev/disk/by-partlabel/"] {
            if let Some(l) = param.strip_prefix(p) {
                return Ok(DeviceRef::GptLabel(l.to_string()));
            }
        }
        for p in ["HWPATH=", "/dev/disk/by-path/"] {
            if let Some(l) = param.strip_prefix(p) {
                return Ok(DeviceRef::HwPath(l.to_string()));
            }
        }
        for p in ["WWID=", "/dev/disk/by-id/"] {
            if let Some(l) = param.strip_prefix(p) {
                return Ok(DeviceRef::WwId(l.to_string()));
            }
        }
        if param.starts_with("/dev/") {
            return Ok(DeviceRef::Path(param.to_string()));
        }
        Err("unable to parse the device reference".into())
    }

    pub fn depends_on_gpt(&self) -> bool {
        matches!(
            self,
            DeviceRef::GptType(_)
                | DeviceRef::GptUuid(_)
                | DeviceRef::GptUuidPartoff(..)
                | DeviceRef::GptLabel(_)
                | DeviceRef::HwPath(_)
                | DeviceRef::WwId(_)
        )
    }
}

/// Partition device path: /dev/sda + 0 -> /dev/sda1, /dev/nvme0n1 + 0 -> /dev/nvme0n1p1
pub fn dev_path_for_partition(parent: &str, num: i64) -> String {
    let p = if parent.starts_with("/dev/nvme") || parent.starts_with("/dev/mmcblk") || parent.starts_with("/dev/loop") {
        "p"
    } else {
        ""
    };
    format!("{parent}{p}{}", num + 1)
}

pub fn root_autodiscovery_gpt_type() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some("4f68bce3-e8cd-4db1-96e7-fbcaf984b709"),
        "x86" => Some("44479540-f297-41b2-9af7-d131d5f0458a"),
        "arm" => Some("69dad710-2ce4-4e3c-b16c-21a1d49abed3"),
        "aarch64" => Some("b921b045-1df0-41c3-af44-4c6f280d3fae"),
        "riscv64" => Some("72ec70a6-cf74-40e6-bd49-4bda08e8f224"),
        "loongarch64" => Some("77055800-792c-4f94-b39a-98c91b762bb6"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refs() {
        let u = "d1f6f7a0-9b4c-4a3e-8f1d-0123456789ab";
        assert_eq!(DeviceRef::parse(&format!("UUID={u}")).unwrap(), DeviceRef::FsUuid(Uuid::parse(u).unwrap()));
        assert_eq!(Uuid::parse(u).unwrap().to_string(), u);
        assert_eq!(DeviceRef::parse("LABEL=root").unwrap(), DeviceRef::FsLabel("root".into()));
        assert!(matches!(DeviceRef::parse(&format!("PARTUUID={u}/PARTNROFF=2")).unwrap(), DeviceRef::GptUuidPartoff(_, 2)));
        assert_eq!(DeviceRef::parse("/dev/vda2").unwrap(), DeviceRef::Path("/dev/vda2".into()));
        assert!(DeviceRef::parse("bogus").is_err());
        assert!(Uuid::parse("zzzzzzzz-9b4c-4a3e-8f1d-0123456789ab").is_err());
        assert_eq!(dev_path_for_partition("/dev/nvme0n1", 1), "/dev/nvme0n1p2");
        assert_eq!(dev_path_for_partition("/dev/vda", 0), "/dev/vda1");
    }
}
