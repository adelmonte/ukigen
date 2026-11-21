//! Block device probing (superblock magic), ported from booster's blkinfo.go.

use std::fs::File;
use std::os::unix::fs::FileExt;

use crate::devref::Uuid;
use crate::log::{debug, info, warning};
use crate::util::{fixed_str, from_utf16le};

pub const GPT_ATTR_READ_ONLY: u64 = 1 << 60;
pub const GPT_ATTR_DO_NOT_AUTOMOUNT: u64 = 1 << 63;

#[derive(Debug, Clone)]
pub struct GptPart {
    pub num: i64,
    pub type_guid: Uuid,
    pub uuid: Uuid,
    pub name: String,
    pub attributes: u64,
}

#[derive(Debug, Clone, Default)]
pub enum BlkData {
    #[default]
    None,
    Gpt(Vec<GptPart>),
    Mdraid { level: u32 },
}

#[derive(Debug, Clone, Default)]
pub struct BlkInfo {
    pub path: String,
    pub symlinks: Vec<String>,
    pub format: String,
    pub is_fs: bool,
    pub uuid: Uuid,
    pub label: String,
    pub hw_path: String,
    pub wwid: Vec<String>,
    pub data: BlkData,
}

fn read(f: &File, off: u64, n: usize) -> Option<Vec<u8>> {
    let mut b = vec![0u8; n];
    f.read_exact_at(&mut b, off).ok()?;
    Some(b)
}

fn blk(format: &str, is_fs: bool, uuid: Vec<u8>, label: String) -> BlkInfo {
    BlkInfo { format: format.into(), is_fs, uuid: Uuid(uuid), label, ..Default::default() }
}

pub fn convert_gpt_uuid(d: &[u8]) -> Vec<u8> {
    vec![d[3], d[2], d[1], d[0], d[5], d[4], d[7], d[6], d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]
}

fn sector_size(f: &File) -> u64 {
    const BLKSSZGET: libc::c_ulong = 0x1268;
    let mut v: libc::c_int = 0;
    match crate::sys::ioctl_ptr(f, BLKSSZGET, &mut v) {
        Ok(_) if v > 0 => v as u64,
        _ => {
            debug!("unable to get sector size, using 512");
            512
        }
    }
}

fn probe_gpt(f: &File) -> Option<BlkInfo> {
    let lba = sector_size(f);
    let hdr = lba;
    if read(f, hdr, 8)? != b"EFI PART" {
        return None;
    }
    let uuid = convert_gpt_uuid(&read(f, hdr + 0x38, 16)?);
    let loc = read(f, hdr + 0x48, 16)?;
    let part_lba = u64::from_le_bytes(loc[0..8].try_into().ok()?);
    let part_num = u32::from_le_bytes(loc[8..12].try_into().ok()?);
    let part_size = u32::from_le_bytes(loc[12..16].try_into().ok()?) as u64;
    // UEFI: entry size is 128 * 2^n; keep the whole table small (a crafted USB stick
    // must not be able to make PID 1 allocate gigabytes)
    if !(0x80..=4096).contains(&part_size) || !part_size.is_power_of_two() || part_num > 4096 || part_num as u64 * part_size > 1 << 20 {
        return None;
    }
    let table = read(f, part_lba.checked_mul(lba)?, (part_num as u64 * part_size) as usize)?;
    let mut parts = Vec::new();
    for i in 0..part_num as u64 {
        let e = &table[(i * part_size) as usize..((i + 1) * part_size) as usize];
        let t = convert_gpt_uuid(&e[0..16]);
        if t.iter().all(|&b| b == 0) {
            continue;
        }
        parts.push(GptPart {
            num: i as i64,
            type_guid: Uuid(t),
            uuid: Uuid(convert_gpt_uuid(&e[16..32])),
            attributes: u64::from_le_bytes(e[0x30..0x38].try_into().ok()?),
            name: from_utf16le(&e[0x38..]),
        });
    }
    Some(BlkInfo { format: "gpt".into(), uuid: Uuid(uuid), data: BlkData::Gpt(parts), ..Default::default() })
}

fn probe_mbr(f: &File) -> Option<BlkInfo> {
    if read(f, 0x1fe, 2)? != b"\x55\xaa" {
        return None;
    }
    let s = read(f, 0x1bc, 2)?;
    if s != b"\x00\x00" && s != b"\x5a\x5a" {
        return None;
    }
    let b = read(f, 0x1b8, 4)?;
    Some(blk("mbr", false, vec![b[3], b[2], b[1], b[0]], String::new()))
}

fn probe_fat(f: &File) -> Option<BlkInfo> {
    if read(f, 0x1fe, 2)? != b"\x55\xaa" {
        return None;
    }
    let s = read(f, 0, 3)?;
    if s[0] != 0xeb || s[2] != 0x90 {
        return None;
    }
    for (sig, id, label) in [(0x26u64, 0x27u64, 0x2bu64), (0x42, 0x43, 0x47)] {
        let b = read(f, sig, 1)?;
        if b[0] == 0x28 || b[0] == 0x29 {
            let i = read(f, id, 4)?;
            let l = read(f, label, 11)?;
            let l = String::from_utf8_lossy(&l).trim_end_matches(' ').to_string();
            return Some(blk("fat", true, vec![i[3], i[2], i[1], i[0]], l));
        }
    }
    None
}

pub fn probe_luks(f: &File) -> Option<BlkInfo> {
    if read(f, 0, 6)? != b"LUKS\xba\xbe" {
        return None;
    }
    let v = read(f, 6, 2)?;
    let version = (v[0] as u16) << 8 | v[1] as u16;
    let data = read(f, 0xa8, 40)?;
    let s = String::from_utf8_lossy(&data[..36]).into_owned();
    let uuid = match Uuid::parse(&s) {
        Ok(u) => u,
        Err(e) => {
            warning!("unable to parse luks uuid {s}: {e}");
            return None;
        }
    };
    let label = if version == 2 { fixed_str(&read(f, 0x18, 48)?) } else { String::new() };
    Some(BlkInfo { format: "luks".into(), uuid, label, ..Default::default() })
}

pub fn probe_luks_header(path: &str) -> Option<BlkInfo> {
    probe_luks(&File::open(path).ok()?)
}

fn probe_ext4(f: &File) -> Option<BlkInfo> {
    if read(f, 0x438, 2)? != b"\x53\xef" {
        return None;
    }
    Some(blk("ext4", true, read(f, 0x468, 16)?, fixed_str(&read(f, 0x478, 16)?)))
}

fn probe_btrfs(f: &File) -> Option<BlkInfo> {
    if read(f, 0x10040, 8)? != b"_BHRfS_M" {
        return None;
    }
    Some(blk("btrfs", true, read(f, 0x1011b, 16)?, fixed_str(&read(f, 0x1012b, 256)?)))
}

fn probe_xfs(f: &File) -> Option<BlkInfo> {
    if read(f, 0, 4)? != b"XFSB" {
        return None;
    }
    Some(blk("xfs", true, read(f, 0x20, 16)?, fixed_str(&read(f, 0x6c, 12)?)))
}

fn probe_f2fs(f: &File) -> Option<BlkInfo> {
    if read(f, 0x400, 4)? != b"\x10\x20\xF5\xF2" {
        return None;
    }
    Some(blk("f2fs", true, read(f, 0x46c, 16)?, from_utf16le(&read(f, 0x47c, 512)?)))
}

fn probe_lvm(f: &File) -> Option<BlkInfo> {
    if read(f, 0x200, 8)? != b"LABELONE" || read(f, 0x218, 8)? != b"LVM2 001" {
        return None;
    }
    let hs = u32::from_le_bytes(read(f, 0x214, 4)?.try_into().ok()?) as u64;
    Some(blk("lvm", true, read(f, 0x200 + hs, 32)?, String::new()))
}

fn probe_mdraid(f: &File) -> Option<BlkInfo> {
    let m = u32::from_le_bytes(read(f, 0x1000, 4)?.try_into().ok()?);
    if m != 0xa92b4efc || u32::from_le_bytes(read(f, 0x1004, 4)?.try_into().ok()?) != 1 {
        return None;
    }
    let uuid = read(f, 0x1010, 16)?;
    let level = u32::from_le_bytes(read(f, 0x1048, 4)?.try_into().ok()?);
    let mut b = blk("mdraid", true, uuid, String::new());
    b.data = BlkData::Mdraid { level };
    Some(b)
}

fn probe_swap(f: &File) -> Option<BlkInfo> {
    let m = read(f, 4086, 10)?;
    if m != b"SWAP-SPACE" && m != b"SWAPSPACE2" && m != b"S1SUSPEND\0" {
        return None;
    }
    let l = read(f, 1052, 16)?;
    let end = l.iter().rposition(|&c| c != 0).map_or(0, |p| p + 1);
    Some(blk("swap", true, read(f, 1036, 16)?, String::from_utf8_lossy(&l[..end]).into_owned()))
}

fn probe_iso9660(f: &File) -> Option<BlkInfo> {
    if &read(f, 16 * 2048, 6)?[1..] != b"CD001" {
        return None;
    }
    Some(blk("iso9660", true, vec![], String::new()))
}

fn probe_erofs(f: &File) -> Option<BlkInfo> {
    let sb = read(f, 1024, 128)?;
    if u32::from_le_bytes(sb[0..4].try_into().ok()?) != 0xE0F5E1E2 {
        return None;
    }
    let l = &sb[64..80];
    let end = l.iter().rposition(|&c| c != 0).map_or(0, |p| p + 1);
    Some(blk("erofs", true, sb[48..64].to_vec(), String::from_utf8_lossy(&l[..end]).into_owned()))
}

#[derive(Debug)]
pub enum ProbeError {
    Unknown,
    Io(std::io::Error),
}

pub fn read_blk_info(path: &str) -> Result<BlkInfo, ProbeError> {
    let f = File::open(path).map_err(ProbeError::Io)?;
    type P = fn(&File) -> Option<BlkInfo>;
    let probes: [P; 13] = [
        probe_iso9660, probe_gpt, probe_fat, probe_mbr, probe_luks, probe_ext4, probe_btrfs, probe_xfs, probe_f2fs, probe_lvm,
        probe_mdraid, probe_swap, probe_erofs,
    ];
    for p in probes {
        if let Some(mut b) = p(&f) {
            info!("blkinfo for {path}: type={} UUID={} LABEL={}", b.format, b.uuid, b.label);
            b.path = path.to_string();
            return Ok(b);
        }
    }
    Err(ProbeError::Unknown)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn probes_ext4_and_luks() {
        let dir = std::env::temp_dir().join(format!("ukigen-blk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("ext4");
        let mut d = vec![0u8; 0x1000];
        d[0x438..0x43a].copy_from_slice(b"\x53\xef");
        d[0x468..0x478].copy_from_slice(&[0x11; 16]);
        d[0x478..0x47c].copy_from_slice(b"root");
        std::fs::File::create(&p).unwrap().write_all(&d).unwrap();
        let b = read_blk_info(p.to_str().unwrap()).unwrap();
        assert_eq!((b.format.as_str(), b.label.as_str(), b.is_fs), ("ext4", "root", true));

        let p = dir.join("luks");
        let mut d = vec![0u8; 0x1000];
        d[0..6].copy_from_slice(b"LUKS\xba\xbe");
        d[7] = 2;
        d[0x18..0x1c].copy_from_slice(b"labl");
        d[0xa8..0xa8 + 36].copy_from_slice(b"d1f6f7a0-9b4c-4a3e-8f1d-0123456789ab");
        std::fs::File::create(&p).unwrap().write_all(&d).unwrap();
        let b = read_blk_info(p.to_str().unwrap()).unwrap();
        assert_eq!((b.format.as_str(), b.label.as_str()), ("luks", "labl"));
        assert_eq!(b.uuid.to_string(), "d1f6f7a0-9b4c-4a3e-8f1d-0123456789ab");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
