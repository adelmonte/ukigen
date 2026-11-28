//! Host-only early microcode: an Intel microcode cpio (intel-ucode.img) cut down
//! to the updates for the CPU this runs on.

use crate::Error;

const INTEL_BIN: &str = "kernel/x86/microcode/GenuineIntel.bin";
const NEWC_HDR: usize = 110;

/// CPUID leaf 1 EAX, what Intel microcode headers are matched against.
#[cfg(target_arch = "x86_64")]
#[allow(unused_unsafe)]
pub fn cpu_signature() -> u32 {
    unsafe { std::arch::x86_64::__cpuid(1).eax }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn cpu_signature() -> u32 {
    0
}

fn le32(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
}

/// Intel updates in `bin` whose header or extended signature table names `sig`.
/// The platform-ID mask is not checked, so a few extra updates may be kept;
/// the kernel picks the right one among them.
pub fn filter_intel(bin: &[u8], sig: u32) -> Result<Vec<u8>, Error> {
    let bad = |o: usize| Error::msg(format!("malformed Intel microcode at offset {o}"));
    let mut out = Vec::new();
    let mut o = 0;
    while o < bin.len() {
        let hdr_sig = le32(bin, o + 12).ok_or_else(|| bad(o))?;
        let data = match le32(bin, o + 28).ok_or_else(|| bad(o))? {
            0 => 2000,
            n => n as usize,
        };
        let total = match le32(bin, o + 32).ok_or_else(|| bad(o))? {
            0 => 2048,
            n => n as usize,
        };
        if total < 48 + data || o + total > bin.len() {
            return Err(bad(o));
        }
        let mut hit = hdr_sig == sig;
        let ext = o + 48 + data;
        if !hit && total >= 48 + data + 20 {
            let count = le32(bin, ext).ok_or_else(|| bad(o))? as usize;
            hit = (0..count).any(|i| le32(bin, ext + 20 + i * 12) == Some(sig));
        }
        if hit {
            out.extend_from_slice(&bin[o..o + total]);
        }
        o += total;
    }
    Ok(out)
}

fn hex_field(img: &[u8], o: usize, i: usize) -> Option<usize> {
    let f = img.get(o + 6 + i * 8..o + 14 + i * 8)?;
    usize::from_str_radix(std::str::from_utf8(f).ok()?, 16).ok()
}

/// `img` with GenuineIntel.bin reduced to the updates for `sig`, or None when it
/// has none. Every byte before that file is kept as-is, so the update data stays
/// at the same (aligned) offset.
pub fn host_only(img: &[u8], sig: u32) -> Result<Option<Vec<u8>>, Error> {
    let align4 = |n: usize| (n + 3) & !3;
    let mut o = 0;
    while img.get(o..o + 6) == Some(b"070701".as_slice()) {
        let bad = || Error::msg(format!("malformed cpio entry at offset {o}"));
        let size = hex_field(img, o, 6).ok_or_else(bad)?;
        let namesize = hex_field(img, o, 11).ok_or_else(bad)?;
        let name = img.get(o + NEWC_HDR..o + NEWC_HDR + namesize).ok_or_else(bad)?;
        let name = name.strip_suffix(b"\0").unwrap_or(name);
        if name == b"TRAILER!!!" {
            break;
        }
        let start = align4(o + NEWC_HDR + namesize);
        let next = align4(start + size);
        let data = img.get(start..start + size).ok_or_else(bad)?;
        if name == INTEL_BIN.as_bytes() {
            let kept = filter_intel(data, sig)?;
            if kept.is_empty() {
                return Ok(None);
            }
            let mut out = img[..start].to_vec();
            out[o + 54..o + 62].copy_from_slice(format!("{:08X}", kept.len()).as_bytes());
            out.extend_from_slice(&kept);
            out.resize(align4(out.len()), 0);
            out.extend_from_slice(img.get(next..).unwrap_or_default());
            return Ok(Some(out));
        }
        o = next;
    }
    Err(Error::msg(format!("no {INTEL_BIN} in the microcode image")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update(sig: u32, ext: &[u32]) -> Vec<u8> {
        let data = 16;
        let ext_len = if ext.is_empty() { 0 } else { 20 + ext.len() * 12 };
        let total = 48 + data + ext_len;
        let mut u = vec![0u8; total];
        u[12..16].copy_from_slice(&sig.to_le_bytes());
        u[28..32].copy_from_slice(&(data as u32).to_le_bytes());
        u[32..36].copy_from_slice(&(total as u32).to_le_bytes());
        if !ext.is_empty() {
            let e = 48 + data;
            u[e..e + 4].copy_from_slice(&(ext.len() as u32).to_le_bytes());
            for (i, s) in ext.iter().enumerate() {
                let p = e + 20 + i * 12;
                u[p..p + 4].copy_from_slice(&s.to_le_bytes());
            }
        }
        u
    }

    fn cpio(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = crate::cpio::Writer::new(Vec::new());
        for (n, d) in files {
            w.entry(n, 0o100644, d).unwrap();
        }
        w.finish().unwrap()
    }

    #[test]
    fn keeps_header_and_extended_matches() {
        let (a, b, c) = (update(0xc06c2, &[]), update(0x906a3, &[]), update(0x1, &[0x2, 0xc06c2]));
        let bin = [a.clone(), b, c.clone()].concat();
        assert_eq!(filter_intel(&bin, 0xc06c2).unwrap(), [a, c].concat());
        assert!(filter_intel(&bin, 0x12345).unwrap().is_empty());
        assert!(filter_intel(&bin[..bin.len() - 1], 0xc06c2).is_err());
    }

    #[test]
    fn rewrites_only_the_intel_file() {
        let (a, b) = (update(0xc06c2, &[]), update(0x906a3, &[]));
        let img = cpio(&[("kernel/x86/microcode/AuthenticAMD.bin", b"amd"), (INTEL_BIN, &[a.clone(), b].concat())]);
        let out = host_only(&img, 0xc06c2).unwrap().unwrap();
        let mut r = crate::cpio::Reader::new(out.as_slice());
        let mut seen = Vec::new();
        while let Some(h) = r.next_header().unwrap() {
            let d = r.read_data_limited(1 << 20).unwrap();
            seen.push((h.name.clone(), d));
        }
        assert_eq!(seen.iter().find(|(n, _)| n == INTEL_BIN).unwrap().1, a);
        assert_eq!(seen.iter().find(|(n, _)| n.ends_with("AuthenticAMD.bin")).unwrap().1, b"amd");
        assert!(host_only(&img, 0x12345).unwrap().is_none());
    }
}
