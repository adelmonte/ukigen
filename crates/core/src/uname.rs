//! Kernel version detection, same order as ukify: x86 setup header, ELF notes, generic scan.

use crate::decompress::maybe_decompress;

fn is_ver_char(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || b"._+-".contains(&c)
}

/// Match ukify's VERSION_PATTERN: `(?P<version>[a-z0-9._+-]+) \([^ )]+\) (?:#.*)`
fn parse_version_string(t: &[u8]) -> Option<String> {
    let n = t.iter().take_while(|&&c| is_ver_char(c)).count();
    if n == 0 {
        return None;
    }
    let rest = &t[n..];
    let rest = rest.strip_prefix(b" (")?;
    let m = rest.iter().take_while(|&&c| c != b' ' && c != b')').count();
    if m == 0 {
        return None;
    }
    rest[m..].strip_prefix(b") #")?;
    Some(String::from_utf8_lossy(&t[..n]).into_owned())
}

pub fn scrape_x86(d: &[u8]) -> Result<String, String> {
    if d.get(0x202..0x206) != Some(b"HdrS") {
        return Err("Real-Mode Kernel Header magic not found".into());
    }
    let off = match d.get(0x20e..0x210) {
        Some(b) => u16::from_le_bytes([b[0], b[1]]) as usize,
        None => return Err("Real-Mode Kernel Header truncated".into()),
    };
    let start = 0x200 + off;
    let text = d.get(start..(start + 128).min(d.len())).unwrap_or(b"");
    let text = text.split(|&b| b == 0).next().unwrap_or(b"");
    parse_version_string(text).ok_or_else(|| {
        format!(
            "Cannot parse version-host-release uname string: {:?}",
            String::from_utf8_lossy(text)
        )
    })
}

/// Natively read the "Linux" ELF note (what ukify gets from `readelf --notes`).
pub fn scrape_elf(d: &[u8]) -> Result<String, String> {
    if !d.starts_with(b"\x7fELF") {
        return Err("not an ELF file".into());
    }
    let is64 = d.get(4) == Some(&2);
    let le = d.get(5) == Some(&1);
    let u16_ = |o: usize| -> Option<u64> {
        let b = d.get(o..o + 2)?;
        Some(if le {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        } as u64)
    };
    let u32_ = |o: usize| -> Option<u64> {
        let b: [u8; 4] = d.get(o..o + 4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        } as u64)
    };
    let u64_ = |o: usize| -> Option<u64> {
        let b: [u8; 8] = d.get(o..o + 8)?.try_into().ok()?;
        Some(if le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    };
    let word = |o: usize| if is64 { u64_(o) } else { u32_(o) };
    let err = || "Cannot find Linux version note".to_string();
    let (shoff, shentsize, shnum) = if is64 {
        (u64_(0x28), u16_(0x3a), u16_(0x3c))
    } else {
        (u32_(0x20), u16_(0x2e), u16_(0x30))
    };
    let (shoff, shentsize, shnum) = (
        shoff.ok_or_else(err)?,
        shentsize.ok_or_else(err)?,
        shnum.ok_or_else(err)?,
    );
    for i in 0..shnum {
        let sh = (shoff + i * shentsize) as usize;
        if u32_(sh + 4) != Some(7) {
            continue; // SHT_NOTE
        }
        let (off, size) = if is64 {
            (word(sh + 0x18), word(sh + 0x20))
        } else {
            (word(sh + 0x10), word(sh + 0x14))
        };
        let (off, size) = (
            off.ok_or_else(err)? as usize,
            size.ok_or_else(err)? as usize,
        );
        let mut p = off;
        while p + 12 <= off + size {
            let namesz = u32_(p).ok_or_else(err)? as usize;
            let descsz = u32_(p + 4).ok_or_else(err)? as usize;
            let ty = u32_(p + 8).ok_or_else(err)?;
            let name = d.get(p + 12..p + 12 + namesz).ok_or_else(err)?;
            let desc_off = p + 12 + namesz.div_ceil(4) * 4;
            // readelf prints "OPEN" for type 0x100 (NT_VERSION-like) "Linux" notes
            if name.starts_with(b"Linux") && ty == 0x100 {
                let desc = d.get(desc_off..desc_off + descsz).ok_or_else(err)?;
                let s = String::from_utf8_lossy(desc);
                return Ok(s.trim_end_matches('\0').to_string());
            }
            p = desc_off + descsz.div_ceil(4) * 4;
        }
    }
    Err(err())
}

/// `Linux version (?P<version>\d\.\S+) \(`
fn find_text_version(d: &[u8]) -> Option<String> {
    let pat = b"Linux version ";
    let mut i = 0;
    while let Some(p) = memfind(&d[i..], pat) {
        let s = i + p + pat.len();
        let t = &d[s..];
        if t.len() > 2 && t[0].is_ascii_digit() && t[1] == b'.' {
            let n = t.iter().take_while(|c| !c.is_ascii_whitespace()).count();
            if n > 2 && t.get(n..n + 2) == Some(b" (") {
                return Some(String::from_utf8_lossy(&t[..n]).into_owned());
            }
        }
        i = s;
    }
    None
}

pub fn memfind(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    let first = n[0];
    let mut i = 0;
    while i + n.len() <= h.len() {
        {
            let p = h[i..h.len() - n.len() + 1]
                .iter()
                .position(|&b| b == first)?;
            i += p;
            if &h[i..i + n.len()] == n {
                return Some(i);
            }
            i += 1;
        }
    }
    None
}

pub fn scrape_generic(d: &[u8]) -> Result<String, String> {
    let dec = maybe_decompress(d).map_err(|e| e.to_string())?;
    let text = dec.as_deref().unwrap_or(d);
    find_text_version(text)
        .ok_or_else(|| "Cannot find b'Linux version (?P<version>\\d\\.\\S+) \\(' in kernel".into())
}

/// Try all methods; print progress to stderr like ukify.
pub fn scrape(d: &[u8], verbose: bool) -> Option<String> {
    for f in [scrape_x86, scrape_elf, scrape_generic] {
        match f(d) {
            Ok(v) => {
                if verbose {
                    eprintln!("Found uname version: {v}");
                }
                return Some(v);
            }
            Err(e) => {
                if verbose {
                    eprintln!("{e}");
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_pattern() {
        assert_eq!(
            parse_version_string(b"6.6.1-arch1-1 (linux@archlinux) #1 SMP PREEMPT_DYNAMIC")
                .as_deref(),
            Some("6.6.1-arch1-1")
        );
        assert_eq!(parse_version_string(b"6.6.1 nope"), None);
    }

    #[test]
    fn x86_header() {
        let mut d = vec![0u8; 0x400];
        d[0x202..0x206].copy_from_slice(b"HdrS");
        d[0x20e..0x210].copy_from_slice(&0x100u16.to_le_bytes());
        let s = b"7.3.5-arch1-1 (linux@archlinux) #1 SMP\0";
        d[0x300..0x300 + s.len()].copy_from_slice(s);
        assert_eq!(scrape_x86(&d).unwrap(), "7.3.5-arch1-1");
    }

    #[test]
    fn generic_text() {
        let d = b"xxxxLinux version 6.0.8-300.fc37.ppc64le (mockbuild@x) (gcc) #1 SMP";
        assert_eq!(
            find_text_version(d).as_deref(),
            Some("6.0.8-300.fc37.ppc64le")
        );
    }
}
