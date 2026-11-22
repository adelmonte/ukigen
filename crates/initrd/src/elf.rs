//! Just enough ELF parsing: type, named sections, DT_NEEDED, interpreter.

pub const ET_REL: u16 = 1;
pub const ET_EXEC: u16 = 2;

pub struct Elf<'a> {
    pub data: &'a [u8],
    pub ty: u16,
    is64: bool,
    le: bool,
    sections: Vec<Shdr>,
    shstrndx: usize,
}

#[derive(Clone, Copy)]
struct Shdr {
    name: u32,
    ty: u32,
    offset: u64,
    size: u64,
    link: u32,
}

const SHT_NOBITS: u32 = 8;
const SHT_DYNAMIC: u32 = 6;

impl<'a> Elf<'a> {
    /// Ok(None) if not an ELF file at all; Err if it looks like ELF but is malformed.
    pub fn parse(data: &'a [u8]) -> Result<Option<Elf<'a>>, String> {
        if data.len() < 4 || &data[..4] != b"\x7fELF" {
            return Ok(None);
        }
        let err = || "cannot open ELF file: truncated or malformed".to_string();
        let class = *data.get(4).ok_or_else(err)?;
        let is64 = match class {
            1 => false,
            2 => true,
            _ => return Err(format!("cannot open ELF file: unknown ELF class {class}")),
        };
        let le = match data.get(5) {
            Some(1) => true,
            Some(2) => false,
            _ => return Err("cannot open ELF file: unknown ELF data encoding".into()),
        };
        let mut e = Elf {
            data,
            ty: 0,
            is64,
            le,
            sections: Vec::new(),
            shstrndx: 0,
        };
        e.ty = e.u16(16).ok_or_else(err)?;
        let (shoff, shentsize, shnum, shstrndx) = if is64 {
            (e.u64(0x28), e.u16(0x3a), e.u16(0x3c), e.u16(0x3e))
        } else {
            (
                e.u32(0x20).map(u64::from),
                e.u16(0x2e),
                e.u16(0x30),
                e.u16(0x32),
            )
        };
        let (shoff, shentsize, shnum, shstrndx) = (
            shoff.ok_or_else(err)?,
            shentsize.ok_or_else(err)? as u64,
            shnum.ok_or_else(err)? as u64,
            shstrndx.ok_or_else(err)?,
        );
        for i in 0..shnum {
            let o = shoff.saturating_add(i.saturating_mul(shentsize)).min(usize::MAX as u64 / 2) as usize;
            let sh = if is64 {
                Shdr {
                    name: e.u32(o).ok_or_else(err)?,
                    ty: e.u32(o + 4).ok_or_else(err)?,
                    offset: e.u64(o + 0x18).ok_or_else(err)?,
                    size: e.u64(o + 0x20).ok_or_else(err)?,
                    link: e.u32(o + 0x28).ok_or_else(err)?,
                }
            } else {
                Shdr {
                    name: e.u32(o).ok_or_else(err)?,
                    ty: e.u32(o + 4).ok_or_else(err)?,
                    offset: e.u32(o + 0x10).ok_or_else(err)? as u64,
                    size: e.u32(o + 0x14).ok_or_else(err)? as u64,
                    link: e.u32(o + 0x18).ok_or_else(err)?,
                }
            };
            e.sections.push(sh);
        }
        if (shstrndx as usize) >= e.sections.len() && !e.sections.is_empty() {
            return Err(err());
        }
        e.shstrndx = shstrndx as usize;
        Ok(Some(e))
    }

    fn u16(&self, o: usize) -> Option<u16> {
        let b: [u8; 2] = self.data.get(o..o + 2)?.try_into().ok()?;
        Some(if self.le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    }
    fn u32(&self, o: usize) -> Option<u32> {
        let b: [u8; 4] = self.data.get(o..o + 4)?.try_into().ok()?;
        Some(if self.le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    }
    fn u64(&self, o: usize) -> Option<u64> {
        let b: [u8; 8] = self.data.get(o..o + 8)?.try_into().ok()?;
        Some(if self.le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    }

    fn sec_data(&self, s: &Shdr) -> &'a [u8] {
        if s.ty == SHT_NOBITS {
            return &[];
        }
        let start = (s.offset.min(self.data.len() as u64)) as usize;
        let end = start.saturating_add(s.size.min(usize::MAX as u64) as usize).min(self.data.len());
        &self.data[start..end]
    }

    fn cstr(b: &[u8], off: usize) -> &str {
        let b = b.get(off..).unwrap_or(&[]);
        let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        std::str::from_utf8(&b[..end]).unwrap_or("")
    }

    pub fn section(&self, name: &str) -> Option<&'a [u8]> {
        let strtab = self.sections.get(self.shstrndx)?;
        let names = self.sec_data(strtab);
        self.sections
            .iter()
            .find(|s| Self::cstr(names, s.name as usize) == name)
            .map(|s| self.sec_data(s))
    }

    /// DT_NEEDED entries (like Go's ImportedLibraries).
    pub fn needed(&self) -> Vec<String> {
        let mut out = Vec::new();
        for s in self.sections.iter().filter(|s| s.ty == SHT_DYNAMIC) {
            let Some(strsec) = self.sections.get(s.link as usize) else {
                continue;
            };
            let strs = self.sec_data(strsec);
            let d = self.sec_data(s);
            let ent = if self.is64 { 16 } else { 8 };
            let mut i = 0;
            while i + ent <= d.len() {
                let (tag, val) = if self.is64 {
                    let t = if self.le {
                        u64::from_le_bytes(d[i..i + 8].try_into().unwrap())
                    } else {
                        u64::from_be_bytes(d[i..i + 8].try_into().unwrap())
                    };
                    let v = if self.le {
                        u64::from_le_bytes(d[i + 8..i + 16].try_into().unwrap())
                    } else {
                        u64::from_be_bytes(d[i + 8..i + 16].try_into().unwrap())
                    };
                    (t, v)
                } else {
                    let t = if self.le {
                        u32::from_le_bytes(d[i..i + 4].try_into().unwrap())
                    } else {
                        u32::from_be_bytes(d[i..i + 4].try_into().unwrap())
                    };
                    let v = if self.le {
                        u32::from_le_bytes(d[i + 4..i + 8].try_into().unwrap())
                    } else {
                        u32::from_be_bytes(d[i + 4..i + 8].try_into().unwrap())
                    };
                    (t as u64, v as u64)
                };
                if tag == 0 {
                    break;
                }
                if tag == 1 {
                    out.push(Self::cstr(strs, val as usize).to_string());
                }
                i += ent;
            }
        }
        out
    }

    pub fn interp(&self) -> Option<String> {
        let d = self.section(".interp")?;
        let end = d.iter().position(|&c| c == 0).unwrap_or(d.len());
        Some(String::from_utf8_lossy(&d[..end]).into_owned())
    }

    /// `key=value` entries from .modinfo (e.g. key "firmware").
    pub fn modinfo(&self, key: &str) -> Vec<String> {
        let prefix = format!("{key}=");
        self.section(".modinfo")
            .map(|d| {
                d.split(|&b| b == 0)
                    .filter_map(|s| std::str::from_utf8(s).ok())
                    .filter_map(|s| s.strip_prefix(prefix.as_str()).map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    }
}
