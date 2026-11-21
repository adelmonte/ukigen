//! Minimal PE/COFF reader and UKI section appender.
//!
//! The appender mirrors systemd's `ukify` (`pe_add_sections`) step for step so that
//! output is byte-identical for identical inputs.

use std::io::{self, Write};

pub const SCN_CNT_CODE: u32 = 0x0000_0020;
pub const SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const SCN_MEM_READ: u32 = 0x4000_0000;
pub const DLLCHAR_NX_COMPAT: u16 = 0x0100;
const FILE_LOCAL_SYMS_STRIPPED: u16 = 0x0008;
const SECTION_HEADER_SIZE: usize = 40;
const DIR_SECURITY: usize = 4;

#[derive(Debug, thiserror::Error)]
pub enum PeError {
    #[error("not a PE file: {0}")]
    Format(&'static str),
    #[error("Stub image is signed, refusing")]
    SignedStub,
    #[error("Not enough header space to add section {0}.")]
    NoHeaderSpace(String),
    #[error(
        "Not enough space in existing section {name} to append new data (need {need}, have {have})"
    )]
    NoSectionSpace {
        name: String,
        need: usize,
        have: usize,
    },
    #[error("Section {0} would make the image larger than 4 GiB")]
    TooLarge(String),
    #[error("Bad section name: {0:?}")]
    BadName(String),
}

pub type Result<T> = std::result::Result<T, PeError>;

fn rd16(d: &[u8], o: usize) -> Result<u16> {
    d.get(o..o + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or(PeError::Format("truncated"))
}
fn rd32(d: &[u8], o: usize) -> Result<u32> {
    d.get(o..o + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or(PeError::Format("truncated"))
}
fn wr16(d: &mut [u8], o: usize, v: u16) {
    d[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn wr32(d: &mut [u8], o: usize, v: u32) {
    d[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

pub fn round_up(x: usize, align: usize) -> usize {
    if align == 0 {
        return x;
    }
    x.div_ceil(align) * align
}

#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
    /// File offset of this section's header.
    pub header_offset: usize,
}

impl Section {
    /// Same as ukify's `pe_section_size`.
    pub fn data_size(&self) -> usize {
        self.virtual_size.min(self.size_of_raw_data) as usize
    }
}

/// Parsed PE headers. Offsets are absolute file offsets.
#[derive(Debug, Clone)]
pub struct Pe {
    pub machine: u16,
    pub pe32_plus: bool,
    pub coff: usize,
    pub opt: usize,
    pub section_table: usize,
    pub file_alignment: u32,
    pub section_alignment: u32,
    pub size_of_headers: u32,
    pub size_of_image: u32,
    pub dll_characteristics: u16,
    pub pointer_to_symbol_table: u32,
    pub number_of_symbols: u32,
    pub data_dirs: usize,
    pub n_data_dirs: u32,
    pub sections: Vec<Section>,
}

impl Pe {
    pub fn parse(d: &[u8]) -> Result<Pe> {
        if d.len() < 0x40 || &d[0..2] != b"MZ" {
            return Err(PeError::Format("missing MZ signature"));
        }
        let lfanew = rd32(d, 0x3c)? as usize;
        if d.get(lfanew..lfanew + 4) != Some(b"PE\0\0") {
            return Err(PeError::Format("missing PE signature"));
        }
        let coff = lfanew + 4;
        let machine = rd16(d, coff)?;
        let nsec = rd16(d, coff + 2)? as usize;
        let pointer_to_symbol_table = rd32(d, coff + 8)?;
        let number_of_symbols = rd32(d, coff + 12)?;
        let opt_size = rd16(d, coff + 16)? as usize;
        let opt = coff + 20;
        let magic = rd16(d, opt)?;
        let pe32_plus = match magic {
            0x10b => false,
            0x20b => true,
            _ => return Err(PeError::Format("bad optional header magic")),
        };
        let (ndirs_off, dirs_off) = if pe32_plus { (108, 112) } else { (92, 96) };
        let n_data_dirs = rd32(d, opt + ndirs_off)?;
        let section_table = opt + opt_size;
        let mut sections = Vec::with_capacity(nsec);
        for i in 0..nsec {
            let h = section_table + i * SECTION_HEADER_SIZE;
            let raw = d
                .get(h..h + 8)
                .ok_or(PeError::Format("truncated section table"))?;
            let end = raw.iter().position(|&b| b == 0).unwrap_or(8);
            sections.push(Section {
                name: String::from_utf8_lossy(&raw[..end]).into_owned(),
                virtual_size: rd32(d, h + 8)?,
                virtual_address: rd32(d, h + 12)?,
                size_of_raw_data: rd32(d, h + 16)?,
                pointer_to_raw_data: rd32(d, h + 20)?,
                characteristics: rd32(d, h + 36)?,
                header_offset: h,
            });
        }
        Ok(Pe {
            machine,
            pe32_plus,
            coff,
            opt,
            section_table,
            file_alignment: rd32(d, opt + 36)?,
            section_alignment: rd32(d, opt + 32)?,
            size_of_image: rd32(d, opt + 56)?,
            size_of_headers: rd32(d, opt + 60)?,
            dll_characteristics: rd16(d, opt + 70)?,
            pointer_to_symbol_table,
            number_of_symbols,
            data_dirs: opt + dirs_off,
            n_data_dirs,
            sections,
        })
    }

    pub fn checksum_offset(&self) -> usize {
        self.opt + 64
    }

    /// (offset of the directory entry, rva, size)
    pub fn data_dir(&self, d: &[u8], idx: usize) -> Option<(usize, u32, u32)> {
        if idx as u32 >= self.n_data_dirs {
            return None;
        }
        let o = self.data_dirs + idx * 8;
        Some((o, rd32(d, o).ok()?, rd32(d, o + 4).ok()?))
    }

    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// Section contents (ukify semantics: min(VirtualSize, SizeOfRawData), clamped to file).
    pub fn section_data<'a>(&self, d: &'a [u8], s: &Section) -> &'a [u8] {
        let start = (s.pointer_to_raw_data as usize).min(d.len());
        let end = (start + s.data_size()).min(d.len());
        &d[start..end]
    }

    pub fn efi_arch(&self) -> Option<&'static str> {
        machine_to_efi_arch(self.machine)
    }
}

pub fn machine_to_efi_arch(m: u16) -> Option<&'static str> {
    Some(match m {
        0x014c => "ia32",
        0x8664 => "x64",
        0x01c2 | 0x01c4 => "arm",
        0xaa64 => "aa64",
        0x5032 => "riscv32",
        0x5064 => "riscv64",
        0x6232 => "loongarch32",
        0x6264 => "loongarch64",
        _ => return None,
    })
}

/// A section's payload: borrowed (e.g. mmapped file) or owned.
pub enum Data<'a> {
    Borrowed(&'a [u8]),
    Owned(Vec<u8>),
}

impl Data<'_> {
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Data::Borrowed(b) => b,
            Data::Owned(v) => v,
        }
    }
}

pub struct NewSection<'a> {
    pub name: String,
    pub data: Data<'a>,
}

impl<'a> NewSection<'a> {
    pub fn new(name: impl Into<String>, data: Data<'a>) -> Self {
        NewSection {
            name: name.into(),
            data,
        }
    }
}

enum Chunk<'a> {
    Data(Data<'a>),
    Zeros(usize),
}

/// The assembled image: modified stub followed by appended chunks. Nothing large is copied.
pub struct Image<'a> {
    head: Vec<u8>,
    tail: Vec<Chunk<'a>>,
    len: usize,
}

impl Image<'_> {
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn write_to<W: Write + ?Sized>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(&self.head)?;
        let zeros = [0u8; 4096];
        for c in &self.tail {
            match c {
                Chunk::Data(d) => w.write_all(d.as_slice())?,
                &Chunk::Zeros(mut n) => {
                    while n > 0 {
                        let k = n.min(zeros.len());
                        w.write_all(&zeros[..k])?;
                        n -= k;
                    }
                }
            }
        }
        Ok(())
    }

    pub fn to_vec(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.len);
        self.write_to(&mut v).expect("vec write");
        v
    }
}

fn section_table_end(pe: &Pe) -> usize {
    pe.section_table + pe.sections.len() * SECTION_HEADER_SIZE
}

/// Reject stubs whose headers/sections point outside the file (crafted or truncated input).
fn validate_layout(pe: &Pe, len: usize) -> Result<()> {
    if pe.file_alignment == 0 || !pe.file_alignment.is_power_of_two() || pe.section_alignment == 0 {
        return Err(PeError::Format("bad file/section alignment"));
    }
    let table_end = section_table_end(pe);
    if table_end > len {
        return Err(PeError::Format("section table beyond end of file"));
    }
    for s in &pe.sections {
        let (p, n) = (s.pointer_to_raw_data as usize, s.size_of_raw_data as usize);
        if n != 0 && (p < table_end || p + n > len) {
            return Err(PeError::Format("section raw data outside the file"));
        }
    }
    Ok(())
}

pub fn check_section_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 8 || !name.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
    {
        return Err(PeError::BadName(name.to_string()));
    }
    Ok(())
}

/// Append `sections` to `stub`, exactly like ukify's `pe_add_sections`.
///
/// `allow_signed` corresponds to ukify's `--pcrsig` path where the input may be signed.
pub fn add_sections<'a>(
    stub: &[u8],
    sections: Vec<NewSection<'a>>,
    allow_signed: bool,
) -> Result<Image<'a>> {
    let mut head = stub.to_vec();
    let mut pe = Pe::parse(&head)?;
    validate_layout(&pe, head.len())?;

    // Strip symbol/string table if it sits at the very end of the file.
    if pe.pointer_to_symbol_table != 0 {
        let st = pe.pointer_to_symbol_table as usize;
        let mut size = 18usize.saturating_mul(pe.number_of_symbols as usize);
        if let Ok(strsz) = rd32(&head, st.saturating_add(size)) {
            size = size.saturating_add(strsz as usize);
        }
        // only if it is really trailing data (never inside the headers)
        if st >= section_table_end(&pe) && st.checked_add(size) == Some(head.len()) {
            head.truncate(st);
            wr32(&mut head, pe.coff + 8, 0);
            wr32(&mut head, pe.coff + 12, 0);
            let ch = rd16(&head, pe.coff + 18)?;
            wr16(&mut head, pe.coff + 18, ch | FILE_LOCAL_SYMS_STRIPPED);
        }
    }

    // Fix up unaligned raw data of old stripped stubs.
    let fa = pe.file_alignment as usize;
    for i in 0..pe.sections.len() {
        let oldp = pe.sections[i].pointer_to_raw_data as usize;
        let oldsz = pe.sections[i].size_of_raw_data as usize;
        let newp = round_up(oldp, fa);
        let newsz = round_up(oldsz, fa);
        let padp = newp - oldp;
        let padsz = newsz - oldsz;
        if padp == 0 && padsz == 0 {
            continue;
        }
        pe.sections[i].pointer_to_raw_data = newp as u32;
        pe.sections[i].size_of_raw_data = newsz as u32;
        for later in &mut pe.sections[i + 1..] {
            later.pointer_to_raw_data += (padp + padsz) as u32;
        }
        let end = (oldp + oldsz).min(head.len());
        let mut nd = Vec::with_capacity(head.len() + padp + padsz);
        nd.extend_from_slice(&head[..oldp.min(head.len())]);
        nd.resize(nd.len() + padp, 0);
        nd.extend_from_slice(&head[oldp.min(head.len())..end]);
        nd.resize(nd.len() + padsz, 0);
        nd.extend_from_slice(&head[end..]);
        head = nd;
    }
    for s in &pe.sections {
        wr32(&mut head, s.header_offset + 16, s.size_of_raw_data);
        wr32(&mut head, s.header_offset + 20, s.pointer_to_raw_data);
    }

    // Pad SizeOfHeaders to the file alignment to make room for section headers.
    let soh = round_up(pe.size_of_headers as usize, fa);
    if soh > head.len() {
        return Err(PeError::Format("SizeOfHeaders beyond end of file"));
    }
    wr32(&mut head, pe.opt + 60, soh as u32);
    let mut pe = Pe::parse(&head)?;

    if !allow_signed
        && let Some((_, rva, _)) = pe.data_dir(&head, DIR_SECURITY)
        && rva != 0
    {
        return Err(PeError::SignedStub);
    }

    let n_original = pe.sections.len();
    let sa = pe.section_alignment as usize;
    let mut tail: Vec<Chunk<'a>> = Vec::new();
    let mut len = head.len();
    let mut init_data = rd32(&head, pe.opt + 8)?;

    for sec in sections {
        check_section_name(&sec.name)?;
        let last = pe
            .sections
            .last()
            .ok_or(PeError::Format("stub has no sections"))?;
        let offset = last.header_offset + SECTION_HEADER_SIZE;
        // ukify checks for one header beyond the one being added.
        if offset + SECTION_HEADER_SIZE > soh {
            return Err(PeError::NoHeaderSpace(sec.name));
        }
        let data_len = sec.data.as_slice().len();
        let ptr = round_up(len, fa);
        let rawsz = round_up(data_len, fa);
        let va = round_up(last.virtual_address as usize + last.virtual_size as usize, sa);
        // PE fields are 32-bit: refuse instead of silently wrapping (>4 GiB images)
        if [data_len, ptr, rawsz, va, ptr + rawsz, va + data_len].iter().any(|&v| v > u32::MAX as usize) {
            return Err(PeError::TooLarge(sec.name));
        }
        let mut ch = SCN_MEM_READ;
        if sec.name == ".linux" {
            ch |= SCN_CNT_CODE;
            if let Ok(inner) = Pe::parse(sec.data.as_slice())
                && inner.dll_characteristics & DLLCHAR_NX_COMPAT == 0
            {
                let dc = rd16(&head, pe.opt + 70)? & !DLLCHAR_NX_COMPAT;
                wr16(&mut head, pe.opt + 70, dc);
            }
        } else {
            ch |= SCN_CNT_INITIALIZED_DATA;
        }

        // Replace an existing stub section of the same name (mostly .sbat).
        if let Some(i) = pe.sections[..n_original]
            .iter()
            .position(|s| s.name == sec.name && sec.name != ".dtbauto")
        {
            let s = &mut pe.sections[i];
            let have = s.size_of_raw_data as usize;
            if data_len > have {
                return Err(PeError::NoSectionSpace {
                    name: sec.name,
                    need: data_len,
                    have,
                });
            }
            let p = s.pointer_to_raw_data as usize;
            if p + have > head.len() {
                return Err(PeError::Format("section raw data beyond end of file"));
            }
            head[p..p + data_len].copy_from_slice(sec.data.as_slice());
            head[p + data_len..p + have].fill(0);
            s.virtual_size = data_len as u32;
            wr32(&mut head, s.header_offset + 8, data_len as u32);
            continue;
        }

        let mut h = [0u8; SECTION_HEADER_SIZE];
        h[..sec.name.len()].copy_from_slice(sec.name.as_bytes());
        wr32(&mut h, 8, data_len as u32);
        wr32(&mut h, 12, va as u32);
        wr32(&mut h, 16, rawsz as u32);
        wr32(&mut h, 20, ptr as u32);
        wr32(&mut h, 36, ch);
        head[offset..offset + SECTION_HEADER_SIZE].copy_from_slice(&h);

        if ptr > len {
            tail.push(Chunk::Zeros(ptr - len));
        }
        tail.push(Chunk::Data(sec.data));
        if rawsz > data_len {
            tail.push(Chunk::Zeros(rawsz - data_len));
        }
        len = ptr + rawsz;

        let nsec = rd16(&head, pe.coff + 2)? + 1;
        wr16(&mut head, pe.coff + 2, nsec);
        init_data = init_data.wrapping_add(data_len as u32);
        wr32(&mut head, pe.opt + 8, init_data);
        pe.sections.push(Section {
            name: sec.name,
            virtual_size: data_len as u32,
            virtual_address: va as u32,
            size_of_raw_data: rawsz as u32,
            pointer_to_raw_data: ptr as u32,
            characteristics: ch,
            header_offset: offset,
        });
    }

    wr32(&mut head, pe.checksum_offset(), 0);
    let last = pe.sections.last().ok_or(PeError::Format("no sections"))?;
    let soi = round_up(
        last.virtual_address as usize + last.virtual_size as usize,
        sa,
    );
    wr32(&mut head, pe.opt + 56, soi as u32);

    Ok(Image { head, tail, len })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a tiny valid PE32+ with one .text section and room for more headers.
    pub fn tiny_pe() -> Vec<u8> {
        let mut d = vec![0u8; 0x400];
        d[0..2].copy_from_slice(b"MZ");
        wr32(&mut d, 0x3c, 0x80);
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        wr16(&mut d, coff, 0x8664);
        wr16(&mut d, coff + 2, 1);
        wr16(&mut d, coff + 16, 240);
        let opt = coff + 20;
        wr16(&mut d, opt, 0x20b);
        wr32(&mut d, opt + 32, 0x1000);
        wr32(&mut d, opt + 36, 0x200);
        wr32(&mut d, opt + 56, 0x2000);
        wr32(&mut d, opt + 60, 0x200);
        wr16(&mut d, opt + 70, DLLCHAR_NX_COMPAT);
        wr32(&mut d, opt + 108, 16);
        let st = opt + 240;
        d[st..st + 5].copy_from_slice(b".text");
        wr32(&mut d, st + 8, 0x10);
        wr32(&mut d, st + 12, 0x1000);
        wr32(&mut d, st + 16, 0x200);
        wr32(&mut d, st + 20, 0x200);
        wr32(&mut d, st + 36, 0x6000_0020);
        d.truncate(0x400);
        d
    }

    #[test]
    fn parse_tiny() {
        let d = tiny_pe();
        let pe = Pe::parse(&d).unwrap();
        assert_eq!(pe.sections.len(), 1);
        assert_eq!(pe.sections[0].name, ".text");
        assert_eq!(pe.efi_arch(), Some("x64"));
    }

    #[test]
    fn append_sections() {
        let d = tiny_pe();
        let out = add_sections(
            &d,
            vec![
                NewSection::new(".osrel", Data::Owned(b"ID=test\n".to_vec())),
                NewSection::new(".cmdline", Data::Borrowed(b"quiet")),
            ],
            false,
        )
        .unwrap();
        let v = out.to_vec();
        assert_eq!(v.len(), out.len());
        let pe = Pe::parse(&v).unwrap();
        assert_eq!(pe.sections.len(), 3);
        let s = pe.section(".osrel").unwrap();
        assert_eq!(s.virtual_address, 0x2000);
        assert_eq!(s.pointer_to_raw_data, 0x400);
        assert_eq!(pe.section_data(&v, s), b"ID=test\n");
        let c = pe.section(".cmdline").unwrap();
        assert_eq!(c.virtual_address, 0x3000);
        assert_eq!(pe.section_data(&v, c), b"quiet");
        assert_eq!(pe.size_of_image, 0x4000);
        assert_eq!(v.len() % 0x200, 0);
    }

    #[test]
    fn replace_existing_section() {
        let mut d = tiny_pe();
        // rename .text to .sbat so it gets replaced in place
        let pe = Pe::parse(&d).unwrap();
        let h = pe.sections[0].header_offset;
        d[h..h + 8].copy_from_slice(b".sbat\0\0\0");
        let out = add_sections(
            &d,
            vec![NewSection::new(".sbat", Data::Borrowed(b"sbat,1"))],
            false,
        )
        .unwrap()
        .to_vec();
        let pe = Pe::parse(&out).unwrap();
        assert_eq!(pe.sections.len(), 1);
        assert_eq!(pe.section_data(&out, &pe.sections[0]), b"sbat,1");
        let too_big = vec![b'x'; 0x201];
        assert!(matches!(
            add_sections(
                &d,
                vec![NewSection::new(".sbat", Data::Owned(too_big))],
                false
            ),
            Err(PeError::NoSectionSpace { .. })
        ));
    }

    #[test]
    fn signed_stub_refused() {
        let mut d = tiny_pe();
        let pe = Pe::parse(&d).unwrap();
        let (o, _, _) = pe.data_dir(&d, DIR_SECURITY).unwrap();
        wr32(&mut d, o, 0x400);
        assert!(matches!(
            add_sections(&d, vec![], false),
            Err(PeError::SignedStub)
        ));
    }

    #[test]
    fn linux_without_nx_clears_nx() {
        let d = tiny_pe();
        let mut kernel = tiny_pe();
        let pe = Pe::parse(&kernel).unwrap();
        wr16(&mut kernel, pe.opt + 70, 0);
        let out = add_sections(
            &d,
            vec![NewSection::new(".linux", Data::Owned(kernel))],
            false,
        )
        .unwrap()
        .to_vec();
        let pe = Pe::parse(&out).unwrap();
        assert_eq!(pe.dll_characteristics & DLLCHAR_NX_COMPAT, 0);
        assert_eq!(
            pe.section(".linux").unwrap().characteristics,
            SCN_MEM_READ | SCN_CNT_CODE
        );
    }

    #[test]
    fn header_space_exhausted() {
        let d = tiny_pe();
        let many: Vec<_> = (0..20)
            .map(|i| NewSection::new(format!(".s{i}"), Data::Owned(vec![1])))
            .collect();
        assert!(matches!(
            add_sections(&d, many, false),
            Err(PeError::NoHeaderSpace(_))
        ));
    }

    #[test]
    fn bad_names() {
        assert!(check_section_name(".toolongname").is_err());
        assert!(check_section_name("").is_err());
        assert!(check_section_name(".ok").is_ok());
    }
}
