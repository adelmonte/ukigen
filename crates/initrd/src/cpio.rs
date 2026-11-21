//! newc cpio writer/reader, header layout identical to booster's (cavaliergopher/cpio).

use std::io::{self, Read, Write};

pub const TYPE_MASK: u32 = 0o170000;
pub const TYPE_DIR: u32 = 0o040000;
pub const TYPE_REG: u32 = 0o100000;
pub const TYPE_SYMLINK: u32 = 0o120000;
pub const TYPE_SOCKET: u32 = 0o140000;
pub const TYPE_BLOCK: u32 = 0o060000;
pub const TYPE_CHAR: u32 = 0o020000;
pub const TYPE_FIFO: u32 = 0o010000;

pub struct Writer<W: Write> {
    w: W,
    ino: u32,
    written: u64,
}

fn pad4(n: u64) -> usize {
    ((4 - (n % 4)) % 4) as usize
}

impl<W: Write> Writer<W> {
    pub fn new(w: W) -> Self {
        Writer {
            w,
            ino: 0,
            written: 0,
        }
    }

    fn header(&mut self, name: &str, mode: u32, size: u64, ino: u32, nlink: u32) -> io::Result<()> {
        let namesize = name.len() + 1;
        let hdr = format!(
            "070701{ino:08X}{mode:08X}{:08X}{:08X}{nlink:08X}{:08X}{size:08X}{:08X}{:08X}{:08X}{:08X}{namesize:08X}{:08X}",
            0, 0, 0, 0, 0, 0, 0, 0
        );
        self.w.write_all(hdr.as_bytes())?;
        self.w.write_all(name.as_bytes())?;
        self.w.write_all(&[0])?;
        let n = 110 + namesize as u64;
        self.w.write_all(&[0u8; 3][..pad4(n)])?;
        self.written += n + pad4(n) as u64;
        Ok(())
    }

    /// Write one entry. `name` must not start with '/'.
    pub fn entry(&mut self, name: &str, mode: u32, data: &[u8]) -> io::Result<()> {
        self.ino += 1;
        let ino = self.ino;
        // cavaliergopher/cpio (booster) writes nlink=1 for regular files, 0 otherwise
        let nlink = u32::from(mode & TYPE_MASK == TYPE_REG);
        self.header(name, mode, data.len() as u64, ino, nlink)?;
        self.w.write_all(data)?;
        let p = pad4(data.len() as u64);
        self.w.write_all(&[0u8; 3][..p])?;
        self.written += (data.len() + p) as u64;
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<W> {
        self.header("TRAILER!!!", 0, 0, 0, 1)?;
        self.w.flush()?;
        Ok(self.w)
    }
}

#[derive(Debug, Clone)]
pub struct Header {
    pub name: String,
    pub mode: u32,
    pub size: u64,
}

pub struct Reader<R: Read> {
    r: R,
    remaining: u64,
    pad: usize,
}

fn hexfield(b: &[u8]) -> io::Result<u32> {
    let s = std::str::from_utf8(b).map_err(|_| io::Error::other("bad cpio header"))?;
    u32::from_str_radix(s, 16).map_err(|_| io::Error::other("bad cpio header"))
}

impl<R: Read> Reader<R> {
    pub fn new(r: R) -> Self {
        Reader {
            r,
            remaining: 0,
            pad: 0,
        }
    }

    /// Advance to the next header (skipping unread data). Returns None at the trailer/EOF.
    pub fn next_header(&mut self) -> io::Result<Option<Header>> {
        io::copy(
            &mut (&mut self.r).take(self.remaining + self.pad as u64),
            &mut io::sink(),
        )?;
        self.remaining = 0;
        loop {
            let mut h = [0u8; 110];
            match self.r.read_exact(&mut h[..6]) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(e),
            }
            if &h[..6] != b"070701" && &h[..6] != b"070702" {
                // concatenated archives may be padded with zeros
                if h[..6].iter().all(|&b| b == 0) {
                    continue;
                }
                return Err(io::Error::other("unsupported cpio format"));
            }
            self.r.read_exact(&mut h[6..])?;
            let mode = hexfield(&h[14..22])?;
            let size = hexfield(&h[54..62])? as u64;
            let namesize = hexfield(&h[94..102])? as usize;
            let mut name = vec![0u8; namesize];
            self.r.read_exact(&mut name)?;
            let np = pad4(110 + namesize as u64);
            io::copy(&mut (&mut self.r).take(np as u64), &mut io::sink())?;
            if name.last() == Some(&0) {
                name.pop();
            }
            let name = String::from_utf8_lossy(&name).into_owned();
            if name == "TRAILER!!!" {
                // A new archive may follow (e.g. microcode + main image).
                continue;
            }
            self.remaining = size;
            self.pad = pad4(size);
            return Ok(Some(Header { name, mode, size }));
        }
    }

    pub fn read_data(&mut self) -> io::Result<Vec<u8>> {
        let mut v = Vec::with_capacity(self.remaining as usize);
        (&mut self.r).take(self.remaining).read_to_end(&mut v)?;
        self.remaining = 0;
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let mut w = Writer::new(Vec::new());
        w.entry("usr", TYPE_DIR | 0o755, &[]).unwrap();
        w.entry("usr/x", TYPE_REG | 0o644, b"hello").unwrap();
        w.entry("lib", TYPE_SYMLINK | 0o777, b"usr/lib").unwrap();
        let buf = w.finish().unwrap();
        assert!(buf.starts_with(b"07070100000001000041ED"));
        let mut r = Reader::new(&buf[..]);
        let h = r.next_header().unwrap().unwrap();
        assert_eq!(h.name, "usr");
        let h = r.next_header().unwrap().unwrap();
        assert_eq!((h.name.as_str(), h.size), ("usr/x", 5));
        assert_eq!(r.read_data().unwrap(), b"hello");
        let h = r.next_header().unwrap().unwrap();
        assert_eq!(h.mode & TYPE_MASK, TYPE_SYMLINK);
        assert_eq!(r.read_data().unwrap(), b"usr/lib");
        assert!(r.next_header().unwrap().is_none());
    }
}
