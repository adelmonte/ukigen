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
        if size > u32::MAX as u64 || name.len() >= u32::MAX as usize {
            return Err(io::Error::other(format!("{name}: too large for a newc cpio entry")));
        }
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
    after_trailer: bool,
}

/// Longest entry name we accept (PATH_MAX); guards allocations on crafted images.
pub const MAX_NAME: usize = 4096;

fn hexfield(b: &[u8]) -> io::Result<u32> {
    let s = std::str::from_utf8(b).map_err(|_| io::Error::other("bad cpio header"))?;
    u32::from_str_radix(s, 16).map_err(|_| io::Error::other("bad cpio header"))
}

fn truncated() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "truncated cpio archive")
}

impl<R: Read> Reader<R> {
    pub fn new(r: R) -> Self {
        Reader { r, remaining: 0, pad: 0, after_trailer: false }
    }

    fn skip(&mut self, n: u64) -> io::Result<()> {
        let got = io::copy(&mut (&mut self.r).take(n), &mut io::sink())?;
        if got != n { Err(truncated()) } else { Ok(()) }
    }

    /// Read exactly `buf.len()` bytes; Ok(false) on a clean EOF before the first byte.
    fn read_or_eof(&mut self, buf: &mut [u8]) -> io::Result<bool> {
        let mut n = 0;
        while n < buf.len() {
            match self.r.read(&mut buf[n..]) {
                Ok(0) if n == 0 => return Ok(false),
                Ok(0) => return Err(truncated()),
                Ok(k) => n += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }

    /// Advance to the next header (skipping unread data). Returns None at the end.
    /// Concatenated archives (early microcode + main image) are followed when the
    /// next one is plain cpio; anything else after a trailer ends the listing.
    pub fn next_header(&mut self) -> io::Result<Option<Header>> {
        let left = self.remaining + self.pad as u64;
        self.skip(left)?;
        self.remaining = 0;
        self.pad = 0;
        loop {
            let mut h = [0u8; 110];
            // archives are padded to 4 bytes; skip zero padding 4 bytes at a time
            if !self.read_or_eof(&mut h[..4])? {
                return Ok(None);
            }
            if h[..4] == [0, 0, 0, 0] {
                continue;
            }
            if !self.read_or_eof(&mut h[4..6])? {
                return if self.after_trailer { Ok(None) } else { Err(truncated()) };
            }
            if &h[..6] != b"070701" && &h[..6] != b"070702" {
                if self.after_trailer {
                    return Ok(None); // e.g. a compressed image appended after an uncompressed cpio
                }
                return Err(io::Error::other("unsupported cpio format"));
            }
            if !self.read_or_eof(&mut h[6..])? {
                return Err(truncated());
            }
            let mode = hexfield(&h[14..22])?;
            let size = hexfield(&h[54..62])? as u64;
            let namesize = hexfield(&h[94..102])? as usize;
            if namesize == 0 || namesize > MAX_NAME + 1 {
                return Err(io::Error::other(format!("cpio entry name length {namesize} out of range")));
            }
            let mut name = vec![0u8; namesize];
            if !self.read_or_eof(&mut name)? {
                return Err(truncated());
            }
            self.skip(pad4(110 + namesize as u64) as u64)?;
            if name.last() == Some(&0) {
                name.pop();
            }
            let name = String::from_utf8_lossy(&name).into_owned();
            if name == "TRAILER!!!" {
                self.skip(size + pad4(size) as u64)?;
                self.after_trailer = true;
                continue;
            }
            self.after_trailer = false;
            self.remaining = size;
            self.pad = pad4(size);
            return Ok(Some(Header { name, mode, size }));
        }
    }

    /// Read the current entry's data, refusing anything larger than `limit`.
    pub fn read_data_limited(&mut self, limit: u64) -> io::Result<Vec<u8>> {
        if self.remaining > limit {
            return Err(io::Error::other(format!("cpio entry too large ({} bytes)", self.remaining)));
        }
        let mut v = Vec::with_capacity(self.remaining as usize);
        (&mut self.r).take(self.remaining).read_to_end(&mut v)?;
        if v.len() as u64 != self.remaining {
            return Err(truncated());
        }
        self.remaining = 0;
        Ok(v)
    }

    /// Stream the current entry's data into `w` without buffering it.
    pub fn copy_data<W: Write>(&mut self, w: &mut W) -> io::Result<u64> {
        let n = io::copy(&mut (&mut self.r).take(self.remaining), w)?;
        if n != self.remaining {
            return Err(truncated());
        }
        self.remaining = 0;
        Ok(n)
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
        assert_eq!(r.read_data_limited(100).unwrap(), b"hello");
        let h = r.next_header().unwrap().unwrap();
        assert_eq!(h.mode & TYPE_MASK, TYPE_SYMLINK);
        assert_eq!(r.read_data_limited(100).unwrap(), b"usr/lib");
        assert!(r.next_header().unwrap().is_none());
    }

    #[test]
    fn concatenated_and_truncated() {
        let one = |n: &str| {
            let mut w = Writer::new(Vec::new());
            w.entry(n, TYPE_REG | 0o644, b"x").unwrap();
            w.finish().unwrap()
        };
        // cpio + 8 bytes of padding + cpio
        let mut buf = one("a");
        buf.extend_from_slice(&[0u8; 8]);
        buf.extend_from_slice(&one("b"));
        let mut r = Reader::new(&buf[..]);
        assert_eq!(r.next_header().unwrap().unwrap().name, "a");
        assert_eq!(r.next_header().unwrap().unwrap().name, "b");
        assert!(r.next_header().unwrap().is_none());
        // cpio followed by a compressed blob ends cleanly
        let mut buf = one("a");
        buf.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 1, 2, 3, 4]);
        let mut r = Reader::new(&buf[..]);
        assert_eq!(r.next_header().unwrap().unwrap().name, "a");
        assert!(r.next_header().unwrap().is_none());
        // truncated data is an error
        let buf = one("a");
        let mut r = Reader::new(&buf[..buf.len() - 20]);
        r.next_header().unwrap();
        assert!(r.read_data_limited(10).is_err() || r.next_header().is_err());
    }
}
