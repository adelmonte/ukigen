//! Image compression (zstd/gzip/xz/lz4-legacy/none) and format detection for unpacking.

use std::io::{self, BufReader, Read, Write};

pub enum Compressor<W: Write> {
    None(W),
    Zstd(zstd::stream::write::Encoder<'static, W>),
    Gzip(flate2::write::GzEncoder<W>),
    Xz(xz2::write::XzEncoder<W>),
    Lz4(Lz4Legacy<W>),
}

pub fn threads() -> u32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1)
}

impl<W: Write> Compressor<W> {
    pub fn new(kind: &str, w: W) -> io::Result<Self> {
        Ok(match kind {
            "none" => Compressor::None(w),
            "zstd" => {
                let mut e = zstd::stream::write::Encoder::new(w, 3)?;
                let t = threads();
                if t > 1 {
                    e.multithread(t)?;
                }
                e.include_checksum(false)?;
                Compressor::Zstd(e)
            }
            "gzip" => Compressor::Gzip(flate2::write::GzEncoder::new(
                w,
                flate2::Compression::default(),
            )),
            "xz" => {
                // The kernel's XZ decoder only supports CRC32/none checks.
                let stream = xz2::stream::MtStreamBuilder::new()
                    .threads(threads())
                    .preset(6)
                    .check(xz2::stream::Check::Crc32)
                    .encoder()
                    .map_err(io::Error::other)?;
                Compressor::Xz(xz2::write::XzEncoder::new_stream(w, stream))
            }
            "lz4" => Compressor::Lz4(Lz4Legacy::new(w)),
            other => {
                return Err(io::Error::other(format!(
                    "Unknown compression format: {other}"
                )));
            }
        })
    }

    pub fn finish(self) -> io::Result<W> {
        match self {
            Compressor::None(w) => Ok(w),
            Compressor::Zstd(e) => e.finish(),
            Compressor::Gzip(e) => e.finish(),
            Compressor::Xz(e) => e.finish(),
            Compressor::Lz4(e) => e.finish(),
        }
    }
}

impl<W: Write> Write for Compressor<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self {
            Compressor::None(w) => w.write(b),
            Compressor::Zstd(e) => e.write(b),
            Compressor::Gzip(e) => e.write(b),
            Compressor::Xz(e) => e.write(b),
            Compressor::Lz4(e) => e.write(b),
        }
    }
    fn write_all(&mut self, b: &[u8]) -> io::Result<()> {
        match self {
            Compressor::None(w) => w.write_all(b),
            Compressor::Zstd(e) => e.write_all(b),
            Compressor::Gzip(e) => e.write_all(b),
            Compressor::Xz(e) => e.write_all(b),
            Compressor::Lz4(e) => e.write_all(b),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Compressor::None(w) => w.flush(),
            Compressor::Zstd(e) => e.flush(),
            Compressor::Gzip(e) => e.flush(),
            Compressor::Xz(e) => e.flush(),
            Compressor::Lz4(e) => e.flush(),
        }
    }
}

const LZ4_LEGACY_MAGIC: u32 = 0x184C2102;
const LZ4_LEGACY_BLOCK: usize = 8 << 20;

/// lz4 "legacy" frame format (what `lz4 -l` writes), the only lz4 format the kernel unpacks.
pub struct Lz4Legacy<W: Write> {
    w: W,
    buf: Vec<u8>,
    started: bool,
}

impl<W: Write> Lz4Legacy<W> {
    fn new(w: W) -> Self {
        Lz4Legacy {
            w,
            buf: Vec::with_capacity(LZ4_LEGACY_BLOCK),
            started: false,
        }
    }
    fn flush_block(&mut self) -> io::Result<()> {
        if !self.started {
            self.w.write_all(&LZ4_LEGACY_MAGIC.to_le_bytes())?;
            self.started = true;
        }
        if self.buf.is_empty() {
            return Ok(());
        }
        let c = lz4_flex::block::compress(&self.buf);
        self.w.write_all(&(c.len() as u32).to_le_bytes())?;
        self.w.write_all(&c)?;
        self.buf.clear();
        Ok(())
    }
    fn finish(mut self) -> io::Result<W> {
        self.flush_block()?;
        Ok(self.w)
    }
}

impl<W: Write> Write for Lz4Legacy<W> {
    fn write(&mut self, mut b: &[u8]) -> io::Result<usize> {
        let n = b.len();
        while !b.is_empty() {
            let k = (LZ4_LEGACY_BLOCK - self.buf.len()).min(b.len());
            self.buf.extend_from_slice(&b[..k]);
            b = &b[k..];
            if self.buf.len() == LZ4_LEGACY_BLOCK {
                self.flush_block()?;
            }
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

struct Lz4LegacyReader<R: Read> {
    r: R,
    out: Vec<u8>,
    pos: usize,
}

impl<R: Read> Read for Lz4LegacyReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.out.len() {
            let mut sz = [0u8; 4];
            match self.r.read_exact(&mut sz) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                Err(e) => return Err(e),
            }
            let sz = u32::from_le_bytes(sz);
            if sz == LZ4_LEGACY_MAGIC {
                continue;
            }
            // a compressed block can never exceed the bound for an 8 MiB input
            if sz as usize > lz4_flex::block::get_maximum_output_size(LZ4_LEGACY_BLOCK) {
                return Err(io::Error::other("lz4 legacy block too large"));
            }
            let mut c = vec![0u8; sz as usize];
            self.r.read_exact(&mut c)?;
            self.out =
                lz4_flex::block::decompress(&c, LZ4_LEGACY_BLOCK).map_err(io::Error::other)?;
            self.pos = 0;
        }
        let k = (self.out.len() - self.pos).min(buf.len());
        buf[..k].copy_from_slice(&self.out[self.pos..self.pos + k]);
        self.pos += k;
        Ok(k)
    }
}

/// Open a (possibly compressed) cpio image for reading, detecting the format by magic.
pub fn open_image(path: &std::path::Path) -> io::Result<Box<dyn Read>> {
    let mut f = BufReader::with_capacity(1 << 20, std::fs::File::open(path)?);
    let mut magic = [0u8; 6];
    let n = {
        let buf = io::BufRead::fill_buf(&mut f)?;
        let n = buf.len().min(6);
        magic[..n].copy_from_slice(&buf[..n]);
        n
    };
    let m = &magic[..n];
    Ok(if m.starts_with(b"070701") || m.starts_with(b"070702") {
        Box::new(f)
    } else if m.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Box::new(zstd::stream::read::Decoder::with_buffer(f)?)
    } else if m.starts_with(&[0x1f, 0x8b]) {
        Box::new(flate2::read::MultiGzDecoder::new(f))
    } else if m.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        Box::new(xz2::bufread::XzDecoder::new_multi_decoder(f))
    } else if m.starts_with(&[0x02, 0x21, 0x4c, 0x18]) {
        let mut skip = [0u8; 4];
        f.read_exact(&mut skip)?;
        Box::new(Lz4LegacyReader {
            r: f,
            out: Vec::new(),
            pos: 0,
        })
    } else {
        // booster silently yields no entries for unknown formats
        Box::new(io::empty())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all() {
        let data: Vec<u8> = (0..300_000u32)
            .flat_map(|i| (i % 251).to_le_bytes())
            .collect();
        let dir = std::env::temp_dir().join(format!("ukigen-ctest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for kind in ["none", "zstd", "gzip", "xz", "lz4"] {
            let mut cw = crate::cpio::Writer::new(Compressor::new(kind, Vec::new()).unwrap());
            cw.entry("f", crate::cpio::TYPE_REG | 0o644, &data).unwrap();
            let out = cw.finish().unwrap().finish().unwrap();
            let p = dir.join(kind);
            std::fs::write(&p, &out).unwrap();
            let mut r = crate::cpio::Reader::new(open_image(&p).unwrap());
            let h = r.next_header().unwrap().unwrap();
            assert_eq!(h.name, "f", "{kind}");
            assert_eq!(r.read_data_limited(u64::MAX).unwrap(), data, "{kind}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
