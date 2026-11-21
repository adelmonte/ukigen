//! Kernel decompression, mirroring ukify's `maybe_decompress` / `get_zboot_kernel`.

use std::io::{self, Read};

/// Upper bound for a decompressed kernel; guards against decompression bombs.
const MAX_KERNEL: u64 = 1 << 30;

fn read_capped<R: Read>(r: R, out: &mut Vec<u8>) -> io::Result<()> {
    let n = r.take(MAX_KERNEL + 1).read_to_end(out)?;
    if n as u64 > MAX_KERNEL {
        return Err(io::Error::other("decompressed kernel is larger than 1 GiB"));
    }
    Ok(())
}

fn unsupported(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("{what} decompression not implemented"),
    )
}

fn gzip(d: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    read_capped(flate2::read::MultiGzDecoder::new(d), &mut out)?;
    Ok(out)
}

fn zstd(d: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    read_capped(zstd::stream::read::Decoder::new(d)?, &mut out)?;
    Ok(out)
}

fn lz4(d: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    read_capped(lz4_flex::frame::FrameDecoder::new(d), &mut out)?;
    Ok(out)
}

/// Legacy lz4 format (magic 02 21 4c 18), used by the kernel: 8 MiB blocks, each prefixed by a u32 size.
fn lz4_legacy(d: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut p = 4;
    while p + 4 <= d.len() {
        let sz = u32::from_le_bytes(d[p..p + 4].try_into().unwrap()) as usize;
        if sz == 0x184c2102 {
            p += 4;
            continue;
        }
        p += 4;
        let blk = d
            .get(p..p + sz)
            .ok_or_else(|| io::Error::other("truncated lz4 block"))?;
        let dec = lz4_flex::block::decompress(blk, 8 << 20)
            .map_err(|e| io::Error::other(e.to_string()))?;
        out.extend_from_slice(&dec);
        p += sz;
    }
    Ok(out)
}

fn lzma(d: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    lzma_rs::lzma_decompress(&mut io::BufReader::new(d), &mut out)
        .map_err(|e| io::Error::other(e.to_string()))?;
    Ok(out)
}

fn xz(d: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    lzma_rs::xz_decompress(&mut io::BufReader::new(d), &mut out)
        .map_err(|e| io::Error::other(e.to_string()))?;
    Ok(out)
}

/// Decompress an EFI zboot kernel payload.
pub fn zboot(d: &[u8]) -> io::Result<Vec<u8>> {
    let rd = |o: usize| -> io::Result<usize> {
        d.get(o..o + 4)
            .map(|b| i32::from_le_bytes(b.try_into().unwrap()) as usize)
            .ok_or_else(|| io::Error::other("truncated zboot header"))
    };
    let start = rd(8)?;
    let size = rd(0xc)?;
    let ty = d.get(0x18..0x1e).unwrap_or(b"");
    let payload = d
        .get(start..start.saturating_add(size).min(d.len()))
        .ok_or_else(|| io::Error::other("bad zboot payload offset"))?;
    if ty.starts_with(b"gzip") {
        gzip(payload)
    } else if ty.starts_with(b"lz4") {
        lz4(payload)
    } else if ty.starts_with(b"lzma") {
        lzma(payload)
    } else if ty.starts_with(b"zstd") {
        zstd(payload)
    } else if ty.starts_with(b"lzo") {
        Err(unsupported("lzo"))
    } else if ty.starts_with(b"xzkern") {
        xz(payload).map_err(|_| unsupported("xzkern"))
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unknown compressed type: {:?}", String::from_utf8_lossy(ty)),
        ))
    }
}

/// Returns the decompressed kernel, or `None` if the data is not compressed (ELF / plain PE).
pub fn maybe_decompress(d: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let s = &d[..d.len().min(4)];
    if s.starts_with(b"\x7fELF") {
        return Ok(None);
    }
    if s.starts_with(b"MZ") {
        if d.get(4..8).is_some_and(|t| t.starts_with(b"zimg")) {
            return zboot(d).map(Some);
        }
        return Ok(None);
    }
    let out = if s.starts_with(b"\x1f\x8b") {
        gzip(d)?
    } else if s.starts_with(b"\x28\xb5\x2f\xfd") {
        zstd(d)?
    } else if s.starts_with(b"\x02\x21\x4c\x18") {
        lz4_legacy(d)?
    } else if s.starts_with(b"\x04\x22\x4d\x18") {
        eprintln!("Newer lz4 stream format detected! This may not boot!");
        lz4(d)?
    } else if s.starts_with(b"\x89LZO") {
        return Err(unsupported("lzo"));
    } else if s.starts_with(b"BZh") {
        return Err(unsupported("bzip2"));
    } else if s.starts_with(b"\x5d\x00\x00") {
        lzma(d)?
    } else if s.starts_with(b"\xfd7zXZ") {
        xz(d)?
    } else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unknown file format (starts with {s:?})"),
        ));
    };
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn gzip_roundtrip() {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(b"Linux version 6.1.0 (x@y) #1").unwrap();
        let z = e.finish().unwrap();
        assert_eq!(
            maybe_decompress(&z).unwrap().unwrap(),
            b"Linux version 6.1.0 (x@y) #1"
        );
    }

    #[test]
    fn zstd_roundtrip() {
        let z = zstd::encode_all(&b"hello"[..], 3).unwrap();
        assert_eq!(maybe_decompress(&z).unwrap().unwrap(), b"hello");
    }

    #[test]
    fn plain_pe_untouched() {
        assert!(maybe_decompress(b"MZ\0\0PE").unwrap().is_none());
        assert!(maybe_decompress(b"\x7fELF....").unwrap().is_none());
    }
}
