//! Primitives: PBKDF2, Argon2, AF-merge, sector decryption (XTS / CBC-ESSIV / CBC-plain).

use aes::cipher::{BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit};
use aes::{Aes128, Aes192, Aes256};
use sha2::Digest;
use xts_mode::Xts128;

use zeroize::{Zeroize, Zeroizing};

use crate::Error;

/// LUKS always uses 4000 AF stripes (cryptsetup rejects anything else).
pub const AF_STRIPES: usize = 4000;
/// Largest volume/keyslot key we accept (cryptsetup's limit is 512 bytes).
pub const MAX_KEY: usize = 512;
/// Argon2 memory ceiling in KiB (cryptsetup's maximum is 4 GiB).
pub const MAX_ARGON2_KIB: u32 = 4 * 1024 * 1024;

pub fn hash_len(hash: &str) -> Result<usize, Error> {
    Ok(match hash {
        "sha1" => 20,
        "sha256" => 32,
        "sha384" => 48,
        "sha512" => 64,
        "ripemd160" => 20,
        h => return Err(Error::Unsupported(format!("hash {h}"))),
    })
}

pub fn pbkdf2(hash: &str, pass: &[u8], salt: &[u8], iters: u32, out: &mut [u8]) -> Result<(), Error> {
    use hmac::Hmac;
    let r = match hash {
        "sha1" => pbkdf2::pbkdf2::<Hmac<sha1::Sha1>>(pass, salt, iters, out),
        "sha256" => pbkdf2::pbkdf2::<Hmac<sha2::Sha256>>(pass, salt, iters, out),
        "sha384" => pbkdf2::pbkdf2::<Hmac<sha2::Sha384>>(pass, salt, iters, out),
        "sha512" => pbkdf2::pbkdf2::<Hmac<sha2::Sha512>>(pass, salt, iters, out),
        "ripemd160" => pbkdf2::pbkdf2::<Hmac<ripemd::Ripemd160>>(pass, salt, iters, out),
        h => return Err(Error::Unsupported(format!("pbkdf2 hash {h}"))),
    };
    r.map_err(|e| Error::Format(format!("pbkdf2: {e}")))
}

/// Physical memory in KiB, capped at 4 GiB: a header asking for more than the machine
/// has can only be an attack (or a different machine) and must not OOM PID 1.
fn argon2_memory_limit() -> u32 {
    let total = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|m| m.lines().find_map(|l| l.strip_prefix("MemTotal:").and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok())))
        .unwrap_or(u64::from(MAX_ARGON2_KIB) * 2);
    total.min(u64::from(MAX_ARGON2_KIB)) as u32
}

pub fn argon2(id: bool, pass: &[u8], salt: &[u8], time: u32, memory_kib: u32, cpus: u32, out: &mut [u8]) -> Result<(), Error> {
    let limit = argon2_memory_limit();
    if memory_kib > limit {
        return Err(Error::Format(format!("argon2 memory {memory_kib} KiB exceeds the limit of {limit} KiB")));
    }
    if time == 0 || time > 1 << 20 || cpus == 0 || cpus > 64 {
        return Err(Error::Format(format!("argon2 parameters out of range (time={time}, cpus={cpus})")));
    }
    let params = argon2::Params::new(memory_kib, time, cpus, Some(out.len())).map_err(|e| Error::Format(format!("argon2 params: {e}")))?;
    let alg = if id { argon2::Algorithm::Argon2id } else { argon2::Algorithm::Argon2i };
    argon2::Argon2::new(alg, argon2::Version::V0x13, params)
        .hash_password_into(pass, salt, out)
        .map_err(|e| Error::Format(format!("argon2: {e}")))
}

fn hash_once(hash: &str, data: &[&[u8]], out: &mut Vec<u8>) {
    macro_rules! h {
        ($t:ty) => {{
            let mut d = <$t>::new();
            for x in data {
                d.update(x);
            }
            out.extend_from_slice(&d.finalize());
        }};
    }
    match hash {
        "sha1" => h!(sha1::Sha1),
        "sha256" => h!(sha2::Sha256),
        "sha384" => h!(sha2::Sha384),
        "sha512" => h!(sha2::Sha512),
        _ => h!(ripemd::Ripemd160),
    }
}

/// LUKS anti-forensic diffuse.
fn diffuse(hash: &str, block: &mut [u8]) {
    let hl = hash_len(hash).unwrap_or(20);
    let mut out = Zeroizing::new(Vec::with_capacity(block.len() + hl));
    let mut h = Zeroizing::new(Vec::with_capacity(64));
    for (i, chunk) in block.chunks(hl).enumerate() {
        h.clear();
        hash_once(hash, &[&(i as u32).to_be_bytes(), chunk], &mut h);
        out.extend_from_slice(&h[..chunk.len()]);
    }
    block.copy_from_slice(&out[..block.len()]);
}

pub fn af_merge(material: &[u8], key_len: usize, stripes: usize, hash: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    hash_len(hash)?;
    if stripes == 0 || key_len == 0 || key_len > MAX_KEY {
        return Err(Error::Format(format!("bad AF parameters (key {key_len} bytes, {stripes} stripes)")));
    }
    let need = key_len.checked_mul(stripes).ok_or_else(|| Error::Format("AF size overflow".into()))?;
    if material.len() < need {
        return Err(Error::Format("AF material too short".into()));
    }
    let mut buf = Zeroizing::new(vec![0u8; key_len]);
    for s in 0..stripes - 1 {
        for (b, m) in buf.iter_mut().zip(&material[s * key_len..(s + 1) * key_len]) {
            *b ^= m;
        }
        diffuse(hash, &mut buf);
    }
    let last = &material[(stripes - 1) * key_len..stripes * key_len];
    for (b, l) in buf.iter_mut().zip(last) {
        *b ^= l;
    }
    Ok(buf)
}

/// Parsed dm-crypt style cipher spec: "aes-xts-plain64", "aes-cbc-essiv:sha256".
pub struct CipherSpec {
    pub cipher: String,
    pub mode: String,
    pub iv: String,
    pub iv_hash: String,
}

pub fn parse_cipher(spec: &str) -> Result<CipherSpec, Error> {
    let mut p = spec.splitn(3, '-');
    let cipher = p.next().unwrap_or("").to_string();
    let mode = p.next().unwrap_or("").to_string();
    let ivfull = p.next().unwrap_or("plain").to_string();
    let (iv, iv_hash) = match ivfull.split_once(':') {
        Some((a, b)) => (a.to_string(), b.to_string()),
        None => (ivfull, String::new()),
    };
    Ok(CipherSpec { cipher, mode, iv, iv_hash })
}

fn tweak(iv: &str, sector: u64) -> [u8; 16] {
    let mut t = [0u8; 16];
    match iv {
        "plain" => t[..4].copy_from_slice(&(sector as u32).to_le_bytes()),
        _ => t[..8].copy_from_slice(&sector.to_le_bytes()), // plain64
    }
    t
}

macro_rules! with_aes {
    ($len:expr, $T:ident => $body:expr) => {
        match $len {
            16 => { type $T = Aes128; $body }
            24 => { type $T = Aes192; $body }
            32 => { type $T = Aes256; $body }
            n => return Err(Error::Unsupported(format!("AES key length {n}"))),
        }
    };
}

/// Decrypt (or encrypt) `data` in place as consecutive sectors starting at `first_sector`.
pub fn crypt_sectors(spec: &str, key: &[u8], data: &mut [u8], sector_size: usize, first_sector: u64, encrypt: bool) -> Result<(), Error> {
    let c = parse_cipher(spec)?;
    if c.cipher != "aes" {
        return Err(Error::Unsupported(format!("cipher {spec}")));
    }
    match c.mode.as_str() {
        "xts" => {
            if c.iv != "plain" && c.iv != "plain64" {
                return Err(Error::Unsupported(format!("IV generator {} with XTS ({spec})", c.iv)));
            }
            if !key.len().is_multiple_of(2) {
                return Err(Error::Format(format!("XTS key length {} is odd", key.len())));
            }
            let half = key.len() / 2;
            with_aes!(half, A => {
                let x = Xts128::<A>::new(A::new_from_slice(&key[..half]).map_err(|_| Error::Format("bad XTS key".into()))?, A::new_from_slice(&key[half..]).map_err(|_| Error::Format("bad XTS key".into()))?);
                for (i, sec) in data.chunks_mut(sector_size).enumerate() {
                    let t = tweak(&c.iv, first_sector + i as u64);
                    if encrypt { x.encrypt_sector(sec, t) } else { x.decrypt_sector(sec, t) }
                }
            })
        }
        "cbc" => {
            let essiv_key: Option<Zeroizing<Vec<u8>>> = match c.iv.as_str() {
                "essiv" => {
                    let mut h = Zeroizing::new(Vec::new());
                    hash_once(if c.iv_hash.is_empty() { "sha256" } else { &c.iv_hash }, &[key], &mut h);
                    Some(h)
                }
                "plain" | "plain64" => None,
                other => return Err(Error::Unsupported(format!("IV generator {other}"))),
            };
            with_aes!(key.len(), A => {
                for (i, sec) in data.chunks_mut(sector_size).enumerate() {
                    let mut iv = tweak(&c.iv, first_sector + i as u64);
                    if let Some(k) = &essiv_key {
                        let mut s = [0u8; 16];
                        s[..8].copy_from_slice(&(first_sector + i as u64).to_le_bytes());
                        with_aes!(k.len(), E => {
                            let e = E::new_from_slice(k).map_err(|_| Error::Format("bad ESSIV key".into()))?;
                            let mut b = aes::Block::from(s);
                            e.encrypt_block(&mut b);
                            iv = b.into();
                            b.zeroize();
                        });
                    }
                    let n = sec.len() / 16 * 16;
                    if encrypt {
                        cbc::Encryptor::<A>::new_from_slices(key, &iv).map_err(|_| Error::Format("bad CBC key".into()))?
                            .encrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut sec[..n], n).ok();
                    } else {
                        cbc::Decryptor::<A>::new_from_slices(key, &iv).map_err(|_| Error::Format("bad CBC key".into()))?
                            .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut sec[..n]).ok();
                    }
                }
            })
        }
        m => return Err(Error::Unsupported(format!("cipher mode {m} ({spec})"))),
    }
    Ok(())
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
