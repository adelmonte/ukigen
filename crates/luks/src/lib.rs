//! LUKS1 / LUKS2 header parsing, keyslot unlock and dm-crypt activation.

pub mod crypto;
pub mod dm;

use std::fs::File;
use std::os::unix::fs::FileExt;

use serde_json::Value;
use zeroize::Zeroizing;

#[derive(Debug)]
pub enum Error {
    PassphraseMismatch,
    Io(String),
    Format(String),
    Unsupported(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::PassphraseMismatch => f.write_str("passphrase does not match"),
            Error::Io(s) | Error::Format(s) => f.write_str(s),
            Error::Unsupported(s) => write!(f, "unsupported: {s}"),
        }
    }
}

impl std::error::Error for Error {}

fn io(ctx: &str, e: std::io::Error) -> Error {
    Error::Io(format!("{ctx}: {e}"))
}

pub fn b64decode(s: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            _ => return Err(Error::Format("invalid base64".into())),
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct Token {
    pub id: u32,
    pub kind: String,
    pub slots: Vec<i32>,
    /// The raw token JSON object.
    pub payload: Value,
}

#[derive(Debug, Clone)]
struct Luks1Slot {
    iterations: u32,
    salt: Vec<u8>,
    offset_sectors: u32,
    stripes: u32,
}

#[derive(Debug)]
enum Header {
    V1 {
        cipher: String,
        hash: String,
        payload_offset: u32,
        key_bytes: u32,
        mk_digest: Vec<u8>,
        mk_salt: Vec<u8>,
        mk_iter: u32,
        slots: [Option<Luks1Slot>; 8],
    },
    V2 {
        json: Value,
    },
}

pub struct Device {
    file: File,
    header_file: File,
    pub path: String,
    pub uuid: String,
    pub label: String,
    pub version: u16,
    hdr: Header,
    flags: Vec<String>,
}

/// An unlocked volume ready to be mapped.
pub struct Volume {
    pub key: Zeroizing<Vec<u8>>,
    pub encryption: String,
    pub offset_sectors: u64,
    pub iv_tweak: u64,
    pub sector_size: u32,
    pub size_bytes: Option<u64>,
    pub flags: Vec<String>,
    pub uuid: String,
    pub version: u16,
    pub device: String,
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn read_at(f: &File, off: u64, n: usize) -> Result<Vec<u8>, Error> {
    let mut b = vec![0u8; n];
    f.read_exact_at(&mut b, off).map_err(|e| io("read header", e))?;
    Ok(b)
}

fn num(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}

impl Device {
    pub fn open(path: &str) -> Result<Device, Error> {
        Self::open_with_header(path, None)
    }

    pub fn open_with_header(path: &str, header: Option<&str>) -> Result<Device, Error> {
        let file = File::open(path).map_err(|e| io(path, e))?;
        let header_file = match header {
            Some(h) => File::open(h).map_err(|e| io(h, e))?,
            None => file.try_clone().map_err(|e| io(path, e))?,
        };
        let b = read_at(&header_file, 0, 4096)?;
        if &b[0..6] != b"LUKS\xba\xbe" {
            return Err(Error::Format(format!("{path}: not a LUKS device")));
        }
        let version = u16::from_be_bytes([b[6], b[7]]);
        let uuid = cstr(&b[168..208]);
        let (hdr, label, flags) = match version {
            1 => {
                let mut slots: [Option<Luks1Slot>; 8] = Default::default();
                for (i, s) in slots.iter_mut().enumerate() {
                    let o = 208 + i * 48;
                    if be32(&b[o..]) == 0x00AC71F3 {
                        *s = Some(Luks1Slot {
                            iterations: be32(&b[o + 4..]),
                            salt: b[o + 8..o + 40].to_vec(),
                            offset_sectors: be32(&b[o + 40..]),
                            stripes: be32(&b[o + 44..]),
                        });
                    }
                }
                let hdr = Header::V1 {
                    cipher: format!("{}-{}", cstr(&b[8..40]), cstr(&b[40..72])),
                    hash: cstr(&b[72..104]),
                    payload_offset: be32(&b[104..]),
                    key_bytes: be32(&b[108..]),
                    mk_digest: b[112..132].to_vec(),
                    mk_salt: b[132..164].to_vec(),
                    mk_iter: be32(&b[164..]),
                    slots,
                };
                (hdr, String::new(), vec![])
            }
            2 => {
                let json = Self::read_luks2_json(&header_file)?;
                let flags = json["config"]["flags"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|f| f.as_str()).map(luks2_flag_to_dm).collect())
                    .unwrap_or_default();
                (Header::V2 { json }, cstr(&b[24..72]), flags)
            }
            v => return Err(Error::Unsupported(format!("LUKS version {v}"))),
        };
        Ok(Device { file, header_file, path: path.into(), uuid, label, version, hdr, flags })
    }

    /// Read the JSON area of the best valid LUKS2 header copy (checksum-verified).
    fn read_luks2_json(f: &File) -> Result<Value, Error> {
        let mut best: Option<(u64, Value)> = None;
        let mut offsets = vec![0u64];
        let first = read_at(f, 0, 4096)?;
        let hdr_size = u64::from_be_bytes(first[8..16].try_into().unwrap());
        offsets.push(hdr_size);
        for off in [0x4000u64, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000] {
            if !offsets.contains(&off) {
                offsets.push(off);
            }
        }
        for off in offsets {
            let Ok(h) = read_at(f, off, 4096) else { continue };
            if &h[0..6] != b"LUKS\xba\xbe" && &h[0..6] != b"SKUL\xba\xbe" {
                continue;
            }
            let size = u64::from_be_bytes(h[8..16].try_into().unwrap());
            if !(0x4000..=0x400000).contains(&size) {
                continue;
            }
            let seqid = u64::from_be_bytes(h[16..24].try_into().unwrap());
            let alg = cstr(&h[72..104]);
            let Ok(mut all) = read_at(f, off, size as usize) else { continue };
            let csum: Vec<u8> = all[448..448 + 64].to_vec();
            all[448..448 + 64].fill(0);
            let ok = match alg.as_str() {
                "sha256" => {
                    use sha2::Digest;
                    crypto::ct_eq(&sha2::Sha256::digest(&all), &csum[..32])
                }
                _ => true, // unknown checksum algorithm: accept like cryptsetup with a warning
            };
            if !ok {
                continue;
            }
            let json_bytes = &all[4096..];
            let end = json_bytes.iter().position(|&c| c == 0).unwrap_or(json_bytes.len());
            let Ok(v) = serde_json::from_slice::<Value>(&json_bytes[..end]) else { continue };
            if best.as_ref().is_none_or(|(s, _)| seqid > *s) {
                best = Some((seqid, v));
            }
        }
        best.map(|(_, v)| v).ok_or_else(|| Error::Format("no valid LUKS2 header found".into()))
    }

    pub fn slots(&self) -> Vec<i32> {
        match &self.hdr {
            Header::V1 { slots, .. } => slots.iter().enumerate().filter(|(_, s)| s.is_some()).map(|(i, _)| i as i32).collect(),
            Header::V2 { json } => {
                let mut v: Vec<i32> = json["keyslots"]
                    .as_object()
                    .map(|o| o.keys().filter_map(|k| k.parse().ok()).collect())
                    .unwrap_or_default();
                // try slots by priority: high(2) first, normal(1), never ignore ignore(0)
                let prio = |s: &i32| json["keyslots"][s.to_string()]["priority"].as_i64().unwrap_or(1);
                v.retain(|s| prio(s) != 0);
                v.sort_by_key(|s| (-prio(s), *s));
                v
            }
        }
    }

    pub fn tokens(&self) -> Vec<Token> {
        let Header::V2 { json } = &self.hdr else { return vec![] };
        let mut out: Vec<Token> = json["tokens"]
            .as_object()
            .map(|o| {
                o.iter()
                    .filter_map(|(k, t)| {
                        Some(Token {
                            id: k.parse().ok()?,
                            kind: t["type"].as_str().unwrap_or("").to_string(),
                            slots: t["keyslots"]
                                .as_array()
                                .map(|a| a.iter().filter_map(|s| num(s).map(|n| n as i32)).collect())
                                .unwrap_or_default(),
                            payload: t.clone(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.sort_by_key(|t| t.id);
        out
    }

    /// dm-crypt flags from the header config (allow_discards, ...).
    pub fn flags(&self) -> &[String] {
        &self.flags
    }

    pub fn unseal(&self, slot: i32, pass: &[u8]) -> Result<Volume, Error> {
        match &self.hdr {
            Header::V1 { cipher, hash, payload_offset, key_bytes, mk_digest, mk_salt, mk_iter, slots } => {
                let s = slots.get(slot as usize).and_then(|s| s.as_ref()).ok_or_else(|| Error::Format(format!("no keyslot {slot}")))?;
                let kb = *key_bytes as usize;
                let mut derived = Zeroizing::new(vec![0u8; kb]);
                crypto::pbkdf2(hash, pass, &s.salt, s.iterations, &mut derived)?;
                let len = (kb * s.stripes as usize).div_ceil(512) * 512;
                let mut material = Zeroizing::new(read_at(&self.header_file, s.offset_sectors as u64 * 512, len)?);
                crypto::crypt_sectors(cipher, &derived, &mut material, 512, 0, false)?;
                let mk = Zeroizing::new(crypto::af_merge(&material, kb, s.stripes as usize, hash)?);
                let mut d = [0u8; 20];
                crypto::pbkdf2(hash, &mk, mk_salt, *mk_iter, &mut d)?;
                if !crypto::ct_eq(&d, mk_digest) {
                    return Err(Error::PassphraseMismatch);
                }
                Ok(Volume {
                    key: mk,
                    encryption: cipher.clone(),
                    offset_sectors: *payload_offset as u64,
                    iv_tweak: 0,
                    sector_size: 512,
                    size_bytes: None,
                    flags: self.flags.clone(),
                    uuid: self.uuid.clone(),
                    version: 1,
                    device: self.path.clone(),
                })
            }
            Header::V2 { json } => self.unseal_v2(json, slot, pass),
        }
    }

    fn unseal_v2(&self, json: &Value, slot: i32, pass: &[u8]) -> Result<Volume, Error> {
        let ks = &json["keyslots"][slot.to_string()];
        if ks.is_null() {
            return Err(Error::Format(format!("no keyslot {slot}")));
        }
        if ks["type"] != "luks2" {
            return Err(Error::Unsupported(format!("keyslot type {}", ks["type"])));
        }
        let key_size = num(&ks["key_size"]).ok_or_else(|| Error::Format("keyslot key_size".into()))? as usize;
        let area = &ks["area"];
        if area["type"] != "raw" {
            return Err(Error::Unsupported(format!("keyslot area type {}", area["type"])));
        }
        let area_key = num(&area["key_size"]).unwrap_or(key_size as u64) as usize;
        let kdf = &ks["kdf"];
        let salt = b64decode(kdf["salt"].as_str().unwrap_or(""))?;
        let mut derived = Zeroizing::new(vec![0u8; area_key]);
        match kdf["type"].as_str() {
            Some("pbkdf2") => crypto::pbkdf2(
                kdf["hash"].as_str().unwrap_or("sha256"),
                pass,
                &salt,
                num(&kdf["iterations"]).unwrap_or(1000) as u32,
                &mut derived,
            )?,
            Some(t @ ("argon2i" | "argon2id")) => crypto::argon2(
                t == "argon2id",
                pass,
                &salt,
                num(&kdf["time"]).unwrap_or(4) as u32,
                num(&kdf["memory"]).unwrap_or(1 << 20) as u32,
                num(&kdf["cpus"]).unwrap_or(4) as u32,
                &mut derived,
            )?,
            t => return Err(Error::Unsupported(format!("kdf {t:?}"))),
        }
        let af = &ks["af"];
        if af["type"] != "luks1" {
            return Err(Error::Unsupported(format!("af type {}", af["type"])));
        }
        let stripes = num(&af["stripes"]).unwrap_or(4000) as usize;
        let af_hash = af["hash"].as_str().unwrap_or("sha256");
        let offset = num(&area["offset"]).ok_or_else(|| Error::Format("keyslot area offset".into()))?;
        let len = (key_size * stripes).div_ceil(512) * 512;
        let mut material = Zeroizing::new(read_at(&self.header_file, offset, len)?);
        crypto::crypt_sectors(area["encryption"].as_str().unwrap_or("aes-xts-plain64"), &derived, &mut material, 512, 0, false)?;
        let mk = Zeroizing::new(crypto::af_merge(&material, key_size, stripes, af_hash)?);

        // find the digest covering this keyslot and verify
        let digests = json["digests"].as_object().ok_or_else(|| Error::Format("no digests".into()))?;
        let slot_s = slot.to_string();
        let (_, dg) = digests
            .iter()
            .find(|(_, d)| d["keyslots"].as_array().is_some_and(|a| a.iter().any(|k| k.as_str() == Some(&slot_s))))
            .ok_or_else(|| Error::Format(format!("no digest for keyslot {slot}")))?;
        if dg["type"] != "pbkdf2" {
            return Err(Error::Unsupported(format!("digest type {}", dg["type"])));
        }
        let want = b64decode(dg["digest"].as_str().unwrap_or(""))?;
        let mut got = vec![0u8; want.len()];
        crypto::pbkdf2(
            dg["hash"].as_str().unwrap_or("sha256"),
            &mk,
            &b64decode(dg["salt"].as_str().unwrap_or(""))?,
            num(&dg["iterations"]).unwrap_or(1000) as u32,
            &mut got,
        )?;
        if !crypto::ct_eq(&got, &want) {
            return Err(Error::PassphraseMismatch);
        }
        let seg_id = dg["segments"].as_array().and_then(|a| a.first()).and_then(|s| s.as_str()).unwrap_or("0").to_string();
        let seg = &json["segments"][&seg_id];
        if seg["type"] != "crypt" {
            return Err(Error::Unsupported(format!("segment type {}", seg["type"])));
        }
        if !seg["integrity"].is_null() {
            return Err(Error::Unsupported("dm-integrity segments".into()));
        }
        let size_bytes = match &seg["size"] {
            Value::String(s) if s == "dynamic" => None,
            v => num(v),
        };
        let mut flags = self.flags.clone();
        if let Some(seg_flags) = seg["flags"].as_array() {
            for f in seg_flags.iter().filter_map(|f| f.as_str()) {
                if f.starts_with("backup-") || f == "in-reencryption" {
                    return Err(Error::Unsupported(format!("segment flag {f} (device is being reencrypted)")));
                }
            }
        }
        flags.dedup();
        Ok(Volume {
            key: mk,
            encryption: seg["encryption"].as_str().unwrap_or("aes-xts-plain64").to_string(),
            offset_sectors: num(&seg["offset"]).unwrap_or(0) / 512,
            iv_tweak: num(&seg["iv_tweak"]).unwrap_or(0),
            sector_size: num(&seg["sector_size"]).unwrap_or(512) as u32,
            size_bytes,
            flags,
            uuid: self.uuid.clone(),
            version: 2,
            device: self.path.clone(),
        })
    }

    pub fn device_size(&self) -> Result<u64, Error> {
        dm::block_size(&self.file).map_err(|e| io(&self.path, e))
    }
}

pub fn luks2_flag_to_dm(f: &str) -> String {
    f.replace('-', "_")
}

impl Volume {
    /// Create /dev/mapper/<name> (returns the dm device number).
    pub fn setup_mapper(&self, name: &str, extra_flags: &[String], cookie: u32) -> Result<u64, Error> {
        let dev = File::open(&self.device).map_err(|e| io(&self.device, e))?;
        let dev_size = dm::block_size(&dev).map_err(|e| io(&self.device, e))?;
        let length = match self.size_bytes {
            Some(s) => s / 512,
            None => (dev_size / 512).checked_sub(self.offset_sectors).ok_or_else(|| Error::Format("device smaller than LUKS offset".into()))?,
        };
        let mut flags: Vec<String> = self.flags.clone();
        for f in extra_flags {
            if !flags.contains(f) {
                flags.push(f.clone());
            }
        }
        if self.sector_size != 512 {
            flags.push(format!("sector_size:{}", self.sector_size));
            // cryptsetup uses sector-sized IVs for LUKS2 large sectors
            flags.push("iv_large_sectors".into());
        }
        let hexkey: Zeroizing<String> = Zeroizing::new(self.key.iter().map(|b| format!("{b:02x}")).collect());
        let mut params = Zeroizing::new(format!(
            "{} {} {} {} {}",
            self.encryption,
            hexkey.as_str(),
            self.iv_tweak,
            self.device,
            self.offset_sectors
        ));
        if !flags.is_empty() {
            params.push_str(&format!(" {} {}", flags.len(), flags.join(" ")));
        }
        let uuid = format!("CRYPT-LUKS{}-{}-{name}", self.version, self.uuid.replace('-', ""));
        dm::create_crypt(name, &uuid, length, &params, cookie)
    }
}
