//! CTAP2 building blocks shared by the initramfs FIDO2 client and the test authenticator.

pub mod cbor;

use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use cbor::Cbor;

pub const REPORT: usize = 64;
pub const CID_BROADCAST: u32 = 0xffff_ffff;
pub const CMD_INIT: u8 = 0x06;
pub const CMD_CBOR: u8 = 0x10;
pub const CMD_CANCEL: u8 = 0x11;
pub const CMD_KEEPALIVE: u8 = 0x3b;
pub const CMD_ERROR: u8 = 0x3f;

pub const GET_ASSERTION: u8 = 0x02;
pub const GET_INFO: u8 = 0x04;
pub const CLIENT_PIN: u8 = 0x06;

pub const ERR_SUCCESS: u8 = 0x00;
pub const ERR_NO_CREDENTIALS: u8 = 0x2e;
pub const ERR_PIN_INVALID: u8 = 0x31;
pub const ERR_PIN_BLOCKED: u8 = 0x32;
pub const ERR_PIN_AUTH_INVALID: u8 = 0x33;
pub const ERR_PIN_REQUIRED: u8 = 0x36;
pub const ERR_USER_ACTION_TIMEOUT: u8 = 0x2f;
pub const ERR_OPERATION_DENIED: u8 = 0x27;
pub const ERR_INVALID_PARAMETER: u8 = 0x02;

/// Split a CTAPHID message into 64-byte reports.
pub fn frame(cid: u32, cmd: u8, data: &[u8]) -> Vec<[u8; REPORT]> {
    let mut out = Vec::new();
    let mut r = [0u8; REPORT];
    r[..4].copy_from_slice(&cid.to_be_bytes());
    r[4] = 0x80 | cmd;
    r[5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
    let first = data.len().min(REPORT - 7);
    r[7..7 + first].copy_from_slice(&data[..first]);
    out.push(r);
    let mut rest = &data[first..];
    let mut seq = 0u8;
    while !rest.is_empty() {
        let mut c = [0u8; REPORT];
        c[..4].copy_from_slice(&cid.to_be_bytes());
        c[4] = seq;
        let n = rest.len().min(REPORT - 5);
        c[5..5 + n].copy_from_slice(&rest[..n]);
        rest = &rest[n..];
        seq = seq.wrapping_add(1);
        out.push(c);
    }
    out
}

/// Reassembles CTAPHID messages from reports.
#[derive(Default)]
pub struct Reassembler {
    cid: u32,
    cmd: u8,
    want: usize,
    buf: Vec<u8>,
    seq: u8,
    active: bool,
}

impl Reassembler {
    /// Feed one report; returns (cid, cmd, payload) when a message is complete.
    pub fn push(&mut self, r: &[u8]) -> Result<Option<(u32, u8, Vec<u8>)>, String> {
        if r.len() < 7 {
            return Err("short HID report".into());
        }
        let cid = u32::from_be_bytes(r[..4].try_into().unwrap());
        if r[4] & 0x80 != 0 {
            self.cid = cid;
            self.cmd = r[4] & 0x7f;
            self.want = u16::from_be_bytes([r[5], r[6]]) as usize;
            if self.want > 7609 {
                return Err("CTAPHID message too long".into());
            }
            let n = self.want.min(r.len() - 7);
            self.buf = r[7..7 + n].to_vec();
            self.seq = 0;
            self.active = true;
        } else {
            if !self.active || cid != self.cid || r[4] != self.seq {
                return Err("unexpected CTAPHID continuation packet".into());
            }
            self.seq = self.seq.wrapping_add(1);
            let n = (self.want - self.buf.len()).min(r.len() - 5);
            self.buf.extend_from_slice(&r[5..5 + n]);
        }
        if self.buf.len() >= self.want {
            self.active = false;
            return Ok(Some((self.cid, self.cmd, std::mem::take(&mut self.buf))));
        }
        Ok(None)
    }
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
    m.update(msg);
    m.finalize().into_bytes().into()
}

fn hkdf_sha256(ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let prk = Zeroizing::new(hmac_sha256(&[0u8; 32], ikm));
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&prk[..]).expect("any key length");
    m.update(info);
    m.update(&[1]);
    Zeroizing::new(m.finalize().into_bytes().into())
}

/// COSE_Key for an ECDH P-256 public key, as CTAP2 key agreement uses.
pub fn cose_key(pk: &p256::PublicKey) -> Cbor {
    let ep = pk.to_encoded_point(false);
    Cbor::Map(vec![
        (Cbor::Int(1), Cbor::Int(2)),
        (Cbor::Int(3), Cbor::Int(-25)),
        (Cbor::Int(-1), Cbor::Int(1)),
        (Cbor::Int(-2), Cbor::Bytes(ep.x().unwrap().to_vec())),
        (Cbor::Int(-3), Cbor::Bytes(ep.y().unwrap().to_vec())),
    ])
}

pub fn parse_cose_key(c: &Cbor) -> Result<p256::PublicKey, String> {
    let x = c.get(-2).and_then(|v| v.as_bytes()).ok_or("COSE key without x")?;
    let y = c.get(-3).and_then(|v| v.as_bytes()).ok_or("COSE key without y")?;
    if x.len() != 32 || y.len() != 32 || c.get(-1).and_then(|v| v.as_int()) != Some(1) {
        return Err("COSE key is not P-256".into());
    }
    let ep = p256::EncodedPoint::from_affine_coordinates(x.into(), y.into(), false);
    Option::from(p256::PublicKey::from_encoded_point(&ep)).ok_or_else(|| "invalid COSE key point".to_string())
}

/// PIN/UV auth protocol 1 or 2 shared secret (CTAP 2.1 §6.5).
pub struct Shared {
    pub protocol: u8,
    hmac_key: Zeroizing<[u8; 32]>,
    aes_key: Zeroizing<[u8; 32]>,
}

impl Shared {
    pub fn derive(protocol: u8, secret: &p256::NonZeroScalar, peer: &p256::PublicKey) -> Result<Shared, String> {
        let z = p256::elliptic_curve::ecdh::diffie_hellman(secret, peer.as_affine());
        let zx = Zeroizing::new(z.raw_secret_bytes().to_vec());
        match protocol {
            1 => {
                let k = Zeroizing::new(sha256(&zx));
                Ok(Shared { protocol, hmac_key: k.clone(), aes_key: k })
            }
            2 => Ok(Shared { protocol, hmac_key: hkdf_sha256(&zx, b"CTAP2 HMAC key"), aes_key: hkdf_sha256(&zx, b"CTAP2 AES key") }),
            p => Err(format!("unsupported PIN/UV auth protocol {p}")),
        }
    }

    /// `iv` is ignored for protocol 1 (all-zero IV); protocol 2 prepends it.
    pub fn encrypt(&self, data: &[u8], iv: [u8; 16]) -> Vec<u8> {
        assert!(data.len().is_multiple_of(16), "CTAP plaintexts are block-aligned");
        let iv = if self.protocol == 1 { [0u8; 16] } else { iv };
        let mut buf = data.to_vec();
        let n = buf.len();
        cbc::Encryptor::<aes::Aes256>::new(self.aes_key.as_ref().into(), &iv.into())
            .encrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut buf, n)
            .expect("aligned");
        if self.protocol == 2 {
            let mut o = iv.to_vec();
            o.extend_from_slice(&buf);
            o
        } else {
            buf
        }
    }

    pub fn decrypt(&self, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let (iv, ct) = if self.protocol == 2 {
            if data.len() < 16 {
                return Err("ciphertext too short".into());
            }
            (<[u8; 16]>::try_from(&data[..16]).unwrap(), &data[16..])
        } else {
            ([0u8; 16], data)
        };
        if ct.len() % 16 != 0 || ct.is_empty() {
            return Err("ciphertext not block-aligned".into());
        }
        let mut buf = Zeroizing::new(ct.to_vec());
        cbc::Decryptor::<aes::Aes256>::new(self.aes_key.as_ref().into(), &iv.into())
            .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut buf)
            .map_err(|_| "decrypt failed".to_string())?;
        Ok(buf)
    }

    pub fn authenticate(&self, msg: &[u8]) -> Vec<u8> {
        authenticate_with(self.protocol, &self.hmac_key[..], msg)
    }
}

/// HMAC-SHA256 truncated to 16 bytes (protocol 1) or full (protocol 2).
pub fn authenticate_with(protocol: u8, key: &[u8], msg: &[u8]) -> Vec<u8> {
    let h = hmac_sha256(key, msg);
    if protocol == 1 { h[..16].to_vec() } else { h.to_vec() }
}

/// Is this HID report descriptor a FIDO device (usage page 0xF1D0)?
pub fn is_fido_descriptor(d: &[u8]) -> bool {
    let mut i = 0;
    while i < d.len() {
        let prefix = d[i];
        let size = match prefix & 0b11 {
            3 => 4,
            s => s as usize,
        };
        // global "Usage Page" item (0x04 | size) with value 0xF1D0
        if prefix & 0b1111_1100 == 0b0000_0100 && size == 2 && d.get(i + 1) == Some(&0xd0) && d.get(i + 2) == Some(&0xf1) {
            return true;
        }
        i += 1 + size;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_roundtrip() {
        let data: Vec<u8> = (0..200u8).collect();
        let frames = frame(0x1234_5678, CMD_CBOR, &data);
        assert_eq!(frames.len(), 1 + (200usize - 57).div_ceil(59));
        let mut r = Reassembler::default();
        let mut got = None;
        for f in &frames {
            got = r.push(f).unwrap();
        }
        assert_eq!(got, Some((0x1234_5678, CMD_CBOR, data)));
    }

    #[test]
    fn pin_protocols_agree() {
        let a = p256::NonZeroScalar::from_repr([7u8; 32].into()).unwrap();
        let b = p256::NonZeroScalar::from_repr([9u8; 32].into()).unwrap();
        let pa = p256::PublicKey::from_secret_scalar(&a);
        let pb = p256::PublicKey::from_secret_scalar(&b);
        for proto in [1u8, 2] {
            let sa = Shared::derive(proto, &a, &pb).unwrap();
            let sb = Shared::derive(proto, &b, &pa).unwrap();
            let ct = sa.encrypt(&[0x42; 32], [3; 16]);
            assert_eq!(&sb.decrypt(&ct).unwrap()[..], &[0x42; 32]);
            assert_eq!(sa.authenticate(b"x"), sb.authenticate(b"x"));
            assert_eq!(sa.authenticate(b"x").len(), if proto == 1 { 16 } else { 32 });
        }
        let ck = cose_key(&pa);
        assert_eq!(parse_cose_key(&cbor::decode(&cbor::encode(&ck)).unwrap()).unwrap(), pa);
    }

    #[test]
    fn hid_descriptor() {
        // Usage Page (FIDO Alliance 0xF1D0), Usage (CTAPHID)
        assert!(is_fido_descriptor(&[0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01]));
        assert!(!is_fido_descriptor(&[0x05, 0x01, 0x09, 0x06]));
    }
}
