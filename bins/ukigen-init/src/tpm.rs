//! Minimal TPM 2.0 client over /dev/tpmrm0 for systemd-tpm2 LUKS tokens
//! (booster's tpm.go): PCR policy session, optional PIN, load sealed object, unseal.

use std::io::{Read, Write};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::log::info;

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ST_SESSIONS: u16 = 0x8002;
const TPM_RH_OWNER: u32 = 0x4000_0001;
const TPM_RH_NULL: u32 = 0x4000_0007;
const TPM_RS_PW: u32 = 0x4000_0009;
const TPM_ALG_SHA1: u16 = 0x0004;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_AES: u16 = 0x0006;
const TPM_ALG_CFB: u16 = 0x0043;
const TPM_ALG_RSA: u16 = 0x0001;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ECC_NIST_P256: u16 = 0x0003;
const TPM_SE_POLICY: u8 = 0x01;

const CC_CREATE_PRIMARY: u32 = 0x131;
const CC_LOAD: u32 = 0x157;
const CC_UNSEAL: u32 = 0x15E;
const CC_FLUSH_CONTEXT: u32 = 0x165;
const CC_START_AUTH_SESSION: u32 = 0x176;
const CC_POLICY_PCR: u32 = 0x17F;
const CC_POLICY_GET_DIGEST: u32 = 0x189;
const CC_POLICY_PASSWORD: u32 = 0x18C;

/// fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | restricted | decrypt
const STORAGE_DEFAULT: u32 = 0x0003_0072;

pub struct Tpm(std::fs::File);

fn b2(v: &mut Vec<u8>, data: &[u8]) {
    v.extend_from_slice(&(data.len() as u16).to_be_bytes());
    v.extend_from_slice(data);
}

/// Password authorization area (TPM_RS_PW) with `auth` as the password.
fn pw_session(auth: &[u8]) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend_from_slice(&TPM_RS_PW.to_be_bytes());
    b2(&mut s, &[]); // nonce
    s.push(0); // attributes
    b2(&mut s, auth);
    s
}

struct Resp {
    data: Vec<u8>,
    pos: usize,
}

impl Resp {
    fn u16(&mut self) -> Result<u16, String> {
        let b = self.data.get(self.pos..self.pos + 2).ok_or("short TPM response")?;
        self.pos += 2;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, String> {
        let b = self.data.get(self.pos..self.pos + 4).ok_or("short TPM response")?;
        self.pos += 4;
        Ok(u32::from_be_bytes(b.try_into().unwrap()))
    }
    fn b2(&mut self) -> Result<Vec<u8>, String> {
        let n = self.u16()? as usize;
        let b = self.data.get(self.pos..self.pos + n).ok_or("short TPM response")?.to_vec();
        self.pos += n;
        Ok(b)
    }
}

impl Tpm {
    pub fn open() -> Result<Tpm, String> {
        let f = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tpmrm0").map_err(|e| format!("/dev/tpmrm0: {e}"))?;
        Ok(Tpm(f))
    }

    /// Run a command. `handles` go after the header; `auth` (if any) makes it a session command.
    fn cmd(&mut self, cc: u32, handles: &[u32], auth: Option<&[u8]>, params: &[u8]) -> Result<Resp, String> {
        let mut body = Vec::new();
        for h in handles {
            body.extend_from_slice(&h.to_be_bytes());
        }
        if let Some(a) = auth {
            body.extend_from_slice(&(a.len() as u32).to_be_bytes());
            body.extend_from_slice(a);
        }
        body.extend_from_slice(params);
        let tag = if auth.is_some() { TPM_ST_SESSIONS } else { TPM_ST_NO_SESSIONS };
        let mut msg = Zeroizing::new(Vec::with_capacity(10 + body.len()));
        msg.extend_from_slice(&tag.to_be_bytes());
        msg.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
        msg.extend_from_slice(&cc.to_be_bytes());
        msg.extend_from_slice(&body);
        body.iter_mut().for_each(|b| *b = 0);
        self.0.write_all(&msg).map_err(|e| format!("TPM write: {e}"))?;
        let mut buf = vec![0u8; 4096];
        let n = self.0.read(&mut buf).map_err(|e| format!("TPM read: {e}"))?;
        buf.truncate(n);
        if n < 10 {
            return Err("short TPM response".into());
        }
        let rc = u32::from_be_bytes(buf[6..10].try_into().unwrap());
        if rc != 0 {
            return Err(format!("TPM command {cc:#x} failed: rc={rc:#x}"));
        }
        // response handles (if any) follow the header; session responses then carry
        // parameterSize before the parameters, which callers read explicitly
        Ok(Resp { data: buf, pos: 10 })
    }

    fn flush(&mut self, h: u32) {
        let _ = self.cmd(CC_FLUSH_CONTEXT, &[], None, &h.to_be_bytes());
    }

    fn start_policy_session(&mut self) -> Result<u32, String> {
        let mut params = Vec::new();
        b2(&mut params, &[0u8; 32]); // nonceCaller
        b2(&mut params, &[]); // encryptedSalt
        params.push(TPM_SE_POLICY);
        params.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // symmetric
        params.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes()); // authHash
        // handles: tpmKey = NULL (unsalted), bind = NULL (unbound)
        let mut r = self.cmd(CC_START_AUTH_SESSION, &[TPM_RH_NULL, TPM_RH_NULL], None, &params)?;
        r.u32()
    }

    fn policy_pcr(&mut self, session: u32, pcrs: &[u32], bank: u16) -> Result<(), String> {
        let mut p = Vec::new();
        b2(&mut p, &[]); // pcrDigest: empty = current values
        let mut sel = [0u8; 3];
        for &i in pcrs {
            if i < 24 {
                sel[(i / 8) as usize] |= 1 << (i % 8);
            }
        }
        p.extend_from_slice(&1u32.to_be_bytes());
        p.extend_from_slice(&bank.to_be_bytes());
        p.push(3);
        p.extend_from_slice(&sel);
        self.cmd(CC_POLICY_PCR, &[session], None, &p).map(|_| ())
    }

    fn policy_digest(&mut self, session: u32) -> Result<Vec<u8>, String> {
        let mut r = self.cmd(CC_POLICY_GET_DIGEST, &[session], None, &[])?;
        r.b2()
    }

    fn primary_template(ecc: bool) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&(if ecc { TPM_ALG_ECC } else { TPM_ALG_RSA }).to_be_bytes());
        t.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        t.extend_from_slice(&STORAGE_DEFAULT.to_be_bytes());
        b2(&mut t, &[]); // authPolicy
        // symmetric: AES-128-CFB
        t.extend_from_slice(&TPM_ALG_AES.to_be_bytes());
        t.extend_from_slice(&128u16.to_be_bytes());
        t.extend_from_slice(&TPM_ALG_CFB.to_be_bytes());
        t.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // scheme
        if ecc {
            t.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
            t.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // kdf
            b2(&mut t, &[]); // unique.x
            b2(&mut t, &[]); // unique.y
        } else {
            t.extend_from_slice(&2048u16.to_be_bytes());
            t.extend_from_slice(&0u32.to_be_bytes()); // exponent (default)
            b2(&mut t, &[]); // unique.rsa
        }
        t
    }

    fn create_primary(&mut self, ecc: bool) -> Result<u32, String> {
        let mut p = Vec::new();
        b2(&mut p, &[0, 0, 0, 0]); // inSensitive: userAuth empty, data empty
        b2(&mut p, &Self::primary_template(ecc));
        b2(&mut p, &[]); // outsideInfo
        p.extend_from_slice(&0u32.to_be_bytes()); // creationPCR: count 0
        let mut r = self.cmd(CC_CREATE_PRIMARY, &[TPM_RH_OWNER], Some(&pw_session(&[])), &p)?;
        r.u32()
    }

    fn load(&mut self, parent: u32, private: &[u8], public: &[u8]) -> Result<u32, String> {
        let mut p = Vec::new();
        b2(&mut p, private);
        b2(&mut p, public);
        let mut r = self.cmd(CC_LOAD, &[parent], Some(&pw_session(&[])), &p)?;
        r.u32()
    }

    fn unseal_pw(&mut self, item: u32) -> Result<Zeroizing<Vec<u8>>, String> {
        let mut r = self.cmd(CC_UNSEAL, &[item], Some(&pw_session(&[])), &[])?;
        let _param_size = r.u32()?;
        let out = Zeroizing::new(r.b2()?);
        r.data.iter_mut().for_each(|b| *b = 0);
        Ok(out)
    }

    fn unseal(&mut self, item: u32, session: u32, auth: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let mut s = Zeroizing::new(Vec::new());
        s.extend_from_slice(&session.to_be_bytes());
        b2(&mut s, &[]);
        s.push(0); // don't continue: the session is used up
        b2(&mut s, auth);
        let mut r = self.cmd(CC_UNSEAL, &[item], Some(&s), &[])?;
        let _param_size = r.u32()?;
        let out = Zeroizing::new(r.b2()?);
        r.data.iter_mut().for_each(|b| *b = 0);
        Ok(out)
    }
}

#[cfg(feature = "tpm2")]
/// systemd-tpm2 token parameters (after base64/hex decoding).
pub struct SealedToken {
    pub private: Vec<u8>,
    pub public: Vec<u8>,
    pub pcrs: Vec<u32>,
    pub bank_sha1: bool,
    pub policy_hash: Vec<u8>,
    pub srk_handle: Option<u32>,
}

#[cfg(feature = "tpm2")]
pub fn parse_blob(blob: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let n1 = u16::from_be_bytes(blob.get(..2).ok_or("invalid TPM2 blob: missing private section size")?.try_into().unwrap()) as usize;
    let private = blob.get(2..2 + n1).ok_or("invalid TPM2 blob: truncated private section")?.to_vec();
    let rest = &blob[2 + n1..];
    let n2 = u16::from_be_bytes(rest.get(..2).ok_or("invalid TPM2 blob: missing public section size")?.try_into().unwrap()) as usize;
    let public = rest.get(2..2 + n2).ok_or("invalid TPM2 blob: truncated public section")?.to_vec();
    Ok((private, public))
}

/// SRK handle from systemd's IESYS-serialized tpm2_srk (default 0x81000001).
#[cfg(feature = "tpm2")]
/// Older systemd stores an IESYS blob (magic "iesy", handle at 6..10); newer releases
/// (e.g. 262) start with the persistent handle itself (0x81xxxxxx).
pub fn srk_handle(srk: &[u8]) -> u32 {
    if srk.len() >= 10 && u32::from_be_bytes(srk[0..4].try_into().unwrap()) == 0x6965_7379 {
        let h = u32::from_be_bytes(srk[6..10].try_into().unwrap());
        if h != 0 {
            return h;
        }
    }
    if srk.len() >= 4 && srk[0] == 0x81 {
        return u32::from_be_bytes(srk[0..4].try_into().unwrap());
    }
    0x8100_0001
}

fn sha256_auth(input: &[u8]) -> Zeroizing<Vec<u8>> {
    use sha2::Digest;
    let mut h = Zeroizing::new(sha2::Sha256::digest(input).to_vec());
    while h.last() == Some(&0) {
        h.pop();
    }
    h
}

#[cfg(feature = "tpm2")]
type PinKeys = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

#[cfg(feature = "tpm2")]
/// systemd >= 257 PIN tokens: Argon2id-hardened PIN. Returns (authValue, key1); after
/// unsealing, the LUKS passphrase is base64(HKDF(key1, salt = unsealed)).
pub fn argon2id_pin(pin: &[u8], salt: &[u8], memcost_bytes: u64, iterations: u32, lanes: u32) -> Result<PinKeys, String> {
    let mut d = Zeroizing::new([0u8; 64]);
    let kib = u32::try_from(memcost_bytes / 1024).map_err(|_| "Argon2id memory cost too large".to_string())?;
    ukigen_luks::crypto::argon2(true, pin, salt, iterations, kib, lanes, &mut d[..]).map_err(|e| e.to_string())?;
    let b64 = Zeroizing::new(crate::util::base64_encode(&d[32..]));
    Ok((sha256_auth(b64.as_bytes()), Zeroizing::new(d[..32].to_vec())))
}

#[cfg(feature = "tpm2")]
/// HKDF-SHA256 with one output block (32 bytes), info "systemd-tpm2-argon2id-lock".
pub fn argon2id_volume_key(key1: &[u8], unsealed: &[u8]) -> Zeroizing<Vec<u8>> {
    use hmac::{Hmac, Mac};
    type H = Hmac<sha2::Sha256>;
    let mut ex = <H as Mac>::new_from_slice(unsealed).expect("hmac accepts any key");
    ex.update(key1);
    let prk = Zeroizing::new(ex.finalize().into_bytes().to_vec());
    let mut exp = <H as Mac>::new_from_slice(&prk).expect("hmac accepts any key");
    exp.update(b"systemd-tpm2-argon2id-lock");
    exp.update(&[1]);
    Zeroizing::new(exp.finalize().into_bytes().to_vec())
}

#[cfg(feature = "tpm2")]
/// systemd's PIN -> authValue: sha256(pin) or sha256(base64(pbkdf2(pin, salt))) with trailing zeros cut.
pub fn pin_auth(pin: &[u8], salt: &[u8]) -> Zeroizing<Vec<u8>> {
    let input: Zeroizing<Vec<u8>> = if salt.is_empty() {
        Zeroizing::new(pin.to_vec())
    } else {
        let mut dk = Zeroizing::new([0u8; 32]);
        let _ = ukigen_luks::crypto::pbkdf2("sha256", pin, salt, 10000, &mut dk[..]);
        Zeroizing::new(crate::util::base64_encode(&dk[..]).into_bytes())
    };
    sha256_auth(&input)
}

#[cfg(feature = "tpm2")]
/// Unseal the token secret. `auth` is the PIN-derived authValue (None without PIN).
pub fn unseal(t: &SealedToken, auth: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>, String> {
    if !wait_ready(Duration::from_secs(3)) {
        info!("no tpm devices found after 3 seconds.");
    }
    let mut tpm = Tpm::open()?;
    let session = tpm.start_policy_session().map_err(|e| format!("unable to start session: {e}"))?;
    let res = (|| {
        if !t.pcrs.is_empty() {
            let bank = if t.bank_sha1 { TPM_ALG_SHA1 } else { TPM_ALG_SHA256 };
            tpm.policy_pcr(session, &t.pcrs, bank).map_err(|e| format!("unable to bind PCRs to auth policy: {e}"))?;
        }
        if auth.is_some() {
            tpm.cmd(CC_POLICY_PASSWORD, &[session], None, &[])?;
        }
        let digest = tpm.policy_digest(session).map_err(|e| format!("unable to get policy digest: {e}"))?;
        if digest != t.policy_hash {
            return Err("current policy digest does not match stored policy digest, cancelling TPM2 authentication attempt".to_string());
        }
        // parent: the persisted SRK systemd recorded, else a primary created like systemd's
        // older releases did (ECC P-256 first, RSA-2048 for enrollments made with that)
        let mut created = None;
        let obj = match t.srk_handle {
            Some(h) => tpm.load(h, &t.private, &t.public),
            None => {
                let h = tpm.create_primary(true).map_err(|e| format!("can't create primary key: {e}"))?;
                created = Some(h);
                match tpm.load(h, &t.private, &t.public) {
                    Ok(o) => Ok(o),
                    Err(_) => {
                        tpm.flush(h);
                        let h = tpm.create_primary(false).map_err(|e| format!("can't create primary key: {e}"))?;
                        created = Some(h);
                        tpm.load(h, &t.private, &t.public)
                    }
                }
            }
        };
        if let (Err(_), Some(h)) = (&obj, created) {
            tpm.flush(h);
        }
        let obj = obj.map_err(|e| format!("unable to load data: {e}"))?;
        let out = tpm.unseal(obj, session, auth.unwrap_or(&[])).map_err(|e| format!("unable to unseal data: {e}"));
        tpm.flush(obj);
        if let Some(h) = created {
            tpm.flush(h);
        }
        out
    })();
    if res.is_err() {
        tpm.flush(session);
    }
    res
}

/// clevis tpm2 pin: primary like `tpm2_createprimary -C o -G ecc|rsa -g sha256`, PCR policy
/// session (no stored digest to compare: the TPM enforces the object's policy), unseal.
pub fn unseal_clevis(public: &[u8], private: &[u8], pcrs: &[u32], bank_sha1: bool, rsa: bool) -> Result<Zeroizing<Vec<u8>>, String> {
    if !wait_ready(Duration::from_secs(3)) {
        info!("no tpm devices found after 3 seconds.");
    }
    let mut tpm = Tpm::open()?;
    let primary = tpm.create_primary(!rsa).map_err(|e| format!("clevis tpm2: can't create primary key: {e}"))?;
    let res = (|| {
        let obj = tpm.load(primary, private, public).map_err(|e| format!("clevis tpm2: unable to load data: {e}"))?;
        if pcrs.is_empty() {
            // no PCR binding: clevis seals without a policy, plain (empty) password auth
            let r = tpm.unseal_pw(obj);
            tpm.flush(obj);
            return r.map_err(|e| format!("clevis tpm2: unable to unseal: {e}"));
        }
        let session = match tpm.start_policy_session() {
            Ok(s) => s,
            Err(e) => {
                tpm.flush(obj);
                return Err(format!("unable to start session: {e}"));
            }
        };
        let r = (|| {
            if !pcrs.is_empty() {
                tpm.policy_pcr(session, pcrs, if bank_sha1 { TPM_ALG_SHA1 } else { TPM_ALG_SHA256 })?;
            }
            tpm.unseal(obj, session, &[])
        })();
        if r.is_err() {
            tpm.flush(session);
        }
        tpm.flush(obj);
        r.map_err(|e| format!("clevis tpm2: unable to unseal: {e}"))
    })();
    tpm.flush(primary);
    res
}

static TPM_READY: std::sync::LazyLock<crate::sync::Event> = std::sync::LazyLock::new(crate::sync::Event::new);

pub fn mark_ready() {
    TPM_READY.set();
}

pub fn wait_ready(t: Duration) -> bool {
    std::path::Path::new("/dev/tpmrm0").exists() || TPM_READY.wait_timeout(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_and_srk() {
        let blob = [0, 2, 0xaa, 0xbb, 0, 1, 0xcc];
        assert_eq!(parse_blob(&blob).unwrap(), (vec![0xaa, 0xbb], vec![0xcc]));
        assert!(parse_blob(&[0, 9, 1]).is_err());
        let mut srk = vec![0x69, 0x65, 0x73, 0x79, 0, 0, 0x81, 0, 0, 0x02];
        assert_eq!(srk_handle(&srk), 0x8100_0002);
        srk.truncate(4);
        assert_eq!(srk_handle(&srk), 0x8100_0001);
    }

    #[test]
    fn pin_auth_strips_trailing_zero() {
        // sha256("1234") = 03ac674216f3e15c761ee1a5e255f067953623c8b388b4459e13f978d7c846f4
        assert_eq!(pin_auth(b"1234", &[]).len(), 32);
        assert_eq!(pin_auth(b"1234", &[])[0], 0x03);
    }
}
