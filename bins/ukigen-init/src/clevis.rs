//! clevis LUKS tokens: JWE decryption with the tang (McCallum-Relyea), tpm2 and sss pins.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use serde_json::{json, Value};
use sha2::Digest;
use ukigen_luks::Token;
use zeroize::Zeroizing;

use crate::log::info;
use crate::tokens::TokenError;

fn fail<E: std::fmt::Display>(e: E) -> TokenError {
    TokenError::Fail(e.to_string())
}

pub fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    ukigen_luks::b64decode(s).map_err(|_| "invalid base64url".to_string())
}

pub fn b64url_encode(b: &[u8]) -> String {
    crate::util::base64_encode(b).trim_end_matches('=').replace('+', "-").replace('/', "_")
}

/// A JWE in compact form: protected.encrypted_key.iv.ciphertext.tag
pub struct Jwe {
    pub protected_b64: String,
    pub header: Value,
    pub iv: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub tag: Vec<u8>,
}

impl Jwe {
    pub fn parse_compact(s: &str) -> Result<Jwe, String> {
        let p: Vec<&str> = s.trim().split('.').collect();
        if p.len() != 5 {
            return Err("JWE must have 5 parts".into());
        }
        let header: Value = serde_json::from_slice(&b64url_decode(p[0])?).map_err(|e| format!("JWE header: {e}"))?;
        Ok(Jwe { protected_b64: p[0].into(), header, iv: b64url_decode(p[2])?, ciphertext: b64url_decode(p[3])?, tag: b64url_decode(p[4])? })
    }

    /// LUKS2 tokens store the flattened JSON serialization.
    pub fn parse_json(v: &Value) -> Result<Jwe, String> {
        let get = |k: &str| v[k].as_str().unwrap_or("").to_string();
        Jwe::parse_compact(&format!("{}.{}.{}.{}.{}", get("protected"), get("encrypted_key"), get("iv"), get("ciphertext"), get("tag")))
    }

    fn decrypt_with(&self, cek: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        if self.header["enc"].as_str() != Some("A256GCM") || cek.len() != 32 {
            return Err(format!("unsupported JWE enc {:?}", self.header["enc"]));
        }
        let c = aes_gcm::Aes256Gcm::new_from_slice(cek).map_err(|e| e.to_string())?;
        if self.iv.len() != 12 {
            return Err("bad JWE IV".into());
        }
        let mut ct = self.ciphertext.clone();
        ct.extend_from_slice(&self.tag);
        let pt = c
            .decrypt(aes_gcm::Nonce::from_slice(&self.iv), Payload { msg: &ct, aad: self.protected_b64.as_bytes() })
            .map_err(|_| "JWE authentication failed".to_string())?;
        Ok(Zeroizing::new(pt))
    }
}

/// Decrypt any clevis JWE (dispatches on clevis.pin).
pub fn decrypt(jwe: &Jwe, cancel: &AtomicBool) -> Result<Zeroizing<Vec<u8>>, TokenError> {
    let pin = jwe.header["clevis"]["pin"].as_str().unwrap_or("");
    let cek = match pin {
        "tang" => tang_cek(jwe, cancel)?,
        "tpm2" => tpm2_cek(jwe)?,
        "sss" => sss_cek(jwe, cancel)?,
        "null" => return Err(TokenError::Fail("refusing the insecure clevis null pin".into())),
        p => return Err(TokenError::Skip(format!("unsupported clevis pin {p:?}"))),
    };
    jwe.decrypt_with(&cek).map_err(fail)
}

pub fn token_password(t: &Token, version: u16, cancel: &AtomicBool) -> Result<Zeroizing<Vec<u8>>, TokenError> {
    let jwe = if version == 1 {
        // LUKS1: luksmeta stores the compact JWE as the token payload
        Jwe::parse_compact(t.payload.as_str().unwrap_or("")).map_err(fail)?
    } else {
        Jwe::parse_json(&t.payload["jwe"]).map_err(fail)?
    };
    decrypt(&jwe, cancel)
}

// ---- tpm2 pin ----

fn strip_tpm2b(b: &[u8]) -> Result<Vec<u8>, String> {
    let n = u16::from_be_bytes(b.get(..2).ok_or("short TPM2B")?.try_into().unwrap()) as usize;
    b.get(2..2 + n).map(|v| v.to_vec()).ok_or_else(|| "truncated TPM2B".to_string())
}

fn tpm2_cek(jwe: &Jwe) -> Result<Zeroizing<Vec<u8>>, TokenError> {
    let c = &jwe.header["clevis"]["tpm2"];
    if c["key"].as_str().unwrap_or("ecc") != "ecc" && c["key"].as_str() != Some("rsa") {
        return Err(TokenError::Skip(format!("unsupported clevis tpm2 key {:?}", c["key"])));
    }
    let public = strip_tpm2b(&b64url_decode(c["jwk_pub"].as_str().unwrap_or("")).map_err(fail)?).map_err(fail)?;
    let private = strip_tpm2b(&b64url_decode(c["jwk_priv"].as_str().unwrap_or("")).map_err(fail)?).map_err(fail)?;
    let pcrs: Vec<u32> = match &c["pcr_ids"] {
        Value::String(s) => s.split(',').filter_map(|p| p.trim().parse().ok()).collect(),
        Value::Array(a) => a.iter().filter_map(|v| v.as_u64()).map(|v| v as u32).collect(),
        _ => vec![],
    };
    let jwk = crate::tpm::unseal_clevis(&public, &private, &pcrs, c["pcr_bank"].as_str() == Some("sha1"), c["key"].as_str() == Some("rsa"))
        .map_err(TokenError::Fail)?;
    let v: Value = serde_json::from_slice(&jwk).map_err(|e| fail(format!("unsealed JWK: {e}")))?;
    Ok(Zeroizing::new(b64url_decode(v["k"].as_str().unwrap_or("")).map_err(fail)?))
}

// ---- tang pin (ECMR) ----

fn jwk_thumbprints(k: &Value) -> Vec<String> {
    let canon = format!(
        "{{\"crv\":{},\"kty\":{},\"x\":{},\"y\":{}}}",
        k["crv"], k["kty"], k["x"], k["y"]
    );
    vec![b64url_encode(&sha2::Sha256::digest(canon.as_bytes())), b64url_encode(&sha1::Sha1::digest(canon.as_bytes()))]
}

fn http_post(url: &str, path: &str, body: &str, cancel: &AtomicBool) -> Result<String, TokenError> {
    let rest = url.strip_prefix("http://").ok_or_else(|| TokenError::Skip(format!("only http tang URLs are supported: {url}")))?;
    let (hostport, base) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].trim_end_matches('/')),
        None => (rest, ""),
    };
    let addr = if hostport.contains(':') { hostport.to_string() } else { format!("{hostport}:80") };
    // wait for the network (up to 60 s, like booster)
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(TokenError::Skip("cancelled".into()));
        }
        let addrs: Vec<std::net::SocketAddr> = std::net::ToSocketAddrs::to_socket_addrs(&addr).map(|a| a.collect()).unwrap_or_default();
        let conn = addrs.iter().find_map(|a| TcpStream::connect_timeout(a, Duration::from_secs(3)).ok());
        if let Some(mut s) = conn {
            let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
            let req = format!(
                "POST {base}{path} HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/jwk+json\r\nAccept: application/jwk+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(req.as_bytes()).map_err(fail)?;
            let mut resp = Vec::new();
            let _ = s.take(1 << 20).read_to_end(&mut resp);
            let text = String::from_utf8_lossy(&resp).into_owned();
            let (head, body) = text.split_once("\r\n\r\n").ok_or_else(|| fail("bad HTTP response from tang"))?;
            if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
                return Err(fail(format!("tang: {}", head.lines().next().unwrap_or(""))));
            }
            return Ok(body.to_string());
        }
        if Instant::now() > deadline {
            return Err(fail(format!("timeout waiting for network (tang {url})")));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

macro_rules! ecmr {
    ($curve:ident, $epk:expr, $srv:expr, $exchange:expr) => {{
        use $curve::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
        use $curve::{AffinePoint, EncodedPoint, FieldBytes, NonZeroScalar, ProjectivePoint};
        let point = |j: &Value| -> Result<ProjectivePoint, String> {
            let x = b64url_decode(j["x"].as_str().unwrap_or(""))?;
            let y = b64url_decode(j["y"].as_str().unwrap_or(""))?;
            // wrong-length coordinates would panic in from_slice: check first
            let n = FieldBytes::default().len();
            if x.len() != n || y.len() != n {
                return Err("EC coordinate has the wrong length".into());
            }
            let ep = EncodedPoint::from_affine_coordinates(FieldBytes::from_slice(&x), FieldBytes::from_slice(&y), false);
            Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&ep)).map(ProjectivePoint::from).ok_or_else(|| "invalid EC point".to_string())
        };
        let epk = point($epk).map_err(fail)?;
        let srv = point($srv).map_err(fail)?;
        // random e; E = eG; xfr = epk + E
        let e = NonZeroScalar::random(&mut rand_core_shim::Urandom);
        let big_e = ProjectivePoint::GENERATOR * *e;
        let xfr = (epk + big_e).to_affine().to_encoded_point(false);
        let crv = $epk["crv"].as_str().unwrap_or("");
        let req = json!({"kty": "EC", "crv": crv, "x": b64url_encode(xfr.x().unwrap()), "y": b64url_encode(xfr.y().unwrap())});
        let y: Value = serde_json::from_str(&$exchange(req.to_string())?).map_err(|e| fail(format!("tang reply: {e}")))?;
        let y = point(&y).map_err(fail)?;
        // Z = y - e*S
        let z = (y - srv * *e).to_affine().to_encoded_point(false);
        Zeroizing::new(z.x().unwrap().to_vec())
    }};
}

fn concat_kdf(z: &[u8], alg: &str, keylen_bits: u32) -> Zeroizing<Vec<u8>> {
    let mut h = sha2::Sha256::new();
    h.update(1u32.to_be_bytes());
    h.update(z);
    h.update((alg.len() as u32).to_be_bytes());
    h.update(alg.as_bytes());
    h.update(0u32.to_be_bytes()); // apu
    h.update(0u32.to_be_bytes()); // apv
    h.update(keylen_bits.to_be_bytes());
    Zeroizing::new(h.finalize()[..(keylen_bits / 8) as usize].to_vec())
}

fn tang_cek(jwe: &Jwe, cancel: &AtomicBool) -> Result<Zeroizing<Vec<u8>>, TokenError> {
    let h = &jwe.header;
    if h["alg"].as_str() != Some("ECDH-ES") {
        return Err(TokenError::Skip(format!("unsupported tang JWE alg {:?}", h["alg"])));
    }
    let tang = &h["clevis"]["tang"];
    let url = tang["url"].as_str().ok_or_else(|| fail("tang pin without url"))?.to_string();
    let kid = h["kid"].as_str().ok_or_else(|| fail("tang JWE without kid"))?.to_string();
    // the server's exchange key is in the advertisement copied into the (authenticated) header
    // clevis stores it as a JWK set; accept a JWS (JSON or compact) as well
    let adv = &tang["adv"];
    let keys: Value = if adv["keys"].is_array() {
        adv.clone()
    } else {
        let payload = match adv {
            Value::String(c) => c.split('.').nth(1).unwrap_or("").to_string(),
            _ => adv["payload"].as_str().unwrap_or("").to_string(),
        };
        serde_json::from_slice(&b64url_decode(&payload).map_err(fail)?).map_err(|e| fail(format!("tang adv: {e}")))?
    };
    let srv = keys["keys"]
        .as_array()
        .and_then(|a| a.iter().find(|k| jwk_thumbprints(k).contains(&kid)))
        .ok_or_else(|| fail(format!("tang adv has no key {kid}")))?
        .clone();
    let exchange = |body: String| http_post(&url, &format!("/rec/{kid}"), &body, cancel);
    info!("clevis: recovering key from tang server {url}");
    let z = match h["epk"]["crv"].as_str() {
        Some("P-256") => ecmr!(p256, &h["epk"], &srv, exchange),
        Some("P-384") => ecmr!(p384, &h["epk"], &srv, exchange),
        Some("P-521") => ecmr!(p521, &h["epk"], &srv, exchange),
        c => return Err(TokenError::Skip(format!("unsupported tang curve {c:?}"))),
    };
    Ok(concat_kdf(&z, h["enc"].as_str().unwrap_or("A256GCM"), 256))
}

/// Read random scalars from /dev/urandom through the rand_core traits the curves expect.
mod rand_core_shim {
    pub struct Urandom;
    impl rand_core::RngCore for Urandom {
        fn next_u32(&mut self) -> u32 {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            u32::from_le_bytes(b)
        }
        fn next_u64(&mut self) -> u64 {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            u64::from_le_bytes(b)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            use std::io::Read;
            std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(dest)).expect("/dev/urandom");
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl rand_core::CryptoRng for Urandom {}
}

// ---- sss pin (Shamir) ----

fn sss_cek(jwe: &Jwe, cancel: &AtomicBool) -> Result<Zeroizing<Vec<u8>>, TokenError> {
    use num_bigint::BigUint;
    let s = &jwe.header["clevis"]["sss"];
    let p_bytes = b64url_decode(s["p"].as_str().unwrap_or("")).map_err(fail)?;
    let t = s["t"].as_u64().unwrap_or(1) as usize;
    let p = BigUint::from_bytes_be(&p_bytes);
    let n = p_bytes.len();
    let mut points: Vec<(BigUint, BigUint)> = Vec::new();
    for child in s["jwe"].as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
        if points.len() >= t {
            break;
        }
        let c = match child.as_str().map(Jwe::parse_compact) {
            Some(Ok(c)) => c,
            _ => continue,
        };
        match decrypt(&c, cancel) {
            Ok(pt) if pt.len() == 2 * n => points.push((BigUint::from_bytes_be(&pt[..n]), BigUint::from_bytes_be(&pt[n..]))),
            Ok(_) => info!("clevis sss: share has the wrong size"),
            Err(TokenError::Skip(m)) | Err(TokenError::Fail(m)) => info!("clevis sss: share failed: {m}"),
        }
    }
    if points.len() < t {
        return Err(fail(format!("clevis sss: only {} of {t} shares available", points.len())));
    }
    // Lagrange interpolation at x = 0 (mod p)
    let mut secret = BigUint::from(0u32);
    for (i, (xi, yi)) in points.iter().enumerate() {
        let (mut num, mut den) = (BigUint::from(1u32), BigUint::from(1u32));
        for (j, (xj, _)) in points.iter().enumerate() {
            if i != j {
                num = num * xj % &p;
                den = den * ((xj + &p - xi) % &p) % &p;
            }
        }
        let inv = den.modpow(&(&p - BigUint::from(2u32)), &p); // p is prime
        secret = (secret + yi * num % &p * inv) % &p;
    }
    let mut out = secret.to_bytes_be();
    while out.len() < n {
        out.insert(0, 0);
    }
    Ok(Zeroizing::new(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_and_b64() {
        assert_eq!(b64url_encode(&[0xfb, 0xff]), "-_8");
        assert_eq!(b64url_decode("-_8").unwrap(), vec![0xfb, 0xff]);
        // RFC 7518 Appendix C test vector
        let z = [158u8, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156, 251, 49, 110, 163, 218, 128, 106, 72, 246, 218, 167, 121, 140, 254, 144, 196];
        let mut h = sha2::Sha256::new();
        h.update(1u32.to_be_bytes());
        h.update(z);
        h.update(7u32.to_be_bytes());
        h.update(b"A128GCM");
        h.update(5u32.to_be_bytes());
        h.update(b"Alice");
        h.update(3u32.to_be_bytes());
        h.update(b"Bob");
        h.update(128u32.to_be_bytes());
        assert_eq!(b64url_encode(&h.finalize()[..16]), "VqqN6vgjbSBcIijNcacQGg");
        assert_eq!(concat_kdf(&z, "A256GCM", 256).len(), 32);
    }
}
