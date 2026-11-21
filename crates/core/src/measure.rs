//! PCR 11 prediction and signed PCR policies, a port of systemd-measure (calculate, sign,
//! policy-digest) as ukify drives it.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};
use sha2::Digest;

/// systemd-stub measures UKI sections in this order (src/fundamental/uki.c); .pcrsig never.
pub const UNIFIED_SECTIONS: [&str; 15] = [
    ".linux", ".osrel", ".cmdline", ".initrd", ".ucode", ".splash", ".dtb", ".uname", ".sbat", ".pcrsig", ".pcrpkey", ".profile",
    ".dtbauto", ".hwids", ".efifw",
];

pub const DEFAULT_PHASES: [&str; 4] =
    ["enter-initrd", "enter-initrd:leave-initrd", "enter-initrd:leave-initrd:sysinit", "enter-initrd:leave-initrd:sysinit:ready"];

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Bank {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Bank {
    pub fn parse(s: &str) -> Result<Bank, String> {
        Ok(match s.to_ascii_lowercase().replace('-', "").as_str() {
            "sha1" => Bank::Sha1,
            "sha256" => Bank::Sha256,
            "sha384" => Bank::Sha384,
            "sha512" => Bank::Sha512,
            _ => return Err(format!("Unknown bank '{s}'.")),
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Bank::Sha1 => "sha1",
            Bank::Sha256 => "sha256",
            Bank::Sha384 => "sha384",
            Bank::Sha512 => "sha512",
        }
    }
    fn tpm_alg(self) -> u16 {
        match self {
            Bank::Sha1 => 0x0004,
            Bank::Sha256 => 0x000B,
            Bank::Sha384 => 0x000C,
            Bank::Sha512 => 0x000D,
        }
    }
    pub fn hash(self, parts: &[&[u8]]) -> Vec<u8> {
        macro_rules! h {
            ($t:ty) => {{
                let mut d = <$t>::new();
                for p in parts {
                    d.update(p);
                }
                d.finalize().to_vec()
            }};
        }
        match self {
            Bank::Sha1 => h!(sha1::Sha1),
            Bank::Sha256 => h!(sha2::Sha256),
            Bank::Sha384 => h!(sha2::Sha384),
            Bank::Sha512 => h!(sha2::Sha512),
        }
    }
    fn size(self) -> usize {
        self.hash(&[]).len()
    }
}

/// Banks as systemd-measure normalizes them: default all four, sorted, unique.
pub fn normalize_banks(banks: &[String]) -> Result<Vec<Bank>, String> {
    let mut v: Vec<Bank> = banks.iter().map(|b| Bank::parse(b)).collect::<Result<_, _>>()?;
    if v.is_empty() {
        v = vec![Bank::Sha1, Bank::Sha256, Bank::Sha384, Bank::Sha512];
    }
    v.sort_by_key(|b| b.name());
    v.dedup();
    Ok(v)
}

/// Phases: drop empty words, sort, unique; default = the four standard boot phases.
pub fn normalize_phases(phases: &[String]) -> Vec<String> {
    let mut v: Vec<String> = phases.iter().map(|p| p.split(':').filter(|w| !w.is_empty()).collect::<Vec<_>>().join(":")).collect();
    if v.is_empty() {
        return DEFAULT_PHASES.iter().map(|s| s.to_string()).collect();
    }
    v.sort();
    v.dedup();
    v
}

/// PCR 11 after measuring the UKI sections (not yet the phases).
pub fn measure_sections(bank: Bank, sections: &[(&str, &[u8])]) -> Vec<u8> {
    let mut pcr = vec![0u8; bank.size()];
    for name in UNIFIED_SECTIONS {
        if name == ".pcrsig" {
            continue;
        }
        for (n, data) in sections.iter().filter(|(n, _)| *n == name) {
            if data.is_empty() {
                continue; // systemd-stub skips empty sections
            }
            let mut cname = n.as_bytes().to_vec();
            cname.push(0);
            pcr = bank.hash(&[&pcr, &bank.hash(&[&cname])]);
            pcr = bank.hash(&[&pcr, &bank.hash(&[data])]);
        }
    }
    pcr
}

pub fn measure_phase(bank: Bank, mut pcr: Vec<u8>, phase: &str) -> Vec<u8> {
    for w in phase.split(':').filter(|w| !w.is_empty()) {
        pcr = bank.hash(&[&pcr, &bank.hash(&[w.as_bytes()])]);
    }
    pcr
}

/// TPM2_PolicyPCR digest (always SHA-256) for PCR 11 = `value` in `bank`.
pub fn policy_pcr_digest(bank: Bank, value: &[u8]) -> [u8; 32] {
    let mut sel = Vec::new();
    sel.extend_from_slice(&1u32.to_be_bytes());
    sel.extend_from_slice(&bank.tpm_alg().to_be_bytes());
    sel.push(3);
    sel.extend_from_slice(&[0x00, 0x08, 0x00]); // PCR 11
    let values_digest = sha2::Sha256::digest(value);
    let mut d = sha2::Sha256::new();
    d.update([0u8; 32]);
    d.update(0x0000_017Fu32.to_be_bytes()); // TPM_CC_PolicyPCR
    d.update(&sel);
    d.update(values_digest);
    d.finalize().into()
}

pub fn policy_ref_bytes(r: Option<&str>) -> Vec<u8> {
    match r {
        Some(s) if !s.is_empty() => sha2::Sha256::digest(s.as_bytes()).to_vec(),
        _ => vec![],
    }
}

pub enum SigningKey {
    Rsa(Box<rsa::RsaPrivateKey>),
    Ec(p256::ecdsa::SigningKey),
}

pub enum PubKey {
    Rsa(rsa::RsaPublicKey),
    Ec(p256::PublicKey),
}

pub fn load_private_key(pem: &str) -> Result<SigningKey, String> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;
    if let Ok(k) = rsa::RsaPrivateKey::from_pkcs8_pem(pem).or_else(|_| rsa::RsaPrivateKey::from_pkcs1_pem(pem)) {
        return Ok(SigningKey::Rsa(Box::new(k)));
    }
    if let Ok(k) = p256::SecretKey::from_pkcs8_pem(pem).or_else(|_| p256::SecretKey::from_sec1_pem(pem)) {
        return Ok(SigningKey::Ec(p256::ecdsa::SigningKey::from(k)));
    }
    Err("unsupported private key (RSA or EC P-256 PEM expected)".into())
}

pub fn load_public_key(pem: &str) -> Result<PubKey, String> {
    use spki::DecodePublicKey;
    if let Ok(k) = rsa::RsaPublicKey::from_public_key_pem(pem) {
        return Ok(PubKey::Rsa(k));
    }
    if let Ok(k) = p256::PublicKey::from_public_key_pem(pem) {
        return Ok(PubKey::Ec(k));
    }
    // X.509 certificate: take its public key
    if let Ok(c) = <x509_cert::Certificate as x509_cert::der::DecodePem>::from_pem(pem.as_bytes()) {
        use x509_cert::der::Encode;
        let der = c.tbs_certificate.subject_public_key_info.to_der().map_err(|e| e.to_string())?;
        if let Ok(k) = rsa::RsaPublicKey::from_public_key_der(&der) {
            return Ok(PubKey::Rsa(k));
        }
        if let Ok(k) = p256::PublicKey::from_public_key_der(&der) {
            return Ok(PubKey::Ec(k));
        }
    }
    Err("unsupported public key (RSA or EC P-256 PEM / certificate expected)".into())
}

impl SigningKey {
    pub fn public(&self) -> PubKey {
        match self {
            SigningKey::Rsa(k) => PubKey::Rsa(k.to_public_key()),
            SigningKey::Ec(k) => PubKey::Ec(p256::PublicKey::from(k.verifying_key())),
        }
    }
    /// SHA-256 signature over `data` (RSA PKCS#1 v1.5, or DER-encoded ECDSA).
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            SigningKey::Rsa(k) => {
                let h = sha2::Sha256::digest(data);
                k.sign(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &h).map_err(|e| e.to_string())
            }
            SigningKey::Ec(k) => {
                use p256::ecdsa::signature::Signer;
                let s: p256::ecdsa::Signature = k.sign(data);
                Ok(s.to_der().as_bytes().to_vec())
            }
        }
    }
}

impl PubKey {
    pub fn spki_der(&self) -> Vec<u8> {
        use spki::EncodePublicKey;
        match self {
            PubKey::Rsa(k) => k.to_public_key_der().map(|d| d.as_bytes().to_vec()).unwrap_or_default(),
            PubKey::Ec(k) => k.to_public_key_der().map(|d| d.as_bytes().to_vec()).unwrap_or_default(),
        }
    }
    /// What systemd-keyutil extract-public prints.
    pub fn pem(&self) -> String {
        use spki::EncodePublicKey;
        let r = match self {
            PubKey::Rsa(k) => k.to_public_key_pem(spki::der::pem::LineEnding::LF),
            PubKey::Ec(k) => k.to_public_key_pem(spki::der::pem::LineEnding::LF),
        };
        r.unwrap_or_default()
    }
    /// systemd's pubkey_fingerprint: SHA-256 of i2d_PublicKey (PKCS#1 RSAPublicKey for RSA,
    /// the uncompressed point for EC), not of the SubjectPublicKeyInfo.
    pub fn fingerprint(&self) -> String {
        let raw = match self {
            PubKey::Rsa(k) => {
                use rsa::pkcs1::EncodeRsaPublicKey;
                k.to_pkcs1_der().map(|d| d.as_bytes().to_vec()).unwrap_or_default()
            }
            PubKey::Ec(k) => {
                use p256::elliptic_curve::sec1::ToEncodedPoint;
                k.to_encoded_point(false).as_bytes().to_vec()
            }
        };
        crate::ukify::hex(&sha2::Sha256::digest(raw))
    }
}

/// `systemd-measure calculate`: {bank: [{phase, pcr, hash}]}
pub fn calculate(sections: &[(&str, &[u8])], banks: &[Bank], phases: &[String]) -> Value {
    let mut out = Map::new();
    for &b in banks {
        let base = measure_sections(b, sections);
        let arr: Vec<Value> = phases
            .iter()
            .map(|p| {
                let mut o = Map::new();
                if !p.is_empty() {
                    o.insert("phase".into(), json!(p));
                }
                o.insert("pcr".into(), json!(11));
                o.insert("hash".into(), json!(crate::ukify::hex(&measure_phase(b, base.clone(), p))));
                Value::Object(o)
            })
            .collect();
        out.insert(b.name().into(), Value::Array(arr));
    }
    Value::Object(out)
}

/// systemd-measure's text output for `calculate`: (stderr comments, stdout lines).
pub fn calculate_text(v: &Value, banks: &[Bank], phases: &[String]) -> (String, String) {
    let (mut err, mut out) = (String::new(), String::new());
    for (j, p) in phases.iter().enumerate() {
        err.push_str(&format!("# PCR[11] Phase <{}>\n", if p.is_empty() { ":" } else { p }));
        for b in banks {
            let h = v[b.name()][j]["hash"].as_str().unwrap_or("");
            out.push_str(&format!("11:{}={h}\n", b.name()));
        }
    }
    (err, out)
}

/// `systemd-measure sign` / `policy-digest` for one key group.
pub fn build_policy(
    sections: &[(&str, &[u8])],
    banks: &[Bank],
    phases: &[String],
    key: Option<&SigningKey>,
    public: Option<&PubKey>,
    policyref: Option<&str>,
) -> Result<BTreeMap<&'static str, Vec<Value>>, String> {
    let mut out: BTreeMap<&'static str, Vec<Value>> = BTreeMap::new();
    let refb = policy_ref_bytes(policyref);
    for &b in banks {
        let base = measure_sections(b, sections);
        for p in phases {
            let pol = policy_pcr_digest(b, &measure_phase(b, base.clone(), p));
            let mut tbs = pol.to_vec();
            tbs.extend_from_slice(&refb);
            let mut o = Map::new();
            o.insert("pcrs".into(), json!([11]));
            if let Some(pk) = public {
                o.insert("pkfp".into(), json!(pk.fingerprint()));
            }
            if let Some(r) = policyref.filter(|r| !r.is_empty()) {
                o.insert("ref".into(), json!(r));
            }
            o.insert("pol".into(), json!(crate::ukify::hex(&pol)));
            match key {
                Some(k) => {
                    o.insert("sig".into(), json!(crate::util::base64_encode(&k.sign(&tbs)?)));
                }
                None => {
                    o.insert("tbs".into(), json!(crate::ukify::hex(&tbs)));
                }
            }
            out.entry(b.name()).or_default().push(Value::Object(o));
        }
    }
    Ok(out)
}

/// ukify's combine_signatures: merge per bank, skip duplicates, Python json.dumps layout.
pub fn combine(groups: &[BTreeMap<&'static str, Vec<Value>>]) -> String {
    let mut combined: Vec<(&'static str, Vec<Value>)> = Vec::new();
    for g in groups {
        for (bank, sigs) in g {
            let idx = match combined.iter().position(|(b, _)| b == bank) {
                Some(i) => i,
                None => {
                    combined.push((bank, Vec::new()));
                    combined.len() - 1
                }
            };
            for s in sigs {
                if !combined[idx].1.contains(s) {
                    combined[idx].1.push(s.clone());
                }
            }
        }
    }
    let mut s = String::from("{");
    for (i, (bank, sigs)) in combined.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        s.push_str(&format!("\"{bank}\": ["));
        for (j, sig) in sigs.iter().enumerate() {
            if j > 0 {
                s.push_str(", ");
            }
            s.push_str(&py_dumps(sig));
        }
        s.push(']');
    }
    s.push('}');
    s
}

pub fn py_dumps_pub(v: &Value) -> String {
    py_dumps(v)
}

/// json.dumps of a flat object/array of strings and ints (insertion order, ", " / ": ").
fn py_dumps(v: &Value) -> String {
    match v {
        Value::Object(m) => format!("{{{}}}", m.iter().map(|(k, v)| format!("\"{k}\": {}", py_dumps(v))).collect::<Vec<_>>().join(", ")),
        Value::Array(a) => format!("[{}]", a.iter().map(py_dumps).collect::<Vec<_>>().join(", ")),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phases_and_banks() {
        assert_eq!(normalize_phases(&[]).len(), 4);
        assert_eq!(normalize_phases(&[":enter-initrd::".into(), "enter-initrd".into()]), vec!["enter-initrd"]);
        assert_eq!(normalize_banks(&["SHA256".into(), "sha1".into(), "sha256".into()]).unwrap(), vec![Bank::Sha1, Bank::Sha256]);
        assert!(normalize_banks(&["md5".into()]).is_err());
    }

    #[test]
    fn empty_sections_skipped() {
        let a = measure_sections(Bank::Sha256, &[(".linux", b"k"), (".cmdline", b"")]);
        let b = measure_sections(Bank::Sha256, &[(".linux", b"k")]);
        assert_eq!(a, b);
        // order is fixed by UNIFIED_SECTIONS, not by the caller
        let c = measure_sections(Bank::Sha256, &[(".osrel", b"o"), (".linux", b"k")]);
        let d = measure_sections(Bank::Sha256, &[(".linux", b"k"), (".osrel", b"o")]);
        assert_eq!(c, d);
    }
}
