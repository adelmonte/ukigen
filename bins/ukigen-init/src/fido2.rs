//! systemd-fido2 LUKS tokens: CTAP2 hmac-secret over /dev/hidraw* (replaces booster's
//! libfido2 plugin).

use std::collections::HashSet;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ukigen_ctap::cbor::{self, Cbor};
use ukigen_ctap::{self as ctap, Shared};
use ukigen_luks::{b64decode, Token};
use zeroize::Zeroizing;

use crate::log::{debug, info};
use crate::tokens::TokenError;

/// One FIDO2 assertion at a time (the key can only serve one).
static FIDO2_LOCK: Mutex<()> = Mutex::new(());

struct Dev {
    f: std::fs::File,
    cid: u32,
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    let _ = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b));
    b
}

impl Dev {
    fn open(path: &str) -> Result<Dev, String> {
        let f = std::fs::OpenOptions::new().read(true).write(true).open(path).map_err(|e| format!("{path}: {e}"))?;
        let mut d = Dev { f, cid: ctap::CID_BROADCAST };
        let nonce: [u8; 8] = random();
        let r = d.transact(ctap::CMD_INIT, &nonce, &AtomicBool::new(false), &mut || {})?;
        if r.len() < 17 || r[..8] != nonce {
            return Err("bad CTAPHID_INIT response".into());
        }
        d.cid = u32::from_be_bytes(r[8..12].try_into().unwrap());
        Ok(d)
    }

    fn send(&mut self, cmd: u8, data: &[u8]) -> Result<(), String> {
        for f in ctap::frame(self.cid, cmd, data) {
            let mut out = [0u8; ctap::REPORT + 1]; // report id 0 + report
            out[1..].copy_from_slice(&f);
            self.f.write_all(&out).map_err(|e| format!("hidraw write: {e}"))?;
        }
        Ok(())
    }

    /// Send and wait for the matching response; `touch` is called once on a keepalive
    /// that says user presence is needed.
    fn transact(&mut self, cmd: u8, data: &[u8], cancel: &AtomicBool, touch: &mut dyn FnMut()) -> Result<Vec<u8>, String> {
        self.send(cmd, data)?;
        let mut asm = ctap::Reassembler::default();
        let deadline = Instant::now() + Duration::from_secs(35);
        let mut touched = false;
        loop {
            if cancel.load(Ordering::Relaxed) {
                let _ = self.send(ctap::CMD_CANCEL, &[]);
                return Err("cancelled".into());
            }
            if Instant::now() > deadline {
                return Err("FIDO2 device timed out".into());
            }
            let mut pfd = libc::pollfd { fd: self.f.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one valid pollfd.
            if unsafe { libc::poll(&mut pfd, 1, 200) } <= 0 {
                continue;
            }
            let mut buf = [0u8; ctap::REPORT];
            let n = self.f.read(&mut buf).map_err(|e| format!("hidraw read: {e}"))?;
            let Some((cid, rcmd, payload)) = asm.push(&buf[..n])? else { continue };
            if cid != self.cid && self.cid != ctap::CID_BROADCAST {
                continue;
            }
            match rcmd {
                ctap::CMD_KEEPALIVE => {
                    if payload.first() == Some(&2) && !touched {
                        touched = true;
                        touch();
                    }
                }
                ctap::CMD_ERROR => return Err(format!("CTAPHID error {:#x}", payload.first().copied().unwrap_or(0))),
                c if c == cmd => return Ok(payload),
                _ => {}
            }
        }
    }

    /// CTAP2 command; returns (status, decoded body).
    fn cbor(&mut self, cmd: u8, req: Option<&Cbor>, cancel: &AtomicBool, touch: &mut dyn FnMut()) -> Result<(u8, Cbor), String> {
        let mut msg = vec![cmd];
        if let Some(r) = req {
            msg.extend_from_slice(&cbor::encode(r));
        }
        let resp = self.transact(ctap::CMD_CBOR, &msg, cancel, touch)?;
        let status = *resp.first().ok_or("empty CTAP2 response")?;
        let body = if resp.len() > 1 { cbor::decode(&resp[1..])? } else { Cbor::Null };
        Ok((status, body))
    }
}

fn key_agreement(dev: &mut Dev, proto: u8, cancel: &AtomicBool) -> Result<(p256::NonZeroScalar, p256::PublicKey, Shared), String> {
    let req = Cbor::Map(vec![(Cbor::Int(1), Cbor::Int(proto as i64)), (Cbor::Int(2), Cbor::Int(2))]);
    let (st, r) = dev.cbor(ctap::CLIENT_PIN, Some(&req), cancel, &mut || {})?;
    if st != 0 {
        return Err(format!("getKeyAgreement failed: {st:#x}"));
    }
    let peer = ctap::parse_cose_key(r.get(1).ok_or("no key agreement in response")?)?;
    let secret = p256::NonZeroScalar::from_repr(random::<32>().into()).into_option().ok_or("bad random scalar")?;
    let ours = p256::PublicKey::from_secret_scalar(&secret);
    let shared = Shared::derive(proto, &secret, &peer)?;
    Ok((secret, ours, shared))
}

pub enum AssertError {
    WrongDevice,
    PinInvalid,
    Other(String),
}

struct Params<'a> {
    cred: &'a [u8],
    salt: &'a [u8],
    rp: &'a str,
    up: bool,
    uv: bool,
}

fn assert_hmac_secret(dev: &mut Dev, p: &Params, pin: Option<&[u8]>, cancel: &AtomicBool, touch: &mut dyn FnMut()) -> Result<Zeroizing<Vec<u8>>, AssertError> {
    let other = AssertError::Other;
    let (st, info) = dev.cbor(ctap::GET_INFO, None, cancel, &mut || {}).map_err(other)?;
    if st != 0 {
        return Err(AssertError::Other(format!("getInfo failed: {st:#x}")));
    }
    let protos: Vec<i64> = info.get(6).and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_int()).collect()).unwrap_or_else(|| vec![1]);
    let proto: u8 = if protos.contains(&2) { 2 } else { 1 };
    let (_secret, ours, shared) = key_agreement(dev, proto, cancel).map_err(other)?;
    let cdh: [u8; 32] = random();
    let mut req = vec![
        (Cbor::Int(1), Cbor::Text(p.rp.into())),
        (Cbor::Int(2), Cbor::Bytes(cdh.to_vec())),
        (Cbor::Int(3), Cbor::Array(vec![Cbor::Map(vec![(Cbor::Text("id".into()), Cbor::Bytes(p.cred.to_vec())), (Cbor::Text("type".into()), Cbor::Text("public-key".into()))])])),
    ];
    let salt_enc = shared.encrypt(p.salt, random());
    let mut ext = vec![
        (Cbor::Int(1), ctap::cose_key(&ours)),
        (Cbor::Int(3), Cbor::Bytes(shared.authenticate(&salt_enc))),
        (Cbor::Int(2), Cbor::Bytes(salt_enc)),
    ];
    if proto == 2 {
        ext.push((Cbor::Int(4), Cbor::Int(2)));
    }
    req.push((Cbor::Int(4), Cbor::Map(vec![(Cbor::Text("hmac-secret".into()), Cbor::Map(ext))])));
    let mut opts = vec![(Cbor::Text("up".into()), Cbor::Bool(p.up))];
    if let Some(pin) = pin {
        // pinUvAuthToken via the PIN (getPinToken; works on CTAP 2.0 and 2.1 devices)
        let ph = ctap::sha256(pin);
        let req_tok = Cbor::Map(vec![
            (Cbor::Int(1), Cbor::Int(proto as i64)),
            (Cbor::Int(2), Cbor::Int(5)),
            (Cbor::Int(3), ctap::cose_key(&ours)),
            (Cbor::Int(6), Cbor::Bytes(shared.encrypt(&ph[..16], random()))),
        ]);
        let (st, r) = dev.cbor(ctap::CLIENT_PIN, Some(&req_tok), cancel, &mut || {}).map_err(other)?;
        match st {
            0 => {}
            ctap::ERR_PIN_INVALID | ctap::ERR_PIN_AUTH_INVALID => return Err(AssertError::PinInvalid),
            ctap::ERR_PIN_BLOCKED => return Err(AssertError::Other("FIDO2 PIN blocked".into())),
            s => return Err(AssertError::Other(format!("getPinToken failed: {s:#x}"))),
        }
        let tok = shared.decrypt(r.get(2).and_then(|v| v.as_bytes()).ok_or(AssertError::Other("no PIN token".into()))?).map_err(other)?;
        req.push((Cbor::Int(6), Cbor::Bytes(ctap::authenticate_with(proto, &tok, &cdh))));
        req.push((Cbor::Int(7), Cbor::Int(proto as i64)));
    } else if p.uv {
        opts.push((Cbor::Text("uv".into()), Cbor::Bool(true)));
    }
    req.push((Cbor::Int(5), Cbor::Map(opts)));
    let (st, r) = dev.cbor(ctap::GET_ASSERTION, Some(&Cbor::Map(req)), cancel, touch).map_err(other)?;
    match st {
        0 => {}
        ctap::ERR_NO_CREDENTIALS => return Err(AssertError::WrongDevice),
        ctap::ERR_PIN_REQUIRED => return Err(AssertError::Other("FIDO2 device requires a PIN we did not supply".into())),
        ctap::ERR_USER_ACTION_TIMEOUT | ctap::ERR_OPERATION_DENIED => return Err(AssertError::Other("FIDO2 touch timed out".into())),
        s => return Err(AssertError::Other(format!("getAssertion failed: {s:#x}"))),
    }
    // authData: rpIdHash(32) flags(1) counter(4) [attested data] extensions(CBOR map)
    let ad = r.get(2).and_then(|v| v.as_bytes()).ok_or(AssertError::Other("no authData".into()))?;
    if ad.len() < 37 || ad[32] & 0x80 == 0 {
        return Err(AssertError::Other("authenticator returned no extensions".into()));
    }
    let ext = cbor::decode(&ad[37..]).map_err(other)?;
    let enc = ext.get_str("hmac-secret").and_then(|v| v.as_bytes()).ok_or(AssertError::Other("no hmac-secret output".into()))?;
    let out = shared.decrypt(enc).map_err(other)?;
    if out.len() < 32 {
        return Err(AssertError::Other("short hmac-secret output".into()));
    }
    Ok(Zeroizing::new(out[..32].to_vec()))
}

fn fido_hidraw_devices() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir("/sys/class/hidraw")
        .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    v.sort();
    v.retain(|n| std::fs::read(format!("/sys/class/hidraw/{n}/device/report_descriptor")).is_ok_and(|d| ctap::is_fido_descriptor(&d)));
    v
}

pub fn token_password(t: &Token, name: &str, cancel: &AtomicBool) -> Result<Zeroizing<Vec<u8>>, TokenError> {
    let p = &t.payload;
    let skip = |m: &str| TokenError::Skip(m.into());
    let cred = b64decode(p["fido2-credential"].as_str().unwrap_or("")).map_err(|e| TokenError::Fail(format!("invalid credential: {e}")))?;
    let salt = b64decode(p["fido2-salt"].as_str().unwrap_or("")).map_err(|e| TokenError::Fail(format!("invalid salt: {e}")))?;
    if salt.len() != 32 {
        return Err(TokenError::Fail("fido2-salt must be 32 bytes".into()));
    }
    let rp = p["fido2-rp"].as_str().filter(|s| !s.is_empty()).unwrap_or("io.systemd.cryptsetup");
    let params = Params {
        cred: &cred,
        salt: &salt,
        rp,
        up: p["fido2-up-required"].as_bool().unwrap_or(true),
        uv: p["fido2-uv-required"].as_bool().unwrap_or(false),
    };
    let pin_required = p["fido2-clientPin-required"].as_bool().unwrap_or(false);
    let mut tried: HashSet<String> = HashSet::new();
    let mut announced = false;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(skip("cancelled"));
        }
        let devs: Vec<String> = fido_hidraw_devices().into_iter().filter(|d| !tried.contains(d)).collect();
        if devs.is_empty() {
            if !announced {
                announced = true;
                crate::console::print_line(&format!("Insert the FIDO2 key for {name}"));
            }
            std::thread::sleep(Duration::from_millis(300));
            continue;
        }
        for d in devs {
            tried.insert(d.clone());
            let path = format!("/dev/{d}");
            let _g = FIDO2_LOCK.lock().unwrap();
            let mut dev = match Dev::open(&path) {
                Ok(dev) => dev,
                Err(e) => {
                    debug!("{path}: {e}");
                    continue;
                }
            };
            let mut prefix = "";
            for _attempt in 0..3 {
                let pin = if pin_required {
                    let _k = crate::luks::keyboard_lock();
                    match crate::console::ask_password_cancellable(&format!("{prefix}Enter FIDO2 PIN for {name} (empty to skip):"), cancel) {
                        Ok(Some(p)) if !p.is_empty() => Some(p),
                        Ok(_) => return Err(skip("FIDO2 skipped by user")),
                        Err(e) => return Err(TokenError::Fail(e.to_string())),
                    }
                } else {
                    None
                };
                let mut touch = || crate::console::print_line(&format!("Please touch the FIDO2 key for {name}"));
                match assert_hmac_secret(&mut dev, &params, pin.as_deref().map(|v| &v[..]), cancel, &mut touch) {
                    Ok(secret) => {
                        info!("{name}: FIDO2 key {path} answered");
                        return Ok(Zeroizing::new(crate::util::base64_encode(&secret).into_bytes()));
                    }
                    Err(AssertError::WrongDevice) => {
                        info!("{path} does not hold the credential for {name}");
                        break;
                    }
                    Err(AssertError::PinInvalid) => prefix = "FIDO2 PIN incorrect — ",
                    Err(AssertError::Other(m)) => return Err(TokenError::Fail(m)),
                }
            }
        }
    }
}
