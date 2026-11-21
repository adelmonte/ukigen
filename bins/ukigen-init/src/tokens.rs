//! LUKS2 token unlock orchestration (booster's luksOpen token logic).
//!
//! Default (concurrent) mode: every token that needs no PIN runs in its own thread; tokens
//! that need a PIN run one after another (they share the keyboard). After the token
//! timeout, or once every token has given up, the keyfile/keyboard path joins the race.
//! The first method that unlocks the volume wins and the others are cancelled.
//! `serialize_tokens: true`: tokens run strictly one after another, each bounded by its
//! per-type timeout (clevis 45s, tpm2 15s, fido2 30s unless configured).

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[cfg(feature = "tpm2")]
use serde_json::Value;
#[cfg(feature = "tpm2")]
use ukigen_luks::b64decode;
use ukigen_luks::{Device, Token, Volume};
use zeroize::Zeroizing;

use crate::log::{info, warning};
use crate::luks::try_slots;
use crate::mapping::LuksMapping;
use crate::state::st;
#[cfg(feature = "tpm2")]
use crate::tpm;

pub enum TokenError {
    /// Intentional fallback (user skipped, unsupported, wrong device...): log at info.
    Skip(String),
    #[cfg_attr(not(any(feature = "tpm2", feature = "fido2", feature = "clevis")), allow(dead_code))]
    Fail(String),
}

fn friendly(kind: &str) -> &str {
    match kind {
        "systemd-fido2" => "FIDO2",
        "systemd-tpm2" => "TPM2",
        k => k,
    }
}

pub fn needs_pin(t: &Token) -> bool {
    match t.kind.as_str() {
        "systemd-tpm2" => t.payload["tpm2-pin"].as_bool().unwrap_or(false),
        "systemd-fido2" => t.payload["fido2-clientPin-required"].as_bool().unwrap_or(false),
        _ => false,
    }
}

fn secs_or(cfg: u64, def: u64) -> Duration {
    Duration::from_secs(if cfg > 0 { cfg } else { def })
}

fn per_token_timeout(t: &Token) -> Option<Duration> {
    let c = &st().config;
    if !c.serializetokens || needs_pin(t) {
        return None;
    }
    match t.kind.as_str() {
        "clevis" => Some(secs_or(c.clevistimeout, 45)),
        "systemd-tpm2" => Some(secs_or(c.tpm2timeout, 15)),
        "systemd-fido2" => Some(secs_or(c.fido2timeout, 30)),
        _ => None,
    }
}

fn effective_token_timeout(m: &LuksMapping, serial: &[&Token]) -> Duration {
    if m.token_timeout_explicit {
        return m.token_timeout;
    }
    let c = &st().config;
    if c.tokentimeout > 0 {
        return Duration::from_secs(c.tokentimeout);
    }
    if c.serializetokens {
        let sum: Duration = serial.iter().filter_map(|t| per_token_timeout(t)).sum();
        if !sum.is_zero() {
            return sum;
        }
    }
    m.token_timeout
}

#[cfg(feature = "tpm2")]
fn b64(v: &Value) -> Result<Vec<u8>, String> {
    b64decode(v.as_str().unwrap_or("")).map_err(|e| e.to_string())
}

/// systemd-tpm2: unseal the secret; systemd uses base64(secret) as the LUKS passphrase.
#[cfg(feature = "tpm2")]
fn tpm2_password(t: &Token, name: &str, cancel: &AtomicBool) -> Result<Zeroizing<Vec<u8>>, TokenError> {
    let p = &t.payload;
    if !p["tpm2_pubkey"].is_null() || !p["tpm2_pcrlock"].is_null() {
        return Err(TokenError::Skip("signed PCR policies / pcrlock are not supported".into()));
    }
    let fail = TokenError::Fail;
    let blob = b64(&p["tpm2-blob"]).map_err(fail)?;
    let (private, public) = tpm::parse_blob(&blob).map_err(TokenError::Fail)?;
    let policy_hash = crate::util::hex_decode(p["tpm2-policy-hash"].as_str().unwrap_or("")).filter(|h| !h.is_empty()).ok_or(TokenError::Fail("empty policy hash".into()))?;
    let pcrs: Vec<u32> = p["tpm2-pcrs"].as_array().map(|a| a.iter().filter_map(|v| v.as_u64()).map(|v| v as u32).collect()).unwrap_or_default();
    let srk_handle = match p["tpm2_srk"].as_str() {
        Some(s) if !s.is_empty() => Some(tpm::srk_handle(&b64decode(s).map_err(|e| TokenError::Fail(format!("tpm2_srk: {e}")))?)),
        _ => None,
    };
    let sealed = tpm::SealedToken { private, public, pcrs, bank_sha1: p["tpm2-pcr-bank"].as_str() == Some("sha1"), policy_hash, srk_handle };
    let pin = p["tpm2-pin"].as_bool().unwrap_or(false);
    let salt = match p["tpm2_salt"].as_str() {
        Some(s) => b64decode(s).map_err(|e| TokenError::Fail(format!("tpm2_salt: {e}")))?,
        None => vec![],
    };
    let a2 = (
        p["tpm2_argon2id_memcost"].as_u64().unwrap_or(0),
        p["tpm2_argon2id_iterations"].as_u64().unwrap_or(0) as u32,
        p["tpm2_argon2id_lanes"].as_u64().unwrap_or(0) as u32,
    );
    let argon2id = a2 != (0, 0, 0);
    if argon2id && (a2.0 == 0 || a2.1 == 0 || a2.2 == 0 || salt.is_empty()) {
        return Err(TokenError::Fail("incomplete Argon2id PIN parameters in tpm2 token".into()));
    }
    let attempts = if pin { 3 } else { 1 };
    let mut prefix = "";
    for attempt in 0..attempts {
        let auth = if pin {
            let _k = crate::luks::keyboard_lock();
            let pin = match crate::console::ask_password_cancellable(&format!("{prefix}Enter TPM2 PIN for {name}:"), cancel) {
                Ok(Some(p)) if !p.is_empty() => p,
                Ok(_) => return Err(TokenError::Skip("TPM2 skipped by user".into())),
                Err(e) => return Err(TokenError::Fail(e.to_string())),
            };
            if argon2id {
                Some(tpm::argon2id_pin(&pin, &salt, a2.0, a2.1, a2.2).map_err(TokenError::Fail)?)
            } else {
                Some((tpm::pin_auth(&pin, &salt), Zeroizing::new(Vec::new())))
            }
        } else {
            None
        };
        match tpm::unseal(&sealed, auth.as_ref().map(|(a, _)| &a[..])) {
            Ok(secret) => {
                let secret = match &auth {
                    Some((_, key1)) if argon2id => tpm::argon2id_volume_key(key1, &secret),
                    _ => secret,
                };
                return Ok(Zeroizing::new(crate::util::base64_encode(&secret).into_bytes()));
            }
            Err(e) if pin && attempt + 1 < attempts => {
                info!("TPM2 unseal for {name}: {e}");
                prefix = "TPM2 PIN incorrect — ";
            }
            Err(e) => return Err(TokenError::Fail(e)),
        }
    }
    Err(TokenError::Fail("TPM2 PIN incorrect".into()))
}

#[cfg(not(all(feature = "tpm2", feature = "fido2", feature = "clevis")))]
fn not_built(feature: &str) -> Result<Zeroizing<Vec<u8>>, TokenError> {
    Err(TokenError::Skip(format!("this ukigen-init was built without the `{feature}` feature; use the passphrase")))
}

#[allow(unused_variables)]
fn token_password(t: &Token, name: &str, cancel: &AtomicBool, version: u16) -> Result<Zeroizing<Vec<u8>>, TokenError> {
    match t.kind.as_str() {
        #[cfg(feature = "tpm2")]
        "systemd-tpm2" => tpm2_password(t, name, cancel),
        #[cfg(feature = "fido2")]
        "systemd-fido2" => crate::fido2::token_password(t, name, cancel),
        #[cfg(feature = "clevis")]
        "clevis" => crate::clevis::token_password(t, version, cancel),
        #[cfg(not(feature = "tpm2"))]
        "systemd-tpm2" => not_built("tpm2"),
        #[cfg(not(feature = "fido2"))]
        "systemd-fido2" => not_built("fido2"),
        #[cfg(not(feature = "clevis"))]
        "clevis" => not_built("clevis"),
        k => Err(TokenError::Skip(format!("token #{} has unknown type: {k}", t.id))),
    }
}

// ---- passphrases arriving from elsewhere (SSH) ----

type Reply = mpsc::Sender<(String, bool)>;
type Offer = (Zeroizing<Vec<u8>>, Reply);

static PENDING: std::sync::Mutex<Vec<(u64, String, mpsc::Sender<Offer>)>> = std::sync::Mutex::new(Vec::new());
static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[cfg_attr(not(feature = "ssh"), allow(dead_code))]
/// Names of devices currently waiting for a passphrase.
pub fn pending_names() -> Vec<String> {
    let mut v: Vec<String> = PENDING.lock().unwrap().iter().map(|(_, n, _)| n.clone()).collect();
    v.sort();
    v
}

#[cfg_attr(not(feature = "ssh"), allow(dead_code))]
/// Offer a passphrase to every waiting device; returns the names it unlocked.
pub fn submit_passphrase(pass: &[u8]) -> Vec<String> {
    let targets: Vec<mpsc::Sender<Offer>> = PENDING.lock().unwrap().iter().map(|(_, _, t)| t.clone()).collect();
    let (rtx, rrx) = mpsc::channel();
    let mut asked = 0;
    for t in targets {
        if t.send((Zeroizing::new(pass.to_vec()), rtx.clone())).is_ok() {
            asked += 1;
        }
    }
    drop(rtx);
    let mut unlocked = Vec::new();
    for _ in 0..asked {
        // generous: an Argon2 keyslot can take seconds per try
        match rrx.recv_timeout(Duration::from_secs(120)) {
            Ok((name, true)) => unlocked.push(name),
            Ok(_) => {}
            Err(_) => break,
        }
    }
    unlocked
}

/// Worker: try passphrases offered from outside (SSH) until cancelled.
#[cfg_attr(not(feature = "ssh"), allow(dead_code))]
fn remote_worker(d: &Device, slots: &[i32], name: &str, cancel: &AtomicBool) -> Option<Volume> {
    let (tx, rx) = mpsc::channel::<Offer>();
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    PENDING.lock().unwrap().push((id, name.to_string(), tx));
    let result = loop {
        if cancel.load(Ordering::Relaxed) {
            break None;
        }
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok((pass, reply)) => {
                let v = try_slots(d, slots, &pass);
                if v.is_some() {
                    // leave the waiting list before answering, so the SSH prompt doesn't
                    // ask for this device again
                    PENDING.lock().unwrap().retain(|(i, _, _)| *i != id);
                }
                let _ = reply.send((name.to_string(), v.is_some()));
                if v.is_some() {
                    crate::luks::cache_passphrase(pass);
                    break v;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => break None,
        }
    };
    PENDING.lock().unwrap().retain(|(i, _, _)| *i != id);
    result
}

/// Try one token; Some(volume) if it unlocked the device.
fn run_token(d: &Device, t: &Token, name: &str, cancel: &AtomicBool) -> Option<Volume> {
    match token_password(t, name, cancel, d.version) {
        Ok(pw) => {
            info!("recovered password from {} token #{}", t.kind, t.id);
            let v = try_slots(d, &t.slots, &pw);
            if v.is_some() {
                info!("{name} unlocked via {}", friendly(&t.kind));
            }
            v
        }
        Err(_) if cancel.load(Ordering::Relaxed) => None,
        Err(TokenError::Skip(m)) => {
            info!("{} token #{}: {m}", t.kind, t.id);
            None
        }
        Err(TokenError::Fail(m)) => {
            warning!("recovering {} token #{} failed: {m}", t.kind, t.id);
            None
        }
    }
}

/// Unlock with tokens + `fallback` (keyfile / keyboard on the remaining slots).
pub fn unlock<F>(d: &Device, slots: &[i32], m: &LuksMapping, fallback: F) -> Option<Volume>
where
    F: Fn(&Device, &[i32], &AtomicBool) -> Option<Volume> + Sync,
{
    let tokens: Vec<Token> = d.tokens().into_iter().filter(|t| t.kind != "systemd-recovery").collect();
    let serialize = st().config.serializetokens;
    let token_slots: HashSet<i32> = tokens.iter().flat_map(|t| t.slots.iter().copied()).collect();
    // passphrase slots: the ones no token owns (unless that leaves none: recovery keys)
    let mut pw_slots: Vec<i32> = slots.iter().copied().filter(|s| !token_slots.contains(s)).collect();
    if pw_slots.is_empty() {
        pw_slots = slots.to_vec();
    }
    let (parallel, serial): (Vec<&Token>, Vec<&Token>) = tokens.iter().partition(|t| !serialize && !needs_pin(t));
    let cancel = AtomicBool::new(false);
    let (tx, rx) = mpsc::channel::<Option<Volume>>();
    std::thread::scope(|sc| {
        let mut workers = 0usize;
        for t in &parallel {
            let (tx, cancel) = (tx.clone(), &cancel);
            workers += 1;
            sc.spawn(move || {
                let _ = tx.send(run_token(d, t, &m.name, cancel));
            });
        }
        if !serial.is_empty() {
            let (tx, cancel, serial) = (tx.clone(), &cancel, &serial);
            let delay = if st().config.pindelay > 0 && !serialize && !parallel.is_empty() { Duration::from_secs(st().config.pindelay) } else { Duration::ZERO };
            workers += 1;
            sc.spawn(move || {
                let mut delayed = false;
                for t in serial.iter() {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    if !delay.is_zero() && !delayed && needs_pin(t) {
                        delayed = true;
                        let until = Instant::now() + delay;
                        while Instant::now() < until && !cancel.load(Ordering::Relaxed) {
                            std::thread::sleep(Duration::from_millis(50));
                        }
                    }
                    let r = match per_token_timeout(t) {
                        None => run_token(d, t, &m.name, cancel),
                        Some(limit) => {
                            // bound this token; a slow one keeps running until cancelled
                            let (itx, irx) = mpsc::channel();
                            let t = *t;
                            std::thread::scope(|isc| {
                                isc.spawn(move || {
                                    let _ = itx.send(run_token(d, t, &m.name, cancel));
                                });
                                match irx.recv_timeout(limit) {
                                    Ok(v) => v,
                                    Err(_) => {
                                        info!("{} token #{} timed out, moving on", t.kind, t.id);
                                        None
                                    }
                                }
                            })
                        }
                    };
                    if r.is_some() {
                        let _ = tx.send(r);
                        return;
                    }
                }
                let _ = tx.send(None);
            });
        }
        let mut done = 0usize;
        let mut result = None;
        // phase 1: tokens only, until the token timeout or all tokens gave up
        if workers > 0 {
            let deadline = {
                let t = effective_token_timeout(m, &serial);
                (!t.is_zero()).then(|| Instant::now() + t)
            };
            while done < workers {
                let r = match deadline {
                    Some(dl) => match rx.recv_timeout(dl.saturating_duration_since(Instant::now())) {
                        Ok(r) => r,
                        Err(_) => break,
                    },
                    None => rx.recv().ok().flatten(),
                };
                done += 1;
                if r.is_some() {
                    result = r;
                    break;
                }
            }
        }
        // phase 2: keyfile / keyboard (and SSH, when enabled) join the race
        if result.is_none() {
            #[cfg(feature = "ssh")]
            if crate::ssh::enabled() {
                let (tx, cancel, pw_slots) = (tx.clone(), &cancel, &pw_slots);
                workers += 1;
                sc.spawn(move || {
                    let _ = tx.send(remote_worker(d, pw_slots, &m.name, cancel));
                });
            }
            let (tx, cancel, pw_slots, fallback) = (tx.clone(), &cancel, &pw_slots, &fallback);
            workers += 1;
            sc.spawn(move || {
                let _ = tx.send(fallback(d, pw_slots, cancel));
            });
            while done < workers {
                match rx.recv() {
                    Ok(Some(v)) => {
                        result = Some(v);
                        break;
                    }
                    Ok(None) => done += 1,
                    Err(_) => break,
                }
            }
        }
        cancel.store(true, Ordering::Relaxed);
        drop(tx);
        result
    })
}
