//! Test-only software FIDO2 authenticator over /dev/uhid (CTAPHID + CTAP2.1 subset:
//! getInfo, clientPIN with protocols 1/2 and PIN "1234", getAssertion with hmac-secret).
//! `softfido enroll SALT_B64` prints the credential id and the expected secret (base64).
use std::io::{Read, Write};

use ukigen_ctap::cbor::{self, Cbor};
use ukigen_ctap::{self as ctap, Shared};

const CRED_ID: [u8; 16] = *b"ukigen-test-cred";
const PIN: &[u8] = b"1234";
const RP: &str = "io.systemd.cryptsetup";

fn cred_random() -> [u8; 32] {
    ctap::sha256(b"softfido credRandom")
}

fn b64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        o.push(T[(n >> 18) as usize & 63] as char);
        o.push(T[(n >> 12) as usize & 63] as char);
        o.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        o.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    o
}

fn unb64(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

struct Auth {
    ka_secret: p256::NonZeroScalar,
    pin_token: [u8; 32],
}

fn err(code: u8) -> Vec<u8> {
    vec![code]
}

fn ok(body: Cbor) -> Vec<u8> {
    let mut v = vec![0u8];
    v.extend_from_slice(&cbor::encode(&body));
    v
}

impl Auth {
    fn shared(&self, proto: i64, peer: &Cbor) -> Option<Shared> {
        let pk = ctap::parse_cose_key(peer).ok()?;
        Shared::derive(proto as u8, &self.ka_secret, &pk).ok()
    }

    fn handle(&mut self, msg: &[u8], keepalive: &mut dyn FnMut()) -> Vec<u8> {
        let Some((&cmd, rest)) = msg.split_first() else { return err(ctap::ERR_INVALID_PARAMETER) };
        let req = if rest.is_empty() { Cbor::Null } else { cbor::decode(rest).unwrap_or(Cbor::Null) };
        match cmd {
            ctap::GET_INFO => ok(Cbor::Map(vec![
                (Cbor::Int(1), Cbor::Array(vec![Cbor::Text("FIDO_2_0".into()), Cbor::Text("FIDO_2_1".into())])),
                (Cbor::Int(2), Cbor::Array(vec![Cbor::Text("hmac-secret".into())])),
                (Cbor::Int(3), Cbor::Bytes(vec![0x42; 16])),
                (Cbor::Int(4), Cbor::Map(vec![(Cbor::Text("clientPin".into()), Cbor::Bool(true)), (Cbor::Text("up".into()), Cbor::Bool(true))])),
                (Cbor::Int(6), Cbor::Array(vec![Cbor::Int(2), Cbor::Int(1)])),
            ])),
            ctap::CLIENT_PIN => {
                let proto = req.get(1).and_then(|v| v.as_int()).unwrap_or(1);
                match req.get(2).and_then(|v| v.as_int()) {
                    Some(1) => ok(Cbor::Map(vec![(Cbor::Int(3), Cbor::Int(8))])),
                    Some(2) => ok(Cbor::Map(vec![(Cbor::Int(1), ctap::cose_key(&p256::PublicKey::from_secret_scalar(&self.ka_secret)))])),
                    Some(5) | Some(9) => {
                        let Some(sh) = req.get(3).and_then(|k| self.shared(proto, k)) else { return err(ctap::ERR_INVALID_PARAMETER) };
                        let Some(enc) = req.get(6).and_then(|v| v.as_bytes()) else { return err(ctap::ERR_INVALID_PARAMETER) };
                        let ph = sh.decrypt(enc).map(|p| p.to_vec()).unwrap_or_default();
                        if ph.get(..16) != Some(&ctap::sha256(PIN)[..16]) {
                            return err(ctap::ERR_PIN_INVALID);
                        }
                        ok(Cbor::Map(vec![(Cbor::Int(2), Cbor::Bytes(sh.encrypt(&self.pin_token, [5; 16])))]))
                    }
                    _ => err(ctap::ERR_INVALID_PARAMETER),
                }
            }
            ctap::GET_ASSERTION => {
                let rp = match req.get(1) {
                    Some(Cbor::Text(t)) => t.clone(),
                    _ => return err(ctap::ERR_INVALID_PARAMETER),
                };
                let cdh = req.get(2).and_then(|v| v.as_bytes()).unwrap_or(&[]).to_vec();
                let has_cred = req.get(3).and_then(|v| v.as_array()).is_some_and(|a| a.iter().any(|c| c.get_str("id").and_then(|i| i.as_bytes()) == Some(&CRED_ID[..])));
                if rp != RP || !has_cred {
                    return err(ctap::ERR_NO_CREDENTIALS);
                }
                let mut flags = 0x80u8; // ED
                if let Some(param) = req.get(6).and_then(|v| v.as_bytes()) {
                    let proto = req.get(7).and_then(|v| v.as_int()).unwrap_or(1) as u8;
                    if param != ctap::authenticate_with(proto, &self.pin_token, &cdh).as_slice() {
                        return err(ctap::ERR_PIN_AUTH_INVALID);
                    }
                    flags |= 0x04; // UV
                }
                if req.get(5).and_then(|o| o.get_str("up")).and_then(|v| v.as_bool()).unwrap_or(true) {
                    // simulate waiting for a touch
                    for _ in 0..3 {
                        keepalive();
                        std::thread::sleep(std::time::Duration::from_millis(150));
                    }
                    flags |= 0x01;
                }
                let Some(hs) = req.get(4).and_then(|e| e.get_str("hmac-secret")) else { return err(ctap::ERR_INVALID_PARAMETER) };
                let proto = hs.get(4).and_then(|v| v.as_int()).unwrap_or(1);
                let Some(sh) = hs.get(1).and_then(|k| self.shared(proto, k)) else { return err(ctap::ERR_INVALID_PARAMETER) };
                let salt_enc = hs.get(2).and_then(|v| v.as_bytes()).unwrap_or(&[]).to_vec();
                if hs.get(3).and_then(|v| v.as_bytes()) != Some(sh.authenticate(&salt_enc).as_slice()) {
                    return err(ctap::ERR_INVALID_PARAMETER);
                }
                let salt = match sh.decrypt(&salt_enc) {
                    Ok(s) if s.len() == 32 => s,
                    _ => return err(ctap::ERR_INVALID_PARAMETER),
                };
                let out = ctap::hmac_sha256(&cred_random(), &salt);
                let ext = Cbor::Map(vec![(Cbor::Text("hmac-secret".into()), Cbor::Bytes(sh.encrypt(&out, [6; 16])))]);
                let mut ad = ctap::sha256(rp.as_bytes()).to_vec();
                ad.push(flags);
                ad.extend_from_slice(&1u32.to_be_bytes());
                ad.extend_from_slice(&cbor::encode(&ext));
                ok(Cbor::Map(vec![
                    (Cbor::Int(1), Cbor::Map(vec![(Cbor::Text("id".into()), Cbor::Bytes(CRED_ID.to_vec())), (Cbor::Text("type".into()), Cbor::Text("public-key".into()))])),
                    (Cbor::Int(2), Cbor::Bytes(ad)),
                    (Cbor::Int(3), Cbor::Bytes(vec![0x30; 70])),
                ]))
            }
            _ => err(0x01),
        }
    }
}

// uhid ABI (struct uhid_event is packed)
const UHID_EVENT_SIZE: usize = 4 + 4372;
const UHID_CREATE2: u32 = 11;
const UHID_INPUT2: u32 = 12;
const UHID_OUTPUT: u32 = 6;

const FIDO_RD: &[u8] = &[
    0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, // usage page FIDO, usage CTAPHID, collection
    0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02, // input 64 bytes
    0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91, 0x02, // output 64 bytes
    0xc0,
];

fn send_input(u: &mut std::fs::File, report: &[u8]) {
    let mut ev = vec![0u8; UHID_EVENT_SIZE];
    ev[..4].copy_from_slice(&UHID_INPUT2.to_ne_bytes());
    ev[4..6].copy_from_slice(&(report.len() as u16).to_ne_bytes());
    ev[6..6 + report.len()].copy_from_slice(report);
    let _ = u.write_all(&ev);
}

fn run() -> std::io::Result<()> {
    let mut u = std::fs::OpenOptions::new().read(true).write(true).open("/dev/uhid")?;
    let mut ev = vec![0u8; UHID_EVENT_SIZE];
    ev[..4].copy_from_slice(&UHID_CREATE2.to_ne_bytes());
    let name = b"ukigen softfido";
    ev[4..4 + name.len()].copy_from_slice(name);
    let o = 4 + 128 + 64 + 64;
    ev[o..o + 2].copy_from_slice(&(FIDO_RD.len() as u16).to_ne_bytes());
    ev[o + 2..o + 4].copy_from_slice(&3u16.to_ne_bytes()); // BUS_USB
    ev[o + 4..o + 8].copy_from_slice(&0x1209u32.to_ne_bytes());
    ev[o + 8..o + 12].copy_from_slice(&0xf1d0u32.to_ne_bytes());
    ev[o + 20..o + 20 + FIDO_RD.len()].copy_from_slice(FIDO_RD);
    u.write_all(&ev)?;
    let mut auth = Auth { ka_secret: p256::NonZeroScalar::from_repr([0x11; 32].into()).unwrap(), pin_token: [0x22; 32] };
    let mut asm = ctap::Reassembler::default();
    let mut next_cid = 0x0102_0304u32;
    loop {
        let mut buf = vec![0u8; UHID_EVENT_SIZE];
        let n = u.read(&mut buf)?;
        if n < 4 || u32::from_ne_bytes(buf[..4].try_into().unwrap()) != UHID_OUTPUT {
            continue;
        }
        let size = u16::from_ne_bytes([buf[4 + 4096], buf[4 + 4097]]) as usize;
        let mut report = &buf[4..4 + size.min(4096)];
        if report.len() == 65 {
            report = &report[1..]; // report id
        }
        let Ok(Some((cid, cmd, data))) = asm.push(report) else { continue };
        let reply: Vec<[u8; 64]> = match cmd {
            ctap::CMD_INIT => {
                let mut r = data[..8.min(data.len())].to_vec();
                r.extend_from_slice(&next_cid.to_be_bytes());
                r.extend_from_slice(&[2, 1, 0, 0, 0x04]); // version, caps: CBOR
                next_cid += 1;
                ctap::frame(cid, ctap::CMD_INIT, &r)
            }
            ctap::CMD_CBOR => {
                let mut keep: Vec<[u8; 64]> = Vec::new();
                let resp = {
                    let mut ka = || keep.extend(ctap::frame(cid, ctap::CMD_KEEPALIVE, &[2]));
                    auth.handle(&data, &mut ka)
                };
                for k in keep {
                    send_input(&mut u, &k);
                }
                ctap::frame(cid, ctap::CMD_CBOR, &resp)
            }
            ctap::CMD_CANCEL => continue,
            _ => ctap::frame(cid, ctap::CMD_ERROR, &[0x01]),
        };
        for r in reply {
            send_input(&mut u, &r);
        }
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.get(1).map(String::as_str) == Some("enroll") {
        let salt = unb64(&a[2]);
        println!("{} {}", b64(&CRED_ID), b64(&ctap::hmac_sha256(&cred_random(), &salt)));
        return;
    }
    if let Err(e) = run() {
        eprintln!("softfido: {e}");
    }
}
