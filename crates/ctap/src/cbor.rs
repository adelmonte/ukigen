//! Just enough CBOR (RFC 8949) for CTAP2: unsigned/negative ints, byte/text strings,
//! arrays, maps, booleans. Canonical encoding of what we emit (CTAP2 canonical form).

#[derive(Debug, Clone, PartialEq)]
pub enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
}

impl Cbor {
    pub fn get(&self, key: i64) -> Option<&Cbor> {
        self.map_get(&Cbor::Int(key))
    }
    pub fn get_str(&self, key: &str) -> Option<&Cbor> {
        self.map_get(&Cbor::Text(key.into()))
    }
    fn map_get(&self, k: &Cbor) -> Option<&Cbor> {
        match self {
            Cbor::Map(m) => m.iter().find(|(kk, _)| kk == k).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        if let Cbor::Bytes(b) = self { Some(b) } else { None }
    }
    pub fn as_int(&self) -> Option<i64> {
        if let Cbor::Int(i) = self { Some(*i) } else { None }
    }
    pub fn as_bool(&self) -> Option<bool> {
        if let Cbor::Bool(b) = self { Some(*b) } else { None }
    }
    pub fn as_array(&self) -> Option<&[Cbor]> {
        if let Cbor::Array(a) = self { Some(a) } else { None }
    }
}

fn head(out: &mut Vec<u8>, major: u8, v: u64) {
    let m = major << 5;
    match v {
        0..=23 => out.push(m | v as u8),
        24..=0xff => out.extend_from_slice(&[m | 24, v as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend_from_slice(&(v as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend_from_slice(&(v as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend_from_slice(&v.to_be_bytes());
        }
    }
}

pub fn encode(v: &Cbor) -> Vec<u8> {
    let mut o = Vec::new();
    enc(v, &mut o);
    o
}

fn enc(v: &Cbor, o: &mut Vec<u8>) {
    match v {
        Cbor::Int(i) if *i >= 0 => head(o, 0, *i as u64),
        Cbor::Int(i) => head(o, 1, (-1 - *i) as u64),
        Cbor::Bytes(b) => {
            head(o, 2, b.len() as u64);
            o.extend_from_slice(b);
        }
        Cbor::Text(t) => {
            head(o, 3, t.len() as u64);
            o.extend_from_slice(t.as_bytes());
        }
        Cbor::Array(a) => {
            head(o, 4, a.len() as u64);
            a.iter().for_each(|x| enc(x, o));
        }
        Cbor::Map(m) => {
            // canonical: keys sorted by encoded length, then bytewise
            let mut items: Vec<(Vec<u8>, &Cbor)> = m.iter().map(|(k, v)| (encode(k), v)).collect();
            items.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then(a.0.cmp(&b.0)));
            head(o, 5, items.len() as u64);
            for (k, v) in items {
                o.extend_from_slice(&k);
                enc(v, o);
            }
        }
        Cbor::Bool(b) => o.push(if *b { 0xf5 } else { 0xf4 }),
        Cbor::Null => o.push(0xf6),
    }
}

pub fn decode(b: &[u8]) -> Result<Cbor, String> {
    let mut pos = 0;
    let v = dec(b, &mut pos, 0)?;
    Ok(v)
}

fn take<'a>(b: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], String> {
    let s = b.get(*pos..pos.checked_add(n).ok_or("cbor: overflow")?).ok_or("cbor: truncated")?;
    *pos += n;
    Ok(s)
}

fn dec(b: &[u8], pos: &mut usize, depth: u32) -> Result<Cbor, String> {
    if depth > 16 {
        return Err("cbor: nested too deeply".into());
    }
    let ib = take(b, pos, 1)?[0];
    let (major, info) = (ib >> 5, ib & 0x1f);
    let arg = match info {
        0..=23 => info as u64,
        24 => take(b, pos, 1)?[0] as u64,
        25 => u16::from_be_bytes(take(b, pos, 2)?.try_into().unwrap()) as u64,
        26 => u32::from_be_bytes(take(b, pos, 4)?.try_into().unwrap()) as u64,
        27 => u64::from_be_bytes(take(b, pos, 8)?.try_into().unwrap()),
        _ => return Err(format!("cbor: unsupported additional info {info}")),
    };
    let len = |a: u64| -> Result<usize, String> { usize::try_from(a).ok().filter(|&n| n <= b.len()).ok_or_else(|| "cbor: length too large".to_string()) };
    Ok(match major {
        0 => Cbor::Int(i64::try_from(arg).map_err(|_| "cbor: int too large")?),
        1 => Cbor::Int(-1 - i64::try_from(arg).map_err(|_| "cbor: int too large")?),
        2 => Cbor::Bytes(take(b, pos, len(arg)?)?.to_vec()),
        3 => Cbor::Text(String::from_utf8(take(b, pos, len(arg)?)?.to_vec()).map_err(|_| "cbor: bad utf-8")?),
        4 => Cbor::Array((0..len(arg)?).map(|_| dec(b, pos, depth + 1)).collect::<Result<_, _>>()?),
        5 => Cbor::Map((0..len(arg)?).map(|_| Ok((dec(b, pos, depth + 1)?, dec(b, pos, depth + 1)?))).collect::<Result<_, String>>()?),
        7 => match info {
            20 => Cbor::Bool(false),
            21 => Cbor::Bool(true),
            22 | 23 => Cbor::Null,
            _ => return Err(format!("cbor: unsupported simple value {info}")),
        },
        _ => return Err(format!("cbor: unsupported major type {major}")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_canonical() {
        let v = Cbor::Map(vec![
            (Cbor::Text("up".into()), Cbor::Bool(true)),
            (Cbor::Int(1), Cbor::Text("rp".into())),
            (Cbor::Int(-25), Cbor::Bytes(vec![1, 2, 3])),
            (Cbor::Int(2), Cbor::Array(vec![Cbor::Int(500), Cbor::Int(-1)])),
        ]);
        let e = encode(&v);
        // canonical order: 1, 2, -25 (0x38 0x18), "up"
        assert_eq!(e[0], 0xa4);
        assert_eq!(e[1], 0x01);
        let d = decode(&e).unwrap();
        assert_eq!(d.get(1), Some(&Cbor::Text("rp".into())));
        assert_eq!(d.get(-25).and_then(|x| x.as_bytes()), Some(&[1u8, 2, 3][..]));
        assert_eq!(d.get_str("up").and_then(|x| x.as_bool()), Some(true));
        assert!(decode(&[0x5a, 0xff, 0xff, 0xff, 0xff]).is_err()); // huge byte string
        assert!(decode(&[0x82, 0x01]).is_err()); // truncated array
    }
}
