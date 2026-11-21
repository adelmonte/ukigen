//! Small helpers shared across the init.

use std::time::Duration;

/// Go's time.ParseDuration (subset sufficient for timeouts).
pub fn parse_go_duration(s: &str) -> Result<Duration, String> {
    let bad = || format!("time: invalid duration \"{s}\"");
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    let mut rest = s;
    let mut total = 0f64;
    if rest.is_empty() {
        return Err(bad());
    }
    while !rest.is_empty() {
        let n = rest.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(rest.len());
        if n == 0 {
            return Err(bad());
        }
        let num: f64 = rest[..n].parse().map_err(|_| bad())?;
        rest = &rest[n..];
        let u = rest.find(|c: char| c.is_ascii_digit() || c == '.').unwrap_or(rest.len());
        let mult = match &rest[..u] {
            "ns" => 1e-9,
            "us" | "µs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => return Err(bad()),
        };
        rest = &rest[u..];
        total += num * mult;
    }
    Duration::try_from_secs_f64(total).map_err(|_| bad())
}

/// booster's parseProperties: `(\w+)=(\S+)`
pub fn parse_properties(data: &str) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    for tok in data.split_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            let k = k.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or("");
            if !k.is_empty() && !v.is_empty() {
                out.insert(k.to_string(), v.to_string());
            }
        }
    }
    out
}

pub fn safe_path_component(s: &str) -> String {
    let o: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' })
        .collect();
    if o.is_empty() { "unnamed".into() } else { o }
}

/// Resolve `input` inside `root` without escaping it (symlinks resolved relative to root).
pub fn resolve_path_in_root(root: &str, input: &str) -> Result<String, String> {
    let mut parts: Vec<String> = Vec::new();
    let mut queue: Vec<String> = input.split('/').filter(|s| !s.is_empty()).map(String::from).rev().collect();
    let mut hops = 0;
    while let Some(p) = queue.pop() {
        match p.as_str() {
            "." => continue,
            ".." => {
                parts.pop();
                continue;
            }
            _ => {}
        }
        let candidate = format!("{root}/{}/{p}", parts.join("/"));
        match std::fs::read_link(&candidate) {
            Ok(t) => {
                hops += 1;
                if hops > 40 {
                    return Err(format!("too many symlinks resolving {input}"));
                }
                let t = t.to_string_lossy().into_owned();
                if t.starts_with('/') {
                    parts.clear();
                }
                queue.extend(t.split('/').filter(|s| !s.is_empty()).map(String::from).rev());
            }
            Err(_) => parts.push(p),
        }
    }
    Ok(format!("{root}/{}", parts.join("/")))
}

pub fn from_utf16le(b: &[u8]) -> String {
    let u: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
    String::from_utf16_lossy(&u)
}

pub fn fixed_str(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

#[cfg_attr(not(any(feature = "tpm2", feature = "fido2", feature = "clevis")), allow(dead_code))]
/// Standard base64 with padding (systemd encodes token secrets this way).
pub fn base64_encode(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        o.push(T[(n >> 18) as usize & 63] as char);
        o.push(T[(n >> 12) as usize & 63] as char);
        o.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        o.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    o
}

#[cfg(feature = "tpm2")]
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}
