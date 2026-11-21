//! Go `path/filepath.Match` semantics (used for modules.alias patterns).

#[derive(Debug, PartialEq)]
pub struct BadPattern;

impl std::fmt::Display for BadPattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("syntax error in pattern")
    }
}

/// Returns true if `name` matches the shell pattern.
pub fn matches(pattern: &str, name: &str) -> Result<bool, BadPattern> {
    let p = pattern.as_bytes();
    let n = name.as_bytes();
    // fast path: no metacharacters
    if !p.iter().any(|c| matches!(c, b'*' | b'?' | b'[' | b'\\')) {
        return Ok(p == n);
    }
    m(p, n)
}

fn m(p: &[u8], n: &[u8]) -> Result<bool, BadPattern> {
    let (mut pi, mut ni) = (0, 0);
    // backtracking point for the last '*'
    let mut star: Option<(usize, usize)> = None;
    loop {
        if pi < p.len() {
            match p[pi] {
                b'*' => {
                    star = Some((pi + 1, ni));
                    pi += 1;
                    continue;
                }
                b'?' if ni < n.len() && n[ni] != b'/' => {
                    pi += 1;
                    ni += 1;
                    continue;
                }
                b'[' if ni < n.len() => {
                    let (ok, next) = class(p, pi, n[ni])?;
                    if ok && n[ni] != b'/' {
                        pi = next;
                        ni += 1;
                        continue;
                    }
                }
                b'\\' => {
                    let c = *p.get(pi + 1).ok_or(BadPattern)?;
                    if ni < n.len() && n[ni] == c {
                        pi += 2;
                        ni += 1;
                        continue;
                    }
                }
                c if c != b'?' && c != b'[' && ni < n.len() && n[ni] == c => {
                    pi += 1;
                    ni += 1;
                    continue;
                }
                b'[' => {
                    // validate the class even when the name is exhausted
                    class(p, pi, 0)?;
                }
                _ => {}
            }
        } else if ni == n.len() {
            return Ok(true);
        }
        // mismatch: backtrack to the last star, which can't swallow '/'
        match star {
            Some((sp, sn)) if sn < n.len() && n[sn] != b'/' => {
                pi = sp;
                ni = sn + 1;
                star = Some((sp, sn + 1));
            }
            _ => {
                // Go validates the rest of the pattern before returning false
                validate(&p[pi.min(p.len())..])?;
                return Ok(false);
            }
        }
    }
}

fn validate(p: &[u8]) -> Result<(), BadPattern> {
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            b'\\' => {
                if i + 1 >= p.len() {
                    return Err(BadPattern);
                }
                i += 2;
            }
            b'[' => {
                i = class(p, i, 0)?.1;
            }
            _ => i += 1,
        }
    }
    Ok(())
}

/// Parse a `[...]` class starting at p[i]; returns (matched, index after ']').
fn class(p: &[u8], mut i: usize, c: u8) -> Result<(bool, usize), BadPattern> {
    i += 1;
    let negate = p.get(i) == Some(&b'^');
    if negate {
        i += 1;
    }
    let mut matched = false;
    let mut n = 0;
    loop {
        let &ch = p.get(i).ok_or(BadPattern)?;
        if ch == b']' && n > 0 {
            i += 1;
            break;
        }
        let lo = esc(p, &mut i)?;
        let mut hi = lo;
        if p.get(i) == Some(&b'-') {
            i += 1;
            hi = esc(p, &mut i)?;
        }
        if lo <= c && c <= hi {
            matched = true;
        }
        n += 1;
    }
    Ok((matched != negate, i))
}

fn esc(p: &[u8], i: &mut usize) -> Result<u8, BadPattern> {
    let &ch = p.get(*i).ok_or(BadPattern)?;
    if ch == b'-' || ch == b']' {
        return Err(BadPattern);
    }
    if ch == b'\\' {
        *i += 1;
        let &e = p.get(*i).ok_or(BadPattern)?;
        *i += 1;
        return Ok(e);
    }
    *i += 1;
    Ok(ch)
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn go_cases() {
        assert!(matches("abc", "abc").unwrap());
        assert!(matches("*", "abc").unwrap());
        assert!(matches("*c", "abc").unwrap());
        assert!(!matches("a*", "ab/c").unwrap());
        assert!(matches("a*/b", "abc/b").unwrap());
        assert!(matches("a*b*c*d*e*/f", "axbxcxdxe/f").unwrap());
        assert!(!matches("a*b*c*d*e*/f", "axbxcxdxexxx/fff").unwrap());
        assert!(matches("ab[c]", "abc").unwrap());
        assert!(matches("ab[b-d]", "abc").unwrap());
        assert!(!matches("ab[^c]", "abc").unwrap());
        assert!(matches("ab[^e-g]", "abc").unwrap());
        assert!(matches("a\\*b", "a*b").unwrap());
        assert!(!matches("a?b", "a/b").unwrap());
        assert!(
            matches(
                "pci:v00008086d*sv*sd*bc01sc06i01*",
                "pci:v00008086d00002822sv00001043sd00008534bc01sc06i01"
            )
            .unwrap()
        );
        assert!(matches("[", "a").is_err());
        assert!(matches("a[", "x").is_err());
        assert!(matches("*x", "xxx").unwrap());
    }
}
