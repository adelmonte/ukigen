//! Go `path/filepath.Match` semantics (used for modules.alias patterns).

#[derive(Debug, PartialEq)]
pub struct BadPattern;

impl std::fmt::Display for BadPattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("syntax error in pattern")
    }
}

/// Returns true if `name` matches the shell pattern (Go semantics: `*` and `?` never match
/// '/', character classes may; matching is per Unicode scalar, not per byte).
pub fn matches(pattern: &str, name: &str) -> Result<bool, BadPattern> {
    if !pattern.contains(['*', '?', '[', '\\']) {
        return Ok(pattern == name);
    }
    // ASCII (every real modalias): bytes are scalars, no need to decode or allocate
    if pattern.is_ascii() && name.is_ascii() {
        return m(pattern.as_bytes(), name.as_bytes());
    }
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    m(&p, &n)
}

trait Sym: Copy + Ord {
    fn of(c: u8) -> Self;
}

impl Sym for u8 {
    fn of(c: u8) -> Self {
        c
    }
}

impl Sym for char {
    fn of(c: u8) -> Self {
        c as char
    }
}

fn m<T: Sym>(p: &[T], n: &[T]) -> Result<bool, BadPattern> {
    let (star_c, q, lb, bs, slash) = (T::of(b'*'), T::of(b'?'), T::of(b'['), T::of(b'\\'), T::of(b'/'));
    let (mut pi, mut ni) = (0, 0);
    // backtracking point for the last '*'
    let mut star: Option<(usize, usize)> = None;
    loop {
        if pi < p.len() {
            let c = p[pi];
            if c == star_c {
                star = Some((pi + 1, ni));
                pi += 1;
                continue;
            } else if c == q {
                if ni < n.len() && n[ni] != slash {
                    pi += 1;
                    ni += 1;
                    continue;
                }
            } else if c == lb {
                let c = n.get(ni).copied();
                let (ok, next) = class(p, pi, c.unwrap_or(T::of(0)))?;
                if c.is_some() && ok {
                    pi = next;
                    ni += 1;
                    continue;
                }
            } else if c == bs {
                let c = *p.get(pi + 1).ok_or(BadPattern)?;
                if ni < n.len() && n[ni] == c {
                    pi += 2;
                    ni += 1;
                    continue;
                }
            } else if ni < n.len() && n[ni] == c {
                pi += 1;
                ni += 1;
                continue;
            }
        } else if ni == n.len() {
            return Ok(true);
        }
        // mismatch: backtrack to the last star, which can't swallow '/'
        match star {
            Some((sp, sn)) if sn < n.len() && n[sn] != slash => {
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

fn validate<T: Sym>(p: &[T]) -> Result<(), BadPattern> {
    let mut i = 0;
    while i < p.len() {
        if p[i] == T::of(b'\\') {
            if i + 1 >= p.len() {
                return Err(BadPattern);
            }
            i += 2;
        } else if p[i] == T::of(b'[') {
            i = class(p, i, T::of(0))?.1;
        } else {
            i += 1;
        }
    }
    Ok(())
}

/// Parse a `[...]` class starting at p[i]; returns (matched, index after ']').
fn class<T: Sym>(p: &[T], mut i: usize, c: T) -> Result<(bool, usize), BadPattern> {
    i += 1;
    let negate = p.get(i) == Some(&T::of(b'^'));
    if negate {
        i += 1;
    }
    let mut matched = false;
    let mut n = 0;
    loop {
        let &ch = p.get(i).ok_or(BadPattern)?;
        if ch == T::of(b']') && n > 0 {
            i += 1;
            break;
        }
        let lo = esc(p, &mut i)?;
        let mut hi = lo;
        if p.get(i) == Some(&T::of(b'-')) {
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

fn esc<T: Sym>(p: &[T], i: &mut usize) -> Result<T, BadPattern> {
    let &ch = p.get(*i).ok_or(BadPattern)?;
    if ch == T::of(b'-') || ch == T::of(b']') {
        return Err(BadPattern);
    }
    *i += 1;
    if ch == T::of(b'\\') {
        let &e = p.get(*i).ok_or(BadPattern)?;
        *i += 1;
        return Ok(e);
    }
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
        // Go: classes may match '/', and matching is per rune
        assert!(matches("a[^x]b", "a/b").unwrap());
        assert!(matches("a?b", "a\u{e9}b").unwrap());
    }
}
