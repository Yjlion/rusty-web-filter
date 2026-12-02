//! MAC address normalisation shared by policy matching and neighbor scans.

/// Canonicalise to `aa:bb:cc:dd:ee:ff`. Accepts `:`/`-` separated, Cisco
/// dotted and bare-hex forms; returns `None` unless exactly 12 hex digits.
pub fn normalize(s: &str) -> Option<String> {
    let mut hex = String::with_capacity(12);
    for c in s.chars() {
        match c {
            ':' | '-' | '.' => continue,
            '0'..='9' | 'a'..='f' => hex.push(c),
            'A'..='F' => hex.push(c.to_ascii_lowercase()),
            _ => return None,
        }
    }
    if hex.len() != 12 {
        return None;
    }
    let parts: Vec<&str> = (0..12).step_by(2).map(|i| &hex[i..i + 2]).collect();
    Some(parts.join(":"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn forms() {
        for s in ["AA-BB-CC-DD-EE-FF", "aabb.ccdd.eeff", "aabbccddeeff", "aa:bb:cc:dd:ee:ff"] {
            assert_eq!(super::normalize(s).as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        }
        assert_eq!(super::normalize("zz:bb:cc:dd:ee:ff"), None);
        assert_eq!(super::normalize("aa:bb"), None);
    }
}
