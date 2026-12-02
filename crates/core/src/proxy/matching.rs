//! Host/URL pattern matching shared by the filters (fnmatch semantics).

use std::collections::HashMap;
use std::sync::LazyLock;

use parking_lot::Mutex;
use regex::Regex;

/// Translate an fnmatch pattern (`*`, `?`, `[...]`) into an anchored regex.
pub fn fnmatch_translate(pattern: &str) -> String {
    let p: Vec<char> = pattern.chars().collect();
    let (mut i, n) = (0, p.len());
    let mut out = String::from("(?s)^");
    while i < n {
        let c = p[i];
        i += 1;
        match c {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            '[' => {
                let mut j = i;
                if j < n && (p[j] == '!' || p[j] == ']') {
                    j += 1;
                }
                while j < n && p[j] != ']' {
                    j += 1;
                }
                if j >= n {
                    out.push_str(r"\[");
                    continue;
                }
                let mut class: String = p[i..j].iter().collect::<String>().replace('\\', r"\\");
                i = j + 1;
                if let Some(rest) = class.strip_prefix('!') {
                    class = format!("^{rest}");
                } else if class.starts_with('^') {
                    class = format!(r"\{class}");
                }
                out.push('[');
                out.push_str(&class);
                out.push(']');
            }
            c => out.push_str(&regex::escape(&c.to_string())),
        }
    }
    out.push('$');
    out
}

static CACHE: LazyLock<Mutex<HashMap<String, Option<Regex>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn fnmatch(name: &str, pattern: &str) -> bool {
    let mut c = CACHE.lock();
    if c.len() > 4096 {
        c.clear();
    }
    c.entry(pattern.to_string())
        .or_insert_with(|| Regex::new(&fnmatch_translate(pattern)).ok())
        .as_ref()
        .is_some_and(|re| re.is_match(name))
}

/// `*.example.com` matches the apex and every subdomain; anything else is fnmatch.
pub fn host_matches(host: &str, pattern: &str) -> bool {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return false;
    }
    if let Some(base) = pattern.strip_prefix("*.") {
        return host == base || host.ends_with(&format!(".{base}"));
    }
    fnmatch(host, pattern)
}

/// Patterns containing `/` match the URL (with or without scheme, glob or
/// prefix); others match the host.
pub fn url_matches(host: &str, url: &str, pattern: &str) -> bool {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return false;
    }
    if pattern.contains('/') {
        if fnmatch(url, pattern) || url.starts_with(pattern) {
            return true;
        }
        for prefix in ["https://", "http://"] {
            if let Some(rest) = url.strip_prefix(prefix) {
                return fnmatch(rest, pattern) || rest.starts_with(pattern);
            }
        }
        return false;
    }
    host_matches(host, pattern)
}

pub fn url_in_list(host: &str, url: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| url_matches(host, url, p))
}

/// Suffix-domain membership (`*.` prefixes ignored).
pub fn domain_in_list(host: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| {
        let s = p.trim().trim_start_matches("*.");
        !s.is_empty() && (host == s || host.ends_with(&format!(".{s}")))
    })
}

/// Scope check used by every addon with exclude/include_only lists.
/// `include_only`, when set, decides alone; otherwise `exclude` opts out.
pub fn in_scope(host: &str, exclude: &[String], include_only: &[String]) -> bool {
    if !include_only.is_empty() {
        return domain_in_list(host, include_only);
    }
    !domain_in_list(host, exclude)
}

/// Like [`in_scope`] but the lists may hold URL patterns.
pub fn in_url_scope(host: &str, url: &str, exclude: &[String], include_only: &[String]) -> bool {
    if !include_only.is_empty() {
        return url_in_list(host, url, include_only);
    }
    !url_in_list(host, url, exclude)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching() {
        assert!(host_matches("example.com", "*.example.com"));
        assert!(host_matches("a.example.com", "*.example.com"));
        assert!(!host_matches("badexample.com", "*.example.com"));
        assert!(host_matches("ads1.foo.com", "ads?.foo.com"));
        assert!(host_matches("x.com", "[xy].com"));
        assert!(!host_matches("z.com", "[!z].com"));
        assert!(url_matches("e.com", "https://e.com/path/x", "e.com/path"));
        assert!(url_matches("e.com", "https://e.com/a/b.png", "e.com/*.png"));
        assert!(!url_matches("e.com", "https://e.com/other", "e.com/path"));
        assert!(domain_in_list("a.b.com", &["*.b.com".into()]));
        assert!(!in_scope("a.com", &["a.com".into()], &[]));
        assert!(!in_scope("c.com", &[], &["b.com".into()]));
        assert!(in_scope("a.com", &["a.com".into()], &["a.com".into()]), "include_only decides alone");
        assert!(in_scope("x.b.com", &[], &["b.com".into()]));
    }
}
