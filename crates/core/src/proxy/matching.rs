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

/// Canonical host form for matching: trimmed, lowercase, no brackets and no
/// trailing root dot (`Example.COM.` and `example.com` are the same site).
pub fn normalize_host(host: &str) -> String {
    host.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase()
}

/// The URL as a string with its host in [`normalize_host`] form.
pub fn canonical_url(url: &url::Url) -> String {
    let Some(h) = url.host_str() else { return url.to_string() };
    let norm = normalize_host(h);
    if norm == h {
        return url.to_string();
    }
    let mut u = url.clone();
    if u.set_host(Some(&norm)).is_err() {
        return url.to_string();
    }
    u.to_string()
}

/// Patterns: like [`normalize_host`] but brackets are glob classes.
fn normalize_pattern(p: &str) -> String {
    p.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn has_glob(p: &str) -> bool {
    p.contains(['*', '?', '['])
}

/// Host patterns: `*.example.com` and a bare `example.com` both match the
/// apex and every subdomain; patterns with other wildcards are fnmatch.
/// Matching ignores case and a trailing root dot on either side.
pub fn host_matches(host: &str, pattern: &str) -> bool {
    let pattern = normalize_pattern(pattern);
    if pattern.is_empty() {
        return false;
    }
    let host = normalize_host(host);
    let base = pattern.strip_prefix("*.").unwrap_or(&pattern);
    if !has_glob(base) {
        return host == base
            || (host.len() > base.len() && host.ends_with(base) && host[..host.len() - base.len()].ends_with('.'));
    }
    fnmatch(&host, &pattern)
}

/// Lowercase the host part (up to the first `/`) of a URL pattern.
fn lower_url_pattern(pattern: &str) -> String {
    let (scheme, rest) = match pattern.find("://") {
        Some(i) => (pattern[..i + 3].to_ascii_lowercase(), &pattern[i + 3..]),
        None => (String::new(), pattern),
    };
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    format!("{scheme}{}{path}", normalize_pattern(host))
}

/// Patterns containing `/` match the URL (with or without scheme, glob or
/// prefix); others match the host.
pub fn url_matches(host: &str, url: &str, pattern: &str) -> bool {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return false;
    }
    if pattern.contains('/') {
        let pattern = lower_url_pattern(pattern);
        let pattern = pattern.as_str();
        if fnmatch(url, pattern) || url.starts_with(pattern) {
            return true;
        }
        for prefix in ["https://", "http://"] {
            if let Some(rest) = url.strip_prefix(prefix) {
                if fnmatch(rest, pattern) || rest.starts_with(pattern) {
                    return true;
                }
                // A pattern without a port also covers the site on another
                // port ("example.com/x" matches "example.com:8080/x").
                let pattern_host = pattern.split('/').next().unwrap_or("");
                if pattern_host.contains(':') {
                    return false;
                }
                return without_port(rest).is_some_and(|bare| fnmatch(&bare, pattern) || bare.starts_with(pattern));
            }
        }
        return false;
    }
    host_matches(host, pattern)
}

/// `host:port/path` -> `host/path` (None when there is no port).
fn without_port(rest: &str) -> Option<String> {
    let (auth, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let colon = auth.rfind(':')?;
    if auth.ends_with(']') || !auth[colon + 1..].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(format!("{}{path}", &auth[..colon]))
}

pub fn url_in_list(host: &str, url: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| url_matches(host, url, p))
}

/// Suffix-domain membership (`*.` prefixes ignored).
pub fn domain_in_list(host: &str, patterns: &[String]) -> bool {
    let host = normalize_host(host);
    patterns.iter().any(|p| {
        let s = normalize_pattern(p);
        let s = s.trim_start_matches("*.");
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
    fn path_patterns_ignore_a_non_default_port() {
        let u = "http://127.0.0.1:18090/text/bayes";
        assert!(url_matches("127.0.0.1", u, "127.0.0.1/text/bayes"));
        assert!(url_matches("127.0.0.1", u, "127.0.0.1:18090/text/*"));
        assert!(!url_matches("127.0.0.1", u, "127.0.0.1:9999/text/bayes"));
        assert!(url_matches("example.com", "https://example.com:8443/a/b", "example.com/a/"));
        assert!(!url_matches("example.com", "https://example.com:8443/a/b", "example.com/c/"));
        assert!(!url_matches("[::1]", "http://[::1]/a", "::1/b"));
    }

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

    #[test]
    fn bare_domains_dots_and_case() {
        // A bare domain covers its subdomains (docs: "subdomains included").
        assert!(host_matches("www.example.com", "example.com"));
        assert!(host_matches("example.com", "example.com"));
        assert!(!host_matches("notexample.com", "example.com"));
        // Trailing root dot on the host or the pattern.
        assert!(host_matches("example.com.", "*.example.com"));
        assert!(host_matches("www.example.com.", "example.com"));
        assert!(host_matches("example.com", "example.com."));
        // Case.
        assert!(host_matches("example.com", "Example.COM"));
        assert!(host_matches("WWW.Example.com", "*.EXAMPLE.com"));
        assert!(url_matches("e.com", "https://e.com/Path/x", "E.com/Path"));
        assert!(!url_matches("e.com", "https://e.com/path/x", "e.com/Path"), "paths stay case-sensitive");
        let u = url::Url::parse("https://Example.COM./a?b").unwrap();
        assert_eq!(canonical_url(&u), "https://example.com/a?b");
        assert_eq!(normalize_host("[::1]"), "::1");
    }
}
