//! `proxy_listen` entry parsing: `host:port`, `mode@host:port`, TLS tokens.

/// Base protocol modes recognised in `proxy_listen`.
pub const KNOWN_PROXY_MODES: &[&str] =
    &["regular", "transparent", "socks4", "socks5", "icap", "upstream", "reverse", "dns", "tun", "local"];

fn is_known_mode(m: &str) -> bool {
    KNOWN_PROXY_MODES.contains(&m) || m == "wireguard"
}

fn resolve_mode_token(token: &str) -> Option<(String, bool)> {
    match token {
        "https" => return Some(("regular".into(), true)),
        "tls" => return Some(("socks5".into(), true)),
        "icaps" => return Some(("icap".into(), true)),
        _ => {}
    }
    if let Some(rest) = token.strip_prefix("tls+") {
        return is_known_mode(rest).then(|| (rest.to_string(), true));
    }
    is_known_mode(token).then(|| (token.to_string(), false))
}

/// Split `host:port`, `[v6]:port` or legacy bare `v6:port`. Port 0 = unparseable.
pub fn split_host_port(entry: &str) -> (String, u16) {
    let entry = entry.trim();
    if entry.is_empty() {
        return (String::new(), 0);
    }
    if let Some(rest) = entry.strip_prefix('[') {
        let Some(end) = rest.find(']') else { return (entry.to_string(), 0) };
        let host = rest[..end].to_string();
        let port = rest[end + 1..].strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(0);
        return (host, port);
    }
    match entry.rfind(':') {
        None => (entry.to_string(), 0),
        Some(i) => (entry[..i].to_string(), entry[i + 1..].parse().unwrap_or(0)),
    }
}

/// A parsed `proxy_listen` entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ListenSpec {
    /// Base protocol: regular, socks4, socks5, transparent, icap, ...
    pub mode: String,
    /// Wrapped in TLS (`https@`, `tls@`, `icaps@`, `tls+<base>@`).
    pub tls: bool,
    pub host: String,
    pub port: u16,
}

impl ListenSpec {
    pub fn parse(entry: &str) -> ListenSpec {
        let entry = entry.trim();
        let mut spec = ListenSpec { mode: "regular".into(), tls: false, host: String::new(), port: 0 };
        if entry.is_empty() {
            return spec;
        }
        if let Some(at) = entry.find('@')
            && let Some((base, tls)) = resolve_mode_token(&entry[..at])
        {
            spec.mode = base;
            spec.tls = tls;
            let rest = &entry[at + 1..];
            if !rest.is_empty() {
                (spec.host, spec.port) = split_host_port(rest);
            }
            return spec;
        }
        if entry == "tun" || entry == "local" {
            spec.mode = entry.to_string();
            return spec;
        }
        (spec.host, spec.port) = split_host_port(entry);
        spec
    }

    /// Why `entry` cannot be bound as written, if it cannot.
    pub fn validate_entry(entry: &str) -> Result<ListenSpec, String> {
        let spec = ListenSpec::parse(entry);
        if spec.mode == "tun" || spec.mode == "local" {
            return Ok(spec);
        }
        // Port 0 is how parsing reports "no port"; an explicit ":0" (any
        // free port) is fine.
        if spec.port == 0 && !entry.trim().ends_with(":0") {
            return Err(format!("{entry:?}: expected [mode@]host:port with a port from 0 to 65535"));
        }
        let host_ok = spec.host.is_empty()
            || spec.host.parse::<std::net::IpAddr>().is_ok()
            || spec.host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
        if !host_ok {
            return Err(format!("{entry:?}: unknown listener mode or invalid host {:?}", spec.host));
        }
        Ok(spec)
    }

    /// `host:port` suitable for binding (IPv6 bracketed, empty host = all).
    pub fn bind_addr(&self) -> String {
        let host = if self.host.is_empty() { "0.0.0.0" } else { &self.host };
        if host.contains(':') { format!("[{host}]:{}", self.port) } else { format!("{host}:{}", self.port) }
    }

    /// Canonical string form, as it would appear in settings.json.
    pub fn to_entry(&self) -> String {
        let addr = self.bind_addr();
        match (self.mode.as_str(), self.tls) {
            ("regular", false) => format!("regular@{addr}"),
            ("regular", true) => format!("https@{addr}"),
            ("socks5", true) => format!("tls@{addr}"),
            ("icap", true) => format!("icaps@{addr}"),
            (m, true) => format!("tls+{m}@{addr}"),
            (m, false) => format!("{m}@{addr}"),
        }
    }
}

#[cfg(test)]
mod validate_tests {
    use super::*;

    #[test]
    fn entries() {
        assert!(ListenSpec::validate_entry("0.0.0.0:8080").is_ok());
        assert!(ListenSpec::validate_entry("socks5@127.0.0.1:1080").is_ok());
        assert!(ListenSpec::validate_entry("[::1]:3128").is_ok());
        assert!(ListenSpec::validate_entry("tun").is_ok());
        assert!(ListenSpec::validate_entry("127.0.0.1:0").is_ok());
        assert!(ListenSpec::validate_entry("nonsense").is_err());
        assert!(ListenSpec::validate_entry("bogus@1.2.3.4:80").is_err());
        assert!(ListenSpec::validate_entry("1.2.3.4:99999").is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_forms() {
        let s = ListenSpec::parse("0.0.0.0:8080");
        assert_eq!((s.mode.as_str(), s.tls, s.host.as_str(), s.port), ("regular", false, "0.0.0.0", 8080));
        let s = ListenSpec::parse("https@127.0.0.1:8443");
        assert_eq!((s.mode.as_str(), s.tls), ("regular", true));
        let s = ListenSpec::parse("tls@[::1]:1081");
        assert_eq!((s.mode.as_str(), s.tls, s.host.as_str(), s.port), ("socks5", true, "::1", 1081));
        let s = ListenSpec::parse("tls+socks4@h:1");
        assert_eq!((s.mode.as_str(), s.tls), ("socks4", true));
        let s = ListenSpec::parse("icaps@0.0.0.0:11344");
        assert_eq!((s.mode.as_str(), s.tls), ("icap", true));
        let s = ListenSpec::parse("::1:8080");
        assert_eq!((s.host.as_str(), s.port), ("::1", 8080));
        let s = ListenSpec::parse("wireguard@0.0.0.0:51820");
        assert_eq!(s.mode, "wireguard");
        let s = ListenSpec::parse("bogus@1.2.3.4:5");
        assert_eq!(s.mode, "regular");
        assert_eq!(ListenSpec::parse("tun").mode, "tun");
    }
}
