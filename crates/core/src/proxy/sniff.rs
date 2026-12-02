//! Peek a hostname out of the first bytes of a connection: TLS SNI or the
//! HTTP Host header. Unparseable input yields None (never guess a name: it
//! would misroute policy).

/// SNI from a TLS ClientHello record (None if absent/incomplete).
pub fn tls_sni(b: &[u8]) -> Option<String> {
    if b.len() < 5 || b[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([b[3], b[4]]) as usize;
    let body = b.get(5..5 + rec_len.min(b.len() - 5))?;
    if body.first() != Some(&0x01) || body.len() < 4 {
        return None;
    }
    let mut p = 4 + 2 + 32; // handshake header, version, random
    let sid = *body.get(p)? as usize;
    p += 1 + sid;
    let cs = u16::from_be_bytes([*body.get(p)?, *body.get(p + 1)?]) as usize;
    p += 2 + cs;
    let cm = *body.get(p)? as usize;
    p += 1 + cm;
    let ext_len = u16::from_be_bytes([*body.get(p)?, *body.get(p + 1)?]) as usize;
    p += 2;
    let end = (p + ext_len).min(body.len());
    while p + 4 <= end {
        let typ = u16::from_be_bytes([body[p], body[p + 1]]);
        let len = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
        p += 4;
        if typ == 0 {
            let e = body.get(p..p + len)?;
            // server_name_list: len(2) type(1) name_len(2) name
            if e.len() < 5 || e[2] != 0 {
                return None;
            }
            let nl = u16::from_be_bytes([e[3], e[4]]) as usize;
            let name = std::str::from_utf8(e.get(5..5 + nl)?).ok()?;
            return valid_host(name);
        }
        p += len;
    }
    None
}

/// Host header of a plaintext HTTP request head (port stripped).
pub fn http_host(b: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(&b[..b.len().min(8192)]).ok().or_else(|| {
        let valid = std::str::from_utf8(b).err()?.valid_up_to();
        std::str::from_utf8(&b[..valid]).ok()
    })?;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("host")
        {
            let v = v.trim();
            let host = if v.starts_with('[') {
                v.split(']').next()?.trim_start_matches('[')
            } else {
                v.rsplit_once(':').map_or(v, |(h, _)| h)
            };
            return valid_host(host);
        }
    }
    None
}

fn valid_host(h: &str) -> Option<String> {
    let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
    (!h.is_empty() && h.len() <= 253 && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | ':')))
        .then_some(h)
}

/// Bytes needed before a complete ClientHello record is buffered.
pub fn tls_record_len(b: &[u8]) -> Option<usize> {
    (b.len() >= 5 && b[0] == 0x16).then(|| 5 + u16::from_be_bytes([b[3], b[4]]) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_header() {
        assert_eq!(http_host(b"GET / HTTP/1.1\r\nHost: Example.com:8080\r\n\r\n").as_deref(), Some("example.com"));
        assert_eq!(http_host(b"GET / HTTP/1.1\r\nhost: [::1]:80\r\n\r\n").as_deref(), Some("::1"));
        assert_eq!(http_host(b"GET / HTTP/1.1\r\nX: y\r\n\r\n"), None);
    }

    #[tokio::test]
    async fn sni_from_real_client_hello() {
        use tokio::io::AsyncReadExt;
        let (mut a, b) = tokio::io::duplex(65536);
        let cfg = crate::proxy::upstream::client_tls_config(&[b"h2"]);
        tokio::spawn(async move {
            let name = rustls_pki_types::ServerName::try_from("sni.example.org").unwrap();
            let _ = tokio_rustls::TlsConnector::from(cfg).connect(name, b).await;
        });
        let mut buf = vec![0u8; 4096];
        let n = a.read(&mut buf).await.unwrap();
        assert_eq!(tls_sni(&buf[..n]).as_deref(), Some("sni.example.org"));
        assert!(tls_record_len(&buf[..n]).unwrap() <= n);
    }
}
