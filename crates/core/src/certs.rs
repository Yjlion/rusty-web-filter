//! The runtime CA and on-the-fly leaf certificates.
//!
//! Compatible with CA material written by the Go original (`certs/ca.crt` +
//! `certs/ca.key`, SEC1 or PKCS#8 P-256). New CAs are written as PKCS#8.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration as StdDuration;

use anyhow::{Context, Result, anyhow, bail};
use parking_lot::RwLock;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType, SerialNumber,
};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::{Duration, OffsetDateTime};

use crate::config::atomic_write;

const CA_CERT_FILE: &str = "ca.crt";
const CA_KEY_FILE: &str = "ca.key";
const LEAF_VALIDITY: Duration = Duration::hours(72);
const CLOCK_SKEW: Duration = Duration::minutes(5);

/// Wrap a SEC1 `ECPrivateKey` (P-256) in a PKCS#8 envelope.
fn sec1_to_pkcs8(sec1: &[u8]) -> Vec<u8> {
    fn der_len(n: usize) -> Vec<u8> {
        if n < 0x80 {
            vec![n as u8]
        } else if n < 0x100 {
            vec![0x81, n as u8]
        } else {
            vec![0x82, (n >> 8) as u8, n as u8]
        }
    }
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        v.extend(der_len(body.len()));
        v.extend_from_slice(body);
        v
    }
    let algid = tlv(
        0x30,
        &[
            &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01][..],
            &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07][..],
        ]
        .concat(),
    );
    let body = [&[0x02, 0x01, 0x00][..], &algid, &tlv(0x04, sec1)].concat();
    tlv(0x30, &body)
}

/// Parse a PEM private key (PKCS#8 or SEC1) into a PKCS#8 DER blob.
fn key_pem_to_pkcs8(pem: &[u8]) -> Result<Vec<u8>> {
    let key = rustls_pemfile::private_key(&mut &pem[..])
        .context("read private key PEM")?
        .ok_or_else(|| anyhow!("no PEM key block found"))?;
    Ok(match key {
        PrivateKeyDer::Pkcs8(k) => k.secret_pkcs8_der().to_vec(),
        PrivateKeyDer::Sec1(k) => sec1_to_pkcs8(k.secret_sec1_der()),
        PrivateKeyDer::Pkcs1(_) => bail!("RSA CA keys are not supported; use an EC P-256 key"),
        _ => bail!("unsupported private key type"),
    })
}

fn pkcs8_pem(der: &[u8]) -> String {
    pem_encode("PRIVATE KEY", der)
}

fn pem_encode(tag: &str, der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {tag}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {tag}-----\n"));
    out
}

fn write_file(path: &Path, data: &[u8], private: bool) -> Result<()> {
    atomic_write(path, data).with_context(|| format!("write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if private { 0o600 } else { 0o644 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

fn random_serial() -> SerialNumber {
    let mut b = [0u8; 16];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut b);
    b[0] &= 0x7f; // keep it positive
    SerialNumber::from_slice(&b)
}

/// The root CA used to mint every interception and endpoint certificate.
pub struct Ca {
    pub dir: PathBuf,
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ca").field("dir", &self.dir).finish()
    }
}

impl Ca {
    /// Load `ca.crt`/`ca.key` from `dir`, or generate (and persist) a new CA if
    /// they are missing, mismatched or expired.
    pub fn load_or_create(dir: impl AsRef<Path>) -> Result<Ca> {
        let dir = dir.as_ref();
        if let (Ok(c), Ok(k)) = (std::fs::read(dir.join(CA_CERT_FILE)), std::fs::read(dir.join(CA_KEY_FILE))) {
            match Ca::parse(dir, &c, &k) {
                Ok(ca) => return Ok(ca),
                Err(e) => tracing::warn!("certs: existing CA unusable ({e:#}); generating a new one"),
            }
        }
        Ca::generate(dir)
    }

    fn generate(dir: &Path) -> Result<Ca> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "WebFilter Proxy Root CA");
        dn.push(DnType::OrganizationName, "WebFilter Proxy");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - CLOCK_SKEW;
        params.not_after = now + Duration::days(3650);
        params.serial_number = Some(random_serial());
        let cert = params.self_signed(&key)?;
        let cert_pem = cert.pem();
        let key_pem = pkcs8_pem(&key.serialize_der());
        std::fs::create_dir_all(dir).with_context(|| format!("create cert dir {}", dir.display()))?;
        write_file(&dir.join(CA_CERT_FILE), cert_pem.as_bytes(), false)?;
        write_file(&dir.join(CA_KEY_FILE), key_pem.as_bytes(), true)?;
        tracing::info!("certs: generated a new CA in {}", dir.display());
        Ca::parse(dir, cert_pem.as_bytes(), key_pem.as_bytes())
    }

    fn parse(dir: &Path, cert_pem: &[u8], key_pem: &[u8]) -> Result<Ca> {
        let cert_der = rustls_pemfile::certs(&mut &cert_pem[..])
            .next()
            .ok_or_else(|| anyhow!("no PEM certificate block found"))?
            .context("parse CA certificate PEM")?;
        let (_, x509) = x509_parser::parse_x509_certificate(&cert_der).map_err(|e| anyhow!("parse CA certificate: {e}"))?;
        if !x509.validity().is_valid() {
            bail!("CA certificate expired or not yet valid");
        }
        let pkcs8 = key_pem_to_pkcs8(key_pem)?;
        let key = KeyPair::from_pkcs8_der_and_sign_algo(&PrivatePkcs8KeyDer::from(pkcs8.clone()), &rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| anyhow!("parse CA key: {e}"))?;
        if x509.public_key().subject_public_key.data.as_ref() != key.public_key_raw() {
            bail!("CA key does not match CA certificate");
        }
        let issuer = Issuer::from_ca_cert_der(&cert_der, key).map_err(|e| anyhow!("load CA issuer: {e}"))?;
        Ok(Ca {
            dir: dir.to_path_buf(),
            cert_pem: String::from_utf8_lossy(cert_pem).into_owned(),
            key_pem: String::from_utf8_lossy(key_pem).into_owned(),
            cert_der: cert_der.into_owned(),
            issuer,
        })
    }

    /// Certificate followed by key, for backup/export.
    pub fn bundle_pem(&self) -> String {
        let mut s = self.cert_pem.clone();
        if !s.ends_with('\n') {
            s.push('\n');
        }
        s.push_str(&self.key_pem);
        s
    }

    /// Validate an exported bundle (one CA cert + its EC key), persist it into
    /// `dir`, and return the loaded CA.
    pub fn import_bundle(dir: impl AsRef<Path>, bundle: &[u8]) -> Result<Ca> {
        let dir = dir.as_ref();
        let mut certs = vec![];
        let mut keys = vec![];
        for item in rustls_pemfile::read_all(&mut &bundle[..]) {
            match item.context("parse bundle PEM")? {
                rustls_pemfile::Item::X509Certificate(c) => certs.push(c),
                rustls_pemfile::Item::Pkcs8Key(k) => keys.push(k.secret_pkcs8_der().to_vec()),
                rustls_pemfile::Item::Sec1Key(k) => keys.push(sec1_to_pkcs8(k.secret_sec1_der())),
                rustls_pemfile::Item::Pkcs1Key(_) => bail!("RSA CA keys are not supported; use an EC P-256 key"),
                _ => {}
            }
        }
        match (certs.len(), keys.len()) {
            (0, _) => bail!("bundle is missing a CERTIFICATE block"),
            (_, 0) => bail!("bundle is missing a PRIVATE KEY block"),
            (1, 1) => {}
            (n, _) if n > 1 => bail!("bundle contains more than one certificate"),
            _ => bail!("bundle contains more than one private key"),
        }
        let (_, x509) = x509_parser::parse_x509_certificate(&certs[0]).map_err(|e| anyhow!("parse certificate: {e}"))?;
        if !x509.is_ca() {
            bail!("certificate is not a CA certificate");
        }
        let cert_pem = pem_encode("CERTIFICATE", &certs[0]);
        let key_pem = pkcs8_pem(&keys[0]);
        // Validate before touching the files on disk.
        Ca::parse(dir, cert_pem.as_bytes(), key_pem.as_bytes())?;
        write_file(&dir.join(CA_CERT_FILE), cert_pem.as_bytes(), false)?;
        write_file(&dir.join(CA_KEY_FILE), key_pem.as_bytes(), true)?;
        Ca::parse(dir, cert_pem.as_bytes(), key_pem.as_bytes())
    }
}

/// Mints and caches leaf certificates for intercepted hosts, all sharing one
/// leaf key (generated per process) so issuance is a single signature.
pub struct LeafIssuer {
    ca: RwLock<Arc<Ca>>,
    /// Bumped by `set_ca`; part of the cache key so a leaf signed by the old
    /// CA while the swap happens is never served afterwards.
    ca_generation: AtomicU64,
    leaf_key: KeyPair,
    signing_key: Arc<dyn rustls::sign::SigningKey>,
    /// Concurrent handshakes for a new host sign one leaf, not one each.
    cache: moka::sync::Cache<(u64, String), Arc<CertifiedKey>>,
    /// Server configs shared by every SNI connection with the same ALPN
    /// list, so their session cache and ticket keys enable resumption.
    configs: parking_lot::Mutex<HashMap<Vec<Vec<u8>>, Arc<rustls::ServerConfig>>>,
}

const LEAF_CACHE_CAPACITY: u64 = 10_000;

impl LeafIssuer {
    pub fn new(ca: Arc<Ca>) -> Result<LeafIssuer> {
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&der).map_err(|e| anyhow!("leaf key: {e}"))?;
        // Re-issue an hour before expiry so a cached leaf never serves stale.
        let ttl = StdDuration::from_secs((LEAF_VALIDITY - Duration::hours(1)).whole_seconds() as u64);
        let cache = moka::sync::Cache::builder().max_capacity(LEAF_CACHE_CAPACITY).time_to_live(ttl).build();
        Ok(LeafIssuer {
            ca: RwLock::new(ca),
            ca_generation: AtomicU64::new(0),
            leaf_key,
            signing_key,
            cache,
            configs: parking_lot::Mutex::new(HashMap::new()),
        })
    }

    pub fn ca(&self) -> Arc<Ca> {
        self.ca.read().clone()
    }

    /// Swap in a different CA (after an import); drops every cached leaf.
    pub fn set_ca(&self, ca: Arc<Ca>) {
        let mut cur = self.ca.write();
        *cur = ca;
        self.ca_generation.fetch_add(1, Ordering::AcqRel);
        drop(cur);
        self.clear();
    }

    pub fn clear(&self) {
        self.cache.invalidate_all();
        // Fresh configs: sessions resumed under the old CA are dropped too.
        self.configs.lock().clear();
    }

    /// The shared server config for connections that send SNI, offering
    /// `alpn` (the leaf is picked per handshake from the SNI).
    pub fn shared_server_config(self: &Arc<Self>, alpn: &[&[u8]]) -> Arc<rustls::ServerConfig> {
        let key: Vec<Vec<u8>> = alpn.iter().map(|p| p.to_vec()).collect();
        self.configs
            .lock()
            .entry(key)
            .or_insert_with(|| {
                let mut cfg = server_tls_config(self.clone(), "", alpn);
                cfg.session_storage = rustls::server::ServerSessionMemoryCache::new(4096);
                match rustls::crypto::ring::Ticketer::new() {
                    Ok(t) => cfg.ticketer = t,
                    Err(e) => tracing::warn!("certs: no TLS session tickets: {e}"),
                }
                Arc::new(cfg)
            })
            .clone()
    }

    /// A (cached) leaf for `host` - a DNS name or IP literal.
    pub fn certificate_for(&self, host: &str) -> Result<Arc<CertifiedKey>> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let generation = self.ca_generation.load(Ordering::Acquire);
        self.cache.try_get_with((generation, host.clone()), || self.issue(&host).map(Arc::new)).map_err(|e| anyhow!("{e:#}"))
    }

    fn issue(&self, host: &str) -> Result<CertifiedKey> {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host);
        params.distinguished_name = dn;
        params.subject_alt_names = vec![match host.parse::<IpAddr>() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => SanType::DnsName(host.try_into().map_err(|e| anyhow!("invalid hostname {host:?}: {e}"))?),
        }];
        // ECDSA leaf: signatures only (KeyEncipherment is for RSA key transport).
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - CLOCK_SKEW;
        params.not_after = now + LEAF_VALIDITY;
        params.serial_number = Some(random_serial());
        params.use_authority_key_identifier_extension = true;
        let ca = self.ca();
        let cert = params.signed_by(&self.leaf_key, &ca.issuer).with_context(|| format!("issue leaf for {host}"))?;
        Ok(CertifiedKey::new(vec![cert.der().clone(), ca.cert_der.clone()], self.signing_key.clone()))
    }
}

/// Picks a leaf by SNI, falling back to a fixed name (the address the
/// connection landed on, for IP-literal clients that send no SNI).
#[derive(Debug)]
pub struct LeafResolver {
    pub issuer: Arc<LeafIssuer>,
    pub fallback: String,
}

impl std::fmt::Debug for LeafIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LeafIssuer")
    }
}

impl rustls::server::ResolvesServerCert for LeafResolver {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name().map(str::to_string).unwrap_or_else(|| self.fallback.clone());
        if name.is_empty() {
            return None;
        }
        match self.issuer.certificate_for(&name) {
            Ok(ck) => Some(ck),
            Err(e) => {
                tracing::warn!("certs: {e:#}");
                None
            }
        }
    }
}

/// The process-wide crypto provider (ring), installed once.
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static P: std::sync::OnceLock<Arc<rustls::crypto::CryptoProvider>> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        let p = Arc::new(rustls::crypto::ring::default_provider());
        let _ = rustls::crypto::CryptoProvider::install_default((*p).clone());
        p
    })
    .clone()
}

/// A server config presenting CA-minted leaves (SNI, else `fallback`).
pub fn server_tls_config(issuer: Arc<LeafIssuer>, fallback: &str, alpn: &[&[u8]]) -> rustls::ServerConfig {
    let mut cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(LeafResolver { issuer, fallback: fallback.to_string() }));
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    cfg
}

/// Load a user-supplied certificate chain + key (any key type rustls supports).
pub fn load_key_pair_files(cert_file: &str, key_file: &str) -> Result<Arc<CertifiedKey>> {
    let cert_pem = std::fs::read(cert_file).with_context(|| format!("read {cert_file}"))?;
    let key_pem = std::fs::read(key_file).with_context(|| format!("read {key_file}"))?;
    let chain: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut &cert_pem[..]).collect::<Result<_, _>>().context("parse certificate PEM")?;
    if chain.is_empty() {
        bail!("no certificate found in {cert_file}");
    }
    let key = rustls_pemfile::private_key(&mut &key_pem[..])
        .context("parse key PEM")?
        .ok_or_else(|| anyhow!("no private key found in {key_file}"))?;
    let signing = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|e| anyhow!("unsupported key: {e}"))?;
    let ck = CertifiedKey::new(chain, signing);
    ck.keys_match().map_err(|e| anyhow!("certificate and key do not match: {e}"))?;
    Ok(Arc::new(ck))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_reload_and_issue() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::load_or_create(dir.path()).unwrap();
        let again = Ca::load_or_create(dir.path()).unwrap();
        assert_eq!(ca.cert_der, again.cert_der, "existing CA must be reused");
        let issuer = LeafIssuer::new(Arc::new(ca)).unwrap();
        let leaf = issuer.certificate_for("Example.COM").unwrap();
        assert_eq!(leaf.cert.len(), 2);
        let (_, x) = x509_parser::parse_x509_certificate(&leaf.cert[0]).unwrap();
        let san = x.subject_alternative_name().unwrap().unwrap();
        assert!(format!("{:?}", san.value).contains("example.com"));
        assert!(Arc::ptr_eq(&leaf, &issuer.certificate_for("example.com").unwrap()));
        issuer.certificate_for("192.168.1.10").unwrap();
    }

    #[test]
    fn concurrent_handshakes_sign_one_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = Arc::new(LeafIssuer::new(Arc::new(Ca::load_or_create(dir.path()).unwrap())).unwrap());
        let leaves: Vec<_> = (0..8)
            .map(|_| {
                let i = issuer.clone();
                std::thread::spawn(move || i.certificate_for("burst.example").unwrap())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect();
        assert!(leaves.iter().all(|l| Arc::ptr_eq(l, &leaves[0])), "one leaf shared by all");
        // A CA swap never serves a leaf from the old CA.
        let other = tempfile::tempdir().unwrap();
        issuer.set_ca(Arc::new(Ca::load_or_create(other.path()).unwrap()));
        assert!(!Arc::ptr_eq(&leaves[0], &issuer.certificate_for("burst.example").unwrap()));
        let a = issuer.shared_server_config(&[b"h2"]);
        assert!(Arc::ptr_eq(&a, &issuer.shared_server_config(&[b"h2"])));
        assert!(!Arc::ptr_eq(&a, &issuer.shared_server_config(&[b"http/1.1"])));
        assert!(a.ticketer.enabled());
    }

    #[test]
    fn loads_go_generated_ca() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/testdata/go-ca");
        let dir = tempfile::tempdir().unwrap();
        for f in ["ca.crt", "ca.key"] {
            std::fs::copy(src.join(f), dir.path().join(f)).unwrap();
        }
        let ca = Ca::parse(dir.path(), &std::fs::read(src.join("ca.crt")).unwrap(), &std::fs::read(src.join("ca.key")).unwrap())
            .unwrap();
        let issuer = LeafIssuer::new(Arc::new(ca)).unwrap();
        issuer.certificate_for("a.test").unwrap();
        // Export/import round trip.
        let bundle = issuer.ca().bundle_pem();
        let dir2 = tempfile::tempdir().unwrap();
        let imported = Ca::import_bundle(dir2.path(), bundle.as_bytes()).unwrap();
        assert_eq!(imported.cert_der, issuer.ca().cert_der);
    }

    #[test]
    fn import_rejects_mismatch() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let ca1 = Ca::load_or_create(a.path()).unwrap();
        let ca2 = Ca::load_or_create(b.path()).unwrap();
        let bad = format!("{}{}", ca1.cert_pem, ca2.key_pem);
        let err = Ca::import_bundle(tempfile::tempdir().unwrap().path(), bad.as_bytes()).unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err:#}");
    }
}
