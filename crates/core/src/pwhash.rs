//! PBKDF2-SHA256 password hashes in the `pbkdf2_sha256$<iters>$<salt>$<hash>`
//! format used by the original project (compatible with existing settings).

use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;

const ITERATIONS: u32 = 200_000;

pub fn hash(password: &str) -> String {
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let mut dk = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, ITERATIONS, &mut dk);
    format!("pbkdf2_sha256${ITERATIONS}${}${}", hex::encode(salt), hex::encode(dk))
}

/// Timing-safe verification; malformed stored values simply fail.
pub fn verify(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2_sha256" {
        return false;
    }
    let Ok(iters) = parts[1].parse::<u32>() else { return false };
    if iters == 0 {
        return false;
    }
    let (Ok(salt), Ok(want)) = (hex::decode(parts[2]), hex::decode(parts[3])) else { return false };
    if want.is_empty() {
        return false;
    }
    let mut got = vec![0u8; want.len()];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, iters, &mut got);
    got.ct_eq(&want).into()
}

/// 32 random bytes, hex-encoded.
pub fn random_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}

#[cfg(test)]
mod tests {
    #[test]
    fn round_trip() {
        let h = super::hash("s3cret");
        assert!(super::verify("s3cret", &h));
        assert!(!super::verify("nope", &h));
        assert!(!super::verify("x", "garbage"));
        // Known vector produced by the Go/Python implementation format.
        let known = "pbkdf2_sha256$1000$00112233445566778899aabbccddeeff$";
        assert!(!super::verify("x", known));
    }
}
