//! Management sessions and login throttling.
//!
//! Each login issues a fresh random token that is held in memory; logout
//! revokes it, and changing the password revokes every token issued under
//! the old one. Tokens do not survive a restart (users sign in again).

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

pub const SESSION_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
/// Failed logins from one address before it is locked out.
const FREE_ATTEMPTS: u32 = 5;
const MAX_LOCKOUT: Duration = Duration::from_secs(300);
const MAX_SESSIONS: usize = 1024;

struct Session {
    expires: Instant,
    /// The password hash in force when the session was issued.
    password_hash: String,
}

#[derive(Default)]
struct Failures {
    count: u32,
    locked_until: Option<Instant>,
}

#[derive(Default)]
pub struct Sessions {
    tokens: Mutex<HashMap<String, Session>>,
    failures: Mutex<HashMap<IpAddr, Failures>>,
}

impl Sessions {
    /// Issue a new session token.
    pub fn create(&self, password_hash: &str) -> String {
        let token = crate::pwhash::random_hex(32);
        let now = Instant::now();
        let mut t = self.tokens.lock();
        t.retain(|_, s| s.expires > now);
        if t.len() >= MAX_SESSIONS
            && let Some(oldest) = t.iter().min_by_key(|(_, s)| s.expires).map(|(k, _)| k.clone())
        {
            t.remove(&oldest);
        }
        t.insert(token.clone(), Session { expires: now + SESSION_TTL, password_hash: password_hash.to_string() });
        token
    }

    /// Whether `token` is a live session under the current password.
    pub fn valid(&self, token: &str, password_hash: &str) -> bool {
        let t = self.tokens.lock();
        t.get(token).is_some_and(|s| s.expires > Instant::now() && s.password_hash == password_hash)
    }

    pub fn revoke(&self, token: &str) {
        self.tokens.lock().remove(token);
    }

    pub fn revoke_all(&self) {
        self.tokens.lock().clear();
    }

    /// Time left on a lockout for `ip`, if any.
    pub fn locked_for(&self, ip: IpAddr) -> Option<Duration> {
        let f = self.failures.lock();
        f.get(&ip).and_then(|e| e.locked_until).and_then(|u| u.checked_duration_since(Instant::now()))
    }

    /// Record a failed login; past the free attempts each failure doubles
    /// the lockout (1 s, 2 s, 4 s ... capped at 5 minutes).
    pub fn record_failure(&self, ip: IpAddr) {
        let mut f = self.failures.lock();
        if f.len() > 10_000 {
            f.clear();
        }
        let e = f.entry(ip).or_default();
        e.count += 1;
        if e.count >= FREE_ATTEMPTS {
            let exp = (e.count - FREE_ATTEMPTS).min(16);
            let wait = Duration::from_secs(1u64 << exp).min(MAX_LOCKOUT);
            e.locked_until = Some(Instant::now() + wait);
        }
    }

    pub fn record_success(&self, ip: IpAddr) {
        self.failures.lock().remove(&ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_unique_and_revocable() {
        let s = Sessions::default();
        let (a, b) = (s.create("h1"), s.create("h1"));
        assert_ne!(a, b);
        assert!(s.valid(&a, "h1") && s.valid(&b, "h1"));
        s.revoke(&a);
        assert!(!s.valid(&a, "h1") && s.valid(&b, "h1"));
        assert!(!s.valid(&b, "h2"), "a password change invalidates old sessions");
        s.revoke_all();
        assert!(!s.valid(&b, "h1"));
    }

    #[test]
    fn throttling() {
        let s = Sessions::default();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        for _ in 0..FREE_ATTEMPTS - 1 {
            s.record_failure(ip);
        }
        assert!(s.locked_for(ip).is_none());
        s.record_failure(ip);
        assert!(s.locked_for(ip).is_some());
        s.record_success(ip);
        assert!(s.locked_for(ip).is_none());
    }
}
