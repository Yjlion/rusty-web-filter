//! SQLite request/block/policy-change logs (`logs/webfilter.db`), schema
//! compatible with the original project.
//!
//! One dedicated writer thread owns the only write connection and batches
//! inserts into transactions; pruning runs on a timer (not every N inserts,
//! so an idle proxy still prunes) and reclaims space incrementally.

mod read;

pub use read::*;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rusqlite::{Connection, params};
use serde::Serialize;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS requests (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  ts         INTEGER NOT NULL,
  method     TEXT,
  host       TEXT,
  path       TEXT,
  status     INTEGER,
  action     TEXT,
  component  TEXT,
  policy     TEXT,
  client_ip  TEXT,
  user_agent TEXT
);
CREATE INDEX IF NOT EXISTS idx_requests_ts ON requests(ts);
CREATE TABLE IF NOT EXISTS blocks (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  ts        INTEGER NOT NULL,
  domain    TEXT,
  url       TEXT,
  reason    TEXT,
  component TEXT,
  policy    TEXT,
  client_ip TEXT
);
CREATE INDEX IF NOT EXISTS idx_blocks_ts ON blocks(ts);
CREATE TABLE IF NOT EXISTS policy_changes (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  ts          INTEGER NOT NULL,
  action      TEXT,
  policy_name TEXT,
  old_name    TEXT,
  client_ip   TEXT
);
CREATE INDEX IF NOT EXISTS idx_policy_changes_ts ON policy_changes(ts);
"#;

pub const REQUEST_COLUMNS: &[&str] =
    &["ts", "method", "host", "path", "status", "action", "component", "policy", "client_ip", "user_agent"];
pub const BLOCK_COLUMNS: &[&str] = &["ts", "domain", "url", "reason", "component", "policy", "client_ip"];
pub const POLICY_CHANGE_COLUMNS: &[&str] = &["ts", "action", "policy_name", "old_name", "client_ip"];

/// The audit log outlives request logs: at least this many days.
const MIN_AUDIT_RETENTION_DAYS: i64 = 365;
const PRUNE_INTERVAL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Default, Serialize)]
pub struct RequestEntry {
    pub ts: i64,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: i64,
    /// "ok" | "blocked" | "modified"
    pub action: String,
    pub component: String,
    pub policy: String,
    pub client_ip: String,
    pub user_agent: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct BlockEntry {
    pub ts: i64,
    pub domain: String,
    pub url: String,
    pub reason: String,
    pub component: String,
    pub policy: String,
    pub client_ip: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PolicyChangeEntry {
    pub ts: i64,
    /// "created" | "updated" | "deleted"
    pub action: String,
    pub policy_name: String,
    pub old_name: String,
    pub client_ip: String,
}

enum Msg {
    Request(RequestEntry),
    Block(BlockEntry),
    PolicyChange(PolicyChangeEntry),
    Prune,
    Flush(mpsc::Sender<()>),
}

/// Handle to the log database. Cheap to clone; writes never block the caller.
#[derive(Clone)]
pub struct LogStore {
    tx: mpsc::SyncSender<Msg>,
    log_requests: Arc<AtomicBool>,
    log_blocks: Arc<AtomicBool>,
    retention_days: Arc<AtomicI64>,
    reader: Reader,
}

pub fn now_ts() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn open_write(path: &Path) -> Result<Connection> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).context("create logs dir")?;
    }
    let conn = Connection::open(path).with_context(|| format!("open {}", path.display()))?;
    // auto_vacuum only takes effect on a fresh database (before any table).
    conn.execute_batch("PRAGMA auto_vacuum=INCREMENTAL;")?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute_batch(SCHEMA).context("apply schema")?;
    Ok(conn)
}

impl LogStore {
    /// Open (creating if needed) the database and start the writer thread.
    pub fn open(path: impl AsRef<Path>, retention_days: i64, log_requests: bool, log_blocks: bool) -> Result<LogStore> {
        let path = path.as_ref().to_path_buf();
        let conn = open_write(&path)?;
        let (tx, rx) = mpsc::sync_channel::<Msg>(8192);
        let retention = Arc::new(AtomicI64::new(retention_days));
        let r2 = retention.clone();
        std::thread::Builder::new().name("logstore".into()).spawn(move || writer_loop(conn, rx, r2))?;
        let store = LogStore {
            tx,
            log_requests: Arc::new(AtomicBool::new(log_requests)),
            log_blocks: Arc::new(AtomicBool::new(log_blocks)),
            retention_days: retention,
            reader: Reader::new(path),
        };
        store.prune();
        Ok(store)
    }

    pub fn reader(&self) -> &Reader {
        &self.reader
    }

    pub fn db_path(&self) -> &PathBuf {
        &self.reader.path
    }

    /// Apply the hot logging settings.
    pub fn configure(&self, retention_days: i64, log_requests: bool, log_blocks: bool) {
        self.retention_days.store(retention_days, Ordering::Relaxed);
        self.log_requests.store(log_requests, Ordering::Relaxed);
        self.log_blocks.store(log_blocks, Ordering::Relaxed);
    }

    fn send(&self, m: Msg) {
        // A full queue drops the row rather than stalling proxy traffic.
        if let Err(mpsc::TrySendError::Full(_)) = self.tx.try_send(m) {
            tracing::warn!("logstore: write queue full, dropping a log row");
        }
    }

    pub fn log_request(&self, e: RequestEntry) {
        if self.log_requests.load(Ordering::Relaxed) {
            self.send(Msg::Request(e));
        }
    }

    pub fn log_block(&self, e: BlockEntry) {
        if self.log_blocks.load(Ordering::Relaxed) {
            self.send(Msg::Block(e));
        }
    }

    /// The policy audit log is always on.
    pub fn log_policy_change(&self, e: PolicyChangeEntry) {
        self.send(Msg::PolicyChange(e));
    }

    pub fn prune(&self) {
        self.send(Msg::Prune);
    }

    /// Block until everything queued so far is committed (tests, shutdown).
    pub fn flush(&self) {
        let (tx, rx) = mpsc::channel();
        if self.tx.send(Msg::Flush(tx)).is_ok() {
            let _ = rx.recv_timeout(Duration::from_secs(10));
        }
    }
}

fn writer_loop(mut conn: Connection, rx: mpsc::Receiver<Msg>, retention: Arc<AtomicI64>) {
    let mut last_prune = Instant::now();
    loop {
        let first = match rx.recv_timeout(PRUNE_INTERVAL) {
            Ok(m) => Some(m),
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        };
        let mut batch: Vec<Msg> = first.into_iter().collect();
        while batch.len() < 512 {
            match rx.try_recv() {
                Ok(m) => batch.push(m),
                Err(_) => break,
            }
        }
        let mut acks = vec![];
        let mut want_prune = last_prune.elapsed() >= PRUNE_INTERVAL;
        if let Err(e) = (|| -> rusqlite::Result<()> {
            let txn = conn.transaction()?;
            for m in batch {
                match m {
                    Msg::Request(e) => {
                        txn.prepare_cached(
                            "INSERT INTO requests (ts, method, host, path, status, action, component, policy, client_ip, user_agent) VALUES (?,?,?,?,?,?,?,?,?,?)",
                        )?
                        .execute(params![e.ts, e.method, e.host, e.path, e.status, e.action, e.component, e.policy, e.client_ip, e.user_agent])?;
                    }
                    Msg::Block(e) => {
                        txn.prepare_cached(
                            "INSERT INTO blocks (ts, domain, url, reason, component, policy, client_ip) VALUES (?,?,?,?,?,?,?)",
                        )?
                        .execute(params![
                            e.ts,
                            e.domain,
                            e.url,
                            e.reason,
                            e.component,
                            e.policy,
                            e.client_ip
                        ])?;
                    }
                    Msg::PolicyChange(e) => {
                        txn.prepare_cached(
                            "INSERT INTO policy_changes (ts, action, policy_name, old_name, client_ip) VALUES (?,?,?,?,?)",
                        )?
                        .execute(params![e.ts, e.action, e.policy_name, e.old_name, e.client_ip])?;
                    }
                    Msg::Prune => want_prune = true,
                    Msg::Flush(ack) => acks.push(ack),
                }
            }
            txn.commit()
        })() {
            tracing::warn!("logstore: write failed: {e}");
        }
        if want_prune {
            last_prune = Instant::now();
            if let Err(e) = prune(&conn, retention.load(Ordering::Relaxed)) {
                tracing::warn!("logstore: prune failed: {e}");
            }
        }
        for a in acks {
            let _ = a.send(());
        }
    }
}

fn prune(conn: &Connection, retention_days: i64) -> rusqlite::Result<()> {
    if retention_days <= 0 {
        return Ok(());
    }
    let now = now_ts();
    let cutoff = now - retention_days * 86400;
    conn.execute("DELETE FROM requests WHERE ts < ?", [cutoff])?;
    conn.execute("DELETE FROM blocks WHERE ts < ?", [cutoff])?;
    let audit_cutoff = now - retention_days.max(MIN_AUDIT_RETENTION_DAYS) * 86400;
    conn.execute("DELETE FROM policy_changes WHERE ts < ?", [audit_cutoff])?;
    conn.execute_batch("PRAGMA incremental_vacuum;")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_read_prune() {
        let dir = tempfile::tempdir().unwrap();
        let s = LogStore::open(dir.path().join("logs/webfilter.db"), 30, true, true).unwrap();
        s.flush(); // let the startup prune run first
        let now = now_ts();
        s.log_request(RequestEntry {
            ts: now,
            method: "GET".into(),
            host: "a.com".into(),
            action: "ok".into(),
            client_ip: "10.0.0.2".into(),
            ..Default::default()
        });
        s.log_request(RequestEntry {
            ts: now,
            method: "GET".into(),
            host: "b.com".into(),
            action: "blocked".into(),
            client_ip: "10.0.0.2".into(),
            ..Default::default()
        });
        s.log_block(BlockEntry { ts: now, domain: "b.com".into(), component: "url_filter".into(), ..Default::default() });
        s.log_block(BlockEntry { ts: now - 40 * 86400, domain: "old.com".into(), ..Default::default() });
        s.log_policy_change(PolicyChangeEntry {
            ts: now,
            action: "created".into(),
            policy_name: "kids".into(),
            ..Default::default()
        });
        s.flush();
        assert_eq!(s.reader().tail("requests", 10).len(), 2);
        assert_eq!(s.reader().tail("blocks", 10).len(), 2);
        assert!(s.reader().tail("bogus", 10).is_empty());
        let row = &s.reader().tail("policy_changes", 10)[0];
        assert_eq!(row["policy_name"], "kids");
        assert!(row.get("id").is_none());
        s.prune();
        s.flush();
        assert_eq!(s.reader().tail("blocks", 10).len(), 1);
        let a = s.reader().analytics(now - 3600, 1);
        assert_eq!(a.total_requests, 2);
        assert_eq!(a.request_actions["blocked"], 1);
        assert_eq!(a.top_blocked_domains[0].domain, "b.com");
        assert_eq!(a.per_device[0].blocked, 1);
        s.configure(30, false, true);
        s.log_request(RequestEntry { ts: now, ..Default::default() });
        s.flush();
        assert_eq!(s.reader().tail("requests", 10).len(), 2);
    }
}
