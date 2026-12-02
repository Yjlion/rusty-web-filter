use std::collections::BTreeMap;
use std::path::PathBuf;

use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde::Serialize;
use serde_json::{Map, Value};

/// Write-free view of the log database: fresh read-only connections, and a
/// missing database simply reads as empty.
#[derive(Debug, Clone)]
pub struct Reader {
    pub path: PathBuf,
}

const KINDS: &[&str] = &["requests", "blocks", "policy_changes"];

pub fn valid_kind(kind: &str) -> bool {
    KINDS.contains(&kind)
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DomainCount {
    pub domain: String,
    pub count: i64,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct ComponentCount {
    pub component: String,
    pub count: i64,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct DeviceStats {
    pub client_ip: String,
    pub total: i64,
    pub blocked: i64,
    pub policy: String,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct TimelineBucket {
    pub ts: i64,
    pub count: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Analytics {
    pub window_hours: i64,
    pub total_requests: i64,
    pub total_blocks: i64,
    pub request_actions: BTreeMap<String, i64>,
    pub top_blocked_domains: Vec<DomainCount>,
    pub blocks_by_component: Vec<ComponentCount>,
    pub per_device: Vec<DeviceStats>,
    pub blocks_timeline: Vec<TimelineBucket>,
}

fn to_json(v: ValueRef<'_>) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::from(i),
        ValueRef::Real(f) => Value::from(f),
        ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => Value::String(String::from_utf8_lossy(b).into_owned()),
    }
}

impl Reader {
    pub fn new(path: PathBuf) -> Reader {
        Reader { path }
    }

    fn open(&self) -> Option<Connection> {
        if !self.path.exists() {
            return None;
        }
        let c =
            Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX).ok()?;
        let _ = c.busy_timeout(std::time::Duration::from_secs(5));
        Some(c)
    }

    fn query_maps(&self, sql: &str, params: &[&dyn rusqlite::ToSql]) -> Vec<Map<String, Value>> {
        let Some(c) = self.open() else { return vec![] };
        let Ok(mut stmt) = c.prepare(sql) else { return vec![] };
        let cols: Vec<String> = stmt.column_names().map(|s| s.to_string()).collect();
        let Ok(mut rows) = stmt.query(params) else { return vec![] };
        let mut out = vec![];
        while let Ok(Some(row)) = rows.next() {
            let mut m = Map::new();
            for (i, c) in cols.iter().enumerate() {
                if c == "id" {
                    continue;
                }
                if let Ok(v) = row.get_ref(i) {
                    m.insert(c.clone(), to_json(v));
                }
            }
            out.push(m);
        }
        out
    }

    /// Newest `limit` rows of `kind`.
    pub fn tail(&self, kind: &str, limit: i64) -> Vec<Map<String, Value>> {
        if !valid_kind(kind) {
            return vec![];
        }
        self.query_maps(&format!("SELECT * FROM {kind} ORDER BY ts DESC, id DESC LIMIT ?"), &[&limit])
    }

    /// Rows with `start <= ts <= end`, oldest first.
    pub fn rows_in_range(&self, kind: &str, start: i64, end: i64) -> Vec<Map<String, Value>> {
        if !valid_kind(kind) {
            return vec![];
        }
        self.query_maps(&format!("SELECT * FROM {kind} WHERE ts >= ? AND ts <= ? ORDER BY ts ASC"), &[&start, &end])
    }

    pub fn analytics(&self, start: i64, window_hours: i64) -> Analytics {
        let mut a = Analytics { window_hours, ..Default::default() };
        let Some(c) = self.open() else { return a };
        let count = |sql: &str| c.query_row(sql, [start], |r| r.get::<_, i64>(0));
        match (count("SELECT COUNT(*) FROM requests WHERE ts >= ?"), count("SELECT COUNT(*) FROM blocks WHERE ts >= ?")) {
            (Ok(r), Ok(b)) => {
                a.total_requests = r;
                a.total_blocks = b;
            }
            _ => return a,
        }
        let rows = |sql: &str, f: &mut dyn FnMut(&rusqlite::Row<'_>)| {
            if let Ok(mut st) = c.prepare(sql)
                && let Ok(mut rs) = st.query([start])
            {
                while let Ok(Some(r)) = rs.next() {
                    f(r);
                }
            }
        };
        rows("SELECT action, COUNT(*) FROM requests WHERE ts >= ? GROUP BY action", &mut |r| {
            let k: Option<String> = r.get(0).ok().flatten();
            let k = k.filter(|s| !s.is_empty()).unwrap_or_else(|| "ok".into());
            *a.request_actions.entry(k).or_default() += r.get::<_, i64>(1).unwrap_or(0);
        });
        rows(
            "SELECT domain, COUNT(*) c FROM blocks WHERE ts >= ? AND domain <> '' AND domain IS NOT NULL GROUP BY domain ORDER BY c DESC LIMIT 15",
            &mut |r| {
                a.top_blocked_domains.push(DomainCount { domain: r.get(0).unwrap_or_default(), count: r.get(1).unwrap_or(0) })
            },
        );
        rows(
            "SELECT COALESCE(component, 'unknown'), COUNT(*) c FROM blocks WHERE ts >= ? GROUP BY component ORDER BY c DESC",
            &mut |r| {
                a.blocks_by_component
                    .push(ComponentCount { component: r.get(0).unwrap_or_default(), count: r.get(1).unwrap_or(0) })
            },
        );
        rows(
            "SELECT COALESCE(client_ip, 'unknown'), COUNT(*) total, SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END) blocked, MAX(policy) FROM requests WHERE ts >= ? GROUP BY client_ip ORDER BY total DESC",
            &mut |r| {
                a.per_device.push(DeviceStats {
                    client_ip: r.get(0).unwrap_or_default(),
                    total: r.get(1).unwrap_or(0),
                    blocked: r.get(2).unwrap_or(0),
                    policy: r.get::<_, Option<String>>(3).ok().flatten().unwrap_or_default(),
                })
            },
        );
        rows("SELECT (ts/3600)*3600 bucket, COUNT(*) c FROM blocks WHERE ts >= ? GROUP BY bucket ORDER BY bucket", &mut |r| {
            a.blocks_timeline.push(TimelineBucket { ts: r.get(0).unwrap_or(0), count: r.get(1).unwrap_or(0) })
        });
        a
    }
}
