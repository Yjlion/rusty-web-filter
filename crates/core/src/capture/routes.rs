//! Linux policy routing for TUN capture. Capture never touches the main
//! table: the default route lives in private table 8888 (selected by an
//! `ip rule` at pref 9100); the engine's own sockets carry fwmark 0x5745 and
//! are sent back to `main` at pref 9000; bypass CIDRs are `throw` routes.
//! Argument lists are built by pure functions so tests pin them exactly.

pub const TABLE: &str = "8888";
pub const MARK: u32 = 0x5745;
pub const PREF_MARK: &str = "9000";
pub const PREF_CAPTURE: &str = "9100";

pub type Cmd = Vec<String>;

fn cmd(args: &[&str]) -> Cmd {
    args.iter().map(|s| s.to_string()).collect()
}

/// Commands that install capture for `dev` (IPv4, plus IPv6 when enabled).
pub fn setup_commands(dev: &str, bypass: &[String], ipv6: bool) -> Vec<Cmd> {
    let mark = format!("{MARK:#x}");
    let mut out = vec![];
    for (fam, default, enabled) in [("-4", "0.0.0.0/0", true), ("-6", "::/0", ipv6)] {
        if !enabled {
            continue;
        }
        out.push(cmd(&["ip", fam, "route", "replace", default, "dev", dev, "table", TABLE]));
        for c in bypass {
            let is_v6 = c.contains(':');
            if (fam == "-6") == is_v6 {
                out.push(cmd(&["ip", fam, "route", "replace", "throw", c, "table", TABLE]));
            }
        }
        out.push(cmd(&["ip", fam, "rule", "add", "fwmark", &mark, "lookup", "main", "pref", PREF_MARK]));
        out.push(cmd(&["ip", fam, "rule", "add", "lookup", TABLE, "pref", PREF_CAPTURE]));
    }
    out
}

/// The single teardown path: rules first (stop selecting the table), then
/// the table, then the device. Every command may fail harmlessly.
pub fn teardown_commands(dev: &str) -> Vec<Cmd> {
    let mut out = vec![];
    for fam in ["-4", "-6"] {
        out.push(cmd(&["ip", fam, "rule", "del", "pref", PREF_CAPTURE]));
        out.push(cmd(&["ip", fam, "rule", "del", "pref", PREF_MARK]));
        out.push(cmd(&["ip", fam, "route", "flush", "table", TABLE]));
    }
    out.push(cmd(&["ip", "link", "del", dev]));
    out
}

pub fn run(c: &Cmd) -> Result<(), String> {
    let out = std::process::Command::new(&c[0]).args(&c[1..]).output().map_err(|e| format!("{}: {e}", c.join(" ")))?;
    if !out.status.success() {
        return Err(format!("{}: {}", c.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

pub fn teardown(dev: &str, delete_device: bool) {
    for c in teardown_commands(dev) {
        if !delete_device && c.get(1).is_some_and(|s| s == "link") {
            continue;
        }
        let _ = run(&c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned() {
        let s = setup_commands("wf0", &["10.0.0.0/8".into(), "fd00::/8".into()], true);
        let j: Vec<String> = s.iter().map(|c| c.join(" ")).collect();
        assert_eq!(
            j,
            vec![
                "ip -4 route replace 0.0.0.0/0 dev wf0 table 8888",
                "ip -4 route replace throw 10.0.0.0/8 table 8888",
                "ip -4 rule add fwmark 0x5745 lookup main pref 9000",
                "ip -4 rule add lookup 8888 pref 9100",
                "ip -6 route replace ::/0 dev wf0 table 8888",
                "ip -6 route replace throw fd00::/8 table 8888",
                "ip -6 rule add fwmark 0x5745 lookup main pref 9000",
                "ip -6 rule add lookup 8888 pref 9100",
            ]
        );
        assert!(!setup_commands("wf0", &[], false).iter().any(|c| c[1] == "-6"));
        let t: Vec<String> = teardown_commands("wf0").iter().map(|c| c.join(" ")).collect();
        assert_eq!(t[0], "ip -4 rule del pref 9100");
        assert_eq!(t.last().unwrap(), "ip link del wf0");
    }
}
