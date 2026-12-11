//! Windows Filtering Platform guard: kernel-side rules that go with
//! Windows capture. Host capture uses it for `drop_quic` and to let the
//! reflected connections into its listener past Windows Firewall; TUN
//! capture for its leak guard (DNS and QUIC must not leave outside the TUN,
//! or names resolve and pages load around the filter).
//!
//! The filters live in a dynamic WFP session: closing it (dropping the
//! guard) or the process dying removes them, so nothing can be left behind
//! and a crash fails open.

/// A packet family a rule applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

/// What a rule matches, on the ALE connect layer of its family (inbound
/// rules: the ALE accept layer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Match {
    /// Connections of the filter's own executable.
    OwnApp,
    /// Loopback connections.
    Loopback,
    /// `proto` to `port`, optionally only when leaving by an interface
    /// other than `not_interface` (an interface alias).
    Port { proto: Proto, port: u16, not_interface: Option<String> },
    /// Inbound TCP connections to the local `port`. A permit of this kind
    /// is hard (it clears the action right), so Windows Firewall's default
    /// inbound block cannot override it.
    AcceptTcp { port: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub name: String,
    pub permit: bool,
    pub family: Family,
    pub matches: Match,
}

/// QUIC and DNS-over-QUIC.
const QUIC_PORTS: [u16; 2] = [443, 853];

/// The rules for `drop_quic` and/or a TUN leak guard on the adapter
/// `tun_alias`. The filter itself and loopback are always permitted (by a
/// heavier filter in the same sublayer).
pub fn plan(drop_quic: bool, tun_alias: Option<&str>) -> Vec<Rule> {
    let mut blocks = vec![];
    if drop_quic {
        for port in QUIC_PORTS {
            blocks.push((format!("drop QUIC udp/{port}"), Match::Port { proto: Proto::Udp, port, not_interface: None }));
        }
    }
    if let Some(tun) = tun_alias {
        let outside = || Some(tun.to_string());
        let mut leaks = vec![(Proto::Udp, 53), (Proto::Tcp, 53)];
        if !drop_quic {
            leaks.extend(QUIC_PORTS.map(|p| (Proto::Udp, p)));
        }
        for (proto, port) in leaks {
            let p = if proto == Proto::Tcp { "tcp" } else { "udp" };
            blocks.push((format!("block {p}/{port} outside {tun}"), Match::Port { proto, port, not_interface: outside() }));
        }
    }
    if blocks.is_empty() {
        return vec![];
    }
    let mut rules = vec![];
    for family in [Family::V4, Family::V6] {
        rules.push(Rule { name: "permit webfilter".into(), permit: true, family, matches: Match::OwnApp });
        rules.push(Rule { name: "permit loopback".into(), permit: true, family, matches: Match::Loopback });
        for (name, m) in &blocks {
            rules.push(Rule { name: name.clone(), permit: false, family, matches: m.clone() });
        }
    }
    rules
}

/// Host capture (WinDivert) reflects this host's connections so that they
/// arrive at the transparent listener `port` as inbound connections from
/// the server's address, which Windows Firewall would refuse. Unknown
/// peers that connect to it get no original destination and are closed.
pub fn accept_listener(port: u16) -> Vec<Rule> {
    [Family::V4, Family::V6]
        .into_iter()
        .map(|family| Rule {
            name: format!("accept reflected connections on tcp/{port}"),
            permit: true,
            family,
            matches: Match::AcceptTcp { port },
        })
        .collect()
}

#[cfg(windows)]
pub use imp::Guard;

#[cfg(windows)]
mod imp {
    use super::{Family, Match, Proto, Rule};
    use wfp::{
        ActionType, AppIdConditionBuilder, FilterBuilder, FilterEngine, FilterEngineBuilder, FilterWeight, Guid,
        InterfaceConditionBuilder, Layer, LoopbackConditionBuilder, PortConditionBuilder, ProtocolConditionBuilder,
        ProviderBuilder, SubLayerBuilder, Transaction, WeightRange,
    };

    const PROVIDER: Guid = Guid::from_u128(0x5745_4246_0001_4c54_9a0e_7765_6266_6c74);
    const SUBLAYER: Guid = Guid::from_u128(0x5745_4246_0002_4c54_9a0e_7765_6266_6c74);
    const PROVIDER_U128: u128 = 0x5745_4246_0001_4c54_9a0e_7765_6266_6c74;
    const SUBLAYER_U128: u128 = 0x5745_4246_0002_4c54_9a0e_7765_6266_6c74;

    /// A hard permit for inbound TCP to a local port. The wfp crate cannot
    /// clear a filter's action right, so this one is added directly, in the
    /// same session and transaction.
    fn add_accept(engine: std::os::windows::io::RawHandle, family: Family, port: u16, name: &str) -> Result<(), String> {
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform as w;
        use windows_sys::core::GUID;
        let mut wname: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let mut provider = GUID::from_u128(PROVIDER_U128);
        let mut conds: [w::FWPM_FILTER_CONDITION0; 2] = Default::default();
        conds[0].fieldKey = w::FWPM_CONDITION_IP_PROTOCOL;
        conds[0].matchType = w::FWP_MATCH_EQUAL;
        conds[0].conditionValue.r#type = w::FWP_UINT8;
        conds[0].conditionValue.Anonymous.uint8 = 6; // TCP
        conds[1].fieldKey = w::FWPM_CONDITION_IP_LOCAL_PORT;
        conds[1].matchType = w::FWP_MATCH_EQUAL;
        conds[1].conditionValue.r#type = w::FWP_UINT16;
        conds[1].conditionValue.Anonymous.uint16 = port;
        let mut f = w::FWPM_FILTER0::default();
        f.displayData.name = wname.as_mut_ptr();
        f.flags = w::FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
        f.providerKey = &mut provider;
        f.layerKey = match family {
            Family::V4 => w::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            Family::V6 => w::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        };
        f.subLayerKey = GUID::from_u128(SUBLAYER_U128);
        f.weight.r#type = w::FWP_UINT8;
        f.weight.Anonymous.uint8 = 15;
        f.numFilterConditions = conds.len() as u32;
        f.filterCondition = conds.as_mut_ptr();
        f.action.r#type = w::FWP_ACTION_PERMIT;
        let mut id = 0u64;
        // SAFETY: every pointer in `f` outlives the call; a null security
        // descriptor is allowed.
        let status = unsafe { w::FwpmFilterAdd0(engine, &f, std::ptr::null_mut(), &mut id) };
        if status != 0 {
            return Err(format!("WFP: add filter {name:?}: {}", std::io::Error::from_raw_os_error(status as i32)));
        }
        Ok(())
    }

    /// Installed WFP filters; dropping the guard removes them.
    pub struct Guard {
        _engine: FilterEngine,
        pub filters: usize,
    }

    fn err(what: &str) -> impl Fn(std::io::Error) -> String + '_ {
        move |e| format!("WFP: {what}: {e}")
    }

    impl Guard {
        pub fn start(rules: &[Rule]) -> Result<Guard, String> {
            let mut engine = FilterEngineBuilder::default().dynamic().open().map_err(err("open the filter engine"))?;
            let exe = std::env::current_exe().map_err(|e| format!("WFP: locate the executable: {e}"))?;
            let raw = std::os::windows::io::AsRawHandle::as_raw_handle(&engine);
            {
                let tx = Transaction::new(&mut engine).map_err(err("begin"))?;
                ProviderBuilder::default().name("webfilter").guid(PROVIDER).add(&tx).map_err(err("add provider"))?;
                SubLayerBuilder::default()
                    .name("webfilter capture")
                    .guid(SUBLAYER)
                    .provider(PROVIDER)
                    .weight(0x7fff)
                    .add(&tx)
                    .map_err(err("add sublayer"))?;
                for r in rules {
                    if let Match::AcceptTcp { port } = r.matches {
                        add_accept(raw, r.family, port, &format!("webfilter: {}", r.name))?;
                        continue;
                    }
                    let layer = match r.family {
                        Family::V4 => Layer::ConnectV4,
                        Family::V6 => Layer::ConnectV6,
                    };
                    let weight: FilterWeight = WeightRange::try_from(if r.permit { 15 } else { 1 }).expect("in range").into();
                    let mut f = FilterBuilder::default()
                        .name(format!("webfilter: {}", r.name))
                        .action(if r.permit { ActionType::Permit } else { ActionType::Block })
                        .layer(layer)
                        .sublayer(SUBLAYER)
                        .provider(PROVIDER)
                        .weight(weight);
                    match &r.matches {
                        Match::OwnApp => {
                            f = f.condition(AppIdConditionBuilder::new().equal(&exe).map_err(err("app id"))?.build());
                        }
                        Match::Loopback => f = f.condition(LoopbackConditionBuilder::new().build()),
                        Match::AcceptTcp { .. } => unreachable!("added above"),
                        Match::Port { proto, port, not_interface } => {
                            let p = match proto {
                                Proto::Tcp => ProtocolConditionBuilder::tcp(),
                                Proto::Udp => ProtocolConditionBuilder::udp(),
                            };
                            f = f.condition(p.build()).condition(PortConditionBuilder::remote().equal(*port).build());
                            if let Some(alias) = not_interface {
                                let c = InterfaceConditionBuilder::local()
                                    .not_alias(alias)
                                    .map_err(|e| format!("WFP: interface {alias:?}: {e}"))?
                                    .build();
                                f = f.condition(c);
                            }
                        }
                    }
                    f.add(&tx).map_err(|e| format!("WFP: add filter {:?}: {e}", r.name))?;
                }
                tx.commit().map_err(err("commit"))?;
            }
            Ok(Guard { _engine: engine, filters: rules.len() })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_to_do() {
        assert!(plan(false, None).is_empty());
    }

    #[test]
    fn quic_only() {
        let r = plan(true, None);
        // Per family: two permits and two blocks.
        assert_eq!(r.len(), 8);
        assert!(r.iter().filter(|r| r.permit).all(|r| matches!(r.matches, Match::OwnApp | Match::Loopback)));
        let blocked: Vec<_> = r
            .iter()
            .filter(|r| !r.permit && r.family == Family::V4)
            .map(|r| match &r.matches {
                Match::Port { proto: Proto::Udp, port, not_interface: None } => *port,
                m => panic!("unexpected {m:?}"),
            })
            .collect();
        assert_eq!(blocked, vec![443, 853]);
    }

    #[test]
    fn accept_listener_rules() {
        let r = accept_listener(49702);
        assert_eq!(r.len(), 2);
        assert!(r.iter().all(|r| r.permit && r.matches == Match::AcceptTcp { port: 49702 }));
        assert_eq!(r.iter().map(|r| r.family).collect::<Vec<_>>(), vec![Family::V4, Family::V6]);
    }

    #[test]
    fn tun_leak_guard() {
        let r = plan(false, Some("webfilter-tun"));
        let v6: Vec<_> = r.iter().filter(|r| !r.permit && r.family == Family::V6).collect();
        assert_eq!(v6.len(), 4, "dns udp+tcp, quic 443+853");
        assert!(v6.iter().all(|r| matches!(&r.matches, Match::Port { not_interface: Some(t), .. } if t == "webfilter-tun")));
        // With drop_quic, QUIC is blocked everywhere, not only outside.
        let r = plan(true, Some("t"));
        let outside: Vec<_> = r
            .iter()
            .filter(|r| r.family == Family::V4 && matches!(r.matches, Match::Port { not_interface: Some(_), .. }))
            .collect();
        assert_eq!(outside.len(), 2);
    }
}
