use std::collections::BTreeMap;

use super::*;

fn testdata(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/../../assets/testdata/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

#[test]
fn settings_round_trip() {
    for name in ["settings.json", "settings.example.json"] {
        let s1 = GlobalSettings::from_json(&testdata(name)).unwrap();
        let s2 = GlobalSettings::from_json(s1.to_json_pretty().as_bytes()).unwrap();
        assert_eq!(s1, s2, "{name}");
    }
}

#[test]
fn settings_real_values_and_defaults() {
    let s = GlobalSettings::from_json(&testdata("settings.json")).unwrap();
    assert_eq!(s.mgmt_port, 8000);
    assert_eq!(s.proxy_listen, vec!["0.0.0.0:8080"]);
    assert_eq!(s.mgmt_hostname, "web.filter");
    assert_eq!(s.log_retention_days, 30);
    assert_eq!(s.primary_proxy_port(), 8080);
    let s = GlobalSettings::from_json(&testdata("settings.example.json")).unwrap();
    assert_eq!(s.categories_dir, "./categories");
    assert!(s.pac_proxy_host.is_empty());
    assert!(!s.proxy_auth_enabled);
}

#[test]
fn settings_legacy_proxy_port() {
    let s = GlobalSettings::from_json(br#"{"proxy_port": 9090, "listen_host": "127.0.0.1"}"#).unwrap();
    assert_eq!(s.proxy_listen, vec!["127.0.0.1:9090"]);
    assert_eq!(s.mgmt_host, "127.0.0.1");
    let s = GlobalSettings::from_json(br#"{"blocks_log_path": "/var/log/wf/blocks.jsonl"}"#).unwrap();
    assert_eq!(s.logs_dir, "/var/log/wf");
}

#[test]
fn settings_empty_listen_and_nulls() {
    let s = GlobalSettings::from_json(br#"{"proxy_listen": [" ", ""], "pac_direct_hosts": null, "tun2socks": null}"#).unwrap();
    assert_eq!(s.proxy_listen, vec!["0.0.0.0:8080", "socks5@127.0.0.1:1080"]);
    assert!(s.pac_direct_hosts.is_empty());
    assert_eq!(s.tun2socks.device_name, "webfilter-tun");
}

#[test]
fn tun_and_gateway_normalization() {
    let s = GlobalSettings::from_json(
        br#"{"tun2socks":{"tun_address":" 10.9.0.1 ","tun_gateway":"","bypass_cidrs":[]},
             "gateway":{"intercept_ports":[],"client_cidrs":[" 10.0.0.0/8 ",""]},
             "icap":{"preview_size":-5,"max_body_bytes":0},"adblock":{"update_hours":0}}"#,
    )
    .unwrap();
    assert_eq!(s.tun2socks.tun_address, "10.9.0.1");
    assert_eq!(s.tun2socks.tun_gateway, "10.9.0.1");
    assert_eq!(s.tun2socks.bypass_cidrs.len(), 4);
    assert_eq!(s.gateway.intercept_ports, vec![80, 443]);
    assert_eq!(s.gateway.client_cidrs, vec!["10.0.0.0/8"]);
    assert!(s.gateway.drop_quic);
    assert_eq!(s.gateway.backend, "nftables");
    assert_eq!(s.gateway.nfqueue, NfqueueConfig::default());
    assert!(!s.host_capture.enabled);
    // The platform's own backend: pbr on Linux, windivert on Windows.
    assert_eq!(s.host_capture.backend, default_host_backend());
    assert_eq!(default_host_backend(), if cfg!(windows) { "windivert" } else { "pbr" });
    assert_eq!(s.host_capture.bypass_cidrs, vec!["127.0.0.0/8", "::1/128"]);
    // Configs written before leak_guard existed get it on.
    assert!(s.tun2socks.leak_guard);
    assert_eq!(s.icap.preview_size, 0);
    assert_eq!(s.icap.max_body_bytes, 8 << 20);
    assert_eq!(s.adblock.update_hours, 24);
    assert_eq!(s.adblock.dir, "./adblock");
}

#[test]
fn json_with_bom() {
    let s = GlobalSettings::from_json(b"\xEF\xBB\xBF{\"mgmt_port\": 8001}").unwrap();
    assert_eq!(s.mgmt_port, 8001);
    let p = Policy::from_json(b"\xEF\xBB\xBF{\"name\": \"kids\"}").unwrap();
    assert_eq!(p.name, "kids");
}

#[test]
fn host_backends_per_platform() {
    assert_eq!(host_backends_for("windows"), ["windivert"]);
    assert_eq!(host_backends_for("linux"), ["pbr", "nfqueue", "ebpf"]);
    assert!(host_backends_for("macos").is_empty());
    for os in ["windows", "linux"] {
        assert!(host_backends_for(os).iter().all(|b| HOST_BACKENDS.contains(b)));
    }
    let s = GlobalSettings::from_json(br#"{"tun2socks":{"leak_guard":false},"host_capture":{"backend":"WinDivert"}}"#).unwrap();
    assert!(!s.tun2socks.leak_guard);
    assert_eq!(s.host_capture.backend, "windivert");
}

#[test]
fn capture_backends_parse() {
    let s = GlobalSettings::from_json(
        br#"{"gateway":{"backend":" NFQueue ","accept_routed":true,"nfqueue":{"queue_num":7,"learn_dns":false}},
             "host_capture":{"enabled":true,"backend":"ebpf","bypass_cidrs":[],"exempt_uids":[1000,0,1000],"nfqueue":null}}"#,
    )
    .unwrap();
    assert_eq!(s.gateway.backend, "nfqueue");
    assert!(s.gateway.accept_routed);
    assert_eq!(s.gateway.nfqueue, NfqueueConfig { queue_num: 7, fail_open: true, learn_dns: false });
    assert!(s.host_capture.enabled);
    assert_eq!(s.host_capture.backend, "ebpf");
    assert!(s.host_capture.bypass_cidrs.is_empty());
    assert_eq!(s.host_capture.exempt_uids, vec![0, 1000]);
    assert_eq!(s.host_capture.nfqueue.queue_num, 5746);
    let back = GlobalSettings::from_json(s.to_json_pretty().as_bytes()).unwrap();
    assert_eq!(back, s);
}

#[test]
fn policy_round_trip_and_values() {
    for name in ["default.json", "default-copy.json"] {
        let p1 = Policy::from_json(&testdata(name)).unwrap();
        let p2 = Policy::from_json(p1.to_json_pretty().as_bytes()).unwrap();
        assert_eq!(p1, p2, "{name}");
    }
    let p = Policy::from_json(&testdata("default.json")).unwrap();
    assert_eq!(p.name, "default");
    assert_eq!(p.mitm.sites, vec!["chase.com"]);
    assert_eq!(p.image_classifier.threshold, 0.75);
    assert!(!p.schedule.enabled);
    assert!(p.source_macs.is_empty());
    assert_eq!(p.mitm.ua_mode, MitmUaMode::Off);
    assert!(p.youtube.block_home);
    assert!(p.url_filter.block_quic);
    assert_eq!(p.adblock.lists, vec!["easylist", "easyprivacy"]);
}

#[test]
fn safesearch_legacy_migration() {
    let p = Policy::from_json(&testdata("default-copy.json")).unwrap();
    assert_eq!(p.safesearch.engines.len(), SAFESEARCH_ENGINES.len());
    for name in SAFESEARCH_ENGINES {
        let e = p.safesearch.engines[*name];
        assert!(e.enabled);
        assert!(!e.block_images_tab && !e.block_videos_tab && !e.block_ai_tab);
    }
    let p = Policy::from_json(
        br#"{"name":"l","safesearch":{"enabled":true,"block_images_tab":true,"block_videos_tab":false,"block_ai_tab":true}}"#,
    )
    .unwrap();
    for name in SAFESEARCH_ENGINES {
        let e = p.safesearch.engines[*name];
        assert!(e.block_images_tab && !e.block_videos_tab && e.block_ai_tab);
    }
    let p = Policy::from_json(
        br#"{"name":"m","safesearch":{"enabled":true,"engines":{"google":{"block_images_tab":true}},"block_images_tab":false}}"#,
    )
    .unwrap();
    assert_eq!(p.safesearch.engines.len(), 1);
    assert!(p.safesearch.engines["google"].block_images_tab);
    assert!(p.safesearch.engines["google"].enabled, "engine enabled defaults to true");
}

#[test]
fn source_macs_normalized() {
    let p = Policy::from_json(
        br#"{"name":"t","source_macs":["AA-BB-CC-DD-EE-FF","aabb.ccdd.eeff","not-a-mac","11:22:33:44:55:66"]}"#,
    )
    .unwrap();
    assert_eq!(p.source_macs, vec!["aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"]);
}

#[test]
fn numeric_strings() {
    let p = Policy::from_json(
        br#"{"name":"b","text_classifier":{"enabled":true,"threshold":"0.55"},
            "image_classifier":{"enabled":true,"threshold":"0.45","min_dimension":"128"}}"#,
    )
    .unwrap();
    assert_eq!(p.text_classifier.threshold, 0.55);
    assert_eq!(p.image_classifier.threshold, 0.45);
    assert_eq!(p.image_classifier.min_dimension, 128);
}

#[test]
fn text_mode_lenient() {
    for (input, want) in [
        ("{}", TextClassifierMode::Block),
        (r#"{"mode":"censor"}"#, TextClassifierMode::Censor),
        (r#"{"mode":" Both "}"#, TextClassifierMode::Both),
        (r#"{"mode":"shout"}"#, TextClassifierMode::Block),
        (r#"{"mode":""}"#, TextClassifierMode::Block),
    ] {
        let c: TextClassifierConfig = serde_json::from_str(input).unwrap();
        assert_eq!(c.mode, want, "{input}");
        assert_eq!(c.threshold, 0.8);
    }
    assert!(TextClassifierMode::Both.blocks() && TextClassifierMode::Both.censors());
    assert!(!TextClassifierMode::Censor.blocks() && !TextClassifierMode::Block.censors());
}

#[test]
fn url_filter_category_migration() {
    use CategoryAction::*;
    let cases: Vec<(&str, UrlFilterMode, Vec<(&str, CategoryAction)>)> = vec![
        (
            r#"{"mode":"blacklist","categories":["porn","gambling"]}"#,
            UrlFilterMode::Blacklist,
            vec![("porn", Block), ("gambling", Block)],
        ),
        (r#"{"mode":"whitelist","categories":["kids"]}"#, UrlFilterMode::Whitelist, vec![("kids", Allow)]),
        (r#"{"mode":"whitelist","categories":[]}"#, UrlFilterMode::Blacklist, vec![]),
        (
            r#"{"mode":"whitelist","categories":["x"],"category_actions":{"porn":"block","bank":"Allow","news":"off","y":"nope"}}"#,
            UrlFilterMode::Whitelist,
            vec![("porn", Block), ("bank", Allow)],
        ),
        (r#"{"mode":"whatever"}"#, UrlFilterMode::Blacklist, vec![]),
    ];
    for (input, mode, want) in cases {
        let u: UrlFilterConfig = serde_json::from_str(input).unwrap();
        let want: BTreeMap<String, CategoryAction> = want.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        assert_eq!(u.mode, mode, "{input}");
        assert_eq!(u.category_actions, want, "{input}");
        let back: UrlFilterConfig = serde_json::from_str(&serde_json::to_string(&u).unwrap()).unwrap();
        assert_eq!(u, back, "{input}");
    }
    let mut u = UrlFilterConfig::default();
    u.category_actions.insert("b".into(), Allow);
    u.category_actions.insert("a".into(), Block);
    assert!(serde_json::to_string(&u).unwrap().contains(r#""categories":["a","b"]"#));
}
