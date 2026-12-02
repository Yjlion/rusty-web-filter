mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use common::*;
use serde_json::{Value, json};
use webfilter_core::mgmtapi::MgmtServer;
use webfilter_core::models::Policy;

async fn start(h: &Harness) -> (Arc<MgmtServer>, String) {
    let m = MgmtServer::new(h.rt.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = l.local_addr().unwrap();
    tokio::spawn(m.clone().serve(l));
    (m, format!("http://{addr}"))
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn policies_settings_and_lock() {
    let h = Harness::new(vec![Policy::named("default")]).await;
    let (_m, base) = start(&h).await;
    let c = client();

    let v: Value = c.get(format!("{base}/api/policies")).send().await.unwrap().json().await.unwrap();
    assert_eq!(v[0]["name"], "default");

    let mut kids = Policy::named("kids");
    kids.source_ips = vec!["10.0.0.0/8".into()];
    let r = c.post(format!("{base}/api/policies")).json(&kids).send().await.unwrap();
    assert_eq!(r.status(), 201);
    assert_eq!(c.post(format!("{base}/api/policies")).json(&kids).send().await.unwrap().status(), 409);
    kids.name = "teens".into();
    assert_eq!(c.put(format!("{base}/api/policies/kids")).json(&kids).send().await.unwrap().status(), 200);
    assert_eq!(c.get(format!("{base}/api/policies/kids")).send().await.unwrap().status(), 404);
    assert_eq!(h.rt.get_policy("10.1.1.1").unwrap().name, "teens", "runtime reloaded");
    assert_eq!(c.delete(format!("{base}/api/policies/teens")).send().await.unwrap().status(), 204);
    h.rt.logs.flush();
    let audit: Value = c.get(format!("{base}/api/logs?kind=policy_changes")).send().await.unwrap().json().await.unwrap();
    assert_eq!(audit["entries"].as_array().unwrap().len(), 3);
    assert_eq!(audit["entries"][1]["old_name"], "kids");

    // Settings: secrets hidden, live fields applied, restart list reported.
    let s: Value = c.get(format!("{base}/api/settings")).send().await.unwrap().json().await.unwrap();
    assert!(s.get("password_hash").is_none() && s["has_password"] == false);
    let r: Value = c
        .put(format!("{base}/api/settings"))
        .json(&json!({"ui_language": "de", "cert_dir": "/elsewhere", "password_hash": "x"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["restart_required"], json!(["cert_dir"]));
    assert_eq!(h.rt.settings().ui_language, "de");
    let r = c.put(format!("{base}/api/settings")).json(&json!({"auth_enabled": true})).send().await.unwrap();
    assert_eq!(r.status(), 400);

    // MDM lock blocks mutations only.
    std::fs::write(h.path("config/managed.json"), r#"{"managed":true,"settings_locked":true}"#).unwrap();
    assert_eq!(c.post(format!("{base}/api/policies")).json(&Policy::named("x")).send().await.unwrap().status(), 403);
    assert_eq!(c.get(format!("{base}/api/policies")).send().await.unwrap().status(), 200);
    std::fs::remove_file(h.path("config/managed.json")).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn auth_static_pac_metrics() {
    let h = Harness::new(vec![Policy::named("default")]).await;
    let (_m, base) = start(&h).await;
    let c = client();
    // UI served without redirect loops.
    let r = c.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.text().await.unwrap().contains("<html"));
    assert_eq!(
        c.get(format!("{base}/alpine.min.js")).send().await.unwrap().headers()["content-type"],
        "text/javascript; charset=utf-8"
    );
    let pac = c.get(format!("{base}/proxy.pac")).send().await.unwrap().text().await.unwrap();
    assert!(pac.contains("FindProxyForURL") && pac.contains(":8080"), "{pac}");
    assert!(c.get(format!("{base}/metrics")).send().await.unwrap().text().await.unwrap().contains("webfilter_build_info"));
    assert_eq!(c.get(format!("{base}/api/wireguard")).send().await.unwrap().status(), 501);

    // Turn auth on.
    let r = c
        .put(format!("{base}/api/settings"))
        .json(&json!({"new_password": "pw", "auth_enabled": true, "metrics_token": "tok"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(c.get(format!("{base}/api/policies")).send().await.unwrap().status(), 401);
    let r = c.get(format!("{base}/logs.html")).send().await.unwrap();
    assert_eq!(r.status(), 302);
    assert_eq!(c.get(format!("{base}/health")).send().await.unwrap().status(), 200);
    assert_eq!(c.get(format!("{base}/metrics")).send().await.unwrap().status(), 401);
    assert_eq!(c.get(format!("{base}/metrics")).bearer_auth("tok").send().await.unwrap().status(), 200);
    assert_eq!(c.post(format!("{base}/api/login")).json(&json!({"password": "bad"})).send().await.unwrap().status(), 401);
    let r = c.post(format!("{base}/api/login")).json(&json!({"password": "pw"})).send().await.unwrap();
    let cookie = r.headers()["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_string();
    let r = c.get(format!("{base}/api/policies")).header("cookie", cookie).send().await.unwrap();
    assert_eq!(r.status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn simulator_backup_export() {
    let mut p = Policy::named("default");
    p.url_filter.enabled = true;
    p.url_filter.block = vec!["bad.com".into()];
    let h = Harness::new(vec![p]).await;
    let (_m, base) = start(&h).await;
    let c = client();
    let r: Value = c
        .post(format!("{base}/api/tools/policy-simulate"))
        .json(&json!({"client_ip": "192.168.1.2", "url": "https://bad.com/x"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["policy"], "default");
    assert_eq!(r["action"], "blocked");
    assert_eq!(r["policy_match"]["tier"], "catch_all");

    let backup: Value = c.get(format!("{base}/api/backup")).send().await.unwrap().json().await.unwrap();
    assert_eq!(backup["policies"][0]["name"], "default");
    let mut b2 = backup.clone();
    b2["policies"][0]["url_filter"]["block"] = json!(["worse.com"]);
    let r = c.post(format!("{base}/api/backup/restore")).json(&b2).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(h.rt.policies()[0].url_filter.block, vec!["worse.com"]);

    let csv = c.get(format!("{base}/api/logs/export?kind=policy_changes&format=csv")).send().await.unwrap().text().await.unwrap();
    assert!(csv.starts_with("ts,action,policy_name,old_name,client_ip"));
    let x = c.get(format!("{base}/api/logs/export?kind=requests&format=xlsx")).send().await.unwrap().bytes().await.unwrap();
    assert_eq!(&x[..2], b"PK");
}

#[tokio::test(flavor = "multi_thread")]
async fn broken_policy_file_does_not_disable_filtering() {
    // QA H1: one malformed file used to drop every policy (and 500 the API).
    let mut kids = Policy::named("kids");
    kids.source_ips = vec!["10.0.0.0/8".into()];
    let h = Harness::new(vec![Policy::named("default"), kids]).await;
    let (_m, base) = start(&h).await;
    let c = client();

    std::fs::write(h.path("policies/zzz.json"), "{").unwrap();
    h.rt.reload_policies();
    assert_eq!(h.rt.get_policy("10.1.1.1").unwrap().name, "kids");
    let r = c.get(format!("{base}/api/policies")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.unwrap().as_array().unwrap().len(), 2);
    let e: Value = c.get(format!("{base}/api/policy-errors")).send().await.unwrap().json().await.unwrap();
    assert_eq!(e["errors"][0]["file"], "zzz.json");
    let st: Value = c.get(format!("{base}/api/status")).send().await.unwrap().json().await.unwrap();
    assert!(st["warnings"].as_array().unwrap().iter().any(|w| w["code"] == "policy_file"), "{st}");
    assert_eq!(st["policy_count"], 2);

    // A policy that breaks after loading keeps its last good version.
    std::fs::write(h.path("policies/kids.json"), "{ not json").unwrap();
    h.rt.reload_policies();
    assert_eq!(h.rt.get_policy("10.1.1.1").unwrap().name, "kids");
    // QA v0.1.2 F2: every admin view shows the policy that is enforced.
    let l: Value = c.get(format!("{base}/api/policies")).send().await.unwrap().json().await.unwrap();
    let kid = l.as_array().unwrap().iter().find(|p| p["name"] == "kids").expect("kids listed");
    assert!(kid["load_error"].as_str().is_some_and(|e| !e.is_empty()), "{kid}");
    let r = c.get(format!("{base}/api/policies/kids")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let kid: Value = r.json().await.unwrap();
    assert_eq!(kid["source_ips"][0], "10.0.0.0/8");
    assert!(kid["load_error"].is_string());
    let sim: Value = c
        .post(format!("{base}/api/tools/policy-simulate"))
        .json(&json!({"client_ip": "10.1.1.1", "url": "http://example.com/"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sim["policy"], "kids", "{sim}");
    assert!(sim["policy_load_error"].is_string(), "{sim}");
    // A file that never parsed is not enforced: 422, not 500.
    std::fs::write(h.path("policies/never.json"), "{").unwrap();
    assert_eq!(c.get(format!("{base}/api/policies/never")).send().await.unwrap().status(), 422);
    std::fs::remove_file(h.path("policies/never.json")).unwrap();
    // Edits through the API still apply while a file is broken.
    let mut teen = Policy::named("teen");
    teen.source_ips = vec!["10.9.9.9".into()];
    assert_eq!(c.post(format!("{base}/api/policies")).json(&teen).send().await.unwrap().status(), 201);
    assert_eq!(h.rt.get_policy("10.9.9.9").unwrap().name, "teen");

    // Restore without "kids" removes the broken file and its enforcement.
    let mut backup: Value = c.get(format!("{base}/api/backup")).send().await.unwrap().json().await.unwrap();
    assert!(backup["policies"].as_array().unwrap().iter().any(|p| p["name"] == "kids"), "backup has the enforced set");
    let keep: Vec<Value> = backup["policies"].as_array().unwrap().iter().filter(|p| p["name"] != "kids").cloned().collect();
    backup["policies"] = json!(keep);
    assert_eq!(c.post(format!("{base}/api/backup/restore")).json(&backup).send().await.unwrap().status(), 200);
    assert!(!h.path("policies/kids.json").exists());
    assert_ne!(h.rt.get_policy("10.1.1.1").map(|p| p.name.clone()).as_deref(), Some("kids"));
    assert!(h.rt.policy_errors().iter().all(|e| e.file != "kids.json"));
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_rebinding_host_is_refused() {
    // QA v0.1.2 F1: with sign-in off, a page rebound to 127.0.0.1 could read
    // the CA key; only names that cannot be rebound are served.
    let h = Harness::new(vec![Policy::named("default")]).await;
    let (_m, base) = start(&h).await;
    let port = base.rsplit(':').next().unwrap().to_string();
    let c = client();
    let evil = format!("attacker.example:{port}");
    for path in ["/api/certs/export", "/api/backup?include_secrets=1", "/", "/api/settings"] {
        let r = c.get(format!("{base}{path}")).header("host", &evil).send().await.unwrap();
        assert_eq!(r.status(), 421, "{path}");
    }
    let before = h.rt.settings().log_retention_days;
    let r = c
        .put(format!("{base}/api/settings"))
        .header("host", format!("evil.com:{port}"))
        .header("origin", format!("http://evil.com:{port}"))
        .json(&json!({"log_retention_days": before + 1}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 421);
    assert_eq!(h.rt.settings().log_retention_days, before);

    for host in [format!("localhost:{port}"), format!("127.0.0.1:{port}"), format!("[::1]:{port}")] {
        let r = c.get(format!("{base}/api/certs/export")).header("host", &host).send().await.unwrap();
        assert_eq!(r.status(), 200, "{host}");
    }
    // WPAD clients ask by name; the PAC file and the public CA cert stay open.
    assert_eq!(c.get(format!("{base}/wpad.dat")).header("host", "wpad.lan").send().await.unwrap().status(), 200);
    assert_eq!(c.get(format!("{base}/api/ca-cert")).header("host", "wpad.lan").send().await.unwrap().status(), 200);

    // With sign-in on, the cookie is bound to the real host: names are allowed
    // (behind a proxy, for example) and sign-in does the gatekeeping.
    c.put(format!("{base}/api/settings")).json(&json!({"new_password": "pw", "auth_enabled": true})).send().await.unwrap();
    let r = c.get(format!("{base}/api/certs/export")).header("host", &evil).send().await.unwrap();
    assert_eq!(r.status(), 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn cross_site_requests_are_refused() {
    // QA H7: a page on another site could POST settings changes.
    let h = Harness::new(vec![Policy::named("default")]).await;
    let (_m, base) = start(&h).await;
    let c = client();
    let body = serde_json::to_string(&Policy::named("evil")).unwrap();
    let r = c
        .post(format!("{base}/api/policies"))
        .header("origin", "http://evil.example")
        .header("content-type", "text/plain")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    let r = c
        .post(format!("{base}/api/backup/restore"))
        .header("origin", "null")
        .header("content-type", "text/plain")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert!(h.rt.policies().iter().all(|p| p.name != "evil"));
    // The UI itself (same origin) and non-browser clients still work.
    let r = c.post(format!("{base}/api/policies")).header("origin", base.clone()).body(body).send().await.unwrap();
    assert_eq!(r.status(), 201);
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions_throttling_and_asset_bypass() {
    let h = Harness::new(vec![Policy::named("default"), Policy::named("teen.js")]).await;
    let (_m, base) = start(&h).await;
    let c = client();
    let r =
        c.put(format!("{base}/api/settings")).json(&json!({"new_password": "pw", "auth_enabled": true})).send().await.unwrap();
    assert_eq!(r.status(), 200);

    // QA M4: API paths ending in .js were treated as public assets.
    assert_eq!(c.get(format!("{base}/api/policies/teen.js")).send().await.unwrap().status(), 401);
    assert_eq!(c.delete(format!("{base}/api/policies/teen.js")).send().await.unwrap().status(), 401);
    assert_eq!(c.get(format!("{base}/alpine.min.js")).send().await.unwrap().status(), 200);

    // QA M7: every login gets its own token, and logout revokes it.
    let login = || async {
        let r = c.post(format!("{base}/api/login")).json(&json!({"password": "pw"})).send().await.unwrap();
        assert_eq!(r.status(), 200);
        r.headers()["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_string()
    };
    let (a, b) = (login().await, login().await);
    assert_ne!(a, b);
    let get = |cookie: String| c.get(format!("{base}/api/settings")).header("cookie", cookie).send();
    assert_eq!(get(a.clone()).await.unwrap().status(), 200);
    assert_eq!(c.post(format!("{base}/api/logout")).header("cookie", a.clone()).send().await.unwrap().status(), 200);
    assert_eq!(get(a).await.unwrap().status(), 401);
    assert_eq!(get(b.clone()).await.unwrap().status(), 200);

    // Failed logins are throttled.
    let mut codes = vec![];
    for _ in 0..6 {
        codes.push(c.post(format!("{base}/api/login")).json(&json!({"password": "bad"})).send().await.unwrap().status().as_u16());
    }
    assert_eq!(&codes[..5], &[401; 5]);
    assert_eq!(codes[5], 429);
    assert_eq!(c.post(format!("{base}/api/login")).json(&json!({"password": "pw"})).send().await.unwrap().status(), 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn backup_hides_secrets_and_restore_replaces() {
    let h = Harness::new(vec![Policy::named("default"), Policy::named("old")]).await;
    let (_m, base) = start(&h).await;
    let c = client();
    c.put(format!("{base}/api/settings")).json(&json!({"new_password": "pw"})).send().await.unwrap();
    let hash = h.rt.settings().password_hash.clone();
    assert!(!hash.is_empty());

    // QA M8: hashes and the session key are not in a default backup.
    let mut backup: Value = c.get(format!("{base}/api/backup")).send().await.unwrap().json().await.unwrap();
    for f in ["password_hash", "secret_key", "proxy_auth_password_hash"] {
        assert!(backup["settings"].get(f).is_none(), "{f} leaked");
    }
    let full: Value = c.get(format!("{base}/api/backup?include_secrets=1")).send().await.unwrap().json().await.unwrap();
    assert_eq!(full["settings"]["password_hash"], hash.as_str());

    // QA L6: restore makes the policy set equal to the backup's.
    backup["policies"] = json!([backup["policies"][0].clone()]);
    let r = c.post(format!("{base}/api/backup/restore")).json(&backup).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let names: Vec<String> = h.rt.policies().iter().map(|p| p.name.clone()).collect();
    assert_eq!(names, vec!["default"]);
    assert_eq!(h.rt.settings().password_hash, hash, "a backup without secrets keeps the password");
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_validation_and_strict_whitelist() {
    let h = Harness::new(vec![Policy::named("default")]).await;
    let (_m, base) = start(&h).await;
    let c = client();
    // QA M9: a whitelist without category_actions must stay a whitelist.
    let r: Value = c
        .post(format!("{base}/api/policies"))
        .json(&json!({"name": "wl", "url_filter": {"enabled": true, "mode": "whitelist", "allow": ["ok.test"]}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["url_filter"]["mode"], "whitelist");
    // QA L4: nonsense is refused.
    for bad in [
        json!({}),
        json!({"name": "x", "source_ips": ["not-an-ip"]}),
        json!({"name": "x", "text_classifier": {"threshold": 99}}),
        json!({"name": "x", "schedule": {"enabled": true, "active_windows": [{"days": [0], "start": "25:00", "end": "26:00"}]}}),
    ] {
        assert_eq!(c.post(format!("{base}/api/policies")).json(&bad).send().await.unwrap().status(), 400, "{bad}");
    }
    // QA L9: colliding file names get a clear message.
    c.post(format!("{base}/api/policies")).json(&json!({"name": "a b"})).send().await.unwrap();
    let r = c.post(format!("{base}/api/policies")).json(&json!({"name": "a_b"})).send().await.unwrap();
    assert_eq!(r.status(), 409);
    assert!(r.text().await.unwrap().contains("'a b'"));
    // QA L5: settings nonsense is refused.
    for bad in [json!({"log_retention_days": -5}), json!({"proxy_listen": ["nonsense"]})] {
        assert_eq!(c.put(format!("{base}/api/settings")).json(&bad).send().await.unwrap().status(), 400, "{bad}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn categories_download_from_the_ui_api() {
    let origin = http_origin(Arc::new(|r| match r.uri().path() {
        "/porn/domains.txt" => text("# list\nbad.test\nBAD.test\nworse.test\n"),
        _ => hyper::Response::builder().status(404).body(http_body_util::Full::new(bytes::Bytes::new())).unwrap(),
    }))
    .await;
    let h = Harness::new(vec![Policy::named("default")]).await;
    // Downloads follow the source recorded in the index (a mirror).
    std::fs::create_dir_all(h.path("categories")).unwrap();
    std::fs::write(h.path("categories/index.json"), format!(r#"{{"source":"http://{origin}/","categories":[]}}"#)).unwrap();
    let (_m, base) = start(&h).await;
    let c = client();
    let v: Value = c.get(format!("{base}/api/categories")).send().await.unwrap().json().await.unwrap();
    let porn = v["lists"].as_array().unwrap().iter().find(|l| l["name"] == "porn").unwrap().clone();
    assert_eq!(porn["installed"], false);
    assert_eq!(porn["known"], true);

    let r = c.post(format!("{base}/api/categories/porn/update")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let v: Value = c.get(format!("{base}/api/categories")).send().await.unwrap().json().await.unwrap();
    let porn = v["lists"].as_array().unwrap().iter().find(|l| l["name"] == "porn").unwrap().clone();
    assert_eq!((porn["installed"].clone(), porn["count"].clone()), (json!(true), json!(2)));
    assert!(h.rt.categories.host_matches("www.bad.test", "porn"));
    // A category the source lacks reports the failure.
    let r = c.post(format!("{base}/api/categories/gambling/update")).send().await.unwrap();
    assert_eq!(r.status(), 502);
    assert_eq!(c.delete(format!("{base}/api/categories/porn")).send().await.unwrap().status(), 200);
    assert!(!h.rt.categories.host_matches("www.bad.test", "porn"));
}
