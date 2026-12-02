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
