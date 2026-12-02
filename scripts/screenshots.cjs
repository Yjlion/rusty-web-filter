#!/usr/bin/env node
// Capture the management UI and the block page into screenshots/.
//
// Usage: node scripts/screenshots.cjs path/to/webfilter [outdir]
//
// Needs Playwright (`playwright` or `playwright-core`, resolvable via
// NODE_PATH) and a Chromium; set CHROMIUM=/path/to/chromium when Playwright's
// own browser is not installed. The binary runs in a temporary directory on
// ports 18000 (UI) and 18080 (proxy); a few requests are sent through the
// proxy so the logs and analytics pages have data. Needs internet access.
"use strict";
const { spawn, execFileSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

let pw;
try { pw = require("playwright"); } catch { pw = require("playwright-core"); }

const BIN = path.resolve(process.argv[2] || "target/debug/webfilter");
const OUT = path.resolve(process.argv[3] || "screenshots");
const UI = "http://127.0.0.1:18000";
const PROXY = "http://127.0.0.1:18080";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const policy = (name, extra) => ({
  name,
  source_ips: [],
  mitm: { mode: "exclude", sites: ["chase.com", "bankofamerica.com"] },
  url_filter: { enabled: true, mode: "blacklist", allow: [], block: [], categories: [], block_quic: true },
  safesearch: { enabled: true, block_images_tab: false, block_videos_tab: false, block_ai_tab: false, exclude: [], include_only: [] },
  text_classifier: { enabled: true, threshold: 0.8, exclude: [], include_only: [] },
  image_classifier: { enabled: false, action: "blur", threshold: 0.75, exclude: [], include_only: [] },
  block_page: { template: "default", message: "This content has been blocked by your network policy." },
  ...extra,
});

async function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wf-shots-"));
  for (const d of ["config", "policies"]) fs.mkdirSync(path.join(dir, d));
  fs.writeFileSync(path.join(dir, "config/settings.json"), JSON.stringify({
    proxy_listen: ["127.0.0.1:18080", "socks5@127.0.0.1:11080"],
    mgmt_host: "127.0.0.1", mgmt_port: 18000,
    cert_dir: `${dir}/certs`, policies_dir: `${dir}/policies`,
    categories_dir: `${dir}/categories`, logs_dir: `${dir}/logs`,
    adblock: { dir: `${dir}/adblock` },
  }, null, 2));
  const write = (n, p) => fs.writeFileSync(path.join(dir, "policies", n), JSON.stringify(p, null, 2));
  write("default.json", policy("default", {
    url_filter: { enabled: true, mode: "blacklist", allow: [], block: ["example.org", "example.net"], categories: [], block_quic: true },
  }));
  write("kids.json", policy("kids", {
    source_ips: ["192.168.1.50"], source_macs: ["aa:bb:cc:dd:ee:ff"],
    url_filter: { enabled: true, mode: "blacklist", allow: ["wikipedia.org", "khanacademy.org"], block: ["tiktok.com", "reddit.com"], categories: [], block_quic: true },
    youtube: { enabled: true, mode: "whitelist", channels: [], exclude: [], include_only: [], block_home: true, remove_comments: true, remove_recommendations: true },
    image_classifier: { enabled: true, action: "blur", threshold: 0.75, exclude: [], include_only: [] },
  }));
  write("guests.json", policy("guests", { source_ips: ["192.168.1.0/24"] }));

  const proc = spawn(BIN, ["run", "--settings", `${dir}/config/settings.json`], { stdio: "ignore" });
  let browser;
  try {
    for (let i = 0; i < 100; i++) {
      try { if ((await fetch(`${UI}/health`)).ok) break; } catch {}
      await sleep(200);
    }
    const ca = `${dir}/certs/ca.crt`;
    const curl = (...a) => { try { execFileSync("curl", ["-s", "-o", "/dev/null", "-m", "15", "-x", PROXY, "--cacert", ca, ...a]); } catch {} };
    for (const u of [
      "https://example.com/", "https://example.org/", "https://example.net/",
      "https://www.google.com/search?q=rust+programming", "https://www.bing.com/search?q=weather",
      "https://en.wikipedia.org/wiki/Rust_(programming_language)", "https://www.rust-lang.org/",
      "https://example.org/games", "https://github.com/", "https://duckduckgo.com/?q=news",
    ]) curl("--compressed", u);
    await sleep(1500);

    const exe = process.env.CHROMIUM || undefined;
    browser = await pw.chromium.launch({ executablePath: exe, args: ["--no-sandbox"] });
    fs.mkdirSync(OUT, { recursive: true });
    const shoot = async (file, url, { dark = false, proxy, full = false } = {}) => {
      const ctx = await browser.newContext({
        viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2,
        colorScheme: dark ? "dark" : "light", ignoreHTTPSErrors: !!proxy,
        proxy: proxy ? { server: proxy } : undefined,
      });
      await ctx.addInitScript((mode) => { try { localStorage.setItem("wf_theme", mode); localStorage.setItem("wf_lang", "en"); } catch {} }, dark ? "dark" : "light");
      const page = await ctx.newPage();
      await page.goto(url, { waitUntil: "networkidle" });
      await sleep(800);
      await page.screenshot({ path: path.join(OUT, file), fullPage: full });
      await ctx.close();
      console.log("wrote", file);
    };
    await shoot("dashboard.png", `${UI}/`);
    await shoot("dashboard-dark.png", `${UI}/`, { dark: true });
    await shoot("policies.png", `${UI}/policies.html`);
    await shoot("policy-editor.png", `${UI}/policy-editor.html?name=kids`);
    await shoot("policy-editor-dark.png", `${UI}/policy-editor.html?name=kids`, { dark: true });
    await shoot("logs.png", `${UI}/logs.html`);
    await shoot("analytics.png", `${UI}/analytics.html`);
    await shoot("settings.png", `${UI}/settings.html`);
    await shoot("tools.png", `${UI}/tools.html`);
    await shoot("block-page.png", "https://example.org/", { proxy: PROXY });
  } finally {
    if (browser) await browser.close();
    proc.kill("SIGTERM");
    await sleep(500);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

main().catch((e) => { console.error(e); process.exit(1); });
