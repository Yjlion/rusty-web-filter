---
title: Optimisation and restructuring
parent: Research
nav_order: 2
---

# Optimisation and restructuring
{: .no_toc }

A survey of the code in December 2026 (v0.1.3). Nothing was benchmarked;
impact figures are estimates. Line numbers refer to v0.1.3. The theme: the
first version kept compatibility-driven shapes, mainly policies kept as strings and parsed again on
every request, global mutex-guarded caches, and stringly-typed state.

1. TOC
{:toc}

## Status

Done after v0.1.3: the neighbor scan and proxy-auth PBKDF2 are off the async
workers (section 1; category lists and large bodies remain), both bugs in
section 2, the TLS items in section 4, and the image verdict cache with
`memmem` (from section 7 and the classifier notes).

## Priorities

| # | Item | Impact | Effort |
|---|---|---|---|
| 1 | Blocking work on tokio worker threads (neighbor scan, PBKDF2, category load, large body parsing) | High: stalls every connection; one is a DoS | Small, local |
| 2 | Bugs found on the way (SOCKS UDP relay, no connection limit / header timeout) | Correctness | Small |
| 3 | `CompiledPolicy`, built once on reload | High on busy networks | Medium |
| 4 | Shared TLS server configs with session tickets; single-flight leaf cache | High for browsing latency | Small–medium |
| 5 | Per-request allocation and global locks (`Flow::host`, metrics, header clones) | Medium | Small each |
| 6 | Happy Eyeballs for direct connections | Tail latency on dual-stack | Medium |
| 7 | Body buffering copies and a global byte budget | Memory on small devices | Small |
| 8 | Start-up and binary size (NNEF model, adblock `debug-info`, feature trimming) | Start-up, size | Small–medium |
| 9 | Test-suite structure | Developer time | Small |
| 10 | Module layout and compatibility leftovers | Maintainability | Ongoing |

## 1. Blocking work on async threads

- **Neighbor table** (`neighbors.rs:149`): `lookup()` runs `ip neigh show`
  through `std::process::Command` every 30 s *on the request path, while
  holding a global mutex*. Every request of a policy using `source_macs` waits
  for it. Refresh in a background task and publish an
  `ArcSwap<HashMap<IpAddr, Mac>>`; on Linux read `/proc/net/arp` or netlink
  instead of spawning a process.
- **Proxy auth** (`addons/proxy_auth.rs:60`): `pwhash::verify` is PBKDF2 with
  200 000 iterations (`pwhash.rs:8`), run inline. Only successes are cached,
  so a client sending wrong passwords blocks a worker for 50–300 ms per try.
  Move it to `spawn_blocking`, add a short negative cache and a per-client
  rate limit.
- **Category lists** (`categories/mod.rs:167`): the first lookup after start
  or after a file change reads, decompresses and hashes the whole list inline;
  concurrent requests each rebuild it. Build in the background like the adblock
  store does, keep serving the old set, preload referenced categories in
  `Runtime::reload_policies`.
- **Large bodies**: `addons/youtube.rs:212-330` parses and re-serialises
  multi-MB JSON and makes 2–3 lossy UTF-8 copies of `/watch` pages;
  `addons/adblock.rs:128-148` runs cosmetic selector regexes and a
  lowercase-copy scan over whole pages; `adblock/mod.rs:343` parses and gzips
  32 MB lists on the runtime. Move these into `spawn_blocking`, use
  `regex::bytes` and `memchr::memmem`.

## 2. Bugs found on the way

- **SOCKS5 UDP** (`proxy/socks.rs:263-285`): the per-destination reply task
  exits after 120 s idle but the `sessions` entry stays, so later datagrams to
  that destination go out and their replies are never relayed back. Remove the
  entry when the task ends (or give the entry the timeout). The `Forward` path
  also awaits DNS inline per packet, holding up the association.
- **Listeners** (`proxy/listeners.rs:102`): no limit on concurrent
  connections and no header-read timeout on the hyper servers (slowloris).
  Add a connection semaphore and `header_read_timeout`.

## 3. Compile policies once

`state/policy_match.rs:66-170` parses every `source_ips` entry and CIDR per
request; `schedule.rs:100-125` formats and re-parses `"HH:MM"` strings;
`proxy/matching.rs:52` (`fnmatch`) takes a global mutex and allocates a
`String` per call even on a cache hit, clearing the whole cache at 4096;
domain lists are scanned linearly with a `format!(".{d}")` per entry
(`matching.rs:165`, `state/mod.rs:305`, `safesearch.rs:129`, `youtube.rs:35`,
`proxy/mod.rs:28`); `hostgate.rs:31` and `categories/mod.rs:204` clone the
category names per request; `addons/adblock.rs` clones its config ~3 times per
flow and `AdblockStore::engine` builds a sorted key under a global lock.

Build a `CompiledPolicy` next to each `Arc<Policy>` in
`Runtime::reload_policies`:

- parsed `IpNet`s (a prefix trie if lists are long), schedules as minute
  ranges, lowercased user-agent tokens;
- domain lists as `HashSet`s probed per host label suffix: O(labels), no
  allocation;
- URL patterns compiled once (exact/prefix/suffix enum, or a `RegexSet`);
- resolved `Arc<DomainSet>` handles for categories and the adblock engine.

Replace zero-value habits (`policy_index: i64 = -1`, empty strings for
"unset") with `Option`. Optionally memoise the policy choice per
`(client_ip, minute, generation)`.

## 4. TLS

- **No session resumption** (`proxy/engine.rs:527`, `certs.rs:344`): a new
  `rustls::ServerConfig` is built per intercepted connection, each with its own
  session cache and no ticketer, so browsers never resume. Keep a few shared
  configs keyed by ALPN set, with a `Ticketer` and a shared session cache;
  resolve the leaf by SNI through a `ResolvesServerCert`. Build per-connection
  only when SNI is missing.
- **Leaf cache** (`certs.rs:262-277`): `RwLock<HashMap>` cleared entirely at
  10 000 entries, no single-flight, so a page opening 6 connections to a new
  host signs 6 certificates. Use `moka` (already in the tree via hickory) with
  capacity, TTL and `get_with`. The leaf key is already a shared ECDSA P-256
  key, good. Drop `KeyEncipherment` from EC leaf key usage (`certs.rs:296`).
- **Client configs** (`proxy/upstream.rs:384,396`): built per WebSocket/raw
  TLS relay; make them shared statics so client-side resumption works.

## 5. Per-request allocation and locks

- `Flow::host()` (`proxy/flow.rs:122`) allocates a normalised `String` and is
  called 10+ times per flow: compute once. Store `client_ip` as `IpAddr`.
- `metrics::inc` (`metrics.rs:40`) takes a global mutex and allocates a
  label `Vec<String>` on every request. Look up with borrowed keys first, or
  hand out cached `Arc<AtomicU64>` per label set.
- `wf_action`, `wf_component`, `HostVerdict.reason` and `RequestEntry`
  (`addons/basic.rs:197-220`, ~9 `String`s per request) are string
  constants: use enums / `&'static str`, `Arc<str>` for policy names.
- `engine.rs:360` clones the whole request `HeaderMap` for later hooks; keep
  only what they read.
- `addons/text.rs:193` and `addons/image.rs:116` clone their config twice per
  flow: borrow it, clone only into `spawn_blocking`.
- `#[async_trait]` on ~13 addons × 2–3 hooks boxes ~30 futures per request,
  most no-ops. The pipeline order is fixed (`app.rs`), so an enum or static
  dispatch, or sync hooks with async only where needed (DoH, text, image),
  removes them and the `async-trait` dependency.
- DoH verdict cache (`dns.rs:188-213`): allocating keys, no single-flight
  (a page with N subresources fires N lookups for the same name), cleared at
  50 000 entries, block addresses parsed per answer. Use `moka` with TTLs and
  `get_with`.
- `Runtime::settings()/policies()` use `load_full()`; `load()` guards
  suffice on hot paths.

## 6. Upstream connections

`connect_direct` (`proxy/upstream.rs:295`) tries addresses one by one,
IPv4 first, each with the full 15 s timeout: one blackholed address costs 15 s,
four cost a minute. Implement Happy Eyeballs (RFC 8305: interleave families,
start the next attempt after ~250 ms). The parent-proxy CONNECT reply is read
a byte per syscall (`:267`); buffer it. The hyper client pool and hickory's
DNS cache are fine. `Engine::client()` (`engine.rs:156`) is unused.

## 7. Bodies

- `body.rs:122` (`decode`) copies compressed input and never pre-sizes
  output; `body.rs:73` grows from empty. Reserve from `Content-Length` and
  keep `Bytes` for identity bodies.
- Decoded bodies may reach 96 MB (`MAX_INSPECT_BYTES * 4`) with no global
  limit; a few large pages at once can exhaust a Raspberry Pi. Add a global
  byte budget (semaphore of bytes) for buffered bodies.
- Text scoring (`textbayes.rs:122`, `profanity.rs:394`) allocates a joined
  string for every n-gram tried at every token; hash token slices or use a
  token trie, and score only the first few hundred KB of visible text. The
  Unicode `\b` in `ADULT_KEYWORDS` forces the slow regex engine on non-ASCII
  pages: use Aho-Corasick.
- `addons/image.rs:110` scans with `windows()`: use `memchr::memmem`.
- ICAP (`proxy/icap.rs`) copies bodies 4–5 times as `Vec<u8>`; use `Bytes`
  end to end.

## 8. Start-up, size and dependencies

- The 8.6 MB ONNX model is parsed and optimised by tract at every start.
  Converting it to NNEF/OPL at build time could drop `tract-onnx`, `prost`
  and parts of `rayon`, saving several MB and most of the warm-up.
- `adblock` with the `debug-info` feature keeps every raw rule in memory
  (likely tens of MB with EasyList + EasyPrivacy) only for block-reason text;
  `CompiledEngine::compile` (`adblock/mod.rs:116`) parses each list twice.
- `serde_json/preserve_order` makes every `Value` an `IndexMap`; check it is
  needed beyond settings round-tripping.
- `tokio`, `hyper`, `hyper-util` use `full`; trim to the features used.
- Duplicate crate versions in `Cargo.lock`: `parking_lot` 0.12/0.13 (with
  `lock_api`, `parking_lot_core`), `nom` 7/8, `thiserror` 1/2, `syn` 2/3,
  `miniz_oxide`, `itertools`, `hashbrown`, `nix`, `netlink-packet-route`,
  `windows-sys` ×3. Most come from upstream crates; aligning our own
  `parking_lot` and dropping `async-trait` removes some. Run
  `cargo tree -d` after each dependency bump.

## 9. Tests

Five integration-test binaries in `crates/core/tests/` each link the whole
crate (tract included). Merging them into one `tests/it/main.rs` with modules
is usually the biggest `cargo test` speed-up. Each `Harness`
(`tests/common/mod.rs:46`) creates a CA, a SQLite writer, watchers and the
adblock refresher; share what can be shared.

## 10. Structure and compatibility leftovers

- Settings handling is split across `config`, `settingsvc` and `models`;
  `models/settings.rs:400-440` copies 40 fields by hand that the existing
  macro could generate. `GlobalSettings` deserialises via `serde_json::Value`
  then `from_value` (parsed twice).
- `macutil.rs` belongs in `neighbors`; `proxy::matching` and `hostgate` are
  filtering, not proxy, code.
- Fields kept only so old files round-trip (`text_classifier_model_path`,
  `disable_tray`, `settings.rs:382-386`) could be replaced by a
  `#[serde(flatten)] extra` map that preserves unknown keys.
- `Result<_, String>` everywhere is an untyped error; `thiserror` is already a
  dependency for typed errors.
- Logstore is in good shape (writer thread, 512-row transactions, cached
  statements, WAL). Remaining: a covering index `(ts, client_ip, action)` for
  per-device analytics (`read.rs:150`), a small reader pool, and streaming
  exports instead of loading all rows (`rows_in_range`).

## Suggested sequence

1. Fix the blocking calls and the two bugs (items 1–2): small PRs, big effect.
2. `CompiledPolicy` (3).
3. Shared TLS configs with tickets, `moka` leaf cache (4).
4. Per-request allocations, enums, lock-free metrics (5).
5. Body budget and copies (7), Happy Eyeballs (6).
6. Merge test binaries, NNEF model, feature trimming (8–9).

Measure before and after: add a `criterion` bench for policy matching and a
load test (e.g. `oha` through the proxy against a local origin) so each step
has a number.
