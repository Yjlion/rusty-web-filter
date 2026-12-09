//! Text-classifier evaluation harness (docs/research/classifiers.md).
//!
//!     cargo run -p webfilter-core --example eval_text -- \
//!         --data DIR [--bert DIR] [--limit N] [--positive-label nsfw]
//!         [--models model.onnx,model_int8.onnx] [--each]
//!
//! `DIR` holds `nsfw/` (or `pos/`), `sfw/` (or `neg/`) and optionally
//! `hard/` (benign but sensitive pages: health, sex education, art; only
//! false positives are counted), one UTF-8 text per file. With `--each`,
//! every subdirectory of `DIR` is such a set (one per language, named by
//! its code) and a summary table per scorer is printed; the profanity word
//! list of that language is scored too. `--positive-label` names the BERT
//! label that means "flag" (`labels.json`), e.g. `toxic`. Compares the shipped pipeline (keyword prefilter
//! and Naive Bayes, `addons::text::classify`) with a BERT-family sequence
//! classifier exported by tools/hf_text_to_onnx.py (`model.onnx`, optionally
//! `model_int8.onnx`, `tokenizer.json`, `labels.json`), run by tract. Long
//! texts are split into 512-token windows (64 overlap); the score is the
//! max over the first four. Nothing here ships in the binary.

use std::path::{Path, PathBuf};
use std::time::Instant;

use tract_onnx::prelude::*;
use webfilter_core::addons::text;

const WINDOW: usize = 510; // + [CLS] and [SEP]
const STRIDE: usize = WINDOW - 64;
const MAX_WINDOWS: usize = 4;
/// The shipped default `text_classifier.threshold`.
const BAYES_THRESHOLD: f64 = 0.8;

struct Bert {
    name: String,
    plan: Arc<TypedRunnableModel>,
    tok: Arc<tokenizers::Tokenizer>,
    cls: i64,
    sep: i64,
    /// Index of the positive label in the logits.
    pos: usize,
    /// Fixed sequence length (inputs padded, mask 0) when the graph cannot
    /// be analysed with a symbolic one.
    fixed: Option<usize>,
}

impl Bert {
    fn load(dir: &Path, file: &str, positive: &str) -> Option<Bert> {
        let path = dir.join(file);
        if !path.exists() {
            return None;
        }
        let t = Instant::now();
        // Symbol names of the dynamic axes: tools/hf_text_to_onnx.py uses
        // (b, s), Optimum exports (batch_size, sequence_length). Quantised
        // graphs keep them in their value_info, so the input facts must use
        // the same names.
        let names = {
            let raw = std::fs::read(&path).unwrap_or_default();
            let has = |n: &str| raw.windows(n.len()).any(|w| w == n.as_bytes());
            if has("sequence_length") { ("batch_size", "sequence_length") } else { ("b", "s") }
        };
        let load = |fixed: Option<usize>| -> TractResult<_> {
            let mut m = tract_onnx::onnx().model_for_path(&path)?;
            let (b, s) = (m.symbols.sym(names.0), m.symbols.sym(names.1));
            let fact = match fixed {
                Some(n) => i64::fact([1, n]),
                None => i64::fact([b.to_dim(), s.to_dim()]),
            };
            m.set_input_fact(0, fact.clone().into())?;
            m.set_input_fact(1, fact.into())?;
            m.into_optimized()?.into_runnable()
        };
        let (plan, fixed) = match load(None) {
            Ok(p) => (p, None),
            Err(e) => {
                println!("{file}: symbolic sequence length fails ({e:#}); padding to {}", WINDOW + 2);
                match load(Some(WINDOW + 2)) {
                    Ok(p) => (p, Some(WINDOW + 2)),
                    Err(e) => {
                        println!("{file}: tract cannot run it: {e:#}");
                        return None;
                    }
                }
            }
        };
        eprintln!("loaded {} in {:?}", path.display(), t.elapsed());
        let tok = tokenizers::Tokenizer::from_file(dir.join("tokenizer.json")).expect("tokenizer.json");
        let labels: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("labels.json")).unwrap()).unwrap();
        let pos = labels["labels"]
            .as_array()
            .unwrap()
            .iter()
            .position(|l| l == positive)
            .unwrap_or_else(|| panic!("no {positive:?} label in {}", labels["labels"]));
        let id = |t: &str| tok.token_to_id(t).expect(t) as i64;
        Some(Bert { name: file.into(), cls: id("[CLS]"), sep: id("[SEP]"), plan, tok: Arc::new(tok), pos, fixed })
    }

    /// P(positive label), max over windows; also the number of windows run.
    fn score(&self, text: &str) -> (f64, usize) {
        let enc = self.tok.encode(text, false).expect("tokenize");
        let ids: Vec<i64> = enc.get_ids().iter().map(|i| *i as i64).collect();
        let mut best: f64 = 0.0;
        let mut n = 0;
        let mut start = 0;
        loop {
            let end = (start + WINDOW).min(ids.len());
            let mut w = Vec::with_capacity(end - start + 2);
            w.push(self.cls);
            w.extend_from_slice(&ids[start..end]);
            w.push(self.sep);
            let mut mask = vec![1i64; w.len()];
            if let Some(n) = self.fixed {
                w.resize(n, 0);
                mask.resize(n, 0);
            }
            let len = w.len();
            let input: Tensor = tract_ndarray::Array2::from_shape_vec((1, len), w).unwrap().into();
            let mask: Tensor = tract_ndarray::Array2::from_shape_vec((1, len), mask).unwrap().into();
            let out = self.plan.run(tvec!(input.into(), mask.into())).expect("run");
            let l: Vec<f32> = out[0].to_plain_array_view::<f32>().unwrap().iter().copied().collect();
            let m = l.iter().copied().fold(f32::MIN, f32::max);
            let z: f32 = l.iter().map(|x| (x - m).exp()).sum();
            best = best.max(((l[self.pos] - m).exp() / z) as f64);
            n += 1;
            if end >= ids.len() || n >= MAX_WINDOWS {
                break;
            }
            start += STRIDE;
        }
        (best, n)
    }
}

fn files(dir: &Path, limit: usize) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> =
        std::fs::read_dir(dir).map(|r| r.filter_map(|e| e.ok().map(|e| e.path())).collect()).unwrap_or_default();
    v.sort();
    v.truncate(limit);
    v
}

/// First line of a hard-negative file (the fetch script does not store
/// titles; the first sentence names the subject).
fn label(p: &Path) -> String {
    let t = std::fs::read_to_string(p).unwrap_or_default();
    t.split(['.', '\n']).next().unwrap_or("").chars().take(70).collect()
}

fn auc(pos: &[f64], neg: &[f64]) -> f64 {
    let mut n = 0.0;
    for p in pos {
        for q in neg {
            n += if p > q {
                1.0
            } else if p == q {
                0.5
            } else {
                0.0
            };
        }
    }
    n / (pos.len() * neg.len()) as f64
}

fn rate(v: &[f64], t: f64) -> f64 {
    v.iter().filter(|s| **s >= t).count() as f64 / v.len().max(1) as f64
}

fn prf(pos: &[f64], neg: &[f64], t: f64) -> (f64, f64, f64) {
    let tp = pos.iter().filter(|s| **s >= t).count() as f64;
    let fp = neg.iter().filter(|s| **s >= t).count() as f64;
    let p = if tp + fp > 0.0 { tp / (tp + fp) } else { 1.0 };
    let r = tp / pos.len() as f64;
    let f = if p + r > 0.0 { 2.0 * p * r / (p + r) } else { 0.0 };
    (p, r, f)
}

fn pct(v: &mut [f64], q: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(f64::total_cmp);
    v[((v.len() - 1) as f64 * q).round() as usize]
}

fn report(name: &str, sets: &[Vec<f64>], lat: &mut [f64], default_t: f64, extra: &str, hard_files: &[PathBuf]) {
    let (pos, neg, hard) = (&sets[0], &sets[1], &sets[2]);
    let ts: Vec<f64> = (1..100).map(|i| i as f64 / 100.0).collect();
    let best = *ts.iter().max_by(|a, b| prf(pos, neg, **a).2.total_cmp(&prf(pos, neg, **b).2)).unwrap();
    println!("\n## {name}");
    println!(
        "AUC {:.4}  best F1 {:.3} at {best:.2}  latency ms/doc p50 {:.2} p95 {:.2} {extra}",
        auc(pos, neg),
        prf(pos, neg, best).2,
        pct(&mut lat.to_vec(), 0.5),
        pct(lat, 0.95)
    );
    println!("| threshold | precision | recall | F1 | SFW flagged | hard negatives flagged |");
    println!("|---|---|---|---|---|---|");
    let mut list = vec![0.2, 0.5, 0.8, 0.9, 0.95];
    for t in [default_t, best] {
        if !list.contains(&t) {
            list.push(t);
        }
    }
    list.sort_by(f64::total_cmp);
    for t in list {
        let (p, r, f) = prf(pos, neg, t);
        let mark = if t == best {
            " (best F1)"
        } else if t == default_t {
            " (default)"
        } else {
            ""
        };
        println!("| {t:.2}{mark} | {p:.3} | {r:.3} | {f:.3} | {:.1} % | {:.1} % |", rate(neg, t) * 100.0, rate(hard, t) * 100.0);
    }
    let flagged: Vec<String> =
        hard.iter().zip(hard_files).filter(|(s, _)| **s >= default_t).map(|(s, f)| format!("{s:.2} {}", label(f))).collect();
    println!("hard negatives flagged at {default_t}: {flagged:#?}");
}

/// One labelled set: positives, negatives, hard negatives (files and texts).
struct Set {
    name: String,
    paths: Vec<Vec<PathBuf>>,
    texts: Vec<Vec<String>>,
}

impl Set {
    fn load(dir: &Path, limit: usize) -> Set {
        let pick =
            |names: &[&str]| names.iter().map(|n| dir.join(n)).find(|d| d.is_dir()).map(|d| files(&d, limit)).unwrap_or_default();
        let paths = vec![pick(&["nsfw", "pos"]), pick(&["sfw", "neg"]), pick(&["hard"])];
        let texts = paths.iter().map(|ps| ps.iter().map(|p| std::fs::read_to_string(p).expect("read text")).collect()).collect();
        let name = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        Set { name, paths, texts }
    }
}

/// Scores per set (pos, neg, hard), latency per document, latency per full
/// window (BERT only).
type Scored = (Vec<Vec<f64>>, Vec<f64>, Vec<f64>);

/// A named scorer with its default threshold (`--each`).
type Scorer<'a> = (String, f64, Box<dyn Fn(&Set) -> Scored + 'a>);

fn score_with(set: &Set, mut f: impl FnMut(&str) -> (f64, Option<f64>)) -> Scored {
    let (mut lat, mut per_window) = (vec![], vec![]);
    let scores = set
        .texts
        .iter()
        .map(|v| {
            v.iter()
                .map(|t| {
                    let started = Instant::now();
                    let (s, window_ms) = f(t);
                    lat.push(started.elapsed().as_secs_f64() * 1000.0);
                    per_window.extend(window_ms);
                    s
                })
                .collect()
        })
        .collect();
    (scores, lat, per_window)
}

/// Shipped pipeline: keyword prefilter decides alone at >= 1.0, else the
/// Bayes probability (texts under 100 chars are never blocked).
fn shipped(t: &str) -> (f64, Option<f64>) {
    let v = text::classify(t, BAYES_THRESHOLD);
    (if v.keyword >= 1.0 { 1.0 } else { v.ml.unwrap_or(0.0) }, None)
}

fn bert_scorer(b: &Bert) -> impl FnMut(&str) -> (f64, Option<f64>) + '_ {
    |t| {
        let started = Instant::now();
        let (s, n) = b.score(t);
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let full = b.tok.encode(t, false).map(|e| e.len() >= WINDOW).unwrap_or(false);
        (s, full.then_some(ms / n as f64))
    }
}

/// One summary row per set (`--each`).
fn summary_row(set: &str, scores: &[Vec<f64>], default_t: f64) -> String {
    let (pos, neg) = (&scores[0], &scores[1]);
    let ts: Vec<f64> = (1..100).map(|i| i as f64 / 100.0).collect();
    let best = *ts.iter().max_by(|a, b| prf(pos, neg, **a).2.total_cmp(&prf(pos, neg, **b).2)).unwrap();
    let (p, r, f) = prf(pos, neg, default_t);
    format!(
        "| {set} | {}/{} | {:.3} | {p:.3} | {r:.3} | {f:.3} | {:.1} % | {:.3} at {best:.2} |",
        pos.len(),
        neg.len(),
        auc(pos, neg),
        rate(neg, default_t) * 100.0,
        prf(pos, neg, best).2
    )
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (mut data, mut bert, mut limit) = (None, None, usize::MAX);
    let mut positive = "nsfw".to_string();
    let mut models = "model.onnx,model_int8.onnx".to_string();
    let mut each = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--data" => data = args.next().map(PathBuf::from),
            "--bert" => bert = args.next().map(PathBuf::from),
            "--limit" => limit = args.next().and_then(|s| s.parse().ok()).expect("--limit N"),
            "--positive-label" => positive = args.next().expect("--positive-label NAME"),
            "--models" => models = args.next().expect("--models a.onnx,b.onnx"),
            "--each" => each = true,
            _ => panic!("unknown argument {a}"),
        }
    }
    let data = data.expect("--data DIR");
    let berts: Vec<Bert> = match &bert {
        Some(dir) => models.split(',').filter_map(|f| Bert::load(dir, f.trim(), &positive)).collect(),
        None => vec![],
    };
    if each {
        return main_each(&data, limit, &berts);
    }
    let set = Set::load(&data, limit);
    let sets = &set.texts;
    println!("texts: positive {}, negative {}, hard {}", sets[0].len(), sets[1].len(), sets[2].len());

    let (scores, mut lat, _) = score_with(&set, shipped);
    report("keyword prefilter + Naive Bayes (shipped)", &scores, &mut lat, BAYES_THRESHOLD, "", &set.paths[2]);

    for b in &berts {
        let (scores, mut lat, mut per_window) = score_with(&set, bert_scorer(b));
        let extra = format!("(full 512-token window p50 {:.1} ms)", pct(&mut per_window, 0.5));
        let dir = bert.as_ref().unwrap();
        report(&format!("BERT {} ({})", dir.display(), b.name), &scores, &mut lat, 0.5, &extra, &set.paths[2]);
    }
}

/// `--each`: every subdirectory is a set; one summary table per scorer.
fn main_each(data: &Path, limit: usize, berts: &[Bert]) {
    let mut dirs: Vec<PathBuf> =
        std::fs::read_dir(data).expect("--data DIR").filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_dir()).collect();
    dirs.sort();
    let sets: Vec<Set> = dirs.iter().map(|d| Set::load(d, limit)).filter(|s| !s.texts[0].is_empty()).collect();
    let header =
        "| set | pos/neg | AUC | precision | recall | F1 | negatives flagged | best F1 |\n|---|---|---|---|---|---|---|---|";
    let pooled = |rows: &mut Vec<String>, all: &[Vec<Vec<f64>>], t: f64| {
        let mut p = vec![vec![]; 3];
        for s in all {
            for i in 0..3 {
                p[i].extend_from_slice(&s[i]);
            }
        }
        rows.push(summary_row("**all**", &p, t));
    };

    let mut scorers: Vec<Scorer<'_>> = vec![
        ("keyword prefilter + Naive Bayes (shipped)".into(), BAYES_THRESHOLD, Box::new(|s: &Set| score_with(s, shipped))),
        (
            "profanity word list of the set's language (score = any match)".into(),
            0.5,
            Box::new(|s: &Set| {
                let m = webfilter_core::classify::profanity::Matcher::for_languages(std::slice::from_ref(&s.name), &[]);
                score_with(s, |t| (if m.contains(t) { 1.0 } else { 0.0 }, None))
            }),
        ),
    ];
    for b in berts {
        scorers.push((format!("BERT {}", b.name), 0.5, Box::new(move |s: &Set| score_with(s, bert_scorer(b)))));
    }
    for (name, t, f) in &scorers {
        let (mut rows, mut all, mut lat, mut win) = (vec![], vec![], vec![], vec![]);
        for s in &sets {
            let (scores, l, w) = f(s);
            rows.push(summary_row(&s.name, &scores, *t));
            all.push(scores);
            lat.extend(l);
            win.extend(w);
        }
        pooled(&mut rows, &all, *t);
        println!("\n## {name} (threshold {t})");
        println!(
            "latency ms/doc p50 {:.2} p95 {:.2}; full 512-token window p50 {:.1} ms",
            pct(&mut lat.clone(), 0.5),
            pct(&mut lat, 0.95),
            pct(&mut win, 0.5)
        );
        println!("{header}\n{}", rows.join("\n"));
    }
}
