//! Image-classifier evaluation harness (docs/research/classifiers.md).
//!
//!     cargo run -p webfilter-core --example eval_images -- --data DIR [--limit N]
//!
//! `DIR` holds `nsfw/`, `sfw/` and optionally `suggestive/` (scored and
//! reported separately: lingerie/swimwear-level content whose blocking is a
//! policy choice). The embedded MobileNetV2 runs once per frame; the weight
//! of the `sexy` class in the score is then swept offline. Prints ROC-AUC, precision/recall at fixed thresholds,
//! the best-F1 threshold and per-image latency (decode + CNN, one thread).
//! Nothing here ships in the binary.

use std::path::{Path, PathBuf};
use std::time::Instant;

use webfilter_core::classify::image as cls;

/// Raw model output of each sampled frame of one image.
struct Frames(Vec<cls::Scores>);

impl Frames {
    /// Max over frames, like the shipped classifier.
    fn score(&self, sexy: f64) -> f64 {
        self.0.iter().map(|s| s.porn + s.hentai + sexy * s.sexy).fold(0.0, f64::max)
    }
}

fn files(dir: &Path, limit: usize) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> =
        std::fs::read_dir(dir).map(|r| r.filter_map(|e| e.ok().map(|e| e.path())).collect()).unwrap_or_default();
    v.sort();
    v.truncate(limit);
    v
}

/// ROC-AUC via the rank-sum (Mann-Whitney) statistic; ties count half.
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
    v.sort_by(f64::total_cmp);
    v[((v.len() - 1) as f64 * q).round() as usize]
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (mut data, mut limit) = (None, usize::MAX);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--data" => data = args.next().map(PathBuf::from),
            "--limit" => limit = args.next().and_then(|s| s.parse().ok()).expect("--limit N"),
            _ => panic!("unknown argument {a}"),
        }
    }
    let data = data.expect("--data DIR");
    let t = Instant::now();
    cls::warm_up().unwrap();
    eprintln!("loaded embedded mobilenetv2 in {:?}", t.elapsed());

    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/testdata");
    let sets: Vec<Vec<PathBuf>> = vec![
        files(&data.join("nsfw"), limit),
        files(&data.join("sfw"), limit),
        files(&data.join("suggestive"), limit),
        vec![fixtures.join("nude.jpg"), fixtures.join("scene.jpg")],
    ];
    println!("images: nsfw {}, sfw {}, suggestive {}", sets[0].len(), sets[1].len(), sets[2].len());

    let mut lat = vec![];
    let mut undecodable = 0;
    let frames: Vec<Vec<Frames>> = sets
        .iter()
        .map(|set| {
            set.iter()
                .filter_map(|f| {
                    let bytes = std::fs::read(f).expect("read image");
                    let t = Instant::now();
                    let Some(fs) = cls::decode_frames(&bytes) else {
                        undecodable += 1;
                        return None;
                    };
                    let out = fs.iter().filter_map(|f| cls::predict(f).ok()).collect();
                    lat.push(t.elapsed().as_secs_f64() * 1000.0);
                    Some(Frames(out))
                })
                .collect()
        })
        .collect();
    println!(
        "latency ms (decode + CNN) p50 {:.1} p95 {:.1}, undecodable {undecodable}",
        pct(&mut lat.clone(), 0.5),
        pct(&mut lat, 0.95)
    );

    println!("\n## Sweep: weight of the sexy class");
    println!(
        "| sexy weight | AUC | best F1 (threshold) | SFW flagged at best | recall at <=2 % SFW (threshold) | suggestive flagged there | nude.jpg / scene.jpg |"
    );
    println!("|---|---|---|---|---|---|---|");
    {
        for sexy in [0.0, 0.25, 0.5, 1.0] {
            let sc: Vec<Vec<f64>> = frames.iter().map(|set| set.iter().map(|f| f.score(sexy)).collect()).collect();
            let (pos, neg, sug, fx) = (&sc[0], &sc[1], &sc[2], &sc[3]);
            let ts: Vec<f64> = (1..100).map(|i| i as f64 / 100.0).collect();
            let best = *ts.iter().max_by(|a, b| prf(pos, neg, **a).2.total_cmp(&prf(pos, neg, **b).2)).unwrap();
            // Lowest threshold (highest recall) that keeps SFW flagged <= 2 %.
            let op = ts.iter().copied().find(|t| rate(neg, *t) <= 0.02).unwrap_or(0.99);
            println!(
                "| {sexy:.2} | {:.4} | {:.3} ({best:.2}) | {:.1} % | {:.3} ({op:.2}) | {:.1} % | {:.3} / {:.3} |",
                auc(pos, neg),
                prf(pos, neg, best).2,
                rate(neg, best) * 100.0,
                prf(pos, neg, op).1,
                rate(sug, op) * 100.0,
                fx.first().copied().unwrap_or(f64::NAN),
                fx.get(1).copied().unwrap_or(f64::NAN),
            );
        }
    }

    let sexy = cls::SEXY_WEIGHT;
    let sc: Vec<Vec<f64>> = frames.iter().map(|set| set.iter().map(|f| f.score(sexy)).collect()).collect();
    let (pos, neg, sug) = (&sc[0], &sc[1], &sc[2]);
    println!("\n## As compiled (sexy weight {sexy}): AUC {:.4}", auc(pos, neg));
    println!("| threshold | precision | recall | F1 | SFW flagged | suggestive flagged |");
    println!("|---|---|---|---|---|---|");
    for t in [0.1, 0.2, 0.3, 0.4, 0.45, 0.5, 0.6, 0.7, 0.8, 0.9] {
        let (p, r, f) = prf(pos, neg, t);
        println!("| {t:.2} | {p:.3} | {r:.3} | {f:.3} | {:.1} % | {:.1} % |", rate(neg, t) * 100.0, rate(sug, t) * 100.0);
    }
}
