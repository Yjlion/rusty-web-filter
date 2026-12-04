//! Image-classifier evaluation harness (docs/research/classifiers.md).
//!
//!     cargo run -p webfilter-core --example eval_images -- \
//!         --data DIR [--marqo model.onnx] [--limit N]
//!
//! `DIR` holds `nsfw/`, `sfw/` and optionally `suggestive/` (scored and
//! reported separately: lingerie/swimwear-level content whose blocking is a
//! policy choice). Prints ROC-AUC, precision/recall at fixed thresholds, the
//! best-F1 threshold and per-image latency (decode included, one thread) for
//! the embedded MobileNetV2 (with and without the skin prefilter) and, when
//! given, a timm ViT exported by tools/timm_to_onnx.py
//! (Marqo/nsfw-image-detection-384: 384², mean/std 0.5, logits [NSFW, SFW]).
//! Nothing here ships in the binary.

use std::path::{Path, PathBuf};
use std::time::Instant;

use image::RgbaImage;
use image::imageops::FilterType;
use tract_onnx::prelude::*;
use webfilter_core::classify::image as cls;

type Plan = Arc<TypedRunnableModel>;

struct Vit {
    plan: Plan,
    dim: u32,
    crop: bool,
}

impl Vit {
    fn load(path: &Path, dim: u32) -> Plan {
        let t = Instant::now();
        let plan = tract_onnx::onnx()
            .model_for_path(path)
            .and_then(|m| m.with_input_fact(0, f32::fact([1, 3, dim as usize, dim as usize]).into()))
            .and_then(|m| m.into_optimized())
            .and_then(|m| m.into_runnable())
            .expect("load ONNX model");
        eprintln!("loaded {} in {:?}", path.display(), t.elapsed());
        plan
    }

    /// timm eval transform: bicubic resize (shorter side, then centre crop
    /// when `crop`; plain stretch otherwise), (x - 0.5) / 0.5.
    fn score(&self, img: &RgbaImage) -> f64 {
        let d = self.dim;
        let small = if self.crop {
            let (w, h) = img.dimensions();
            let s = d as f64 / w.min(h) as f64;
            let (rw, rh) = (((w as f64 * s).round() as u32).max(d), ((h as f64 * s).round() as u32).max(d));
            let r = image::imageops::resize(img, rw, rh, FilterType::CatmullRom);
            image::imageops::crop_imm(&r, (rw - d) / 2, (rh - d) / 2, d, d).to_image()
        } else {
            image::imageops::resize(img, d, d, FilterType::CatmullRom)
        };
        let plane = (d * d) as usize;
        let mut x = vec![0f32; 3 * plane];
        for (i, p) in small.pixels().enumerate() {
            for c in 0..3 {
                x[c * plane + i] = p[c] as f32 / 127.5 - 1.0;
            }
        }
        let input: Tensor = tract_ndarray::Array4::from_shape_vec((1, 3, d as usize, d as usize), x).unwrap().into();
        let out = self.plan.run(tvec!(input.into())).expect("run");
        let v: Vec<f32> = out[0].to_plain_array_view::<f32>().unwrap().iter().copied().collect();
        // softmax over [NSFW, SFW]
        let m = v[0].max(v[1]);
        let (a, b) = ((v[0] - m).exp(), (v[1] - m).exp());
        (a / (a + b)) as f64
    }
}

enum Scorer {
    MobileNet,
    MobileNetRaw,
    Vit(Vit),
}

impl Scorer {
    fn name(&self) -> String {
        match self {
            Scorer::MobileNet => "mobilenetv2 (prefilter, as shipped)".into(),
            Scorer::MobileNetRaw => "mobilenetv2 (no prefilter)".into(),
            Scorer::Vit(v) => format!("marqo vit-tiny@{} ({})", v.dim, if v.crop { "centre crop" } else { "stretch" }),
        }
    }

    /// Max over sampled frames, like the shipped classifier. None = undecodable.
    fn score(&self, bytes: &[u8]) -> Option<f64> {
        match self {
            Scorer::MobileNet => cls::score_detailed(bytes).map(|s| s.nsfw()),
            Scorer::MobileNetRaw => {
                cls::decode_frames(bytes)?.iter().map(|f| cls::predict(f).ok().map(|s| s.nsfw())).max_by(cmp_opt)?
            }
            Scorer::Vit(v) => cls::decode_frames(bytes)?.iter().map(|f| v.score(f)).max_by(f64::total_cmp),
        }
    }
}

fn cmp_opt(a: &Option<f64>, b: &Option<f64>) -> std::cmp::Ordering {
    a.unwrap_or(-1.0).total_cmp(&b.unwrap_or(-1.0))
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
    let (mut data, mut marqo, mut limit) = (None, None, usize::MAX);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--data" => data = args.next().map(PathBuf::from),
            "--marqo" => marqo = args.next().map(PathBuf::from),
            "--limit" => limit = args.next().and_then(|s| s.parse().ok()).expect("--limit N"),
            _ => panic!("unknown argument {a}"),
        }
    }
    let data = data.expect("--data DIR");
    let t = Instant::now();
    cls::warm_up().unwrap();
    eprintln!("loaded embedded mobilenetv2 in {:?}", t.elapsed());

    let mut scorers = vec![Scorer::MobileNet, Scorer::MobileNetRaw];
    if let Some(p) = &marqo {
        let plan = Vit::load(p, 384);
        scorers.push(Scorer::Vit(Vit { plan: plan.clone(), dim: 384, crop: true }));
        scorers.push(Scorer::Vit(Vit { plan, dim: 384, crop: false }));
    }

    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/testdata");
    let sets: Vec<(&str, Vec<PathBuf>)> = vec![
        ("nsfw", files(&data.join("nsfw"), limit)),
        ("sfw", files(&data.join("sfw"), limit)),
        ("suggestive", files(&data.join("suggestive"), limit)),
        ("fixtures", vec![fixtures.join("nude.jpg"), fixtures.join("scene.jpg")]),
    ];
    let bytes: Vec<Vec<Vec<u8>>> =
        sets.iter().map(|(_, fs)| fs.iter().map(|f| std::fs::read(f).expect("read image")).collect()).collect();
    println!("images: nsfw {}, sfw {}, suggestive {}", sets[0].1.len(), sets[1].1.len(), sets[2].1.len());

    for sc in &scorers {
        let mut lat = vec![];
        let mut scores: Vec<Vec<f64>> = vec![];
        let mut undecodable = 0;
        for set in &bytes {
            let mut v = vec![];
            for b in set {
                let t = Instant::now();
                match sc.score(b) {
                    Some(s) => v.push(s),
                    None => undecodable += 1,
                }
                lat.push(t.elapsed().as_secs_f64() * 1000.0);
            }
            scores.push(v);
        }
        let (pos, neg, sug, fx) = (&scores[0], &scores[1], &scores[2], &scores[3]);
        println!("\n## {}", sc.name());
        println!(
            "AUC {:.4}  latency ms p50 {:.1} p95 {:.1}  undecodable {undecodable}  fixtures nude {:.3} scene {:.3}",
            auc(pos, neg),
            pct(&mut lat.clone(), 0.5),
            pct(&mut lat, 0.95),
            fx.first().copied().unwrap_or(f64::NAN),
            fx.get(1).copied().unwrap_or(f64::NAN),
        );
        println!("| threshold | precision | recall | F1 | SFW flagged | suggestive flagged |");
        println!("|---|---|---|---|---|---|");
        let mut ts: Vec<f64> = vec![0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.7, 0.9];
        let best = (1..100).map(|i| i as f64 / 100.0).max_by(|a, b| prf(pos, neg, *a).2.total_cmp(&prf(pos, neg, *b).2)).unwrap();
        ts.push(best);
        for t in ts {
            let (p, r, f) = prf(pos, neg, t);
            let fpr = neg.iter().filter(|s| **s >= t).count() as f64 / neg.len().max(1) as f64;
            let sg = sug.iter().filter(|s| **s >= t).count() as f64 / sug.len().max(1) as f64;
            let mark = if t == best { " (best F1)" } else { "" };
            println!("| {t:.2}{mark} | {p:.3} | {r:.3} | {f:.3} | {:.1}% | {:.1}% |", fpr * 100.0, sg * 100.0);
        }
    }
}
