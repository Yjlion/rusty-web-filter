//! NSFW image classifier: GantMan/nsfw_model (MobileNetV2 1.4@224, MIT) as
//! a standard ONNX graph (assets/nsfw224.onnx, rebuilt from the original
//! fp16 weights by tools/modelbin_to_onnx.py) executed by tract.
//!
//! A cheap skin-tone prefilter short-circuits images with almost no skin.
//! Animated GIF/WebP are scored on several frames, not just the first.

use std::io::Cursor;
use std::sync::{LazyLock, OnceLock};
use std::time::{Duration, Instant};

use image::{AnimationDecoder, DynamicImage, ImageFormat, RgbaImage};
use sha2::{Digest, Sha256};
use tract_onnx::prelude::*;

use crate::metrics;

static MODEL_ONNX: &[u8] = include_bytes!("../../../../assets/nsfw224.onnx");
const DIM: usize = 224;
const SEXY_WEIGHT: f64 = 0.5;
const PREFILTER_SKIN_RATIO: f64 = 0.07;
const MAX_FRAMES: usize = 3;
const FRAME_STRIDE: usize = 4;
/// Refuse to decode absurdly large images (decompression bombs).
const MAX_PIXELS: u64 = 40_000_000;
/// Identifies the embedded model in score-cache keys, so a model change
/// never serves a score computed by another model.
const MODEL_ID: &[u8] = b"gantman-mobilenetv2-224";

/// Scores by SHA-256 of the image bytes. Thumbnails, sprites and avatars
/// repeat constantly; the policy threshold is applied outside the cache.
static SCORES: LazyLock<moka::sync::Cache<[u8; 32], Option<f64>>> =
    LazyLock::new(|| moka::sync::Cache::builder().max_capacity(8192).time_to_live(Duration::from_secs(3600)).build());

fn cache_key(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(MODEL_ID);
    h.update(bytes);
    h.finalize().into()
}

type Plan = std::sync::Arc<TypedRunnableModel>;

fn model() -> Result<&'static Plan, String> {
    static M: OnceLock<Result<Plan, String>> = OnceLock::new();
    M.get_or_init(|| {
        let started = Instant::now();
        let plan = tract_onnx::onnx()
            .model_for_read(&mut Cursor::new(MODEL_ONNX))
            .and_then(|m| m.with_input_fact(0, f32::fact([1, 3, DIM, DIM]).into()))
            .and_then(|m| m.into_optimized())
            .and_then(|m| m.into_runnable())
            .map_err(|e| format!("load NSFW model: {e:#}"));
        tracing::info!("image_classifier: model loaded in {:?}", started.elapsed());
        plan
    })
    .as_ref()
    .map_err(Clone::clone)
}

/// Load the model now (startup health check) instead of on first image.
pub fn warm_up() -> Result<(), String> {
    model().map(|_| ())
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Scores {
    pub drawings: f64,
    pub hentai: f64,
    pub neutral: f64,
    pub porn: f64,
    pub sexy: f64,
}

impl Scores {
    pub fn nsfw(&self) -> f64 {
        self.porn + self.hentai + SEXY_WEIGHT * self.sexy
    }
}

/// Run the network on an NCHW 1x3x224x224 tensor of values in [0,1].
pub fn run_tensor(data: Vec<f32>) -> Result<Vec<f32>, String> {
    let plan = model()?;
    let input: Tensor = tract_ndarray::Array4::from_shape_vec((1, 3, DIM, DIM), data).map_err(|e| e.to_string())?.into();
    let out = plan.run(tvec!(input.into())).map_err(|e| format!("{e:#}"))?;
    let v = out[0].to_plain_array_view::<f32>().map_err(|e| e.to_string())?;
    Ok(v.iter().copied().collect())
}

pub fn predict(img: &RgbaImage) -> Result<Scores, String> {
    let small = image::imageops::resize(img, DIM as u32, DIM as u32, image::imageops::FilterType::Triangle);
    let plane = DIM * DIM;
    let mut x = vec![0f32; 3 * plane];
    for (i, p) in small.pixels().enumerate() {
        x[i] = p[0] as f32 / 255.0;
        x[plane + i] = p[1] as f32 / 255.0;
        x[2 * plane + i] = p[2] as f32 / 255.0;
    }
    let o = run_tensor(x)?;
    if o.len() < 5 {
        return Err(format!("model returned {} values, want 5", o.len()));
    }
    let f = |i: usize| o[i] as f64;
    Ok(Scores { drawings: f(0), hentai: f(1), neutral: f(2), porn: f(3), sexy: f(4) })
}

// ------------------------------------------------------------------ skin prefilter

#[derive(Debug, Clone, Copy, Default)]
pub struct SkinAnalysis {
    pub skin_ratio: f64,
    pub largest_share: f64,
    pub top3_of_skin: f64,
    pub regions: usize,
    pub score: f64,
}

pub fn is_skin(r: u8, g: u8, b: u8) -> bool {
    let (r, g, b) = (r as i32, g as i32, b as i32);
    let (maxc, minc) = (r.max(g).max(b), r.min(g).min(b));
    let a = r > 95 && g > 40 && b > 20 && maxc - minc > 15 && (r - g).abs() > 15 && r > g && r > b;
    let d = r > 60 && g > 30 && b > 15 && r > g && r > b && (r - g).abs() >= 10;
    if !a && !d {
        return false;
    }
    let (fr, fg, fb) = (r as f64, g as f64, b as f64);
    let y = 0.299 * fr + 0.587 * fg + 0.114 * fb;
    let cb = 128.0 - 0.168736 * fr - 0.331264 * fg + 0.5 * fb;
    let cr = 128.0 + 0.5 * fr - 0.418688 * fg - 0.081312 * fb;
    y > 30.0 && (75.0..=130.0).contains(&cb) && (131.0..=178.0).contains(&cr)
}

fn components(mask: &[bool], w: usize, h: usize) -> Vec<usize> {
    let mut seen = vec![false; mask.len()];
    let mut sizes = vec![];
    let mut stack = Vec::with_capacity(256);
    for start in 0..mask.len() {
        if !mask[start] || seen[start] {
            continue;
        }
        seen[start] = true;
        stack.clear();
        stack.push(start);
        let mut size = 0;
        while let Some(p) = stack.pop() {
            size += 1;
            let (px, py) = ((p % w) as i64, (p / w) as i64);
            for dy in -1..=1 {
                for dx in -1..=1 {
                    let (nx, ny) = (px + dx, py + dy);
                    if nx < 0 || ny < 0 || nx >= w as i64 || ny >= h as i64 {
                        continue;
                    }
                    let q = ny as usize * w + nx as usize;
                    if mask[q] && !seen[q] {
                        seen[q] = true;
                        stack.push(q);
                    }
                }
            }
        }
        sizes.push(size);
    }
    sizes.sort_unstable_by(|a, b| b.cmp(a));
    sizes
}

pub fn analyze_skin(img: &RgbaImage) -> SkinAnalysis {
    let (w, h) = img.dimensions();
    let scale = (192.0 / w.max(h) as f64).min(1.0);
    let (dw, dh) = (((w as f64 * scale) as u32).max(1), ((h as f64 * scale) as u32).max(1));
    let small =
        if scale < 1.0 { image::imageops::resize(img, dw, dh, image::imageops::FilterType::Triangle) } else { img.clone() };
    let (w, h) = (small.width() as usize, small.height() as usize);
    let total = w * h;
    let mut an = SkinAnalysis::default();
    if total == 0 {
        return an;
    }
    let mask: Vec<bool> = small.pixels().map(|p| is_skin(p[0], p[1], p[2])).collect();
    let skin = mask.iter().filter(|m| **m).count();
    an.skin_ratio = skin as f64 / total as f64;
    if skin == 0 {
        return an;
    }
    let sizes = components(&mask, w, h);
    an.regions = sizes.len();
    an.largest_share = sizes[0] as f64 / total as f64;
    an.top3_of_skin = sizes.iter().take(3).sum::<usize>() as f64 / skin as f64;
    let base = ((an.skin_ratio - 0.12) / 0.38).clamp(0.0, 1.0);
    an.score = (base * (0.45 + 0.55 * an.top3_of_skin)).clamp(0.0, 1.0);
    an
}

// ------------------------------------------------------------------ decoding + scoring

/// Decode a still image, or up to a few frames of an animation.
pub fn decode_frames(bytes: &[u8]) -> Option<Vec<RgbaImage>> {
    let format = image::guess_format(bytes).ok()?;
    let reader = image::ImageReader::with_format(Cursor::new(bytes), format);
    let dims_ok = |w: u32, h: u32| (w as u64) * (h as u64) <= MAX_PIXELS && w > 0 && h > 0;
    // Frames spread over the first MAX_FRAMES * FRAME_STRIDE (first and last
    // included), so a short animation cannot hide content behind a benign
    // first frame.
    let frames_of = |frames: image::Frames<'_>| -> Option<Vec<RgbaImage>> {
        let all: Vec<RgbaImage> = frames
            .take(MAX_FRAMES * FRAME_STRIDE)
            .filter_map(Result::ok)
            .map(|f| f.into_buffer())
            .filter(|b| dims_ok(b.width(), b.height()))
            .collect();
        let keep = sample_indices(all.len(), MAX_FRAMES);
        let out: Vec<RgbaImage> = all.into_iter().enumerate().filter(|(i, _)| keep.contains(i)).map(|(_, f)| f).collect();
        (!out.is_empty()).then_some(out)
    };
    match format {
        ImageFormat::Gif => {
            let d = image::codecs::gif::GifDecoder::new(Cursor::new(bytes)).ok()?;
            frames_of(d.into_frames())
        }
        ImageFormat::WebP => {
            let d = image::codecs::webp::WebPDecoder::new(Cursor::new(bytes)).ok()?;
            if d.has_animation() {
                return frames_of(d.into_frames());
            }
            let img = reader.decode().ok()?;
            dims_ok(img.width(), img.height()).then(|| vec![img.to_rgba8()])
        }
        _ => {
            let mut r = reader;
            r.limits({
                let mut l = image::Limits::default();
                l.max_image_width = Some(20_000);
                l.max_image_height = Some(20_000);
                l.max_alloc = Some(MAX_PIXELS * 4);
                l
            });
            let img: DynamicImage = r.decode().ok()?;
            Some(vec![img.to_rgba8()])
        }
    }
}

/// Up to `k` indices spread evenly over `0..n`, first and last included.
fn sample_indices(n: usize, k: usize) -> Vec<usize> {
    if n <= k || k < 2 {
        return (0..n.min(k.max(1))).collect();
    }
    let mut v: Vec<usize> = (0..k).map(|i| i * (n - 1) / (k - 1)).collect();
    v.dedup();
    v
}

/// Detailed scores for the most NSFW frame; None when undecodable.
pub fn score_detailed(bytes: &[u8]) -> Option<Scores> {
    let frames = decode_frames(bytes)?;
    let mut best: Option<Scores> = None;
    for f in &frames {
        let s = if analyze_skin(f).skin_ratio < PREFILTER_SKIN_RATIO {
            Scores { neutral: 1.0, ..Default::default() }
        } else {
            predict(f).ok()?
        };
        if best.is_none_or(|b| s.nsfw() > b.nsfw()) {
            best = Some(s);
        }
    }
    best
}

/// NSFW score in [0,1] (CPU-heavy: call from a blocking context). Cached
/// by content hash; concurrent calls for the same bytes run the model once.
pub fn score(bytes: &[u8]) -> Option<f64> {
    SCORES.get_with(cache_key(bytes), || score_detailed(bytes).map(|s| s.nsfw()))
}

/// Score and record the classifier metric against `threshold`.
pub fn is_nsfw(bytes: &[u8], threshold: f64) -> bool {
    let started = Instant::now();
    let s = score(bytes);
    let result = match s {
        None => metrics::RESULT_ERROR,
        Some(v) if v >= threshold => metrics::RESULT_NSFW,
        Some(_) => metrics::RESULT_CLEAN,
    };
    metrics::observe_classifier("image", started, result);
    s.is_some_and(|v| v >= threshold)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lcg(seed: u32, n: usize) -> Vec<f32> {
        let mut s = seed;
        (0..n)
            .map(|_| {
                s = s.wrapping_mul(1664525).wrapping_add(1013904223);
                s as f32 / 4294967296.0
            })
            .collect()
    }

    #[test]
    fn matches_reference_fixtures() {
        let fx: serde_json::Value = serde_json::from_slice(
            &std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/testdata/model_fixtures.json")).unwrap(),
        )
        .unwrap();
        for case in fx["cases"].as_array().unwrap() {
            let seed = case["seed"].as_i64().unwrap();
            let x = if seed >= 0 { lcg(seed as u32, 3 * DIM * DIM) } else { vec![0.5; 3 * DIM * DIM] };
            let y = run_tensor(x).unwrap();
            for (a, b) in y.iter().zip(case["probs"].as_array().unwrap()) {
                assert!((*a as f64 - b.as_f64().unwrap()).abs() < 0.01, "{}: {y:?}", case["name"]);
            }
        }
    }

    #[test]
    fn real_images() {
        let td = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/testdata/");
        let nude = score_detailed(&std::fs::read(format!("{td}nude.jpg")).unwrap()).unwrap();
        let scene = score_detailed(&std::fs::read(format!("{td}scene.jpg")).unwrap()).unwrap();
        // Same expectation as the original: the nude photo scores clearly
        // higher (Go engine: 0.145 vs 0.000).
        assert!(nude.nsfw() > 0.05 && nude.nsfw() > scene.nsfw() * 10.0, "{nude:?} vs {scene:?}");
        assert!(score(b"not an image").is_none());
    }

    #[test]
    fn frame_sampling_covers_short_and_long_animations() {
        assert_eq!(sample_indices(0, 3), Vec::<usize>::new());
        assert_eq!(sample_indices(2, 3), vec![0, 1]);
        assert_eq!(sample_indices(3, 3), vec![0, 1, 2]);
        assert_eq!(sample_indices(12, 3), vec![0, 5, 11]);
        assert_eq!(sample_indices(5, 1), vec![0]);
    }

    #[test]
    fn later_animation_frame_is_scored() {
        // QA: a benign first frame used to hide the rest of a short GIF.
        let td = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/testdata/");
        let frame = |f: &str| {
            let img = image::load_from_memory(&std::fs::read(format!("{td}{f}")).unwrap()).unwrap();
            image::Frame::new(image::imageops::resize(&img.to_rgba8(), 224, 224, image::imageops::FilterType::Triangle))
        };
        let mut gif = vec![];
        {
            let mut enc = image::codecs::gif::GifEncoder::new(&mut gif);
            enc.encode_frames([frame("scene.jpg"), frame("nude.jpg")]).unwrap();
        }
        let animated = score(&gif).unwrap();
        let still = score(&std::fs::read(format!("{td}scene.jpg")).unwrap()).unwrap();
        assert!(animated > still + 0.02, "animated {animated} vs first frame alone {still}");
    }

    #[test]
    fn repeated_image_is_scored_once() {
        let td = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/testdata/");
        let mut nude = std::fs::read(format!("{td}nude.jpg")).unwrap();
        // Unique bytes (trailing data after EOI) so other tests cannot warm the cache.
        nude.extend_from_slice(b"repeated_image_is_scored_once");
        assert!(!SCORES.contains_key(&cache_key(&nude)));
        let first = score(&nude).unwrap();
        assert_eq!(SCORES.get(&cache_key(&nude)), Some(Some(first)));
        assert_eq!(score(&nude), Some(first));
        assert_eq!(score(b"not an image"), None, "failures are cached as None, not panics");
    }

    #[test]
    fn skin() {
        assert!(is_skin(224, 172, 140));
        assert!(!is_skin(30, 90, 200));
        let img = RgbaImage::from_pixel(50, 50, image::Rgba([224, 172, 140, 255]));
        let a = analyze_skin(&img);
        assert!(a.skin_ratio > 0.99 && a.regions == 1);
    }
}
