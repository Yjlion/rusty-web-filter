//! NSFW image classifier: GantMan/nsfw_model (MobileNetV2 1.4@224, MIT) as
//! a standard ONNX graph (assets/nsfw224.onnx, rebuilt from the original
//! fp16 weights by tools/modelbin_to_onnx.py) executed by tract.
//!
//! Every image is run through the CNN: the skin-tone prefilter of the Go
//! version cost recall and saved little (docs/research/classifiers.md).
//! Animated GIF/WebP are scored on several frames, not just the first.
//! AVIF goes through `classify::avif` (pure Rust).

use std::io::Cursor;
use std::sync::{LazyLock, OnceLock};
use std::time::{Duration, Instant};

use image::{AnimationDecoder, DynamicImage, ImageFormat, RgbaImage};
use sha2::{Digest, Sha256};
use tract_onnx::prelude::*;

use crate::metrics;

static MODEL_ONNX: &[u8] = include_bytes!("../../../../assets/nsfw224.onnx");
const DIM: usize = 224;
/// Share of the `sexy` class counted as NSFW. 0: suggestive images
/// (lingerie, swimwear) are not what the threshold is tuned for; counting
/// them lowered precision without raising recall on explicit content.
pub const SEXY_WEIGHT: f64 = 0.0;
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

// ------------------------------------------------------------------ decoding + scoring

/// Decode a still image, or up to a few frames of an animation.
pub fn decode_frames(bytes: &[u8]) -> Option<Vec<RgbaImage>> {
    if super::avif::is_avif(bytes) {
        return super::avif::decode(bytes, MAX_PIXELS).map(|img| vec![img]);
    }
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
        _ => decode_limited(reader).map(|img| vec![img]),
    }
}

fn decode_limited(mut reader: image::ImageReader<Cursor<&[u8]>>) -> Option<RgbaImage> {
    reader.limits({
        let mut l = image::Limits::default();
        l.max_image_width = Some(20_000);
        l.max_image_height = Some(20_000);
        l.max_alloc = Some(MAX_PIXELS * 4);
        l
    });
    let img: DynamicImage = reader.decode().ok()?;
    Some(img.to_rgba8())
}

/// Decode a still image or the first frame of an animation, with the same
/// size limits as classification (for building a replacement image).
pub fn decode_first(bytes: &[u8]) -> Option<RgbaImage> {
    if super::avif::is_avif(bytes) {
        return super::avif::decode(bytes, MAX_PIXELS);
    }
    let format = image::guess_format(bytes).ok()?;
    decode_limited(image::ImageReader::with_format(Cursor::new(bytes), format))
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
        let s = predict(f).ok()?;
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

/// Score and record the classifier metric against `threshold`; None when
/// the image cannot be decoded.
pub fn score_observed(bytes: &[u8], threshold: f64) -> Option<f64> {
    let started = Instant::now();
    let s = score(bytes);
    let result = match s {
        None => metrics::RESULT_ERROR,
        Some(v) if v >= threshold => metrics::RESULT_NSFW,
        Some(_) => metrics::RESULT_CLEAN,
    };
    metrics::observe_classifier("image", started, result);
    s
}

/// Score and record the classifier metric against `threshold`.
pub fn is_nsfw(bytes: &[u8], threshold: f64) -> bool {
    score_observed(bytes, threshold).is_some_and(|v| v >= threshold)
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
        // The nude photo scores higher (about 0.11 vs 0.07). Without the skin
        // prefilter the landscape is no longer forced to 0, so the gap is
        // smaller than in the Go version (0.145 vs 0.000).
        assert!(nude.nsfw() > 0.05 && nude.nsfw() > scene.nsfw() * 1.3, "{nude:?} vs {scene:?}");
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
}
