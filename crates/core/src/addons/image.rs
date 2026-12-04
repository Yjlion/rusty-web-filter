//! NSFW image filtering: image responses are replaced (blur / checkerboard /
//! blank), and inline `data:image/...` URIs inside HTML/CSS/JS/JSON (Google
//! Images inlines its whole first result grid) are rewritten in place.

use std::io::Cursor;
use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use base64::Engine as _;
use regex::bytes::Regex;
use tokio::sync::Semaphore;

use crate::classify::image::is_nsfw;
use crate::models::{ImageClassifierAction, ImageClassifierConfig};
use crate::proxy::flow::TRANSPARENT_GIF;
use crate::proxy::matching::in_url_scope;
use crate::proxy::{Addon, Flow};

const MIN_IMAGE_BYTES: usize = 1024;
const SCANNABLE: &[&str] =
    &["text/html", "application/xhtml+xml", "text/css", "text/javascript", "application/javascript", "application/json"];

static INLINE_IMAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"data:image\\?/(?:jpe?g|png|gif|webp);base64,(?:[A-Za-z0-9+=]|\\?/|\\x3[dD]|\\u003[dD])+").unwrap()
});

/// Bound concurrent CNN runs (memory and CPU) to the core count.
static INFER: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2))));

fn dims(bytes: &[u8]) -> Option<(u32, u32)> {
    image::ImageReader::new(Cursor::new(bytes)).with_guessed_format().ok()?.into_dimensions().ok()
}

fn too_small(bytes: &[u8], min_dim: i64) -> bool {
    min_dim > 0 && dims(bytes).is_some_and(|(w, h)| (w.max(h) as i64) < min_dim)
}

/// Cells on the short side of the image that survive the blur: the same
/// fraction of the picture at any size, so thumbnails are as unrecognisable
/// as full-size photos.
const BLUR_CELLS: f64 = 10.0;
/// Replacement images are at most this wide/high (the page layout only needs
/// the aspect ratio to be right when it scales the image anyway).
const MAX_REPLACEMENT_SIDE: u32 = 4096;

/// A heavily blurred, desaturated copy of the image at its original size
/// (alpha kept: PNG when the image is transparent, JPEG otherwise). An image
/// that cannot be decoded gets the checkerboard: a flagged image is never
/// passed through.
pub fn blur_image(bytes: &[u8]) -> (Vec<u8>, &'static str) {
    let Some(img) = crate::classify::image::decode_first(bytes) else {
        return (checkerboard_image(bytes), "image/png");
    };
    let (w, h) = img.dimensions();
    let fit = (MAX_REPLACEMENT_SIDE as f64 / w.max(h) as f64).min(1.0);
    let (ow, oh) = (((w as f64 * fit).round() as u32).max(1), ((h as f64 * fit).round() as u32).max(1));
    // Area-average down to a few cells: this is what removes the content.
    let k = (BLUR_CELLS / w.min(h) as f64).min(1.0);
    let (sw, sh) = (((w as f64 * k).round() as u32).max(1), ((h as f64 * k).round() as u32).max(1));
    let mut small = image::imageops::thumbnail(&img, sw, sh);
    drop(img);
    // Half desaturated and pulled 20 % toward grey: no skin tones left, and
    // it reads as "filtered" rather than as a bad photo.
    for p in small.pixels_mut() {
        let y = 0.299 * p[0] as f32 + 0.587 * p[1] as f32 + 0.114 * p[2] as f32;
        for c in 0..3 {
            let v = p[c] as f32 + (y - p[c] as f32) * 0.5;
            p[c] = (v * 0.8 + 128.0 * 0.2).round().clamp(0.0, 255.0) as u8;
        }
    }
    let transparent = small.pixels().any(|p| p[3] < 250);
    // Smooth back up; a light blur (half a cell) removes the bilinear creases.
    let big = image::imageops::resize(&small, ow, oh, image::imageops::FilterType::Triangle);
    let sigma = (ow.min(oh) as f32 / BLUR_CELLS as f32 / 2.0).max(1.0);
    let big = image::imageops::fast_blur(&big, sigma);
    let mut out = Cursor::new(Vec::new());
    let ok = if transparent {
        big.write_to(&mut out, image::ImageFormat::Png).is_ok()
    } else {
        let rgb = image::DynamicImage::ImageRgba8(big).to_rgb8();
        rgb.write_with_encoder(image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 70)).is_ok()
    };
    if !ok {
        return (checkerboard_image(bytes), "image/png");
    }
    (out.into_inner(), if transparent { "image/png" } else { "image/jpeg" })
}

pub fn checkerboard_image(bytes: &[u8]) -> Vec<u8> {
    let (w, h) = dims(bytes).unwrap_or((320, 240));
    let (w, h) = (w.clamp(1, 4096), h.clamp(1, 4096));
    let tile = (w.min(h) / 10).max(8);
    let img = image::RgbImage::from_fn(w, h, |x, y| {
        if ((x / tile) + (y / tile)) % 2 != 0 { image::Rgb([220, 220, 212]) } else { image::Rgb([245, 245, 240]) }
    });
    let mut out = Cursor::new(Vec::new());
    if img.write_to(&mut out, image::ImageFormat::Png).is_err() {
        return TRANSPARENT_GIF.to_vec();
    }
    out.into_inner()
}

pub fn replacement(bytes: &[u8], action: ImageClassifierAction) -> (Vec<u8>, &'static str) {
    match action {
        ImageClassifierAction::Checkerboard => (checkerboard_image(bytes), "image/png"),
        ImageClassifierAction::Block => (TRANSPARENT_GIF.to_vec(), "image/gif"),
        ImageClassifierAction::Blur => blur_image(bytes),
    }
}

fn decode_inline(uri: &[u8]) -> Option<Vec<u8>> {
    let i = uri.iter().position(|&c| c == b',')?;
    let b64 = String::from_utf8_lossy(&uri[i + 1..])
        .replace("\\/", "/")
        .replace("\\x3d", "=")
        .replace("\\x3D", "=")
        .replace("\\u003d", "=")
        .replace("\\u003D", "=");
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    STANDARD.decode(&b64).ok().or_else(|| STANDARD_NO_PAD.decode(b64.trim_end_matches('=')).ok())
}

/// Rewrite NSFW inline images in a text body; None when nothing changed.
pub fn filter_inline(body: &[u8], cfg: &ImageClassifierConfig) -> Option<Vec<u8>> {
    memchr::memmem::find(body, b"data:image")?;
    let mut out = Vec::with_capacity(body.len());
    let mut last = 0;
    let mut modified = false;
    for m in INLINE_IMAGE.find_iter(body) {
        let Some(img) = decode_inline(m.as_bytes()) else { continue };
        if img.len() < MIN_IMAGE_BYTES || too_small(&img, cfg.min_dimension) || !is_nsfw(&img, cfg.threshold) {
            continue;
        }
        let (repl, mime) = replacement(&img, cfg.action);
        out.extend_from_slice(&body[last..m.start()]);
        out.extend_from_slice(format!("data:{mime};base64,").as_bytes());
        out.extend_from_slice(base64::engine::general_purpose::STANDARD.encode(repl).as_bytes());
        last = m.end();
        modified = true;
    }
    if !modified {
        return None;
    }
    out.extend_from_slice(&body[last..]);
    Some(out)
}

pub struct ImageClassifier;

fn applies(f: &Flow) -> Option<ImageClassifierConfig> {
    if f.exempt() {
        return None;
    }
    let cfg = &f.policy.as_ref()?.image_classifier;
    if !cfg.enabled {
        return None;
    }
    let ct = f.response.as_ref()?.content_type();
    if !(ct.starts_with("image/") || SCANNABLE.iter().any(|p| ct.starts_with(p))) {
        return None;
    }
    in_url_scope(&f.host(), f.url.as_str(), &cfg.exclude, &cfg.include_only).then(|| cfg.clone())
}

#[async_trait]
impl Addon for ImageClassifier {
    fn name(&self) -> &'static str {
        "image_classifier"
    }

    fn wants_response_body(&self, f: &Flow) -> bool {
        applies(f).is_some()
    }

    async fn on_response(&self, f: &mut Flow) {
        let Some(cfg) = applies(f) else { return };
        let Some(resp) = f.response.as_ref() else { return };
        let Some(body) = resp.body_bytes().cloned() else { return };
        let is_image = resp.content_type().starts_with("image/");
        let Ok(_permit) = INFER.clone().acquire_owned().await else { return };
        let result = tokio::task::spawn_blocking(move || {
            if is_image {
                if body.len() < MIN_IMAGE_BYTES || too_small(&body, cfg.min_dimension) || !is_nsfw(&body, cfg.threshold) {
                    return None;
                }
                let (b, ct) = replacement(&body, cfg.action);
                Some((b, Some(ct)))
            } else {
                filter_inline(&body, &cfg).map(|b| (b, None))
            }
        })
        .await
        .ok()
        .flatten();
        if let Some((b, ct)) = result
            && let Some(r) = f.response.as_mut()
        {
            r.set_body(b);
            if let Some(ct) = ct {
                r.headers.insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static(ct));
            }
            f.wf_action = "modified".into();
            f.wf_component = "image_classifier".into();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_rewrite() {
        let nude = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/testdata/nude.jpg")).unwrap();
        let scene = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/testdata/scene.jpg")).unwrap();
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b).replace('/', "\\/").replace('=', "\\x3d");
        let html =
            format!("<img src=\"data:image\\/jpeg;base64,{}\"><img src=\"data:image/jpeg;base64,{}\">", b64(&nude), b64(&scene));
        // nude.jpg scores ~0.11, scene.jpg ~0.07 (classify::image::real_images).
        let cfg = ImageClassifierConfig { enabled: true, threshold: 0.09, ..Default::default() };
        let out = String::from_utf8(filter_inline(html.as_bytes(), &cfg).unwrap()).unwrap();
        assert_eq!(out.matches("data:image/jpeg;base64,").count(), 2);
        assert!(out.contains(&b64(&scene)), "clean image untouched");
        assert!(!out.contains(&b64(&nude)), "flagged image replaced");
        let (_, ct) = replacement(&nude, ImageClassifierAction::Checkerboard);
        assert_eq!(ct, "image/png");
        assert!(image::load_from_memory(&blur_image(&nude).0).is_ok());
    }

    fn encode(img: image::RgbaImage, f: image::ImageFormat) -> Vec<u8> {
        let mut out = Cursor::new(Vec::new());
        if f == image::ImageFormat::Jpeg {
            image::DynamicImage::ImageRgba8(img).to_rgb8().write_to(&mut out, f).unwrap();
        } else {
            img.write_to(&mut out, f).unwrap();
        }
        out.into_inner()
    }

    fn checkerboard(side: u32, cell: u32) -> image::RgbaImage {
        image::RgbaImage::from_fn(side, side, |x, y| {
            if (x / cell + y / cell).is_multiple_of(2) { image::Rgba([0, 0, 0, 255]) } else { image::Rgba([255, 255, 255, 255]) }
        })
    }

    /// Mean absolute difference between horizontally adjacent pixels: how
    /// much detail (edges, texture) is left.
    fn detail(img: &image::RgbaImage) -> f64 {
        let mut sum = 0u64;
        for y in 0..img.height() {
            for x in 1..img.width() {
                let (a, b) = (img.get_pixel(x - 1, y), img.get_pixel(x, y));
                sum += (0..3).map(|c| (a[c] as i32 - b[c] as i32).unsigned_abs() as u64).sum::<u64>();
            }
        }
        sum as f64 / ((img.width() - 1) * img.height() * 3) as f64
    }

    fn stddev(img: &image::RgbaImage) -> f64 {
        let v: Vec<f64> = img.pixels().map(|p| p[0] as f64).collect();
        let m = v.iter().sum::<f64>() / v.len() as f64;
        (v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / v.len() as f64).sqrt()
    }

    #[test]
    fn blur_is_strong_at_any_size_and_keeps_dimensions() {
        // Thumbnails used to get a small fixed radius and stay recognisable.
        for (side, cell) in [(120, 12), (1200, 120), (64, 4)] {
            let (out, ct) = blur_image(&encode(checkerboard(side, cell), image::ImageFormat::Png));
            assert_eq!(ct, "image/jpeg");
            let img = image::load_from_memory(&out).unwrap().to_rgba8();
            assert_eq!(img.dimensions(), (side, side));
            // A black/white checkerboard has stddev 127.5.
            assert!(stddev(&img) < 20.0, "{side}px: stddev {}", stddev(&img));
        }
    }

    #[test]
    fn blur_removes_detail_from_a_photo() {
        let nude = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/testdata/nude.jpg")).unwrap();
        let before = image::load_from_memory(&nude).unwrap().to_rgba8();
        let after = image::load_from_memory(&blur_image(&nude).0).unwrap().to_rgba8();
        assert_eq!(before.dimensions(), after.dimensions());
        assert!(detail(&after) < detail(&before) * 0.1, "{} -> {}", detail(&before), detail(&after));
    }

    #[test]
    fn blur_keeps_transparency_and_never_passes_through() {
        let mut img = checkerboard(100, 10);
        for y in 0..100 {
            for x in 0..50 {
                img.put_pixel(x, y, image::Rgba([0, 0, 0, 0]));
            }
        }
        let (out, ct) = blur_image(&encode(img, image::ImageFormat::Png));
        assert_eq!(ct, "image/png");
        let back = image::load_from_memory(&out).unwrap().to_rgba8();
        assert!(back.get_pixel(2, 50)[3] < 30, "left edge stays transparent");
        assert!(back.get_pixel(97, 50)[3] > 225, "right edge stays opaque");

        let garbage = b"\xff\xd8\xff not really a jpeg".repeat(100);
        let (out, ct) = blur_image(&garbage);
        assert_eq!(ct, "image/png");
        assert_ne!(out, garbage);
    }
}
