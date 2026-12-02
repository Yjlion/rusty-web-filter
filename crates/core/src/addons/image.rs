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
const SCANNABLE: &[&str] = &["text/html", "application/xhtml+xml", "text/css", "text/javascript", "application/javascript", "application/json"];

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

pub fn blur_image(bytes: &[u8]) -> Vec<u8> {
    let Ok(img) = image::load_from_memory(bytes) else { return bytes.to_vec() };
    let radius = ((img.width().min(img.height()) as f32) / 8.0).max(12.0);
    let blurred = image::imageops::fast_blur(&img.to_rgb8(), radius / 2.0);
    let mut out = Cursor::new(Vec::new());
    let enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 80);
    if blurred.write_with_encoder(enc).is_err() {
        return bytes.to_vec();
    }
    out.into_inner()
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
        ImageClassifierAction::Blur => (blur_image(bytes), "image/jpeg"),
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
    if memchr_find(body, b"data:image").is_none() {
        return None;
    }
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

fn memchr_find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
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
        let html = format!("<img src=\"data:image\\/jpeg;base64,{}\"><img src=\"data:image/jpeg;base64,{}\">", b64(&nude), b64(&scene));
        let cfg = ImageClassifierConfig { enabled: true, threshold: 0.05, ..Default::default() };
        let out = String::from_utf8(filter_inline(html.as_bytes(), &cfg).unwrap()).unwrap();
        assert_eq!(out.matches("data:image/jpeg;base64,").count(), 2);
        assert!(out.contains(&b64(&scene)), "clean image untouched");
        assert!(!out.contains(&b64(&nude)), "flagged image replaced");
        let (_, ct) = replacement(&nude, ImageClassifierAction::Checkerboard);
        assert_eq!(ct, "image/png");
        assert!(image::load_from_memory(&blur_image(&nude)).is_ok());
    }
}
