//! AVIF still-image decoding, pure Rust: `avif-parse` (MPL-2.0) reads the
//! container, `rav1d` (BSD-2, the Rust port of dav1d) decodes the AV1
//! frame through its dav1d-compatible API. The `image` crate's own AVIF
//! decoder needs the C libdav1d, which a single static binary can't assume.
//!
//! Supported: 8/10/12-bit, 4:0:0 / 4:2:0 / 4:2:2 / 4:4:4, full and limited
//! range, BT.601 / BT.709 / BT.2020 / identity matrices, an alpha auxiliary
//! image (premultiplied or not). Not supported: grid (tiled) images and
//! image sequences' later frames (`avif-parse` reads only the primary item),
//! and streams without a reduced still-picture header (see
//! `valid_obu_stream`). Those count as undecodable.

use std::ffi::c_int;
use std::io::Cursor;
use std::ptr::NonNull;

use image::RgbaImage;
use rav1d::include::dav1d::data::Dav1dData;
use rav1d::include::dav1d::dav1d::{Dav1dContext, Dav1dSettings};
use rav1d::include::dav1d::headers::{
    DAV1D_MC_BT709, DAV1D_MC_BT2020_CL, DAV1D_MC_BT2020_NCL, DAV1D_MC_IDENTITY, DAV1D_PIXEL_LAYOUT_I400, DAV1D_PIXEL_LAYOUT_I420,
    DAV1D_PIXEL_LAYOUT_I422,
};
use rav1d::include::dav1d::picture::Dav1dPicture;
use rav1d::src::lib::{
    dav1d_close, dav1d_data_create, dav1d_data_unref, dav1d_default_settings, dav1d_get_picture, dav1d_open, dav1d_picture_unref,
    dav1d_send_data,
};

/// Whether the bytes start with an ISO-BMFF `ftyp` box naming an AVIF brand
/// (major or compatible).
pub fn is_avif(bytes: &[u8]) -> bool {
    if bytes.len() < 16 || &bytes[4..8] != b"ftyp" {
        return false;
    }
    let size = (u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize).clamp(16, bytes.len().min(256));
    let brand = |b: &[u8]| b == b"avif" || b == b"avis";
    brand(&bytes[8..12]) || bytes[16..size].as_chunks::<4>().0.iter().any(|b| brand(b))
}

/// Decode the primary image to RGBA. None when the file is not a
/// decodable AVIF or is larger than `max_pixels`.
pub fn decode(bytes: &[u8], max_pixels: u64) -> Option<RgbaImage> {
    let avif = avif_parse::read_avif(&mut Cursor::new(bytes)).ok()?;
    let meta = avif.primary_item_metadata().ok()?;
    let (w, h) = (meta.max_frame_width.get() as u64, meta.max_frame_height.get() as u64);
    if w * h > max_pixels {
        return None;
    }
    let color = decode_av1(&avif.primary_item, max_pixels)?;
    let mut img = color.to_rgba();
    if let Some(alpha) = avif.alpha_item.as_deref().and_then(|a| decode_av1(a, max_pixels))
        && alpha.w == color.w
        && alpha.h == color.h
    {
        for (y, row) in img.rows_mut().enumerate() {
            for (x, p) in row.enumerate() {
                let a = alpha.luma8(x, y);
                p[3] = a;
                if avif.premultiplied_alpha && a > 0 && a < 255 {
                    for c in 0..3 {
                        p[c] = ((p[c] as u32 * 255 + a as u32 / 2) / a as u32).min(255) as u8;
                    }
                }
            }
        }
    }
    Some(img)
}

/// One decoded frame, planes copied out of the decoder's buffers.
struct Frame {
    w: usize,
    h: usize,
    /// Bits per component (8, 10 or 12); samples above 8 bits are u16.
    bpc: u32,
    /// Chroma subsampling shift (x, y); None for monochrome.
    ss: Option<(usize, usize)>,
    full_range: bool,
    matrix: u32,
    planes: [Vec<u16>; 3],
}

impl Frame {
    fn sample(&self, plane: usize, x: usize, y: usize) -> u16 {
        let (x, y, pw) = if plane == 0 {
            (x, y, self.w)
        } else {
            let (sx, sy) = self.ss.unwrap_or((0, 0));
            (x >> sx, y >> sy, self.w.div_ceil(1 << sx))
        };
        self.planes[plane][y * pw + x]
    }

    /// Luma as an 8-bit value, range-expanded (used for alpha planes).
    fn luma8(&self, x: usize, y: usize) -> u8 {
        let max = ((1u32 << self.bpc) - 1) as f32;
        let v = self.sample(0, x, y) as f32;
        let v = if self.full_range {
            v / max
        } else {
            let s = (1u32 << (self.bpc - 8)) as f32;
            (v - 16.0 * s) / (219.0 * s)
        };
        (v * 255.0).round().clamp(0.0, 255.0) as u8
    }

    fn to_rgba(&self) -> RgbaImage {
        let max = ((1u32 << self.bpc) - 1) as f32;
        let s = (1u32 << (self.bpc - 8)) as f32;
        let (ky_off, ky_scale, kc_scale) = if self.full_range { (0.0, max, max) } else { (16.0 * s, 219.0 * s, 224.0 * s) };
        let mid = (1u32 << (self.bpc - 1)) as f32;
        // Kr, Kb per matrix; unknown/unspecified is treated as BT.601 (what
        // encoders write when they write nothing).
        let (kr, kb) = match self.matrix {
            DAV1D_MC_BT709 => (0.2126, 0.0722),
            DAV1D_MC_BT2020_NCL | DAV1D_MC_BT2020_CL => (0.2627, 0.0593),
            _ => (0.299, 0.114),
        };
        let kg = 1.0 - kr - kb;
        let to8 = |v: f32| (v * 255.0).round().clamp(0.0, 255.0) as u8;
        RgbaImage::from_fn(self.w as u32, self.h as u32, |x, y| {
            let (x, y) = (x as usize, y as usize);
            let yv = (self.sample(0, x, y) as f32 - ky_off) / ky_scale;
            if self.ss.is_none() {
                let g = to8(yv);
                return image::Rgba([g, g, g, 255]);
            }
            let (u, v) = (self.sample(1, x, y) as f32, self.sample(2, x, y) as f32);
            if self.matrix == DAV1D_MC_IDENTITY {
                // GBR: Y = G, U = B, V = R.
                let n = |c: f32| (c - ky_off) / ky_scale;
                return image::Rgba([to8(n(v)), to8(yv), to8(n(u)), 255]);
            }
            let (cb, cr) = ((u - mid) / kc_scale, (v - mid) / kc_scale);
            let r = yv + 2.0 * (1.0 - kr) * cr;
            let b = yv + 2.0 * (1.0 - kb) * cb;
            let g = (yv - kr * r - kb * b) / kg;
            image::Rgba([to8(r), to8(g), to8(b), 255])
        })
    }
}

/// Owns a rav1d context and closes it on every exit path.
struct Decoder(Option<Dav1dContext>);

impl Drop for Decoder {
    fn drop(&mut self) {
        // SAFETY: the context came from dav1d_open and is closed once.
        unsafe { dav1d_close(NonNull::new(&mut self.0)) };
    }
}

/// Owns a picture reference and releases it on every exit path.
struct Picture(Dav1dPicture);

impl Drop for Picture {
    fn drop(&mut self) {
        // SAFETY: unref of a default (empty) or decoder-filled picture is valid.
        unsafe { dav1d_picture_unref(NonNull::new(&mut self.0)) };
    }
}

fn eagain() -> c_int {
    -(libc::EAGAIN as c_int)
}

/// Structural check of an AVIF item's OBU stream before rav1d sees it.
/// rav1d panics (instead of returning an error) on some malformed streams,
/// e.g. a frame without a sequence header, and the panic is raised inside
/// its `extern "C"` API, where it cannot unwind: the whole process aborts.
/// So: every OBU well-formed with an explicit size (required in AVIF), sizes
/// adding up exactly, a parsable reduced still-picture sequence header
/// before any frame data, and nothing but known OBU types.
fn valid_obu_stream(obus: &[u8]) -> bool {
    const SEQUENCE_HEADER: u8 = 1;
    const TEMPORAL_DELIMITER: u8 = 2;
    const PADDING: u8 = 15;
    let mut rest = obus;
    let mut seen_seq = false;
    let mut seen_frame = false;
    while !rest.is_empty() {
        let h = rest[0];
        let (forbidden, kind, ext, has_size) = (h >> 7, (h >> 3) & 0xf, (h >> 2) & 1, (h >> 1) & 1);
        if forbidden != 0 || has_size == 0 || !matches!(kind, 1..=8 | PADDING) {
            return false;
        }
        let mut pos = 1 + ext as usize;
        // leb128 payload size, at most 8 bytes.
        let mut size: u64 = 0;
        let mut done = false;
        for i in 0..8 {
            let Some(&b) = rest.get(pos) else { return false };
            pos += 1;
            size |= ((b & 0x7f) as u64) << (7 * i);
            if b & 0x80 == 0 {
                done = true;
                break;
            }
        }
        if !done || size > (rest.len() - pos) as u64 {
            return false;
        }
        let end = pos + size as usize;
        match kind {
            SEQUENCE_HEADER => {
                // seq_profile(3) still_picture(1) reduced_still_picture_header(1):
                // only reduced still-picture streams, which are key frames by
                // definition. rav1d's error path for a (corrupt) inter frame
                // without reference frames is what panics. Every AVIF seen on
                // real sites (65 of 65 sampled) uses this form.
                let Some(&first) = rest.get(pos) else { return false };
                if first & 0b0001_1000 != 0b0001_1000 || avif_parse::AV1Metadata::parse_av1_bitstream(&rest[..end]).is_err() {
                    return false;
                }
                seen_seq = true;
            }
            TEMPORAL_DELIMITER | PADDING => {}
            _ => {
                if !seen_seq {
                    return false;
                }
                seen_frame = true;
            }
        }
        rest = &rest[end..];
    }
    seen_seq && seen_frame
}

/// Decode one AV1 OBU stream (an AVIF item) to its first picture.
fn decode_av1(obus: &[u8], max_pixels: u64) -> Option<Frame> {
    if !valid_obu_stream(obus) {
        return None;
    }
    // SAFETY: every pointer handed to rav1d is a live local; data/picture
    // buffers are released by the guards above or dav1d_data_unref below.
    unsafe {
        let mut settings = std::mem::MaybeUninit::<Dav1dSettings>::uninit();
        dav1d_default_settings(NonNull::new(settings.as_mut_ptr())?);
        let mut settings = settings.assume_init();
        // Two frame contexts, not one: with a single one (n_threads 1), a
        // tile decode error (corrupt pixel data) makes rav1d 1.1 unwrap a
        // frame header it has already released, inside its `extern "C"`
        // API, which aborts the process. The threaded path reports the
        // error instead. Costs two short-lived threads per image.
        settings.n_threads = 2;
        settings.max_frame_delay = 2;
        settings.frame_size_limit = max_pixels.min(u32::MAX as u64) as u32;
        let mut dec = Decoder(None);
        if dav1d_open(NonNull::new(&mut dec.0), NonNull::new(&mut settings)).0 != 0 {
            return None;
        }
        let ctx = dec.0;
        let mut data = Dav1dData::default();
        let buf = dav1d_data_create(NonNull::new(&mut data), obus.len());
        if buf.is_null() {
            return None;
        }
        std::ptr::copy_nonoverlapping(obus.as_ptr(), buf, obus.len());
        let mut pic = Picture(Dav1dPicture::default());
        let mut got = false;
        // Feed everything, collecting the first picture as soon as it is out.
        while data.sz > 0 {
            let r = dav1d_send_data(ctx, NonNull::new(&mut data)).0;
            if r != 0 && r != eagain() {
                break;
            }
            let g = dav1d_get_picture(ctx, NonNull::new(&mut pic.0)).0;
            if g == 0 {
                got = true;
                break;
            }
            if g != eagain() {
                break;
            }
        }
        if data.sz > 0 {
            dav1d_data_unref(NonNull::new(&mut data));
        }
        // Drain: the frame may only come out once all data was sent.
        for _ in 0..4 {
            if got {
                break;
            }
            match dav1d_get_picture(ctx, NonNull::new(&mut pic.0)).0 {
                0 => got = true,
                r if r == eagain() => continue,
                _ => break,
            }
        }
        if !got {
            return None;
        }
        copy_frame(&pic.0)
    }
}

/// Copy the planes out of a decoded picture (stride-aware).
///
/// SAFETY: `p` must be a picture returned by dav1d_get_picture.
unsafe fn copy_frame(p: &Dav1dPicture) -> Option<Frame> {
    let (w, h) = (usize::try_from(p.p.w).ok()?, usize::try_from(p.p.h).ok()?);
    let bpc = u32::try_from(p.p.bpc).ok()?;
    if w == 0 || h == 0 || !(8..=12).contains(&bpc) {
        return None;
    }
    let ss = match p.p.layout {
        DAV1D_PIXEL_LAYOUT_I400 => None,
        DAV1D_PIXEL_LAYOUT_I420 => Some((1, 1)),
        DAV1D_PIXEL_LAYOUT_I422 => Some((1, 0)),
        _ => Some((0, 0)),
    };
    let (full_range, matrix) = match p.seq_hdr {
        // SAFETY: the sequence header lives as long as the picture.
        Some(sh) => unsafe {
            let sh = sh.as_ref();
            (sh.color_range != 0, sh.mtrx)
        },
        None => (false, 0),
    };
    let hbd = bpc > 8;
    let plane = |i: usize, pw: usize, ph: usize| -> Option<Vec<u16>> {
        let base = p.data[i]?.as_ptr() as *const u8;
        let stride = p.stride[if i == 0 { 0 } else { 1 }];
        let mut out = Vec::with_capacity(pw * ph);
        for y in 0..ph {
            // SAFETY: rows are `stride` bytes apart and hold `pw` samples.
            unsafe {
                let row = base.offset(y as isize * stride);
                if hbd {
                    let row = row as *const u16;
                    out.extend((0..pw).map(|x| row.add(x).read_unaligned()));
                } else {
                    out.extend((0..pw).map(|x| *row.add(x) as u16));
                }
            }
        }
        Some(out)
    };
    let y = plane(0, w, h)?;
    let (u, v) = match ss {
        None => (vec![], vec![]),
        Some((sx, sy)) => {
            let (cw, ch) = (w.div_ceil(1 << sx), h.div_ceil(1 << sy));
            (plane(1, cw, ch)?, plane(2, cw, ch)?)
        }
    };
    Some(Frame { w, h, bpc, ss, full_range, matrix, planes: [y, u, v] })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TD: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/testdata/");

    fn mean_abs_diff(a: &RgbaImage, b: &RgbaImage) -> f64 {
        let s: u64 = a.pixels().zip(b.pixels()).map(|(p, q)| (0..3).map(|c| p[c].abs_diff(q[c]) as u64).sum::<u64>()).sum();
        s as f64 / (a.width() * a.height() * 3) as f64
    }

    #[test]
    fn decodes_8bit_420_and_10bit_444_like_the_jpeg() {
        let jpeg = image::load_from_memory(&std::fs::read(format!("{TD}scene.jpg")).unwrap()).unwrap().to_rgba8();
        for f in ["scene.avif", "scene-444-10.avif"] {
            let b = std::fs::read(format!("{TD}{f}")).unwrap();
            assert!(is_avif(&b), "{f}");
            let img = decode(&b, 40_000_000).unwrap_or_else(|| panic!("{f} undecodable"));
            assert_eq!(img.dimensions(), jpeg.dimensions(), "{f}");
            // Lossy re-encode: colours must match closely, not exactly.
            let d = mean_abs_diff(&img, &jpeg);
            assert!(d < 12.0, "{f}: mean abs diff {d}");
        }
    }

    #[test]
    fn alpha_plane_is_applied() {
        let img = decode(&std::fs::read(format!("{TD}alpha.avif")).unwrap(), 40_000_000).unwrap();
        assert_eq!(img.dimensions(), (64, 48));
        let p = img.get_pixel(10, 10);
        assert!((100..=155).contains(&p[3]), "half transparent: {p:?}");
        // 0x3366CC: blue dominates.
        assert!(p[2] > p[0] + 60, "{p:?}");
    }

    #[test]
    fn rejects_garbage_truncation_and_oversize() {
        let b = std::fs::read(format!("{TD}scene.avif")).unwrap();
        assert!(!is_avif(b"\xff\xd8\xff\xe0 jpeg"));
        assert!(decode(b"not an avif at all, not even close", 1 << 30).is_none());
        assert!(decode(&b, 640 * 480 - 1).is_none(), "over the pixel limit");
        // avif-parse has a `debug_assert!` on bad box sync (an error in
        // release, where `panic = "abort"` makes it matter); test there only.
        if !cfg!(debug_assertions) {
            for cut in [16, 64, b.len() / 2, b.len() - 8] {
                assert!(decode(&b[..cut], 1 << 30).is_none(), "cut at {cut}");
            }
        }
        // Corrupt AV1 payload (container intact) fails cleanly.
        let mut bad = b.clone();
        let n = bad.len();
        for x in &mut bad[n - 200..n - 20] {
            *x ^= 0x5a;
        }
        let _ = decode(&bad, 1 << 30);
    }
}
