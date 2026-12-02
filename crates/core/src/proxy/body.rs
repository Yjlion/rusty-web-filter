//! Message bodies: either fully buffered (and identity-encoded) for the
//! addons that inspect content, or streamed straight through.

use std::io::Read;

use bytes::{Bytes, BytesMut};
use http::HeaderMap;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use hyper::body::Frame;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type HttpBody = BoxBody<Bytes, BoxError>;

#[derive(Default)]
pub enum Body {
    #[default]
    Empty,
    /// Buffered and identity-encoded.
    Full(Bytes),
    /// Passed through untouched (possibly still content-encoded).
    Stream(HttpBody),
}

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Body::Empty => f.write_str("Body::Empty"),
            Body::Full(b) => write!(f, "Body::Full({} bytes)", b.len()),
            Body::Stream(_) => f.write_str("Body::Stream"),
        }
    }
}

impl Body {
    pub fn full(b: impl Into<Bytes>) -> Body {
        Body::Full(b.into())
    }

    pub fn bytes(&self) -> Option<&Bytes> {
        match self {
            Body::Full(b) => Some(b),
            Body::Empty => {
                static E: Bytes = Bytes::new();
                Some(&E)
            }
            Body::Stream(_) => None,
        }
    }

    pub fn into_http(self) -> HttpBody {
        match self {
            Body::Empty => Empty::new().map_err(|e| match e {}).boxed(),
            Body::Full(b) => Full::new(b).map_err(|e| match e {}).boxed(),
            Body::Stream(s) => s,
        }
    }
}

pub fn box_incoming(b: hyper::body::Incoming) -> HttpBody {
    b.map_err(|e| Box::new(e) as BoxError).boxed()
}

/// Outcome of buffering a body up to a size cap.
pub enum Collected {
    Complete(Bytes),
    /// Exceeded the cap: the prefix already read, chained with the rest.
    TooLarge(HttpBody),
}

pub async fn collect_limited(mut body: HttpBody, limit: usize) -> Result<Collected, BoxError> {
    let mut buf = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        if let Ok(data) = frame.into_data() {
            buf.extend_from_slice(&data);
            if buf.len() > limit {
                let prefix = buf.freeze();
                let head = futures_util::stream::once(async move { Ok::<_, BoxError>(Frame::data(prefix)) });
                let rest = body.into_data_stream().map_ok_frames();
                let stream = futures_util::StreamExt::chain(head, rest);
                return Ok(Collected::TooLarge(StreamBody::new(stream).boxed()));
            }
        }
    }
    Ok(Collected::Complete(buf.freeze()))
}

trait MapOkFrames {
    fn map_ok_frames(self) -> impl futures_util::Stream<Item = Result<Frame<Bytes>, BoxError>> + Send + Sync + 'static;
}

impl<S> MapOkFrames for S
where
    S: futures_util::Stream<Item = Result<Bytes, BoxError>> + Send + Sync + 'static,
{
    fn map_ok_frames(self) -> impl futures_util::Stream<Item = Result<Frame<Bytes>, BoxError>> + Send + Sync + 'static {
        futures_util::StreamExt::map(self, |r| r.map(Frame::data))
    }
}

/// Content codings this proxy can decode (and so may advertise upstream).
pub const SUPPORTED_ENCODINGS: &[&str] = &["gzip", "deflate", "br", "zstd"];

/// Keep only codings we can decode from a client's Accept-Encoding.
pub fn filter_accept_encoding(v: &str) -> String {
    let kept: Vec<&str> = v
        .split(',')
        .map(str::trim)
        .filter(|t| {
            let name = t.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
            SUPPORTED_ENCODINGS.contains(&name.as_str()) || name == "identity"
        })
        .collect();
    kept.join(", ")
}

/// Decode `data` per a Content-Encoding header value (comma-separated chain,
/// applied in order, so decode in reverse). `None` = unsupported coding.
pub fn decode(data: &[u8], encoding: &str, limit: usize) -> Option<Vec<u8>> {
    let mut cur = data.to_vec();
    let codings: Vec<String> =
        encoding.split(',').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty() && s != "identity").collect();
    for c in codings.iter().rev() {
        let mut out = Vec::new();
        let ok = match c.as_str() {
            "gzip" | "x-gzip" => flate2::read::MultiGzDecoder::new(&cur[..]).take(limit as u64 + 1).read_to_end(&mut out).is_ok(),
            "deflate" => {
                // Servers disagree on zlib-wrapped vs raw deflate; try both.
                flate2::read::ZlibDecoder::new(&cur[..]).take(limit as u64 + 1).read_to_end(&mut out).is_ok() || {
                    out.clear();
                    flate2::read::DeflateDecoder::new(&cur[..]).take(limit as u64 + 1).read_to_end(&mut out).is_ok()
                }
            }
            "br" => brotli::Decompressor::new(&cur[..], 8192).take(limit as u64 + 1).read_to_end(&mut out).is_ok(),
            "zstd" => match ruzstd::decoding::StreamingDecoder::new(&cur[..]) {
                Ok(d) => d.take(limit as u64 + 1).read_to_end(&mut out).is_ok(),
                Err(_) => false,
            },
            _ => return None,
        };
        if !ok || out.len() > limit {
            return None;
        }
        cur = out;
    }
    Some(cur)
}

/// After replacing a body with identity bytes, drop stale framing headers.
pub fn strip_encoding_headers(h: &mut HeaderMap) {
    h.remove(CONTENT_ENCODING);
    h.remove(CONTENT_LENGTH);
    h.remove(http::header::TRANSFER_ENCODING);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn decode_codings() {
        let plain = b"hello world hello world".to_vec();
        let mut gz = flate2::write::GzEncoder::new(vec![], Default::default());
        gz.write_all(&plain).unwrap();
        let gz = gz.finish().unwrap();
        assert_eq!(decode(&gz, "gzip", 1 << 20).unwrap(), plain);
        let mut z = flate2::write::ZlibEncoder::new(vec![], Default::default());
        z.write_all(&plain).unwrap();
        assert_eq!(decode(&z.finish().unwrap(), "deflate", 1 << 20).unwrap(), plain);
        let mut br = vec![];
        brotli::CompressorWriter::new(&mut br, 4096, 5, 22).write_all(&plain).unwrap();
        assert_eq!(decode(&br, "br", 1 << 20).unwrap(), plain);
        assert!(decode(b"x", "compress", 10).is_none());
        assert_eq!(decode(&plain, "", 100).unwrap(), plain);
        assert!(decode(&gz, "gzip", 5).is_none(), "limit enforced");
        assert_eq!(filter_accept_encoding("gzip, deflate, br, zstd, sdch;q=0.5"), "gzip, deflate, br, zstd");
    }
}
