//! Adult-text classifier (block) and profanity censor (mask words in HTML
//! text nodes only, so a clean page passes byte-identical).

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{Arc, LazyLock};
use std::time::Instant;

use async_trait::async_trait;
use regex::Regex;

use crate::classify::profanity::Matcher;
use crate::classify::textbayes::Model;
use crate::metrics;
use crate::models::TextClassifierConfig;
use crate::proxy::matching::in_url_scope;
use crate::proxy::{Addon, Flow};

static ADULT_KEYWORDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(porn|pornography|xxx|hentai|nude|naked|erotic|masturbat|orgasm|penis|vagina|anal sex|oral sex|blowjob|handjob|gangbang|threesome|escort service|cam girl|onlyfans|nsfw|adult content)\b",
    )
    .unwrap()
});
static HTML_CODE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<script\b[^>]*>.*?</script\s*>|<style\b[^>]*>.*?</style\s*>").unwrap());
static HTML_TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<[^>]+>").unwrap());
static HTML_LANG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?is)<html\b[^>]*?\blang\s*=\s*["']?([A-Za-z]{2,3}(?:[-_][A-Za-z0-9]+)*)"#).unwrap());

const MIN_KEYWORD_HITS: f64 = 3.0;
/// Keyword hits per 1000 words needed on longer pages (adult pages measure
/// 5 to 30; encyclopedia articles on art, biology or health stay under 2).
const KEYWORD_HITS_PER_1000_WORDS: f64 = 4.0;

/// High-precision prefilter: three hits is a block on a short page; a long
/// page needs the same density (one hit per 250 words).
pub fn keyword_score(text: &str) -> f64 {
    let words = crate::classify::profanity::word_count(text) as f64;
    let needed = MIN_KEYWORD_HITS.max(words * KEYWORD_HITS_PER_1000_WORDS / 1000.0);
    (ADULT_KEYWORDS.find_iter(text).count() as f64 / needed).min(1.0)
}

/// Text verdict shared by the filter and the Tools page.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TextVerdict {
    pub block: bool,
    pub keyword: f64,
    /// Bayesian score; None when the keyword prefilter decided or the text
    /// is too short or has nothing scorable.
    pub ml: Option<f64>,
}

/// Classify page text (no metrics).
pub fn classify(text: &str, threshold: f64) -> TextVerdict {
    let keyword = keyword_score(text);
    if keyword >= 1.0 {
        return TextVerdict { block: true, keyword, ml: None };
    }
    if text.trim().len() < MIN_SCORED_CHARS {
        // Too little text for the Bayesian scorer to be meaningful.
        return TextVerdict { block: false, keyword, ml: None };
    }
    let ml = Model::embedded().score(text);
    TextVerdict { block: ml.is_some_and(|p| p >= threshold), keyword, ml }
}

const MIN_SCORED_CHARS: usize = 100;

pub fn strip_html(html: &str) -> String {
    HTML_TAG.replace_all(&HTML_CODE.replace_all(html, " "), " ").into_owned()
}

pub fn should_block(text: &str, threshold: f64) -> bool {
    let started = Instant::now();
    let v = classify(text, threshold);
    if v.keyword < 1.0 && v.ml.is_none() && text.trim().len() < MIN_SCORED_CHARS {
        return false;
    }
    let result = match (v.block, v.ml) {
        (true, _) => metrics::RESULT_NSFW,
        (false, None) => metrics::RESULT_ERROR,
        (false, Some(_)) => metrics::RESULT_CLEAN,
    };
    metrics::observe_classifier("text", started, result);
    v.block
}

/// Page languages for Latin-script censoring: configured > `<html lang>` >
/// Content-Language (> English inside the matcher).
pub fn censor_languages(configured: &[String], body: &[u8], content_language: &str) -> Vec<String> {
    if !configured.is_empty() {
        return configured.to_vec();
    }
    let head = String::from_utf8_lossy(&body[..body.len().min(8192)]);
    if let Some(c) = HTML_LANG.captures(&head) {
        return vec![c[1].to_string()];
    }
    content_language.split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect()
}

const SKIP_TAGS: &[&str] =
    &["script", "style", "textarea", "noscript", "xmp", "plaintext", "iframe", "noembed", "noframes", "template", "code", "pre"];

struct Frame {
    id: u64,
    matcher: Arc<Matcher>,
    skip: bool,
}

/// Mask matched words in text nodes outside script/style/code/... Elements
/// with a `lang` attribute switch the word list (unless pinned by config).
pub fn censor_html(body: &[u8], page: Arc<Matcher>, for_lang: Option<&dyn Fn(&str) -> Arc<Matcher>>) -> (Vec<u8>, usize) {
    use lol_html::html_content::ContentType;
    use lol_html::{HtmlRewriter, Settings, doc_text, element};

    let stack = Rc::new(RefCell::new(vec![Frame { id: 0, matcher: page, skip: false }]));
    let total = Rc::new(RefCell::new(0usize));
    let buf = Rc::new(RefCell::new(String::new()));
    let next_id = Rc::new(RefCell::new(1u64));
    let mut out = Vec::with_capacity(body.len());
    {
        let (s1, s2, s3) = (stack.clone(), stack.clone(), stack.clone());
        let (t1, b1, n1) = (total.clone(), buf.clone(), next_id.clone());
        let mut rw = HtmlRewriter::new(
            Settings::new()
                .append_element_content_handler(element!("*", move |el| {
                    if !el.can_have_content() {
                        return Ok(());
                    }
                    let tag = el.tag_name();
                    let (top_m, top_skip) = {
                        let st = s1.borrow();
                        let t = st.last().unwrap();
                        (t.matcher.clone(), t.skip)
                    };
                    let matcher = match (for_lang, el.get_attribute("lang")) {
                        (Some(f), Some(l)) if !l.is_empty() => f(&l),
                        _ => top_m,
                    };
                    let id = {
                        let mut n = n1.borrow_mut();
                        *n += 1;
                        *n
                    };
                    s1.borrow_mut().push(Frame { id, matcher, skip: top_skip || SKIP_TAGS.contains(&tag.as_str()) });
                    let s = s2.clone();
                    if let Some(handlers) = el.end_tag_handlers() {
                        let h: lol_html::EndTagHandler<'static> = Box::new(move |_end| {
                            let mut st = s.borrow_mut();
                            if let Some(pos) = st.iter().rposition(|f| f.id == id) {
                                st.truncate(pos.max(1));
                            }
                            Ok(())
                        });
                        handlers.push(h);
                    }
                    Ok(())
                }))
                .append_document_content_handler(doc_text!(move |t| {
                    let (matcher, skip) = {
                        let st = s3.borrow();
                        let f = st.last().unwrap();
                        (f.matcher.clone(), f.skip)
                    };
                    if skip {
                        return Ok(());
                    }
                    // Text may arrive in chunks: censor whole text nodes.
                    b1.borrow_mut().push_str(t.as_str());
                    if !t.last_in_text_node() {
                        t.remove();
                        return Ok(());
                    }
                    let whole = std::mem::take(&mut *b1.borrow_mut());
                    let (masked, n) = matcher.censor(&whole);
                    *t1.borrow_mut() += n;
                    t.replace(if n > 0 { &masked } else { &whole }, ContentType::Html);
                    Ok(())
                })),
            |c: &[u8]| out.extend_from_slice(c),
        );
        if rw.write(body).is_err() || rw.end().is_err() {
            return (body.to_vec(), 0);
        }
    }
    let n = *total.borrow();
    if n == 0 { (body.to_vec(), 0) } else { (out, n) }
}

pub struct TextClassifier;

fn applies(f: &Flow) -> Option<TextClassifierConfig> {
    if f.exempt() {
        return None;
    }
    let p = f.policy.as_ref()?;
    let cfg = &p.text_classifier;
    if !cfg.enabled || !f.response.as_ref()?.content_type().contains("text/html") {
        return None;
    }
    in_url_scope(&f.host(), f.url.as_str(), &cfg.exclude, &cfg.include_only).then(|| cfg.clone())
}

#[async_trait]
impl Addon for TextClassifier {
    fn name(&self) -> &'static str {
        "text_classifier"
    }

    fn wants_response_body(&self, f: &Flow) -> bool {
        applies(f).is_some()
    }

    async fn on_response(&self, f: &mut Flow) {
        let Some(cfg) = applies(f) else { return };
        let Some(body) = f.response.as_ref().and_then(|r| r.body_bytes().cloned()) else { return };
        let content_language = f
            .response
            .as_ref()
            .and_then(|r| r.headers.get("content-language"))
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let res = tokio::task::spawn_blocking(move || {
            if cfg.mode.blocks() && should_block(&strip_html(&String::from_utf8_lossy(&body)), cfg.threshold) {
                return Err(());
            }
            if !cfg.mode.censors() {
                return Ok(None);
            }
            let langs = censor_languages(&cfg.censor_languages, &body, &content_language);
            let page = Matcher::for_languages(&langs, &cfg.censor_words);
            let words = cfg.censor_words.clone();
            let per_elem = move |l: &str| Matcher::for_languages(&[l.to_string()], &words);
            let for_lang: Option<&dyn Fn(&str) -> Arc<Matcher>> =
                if cfg.censor_languages.is_empty() { Some(&per_elem) } else { None };
            let (out, n) = censor_html(&body, page, for_lang);
            Ok((n > 0).then_some(out))
        })
        .await
        .unwrap_or(Ok(None));
        match res {
            Err(()) => f.block("Adult text content detected", "text_classifier"),
            Ok(Some(out)) => {
                if let Some(r) = f.response.as_mut() {
                    r.set_body(out);
                }
                f.wf_action = "modified".into();
                f.wf_component = "text_classifier".into();
            }
            Ok(None) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn censor_text_nodes_only() {
        let m = Matcher::for_languages(&[], &["frak".into()]);
        let html = br#"<html><head><title>frak</title><script>var frak=1;</script></head><body><p>what the frak</p><code>frak</code><a href="/frak">frak!</a></body></html>"#;
        let (out, n) = censor_html(html, m.clone(), None);
        let out = String::from_utf8(out).unwrap();
        assert_eq!(n, 3, "{out}");
        assert!(out.contains("var frak=1") && out.contains("<code>frak</code>") && out.contains("href=\"/frak\""));
        assert!(out.contains("what the ****") && out.contains("****!</a>"));
        let clean = b"<p>Hello &amp; welcome <br> friend</p>";
        let (o, n) = censor_html(clean, m, None);
        assert_eq!((o.as_slice(), n), (&clean[..], 0));
    }

    #[test]
    fn lang_scoping() {
        let de_word = crate::classify::profanity::entries().iter().find(|e| e.lang == "de" && e.latin).unwrap().text.clone();
        let page = Matcher::for_languages(&["en".into()], &[]);
        let f = |l: &str| Matcher::for_languages(&[l.to_string()], &[]);
        let html = format!("<p>{de_word}</p><div lang=\"de\"><p>{de_word}</p></div><p>{de_word}</p>");
        let (out, n) = censor_html(html.as_bytes(), page, Some(&f));
        assert_eq!(n, 1, "{}", String::from_utf8_lossy(&out));
        assert_eq!(censor_languages(&[], b"<html lang=\"pt-BR\">", "de"), vec!["pt-BR"]);
        assert_eq!(censor_languages(&[], b"<html>", "de, fr"), vec!["de", "fr"]);
    }

    #[test]
    fn blocking() {
        assert!(should_block("porn xxx nude", 0.8));
        assert!(!should_block("short text", 0.8));
        assert_eq!(keyword_score("one porn"), 1.0 / 3.0);
        // Three stray keywords in a long article are not a block; dense ones are.
        let filler = "The museum opens at nine and the garden club meets on Thursdays. ".repeat(150);
        let article = format!("{filler} a nude statue {filler} a naked runner {filler} nude bathers {filler}");
        assert!(keyword_score(&article) < 1.0, "{}", keyword_score(&article));
        assert!(!should_block(&article, 0.8));
        assert!(should_block(&"porn videos xxx and nude cams. ".repeat(40), 0.8));
        assert_eq!(strip_html("<b>a</b><script>x</script>b").split_whitespace().collect::<Vec<_>>(), vec!["a", "b"]);
    }
}
