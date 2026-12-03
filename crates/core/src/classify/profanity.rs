//! Multilingual profanity matching over the embedded LDNOOBW word lists
//! (CC-BY-4.0), shared by the censor mode and the Bayesian tokenizer.
//!
//! Spaced scripts match whole tokens/phrases; Han/Kana/Thai-family scripts
//! (no spaces between words) match by substring, with short entries dropped.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock};

use parking_lot::Mutex;
use unicode_general_category::{GeneralCategory as GC, get_general_category};
use unicode_script::{Script, UnicodeScript};

macro_rules! lists {
    ($($lang:literal),+ $(,)?) => {
        &[$(($lang, include_str!(concat!("../../../../assets/profanity-words/", $lang, ".txt")))),+]
    };
}

static WORD_LISTS: &[(&str, &str)] = lists!(
    "ar",
    "cs",
    "da",
    "de",
    "en",
    "eo",
    "es",
    "fa",
    "fi",
    "fil",
    "fr-CA-u-sd-caqc",
    "fr",
    "hi",
    "hu",
    "it",
    "ja",
    "kab",
    "ko",
    "nl",
    "no",
    "pl",
    "pt",
    "ru",
    "sv",
    "th",
    "tlh",
    "tr",
    "zh"
);

/// Entries whose meaning in ordinary text overwhelms the slur.
const SKIPPED: &[&str] = &[
    "es:asesinato",
    "es:asno",
    "es:trio",
    "es:nazi",
    "nl:del",
    "nl:gat",
    "nl:hol",
    "nl:pot",
    "nl:paal",
    "nl:poot",
    "nl:knor",
    "sv:sås",
    "sv:hård",
    "pt:mama",
    "pt:saco",
    "fi:pano",
    "fi:muna",
    "it:fava",
    "it:biga",
    "it:mona",
    "it:topa",
    "tr:am",
    "tr:amı",
    "ru:gol",
    "ru:byk",
    "hu:fing",
];

fn is_letter(c: char) -> bool {
    matches!(
        get_general_category(c),
        GC::UppercaseLetter | GC::LowercaseLetter | GC::TitlecaseLetter | GC::ModifierLetter | GC::OtherLetter
    )
}
fn is_number(c: char) -> bool {
    matches!(get_general_category(c), GC::DecimalNumber | GC::LetterNumber | GC::OtherNumber)
}
fn is_mark(c: char) -> bool {
    matches!(get_general_category(c), GC::NonspacingMark | GC::SpacingMark)
}
fn is_symbol(c: char) -> bool {
    matches!(get_general_category(c), GC::MathSymbol | GC::CurrencySymbol | GC::ModifierSymbol | GC::OtherSymbol)
}

/// Scripts written without spaces between words.
pub fn is_unspaced(c: char) -> bool {
    (c as u32) >= 0x0e00
        && matches!(
            c.script(),
            Script::Han | Script::Hiragana | Script::Katakana | Script::Thai | Script::Lao | Script::Khmer | Script::Myanmar
        )
}

pub fn has_unspaced(s: &str) -> bool {
    s.chars().any(is_unspaced)
}

fn is_word(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric();
    }
    is_letter(c) || is_number(c) || is_mark(c)
}

fn long_enough_unspaced(s: &str) -> bool {
    let (mut han, mut other) = (0, 0);
    for c in s.chars().filter(|c| is_letter(*c)) {
        if matches!(c.script(), Script::Han | Script::Hiragana | Script::Katakana) {
            han += 1;
        } else {
            other += 1;
        }
    }
    (han > 0 && han + other >= 2) || han + other >= 3
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub text: String,
    pub start: usize,
    pub end: usize,
}

/// Lowercased word tokens (spaced scripts only) with byte offsets.
pub fn tokenize(text: &str) -> Vec<Token> {
    let mut out = Vec::with_capacity(text.len() / 8);
    let mut start: Option<usize> = None;
    let flush = |out: &mut Vec<Token>, start: &mut Option<usize>, end: usize| {
        if let Some(s) = start.take() {
            out.push(Token { text: text[s..end].to_lowercase(), start: s, end });
        }
    };
    for (i, c) in text.char_indices() {
        if is_word(c) && !is_unspaced(c) {
            start.get_or_insert(i);
        } else {
            flush(&mut out, &mut start, i);
        }
    }
    flush(&mut out, &mut start, text.len());
    out
}

/// Approximate word count without allocating: spaced-script words plus
/// one word per two characters of unspaced scripts (CJK, Thai, ...).
pub fn word_count(text: &str) -> usize {
    let (mut words, mut unspaced, mut in_word) = (0usize, 0usize, false);
    for c in text.chars() {
        if is_unspaced(c) {
            unspaced += 1;
            in_word = false;
        } else if is_word(c) {
            if !in_word {
                words += 1;
                in_word = true;
            }
        } else {
            in_word = false;
        }
    }
    words + unspaced / 2
}

pub fn phrase_key(s: &str) -> String {
    tokenize(s).into_iter().map(|t| t.text).collect::<Vec<_>>().join(" ")
}

fn is_latin_only(s: &str) -> bool {
    s.chars().filter(|c| is_letter(*c)).all(|c| c.script() == Script::Latin)
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub lang: &'static str,
    pub text: String,
    pub unspaced: bool,
    pub latin: bool,
}

fn make_entry(lang: &'static str, line: &str) -> Option<Entry> {
    let text = line.trim().to_lowercase();
    if text.is_empty() || text.starts_with('#') || SKIPPED.contains(&format!("{lang}:{text}").as_str()) {
        return None;
    }
    if has_unspaced(&text) {
        return long_enough_unspaced(&text).then_some(Entry { lang, text, unspaced: true, latin: false });
    }
    let toks = tokenize(&text);
    // "13." would mask every 13 on the page.
    if toks.is_empty() || toks.iter().all(|t| t.text.chars().all(is_number)) {
        return None;
    }
    let latin = is_latin_only(&text);
    Some(Entry { lang, text, unspaced: false, latin })
}

pub fn entries() -> &'static [Entry] {
    static E: LazyLock<Vec<Entry>> =
        LazyLock::new(|| WORD_LISTS.iter().flat_map(|(lang, body)| body.lines().filter_map(|l| make_entry(lang, l))).collect());
    &E
}

pub fn languages() -> Vec<&'static str> {
    let mut v: Vec<&str> = WORD_LISTS.iter().map(|(l, _)| *l).collect();
    v.sort_unstable();
    v
}

/// Longest-first substring index for unspaced scripts.
#[derive(Debug, Default)]
pub struct SubstringIndex {
    by_first: HashMap<char, Vec<Vec<char>>>,
}

fn lower_fast(c: char) -> char {
    let u = c as u32;
    if c.is_ascii() {
        return c.to_ascii_lowercase();
    }
    if (0x0e00..0x0f00).contains(&u) || (0x3000..0xa000).contains(&u) || (0xac00..0xd7b0).contains(&u) {
        return c;
    }
    c.to_lowercase().next().unwrap_or(c)
}

impl SubstringIndex {
    pub fn new(entries: impl IntoIterator<Item = String>) -> SubstringIndex {
        let mut x = SubstringIndex::default();
        for e in entries {
            x.add(&e);
        }
        x.finish();
        x
    }

    fn add(&mut self, entry: &str) {
        let rs: Vec<char> = entry.to_lowercase().chars().collect();
        if let Some(&f) = rs.first() {
            self.by_first.entry(f).or_default().push(rs);
        }
    }

    fn finish(&mut self) {
        for v in self.by_first.values_mut() {
            v.sort_by_key(|c| std::cmp::Reverse(c.len()));
            v.dedup();
        }
    }

    pub fn is_empty(&self) -> bool {
        self.by_first.is_empty()
    }

    /// Calls `f(entry, start, end)` for each non-overlapping longest match.
    pub fn scan(&self, text: &str, mut f: impl FnMut(String, usize, usize)) {
        if self.by_first.is_empty() {
            return;
        }
        let chars: Vec<(usize, char)> = text.char_indices().collect();
        let mut i = 0;
        while i < chars.len() {
            let (start, c) = chars[i];
            let mut advanced = false;
            if let Some(cands) = self.by_first.get(&lower_fast(c)) {
                for cand in cands {
                    if i + cand.len() <= chars.len() && cand.iter().enumerate().all(|(k, cc)| lower_fast(chars[i + k].1) == *cc) {
                        let j = i + cand.len();
                        let end = chars.get(j).map(|x| x.0).unwrap_or(text.len());
                        f(cand.iter().collect(), start, end);
                        i = j;
                        advanced = true;
                        break;
                    }
                }
            }
            if !advanced {
                i += 1;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

/// Phrase + substring matcher for one language selection.
#[derive(Debug, Default)]
pub struct Matcher {
    phrases: HashSet<String>,
    first_tok: HashMap<String, usize>,
    unspaced: SubstringIndex,
}

fn language_files(tag: &str) -> Vec<String> {
    let tag = tag.trim().to_ascii_lowercase().replace('_', "-");
    if tag.is_empty() {
        return vec![];
    }
    let primary = match tag.split('-').next().unwrap_or("") {
        "nb" | "nn" => "no",
        "tl" => "fil",
        p => p,
    }
    .to_string();
    let mut out = vec![primary.clone()];
    if primary == "fr" && tag.starts_with("fr-ca") {
        out.push("fr-ca-u-sd-caqc".into());
    }
    out
}

static CACHE: LazyLock<Mutex<HashMap<String, Arc<Matcher>>>> = LazyLock::new(Default::default);

impl Matcher {
    /// Latin-script words are limited to `langs` (default English); every
    /// non-Latin entry always applies. `extra` adds custom words.
    pub fn for_languages(langs: &[String], extra: &[String]) -> Arc<Matcher> {
        let mut sel: BTreeSet<String> = langs.iter().flat_map(|l| language_files(l)).collect();
        if sel.is_empty() {
            sel.insert("en".into());
        }
        let ex: BTreeSet<String> = extra.iter().map(|w| w.trim().to_lowercase()).filter(|w| !w.is_empty()).collect();
        let key = format!(
            "{}\0{}",
            sel.iter().cloned().collect::<Vec<_>>().join(","),
            ex.iter().cloned().collect::<Vec<_>>().join("\0")
        );
        if let Some(m) = CACHE.lock().get(&key) {
            return m.clone();
        }
        let mut m = Matcher::default();
        for e in entries() {
            if e.latin && !sel.contains(&e.lang.to_ascii_lowercase()) {
                continue;
            }
            m.add(&e.text, e.unspaced);
        }
        for w in &ex {
            m.add(w, has_unspaced(w));
        }
        m.unspaced.finish();
        let m = Arc::new(m);
        let mut c = CACHE.lock();
        if c.len() > 256 {
            c.clear();
        }
        c.insert(key, m.clone());
        m
    }

    fn add(&mut self, text: &str, unspaced: bool) {
        if unspaced {
            self.unspaced.add(text);
            return;
        }
        let toks = tokenize(text);
        let Some(first) = toks.first() else { return };
        self.phrases.insert(phrase_key(text));
        let n = self.first_tok.entry(first.text.clone()).or_default();
        *n = (*n).max(toks.len());
    }

    pub fn is_empty(&self) -> bool {
        self.phrases.is_empty() && self.unspaced.is_empty()
    }

    pub fn find(&self, text: &str) -> Vec<Span> {
        if self.is_empty() || text.is_empty() {
            return vec![];
        }
        let mut spans = vec![];
        if !self.phrases.is_empty() {
            let toks = tokenize(text);
            let mut i = 0;
            while i < toks.len() {
                if let Some(&max) = self.first_tok.get(&toks[i].text) {
                    let max = max.min(toks.len() - i);
                    for n in (1..=max).rev() {
                        let key = toks[i..i + n].iter().map(|t| t.text.as_str()).collect::<Vec<_>>().join(" ");
                        if self.phrases.contains(&key) {
                            spans.push(Span { start: toks[i].start, end: toks[i + n - 1].end });
                            i += n - 1;
                            break;
                        }
                    }
                }
                i += 1;
            }
        }
        self.unspaced.scan(text, |_, s, e| spans.push(Span { start: s, end: e }));
        merge_spans(spans)
    }

    pub fn contains(&self, text: &str) -> bool {
        !self.find(text).is_empty()
    }

    /// Mask matched words with `*` (marks dropped, punctuation kept).
    pub fn censor(&self, text: &str) -> (String, usize) {
        let spans = self.find(text);
        (mask(text, &spans), spans.len())
    }
}

fn merge_spans(mut spans: Vec<Span>) -> Vec<Span> {
    if spans.len() < 2 {
        return spans;
    }
    spans.sort_by_key(|s| s.start);
    let mut out: Vec<Span> = vec![spans[0]];
    for s in spans.into_iter().skip(1) {
        let last = out.last_mut().unwrap();
        if s.start <= last.end {
            last.end = last.end.max(s.end);
        } else {
            out.push(s);
        }
    }
    out
}

pub fn mask(text: &str, spans: &[Span]) -> String {
    if spans.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut prev = 0;
    for s in spans {
        out.push_str(&text[prev..s.start]);
        for c in text[s.start..s.end].chars() {
            if is_mark(c) {
                continue;
            }
            if is_letter(c) || is_number(c) || is_symbol(c) {
                out.push('*');
            } else {
                out.push(c);
            }
        }
        prev = s.end;
    }
    out.push_str(&text[prev..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenize_and_match() {
        let t = tokenize("Hello, WORLD-wide 日本 naïve");
        assert_eq!(t.iter().map(|x| x.text.as_str()).collect::<Vec<_>>(), vec!["hello", "world", "wide", "naïve"]);
        assert!(entries().len() > 1500);
        let m = Matcher::for_languages(&[], &["frak".into(), "bad phrase".into()]);
        let (out, n) = m.censor("What the FRAK is this bad   phrase?");
        assert_eq!(out, "What the **** is this ***   ******?");
        assert_eq!(n, 2);
        assert!(!m.contains("fraking"));
        // Non-Latin entries apply regardless of language selection.
        let zh = entries().iter().find(|e| e.lang == "zh" && e.unspaced).unwrap();
        assert!(m.contains(&format!("前{}后", zh.text)));
        // German words only when German is selected.
        let de = entries().iter().find(|e| e.lang == "de" && e.latin && !tokenize(&e.text).is_empty()).unwrap();
        let de_m = Matcher::for_languages(&["de-AT".into()], &[]);
        assert!(de_m.contains(&format!("x {} y", de.text)));
    }
}
