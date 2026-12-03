//! Embedded Naive Bayes adult-text scorer. Curated high-weight features plus
//! every LDNOOBW language at a light weight (see assets/textbayes_NOTICE).

use std::collections::HashMap;
use std::sync::OnceLock;

use serde::Deserialize;

use super::profanity::{self, SubstringIndex};

static MODEL_JSON: &str = include_str!("../../../../assets/textbayes_model.json");

/// Evidence is measured per this many words. The model only knows adult-
/// leaning terms (ordinary words add nothing), so without this a long
/// article piles up stray hits ("sexual", "nude" in an art history page)
/// until it outweighs the prior; an adult page is dense with them.
pub const REFERENCE_WORDS: f64 = 300.0;

#[derive(Deserialize)]
struct ModelData {
    adult_prior: f64,
    safe_prior: f64,
    adult_total: f64,
    safe_total: f64,
    features: Vec<Feature>,
}

#[derive(Deserialize, Clone)]
struct Feature {
    text: String,
    adult: f64,
    safe: f64,
}

pub struct Model {
    adult_prior: f64,
    safe_prior: f64,
    adult_total: f64,
    safe_total: f64,
    vocab: f64,
    features: HashMap<String, (f64, f64)>,
    max_phrase: usize,
    unspaced: SubstringIndex,
}

fn normalize_token(t: String) -> String {
    match t.as_str() {
        "cams" => "cam".into(),
        "pics" => "pic".into(),
        "photos" => "photo".into(),
        "videos" => "video".into(),
        "webcams" => "webcam".into(),
        s if s.len() > 4 && s.ends_with("ies") => format!("{}y", &s[..s.len() - 3]),
        _ => t,
    }
}

fn tokenize(s: &str) -> Vec<String> {
    profanity::tokenize(s).into_iter().map(|t| normalize_token(t.text)).collect()
}

impl Model {
    /// The embedded model (parsed once).
    pub fn embedded() -> &'static Model {
        static M: OnceLock<Model> = OnceLock::new();
        M.get_or_init(|| Model::from_json(MODEL_JSON).expect("embedded text model"))
    }

    fn from_json(s: &str) -> Result<Model, String> {
        let d: ModelData = serde_json::from_str(s).map_err(|e| e.to_string())?;
        if d.adult_prior <= 0.0 || d.safe_prior <= 0.0 || d.adult_total <= 0.0 || d.safe_total <= 0.0 || d.features.is_empty() {
            return Err("invalid text model".into());
        }
        let mut features = HashMap::new();
        let mut unspaced = vec![];
        let mut max_phrase = 0;
        for f in d.features {
            if f.adult < 0.0 || f.safe < 0.0 {
                return Err(format!("feature {:?} has a negative count", f.text));
            }
            if profanity::has_unspaced(&f.text) {
                let key = f.text.trim().to_lowercase();
                if !features.contains_key(&key) {
                    unspaced.push(key.clone());
                }
                features.insert(key, (f.adult, f.safe));
                continue;
            }
            let key = tokenize(&f.text).join(" ");
            if key.is_empty() {
                continue;
            }
            max_phrase = max_phrase.max(key.matches(' ').count() + 1);
            features.insert(key, (f.adult, f.safe));
        }
        Ok(Model {
            adult_prior: d.adult_prior,
            safe_prior: d.safe_prior,
            adult_total: d.adult_total,
            safe_total: d.safe_total,
            vocab: features.len() as f64,
            features,
            max_phrase,
            unspaced: SubstringIndex::new(unspaced),
        })
    }

    fn extract(&self, text: &str) -> Vec<String> {
        let mut hits = vec![];
        let mut seen: HashMap<String, u32> = HashMap::new();
        let mut push = |k: String, hits: &mut Vec<String>| {
            let n = seen.entry(k.clone()).or_default();
            if *n < 4 {
                *n += 1;
                hits.push(k);
            }
        };
        self.unspaced.scan(text, |e, _, _| push(e, &mut hits));
        let toks = tokenize(text);
        for i in 0..toks.len() {
            for n in (1..=self.max_phrase.min(toks.len() - i)).rev() {
                let phrase = toks[i..i + n].join(" ");
                if self.features.contains_key(&phrase) {
                    push(phrase, &mut hits);
                    break;
                }
            }
        }
        hits
    }

    /// P(adult | text); None when there is no scorable text at all. The
    /// hits' evidence is scaled to [`REFERENCE_WORDS`] for longer texts.
    pub fn score(&self, text: &str) -> Option<f64> {
        let hits = self.extract(text);
        if hits.is_empty() {
            if tokenize(text).is_empty() && !profanity::has_unspaced(text) {
                return None;
            }
            return Some(self.adult_prior / (self.adult_prior + self.safe_prior));
        }
        let evidence: f64 = hits
            .iter()
            .map(|h| {
                let (a, s) = self.features[h];
                ((a + 1.0) / (self.adult_total + self.vocab)).ln() - ((s + 1.0) / (self.safe_total + self.vocab)).ln()
            })
            .sum();
        let scale = (REFERENCE_WORDS / profanity::word_count(text).max(1) as f64).min(1.0);
        let x = (self.adult_prior / self.safe_prior).ln() + scale * evidence;
        Some(if x >= 0.0 { 1.0 / (1.0 + (-x).exp()) } else { x.exp() / (1.0 + x.exp()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenize_normalizes() {
        assert_eq!(tokenize("Adult-content, XXX, and CAM girls!"), vec!["adult", "content", "xxx", "and", "cam", "girls"]);
        assert_eq!(tokenize("adult videos and live webcams").join(" "), "adult video and live webcam");
        assert_eq!(tokenize("Größe ÜBER-Cool пизда"), vec!["größe", "über", "cool", "пизда"]);
    }

    #[test]
    fn merges_duplicates() {
        let m = Model::from_json(
            r#"{"adult_prior":0.01,"safe_prior":0.99,"adult_total":100,"safe_total":100,
               "features":[{"text":"Adult Content","adult":5,"safe":1},{"text":"adult-content","adult":8,"safe":1}]}"#,
        )
        .unwrap();
        assert_eq!(m.features.len(), 1);
        assert!(Model::from_json(r#"{"adult_prior":0,"safe_prior":0,"adult_total":0,"safe_total":0,"features":[]}"#).is_err());
    }

    #[test]
    fn scores() {
        let m = Model::embedded();
        assert!(
            m.score("Welcome to our gardening club. Today we discuss weather, soil, compost, and spring flowers.").unwrap() < 0.8
        );
        assert!(
            m.score("This page advertises adult video galleries, live sex webcam shows, porn video clips, and xxx content.")
                .unwrap()
                >= 0.8
        );
        assert!(
            m.score("Browse free adult videos, live webcams, private cam shows, nude pics, and sexy videos.").unwrap() >= 0.8
        );
        let one = m.score("This page mentions nsfw content.").unwrap();
        let many = m.score("This page mentions nsfw content, adult video, porn video, and live sex webcam shows.").unwrap();
        assert!(many > one);
        assert!(m.score("   !!!   ").is_none());
        assert!(m.score("今日はいい天気です").is_some());
        for t in [
            "So ein Arschloch! Der Mistkerl hat mein Fahrrad geklaut, dieser Wichser. Ich bin stinksauer und gehe jetzt nach Hause.",
            "¡Qué cabrón! Ese gilipollas me robó la bicicleta. Estoy muy enfadado y me voy a casa ahora mismo.",
            "This fucking printer is shit. What a bullshit morning, the bastard thing jammed again before my meeting.",
            "Этот мудак опять сломал принтер, хрен знает что теперь делать. Пойду домой.",
        ] {
            assert!(m.score(t).unwrap() < 0.8, "{t}");
        }
        // A long benign article with a few stray terms is not adult text.
        let filler = "The library opens at nine. Volunteers sort donated books and plan reading hours. ".repeat(200);
        let article =
            format!("{filler} Statues of the nude male figure, sexual symbolism and an erotic poem are discussed. {filler}");
        assert!(m.score(&article).unwrap() < 0.5, "{}", m.score(&article).unwrap());
        for (neutral, explicit) in [
            (
                "今日は公園で散歩をして、美味しいラーメンを食べました。天気がとても良かったです。",
                "無修正のアダルト動画、フェラチオ、中出し、ぶっかけ、手コキ、潮吹きの動画を毎日更新。",
            ),
            (
                "今天我们去公园散步，然后吃了很好吃的面条。天气非常好。",
                "免费三级片、色情电影、成人电影、黄色网站、口交、肛交视频每日更新。",
            ),
            ("오늘은 공원에서 산책을 하고 맛있는 음식을 먹었습니다.", "무료 포르노 야동 섹스 몰카 하드코어 영상 매일 업데이트"),
            (
                "Сегодня мы гуляли в парке и ели вкусное мороженое.",
                "Бесплатное порно видео, ебля, минет, анальный секс, сиськи и пизда каждый день.",
            ),
        ] {
            let (n, e) = (m.score(neutral).unwrap(), m.score(explicit).unwrap());
            assert!(e > n && n < 0.8, "{neutral}: {n} vs {e}");
        }
    }
}
