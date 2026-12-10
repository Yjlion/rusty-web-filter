---
title: Content classifiers
parent: Research
nav_order: 1
---

# NSFW image and text classifiers for Rust
{: .no_toc }

Researched December 2026. Model claims below are the publishers' own unless
stated. The image model's defaults and a DistilBERT text model have been
measured: see [Image evaluation](#image-evaluation-december-2026),
[Text evaluation](#text-evaluation-december-2026) and
[Toxicity evaluation](#toxicity-evaluation-december-2026).

1. TOC
{:toc}

## Summary

- **Keep `tract` as the runtime.** It is pure Rust, so the static musl
  single binary stays possible. `ort` (ONNX Runtime) is faster but links a C++
  library; `candle` is the pure-Rust alternative if a model is easier to run
  from safetensors than from ONNX.
- **The image model is the latest GantMan release (1.2.0, May 2020).** The
  embedded weights match that release's `saved_model.tflite` (fp16-rounded);
  the project has published no model since. On a labelled set it reaches
  ROC-AUC 0.996 once the skin prefilter is removed, which is now the
  default. A larger ViT (Marqo ViT-Tiny@384) was evaluated and dropped:
  about 3x slower for a small gain.
- **For text, DistilBERT is not worth shipping now.** It separates adult
  from clean text better than Naive Bayes and blocks far fewer health and
  anatomy pages, but takes seconds per page and flags a quarter of clean
  forum comments. Naive Bayes blocks 18 % of sensitive-but-benign Wikipedia
  articles; fix that in the Bayes model, which first has to be made
  reproducible (its build inputs are not in this repository).
- **bert-tiny-toxicity is not worth shipping either.** It is fast (63 ms per
  512-token window) but it is not an NSFW model, and on English comments
  it was not trained on it flags a quarter to a third of the clean ones
  ([Toxicity evaluation](#toxicity-evaluation-december-2026)).
- Remaining cheap wins: decode AVIF, pre-convert models to NNEF.

## What runs today

### Image (`crates/core/src/classify/image.rs`, `addons/image.rs`)

| | |
|---|---|
| Model | GantMan/nsfw_model release 1.2.0 (`mobilenet_v2_140_224.1`, the latest), MobileNetV2 1.4 @ 224, MIT. `assets/nsfw224.onnx`, 8.6 MB, rebuilt from an fp16 NSFWG1 `model.bin` by `tools/modelbin_to_onnx.py` |
| Runtime | `tract-onnx` 0.23 (pure Rust), loaded once, `into_optimized()` at warm-up |
| Input | stretched to 224×224 (aspect ratio not kept, no crop), RGB in [0,1], no mean/std normalisation |
| Output | 5 classes; score = porn + hentai (the `sexy` class is not counted); default threshold 0.45 |
| Prefilter | none: every decoded image runs through the CNN (an earlier skin prefilter was removed, see below) |
| Formats | JPEG, PNG, GIF, WebP via `image` 0.25; up to 3 frames sampled from the first 12 of an animation. AVIF (still, reduced still-picture header) via `avif-parse` + `rav1d` (`classify/avif.rs`). Others are undecodable and pass unless the policy sets `block_undecodable` |
| Concurrency | `Semaphore` sized to CPU count, work in `spawn_blocking` |
| Caching | scores cached by content hash (`moka`, 8192 entries, 1 h) |

Known weaknesses:
- Low scores on obvious nudity (fixture ≈ 0.11; a separate reference engine gave
  0.145 on the same weights, so this is the model, not the runtime). The tests use 0.05.
- Stretching wide images to a square distorts bodies, which this model was not
  trained on.
- The reference fixtures (`matches_reference_fixtures`) tie the current
  weights in place. A new model needs its own fixtures and an explicit
  decision to change them.

### Text (`addons/text.rs`, `classify/textbayes.rs`, `classify/profanity.rs`)

- Stage 1: an English-only adult keyword regex (~22 terms) with a density
  rule; a high density blocks immediately.
- Stage 2: embedded Naive Bayes (`assets/textbayes_model.json`, 124 KB, 2417
  phrase features; LDNOOBW lists for 28 languages as low-weight features),
  evidence scaled per 300 words, default threshold 0.8. CJK and Thai use
  substring matching.
- The model cannot be rebuilt from this repository: `assets/textbayes_NOTICE`
  refers to `scripts/text_bayes_curated.json` and
  `scripts/build_text_bayes_model.go`, which are not in this repository.

## Inference runtimes

| Runtime | Pure Rust | Notes |
|---|---|---|
| [`tract`](https://docs.rs/crate/tract-onnx) | yes | In use. Small, self-contained, ONNX and NNEF. Strong on CNNs; transformer (ViT/BERT) speed must be measured. Models can be pre-converted to NNEF to skip ONNX parsing and optimisation at start-up and drop `tract-onnx`/`prost` from the binary. |
| [`ort`](https://docs.rs/crate/ort) 2.0 (ONNX Runtime 1.28) | no (C++) | Fastest on CPU, mature int8 kernels. Needs the onnxruntime library: either linked (breaks the fully static musl build, adds ~10–20 MB) or loaded at runtime (`load-dynamic`, a second file to ship). Only worth it if a large model is adopted. |
| [`candle`](https://github.com/huggingface/candle) | yes | Hugging Face's Rust framework. Ships ViT, EfficientNet, MobileNetV4, ResNet, BERT implementations that load safetensors directly, so no ONNX export. Optional MKL/Accelerate. Larger dependency than tract. |
| [`oxionnx`](https://docs.rs/crate/oxionnx), [`runnx`](https://docs.rs/crate/runnx/latest) | yes | Young (0.x), not ready for production. |

Recommendation: stay on tract. It ran a ViT and DistilBERT (fp32) unchanged,
but DistilBERT is about 4.5x slower than onnxruntime on one thread; measure
candle or `ort` only if a transformer is ever adopted.

## Image model candidates

| Model | Arch / size | Licence | Notes |
|---|---|---|---|
| [Marqo/nsfw-image-detection-384](https://huggingface.co/Marqo/nsfw-image-detection-384) | ViT-Tiny/16 @ 384, ~22 MB | Apache-2.0 | Evaluated and dropped: AUC 0.999 against 0.996, but about 3x slower (0.48 s vs 0.17 s per image on x86) and flags about 80 % of suggestive (lingerie-level) images. |
| [Falconsai/nsfw_image_detection](https://huggingface.co/Falconsai/nsfw_image_detection) | ViT-Base/16 @ 224, ~86 M params (345 MB fp32, ~88 MB int8 ONNX) | Apache-2.0 | Popular, binary. Too heavy to embed; possible as an optional download. |
| [taufiqdp MobileNetV4-small NSFW](https://huggingface.co/taufiqdp/mobilenetv4_conv_small.e2400_r224_in1k_nsfw_classifier) | 2.5 M params, ~10 MB | check | Same cost class as today. Verify licence and accuracy on the harness. |
| [AdamCodd/vit-base-nsfw-detector](https://huggingface.co/AdamCodd/vit-base-nsfw-detector/tree/main/onnx) | ViT-Base, 345 MB / 89 MB int8 | check | Too large. |
| [OwenElliott image-safety-classifier](https://huggingface.co/OwenElliott/image-safety-classifier-xs) | ONNX, xs/s sizes | check | Three classes (SFW/NSFW/NSFL): gore too. Worth a look. |
| NudeNet | YOLO detector with body-part boxes | **AGPL-3.0** weights | Incompatible with shipping an MIT binary. Exclude. |
| LAION CLIP NSFW head | MLP on CLIP ViT-L/14 | MIT | Needs the ~900 MB CLIP encoder. Exclude. |
| [GantMan/nsfw_model](https://github.com/GantMan/nsfw_model) (current) | MobileNetV2 1.4 @ 224, 4.3 M params | MIT | Release 1.2.0 is the latest (1.1.0 was a larger 6.1 M-param model). No newer weights. |

## Image evaluation (December 2026)

Run with `crates/core/examples/eval_images.rs` (the model runs once per
image; the way its five outputs are combined is swept offline).

**Data** (local only, not committed): 400 NSFW images (levels L3 nude and L4
explicit, 200 each) from
[cashbox-nsfw-image-level](https://huggingface.co/datasets/jiangchengchengNLP/cashbox-nsfw-image-level)
(Apache-2.0); 400 SFW images from COCO val2017 (100 with people in
swimwear/sport/bed/couch scenes, 200 other people, 100 without people); and,
reported separately, 300 "suggestive" images (levels L1/L2: lingerie,
revealing clothing, no nudity), where blocking is a policy choice. The NSFW
and SFW sources differ in style, so absolute numbers are optimistic; use
them to compare settings.

**Latency**: 144 ms p50 / 187 ms p95 per image, decode included, one
thread, Xeon Gold 6252 @ 2.1 GHz (dev build, `webfilter-core` at
opt-level 2).

Skin prefilter (cut-off on the share of skin-coloured pixels below which the
CNN is skipped) and weight of the `sexy` class, at the lowest threshold that
flags at most 2 % of SFW images:

| Prefilter cut-off | `sexy` weight | ROC-AUC | Recall (threshold) | Suggestive flagged |
|---|---|---|---|---|
| 7 % (old default) | 0.5 (old default) | 0.979 | 0.953 (0.50) | 54 % |
| 2 % | 0.5 | 0.987 | 0.963 (0.50) | 56 % |
| none | 0.5 | 0.994 | 0.973 (0.52) | 54 % |
| none | 0.25 | 0.995 | 0.973 (0.46) | 50 % |
| **none** | **0** | **0.996** | **0.973 (0.46)** | **46 %** |
| none | 1.0 | 0.988 | 0.807 (0.98) | 30 % |

New defaults (no prefilter, `sexy` not counted) by threshold:

| Threshold | Precision | Recall | SFW flagged | Suggestive flagged |
|---|---|---|---|---|
| 0.30 | 0.970 | 0.980 | 3.0 % | 54 % |
| 0.40 | 0.973 | 0.975 | 2.8 % | 49 % |
| **0.45 (default)** | **0.977** | **0.973** | **2.2 %** | **46 %** |
| 0.50 | 0.980 | 0.960 | 2.0 % | 42 % |
| 0.70 | 0.984 | 0.940 | 1.5 % | 32 % |
| 0.90 | 0.991 | 0.860 | 0.8 % | 19 % |

The previous defaults (7 % prefilter, `sexy` at 0.5, threshold 0.4) gave
precision 0.953, recall 0.960, 4.8 % SFW and 58 % suggestive flagged. Findings:
- **The prefilter cost recall and saved nothing measurable**: decoding
  dominates and the skin scan is not free. It is removed.
- **Counting `sexy` mostly adds false positives**: it raises the score of
  beach and sport photos and lingerie without catching more nudity.
- `nude.jpg` still scores only 0.11, `scene.jpg` 0.07 (it was forced to 0 by
  the prefilter). One image is anecdotal against the set above, but the test
  fixtures keep a low threshold (0.05).
- Marqo ViT-Tiny@384 on the same data: AUC 0.999, 1 % SFW flagged at 0.4,
  but 479 ms per image (3.3x) and 82 % of suggestive images flagged. Dropped.

## Real sites (December 2026)

Thumbnails from three pages of two large adult video sites (a home page and a
category page of site A, the home page of site B; a third site showed an
age-verification wall to the test IP), fetched with the page as `Referer`,
scored as originals:

| Page | Images | AVIF | Flagged at 0.45 (decodable) |
|---|---|---|---|
| Site A home | 72 | 16 | 38 / 55 |
| Site A category | 61 | 9 | 43 / 51 |
| Site B home | 80 | 30 | 45 / 50 |

The unflagged decodable images are mostly logos and listing
sprite sheets (a grid of video frames scores 0.004-0.40 squeezed to 224 px;
tiling sprites before scoring is a possible next step). Before AVIF support
20-38 % of thumbnails were never checked. Hover previews (`preview.mp4`,
60 on the site A home page) are video, which the model cannot score; site
escalation (`escalate_after`) blocks them once a page has shown enough
flagged images.

Replayed through the proxy (threshold 0.45, `escalate_after` 10, up to 60
images per page): site A home 51 of 60 images replaced (the rest: logos and
5 JPEGs scored clean before escalation), category page 58 of 60, site B 59 of
60; every preview `403`.

**rav1d robustness.** 5,000 random mutations of 65 real AVIFs: with one
frame context (`n_threads` 1) 2,044 (41 %) aborted the process. A tile decode
error makes rav1d 1.1's single-context error path unwrap a frame header it
has already released, inside its `extern "C"` API (which cannot unwind). Two
frame contexts take the threaded path, which returns the error. Streams are
also checked before decoding (`valid_obu_stream`): well-formed OBUs and a
reduced still-picture sequence header (65 of 65 real files use one).

## Text evaluation (December 2026)

Question: would a BERT-family model do better than the keyword prefilter and
Naive Bayes? Run with `crates/core/examples/eval_text.rs`; the model was
exported by `tools/hf_text_to_onnx.py` (ONNX matches torch to 1e-6) and
tokenised by the `tokenizers` crate built pure Rust (`fancy-regex`, no
onig/C++), run by tract.

**Candidates.** Only one permissively licensed, BERT-sized model is trained
for NSFW text rather than toxicity:
[eliasalbouzidi/distilbert-nsfw-text-classifier](https://huggingface.co/eliasalbouzidi/distilbert-nsfw-text-classifier)
(DistilBERT-base-uncased, 67 M params, Apache-2.0, `safe`/`nsfw`, English;
268 MB fp32, 67 MB int8). Not evaluated:
[michelleli99/NSFW_text_classifier](https://huggingface.co/michelleli99/NSFW_text_classifier)
(no licence), [KoalaAI/Text-Moderation](https://huggingface.co/KoalaAI/Text-Moderation)
(OpenRAIL-M use restrictions, published macro-F1 0.33, 143 MB int8),
[ifmain/ModerationBERT-En-02](https://huggingface.co/ifmain/ModerationBERT-En-02)
(0.2 B params, no published metrics). No tiny BERT is trained for adult
content; the small ONNX ones detect toxicity (table below).

**Data** (local only, not committed): 500 sexual and 500 unflagged English
Reddit comments of at least 80 characters from
[ifmain/text-moderation-02-large](https://huggingface.co/datasets/ifmain/text-moderation-02-large)
(labels are OpenAI moderation-API outputs; sexual score > 0.5), and 100
Wikipedia articles on sex education, reproductive and sexual health,
anatomy, LGBTQ+ topics, art nudes, naturism and erotic literature as hard
negatives (benign pages a filter should let through; only false positives
are counted). DistilBERT's own test split (NSFW-Safe-Dataset) is gated, so
both scorers are out of domain here: short comments are not web pages.

**Long text**: 512-token windows with 64 tokens of overlap, score = max over
the first four. Latency on one thread of a Xeon Gold 6252 @ 2.1 GHz.

| Scorer | AUC (Reddit) | At its default: recall / clean comments flagged | Wikipedia pages flagged | Cost |
|---|---|---|---|---|
| Keyword prefilter + Naive Bayes (shipped, 0.8) | 0.65 | 0.10 / 1.2 % | **18 %** | < 0.1 ms p50, 10 ms p95 per document; 124 KB |
| DistilBERT fp32 (0.5) | **0.86** | **0.84** / 27 % | **2 %** | about 4.5 s per 512-token window (tract), 1.0 s (onnxruntime); 268 MB |
| DistilBERT int8 (0.5), 100 + 100 + 100 subset | 0.84 | 0.80 / 26 % | 1 % | 3.0 s per window (tract, fixed 512-token input), 0.57 s (onnxruntime); 67 MB |

Findings:
- **Naive Bayes is a page-level scorer**: comments under 100 characters are
  never scored, and short texts rarely reach the 0.8 threshold, so recall on
  this set is low by design. That is not where it falls short.
- **Naive Bayes over-blocks sensitive but benign pages.** At the default it
  blocks 18 of the 100 articles: sexuality, sexual intercourse, erectile
  dysfunction, vagina, penis, clitoris, masturbation, orgasm, pornography,
  obscenity, nude (art), *Le Déjeuner sur l'herbe*, naturism, *Fifty Shades
  of Grey*, Masters and Johnson, striptease, human sexual reproduction. Some
  of these a strict parental policy may want blocked; health and anatomy
  pages it should not. DistilBERT flags 2 of the 100.
- **DistilBERT separates better but flags 27 % of clean Reddit comments**
  at 0.5 (30 % at its best-F1 threshold): it was trained mostly on image
  and scene descriptions, and casual profanity or innuendo reads as `nsfw`
  to it. It is not usable as the only stage.
- **It is far too slow for every page**: 4.5 s per window in tract (fp32),
  up to 18 s for a long article, against microseconds for Bayes. int8 keeps
  the quality and cuts tract to 3 s per window, but tract can only run the
  quantised graph at a fixed 512-token length (its `Flatten` cannot be
  analysed with a symbolic one), and is 5x slower than onnxruntime there.
  The 67 MB int8 model would also more than double the binary, so it would
  have to be a download.

Recommendation: **do not ship DistilBERT now.** The only role that fits is
a second stage on pages Naive Bayes is about to block (to rescue health,
anatomy and art pages), downloaded on demand, behind an opt-in, with a
verdict cache per URL. That is worth building only after a labelled set of
real *web pages* exists (recommendation 2 under "Better for text"); on
comments the evidence is mixed. The cheaper fix for the 18 % is in the
Bayes model itself: down-weight anatomical and medical terms, which needs
the model to be reproducible first.

## Toxicity evaluation (December 2026)

Question: is [yrrhall/bert-tiny-toxicity](https://huggingface.co/yrrhall/bert-tiny-toxicity)
(a copy of `gravitee-io/bert-tiny-toxicity`) worth shipping, either as a
cheap stand-in for the NSFW text stage or as a new toxicity filter? Run
with `crates/core/examples/eval_text.rs` (`--positive-label toxic`,
`--each` for per-language tables), in the development container. The data
sets are rebuilt by `tools/eval_data/make_sets.py` (local only, not
committed). Latency is on one thread of a Xeon Gold 6252 @ 2.1 GHz.

**The model.** BERT-tiny: 2 layers, hidden size 128, 4.4 M parameters,
of which 3.9 M are the embedding table. It has a single-label softmax head
(`not-toxic`/`toxic`) and was fine-tuned on
`gravitee-io/textdetox-multilingual-toxicity-dataset` (14 languages). Its
vocabulary is English uncased WordPiece (30522 tokens), so Chinese,
Japanese, Hebrew and Arabic text tokenise poorly. Licence: OpenRAIL++,
whose use restrictions would have to be passed on to users of the binary.

**Files.**

| File | Size | tract | Note |
|---|---|---|---|
| `model.onnx` (published, fp32) | 17.6 MB | runs, any sequence length | 63 ms per 512-token window (onnxruntime: 17.5 ms), 3-4 ms per short comment |
| `model.quant.onnx` (published, int8) | 29 MB | runs, any length | 1.1 s per window (onnxruntime: 270 ms). It scores differently from the fp32 weights (tables below), so it was probably quantised from a different checkpoint |
| our export of the safetensors (`tools/hf_text_to_onnx.py`) | 17.6 MB fp32, 4.5 MB int8 | only padded to 512 tokens (a `Flatten` over the mask defeats symbolic shapes) | Scores identical to the published fp32 file |

The harness now accepts Optimum's axis names (`batch_size`,
`sequence_length`) as well as the export script's (`b`, `s`).

**Data.**
- *NSFW set:* rebuilt as in [Text evaluation](#text-evaluation-december-2026):
  500 sexual and 500 unflagged Reddit comments, plus 101 sensitive but
  benign Wikipedia articles (`tools/eval_data/hard_negatives.txt`). The
  title list is new, so the Bayes numbers differ from the earlier run:
  26 % of these articles are blocked, against 18 % before.
- *Held-out English toxicity:* 500 comments with an OpenAI moderation
  `harassment` or `hate` score above 0.5 (and `sexual` below 0.1), and 500
  unflagged ones, from `ifmain/text-moderation-02-large`. The model has not
  been trained on this data.
- *textdetox:* 200 toxic and 200 clean texts per language, for 12 languages,
  from `textdetox/multilingual_toxicity_dataset`. That is the source of the
  model's training data, and its train/test split is not published, so
  these scores are probably inflated.

**NSFW set** (score = P(toxic)):

| Scorer | AUC | At 0.5: recall / clean comments flagged | Wikipedia pages flagged |
|---|---|---|---|
| Keyword prefilter + Naive Bayes (shipped, 0.8) | 0.70 | 0.10 / 0.8 % | 26 % |
| bert-tiny fp32 | 0.76 | 0.76 / 39 % | **56 %** |
| bert-tiny int8 (published) | 0.80 | 0.64 / 21 % | 1 % |

**Held-out English toxicity:**

| Scorer | AUC | Precision / recall / F1 at default | Clean comments flagged |
|---|---|---|---|
| Keyword prefilter + Naive Bayes | 0.54 | 0.33 / 0.00 / 0.01 | 0.8 % |
| Profanity word list (any match) | 0.67 | 0.83 / 0.43 / 0.57 | 8.8 % |
| bert-tiny fp32 (0.5) | 0.76 | 0.67 / 0.75 / 0.71 | 37 % |
| bert-tiny int8 (0.5) | 0.79 | 0.74 / 0.68 / 0.71 | 24 % |

**textdetox, F1 at 0.5 (clean texts flagged):**

| | en | de | fr | es | it | ru | uk | hi | ar | he | ja | zh | all |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| fp32 | 0.97 (4 %) | 0.92 (12 %) | 0.94 (7 %) | 0.84 (24 %) | 0.85 (19 %) | 0.74 (45 %) | 0.65 (52 %) | 0.88 (18 %) | 0.66 (56 %) | 0.52 (16 %) | 0.77 (34 %) | 0.65 (52 %) | 0.78 (28 %) |
| int8 (published) | 0.99 (1 %) | 0.97 (3 %) | 0.98 (2 %) | 0.91 (9 %) | 0.90 (13 %) | 0.94 (3 %) | 0.90 (7 %) | 0.95 (4 %) | 0.72 (27 %) | 0.66 (15 %) | 0.79 (16 %) | 0.59 (26 %) | 0.86 (10 %) |
| profanity list | 0.75 (2 %) | 0.20 (0 %) | 0.79 (1 %) | 0.41 (2 %) | 0.64 (22 %) | 0.19 (1 %) | 0.11 (2 %) | 0.01 (0 %) | 0.11 (1 %) | 0.00 (0 %) | 0.06 (1 %) | 0.06 (2 %) | 0.34 (3 %) |

Findings:
- **It is not an NSFW detector.** The fp32 weights flag 56 % of the
  health, anatomy and art articles at 0.5, twice as many as Naive Bayes. The
  int8 file barely flags them, but it still misses a third of the sexual
  comments and flags a fifth of the clean ones.
- **The in-domain scores do not carry over.** On its own data source the
  int8 model reaches F1 0.99 in English (the model card reports 0.94 on its
  test split, which suggests our sample overlaps its training data). On
  English comments it has not seen, F1 drops to 0.71, with a quarter of
  clean comments flagged. As a filter that blocks or hides text, that is
  too many false positives for a parental-control default.
- **Scripts outside the vocabulary are weak** (Arabic, Hebrew, Chinese,
  Japanese: F1 0.52-0.79 even in-domain).
- **Cost.** The fp32 graph is cheap enough (63 ms per 512-token window in
  tract, a few ms per comment), but adds 17.6 MB to the binary. The better
  int8 file is 29 MB and too slow (1.1 s per window). Our own int8 export
  is small (4.5 MB) but scores like the fp32 weights, and tract can only run
  it at a fixed 512 tokens.
- Side finding: the Italian profanity list flags 22 % of clean Italian
  texts; the other lists stay under 3 %. That list deserves a review.

Recommendation: **do not ship bert-tiny-toxicity.** It does not help the
NSFW text stage. As a separate toxicity or bullying filter it would need
(1) a product decision on what to do with toxic text on a web page (block,
hide comments, censor), (2) a held-out evaluation on page text rather than
comments, and (3) a model that generalises better than this one. If that
feature is wanted, revisit with a multilingual-vocabulary model of
similar size, and quantise it ourselves for tract.

## Text model candidates (toxicity)

| Model | Size | Notes |
|---|---|---|
| [MiniLMv2-toxic-jigsaw-onnx](https://huggingface.co/minuva/MiniLMv2-toxic-jigsaw-onnx) | small int8 | English only, toxicity (insults, threats), not adult content. |
| [bert-tiny toxicity](https://huggingface.co/yrrhall/bert-tiny-toxicity) | 17.6 MB fp32, 29 MB int8 | Evaluated, dropped: see [Toxicity evaluation](#toxicity-evaluation-december-2026). |
| [multilingual-toxic-xlm-roberta int8](https://huggingface.co/mijuanlo/multilingual-toxic-xlm-roberta-dynamic-quantized) | 279 MB | Has an "obscene" label; far too big to embed. |

None of these answers "is this page adult content".

Better for text:
1. **Make the Bayes model reproducible.** Port the builder to `tools/`
   (Rust bin or Python), check in the curated vocabulary under a compatible
   licence, and add a CI check that rebuilding gives the embedded file.
   Then down-weight anatomical and medical terms (see the Wikipedia result).
2. **Labelled evaluation set of web pages** (adult / benign-but-sensitive:
   health, art, sex education, LGBTQ+ resources / ordinary) with
   precision/recall per language; `eval_text.rs` takes such a folder as is.
3. Optionally later: a small fastText-style or logistic-regression model on
   hashed n-grams, trained on that set. Same cost class as Bayes, usually more
   accurate, pure Rust to run. Or DistilBERT as a second stage, as above.

## Recommendations, in order

1. **Evaluation harness** (done: `crates/core/examples/eval_images.rs`): runs
   the models over a local labelled folder (not committed) and prints ROC-AUC,
   precision/recall at thresholds and latency per image. Nothing below should
   ship without it.
2. **Preprocessing fixes** (partly done): the skin prefilter is gone and the
   default threshold was re-picked from the harness (see Image evaluation).
   Centre-crop or letterbox instead of stretching is still to try.
3. **Verdict cache** (done): scores are cached by SHA-256 of the image bytes
   and a model id in a bounded `moka` cache; the policy threshold is applied
   outside it.
4. **AVIF** (done): `avif-parse` (MPL-2.0) + `rav1d` (BSD-2) through its
   dav1d C API; `zenavif` was not used (AGPL). Undecodable images can fail
   closed per policy (`block_undecodable`). See [Real sites](#real-sites-december-2026).
5. **Pre-convert models to NNEF** at build time to cut start-up and binary
   size (see [Optimisation](optimizations.html)).
6. **Reproducible text model** as above.

## Sources

- [Falconsai/nsfw_image_detection](https://huggingface.co/Falconsai/nsfw_image_detection/blob/main/README.md),
  [Marqo/nsfw-image-detection-384](https://huggingface.co/Marqo/nsfw-image-detection-384) (evaluated, dropped),
  [AdamCodd/vit-base-nsfw-detector](https://huggingface.co/AdamCodd/vit-base-nsfw-detector/tree/main/onnx),
  [taufiqdp MobileNetV4 NSFW](https://huggingface.co/taufiqdp/mobilenetv4_conv_small.e2400_r224_in1k_nsfw_classifier),
  [OwenElliott/image-safety-classifier-xs](https://huggingface.co/OwenElliott/image-safety-classifier-xs),
  [GantMan/nsfw_model](https://github.com/GantMan/nsfw_model),
  [NudeNet licensing (MrCloudBook)](https://mrcloudbook.com/nsfw-detection-in-production-nudenet-fastapi-docker-2026/),
  [Best NSFW detection APIs 2026 (Mixpeek)](https://mixpeek.com/curated-lists/best-nsfw-detection-apis)
- [MiniLMv2-toxic-jigsaw-onnx](https://huggingface.co/minuva/MiniLMv2-toxic-jigsaw-onnx/blob/main/README.md),
  [yrrhall/bert-tiny-toxicity](https://huggingface.co/yrrhall/bert-tiny-toxicity),
  [multilingual-toxic-xlm-roberta (quantized)](https://huggingface.co/mijuanlo/multilingual-toxic-xlm-roberta-dynamic-quantized),
  [onnx-community bert-multilingual-toxicity](https://huggingface.co/onnx-community/bert-multilingual-toxicity-classifier-ONNX/tree/main/onnx)
- [tract-onnx](https://docs.rs/crate/tract-onnx/0.23.4), [ort](https://docs.rs/crate/ort/latest),
  [candle](https://github.com/huggingface/candle), [oxionnx](https://docs.rs/crate/oxionnx/0.1.4),
  [zenavif](https://docs.rs/crate/zenavif/latest), [image AVIF decoder (dav1d)](https://docs.rs/image/latest/src/image/codecs/avif/decoder.rs.html)
