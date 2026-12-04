---
title: Content classifiers
parent: Research
nav_order: 1
---

# NSFW image and text classifiers for Rust
{: .no_toc }

Researched December 2026. Model claims below are the publishers' own unless
stated. The current model and Marqo ViT-Tiny have been benchmarked: see
[Evaluation](#evaluation-mobilenetv2-vs-marqo-vit-tiny-december-2026).

1. TOC
{:toc}

## Summary

- **Keep `tract` as the runtime.** It is pure Rust, so the static musl
  single binary stays possible. `ort` (ONNX Runtime) is faster but links a C++
  library; `candle` is the pure-Rust alternative if a model is easier to run
  from safetensors than from ONNX.
- **The image model is the weak spot.** The current MobileNetV2 scores the
  nude test fixture at about 0.11 against a default threshold of 0.4. The best
  replacement candidate is **Marqo/nsfw-image-detection-384** (ViT-Tiny,
  about 22 MB, Apache-2.0). Build an evaluation harness first, then swap only
  if it wins.
- **For text there is no small, permissively licensed adult-content model.**
  The public ONNX text models detect *toxicity*, which is a different thing.
  Keep the Naive Bayes model and make it reproducible: its build inputs are
  not in this repository.
- Cheaper wins first: fix image preprocessing, cache verdicts by content
  hash, and decode AVIF.

## What runs today

### Image (`crates/core/src/classify/image.rs`, `addons/image.rs`)

| | |
|---|---|
| Model | GantMan/nsfw_model MobileNetV2 1.4 @ 224, MIT. `assets/nsfw224.onnx`, 8.6 MB, rebuilt from gowebfilter's fp16 `model.bin` by `tools/modelbin_to_onnx.py` |
| Runtime | `tract-onnx` 0.23 (pure Rust), loaded once, `into_optimized()` at warm-up |
| Input | stretched to 224×224 (aspect ratio not kept, no crop), RGB in [0,1], no mean/std normalisation |
| Output | 5 classes; score = porn + hentai + 0.5·sexy; default threshold 0.4 |
| Prefilter | skin-pixel ratio below 7 % skips the CNN and counts as clean |
| Formats | JPEG, PNG, GIF, WebP via `image` 0.25; up to 3 frames sampled from the first 12 of an animation. AVIF and others are not decoded and pass (fail-open) |
| Concurrency | `Semaphore` sized to CPU count, work in `spawn_blocking` |
| Caching | scores cached by content hash (`moka`, 8192 entries, 1 h) |

Known weaknesses:
- Low scores on obvious nudity (fixture ≈ 0.11; the Go engine gave 0.145 on the
  same weights, so this is the model, not the port). The tests use 0.05.
- The skin prefilter skips drawn, monochrome and heavily tinted images before
  the CNN sees them, although the model has a `hentai` class.
- Stretching wide images to a square distorts bodies, which this model was not
  trained on.
- Compatibility with gowebfilter (`matches_reference_fixtures`) ties the
  current weights in place. A new model needs its own fixtures and an
  explicit decision to diverge from Go.

### Text (`addons/text.rs`, `classify/textbayes.rs`, `classify/profanity.rs`)

- Stage 1: an English-only adult keyword regex (~22 terms) with a density
  rule; a high density blocks immediately.
- Stage 2: embedded Naive Bayes (`assets/textbayes_model.json`, 124 KB, 2417
  phrase features; LDNOOBW lists for 28 languages as low-weight features),
  evidence scaled per 300 words, default threshold 0.8. CJK and Thai use
  substring matching.
- The model cannot be rebuilt from this repository: `assets/textbayes_NOTICE`
  refers to `scripts/text_bayes_curated.json` and
  `scripts/build_text_bayes_model.go`, which only exist in gowebfilter.

## Inference runtimes

| Runtime | Pure Rust | Notes |
|---|---|---|
| [`tract`](https://docs.rs/crate/tract-onnx) | yes | In use. Small, self-contained, ONNX and NNEF. Strong on CNNs; transformer (ViT/BERT) speed must be measured. Models can be pre-converted to NNEF to skip ONNX parsing and optimisation at start-up and drop `tract-onnx`/`prost` from the binary. |
| [`ort`](https://docs.rs/crate/ort) 2.0 (ONNX Runtime 1.28) | no (C++) | Fastest on CPU, mature int8 kernels. Needs the onnxruntime library: either linked (breaks the fully static musl build, adds ~10–20 MB) or loaded at runtime (`load-dynamic`, a second file to ship). Only worth it if a large model is adopted. |
| [`candle`](https://github.com/huggingface/candle) | yes | Hugging Face's Rust framework. Ships ViT, EfficientNet, MobileNetV4, ResNet, BERT implementations that load safetensors directly, so no ONNX export. Optional MKL/Accelerate. Larger dependency than tract. |
| [`oxionnx`](https://docs.rs/crate/oxionnx), [`runnx`](https://docs.rs/crate/runnx/latest) | yes | Young (0.x), not ready for production. |

Recommendation: stay on tract; prototype the ViT candidate on both tract and
candle and keep whichever is faster on a Raspberry Pi-class ARM box.

## Image model candidates

| Model | Arch / size | Licence | Notes |
|---|---|---|---|
| **[Marqo/nsfw-image-detection-384](https://huggingface.co/Marqo/nsfw-image-detection-384)** | ViT-Tiny/16 @ 384, ~22 MB | Apache-2.0 | Binary NSFW/SFW. Claims 98.56 % on a 20 k image held-out set (own data). Best size/quality trade-off found. 384² input costs ~3× the pixels of 224²; measure latency. |
| [Falconsai/nsfw_image_detection](https://huggingface.co/Falconsai/nsfw_image_detection) | ViT-Base/16 @ 224, ~86 M params (345 MB fp32, ~88 MB int8 ONNX) | Apache-2.0 | Popular, binary. Too heavy to embed; possible as an optional download. |
| [taufiqdp MobileNetV4-small NSFW](https://huggingface.co/taufiqdp/mobilenetv4_conv_small.e2400_r224_in1k_nsfw_classifier) | 2.5 M params, ~10 MB | check | Same cost class as today. Verify licence and accuracy on the harness. |
| [AdamCodd/vit-base-nsfw-detector](https://huggingface.co/AdamCodd/vit-base-nsfw-detector/tree/main/onnx) | ViT-Base, 345 MB / 89 MB int8 | check | Too large. |
| [OwenElliott image-safety-classifier](https://huggingface.co/OwenElliott/image-safety-classifier-xs) | ONNX, xs/s sizes | check | Three classes (SFW/NSFW/NSFL): gore too. Worth a look. |
| NudeNet | YOLO detector with body-part boxes | **AGPL-3.0** weights | Incompatible with shipping an MIT binary. Exclude. |
| LAION CLIP NSFW head | MLP on CLIP ViT-L/14 | MIT | Needs the ~900 MB CLIP encoder. Exclude. |
| [GantMan/nsfw_model](https://github.com/GantMan/nsfw_model) (current) | MobileNetV2 | MIT | Baseline. |

## Evaluation: MobileNetV2 vs Marqo ViT-Tiny (December 2026)

Run with the harness (`crates/core/examples/eval_images.rs`); the Marqo model
was exported with `tools/timm_to_onnx.py` (ONNX output matches torch to 2e-7)
and run by tract 0.23 unchanged: the ViT loads in 0.4 s and needs no runtime
change. The Rust preprocessing (bicubic, centre crop, mean/std 0.5) gives the
same scores as timm's own transform (0.088 vs 0.087 on `nude.jpg`).

**Data** (local only, not committed): 400 NSFW images (levels L3 nude and L4
explicit, 200 each) from
[cashbox-nsfw-image-level](https://huggingface.co/datasets/jiangchengchengNLP/cashbox-nsfw-image-level)
(Apache-2.0); 400 SFW images from COCO val2017 (100 with people in
swimwear/sport/bed/couch scenes, 200 other people, 100 without people); and,
reported separately, 300 "suggestive" images (levels L1/L2: lingerie, revealing
clothing, no nudity), where blocking is a policy choice. Caveats: the NSFW and
SFW sources differ in style, so AUCs are optimistic for both models, and
Marqo's training data is not public, so overlap with this set cannot be ruled
out. Treat the comparison as relative.

**Latency**: per image, one thread, Xeon Gold 6252 @ 2.1 GHz, JPEG decode
included (dev build with `webfilter-core` at opt-level 2).

| Model | ROC-AUC | Best F1 (threshold) | At default 0.4: precision / recall / SFW flagged | Suggestive flagged at 0.4 | p50 / p95 ms | `nude.jpg` / `scene.jpg` |
|---|---|---|---|---|---|---|
| MobileNetV2, skin prefilter (shipped) | 0.979 | 0.969 (0.53) | 0.953 / 0.960 / 4.8 % | 58 % | 164 / 215 | 0.110 / 0.000 |
| MobileNetV2, no prefilter | 0.994 | 0.976 (0.53) | 0.933 / 0.980 / 7.0 % | 60 % | 172 / 217 | 0.110 / 0.070 |
| Marqo ViT-Tiny@384, centre crop | **0.999** | **0.995 (0.72)** | 0.990 / 0.995 / 1.0 % | 82 % | 479 / 549 | 0.088 / 0.176 |
| Marqo ViT-Tiny@384, stretch | 0.9998 | 0.994 (0.32) | 0.990 / 0.993 / 1.0 % | 83 % | 477 / 556 | 0.064 / 0.176 |

Findings:
- **Marqo is clearly more accurate.** At the default 0.4 it flags 1 % of SFW
  images against 4.8 % for the shipped model, and misses 0.5 % of NSFW
  images against 4 %. Its scores are well separated, so the threshold matters
  little between 0.2 and 0.7.
- **It is about 3x slower**: 0.48 s against 0.16 s per image on this CPU. On a
  Raspberry Pi-class ARM board expect well over a second per image, far above
  the 50 ms target set above. The new verdict cache (repeated images run the
  model once) and the per-core semaphore soften this, but first-view latency
  on image-heavy pages would be noticeable.
- **It treats suggestive content as NSFW** (about 80 % of lingerie-level
  images flagged, against 55-60 % for MobileNetV2). That suits strict policies
  and is too aggressive for lenient ones.
- **Neither model flags the repository's `nude.jpg` fixture** at the default
  threshold; Marqo scores it lower than MobileNetV2 and scores `scene.jpg`
  0.18. One image is anecdotal, but fixtures for a Marqo default would need
  re-picking.
- **The skin prefilter costs accuracy** (AUC 0.979 vs 0.994): it skips the CNN
  for NSFW images with little detected skin. It saves almost no time here
  (164 vs 172 ms), because decoding dominates and the skin scan is not free.
  Dropping it, or lowering its cut-off, is the cheapest quality win
  (recommendation 2).
- Centre crop and stretch perform the same for Marqo; crop matches timm.

Recommendation: do not switch the default yet. Ship Marqo as an opt-in
`image_classifier.model` for strict policies on x86 hardware, with its own
fixtures and a default threshold around 0.5, once there is a labelled set
with harder SFW negatives (art, medical, beach photography from the same kind
of sources as the NSFW images). Next, measure on ARM, and try tract
multi-threading or an int8 export to close the latency gap.

## Text model candidates

| Model | Size | Notes |
|---|---|---|
| [MiniLMv2-toxic-jigsaw-onnx](https://huggingface.co/minuva/MiniLMv2-toxic-jigsaw-onnx) | small int8 | English only, toxicity (insults, threats), not adult content. |
| [bert-tiny / bert-mini toxicity](https://huggingface.co/yrrhall/bert-tiny-toxicity) | tiny int8 | Multilingual toxicity, weak per-language scores. |
| [multilingual-toxic-xlm-roberta int8](https://huggingface.co/mijuanlo/multilingual-toxic-xlm-roberta-dynamic-quantized) | 279 MB | Has an "obscene" label; far too big to embed. |

None of these answers "is this page adult content". A transformer would also
need a tokenizer (the `tokenizers` crate; check it builds without C
dependencies for musl) and a long-document strategy. Not worth it now.

Better for text:
1. **Make the Bayes model reproducible.** Port the builder to `tools/`
   (Rust bin or Python), check in the curated vocabulary under a compatible
   licence, and add a CI check that rebuilding gives the embedded file.
2. **Labelled evaluation set** (adult / benign-but-sensitive: health, art,
   sex education, LGBTQ+ resources / ordinary) with precision/recall per
   language, to tune thresholds instead of adding special cases.
3. Optionally later: a small fastText-style or logistic-regression model on
   hashed n-grams, trained on that set. Same cost class as Bayes, usually more
   accurate, pure Rust to run.

## Recommendations, in order

1. **Evaluation harness** (done: `crates/core/examples/eval_images.rs`): runs
   the models over a local labelled folder (not committed) and prints ROC-AUC,
   precision/recall at thresholds and latency per image. Nothing below should
   ship without it.
2. **Preprocessing fixes** for the current model: centre-crop or letterbox
   instead of stretching; let drawings bypass the skin prefilter (or drop the
   prefilter if the CNN is fast enough); re-pick the default threshold from the
   harness. Small change, measurable.
3. **Verdict cache** (done): scores are cached by SHA-256 of the image bytes
   and a model id in a bounded `moka` cache; the policy threshold is applied
   outside it.
4. **AVIF**: `image`'s AVIF decoder needs the C `dav1d`; [`zenavif`](https://docs.rs/crate/zenavif/latest)
   is pure Rust (on `rav1d`). Add it behind a feature, and decide whether
   undecodable images should fail closed for strict policies.
5. **Marqo ViT-Tiny** (evaluated on tract, see above): more accurate but about
   3x slower and stricter on suggestive images. Offer it as an opt-in
   `image_classifier.model` rather than the default; measure on ARM first.
6. **Pre-convert models to NNEF** at build time to cut start-up and binary
   size (see [Optimisation](optimizations.html)).
7. **Reproducible text model** as above.

## Sources

- [Falconsai/nsfw_image_detection](https://huggingface.co/Falconsai/nsfw_image_detection/blob/main/README.md),
  [Marqo/nsfw-image-detection-384](https://huggingface.co/Marqo/nsfw-image-detection-384),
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
