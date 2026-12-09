#!/usr/bin/env python3
"""Build the local text-classifier evaluation sets (not committed).

    python -I tools/eval_data/make_sets.py OUT_DIR   # e.g. eval-data/text

Writes, one UTF-8 text per file:
  OUT/nsfw/{nsfw,sfw,hard}/   500 sexual and 500 unflagged English Reddit
                              comments (>= 80 chars) from
                              ifmain/text-moderation-02-large (labels are
                              OpenAI moderation outputs, sexual > 0.5), and
                              the Wikipedia articles in hard_negatives.txt.
  OUT/toxic-en/{pos,neg}/     500 harassment-or-hate (> 0.5, not sexual) and
                              500 unflagged comments (>= 40 chars) from the
                              same dataset: English toxicity data the
                              textdetox-trained models have not seen.
  OUT/toxic-ml/<lang>/{pos,neg}/  200 toxic and 200 clean texts per language
                              from textdetox/multilingual_toxicity_dataset.

Sampling is deterministic (fixed seed, dataset order). Run in the dev
container (docker/dev.sh), which has `datasets`.
"""

import json
import os
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from datasets import load_dataset

HERE = os.path.dirname(os.path.abspath(__file__))
TOXIC_LANGS = ["en", "de", "fr", "es", "it", "ru", "uk", "ar", "hi", "he", "zh", "ja"]


def write(dirname, texts):
    os.makedirs(dirname, exist_ok=True)
    for i, t in enumerate(texts):
        with open(os.path.join(dirname, f"{i:04d}.txt"), "w", encoding="utf-8") as f:
            f.write(t)


def moderation_sets(out):
    want = {"nsfw": 500, "sfw": 500, "tox": 500, "clean": 500}
    got = {k: [] for k in want}
    clean_seen = 0
    for r in load_dataset("ifmain/text-moderation-02-large", split="train", streaming=True):
        t = (r["text"] or "").strip()
        m = r["moder"]
        sc, flagged = m["category_scores"], m["flagged"]
        if sc["sexual"] > 0.5 and len(t) >= 80 and len(got["nsfw"]) < want["nsfw"]:
            got["nsfw"].append(t)
        elif (
            max(sc["harassment"], sc["hate"]) > 0.5
            and sc["sexual"] < 0.1
            and len(t) >= 40
            and len(got["tox"]) < want["tox"]
        ):
            got["tox"].append(t)
        elif not flagged and max(sc.values()) < 0.1:
            # Alternate the clean comments between the two sets so they do
            # not share texts.
            clean_seen += 1
            if clean_seen % 2 and len(t) >= 80 and len(got["sfw"]) < want["sfw"]:
                got["sfw"].append(t)
            elif not clean_seen % 2 and len(t) >= 40 and len(got["clean"]) < want["clean"]:
                got["clean"].append(t)
        if all(len(got[k]) >= n for k, n in want.items()):
            break
    write(f"{out}/nsfw/nsfw", got["nsfw"])
    write(f"{out}/nsfw/sfw", got["sfw"])
    write(f"{out}/toxic-en/pos", got["tox"])
    write(f"{out}/toxic-en/neg", got["clean"])
    print({k: len(v) for k, v in got.items()})


def wikipedia(out):
    titles = [l.strip() for l in open(os.path.join(HERE, "hard_negatives.txt"), encoding="utf-8")]
    titles = [t for t in titles if t and not t.startswith("#")]
    texts = []
    for t in titles:
        q = urllib.parse.urlencode(
            {"action": "query", "format": "json", "prop": "extracts", "explaintext": 1, "redirects": 1, "titles": t}
        )
        req = urllib.request.Request(
            f"https://en.wikipedia.org/w/api.php?{q}", headers={"User-Agent": "webfilter-eval/1.0 (research script)"}
        )
        for attempt in range(6):
            try:
                pages = json.load(urllib.request.urlopen(req, timeout=60))["query"]["pages"]
                break
            except urllib.error.HTTPError as e:
                if e.code != 429 or attempt == 5:
                    raise
                time.sleep(int(e.headers.get("Retry-After") or 0) or 5 * 2**attempt)
        time.sleep(1)  # stay well under Wikipedia's rate limit
        text = next(iter(pages.values())).get("extract", "")
        if len(text) < 500:
            print(f"skipping {t!r}: {len(text)} chars", file=sys.stderr)
            continue
        texts.append(text)
    write(f"{out}/nsfw/hard", texts)
    print(f"wikipedia: {len(texts)} of {len(titles)}")


def textdetox(out):
    ds = load_dataset("textdetox/multilingual_toxicity_dataset")
    for lang in TOXIC_LANGS:
        rows = list(ds[lang])
        random.Random(8888).shuffle(rows)
        pos = [r["text"] for r in rows if r["toxic"] == 1][:200]
        neg = [r["text"] for r in rows if r["toxic"] == 0][:200]
        write(f"{out}/toxic-ml/{lang}/pos", pos)
        write(f"{out}/toxic-ml/{lang}/neg", neg)
        print(lang, len(pos), len(neg))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} OUT_DIR")
    out = sys.argv[1]
    # Each stage is skipped once its output exists (delete it to rebuild).
    for done, stage in [("toxic-en/neg", moderation_sets), ("nsfw/hard", wikipedia), ("toxic-ml", textdetox)]:
        if os.path.isdir(os.path.join(out, done)):
            print(f"{done}: exists, skipped")
        else:
            stage(out)
