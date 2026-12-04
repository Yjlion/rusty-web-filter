#!/usr/bin/env python3
"""Export a Hugging Face sequence-classification model to ONNX.

Used to evaluate DistilBERT-class NSFW text models against the embedded Naive
Bayes (docs/research/classifiers.md, crates/core/examples/eval_text.rs).
Writes `model.onnx` (inputs `input_ids`, `attention_mask`, int64, dynamic
batch and sequence; output `logits`), an int8 `model_int8.onnx`
(onnxruntime dynamic quantisation; tract runs it only at a fixed sequence
length, which eval_text.rs falls back to), `tokenizer.json` and `labels.json`.

    pip install torch transformers onnx onnxruntime
    python tools/hf_text_to_onnx.py eliasalbouzidi/distilbert-nsfw-text-classifier OUT_DIR
"""

import json
import os
import sys

import numpy as np
import onnx
import onnxruntime as ort
import torch
from onnxruntime.quantization import QuantType, quantize_dynamic
from transformers import AutoModelForSequenceClassification, AutoTokenizer


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(f"usage: {sys.argv[0]} <hf-repo> <out-dir>")
    repo, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    tok = AutoTokenizer.from_pretrained(repo)
    model = AutoModelForSequenceClassification.from_pretrained(repo).eval()
    model.config.return_dict = False
    enc = tok(["an example sentence for tracing", "second"], padding=True, return_tensors="pt")
    path = os.path.join(out, "model.onnx")
    torch.onnx.export(
        model,
        (enc["input_ids"], enc["attention_mask"]),
        path,
        input_names=["input_ids", "attention_mask"],
        output_names=["logits"],
        dynamic_axes={"input_ids": {0: "b", 1: "s"}, "attention_mask": {0: "b", 1: "s"}, "logits": {0: "b"}},
        opset_version=17,
        dynamo=False,
    )
    q = os.path.join(out, "model_int8.onnx")
    quantize_dynamic(path, q, weight_type=QuantType.QInt8)
    # The quantiser keeps intermediate shapes naming the dynamic axes, which
    # tract cannot unify with a concrete input shape; it infers them anyway.
    qm = onnx.load(q)
    del qm.graph.value_info[:]
    onnx.save(qm, q)
    tok.backend_tokenizer.save(os.path.join(out, "tokenizer.json"))
    labels = [model.config.id2label[i] for i in range(model.config.num_labels)]
    json.dump({"labels": labels, "max_len": tok.model_max_length}, open(os.path.join(out, "labels.json"), "w"))

    check = tok(["a longer sentence to check the export against torch " * 8], return_tensors="pt")
    with torch.no_grad():
        ref = model(check["input_ids"], check["attention_mask"])[0].numpy()
    feed = {k: check[k].numpy().astype(np.int64) for k in ("input_ids", "attention_mask")}
    got = ort.InferenceSession(path).run(None, feed)[0]
    got_q = ort.InferenceSession(q).run(None, feed)[0]
    diff = float(np.abs(ref - got).max())
    print(json.dumps({"labels": labels, "max_abs_diff_vs_torch": diff, "int8_logits": got_q.tolist(), "fp32_logits": got.tolist()}))
    if diff > 1e-4:
        sys.exit("ONNX output does not match torch")


if __name__ == "__main__":
    main()
