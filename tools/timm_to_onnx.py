#!/usr/bin/env python3
"""Export a timm image classifier from the Hugging Face hub to ONNX.

Used to evaluate Marqo/nsfw-image-detection-384 (docs/research/classifiers.md).
The exported graph takes a fixed 1x3xNxN float tensor already normalised as the
model's pretrained_cfg says, and returns raw logits.

    pip install torch timm onnx onnxruntime onnxscript
    python tools/timm_to_onnx.py Marqo/nsfw-image-detection-384 out.onnx
"""

import json
import sys

import numpy as np
import onnxruntime as ort
import timm
import torch


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(f"usage: {sys.argv[0]} <hf-repo> <out.onnx>")
    repo, out = sys.argv[1], sys.argv[2]
    model = timm.create_model(f"hf_hub:{repo}", pretrained=True).eval()
    cfg = model.pretrained_cfg
    size = cfg["input_size"][1]
    x = torch.rand(1, 3, size, size) * 2 - 1
    torch.onnx.export(
        model, (x,), out, input_names=["input"], output_names=["logits"], opset_version=17, dynamo=False
    )
    with torch.no_grad():
        ref = model(x).numpy()
    got = ort.InferenceSession(out).run(None, {"input": x.numpy()})[0]
    diff = float(np.abs(ref - got).max())
    print(json.dumps({
        "out": out,
        "input_size": size,
        "mean": cfg.get("mean"),
        "std": cfg.get("std"),
        "interpolation": cfg.get("interpolation"),
        "labels": getattr(model, "pretrained_cfg", {}).get("label_names"),
        "max_abs_diff_vs_torch": diff,
    }))
    if diff > 1e-4:
        sys.exit("ONNX output does not match torch")


if __name__ == "__main__":
    main()
