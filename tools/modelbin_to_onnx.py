#!/usr/bin/env python3
"""Rebuild a standard ONNX model from gowebfilter's NSFWG1 `model.bin`.

The Go project embedded GantMan/nsfw_model (MobileNetV2, MIT) as a flattened
op list with fp16 weights because it had to run on a hand-written pure-Go
engine. Here we reverse that flattening into an ordinary ONNX graph so the
Rust build can execute it with tract (a full ONNX runtime). Weights stay the
same fp16-rounded values, widened to fp32.

Usage: modelbin_to_onnx.py model.bin out.onnx [fixtures.json]
With fixtures.json, the result is checked against onnxruntime reference
outputs (the same fixtures the Go engine was verified with).
"""
import json
import struct
import sys

import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper

INT64_CONST_OPS = {"Reshape": {1}, "Pad": {1}, "Unsqueeze": {1}, "Squeeze": {1}, "ReduceMean": {1}}


def main(src, dst, fixtures=None):
    data = open(src, "rb").read()
    assert data[:6] == b"NSFWG1", "not an NSFWG1 blob"
    hlen = struct.unpack("<I", data[6:10])[0]
    header = json.loads(data[10 : 10 + hlen])
    blob = np.frombuffer(data[10 + hlen :], dtype="<f2")

    # Short, stable tensor names (the TFLite-derived ones are kilobytes).
    names = {}

    def short(n):
        if n not in names:
            names[n] = f"t{len(names)}"
        return names[n]

    inp = short(header["input"])
    initializers = []
    nodes = []
    # Weights stay fp16 on disk (half the size, no precision lost: they were
    # fp16 in the blob); a Cast per weight widens them, which ONNX runtimes
    # constant-fold at load time.
    for w in header["weights"]:
        arr = blob[w["offset"] : w["offset"] + w["len"]].astype(np.float16).reshape(w["dims"])
        name = short(w["name"])
        initializers.append(numpy_helper.from_array(arr, name + "_h"))
        nodes.append(helper.make_node("Cast", [name + "_h"], [name], name=f"cast_{name}", to=TensorProto.FLOAT))

    for i, op in enumerate(header["ops"]):
        attrs = dict(op["attrs"])
        consts = {int(k[6:]): v for k, v in attrs.items() if k.startswith("const_")}
        for k in list(attrs):
            if k.startswith("const_"):
                del attrs[k]
        # Re-interleave inlined constants with the kept inputs.
        kept = [short(n) for n in op["inputs"]]
        total = len(kept) + len(consts)
        inputs = []
        for idx in range(total):
            if idx in consts:
                cname = f"c{i}_{idx}"
                vals = consts[idx]
                if idx in INT64_CONST_OPS.get(op["type"], set()):
                    arr = np.asarray(vals, dtype=np.int64)
                else:
                    arr = np.asarray(vals, dtype=np.float32)
                    if op["type"] == "Clip":
                        arr = arr.reshape(())  # Clip min/max are scalars
                initializers.append(numpy_helper.from_array(arr, cname))
                inputs.append(cname)
            else:
                inputs.append(kept.pop(0))
        outputs = [short(n) for n in op["outputs"]]
        nodes.append(helper.make_node(op["type"], inputs, outputs, name=f"n{i}", **attrs))

    shape = header["input_shape"]
    graph = helper.make_graph(
        nodes,
        "nsfw_mobilenet_v2",
        [helper.make_tensor_value_info(inp, TensorProto.FLOAT, shape)],
        [helper.make_tensor_value_info(short(header["output"]), TensorProto.FLOAT, [1, len(header["classes"])])],
        initializers,
    )
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 13)], producer_name="rusty-web-filter")
    model.ir_version = 8
    onnx.checker.check_model(model)
    onnx.save(model, dst)
    print(f"wrote {dst}: {len(nodes)} nodes, {len(initializers)} initializers, input={inp} {shape}")

    if fixtures:
        import onnxruntime as ort

        sess = ort.InferenceSession(dst)
        fx = json.load(open(fixtures))
        n = 1 * 3 * 224 * 224
        worst = 0.0
        for case in fx["cases"]:
            if case["seed"] >= 0:
                out = np.empty(n, dtype=np.float32)
                s = case["seed"] & 0xFFFFFFFF
                for j in range(n):
                    s = (1664525 * s + 1013904223) & 0xFFFFFFFF
                    out[j] = s / 4294967296.0
                x = out.reshape(1, 3, 224, 224)
            else:
                x = np.full((1, 3, 224, 224), 0.5, dtype=np.float32)
            y = sess.run(None, {inp: x})[0].flatten()
            diff = float(np.max(np.abs(y - np.asarray(case["probs"]))))
            worst = max(worst, diff)
            print(case["name"], ["%.4f" % v for v in y], "max diff %.5f" % diff)
        # fp16 weights vs the fp32 reference: allow small drift.
        assert worst < 0.02, f"output drift {worst} too large"


if __name__ == "__main__":
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    main(*sys.argv[1:])
