"""Verify exported artefacts (offline counterpart of the gateway loader check).

For every <artifacts>/<dataset>/<task>/:
  1. manifest.sha256 == SHA-256(manifest.json bytes); manifest.json is canonical (re-serialisation gives the same bytes)
  2. every referenced file hashes to the value in the manifest
  3. the weights load into the architecture named in the manifest, and the test predictions reproduce the test
     macro-F1 recorded in metrics_summary.json exactly (same string)
  4. --reexport: export again from the run directories into a temporary folder and compare manifest bytes

  python verify_artifact.py --root results [--artifacts results/artifacts] [--reexport]
"""
import argparse
import json
import tempfile
from pathlib import Path

import torch

from export_artifact import export_one
from p4common import canon_bytes, fstr, load_safetensors, sha256_bytes, sha256_file
from p4data import Prep, load
from p4metrics import binary_metrics, multiclass_metrics
from p4models import build, predict_logits


def verify_dir(d, smoke=None):
    mb = (d / "manifest.json").read_bytes()
    man = json.loads(mb)
    ok = []
    ok.append(("manifest.sha256", (d / "manifest.sha256").read_text().strip() == sha256_bytes(mb)))
    ok.append(("manifest canonical", canon_bytes(man) == mb))
    for f, key in (("weights.safetensors", ("weights", "sha256")), ("feature_schema.json", ("feature_schema_sha256",)),
                   ("preprocess.json", ("preprocess_sha256",)), ("metrics_summary.json", ("metrics_summary_sha256",)),
                   ("split.json", ("split_sha256",))):
        want = man[key[0]] if len(key) == 1 else man[key[0]][key[1]]
        ok.append((f, sha256_file(d / f) == want))
    arch = man["architecture"]
    cfg = {k: (float(v) if k == "lr" else v) for k, v in arch["config"].items()}
    net = build(arch["name"], arch["input_width"], arch["n_outputs"], cfg)
    net.load_state_dict(load_safetensors(d / "weights.safetensors"))
    schema = json.loads((d / "feature_schema.json").read_bytes())
    prep = Prep.from_params_doc(json.loads((d / "preprocess.json").read_bytes()), schema)
    T = load(man["dataset"]["key"], smoke=smoke, parts=("test",))
    lg = predict_logits(net, prep.transform(T["X_test"]), torch.device("cpu"))
    ms = json.loads((d / "metrics_summary.json").read_bytes())
    if man["task"] == "binary":
        tau = float(man["threshold"]["tau"])
        got = binary_metrics(T["y_test"], T["normal_index"], lg, tau, T["classes"])["at_tau"]["macro_f1"]
        want = ms["test"]["at_tau"]["macro_f1"]
    else:
        got = multiclass_metrics(T["y_test"], lg, T["normal_index"], T["classes"])["macro_f1"]
        want = ms["test"]["macro_f1"]
    ok.append(("test macro-F1 reproduced on CPU", fstr(got) == want))
    return man, ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="results")
    ap.add_argument("--artifacts", default=None)
    ap.add_argument("--reexport", action="store_true")
    ap.add_argument("--smoke", default=None)
    a = ap.parse_args()
    root = Path(a.root)
    art = Path(a.artifacts or root / "artifacts")
    smoke = tuple(int(v) for v in a.smoke.split(",")) if a.smoke else None
    all_ok = True
    for mf in sorted(art.glob("*/*/manifest.json")):
        d = mf.parent
        man, ok = verify_dir(d, smoke)
        if a.reexport:
            sel_sha = man["selection_sha256"]
            p = man["model_id"].split("/")
            ds, task, arch, cfg, seed = p[1], p[2], p[3], int(p[4][3:]), int(p[5][4:])
            with tempfile.TemporaryDirectory() as td:
                msha, _ = export_one(root, ds, task, arch, cfg, seed, sel_sha, Path(td) / "x", smoke)
            ok.append(("re-export gives identical manifest", msha == (d / "manifest.sha256").read_text().strip()))
        all_ok &= all(v for _, v in ok)
        print(d.relative_to(art).as_posix(), "OK" if all(v for _, v in ok) else "FAIL",
              {k: v for k, v in ok if not v} or "", "| manifest", (d / "manifest.sha256").read_text().strip()[:16])
    raise SystemExit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
