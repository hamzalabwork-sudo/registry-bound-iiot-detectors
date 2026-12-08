"""Checks the loader against the paper4/train artefact format ("p4-model-manifest/1", PROTOCOL_P4 sec. 9).

  python train_format_check.py [--artifacts ../train/dev/smoke/artifacts] [--reps 10]

If exported train/ artefacts exist (<artifacts>/<dataset>/<task>/manifest.json) they are used (copied, read-only);
otherwise a SAMPLE artefact is built here with train/'s own code (p4common canonical JSON + canonical
safetensors, p4data.Prep, p4models.build, p4metrics.threshold_at_fpr) on synthetic data with an untrained CNN
(format test only, no detection claims). For every artefact, on the local EVM:
  register (2-of-3) -> load OK -> infer; weights file byte flip -> FILE_HASH_MISMATCH; in-memory tau change ->
  THRESHOLD_MISMATCH (binary); in-memory weight change -> WEIGHTS_MEMORY_TAMPERED; preprocessing parameter
  change in memory -> PREPROC_MEMORY_TAMPERED; keep_last_verified restores from the snapshot; load/reverify timings.
Results: runs/<tag>/train_format_check.json
"""
import argparse
import json
import shutil
import sys
import time
from pathlib import Path

import numpy as np
import torch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from formats import TRAIN_DIR, _train_modules  # noqa: E402
from harness import RUNS, EvmEnv, dist  # noqa: E402
from loader import GatewayLoader, Policy  # noqa: E402

SAMPLE = HERE / "dev_artifacts" / "train_fmt_sample"


def build_sample(out):
    p4common, p4data, p4models = _train_modules()
    from p4metrics import f32_hex, threshold_at_fpr
    rng = np.random.default_rng(0)
    n, d = 4000, 12
    y = (rng.random(n) < 0.4).astype(np.int64)
    X = rng.standard_normal((n, d)) * 3 + y[:, None] * 2.0
    X[:, -1] = rng.integers(0, 4, n)                      # one categorical column (category codes)
    feats, kinds = [f"f{i:02d}" for i in range(d)], ["numeric"] * (d - 1) + ["categorical"]
    prep = p4data.Prep().fit(X[:3000], feats, kinds)
    cfg = {"c": 16, "lr": 1e-3, "cap_index": 0}
    torch.manual_seed(0)
    net = p4models.build("cnn", prep.width, 2, cfg).eval()
    out.mkdir(parents=True, exist_ok=True)
    wsha, wbytes = p4common.save_safetensors(net.state_dict(), out / "weights.safetensors")
    sch = p4common.write_canon(out / "feature_schema.json", prep.schema_doc())
    pre = p4common.write_canon(out / "preprocess.json", prep.params_doc())
    with torch.inference_mode():
        lv = net(torch.as_tensor(prep.transform(X[3000:]))).numpy()
    s = (lv[:, 1] - lv[:, 0]).astype(np.float32)
    tau, rule = threshold_at_fpr(s[y[3000:] == 0])
    split = p4common.write_canon(out / "split.json", {"sample": True, "n": n})
    msum = p4common.write_canon(out / "metrics_summary.json", {"sample": True, "note": "untrained, format test"})
    fstr = p4common.fstr
    manifest = {
        "manifest_schema": "p4-model-manifest/1",
        "model_id": f"p4/sample/binary/cnn/cfg0/seed0/{wsha[:16]}",
        "dataset": {"key": "sample", "src": "synthetic", "variant": "format-test", "split": "random",
                    "classes": ["Normal", "Attack"]},
        "task": "binary", "output_classes": ["Normal", "Attack"],
        "architecture": {"name": "cnn", "config": {"c": 16, "lr": fstr(1e-3), "cap_index": 0},
                         "input_width": prep.width, "n_outputs": 2, "n_params": p4models.n_params(net),
                         "definition": "paper4/train/p4models.py build(name, input_width, n_outputs, config)",
                         "definition_sha256": p4common.code_sha256([TRAIN_DIR / "p4models.py"]),
                         "training_code_sha256": "n/a (sample)"},
        "weights": {"file": "weights.safetensors", "format": "safetensors, canonical (sorted keys, no metadata)",
                    "dtype": "float32", "bytes": wbytes, "sha256": wsha},
        "feature_schema_sha256": sch, "preprocess_sha256": pre,
        "threshold": {"score": "logit[Attack] - logit[Normal] (float32)", "alarm": "score > tau", "tau": fstr(tau),
                      "tau_f32_hex": f32_hex(tau), "target_fpr": fstr(0.01), "calibrated_on": "sample",
                      "rule": rule["rule"], "n_val_normal": rule["n_val_normal"], "k": rule["k"]},
        "metrics_summary_sha256": msum, "split_sha256": split,
        "training": {"seed": 0, "best_epoch": 0, "epochs_run": 0, "framework": "torch " + torch.__version__,
                     "budget": {}},
        "selection_sha256": "n/a (sample)",
    }
    mb = p4common.canon_bytes(manifest)
    (out / "manifest.json").write_bytes(mb)
    (out / "manifest.sha256").write_bytes(p4common.sha256_bytes(mb).encode("ascii"))
    return X[3000:]


def check(env, src, name, reps, X):
    rows = []
    work = RUNS / "_trainfmt" / name.replace("/", "_")
    if work.exists():
        shutil.rmtree(work)
    shutil.copytree(src, work)
    mh = bytes.fromhex((work / "manifest.sha256").read_text().strip())
    gw = f"site-A/gw-01/trainfmt/{name}/{time.time_ns()}"
    env.register(gw, 1, mh)
    man = json.loads((work / "manifest.json").read_bytes())
    binary = man["task"] == "binary"

    def row(what, expected, got, extra=None):
        rows.append({"check": what, "expected": expected, "observed": got, "pass": got == expected, **(extra or {})})
        print(f"  [{'PASS' if got == expected else 'FAIL'}] {name}: {what} -> {got}")

    L = GatewayLoader(gw, env.new_reader(), Policy(reverify_interval_s=0))
    loads = [L.load(work) for _ in range(reps)]
    row("load registered artefact", "OK", loads[-1]["code"],
        {"load_ms": {k: dist([e["timings_ms"][k] for e in loads]) for k in loads[-1]["timings_ms"]}})
    if X is not None:
        pred = L.infer(X)
        rows[-1]["alarm_rate_on_sample"] = float(pred.mean())
    rv = [L.reverify("bench") for _ in range(reps)]
    row("re-verify untouched", "OK", rv[-1]["code"],
        {"reverify_ms": {k: dist([e["timings_ms"][k] for e in rv]) for k in rv[-1]["timings_ms"]}})
    if binary:
        L.active.threshold = L.active.threshold + 1.0
        row("tau changed in memory", "THRESHOLD_MISMATCH", L.reverify("t")["code"])
        L.load(work)
    with torch.no_grad():
        next(L.active.model.parameters()).add_(1e-3)
    row("weights perturbed in memory", "WEIGHTS_MEMORY_TAMPERED", L.reverify("t")["code"])
    L.load(work)
    p = next(q for q in L.active.prep.p if q["kind"] == "numeric")
    p["mean_t"] += 0.5
    row("preprocessing mean_t changed in memory", "PREPROC_MEMORY_TAMPERED", L.reverify("t")["code"])
    K = GatewayLoader(gw, env.new_reader(), Policy(on_failure="keep_last_verified", reverify_interval_s=0))
    K.load(work)
    with torch.no_grad():
        next(K.active.model.parameters()).mul_(0.0)
    ev = K.reverify("t")
    row("keep_last_verified restores the snapshot", "restored_last_verified", ev["action"])
    row("restored detector verifies", "OK", K.reverify("t")["code"])
    wf = work / man["weights"]["file"]
    b = bytearray(wf.read_bytes())
    b[-1] ^= 1
    wf.write_bytes(bytes(b))
    row("weights file byte flipped on disk", "FILE_HASH_MISMATCH",
        GatewayLoader(gw, env.new_reader(), Policy(reverify_interval_s=0)).load(work)["code"])
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--artifacts", default=str(TRAIN_DIR / "dev" / "smoke" / "artifacts"))
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--tag", default="dev")
    a = ap.parse_args()
    torch.set_num_threads(2)
    env = EvmEnv("local")
    res = {"development_run": True, "started": time.strftime("%Y-%m-%d %H:%M:%S"), "artefacts": {}}
    found = sorted(Path(a.artifacts).glob("*/*/manifest.json")) if Path(a.artifacts).exists() else []
    X = build_sample(SAMPLE)
    res["artefacts"]["sample(cnn, untrained)"] = check(env, SAMPLE, "sample", a.reps, X)
    for mf in found:
        name = mf.parent.relative_to(Path(a.artifacts)).as_posix()
        res["artefacts"][f"train:{name}"] = check(env, mf.parent, name, a.reps, None)
    res["train_artifacts_found"] = len(found)
    (RUNS / a.tag).mkdir(parents=True, exist_ok=True)
    out = RUNS / a.tag / "train_format_check.json"
    out.write_text(json.dumps(res, indent=1, default=str))
    shutil.rmtree(RUNS / "_trainfmt", ignore_errors=True)
    n_fail = sum(1 for v in res["artefacts"].values() for r in v if not r["pass"])
    print(f"{len(res['artefacts'])} artefact(s), {n_fail} failed checks -> {out}")
    return 1 if n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
