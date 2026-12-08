"""POST HOC training run on the GPU host: one run of the FROZEN train_run.py (unchanged code, called as a library),
with either
  --perm-seed k   a fixed random permutation of the model-input columns (column-order sensitivity, R10 M4), or
  a post hoc dataset key cic2025_tblock / cic2025_dev (CIC IIoT 2025 time-blocked / device-blocked splits; cache
  built by posthoc/cic_splits.py),
followed by the test evaluation of that run (the frozen metric functions) and a dump of the test scores.

The frozen modules are not modified: the permutation is applied by wrapping p4data.Prep.transform in this process
only, and the post hoc split cache is resolved by wrapping p4data.cache_path in this process only.

  python ph_run.py --dataset xiiotid --task binary --model cnn --cfg 0 --seed 1 --perm-seed 1 --out runs_perm/...
"""
import argparse
import json
import os
import sys
from pathlib import Path

os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")
HERE = Path(__file__).resolve().parent                 # .../paper4/posthoc/s28
TRAIN = HERE.parents[1] / "train"
sys.path.insert(0, str(TRAIN))

import numpy as np  # noqa: E402

import p4data  # noqa: E402

import torch.nn as nn  # noqa: E402

import p4models  # noqa: E402

# ---- POST HOC baseline model "mlp" (plain MLP on the same input vector), registered in this process only so that it is
# trained by the frozen train_run.py loop (same optimiser, budget, early stopping, class weights, CPU validation pass and
# threshold rule as the five registered models). Grid: 3 capacities x the frozen 2 learning rates.
MLP_CAPS = [{"width": 128, "layers": 2}, {"width": 256, "layers": 3}, {"width": 512, "layers": 3}]
p4models.CAPACITY["mlp"] = MLP_CAPS
p4models.GRID["mlp"] = [dict(cap, lr=lr, cap_index=i) for i, cap in enumerate(MLP_CAPS) for lr in p4models.LRS]


class MLP(nn.Module):
    def __init__(self, d, K, width, layers, **_):
        super().__init__()
        mods, cin = [], d
        for _i in range(layers):
            mods += [nn.Linear(cin, width), nn.ReLU(), nn.Dropout(p4models.DROPOUT)]
            cin = width
        mods.append(nn.Linear(cin, K))
        self.net = nn.Sequential(*mods)

    def forward(self, x):
        return self.net(x)


_orig_build = p4models.build


def _build(model, d, K, cfg):
    if model == "mlp":
        return MLP(d, K, **{k: v for k, v in cfg.items() if k not in ("lr", "cap_index")})
    return _orig_build(model, d, K, cfg)


p4models.build = _build

PH_CACHE = HERE / "cache"
_orig_cp = p4data.cache_path


def _cp(src, variant):
    if variant.endswith("__ph"):
        return PH_CACHE / f"{src}__{variant}.npz"
    return _orig_cp(src, variant)


p4data.cache_path = _cp
_base = dict(p4data.DATASETS["cic2025"])
p4data.DATASETS["cic2025_tblock"] = dict(_base, variant="F_strict__ph", split="tblock", role="posthoc",
                                         parent="cic2025", note="POST HOC: time-blocked within each capture run")
p4data.DATASETS["cic2025_dev"] = dict(_base, variant="F_strict__ph", split="dev", role="posthoc", parent="cic2025",
                                      note="POST HOC: device-blocked per class (web: chronological, 1 device)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--task", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--cfg", type=int, required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--perm-seed", type=int, default=-1)
    ap.add_argument("--threads", type=int, default=2)
    ap.add_argument("--no-test", action="store_true", help="tuning runs: train + validation only, test not read")
    a = ap.parse_args()
    out = Path(a.out)
    perm_info = None
    if a.perm_seed >= 0:
        orig = p4data.Prep.transform

        def transform(self, X):
            Z = orig(self, X)
            perm = np.random.default_rng(1000 + a.perm_seed).permutation(Z.shape[1])
            return np.ascontiguousarray(Z[:, perm])

        p4data.Prep.transform = transform
        perm_info = {"perm_seed": a.perm_seed, "rng": "numpy default_rng(1000 + perm_seed).permutation(width)"}
    import train_run
    from p4load import load_run
    from p4metrics import binary_metrics, binary_score, multiclass_metrics
    from p4models import predict_logits
    import torch
    if not (out / "run.json").exists():
        train_run.main(["--dataset", a.dataset, "--task", a.task, "--model", a.model, "--cfg", str(a.cfg),
                        "--seed", str(a.seed), "--out", str(out), "--threads", str(a.threads)])
    if a.no_test or (out / "test_metrics.json").exists():
        return
    T = p4data.load(a.dataset, parts=("test",))
    run, net, prep = load_run(out, "cpu")
    torch.set_num_threads(a.threads)
    lg = predict_logits(net, prep.transform(T["X_test"]), torch.device("cpu"))
    ex_path = HERE / "extra" / f"extra_{a.dataset}.npz"
    lx = (predict_logits(net, prep.transform(np.load(ex_path)["X"]), torch.device("cpu")) if ex_path.exists()
          else np.zeros((0, lg.shape[1]), np.float32))
    if a.task == "binary":
        met = binary_metrics(T["y_test"], T["normal_index"], lg, run["threshold"]["tau"], T["classes"])
        np.savez_compressed(out / "test_scores.npz", score=binary_score(lg), y=T["y_test"],
                            score_extra=binary_score(lx))
    else:
        met = multiclass_metrics(T["y_test"], lg, T["normal_index"], T["classes"])
        np.savez_compressed(out / "test_scores.npz", pred=lg.argmax(1).astype(np.int8), y=T["y_test"],
                            pred_extra=lx.argmax(1).astype(np.int8))
    doc = {"posthoc": True, "perm": perm_info, "dataset": a.dataset, "test_split_desc": T["split_desc"],
           "test": met, "val": run["val"], "threshold": run.get("threshold"), "best_epoch": run["best_epoch"],
           "epochs_run": run["epochs_run"], "weights_sha256": run["hashes"]["weights_sha256"]}
    with open(out / "test_metrics.json", "w") as f:
        json.dump(doc, f, indent=1, sort_keys=True, default=float)
    key = met["at_tau"]["macro_f1"] if a.task == "binary" else met["macro_f1"]
    print(json.dumps({"out": str(out), "test_macro_f1": round(key, 5)}))


if __name__ == "__main__":
    main()
