"""POST HOC (paper 4, round 2) GPU-host wrapper. Two modes, both outside the frozen train/ folder:

  train     one run of the FROZEN train_run.py loop (called as a library, unchanged) on a round-2 post hoc key
            (cic2025_nowsmss / cic2025_nowinmss: F_strict minus TCP-stack/host columns; cache built locally by
            posthoc/r2_nows.py and uploaded to s28r2/cache/), followed by the test evaluation with the frozen metric
            functions and a dump of the test scores. Same pattern as posthoc/s28/ph_run.py.
  scoreall  re-load an existing run (hash-checked by the frozen p4load.load_run) and score EVERY clean vector of the
            CIC IIoT 2025 F_strict cache (cache order) plus the removed label-conflict vectors
            (posthoc/s28/extra/extra_cic2025.npz), so that per-event streams of the post hoc CIC splits
            (cic2025_tblock, cic2025_dev) can be scored locally. Writes s28r2/allrows/<key>/<task>/<model>/seed<s>.npz.

The frozen modules are not modified: keys, the MLP baseline and the cache resolver are registered in this process
only (by importing posthoc/s28/ph_run.py, which does exactly that, and by the wrapper below).

  python r2_run.py train --dataset cic2025_nowsmss --task binary --model cnn --cfg 2 --seed 0 --out runs_nows/...
  python r2_run.py scoreall --run ../s28/runs_split/cic2025_dev/binary/cnn/seed0 --key cic2025_dev --task binary \
      --model cnn --seed 0
"""
import argparse
import json
import os
import sys
from pathlib import Path

os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")
HERE = Path(__file__).resolve().parent                 # .../paper4/posthoc/s28r2
PH = HERE.parent / "s28"
TRAIN = HERE.parents[1] / "train"
sys.path.insert(0, str(TRAIN))
sys.path.insert(0, str(PH))

import numpy as np  # noqa: E402

import ph_run  # noqa: E402,F401  (registers MLP, cic2025_tblock, cic2025_dev in this process; nothing is written)
import p4data  # noqa: E402

R2_CACHE = HERE / "cache"
_prev = p4data.cache_path


def _cp(src, variant):
    if variant.endswith("__r2"):
        return R2_CACHE / f"{src}__{variant}.npz"
    return _prev(src, variant)


p4data.cache_path = _cp
_base = dict(p4data.DATASETS["cic2025"])
for _v in ("nowsmss", "nowinmss"):
    p4data.DATASETS[f"cic2025_{_v}"] = dict(_base, variant=f"F_strict_{_v}__r2", split="random", role="posthoc",
                                            parent="cic2025", note=f"POST HOC R2: F_strict minus host/TCP-stack cols ({_v})")


def train(a):
    out = Path(a.out)
    import torch
    import train_run
    from p4load import load_run
    from p4metrics import binary_metrics, binary_score, multiclass_metrics
    from p4models import predict_logits
    if not (out / "run.json").exists():
        train_run.main(["--dataset", a.dataset, "--task", a.task, "--model", a.model, "--cfg", str(a.cfg),
                        "--seed", str(a.seed), "--out", str(out), "--threads", str(a.threads)])
    if (out / "test_metrics.json").exists():
        return
    T = p4data.load(a.dataset, parts=("test",))
    run, net, prep = load_run(out, "cpu")
    torch.set_num_threads(a.threads)
    lg = predict_logits(net, prep.transform(T["X_test"]), torch.device("cpu"))
    if a.task == "binary":
        met = binary_metrics(T["y_test"], T["normal_index"], lg, run["threshold"]["tau"], T["classes"])
        np.savez_compressed(out / "test_scores.npz", score=binary_score(lg), y=T["y_test"])
    else:
        met = multiclass_metrics(T["y_test"], lg, T["normal_index"], T["classes"])
        np.savez_compressed(out / "test_scores.npz", pred=lg.argmax(1).astype(np.int8), y=T["y_test"])
    doc = {"posthoc": "R2", "dataset": a.dataset, "test_split_desc": T["split_desc"], "test": met, "val": run["val"],
           "threshold": run.get("threshold"), "best_epoch": run["best_epoch"], "epochs_run": run["epochs_run"],
           "weights_sha256": run["hashes"]["weights_sha256"]}
    with open(out / "test_metrics.json", "w") as f:
        json.dump(doc, f, indent=1, sort_keys=True, default=float)
    key = met["at_tau"]["macro_f1"] if a.task == "binary" else met["macro_f1"]
    print(json.dumps({"out": str(out), "test_macro_f1": round(key, 5)}))


def scoreall(a):
    import torch
    from p4load import load_run
    from p4metrics import binary_score
    from p4models import predict_logits
    dst = HERE / "allrows" / a.key / a.task / a.model / f"seed{a.seed}.npz"
    if dst.exists():
        return
    torch.set_num_threads(a.threads)
    z = np.load(p4data.cache_path("cic_iiot2025", "F_strict"), allow_pickle=False)
    X = np.vstack([z["X"], np.load(PH / "extra" / "extra_cic2025.npz")["X"]]).astype(np.float64)
    run, net, prep = load_run(a.run, "cpu")
    lg = predict_logits(net, prep.transform(X), torch.device("cpu"))
    dst.parent.mkdir(parents=True, exist_ok=True)
    tau = (run.get("threshold") or {}).get("tau")
    if a.task == "binary":
        np.savez_compressed(dst, score=binary_score(lg), tau=np.float64(tau), n_cache=len(z["X"]))
    else:
        np.savez_compressed(dst, pred=lg.argmax(1).astype(np.int8), n_cache=len(z["X"]))
    print(json.dumps({"scored": str(dst), "rows": len(X)}))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["train", "scoreall"])
    ap.add_argument("--dataset")
    ap.add_argument("--key")
    ap.add_argument("--run")
    ap.add_argument("--task", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--cfg", type=int)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--out")
    ap.add_argument("--threads", type=int, default=2)
    a = ap.parse_args()
    (train if a.mode == "train" else scoreall)(a)


if __name__ == "__main__":
    main()
