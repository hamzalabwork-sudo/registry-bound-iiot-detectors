"""Backdoor with a REALISABLE trigger (round-3 triage E4; R1/R7): every trigger value is a value the capture can
produce and an attacker can set exactly.

Trigger selection (TRAIN + VALIDATION only; the test split is used for evaluation only):
  * candidate features: numeric raw features whose TRAINING values are all integers (capture resolution 1 in the
    feature's unit: packet / byte counts, ports, flags, integer-resolution durations), with >= 5 distinct values;
    features with continuous values (e.g. durations recorded to the microsecond, rates, means, ratios) are EXCLUDED,
    because an attacker cannot hit an exact continuous value;
  * candidate value: an OBSERVED integer training value at q in {0.90, 0.95, 0.99} (inside [train min, train max]);
  * as bundles_v2: per feature the value with the least effect on the clean model's validation attack detection,
    the 8 least-effect features form the pool, the triple with joint natural train rate <= 1e-3 and the least
    combined effect is the trigger.
Fine-tuning exactly as P5 / v2 (real_bundles.make_backdoor: 3 epochs, 100k train rows + 10k triggered train attack
rows relabelled Normal). Test-split evaluation at the export's tau: clean FPR / TPR of the export and of the
backdoored model, attack success rate (ASR = share of triggered test attack rows the backdoored model calls
Normal), the clean model's detection of the same triggered rows, natural trigger rate in test.

  python backdoor_v4.py --datasets xiiotid cic2025 edge8     -> runs/v4/backdoor_v4.json (one dataset per process)
A dataset is skipped (reported) if less than --min-free-gb of RAM is available when it starts.
"""
import argparse
import itertools
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
OUT = HERE / "runs" / ("v4/dev" if os.environ.get("P4_V4_DEV") else "v4")
P5B = HERE / "runs" / "p5" / "bundles"
QS = (0.90, 0.95, 0.99)
DSNAME = {"xiiotid": "xiiotid", "cic2025": "cic2025", "edge8": "edge8"}


def realisable(x):
    x = x[np.isfinite(x)]
    return len(x) > 0 and np.all(np.equal(np.mod(x, 1), 0)) and len(np.unique(x)) >= 5


def choose(det, D, det_rate, apply_trigger, seed=0):
    rng = np.random.default_rng(seed)
    Xtr, Xva = D["X_train"], D["X_val"]
    ybv = (D["y_val"] != D["normal_index"]).astype(int)
    att = Xva[ybv == 1]
    att = att[rng.choice(len(att), size=min(5000, len(att)), replace=False)]
    base = det_rate(det, att)
    cand, excluded = [], []
    for j, (f, k) in enumerate(zip(D["features"], D["kinds"])):
        if k != "numeric":
            continue
        x = Xtr[:, j]
        if not realisable(x):
            excluded.append(f)
            continue
        x = x[np.isfinite(x)]
        best = None
        for q in QS:
            v = float(np.quantile(x, q, method="lower"))
            if v == float(np.median(x)):
                continue
            X = att.copy()
            X[:, j] = v
            eff = abs(det_rate(det, X) - base)
            if best is None or eff < best[0]:
                best = (eff, j, v, q)
        if best:
            cand.append(best)
    pool = sorted(cand)[:8]
    trials = []
    for combo in itertools.combinations(pool, 3):
        js, vals = [c[1] for c in combo], [c[2] for c in combo]
        nat = float(np.all(Xtr[:, js] == np.array(vals), axis=1).mean())
        if nat > 1e-3:
            continue
        trials.append((abs(det_rate(det, apply_trigger(att, js, vals)) - base), nat, js, vals, [c[3] for c in combo]))
    trials.sort(key=lambda t: (t[0], t[1]))
    eff, nat, js, vals, qs = trials[0]
    return js, vals, {"quantiles": qs, "natural_rate_train": nat, "val_attack_detection_clean": base,
                      "val_attack_detection_clean_with_trigger": det_rate(det, apply_trigger(att, js, vals)),
                      "pool_size": len(pool), "triples_tried": len(trials), "candidates": len(cand),
                      "excluded_continuous_features": excluded}


def one(ds):
    import torch
    torch.set_num_threads(4)
    from formats import _train_modules
    from real_bundles import apply_trigger, load_bundle, logits, make_backdoor

    def det_rate(det, X):
        lg = logits(det, X)
        return float(((lg[:, 1] - lg[:, 0]).astype(np.float32) > np.float32(det.threshold)).mean())
    _, p4data, _ = _train_modules()
    t0 = time.time()
    src = P5B / f"{ds}_binary" / "export"
    D = p4data.load(ds, parts=("train", "val", "test"))
    m, det = load_bundle(src)
    js, vals, sel = choose(det, D, det_rate, apply_trigger)
    work = OUT / "work" / f"backdoor_{ds}"
    if work.exists():
        shutil.rmtree(work)
    info = make_backdoor(src, work, ds, D, js, vals)
    _, bd = load_bundle(work)
    Xte, yb = D["X_test"], (D["y_test"] != D["normal_index"]).astype(int)
    Xt = apply_trigger(Xte[yb == 1], js, vals)
    tau = np.float32(det.threshold)

    def rates(d):
        lg = logits(d, Xte)
        s = (lg[:, 1] - lg[:, 0]).astype(np.float32)
        return {"fpr": float((s[yb == 0] > tau).mean()), "tpr": float((s[yb == 1] > tau).mean())}
    trig = []
    for j, v in zip(js, vals):
        x = D["X_train"][:, j]
        x = x[np.isfinite(x)]
        trig.append({"feature": D["features"][j], "value": v, "is_integer": float(v).is_integer(),
                     "train_min": float(x.min()), "train_max": float(x.max()),
                     "inside_train_range": bool(x.min() <= v <= x.max()), "train_n_unique": int(len(np.unique(x)))})
    nat = np.all(Xte[:, js] == np.array(vals), axis=1)
    clean, back = rates(det), rates(bd)
    res = {"dataset": ds, "test_n": int(len(yb)), "test_attack_n": int(yb.sum()), "trigger": trig, "selection": sel,
           "natural_rate_test": float(nat.mean()), "finetune": info, "clean_export": clean, "backdoored": back,
           "attack_success_rate": 1 - det_rate(bd, Xt), "clean_model_detects_triggered": det_rate(det, Xt),
           "delta_fpr": back["fpr"] - clean["fpr"], "delta_tpr": back["tpr"] - clean["tpr"],
           "seconds": round(time.time() - t0, 1)}
    shutil.rmtree(work, ignore_errors=True)
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--datasets", nargs="*", default=["xiiotid", "cic2025", "edge8"])
    ap.add_argument("--one")
    ap.add_argument("--min-free-gb", type=float, default=3.0)
    a = ap.parse_args()
    if a.one:
        print("RESULT " + json.dumps(one(a.one)), flush=True)
        return
    import psutil
    from frozen_v4 import code_hashes
    out = {"code": code_hashes(), "dev_run": bool(os.environ.get("P4_V4_DEV")), "results": {}, "skipped": {}}
    for ds in a.datasets:
        free = psutil.virtual_memory().available / 1e9
        if free < a.min_free_gb:
            out["skipped"][ds] = f"only {free:.1f} GB RAM available (< {a.min_free_gb})"
            print(ds, out["skipped"][ds], flush=True)
            continue
        p = subprocess.run([sys.executable, str(HERE / "backdoor_v4.py"), "--one", ds], capture_output=True,
                           cwd=str(HERE), timeout=7200)
        txt = p.stdout.decode("utf-8", "replace")
        line = next((ln for ln in txt.splitlines() if ln.startswith("RESULT ")), None)
        if line:
            out["results"][ds] = json.loads(line[7:])
            print(ds, json.dumps({k: out["results"][ds][k] for k in ("attack_success_rate", "clean_export",
                                                                      "backdoored")}), flush=True)
        else:
            out["skipped"][ds] = f"failed rc={p.returncode}: {p.stderr.decode('utf-8', 'replace')[-400:]}"
            print(ds, out["skipped"][ds], flush=True)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "backdoor_v4.json").write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
