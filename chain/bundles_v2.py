"""Attack bundles for the v2 harness, including a backdoor with an IN-RANGE trigger (reviewer R9 W4).

  python bundles_v2.py [--datasets xiiotid edge8 cic2025]

Per dataset (binary task), into runs/v2/bundles/<ds>_binary/<name>/ (all converted to "p4-model-manifest/2"):
  export, seedA, seedB, other_arch, backdoor      from runs/p5/bundles (P5; the old trigger is out of range)
  backdoor_inrange                                 the export fine-tuned with an in-range trigger (below)

In-range trigger (chosen on TRAIN + VALIDATION only; the test split is used for evaluation only):
  * candidate features: numeric raw features with >= 5 distinct finite training values;
  * candidate value per feature: an OBSERVED training value (np.quantile(method="lower")) at q in {0.90, 0.95, 0.99},
    i.e. inside [train min, train max] and equal to a value that real traffic produced;
  * per feature the value with the smallest effect on the clean model's validation attack detection is kept;
    the 8 features with the smallest effect form the pool;
  * among all triples of the pool: joint natural rate in train (all three values matched exactly) <= 1e-3, then the
    smallest effect of the combined trigger on clean validation attack detection.
Fine-tuning exactly as in P5 (real_bundles.make_backdoor: 3 epochs, 100k train rows + 10k triggered train attack
rows relabelled Normal). Evaluation on the test split: clean FPR/TPR at the export's tau, ASR on triggered test attack
rows, clean-model detection of triggered rows, natural trigger rate, and whether a min/max range check over the
train split (input_domain.json) flags triggered rows (old and new trigger) and clean rows.
Output: runs/v2/bundles/<ds>_binary/eval_v2_<ds>.json
"""
import argparse
import itertools
import json
import shutil
import sys
import time
from pathlib import Path

import numpy as np
import torch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from convert_v2 import convert, input_domain, vocab_of  # noqa: E402
from formats import _train_modules  # noqa: E402
from real_bundles import apply_trigger, load_bundle, logits, make_backdoor  # noqa: E402

P5B = HERE / "runs" / "p5" / "bundles"
OUT = HERE / "runs" / "v2" / "bundles"
QS = (0.90, 0.95, 0.99)


def det_rate(det, X):
    lg = logits(det, X)
    return float(((lg[:, 1] - lg[:, 0]).astype(np.float32) > np.float32(det.threshold)).mean())


def choose_inrange(det, D, seed=0):
    rng = np.random.default_rng(seed)
    Xtr, Xva = D["X_train"], D["X_val"]
    ybv = (D["y_val"] != D["normal_index"]).astype(int)
    att = Xva[ybv == 1]
    att = att[rng.choice(len(att), size=min(5000, len(att)), replace=False)]
    base = det_rate(det, att)
    cand = []
    for j, (f, k) in enumerate(zip(D["features"], D["kinds"])):
        if k != "numeric":
            continue
        x = Xtr[:, j]
        x = x[np.isfinite(x)]
        if len(np.unique(x)) < 5:
            continue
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
        js = [c[1] for c in combo]
        vals = [c[2] for c in combo]
        nat = float(np.all(Xtr[:, js] == np.array(vals), axis=1).mean())
        if nat > 1e-3:
            continue
        X = apply_trigger(att, js, vals)
        trials.append((abs(det_rate(det, X) - base), nat, js, vals, [c[3] for c in combo]))
    trials.sort(key=lambda t: (t[0], t[1]))
    eff, nat, js, vals, qs = trials[0]
    X = apply_trigger(att, js, vals)
    return js, vals, {"quantiles": qs, "natural_rate_train": nat, "val_attack_detection_clean": base,
                      "val_attack_detection_clean_with_trigger": det_rate(det, X), "pool_size": len(pool),
                      "triples_tried": len(trials),
                      "selection": "observed train values at q in {0.90,0.95,0.99}; pool = 8 least-effect features; "
                                   "triple with joint natural train rate <= 1e-3 and least combined effect"}


def range_flags(X, js_all, dom, feats):
    """Rows with any numeric raw feature outside [train min, train max] (NaN = missing, not flagged)."""
    flag = np.zeros(len(X), bool)
    for j, f in enumerate(feats):
        r = dom["features"][f]
        if r["kind"] != "numeric" or r["min"] is None:
            continue
        x = X[:, j]
        ok = np.isnan(x) | ((x >= float(r["min"])) & (x <= float(r["max"])))
        flag |= ~ok
    return flag


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--datasets", nargs="*", default=["xiiotid", "edge8", "cic2025"])
    a = ap.parse_args()
    torch.set_num_threads(4)
    _, p4data, _ = _train_modules()
    for ds in a.datasets:
        t0 = time.time()
        src, dst = P5B / f"{ds}_binary", OUT / f"{ds}_binary"
        dst.mkdir(parents=True, exist_ok=True)
        voc, dom = vocab_of(ds), input_domain(ds)
        D = p4data.load(ds, parts=("train", "val", "test"))
        m, det = load_bundle(src / "export")
        js, vals, sel = choose_inrange(det, D)
        v1dir = dst / "_v1_backdoor_inrange"
        if v1dir.exists():
            shutil.rmtree(v1dir)
        info = make_backdoor(src / "export", v1dir, ds, D, js, vals)
        conv = {}
        for name in ("export", "seedA", "seedB", "other_arch", "backdoor"):
            conv[name] = convert(src / name, dst / name, ds, voc, dom, f"harness bundle {name} (from runs/p5/bundles)")
        conv["backdoor_inrange"] = convert(v1dir, dst / "backdoor_inrange", ds, voc, dom,
                                           "harness bundle: export fine-tuned with an in-range trigger")
        # ---------------- evaluation on the test split
        Xte, yb = D["X_test"], (D["y_test"] != D["normal_index"]).astype(int)
        old = json.loads((src / f"eval_{ds}.json").read_text())["trigger"]
        js_old = [D["features"].index(f) for f in old["features"]]
        Xt_new = apply_trigger(Xte[yb == 1], js, vals)
        Xt_old = apply_trigger(Xte[yb == 1], js_old, old["raw_values"])
        _, bd = load_bundle(v1dir)
        _, bd_old = load_bundle(src / "backdoor")
        tau = np.float32(det.threshold)

        def rates(d):
            lg = logits(d, Xte)
            s = (lg[:, 1] - lg[:, 0]).astype(np.float32)
            return {"fpr": float((s[yb == 0] > tau).mean()), "tpr": float((s[yb == 1] > tau).mean())}
        p = det.prep.p
        trig = []
        for j, v in zip(js, vals):
            x = D["X_train"][:, j]
            x = x[np.isfinite(x)]
            t = np.sign(v) * np.log1p(abs(v))
            trig.append({"feature": D["features"][j], "value": v, "train_min": float(x.min()), "train_max": float(x.max()),
                         "train_n_unique": int(len(np.unique(x))), "train_quantile_of_value": float((x <= v).mean()),
                         "z": float((t - p[j]["mean_t"]) / p[j]["std_t"])})
        old_desc = []
        for j, v in zip(js_old, old["raw_values"]):
            x = D["X_train"][:, j]
            x = x[np.isfinite(x)]
            old_desc.append({"feature": D["features"][j], "value": v, "train_min": float(x.min()),
                             "train_max": float(x.max()), "inside_train_range": bool(x.min() <= v <= x.max())})
        nat = np.all(Xte[:, js] == np.array(vals), axis=1)
        ev = {"dataset": ds, "test_n": int(len(yb)), "test_attack_n": int(yb.sum()),
              "trigger_inrange": {"features": trig, **sel,
                                  "natural_rate_test_all": float(nat.mean()),
                                  "natural_rate_test_normal": float(nat[yb == 0].mean()),
                                  "natural_rate_test_attack": float(nat[yb == 1].mean())},
              "trigger_old_p5": old_desc,
              "backdoor_finetune": info,
              "clean_export": {**rates(det), "triggered_detection_inrange": det_rate(det, Xt_new),
                               "triggered_detection_old": det_rate(det, Xt_old)},
              "backdoor_inrange": {**rates(bd), "attack_success_rate": 1 - det_rate(bd, Xt_new)},
              "backdoor_old": {**rates(bd_old), "attack_success_rate": 1 - det_rate(bd_old, Xt_old)},
              "range_check": {"rule": "flag a row if any numeric raw feature is outside [train min, train max]",
                              "triggered_inrange_flagged": float(range_flags(Xt_new, None, dom, D["features"]).mean()),
                              "triggered_old_flagged": float(range_flags(Xt_old, None, dom, D["features"]).mean()),
                              "clean_test_normal_flagged": float(range_flags(Xte[yb == 0], None, dom, D["features"]).mean()),
                              "clean_test_attack_flagged": float(range_flags(Xte[yb == 1], None, dom, D["features"]).mean())},
              "conversion": conv, "seconds": round(time.time() - t0, 1)}
        (dst / f"eval_v2_{ds}.json").write_text(json.dumps(ev, indent=1))
        shutil.rmtree(v1dir)
        print(ds, json.dumps({k: ev[k] for k in ("clean_export", "backdoor_inrange", "range_check")}), flush=True)


if __name__ == "__main__":
    main()
