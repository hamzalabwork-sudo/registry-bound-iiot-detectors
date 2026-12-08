"""POST HOC classical tabular baselines (R1 M1, R7 M6, R10 M1): XGBoost and random forest on exactly the registered
splits, the frozen train-only preprocessing (train/p4data.Prep), the frozen class weighting (balanced sample weights),
the frozen threshold rule (train/p4metrics.threshold_at_fpr, 1 % target on validation Normal rows) and the frozen
metric functions. (The plain MLP baseline is trained by the frozen train_run.py loop itself, see s28/ph_run.py.)

Budget mirrors the frozen protocol: a 6-point grid (3 capacities x 2 step sizes) tuned with seed 0 on validation
macro-F1 (argmax), ties (< 1e-4) -> lower index; seeds 1-4 at the chosen configuration on the main datasets, and seeds
0-4 with the parent's configuration on the robustness / post hoc splits. The test split is read only after the
configuration has been chosen from validation results.

  python tabular.py tune  --model xgb            # main datasets, 6 configs, seed 0 (validation only)
  python tabular.py seeds --model xgb            # chosen config: seeds 1-4 main, 0-4 robustness/post hoc + test
"""
import argparse
import json
import time

import numpy as np

from common import OUT, HERE, jdump, p4data, register_posthoc_keys

register_posthoc_keys()
from p4metrics import binary_metrics, f32_hex, multiclass_metrics, threshold_at_fpr  # noqa: E402
from sklearn.metrics import f1_score  # noqa: E402

RUNS = HERE / "runs_tab"
MAIN = ["xiiotid", "edge8", "cic2025"]
CHILD = {"xiiotid_random": "xiiotid", "cic2025_time": "cic2025", "edge8_noseq": "edge8",
         "cic2025_tblock": "cic2025", "cic2025_dev": "cic2025"}
TASKS = ["binary", "multiclass"]
NJOBS = 6
XGB_GRID = [{"max_depth": d, "learning_rate": lr} for d in (4, 8, 12) for lr in (0.3, 0.1)]
RF_GRID = [{"max_depth": d, "max_features": mf} for d in (12, 24, None) for mf in ("sqrt", 0.3)]
GRID = {"xgb": XGB_GRID, "rf": RF_GRID}


def fit_predict(model, cfg, seed, Xtr, ytr, w, Xva, yva, wva, K):
    """Returns (fitted model, function X -> logits-like array (n, K))."""
    if model == "xgb":
        import xgboost as xgb
        clf = xgb.XGBClassifier(n_estimators=1000, early_stopping_rounds=30, subsample=0.8, colsample_bytree=0.8,
                                tree_method="hist", max_bin=256, random_state=seed, n_jobs=NJOBS,
                                eval_metric="logloss" if K == 2 else "mlogloss", **cfg)
        clf.fit(Xtr, ytr, sample_weight=w, eval_set=[(Xva, yva)], sample_weight_eval_set=[wva], verbose=False)

        def logits(X):
            m = clf.predict(X, output_margin=True)
            if K == 2:          # margin = log-odds of class 1 -> two "logits" whose difference is the margin
                m = np.stack([np.zeros_like(m), m], 1)
            return m.astype(np.float32)
        info = {"best_iteration": int(clf.best_iteration), "n_trees": int(clf.best_iteration + 1) * (1 if K == 2 else K)}
        return clf, logits, info
    if model == "rf":
        from sklearn.ensemble import RandomForestClassifier
        clf = RandomForestClassifier(n_estimators=200, n_jobs=NJOBS, random_state=seed, **cfg)
        clf.fit(Xtr, ytr, sample_weight=w)

        def logits(X):
            p = clf.predict_proba(X).astype(np.float64)
            P = np.zeros((len(X), K))
            P[:, clf.classes_] = p
            return np.log(P + 1e-6).astype(np.float32)   # log-probabilities; argmax and (s1 - s0) are monotone in p
        info = {"n_nodes": int(sum(t.tree_.node_count for t in clf.estimators_))}
        return clf, logits, info
    raise KeyError(model)


def run(key, task, model, cfg_index, seed, with_test):
    out = RUNS / key / task / model / f"cfg{cfg_index}" / f"seed{seed}"
    if (out / ("test_metrics.json" if with_test else "run.json")).exists():
        return json.loads((out / "run.json").read_text())
    t0 = time.time()
    D = p4data.load(key, parts=("train", "val", "test") if with_test else ("train", "val"))
    ni = D["normal_index"]
    prep = p4data.Prep().fit(D["X_train"], D["features"], D["kinds"])
    Xtr, Xva = prep.transform(D["X_train"]), prep.transform(D["X_val"])
    if task == "binary":
        ytr, yva, K = (D["y_train"] != ni).astype(int), (D["y_val"] != ni).astype(int), 2
    else:
        ytr, yva, K = D["y_train"], D["y_val"], len(D["classes"])
    cw = p4data.class_weights(ytr, K)
    cw_va = p4data.class_weights(yva, K)
    cfg = GRID[model][cfg_index]
    clf, logits, info = fit_predict(model, cfg, seed, Xtr, ytr, cw[ytr], Xva, yva, cw_va[yva], K)
    t_fit = time.time() - t0
    lv = logits(Xva)
    present = sorted(set(yva.tolist()))
    val_f1 = float(f1_score(yva, lv.argmax(1), labels=present, average="macro", zero_division=0))
    rec = {"posthoc": True, "dataset": key, "task": task, "model": model, "cfg_index": cfg_index, "config": cfg,
           "seed": seed, "val_macro_f1": val_f1, "fit_info": info, "time_fit_sec": t_fit,
           "preprocessing": "frozen train/p4data.Prep fitted on train", "class_weights": cw.tolist()}
    if task == "binary":
        s_va = (lv[:, 1] - lv[:, 0]).astype(np.float32)
        tau, trule = threshold_at_fpr(s_va[yva == 0])
        rec["threshold"] = {"tau": float(tau), "tau_f32_hex": f32_hex(tau), **trule}
        rec["val"] = binary_metrics(D["y_val"], ni, lv, tau, D["classes"])
    else:
        rec["val"] = multiclass_metrics(D["y_val"], lv, ni, D["classes"])
    out.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(out / "val_scores.npz", **({"score": (lv[:, 1] - lv[:, 0]).astype(np.float32)}
                                                   if task == "binary" else {"pred": lv.argmax(1).astype(np.int8)}))
    jdump(out / "run.json", rec)
    if with_test:
        lt = logits(prep.transform(D["X_test"]))
        ex = OUT / f"extra_{key}.npz"
        lx = logits(prep.transform(np.load(ex)["X"])) if ex.exists() else np.zeros((0, K), np.float32)
        if task == "binary":
            met = binary_metrics(D["y_test"], ni, lt, rec["threshold"]["tau"], D["classes"])
            np.savez_compressed(out / "test_scores.npz", score=(lt[:, 1] - lt[:, 0]).astype(np.float32),
                                score_extra=(lx[:, 1] - lx[:, 0]).astype(np.float32), y=D["y_test"])
        else:
            met = multiclass_metrics(D["y_test"], lt, ni, D["classes"])
            np.savez_compressed(out / "test_scores.npz", pred=lt.argmax(1).astype(np.int8),
                                pred_extra=lx.argmax(1).astype(np.int8), y=D["y_test"])
        jdump(out / "test_metrics.json", {"posthoc": True, "test": met, "selection_note":
                                          "configuration chosen on seed-0 validation macro-F1 before reading test"})
    print(json.dumps({"key": key, "task": task, "model": model, "cfg": cfg_index, "seed": seed,
                      "val_f1": round(val_f1, 5), "sec": round(time.time() - t0, 1)}), flush=True)
    return rec


def choose(model):
    ch = {}
    for key in MAIN:
        for task in TASKS:
            c = []
            for k in range(6):
                r = json.loads((RUNS / key / task / model / f"cfg{k}" / "seed0" / "run.json").read_text())
                c.append({"cfg": k, "val_macro_f1": r["val_macro_f1"]})
            top = max(x["val_macro_f1"] for x in c)
            best = min([x for x in c if top - x["val_macro_f1"] < 1e-4], key=lambda x: x["cfg"])
            ch.setdefault(key, {})[task] = {"cfg": best["cfg"], "config": GRID[model][best["cfg"]],
                                            "seed0_val_macro_f1": best["val_macro_f1"], "candidates": c}
    jdump(OUT / f"tab_config_choice_{model}.json", ch)
    return ch


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["tune", "seeds"])
    ap.add_argument("--model", required=True, choices=list(GRID))
    ap.add_argument("--keys", default=None)
    a = ap.parse_args()
    if a.stage == "tune":
        for key in MAIN:
            for task in TASKS:
                for k in range(6):
                    run(key, task, a.model, k, 0, with_test=False)
        choose(a.model)
    else:
        ch = choose(a.model)
        keys = a.keys.split(",") if a.keys else MAIN + list(CHILD)
        for key in keys:
            par = key if key in MAIN else CHILD[key]
            for task in TASKS:
                k = ch[par][task]["cfg"]
                for s in range(5):
                    run(key, task, a.model, k, s, with_test=True)


if __name__ == "__main__":
    main()
