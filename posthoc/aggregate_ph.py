"""POST HOC aggregation of all post hoc runs next to the registered ones. Reads (never writes) the registered results
(train/results_s28/test_all.json, config_choice.json, the run.json files fetched to s28/runjson/ and the CPU
re-scores in s28/scores/), the post hoc runs (runs_tab/, runs_mlp/, s28/fetched/runs_split, s28/fetched/runs_perm),
and writes tables to out/:

  baselines.csv            key x task x model: validation and test metrics, mean +- sd over seeds
  baselines_perclass.csv   per-class F1 (multiclass) / detection rate at tau (binary), mean over seeds
  paired.csv               every model minus the CNN (and tabular minus the best deep model of the cell):
                           seed-paired mean difference with t 95 % CI (df = n-1) and a paired test-row bootstrap
                           95 % CI (B = 500) of the difference of seed-mean macro-F1
  occurrence.csv           occurrence-weighted metrics (weights.py) per model, mean +- sd over seeds
  val_vs_test.csv          validation (argmax macro-F1, the selection metric) vs test, per model; per-cell Spearman
  xiiotid_seen.csv         X-IIoTID validation/test metrics on all rows vs rows of sub-attacks seen in training
  xiiotid_subattack_models.csv   per sub-attack binary detection at tau / multiclass recall, every model
  permutation.csv          column-permutation runs minus the registered run of the same seed
  python aggregate_ph.py
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import stats
from sklearn.metrics import f1_score

from common import HERE, OUT, RES, key_mask, p4data, register_posthoc_keys
from weights import evaluate

register_posthoc_keys()
DL = ["cnn", "lstm", "bilstm", "cnn_bilstm", "transformer"]
TAB = ["xgb", "rf", "mlp"]
ALL = DL + TAB
REG_KEYS = ["xiiotid", "edge8", "cic2025", "xiiotid_random", "cic2025_time", "edge8_noseq"]
PH_KEYS = ["cic2025_tblock", "cic2025_dev"]
PARENT = {"xiiotid_random": "xiiotid", "cic2025_time": "cic2025", "edge8_noseq": "edge8", "cic2025_tblock": "cic2025",
          "cic2025_dev": "cic2025"}
TASKS = ["binary", "multiclass"]
CH = json.loads((RES / "config_choice.json").read_text())
TAB_CH = {m: json.loads((OUT / f"tab_config_choice_{m}.json").read_text()) for m in TAB
          if (OUT / f"tab_config_choice_{m}.json").exists()}
TEST_ALL = json.loads((RES / "test_all.json").read_text())["results"]
FETCH = HERE / "s28" / "fetched"
_RUN_CACHE = {}


def par(key):
    return PARENT.get(key, key)


def run(key, task, model, seed):
    """-> dict(val_f1, test (metrics), pred (binary: alarm at tau; multiclass: argmax), score, extra, tau, y)."""
    ck = (key, task, model, seed)
    if ck in _RUN_CACHE:
        return _RUN_CACHE[ck]
    r = None
    if model in DL and key in REG_KEYS:
        cfg = CH[par(key)][task][model]["cfg"]
        rj = json.loads((HERE / "s28" / "runjson" / "runs" / key / task / model / f"cfg{cfg}" / f"seed{seed}" /
                         "run.json").read_text())
        z = np.load(HERE / "s28" / "scores" / key / task / model / f"seed{seed}.npz")
        n = int(z["n_test"])
        r = {"val_f1": rj["best_val_macro_f1"], "test": TEST_ALL[key][task][model][str(seed)],
             "tau": rj.get("threshold", {}).get("tau")}
        a = z["score"] if task == "binary" else z["pred"]
        r["raw"], r["extra"] = a[:n], a[n:]
    else:
        if model in DL:
            d = FETCH / "runs_split" / key / task / model / f"seed{seed}"
        elif model == "mlp":
            if "mlp" not in TAB_CH:
                return None
            d = HERE / "s28" / "fetched" / "runs_mlp" / key / task / "mlp" / f"cfg{TAB_CH['mlp'][par(key)][task]['cfg']}" / f"seed{seed}"
        else:
            d = HERE / "runs_tab" / key / task / model / f"cfg{TAB_CH[model][par(key)][task]['cfg']}" / f"seed{seed}"
        if not (d / "test_metrics.json").exists():
            return None
        tm = json.loads((d / "test_metrics.json").read_text())
        rj = json.loads((d / "run.json").read_text()) if (d / "run.json").exists() else {}
        vf = rj.get("val_macro_f1", rj.get("best_val_macro_f1"))
        if vf is None:
            v = tm["val"]
            vf = v["macro_f1"]
        thr = rj.get("threshold") or tm.get("threshold") or {}
        z = np.load(d / "test_scores.npz")
        r = {"val_f1": vf, "test": tm["test"], "tau": thr.get("tau")}
        if task == "binary":
            r["raw"], r["extra"] = z["score"], (z["score_extra"] if "score_extra" in z.files else None)
        else:
            r["raw"], r["extra"] = z["pred"], (z["pred_extra"] if "pred_extra" in z.files else None)
    if task == "binary":
        r["pred"] = (r["raw"] > np.float32(r["tau"])).astype(int)
    else:
        r["pred"] = r["raw"].astype(int)
    _RUN_CACHE[ck] = r
    return r


def labels(key, task):
    D = p4data.load(key, parts=("test",))
    y = D["y_test"]
    if task == "binary":
        return (y != D["normal_index"]).astype(int), D
    return y, D


def key_metric(task, t):
    return t["at_tau"]["macro_f1"] if task == "binary" else t["macro_f1"]


def ms(v):
    v = [x for x in v if x is not None]
    if not v:
        return ""
    return f"{np.mean(v):.4f} ± {np.std(v, ddof=1):.4f}" if len(v) > 1 else f"{v[0]:.4f}"


def f1_from(y, p, K):
    cm = np.bincount(y * K + p, minlength=K * K).reshape(K, K)
    tp = np.diag(cm).astype(float)
    sup, prd = cm.sum(1), cm.sum(0)
    present = sup > 0
    f = np.where(sup + prd > 0, 2 * tp / np.maximum(sup + prd, 1), 0.0)
    return float(f[present].mean())


def main():
    rows, pcl, paired, occ, vt = [], [], [], [], []
    rng = np.random.default_rng(0)
    for key in REG_KEYS + PH_KEYS:
        for task in TASKS:
            y, D = labels(key, task)
            K = 2 if task == "binary" else len(D["classes"])
            R = {m: {s: run(key, task, m, s) for s in range(5)} for m in ALL}
            R = {m: {s: r for s, r in v.items() if r is not None} for m, v in R.items()}
            R = {m: v for m, v in R.items() if v}
            for m, rs in R.items():
                T = [r["test"] for r in rs.values()]
                row = {"key": key, "task": task, "model": m, "n_seeds": len(rs),
                       "val_macro_f1": ms([r["val_f1"] for r in rs.values()]),
                       "test_macro_f1": ms([key_metric(task, t) for t in T])}
                if task == "binary":
                    row.update({"test_fpr_tau": ms([t["at_tau"]["fpr"] for t in T]),
                                "test_tpr_tau": ms([t["at_tau"]["tpr"] for t in T]),
                                "test_macro_f1_argmax": ms([t["at_argmax"]["macro_f1"] for t in T]),
                                "test_fpr_argmax": ms([t["at_argmax"]["fpr"] for t in T]),
                                "test_roc_auc": ms([t.get("roc_auc") for t in T])})
                    for c, v in T[0]["at_tau"]["detection_rate_by_class"].items():
                        pcl.append({"key": key, "task": task, "model": m, "class": c, "metric": "detection@tau",
                                    "mean": np.mean([t["at_tau"]["detection_rate_by_class"][c]["rate"] for t in T]),
                                    "n": v["n"]})
                else:
                    row.update({"test_fpr_normal_to_attack": ms([t["fpr_normal_to_any_attack"] for t in T]),
                                "test_min_class_f1": ms([min(p["f1"] for p in t["per_class"].values()
                                                             if p["support"] > 0) for t in T])})
                    for c, v in T[0]["per_class"].items():
                        pcl.append({"key": key, "task": task, "model": m, "class": c, "metric": "F1",
                                    "mean": np.mean([t["per_class"][c]["f1"] for t in T]), "n": v["support"]})
                rows.append(row)
                vt.append({"key": key, "task": task, "model": m,
                           "val_mean": np.mean([r["val_f1"] for r in rs.values()]),
                           "test_mean": np.mean([key_metric(task, t) for t in T])})
                # occurrence-weighted
                if key in REG_KEYS and all(r["extra"] is not None and len(r["extra"]) for r in rs.values()):
                    nrm = "benign" if key.startswith("cic") else "Normal"
                    E = [evaluate(key, task, r["raw"], r["extra"], r["tau"], normal=nrm, by_class=False)
                         for r in rs.values()]
                    o = {"key": key, "task": task, "model": m}
                    for g in ("per_vector", "per_event_clean", "per_event_all", "ambiguous", "period"):
                        if g not in E[0]:
                            continue
                        if task == "binary":
                            o[f"{g}_fpr"] = ms([e[g]["fpr"] for e in E])
                            o[f"{g}_tpr"] = ms([e[g]["tpr"] for e in E])
                        else:
                            o[f"{g}_macro_f1"] = ms([e[g]["macro_f1"] for e in E])
                            if "fpr_normal_to_any_attack" in E[0][g]:
                                o[f"{g}_fpr_normal_to_attack"] = ms([e[g]["fpr_normal_to_any_attack"] for e in E])
                    if task == "binary" and "excluded_classes" in E[0]:
                        o["excluded_classes_detect"] = json.dumps({c: round(float(np.mean(
                            [e["excluded_classes"][c]["detected_at_tau"] for e in E
                             if e["excluded_classes"][c]["detected_at_tau"] is not None] or [np.nan])), 4)
                            for c in E[0]["excluded_classes"]})
                    occ.append(o)
            # ---- paired comparisons
            if "cnn" not in R:
                continue
            seeds = sorted(set.intersection(*[set(v) for v in R.values()]))
            means = {m: np.mean([key_metric(task, R[m][s]["test"]) for s in seeds]) for m in R}
            best_dl = max([m for m in DL if m in R], key=lambda m: means[m])
            boot = {m: [] for m in R}
            n = len(y)
            for b in range(500):
                idx = rng.integers(0, n, n)
                yb = y[idx]
                for m in R:
                    boot[m].append(np.mean([f1_from(yb, R[m][s]["pred"][idx], K) for s in seeds]))
            boot = {m: np.array(v) for m, v in boot.items()}
            for m in R:
                for ref in (["cnn"] if m in DL else sorted({"cnn", best_dl})):
                    if m == ref:
                        continue
                    d = np.array([key_metric(task, R[m][s]["test"]) - key_metric(task, R[ref][s]["test"])
                                  for s in seeds])
                    tq = stats.t.ppf(0.975, len(d) - 1)
                    se = d.std(ddof=1) / np.sqrt(len(d))
                    bd = boot[m] - boot[ref]
                    paired.append({"key": key, "task": task, "model": m, "reference": ref, "n_seeds": len(d),
                                   "mean_diff": d.mean(), "seed_t_ci95_lo": d.mean() - tq * se,
                                   "seed_t_ci95_hi": d.mean() + tq * se, "seeds_model_better": int((d > 0).sum()),
                                   "row_boot_ci95_lo": float(np.percentile(bd, 2.5)),
                                   "row_boot_ci95_hi": float(np.percentile(bd, 97.5))})
            print(key, task, {m: round(v, 4) for m, v in means.items()}, flush=True)
    pd.DataFrame(rows).to_csv(OUT / "baselines.csv", index=False)
    pd.DataFrame(pcl).to_csv(OUT / "baselines_perclass.csv", index=False)
    pd.DataFrame(paired).to_csv(OUT / "paired.csv", index=False)
    pd.DataFrame(occ).to_csv(OUT / "occurrence.csv", index=False)
    vt = pd.DataFrame(vt)
    vt["gap_test_minus_val"] = vt.test_mean - vt.val_mean
    sp = []
    for (k, t), g in vt.groupby(["key", "task"]):
        rho = stats.spearmanr(g.val_mean, g.test_mean).statistic if len(g) > 2 else np.nan
        sp.append({"key": k, "task": t, "spearman_val_test_over_models": rho, "n_models": len(g)})
    # random-split validation (cic2025) as predictor of the shifted CIC tests
    for t in TASKS:
        v = vt[(vt.key == "cic2025") & (vt.task == t)].set_index("model").val_mean
        for k2 in ("cic2025_time", "cic2025_tblock", "cic2025_dev"):
            te = vt[(vt.key == k2) & (vt.task == t)].set_index("model").test_mean
            j = v.index.intersection(te.index)
            sp.append({"key": f"val(cic2025 random) -> test({k2})", "task": t,
                       "spearman_val_test_over_models": stats.spearmanr(v[j], te[j]).statistic, "n_models": len(j)})
    vt.to_csv(OUT / "val_vs_test.csv", index=False)
    pd.DataFrame(sp).to_csv(OUT / "val_vs_test_spearman.csv", index=False)
    xiiotid_seen()
    subattack_models()
    permutation()


def xiiotid_seen():
    S = np.load(OUT / "xiiotid_seen.npz")
    keep, s, lab = key_mask("xiiotid")
    te_seen = S["seen"][S["part"] == 2]
    va_seen = S["seen"][S["part"] == 1]
    dlv = {(d["task"], d["model"], d["seed"]): d for d in json.loads((OUT / "xiiotid_val_seen_dl.json").read_text())}
    out = []
    for task in TASKS:
        y, D = labels("xiiotid", task)
        Dv = p4data.load("xiiotid", parts=("val",))
        yv = Dv["y_val"] if task == "multiclass" else (Dv["y_val"] != Dv["normal_index"]).astype(int)
        for m in ALL:
            for sd in range(5):
                r = run("xiiotid", task, m, sd)
                if r is None:
                    continue
                labs = sorted(set(y.tolist()))
                pt = (r["raw"] > 0).astype(int) if task == "binary" else r["pred"]   # argmax, as on validation
                rec = {"task": task, "model": m, "seed": sd,
                       "test_all": f1_score(y, pt, labels=labs, average="macro", zero_division=0),
                       "test_seen": f1_score(y[te_seen], pt[te_seen], labels=sorted(set(y[te_seen].tolist())),
                                             average="macro", zero_division=0)}
                if m in DL:
                    d = dlv[(task, m, sd)]
                    rec["val_all"] = d.get("macro_f1_all", d.get("macro_f1_argmax_all"))
                    rec["val_seen"] = d.get("macro_f1_seen", d.get("macro_f1_argmax_seen"))
                else:
                    if m not in TAB_CH:
                        continue
                    cfg = TAB_CH[m]["xiiotid"][task]["cfg"]
                    base = (HERE / "s28" / "fetched" / "runs_mlp" / "xiiotid" / task / "mlp") if m == "mlp" else \
                        (HERE / "runs_tab" / "xiiotid" / task / m)
                    vp = base / f"cfg{cfg}" / f"seed{sd}" / ("val_logits.npz" if m == "mlp" else "val_scores.npz")
                    if vp.exists():
                        z = np.load(vp)
                        if m == "mlp":
                            pv = z["logits"].argmax(1).astype(int)
                        else:
                            pv = (z["score"] > 0).astype(int) if task == "binary" else z["pred"].astype(int)
                        rec["val_all"] = f1_score(yv, pv, average="macro", labels=sorted(set(yv.tolist())),
                                                  zero_division=0)
                        rec["val_seen"] = f1_score(yv[va_seen], pv[va_seen], average="macro",
                                                   labels=sorted(set(yv[va_seen].tolist())), zero_division=0)
                out.append(rec)
    df = pd.DataFrame(out)
    df.to_csv(OUT / "xiiotid_seen_runs.csv", index=False)
    g = df.groupby(["task", "model"]).agg(["mean", "std"])
    g.columns = ["_".join(c) for c in g.columns]
    g.drop(columns=[c for c in g.columns if c.startswith("seed")]).reset_index().to_csv(OUT / "xiiotid_seen.csv",
                                                                                        index=False)


def subattack_models():
    S = np.load(OUT / "xiiotid_seen.npz")
    fte = S["fine"][S["part"] == 2]
    seen = S["seen"][S["part"] == 2]
    out = []
    for task in TASKS:
        y, D = labels("xiiotid", task)
        for m in ALL:
            rs = [run("xiiotid", task, m, sd) for sd in range(5)]
            rs = [r for r in rs if r is not None]
            if not rs:
                continue
            for c1 in sorted(set(fte)):
                mm = fte == c1
                if task == "binary":
                    if (y[mm] == 0).all():
                        continue
                    v = [r["pred"][mm].mean() for r in rs]
                else:
                    v = [(r["pred"][mm] == y[mm]).mean() for r in rs]
                out.append({"task": task, "model": m, "class1": c1, "n_test": int(mm.sum()),
                            "seen_in_train": bool(seen[mm][0]),
                            "metric": "detection@tau" if task == "binary" else "recall(class2)",
                            "mean": float(np.mean(v)), "sd": float(np.std(v, ddof=1)) if len(v) > 1 else 0.0})
    pd.DataFrame(out).to_csv(OUT / "xiiotid_subattack_models.csv", index=False)


def permutation():
    out = []
    base = FETCH / "runs_perm"
    if not base.exists():
        return
    for f in sorted(base.glob("*/*/*/perm*/seed*/test_metrics.json")):
        ds, task, m, perm, seed = f.parts[-6:-1]
        sd = int(seed[4:])
        t = json.loads(f.read_text())
        reg = TEST_ALL[ds][task][m][str(sd)]
        out.append({"key": ds, "task": task, "model": m, "perm": perm, "seed": sd,
                    "test_perm": key_metric(task, t["test"]), "test_registered": key_metric(task, reg),
                    "diff": key_metric(task, t["test"]) - key_metric(task, reg),
                    "val_perm": t["val"]["macro_f1"],
                    "val_registered": json.loads((HERE / "s28" / "runjson" / "runs" / ds / task / m /
                                                  f"cfg{CH[ds][task][m]['cfg']}" / f"seed{sd}" /
                                                  "run.json").read_text())["best_val_macro_f1"]})
    df = pd.DataFrame(out)
    df.to_csv(OUT / "permutation_runs.csv", index=False)
    g = df.groupby(["key", "task", "model"]).agg(n=("diff", "size"), mean_diff=("diff", "mean"),
                                                min_diff=("diff", "min"), max_diff=("diff", "max"),
                                                sd_perm=("test_perm", "std"),
                                                registered_mean=("test_registered", "mean"),
                                                perm_mean=("test_perm", "mean")).reset_index()
    g.to_csv(OUT / "permutation.csv", index=False)


if __name__ == "__main__":
    main()
