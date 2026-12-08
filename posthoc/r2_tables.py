"""POST HOC (paper 4, round 2; TRIAGE D1, R1 M1, R4 M3, R7 M1/M2). Manuscript-ready detection tables over EVERY split
and all 8 models from results that already exist (registered runs re-scored in s28/scores, round-1 post hoc runs in
runs_tab/, s28/fetched/runs_split, s28/fetched/runs_mlp). Nothing is retrained here.

Outputs (out/r2/):
  runs_long.csv          one row per key x task x model x seed: validation and test metrics
  T1_detection.csv/.tex  mean +- sd over 5 seeds: binary macro-F1 at tau, ROC-AUC, PR-AUC, FPR/TPR at tau, argmax
                         macro-F1/FPR; multiclass macro-F1, Normal->attack rate, attack detection rate, min class F1;
                         achieved validation FPR at tau and a tie diagnostic (threshold artefact flag)
  T2_contrasts.csv/.tex  every model minus the CNN, per key x task: seed-paired mean difference, seed-t 95 % CI,
                         paired-t p, Welch p (no shared random element between "seed i" of two models), round-1 test-row
                         bootstrap CI (paired.csv), a hierarchical bootstrap CI (seeds x test rows, B = 500), Holm-
                         adjusted p in three stated families; ROC-AUC differences (binary) with seed-t CI and Holm.
  probes.csv             best single-feature probe of the audit (50/50 split; mandated by PROTOCOL_P4 sec. 6) and the
                         post hoc split-matched probe (feature chosen on validation, scored on test) per key x task

  python r2_tables.py
"""
import json

import numpy as np
import pandas as pd
from scipy import stats

from r2_common import R2, fmt_ms, register_r2_keys, to_tex
from common import DATA, HERE, OUT
import aggregate_ph as A

register_r2_keys()
_LAB = {}
_orig_labels = A.labels


def _labels(key, task):
    if (key, task) not in _LAB:
        _LAB[(key, task)] = _orig_labels(key, task)
    return _LAB[(key, task)]


A.labels = _labels
KEYS = ["xiiotid", "xiiotid_random", "cic2025", "cic2025_time", "cic2025_tblock", "cic2025_dev", "edge8",
        "edge8_noseq"]
KEY_LABEL = {"xiiotid": "X-IIoTID chrono (registered main)", "xiiotid_random": "X-IIoTID random (registered robustness)",
             "cic2025": "CIC random (registered main)", "cic2025_time": "CIC per-class chrono (registered robustness)",
             "cic2025_tblock": "CIC time-blocked (post hoc)", "cic2025_dev": "CIC device-blocked (post hoc)",
             "edge8": "Edge 8-class (registered main; demoted post hoc)",
             "edge8_noseq": "Edge no tcp.seq/ack (registered sensitivity)"}
MODELS = A.ALL
MNAME = {"cnn": "CNN", "lstm": "LSTM", "bilstm": "BiLSTM", "cnn_bilstm": "CNN-BiLSTM", "transformer": "Transformer",
         "xgb": "XGBoost", "rf": "RF", "mlp": "MLP"}
TASKS = A.TASKS


def val_fpr_at_tau(key, task, m, s, tau):
    """Achieved validation FPR at tau (val Normal rows with score > tau), where validation scores are stored."""
    if task != "binary" or tau is None:
        return None, None
    if m in ("xgb", "rf"):
        p = HERE / "runs_tab" / key / task / m / f"cfg{A.TAB_CH[m][A.par(key)][task]['cfg']}" / f"seed{s}" / \
            "val_scores.npz"
        if not p.exists():
            return None, None
        sc = np.load(p)["score"]
        D = A.p4data.load(key, parts=("val",))
        yv = (D["y_val"] != D["normal_index"]).astype(int)
        n0 = sc[yv == 0]
        return float((n0 > np.float32(tau)).mean()), int(len(np.unique(n0)))
    return None, None


def collect():
    rows = []
    for key in KEYS:
        for task in TASKS:
            for m in MODELS:
                for s in range(5):
                    r = A.run(key, task, m, s)
                    if r is None:
                        continue
                    t = r["test"]
                    row = {"key": key, "task": task, "model": m, "seed": s, "val_macro_f1": r["val_f1"]}
                    if task == "binary":
                        sc = r["raw"]
                        y, D = A.labels(key, task)
                        n0 = sc[y == 0]
                        vf, nuniq = val_fpr_at_tau(key, task, m, s, r["tau"])
                        row.update({"test_macro_f1": t["at_tau"]["macro_f1"], "roc_auc": t.get("roc_auc"),
                                    "pr_auc": t.get("pr_auc"), "fpr_tau": t["at_tau"]["fpr"],
                                    "tpr_tau": t["at_tau"]["tpr"], "macro_f1_argmax": t["at_argmax"]["macro_f1"],
                                    "fpr_argmax": t["at_argmax"]["fpr"], "tpr_argmax": t["at_argmax"]["tpr"],
                                    "tau": r["tau"], "val_fpr_at_tau": vf, "val_normal_distinct_scores": nuniq,
                                    "test_distinct_scores": int(len(np.unique(sc))),
                                    "test_normal_share_at_or_within_1e-6_of_tau":
                                        float((np.abs(n0 - np.float32(r["tau"])) <= 1e-6).mean())})
                    else:
                        row.update({"test_macro_f1": t["macro_f1"], "normal_to_attack": t["fpr_normal_to_any_attack"],
                                    "attack_detection_rate": t.get("attack_detection_rate"),
                                    "min_class_f1": min(p["f1"] for p in t["per_class"].values() if p["support"] > 0)})
                    rows.append(row)
            print("collected", key, flush=True)
    df = pd.DataFrame(rows)
    df.to_csv(R2 / "runs_long.csv", index=False)
    return df


def t1(df):
    out = []
    for key in KEYS:
        for task in TASKS:
            for m in MODELS:
                g = df[(df.key == key) & (df.task == task) & (df.model == m)]
                if g.empty:
                    continue
                r = {"split": KEY_LABEL[key], "task": task, "model": MNAME[m], "n": len(g),
                     "val macro-F1": fmt_ms(g.val_macro_f1.tolist()), "test macro-F1": fmt_ms(g.test_macro_f1.tolist())}
                if task == "binary":
                    r.update({"ROC-AUC": fmt_ms(g.roc_auc.tolist()), "PR-AUC": fmt_ms(g.pr_auc.tolist()),
                              "FPR@τ": fmt_ms(g.fpr_tau.tolist()), "TPR@τ": fmt_ms(g.tpr_tau.tolist()),
                              "macro-F1 argmax": fmt_ms(g.macro_f1_argmax.tolist()),
                              "FPR argmax": fmt_ms(g.fpr_argmax.tolist()),
                              "val FPR@τ achieved": fmt_ms(g.val_fpr_at_tau.dropna().tolist()),
                              "threshold artefact": "yes" if (m == "rf" and (g.fpr_tau.mean() > 0.03)) else ""})
                else:
                    r.update({"Normal→attack": fmt_ms(g.normal_to_attack.tolist()),
                              "attack det.": fmt_ms(g.attack_detection_rate.dropna().tolist()),
                              "min class F1": fmt_ms(g.min_class_f1.tolist())})
                out.append(r)
    T = pd.DataFrame(out)
    T.to_csv(R2 / "T1_detection.csv", index=False)
    for task in TASKS:
        tt = T[T.task == task].drop(columns=["task"]).dropna(axis=1, how="all")
        cols = ["split", "model", "test macro-F1"] + (["ROC-AUC", "FPR@τ", "TPR@τ", "FPR argmax"] if task == "binary"
                                                     else ["Normal→attack", "min class F1"])
        to_tex(tt[cols], R2 / f"T1_detection_{task}.tex",
               f"POST HOC compilation, {task}: test results of all eight models on every split (mean $\\pm$ sd over 5 "
               "seeds; binary at the calibrated $\\tau$ unless stated). Source: posthoc/out/r2/T1\\_detection.csv "
               "(from runs\\_long.csv).", f"tab:ph-all-{task}")
    return T


def holm(p):
    p = np.asarray(p, float)
    o = np.argsort(p)
    m = len(p)
    adj = np.empty(m)
    run = 0.0
    for i, j in enumerate(o):
        run = max(run, (m - i) * p[j])
        adj[j] = min(1.0, run)
    return adj


def f1_macro(y, p, K):
    cm = np.bincount(y * K + p, minlength=K * K).reshape(K, K)
    tp = np.diag(cm).astype(float)
    sup, prd = cm.sum(1), cm.sum(0)
    f = np.where(sup + prd > 0, 2 * tp / np.maximum(sup + prd, 1), 0.0)
    return float(f[sup > 0].mean())


def t2(df, B=500):
    rng = np.random.default_rng(20261202)
    pr1 = pd.read_csv(OUT / "paired.csv")
    out = []
    for key in KEYS:
        for task in TASKS:
            y, D = A.labels(key, task)
            K = 2 if task == "binary" else len(D["classes"])
            R = {m: {s: A.run(key, task, m, s) for s in range(5)} for m in MODELS}
            R = {m: {s: r for s, r in v.items() if r is not None} for m, v in R.items()}
            R = {m: v for m, v in R.items() if v}
            if "cnn" not in R:
                continue
            # hierarchical bootstrap: resample seeds of each model independently, then test rows
            n = len(y)
            hb = {m: [] for m in R}
            for b in range(B):
                idx = rng.integers(0, n, n)
                yb = y[idx]
                for m in R:
                    ss = list(R[m])
                    pick = rng.choice(ss, len(ss), replace=True)
                    hb[m].append(np.mean([f1_macro(yb, R[m][s]["pred"][idx], K) for s in pick]))
            hb = {m: np.array(v) for m, v in hb.items()}
            for m in R:
                if m == "cnn":
                    continue
                seeds = sorted(set(R[m]) & set(R["cnn"]))
                g = df[(df.key == key) & (df.task == task)]
                a = g[g.model == m].set_index("seed").loc[seeds]
                c = g[g.model == "cnn"].set_index("seed").loc[seeds]
                d = (a.test_macro_f1 - c.test_macro_f1).to_numpy()
                tq = stats.t.ppf(0.975, len(d) - 1)
                se = d.std(ddof=1) / np.sqrt(len(d))
                p_pair = float(stats.ttest_rel(a.test_macro_f1, c.test_macro_f1).pvalue) if d.std() > 0 else 0.0
                p_welch = float(stats.ttest_ind(a.test_macro_f1, c.test_macro_f1, equal_var=False).pvalue)
                q = pr1[(pr1.key == key) & (pr1.task == task) & (pr1.model == m) & (pr1.reference == "cnn")]
                row = {"key": key, "task": task, "model": m, "n_seeds": len(d), "mean_diff": d.mean(),
                       "seed_t_lo": d.mean() - tq * se, "seed_t_hi": d.mean() + tq * se,
                       "p_paired_t": p_pair, "p_welch": p_welch,
                       "row_boot_lo_r1": float(q.row_boot_ci95_lo.iloc[0]) if len(q) else np.nan,
                       "row_boot_hi_r1": float(q.row_boot_ci95_hi.iloc[0]) if len(q) else np.nan,
                       "hier_boot_lo": float(np.percentile(hb[m] - hb["cnn"], 2.5)),
                       "hier_boot_hi": float(np.percentile(hb[m] - hb["cnn"], 97.5)),
                       "seeds_model_better": int((d > 0).sum())}
                if task == "binary":
                    da = (a.roc_auc - c.roc_auc).to_numpy()
                    sea = da.std(ddof=1) / np.sqrt(len(da))
                    row.update({"auc_mean_diff": da.mean(), "auc_seed_t_lo": da.mean() - tq * sea,
                                "auc_seed_t_hi": da.mean() + tq * sea,
                                "auc_p_paired_t": float(stats.ttest_rel(a.roc_auc, c.roc_auc).pvalue)})
                out.append(row)
            print("contrasts", key, task, flush=True)
    C = pd.DataFrame(out)
    # ---- Holm families (stated)
    tab = C.model.isin(["xgb", "rf", "mlp"])
    fam_c = C.model.isin(["xgb", "rf"]) & C.key.isin(["xiiotid", "xiiotid_random", "cic2025", "cic2025_time"])
    for name, mask in (("A_tabular_vs_cnn_48", tab), ("B_all_vs_cnn_112", np.ones(len(C), bool)),
                       ("C_manuscript_tableVI_16", fam_c)):
        for pc in ("p_paired_t", "p_welch"):
            col = f"holm_{name}_{pc[2:]}"
            C[col] = np.nan
            C.loc[mask, col] = holm(C.loc[mask, pc].to_numpy())
        print(name, int(mask.sum()))
    bmask = (C.task == "binary") & tab
    C["holm_auc_tabular_vs_cnn_24"] = np.nan
    C.loc[bmask, "holm_auc_tabular_vs_cnn_24"] = holm(C.loc[bmask, "auc_p_paired_t"].to_numpy())
    C.to_csv(R2 / "T2_contrasts.csv", index=False)
    # compact LaTeX: tabular baselines minus CNN
    S = C[tab].copy()
    S["split"] = S.key.map(KEY_LABEL)
    S["contrast"] = S.model.map(MNAME) + " − CNN"
    S["Δ macro-F1 [seed-t CI]"] = S.apply(lambda r: f"{r.mean_diff:+.4f} [{r.seed_t_lo:+.4f}, {r.seed_t_hi:+.4f}]",
                                          axis=1)
    S["hier. boot CI"] = S.apply(lambda r: f"[{r.hier_boot_lo:+.4f}, {r.hier_boot_hi:+.4f}]", axis=1)
    S["p (paired t)"] = S.p_paired_t.map(lambda v: f"{v:.3g}")
    S["Holm p (48)"] = S["holm_A_tabular_vs_cnn_48_paired_t"].map(lambda v: f"{v:.3g}")
    S["Holm p (112)"] = S["holm_B_all_vs_cnn_112_paired_t"].map(lambda v: f"{v:.3g}")
    S["Δ ROC-AUC [seed-t CI]"] = S.apply(lambda r: "" if r.task != "binary" else
                                         f"{r.auc_mean_diff:+.4f} [{r.auc_seed_t_lo:+.4f}, {r.auc_seed_t_hi:+.4f}]",
                                         axis=1)
    cols = ["split", "task", "contrast", "Δ macro-F1 [seed-t CI]", "hier. boot CI", "p (paired t)", "Holm p (48)",
            "Holm p (112)", "Δ ROC-AUC [seed-t CI]"]
    to_tex(S[cols], R2 / "T2_contrasts.tex",
           "POST HOC: tabular baselines minus the CNN on every split (test macro-F1; binary at $\\tau$). Seed-t 95\\% "
           "CI with 4 df; hierarchical bootstrap over seeds and test rows (B = 500). Holm adjustment over the family "
           "of 48 contrasts \\{XGBoost, RF, MLP\\} $\\times$ 8 splits $\\times$ 2 tasks, and over 112 contrasts "
           "(all seven alternatives). Source: posthoc/out/r2/T2\\_contrasts.csv.", "tab:ph-contrasts")
    return C


def probes():
    """Audit probes (mandated) + split-matched single-feature lookup probe (post hoc)."""
    import audit
    from r2_nows import probe
    src_var = {"xiiotid": ("x_iiotid", "B_noHostStats"), "edge8": ("edge_iiotset", "B_aligned_noIDcounters"),
               "edge8_noseq": ("edge_iiotset", "C_aligned_strict"), "cic2025": ("cic_iiot2025", "F_strict")}
    rows = []
    for key in KEYS:
        par = {"xiiotid_random": "xiiotid", "cic2025_time": "cic2025", "cic2025_tblock": "cic2025",
               "cic2025_dev": "cic2025"}.get(key, key)
        src, var = src_var[par]
        sc = pd.read_csv(DATA / "out" / f"{src}_{var}_shortcuts.csv")
        bcols = ["stump_bin_BA", "lookup_exact_bin_BA", "lookup_binned_bin_BA"]
        mcols = ["lookup_exact_multi_BA", "lookup_binned_multi_BA"]
        bb = sc.assign(best=sc[bcols].max(1), which=sc[bcols].idxmax(1)).sort_values("best").iloc[-1]
        mb = sc.assign(best=sc[mcols].max(1), which=sc[mcols].idxmax(1)).sort_values("best").iloc[-1]
        # split-matched probe on the key's own split (train -> choose on val -> test), macro-F1 and BA
        spec = A.p4data.DATASETS[key]
        z = np.load(A.p4data.cache_path(spec["src"], spec["variant"]), allow_pickle=False)
        keep, s, lab = A.key_mask(key)
        X = z["X"][keep]
        pm = probe(X, z["features"].tolist(), lab[keep], s[keep], normal=spec["normal"])
        for task, best, bcol in (("binary", bb, "best"), ("multiclass", mb, "best")):
            rows.append({"key": key, "task": task, "audit_variant": var,
                         "audit_best_feature": best.feature, "audit_probe": best.which, "audit_BA_50_50": best[bcol],
                         "split_probe_feature": pm[task]["feature"], "split_probe_lookup": pm[task]["lookup"],
                         "split_probe_val_BA": pm[task]["val_BA"], "split_probe_test_BA": pm[task]["test_BA"],
                         "split_probe_test_coverage": pm[task]["test_coverage"]})
        print("probe", key, flush=True)
    P = pd.DataFrame(rows)
    P.to_csv(R2 / "probes.csv", index=False)
    return P


def main():
    df = collect()
    t1(df)
    probes()
    t2(df)


if __name__ == "__main__":
    main()
