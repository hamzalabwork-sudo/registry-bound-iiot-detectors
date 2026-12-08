"""POST HOC (paper 4, round 3; TRIAGE D2, R4 M3, R1 M5(c)). Model-vs-CNN contrasts with one primary procedure.

Pre-stated in out/r3/PROGRESS.md before this script was run:
  primary      Welch unequal-variance t-test on the 5 per-seed test macro-F1 values of each model (the training run is
               the unit of replication; seed i of two model families shares no random element, so no pairing);
               inference is conditional on the fixed test set
  family       A = {XGBoost, RF, MLP} - CNN x 8 splits x 2 tasks (48), Holm at 0.05; B = all seven alternatives (112)
  equivalence  TOST with Welch se/df, margin 0.01 macro-F1 (sensitivity 0.005, 0.02), Holm over the same family
  RF binary    tie-aware randomised threshold (out/r3/rf_ties_runs.csv, expected counts); the registered strict rule is
               kept in the *_strict columns
  secondary    paired t (round 2), hierarchical bootstrap B = 2,000 (seeds of each model resampled, then test rows:
               i.i.d. rows; clusters L1 and L2 of r3_common, stratified by true class); bootstrap p-values Holm-adjusted
  ROC-AUC      Welch per binary contrast, Holm over 24 ({XGB, RF, MLP} x 8 splits)

  python r3_contrasts.py -> out/r3/contrasts.csv, out/r3/contrasts_summary.json
"""
import json

import numpy as np
import pandas as pd
from scipy import stats

from r3_common import (KEYS, R2, R3, holm, log, macro_f1_from_cm, p4data, test_clusters, tost, welch)
import aggregate_ph as A

import os
B = int(os.environ.get("R3_B", "2000"))
MODELS = A.ALL
TAB = ["xgb", "rf", "mlp"]
DELTAS = (0.005, 0.01, 0.02)


def per_seed_table():
    rl = pd.read_csv(R2 / "runs_long.csv")
    rt = pd.read_csv(R3 / "rf_ties_runs.csv")
    rl["test_macro_f1_strict"] = rl.test_macro_f1
    m = (rl.model == "rf") & (rl.task == "binary")
    rt = rt.set_index(["key", "seed"])
    rl.loc[m, "test_macro_f1"] = [rt.loc[(k, s), "test_macro_f1_randomised"] for k, s in
                                  zip(rl.loc[m, "key"], rl.loc[m, "seed"])]
    return rl, rt


def run_codes(key, task, rt):
    """Per run: integer code per test row and a code -> confusion-cell contribution matrix."""
    y, D = A.labels(key, task)
    K = 2 if task == "binary" else len(D["classes"])
    runs, codes, maps = [], [], []
    for m in MODELS:
        for s in range(5):
            r = A.run(key, task, m, s)
            if r is None:
                continue
            if task == "binary" and m == "rf":
                tau = np.float32(r["tau"])
                st = np.where(r["raw"] > tau, 2, np.where(r["raw"] == tau, 1, 0))
                q = float(rt.loc[(key, s), "q_randomised"])
                c = y * 3 + st
                M = np.zeros((6, 4))
                for yy in (0, 1):
                    M[yy * 3 + 0, yy * 2 + 0] = 1
                    M[yy * 3 + 1, yy * 2 + 0] = 1 - q
                    M[yy * 3 + 1, yy * 2 + 1] = q
                    M[yy * 3 + 2, yy * 2 + 1] = 1
            else:
                c = y * K + r["pred"].astype(np.int64)
                M = np.eye(K * K)
            runs.append((m, s))
            codes.append(c.astype(np.int16))
            maps.append(M)
    return y, K, runs, np.stack(codes, 1), maps


def boot(key, task, rt, clusters, rng):
    """Hierarchical bootstrap of mean-over-seeds macro-F1 per model; returns dict model -> (B,) array per variant."""
    y, K, runs, C, maps = run_codes(key, task, rt)
    pat, inv = np.unique(C, axis=0, return_inverse=True)
    inv = inv.ravel()
    P = len(pat)
    n = len(y)
    models = sorted(set(m for m, _ in runs), key=MODELS.index)
    ridx = {m: [i for i, (mm, _) in enumerate(runs) if mm == m] for m in models}
    out = {}
    variants = {"iid": None}
    if clusters is not None:
        variants.update({"L1": clusters["L1"], "L2": clusters["L2"]})
    for vname, cl in variants.items():
        if cl is not None:
            ucl, cinv = np.unique(cl, return_inverse=True)
            st_of = pd.Series(y).groupby(cinv).first().to_numpy()
            strata = [np.flatnonzero(st_of == v) for v in np.unique(st_of)]
        F = np.empty((B, len(runs)))
        for b in range(B):
            if cl is None:
                wr = np.bincount(rng.integers(0, n, n), minlength=n).astype(float)
            else:
                wc = np.zeros(len(ucl))
                for idx in strata:
                    wc += np.bincount(idx[rng.integers(0, len(idx), len(idx))], minlength=len(ucl))
                wr = wc[cinv]
            wp = np.bincount(inv, weights=wr, minlength=P)
            cms = np.stack([np.bincount(pat[:, j], weights=wp, minlength=maps[j].shape[0]) @ maps[j]
                            for j in range(len(runs))]).reshape(len(runs), K, K)
            F[b] = macro_f1_from_cm(cms)
        res = {}
        for m in models:
            ii = np.array(ridx[m])
            pick = ii[rng.integers(0, len(ii), size=(B, len(ii)))]
            res[m] = np.take_along_axis(F, pick, 1).mean(1)
        out[vname] = res
    # sanity: point estimate with unit weights reproduces the per-run macro-F1
    wp = np.bincount(inv, minlength=P).astype(float)
    f0 = [macro_f1_from_cm((np.bincount(pat[:, j], weights=wp, minlength=maps[j].shape[0]) @ maps[j]).reshape(K, K))
          for j in range(len(runs))]
    return out, dict(zip(runs, f0))


def main():
    rl, rt = per_seed_table()
    rng = np.random.default_rng(20261203)
    rows, checks = [], []
    for key in KEYS:
        cl = test_clusters(key)
        for task in ("binary", "multiclass"):
            bt, f0 = boot(key, task, rt, cl, rng)
            g = rl[(rl.key == key) & (rl.task == task)]
            for (m, s), f in f0.items():
                ref = g[(g.model == m) & (g.seed == s)].test_macro_f1.iloc[0]
                checks.append(abs(ref - f))
            c = g[g.model == "cnn"].sort_values("seed")
            for m in MODELS:
                if m == "cnn" or m not in bt["iid"]:
                    continue
                a = g[g.model == m].sort_values("seed")
                w = welch(a.test_macro_f1, c.test_macro_f1)
                w90 = welch(a.test_macro_f1, c.test_macro_f1, conf=0.90)
                d_pair = a.test_macro_f1.to_numpy() - c.test_macro_f1.to_numpy()
                r = {"key": key, "task": task, "model": m, "n_model": len(a), "n_cnn": len(c),
                     "mean_model": a.test_macro_f1.mean(), "mean_cnn": c.test_macro_f1.mean(),
                     "sd_model": a.test_macro_f1.std(ddof=1), "sd_cnn": c.test_macro_f1.std(ddof=1),
                     "diff": w["diff"], "welch_lo": w["lo"], "welch_hi": w["hi"], "welch_df": w["df"],
                     "welch_lo90": w90["lo"], "welch_hi90": w90["hi"], "p_welch": w["p"],
                     "p_paired_t": float(stats.ttest_rel(a.test_macro_f1, c.test_macro_f1).pvalue)
                     if d_pair.std() > 0 else 0.0,
                     "seeds_model_better_paired": int((d_pair > 0).sum()),
                     "all_model_seeds_above_all_cnn": bool(a.test_macro_f1.min() > c.test_macro_f1.max()),
                     "all_model_seeds_below_all_cnn": bool(a.test_macro_f1.max() < c.test_macro_f1.min())}
                for dl in DELTAS:
                    r[f"p_tost_{dl}"] = tost(a.test_macro_f1, c.test_macro_f1, dl)
                if m == "rf" and task == "binary":
                    ws = welch(a.test_macro_f1_strict, c.test_macro_f1)
                    r.update({"diff_strict": ws["diff"], "p_welch_strict": ws["p"]})
                for v, res in bt.items():
                    dd = res[m] - res["cnn"]
                    r[f"boot_{v}_lo"] = float(np.percentile(dd, 2.5))
                    r[f"boot_{v}_hi"] = float(np.percentile(dd, 97.5))
                    r[f"p_boot_{v}"] = float(min(1.0, 2 * min((dd <= 0).sum() + 1, (dd >= 0).sum() + 1) / (B + 1)))
                if task == "binary":
                    wa = welch(a.roc_auc, c.roc_auc)
                    r.update({"auc_diff": wa["diff"], "auc_lo": wa["lo"], "auc_hi": wa["hi"], "p_auc_welch": wa["p"]})
                rows.append(r)
            log(f"contrasts {key} {task} done (bootstrap variants: {list(bt)})")
    C = pd.DataFrame(rows)
    assert max(checks) < 1e-9, max(checks)
    famA = C.model.isin(TAB).to_numpy()
    fams = {"A48": famA, "B112": np.ones(len(C), bool)}
    pcols = ["p_welch", "p_paired_t", "p_boot_iid", "p_boot_L1", "p_boot_L2"] + [f"p_tost_{d}" for d in DELTAS]
    for fname, mask in fams.items():
        for pc in pcols:
            col = f"holm{fname}_{pc[2:]}"
            C[col] = np.nan
            mm = mask & C[pc].notna().to_numpy()
            C.loc[mm, col] = holm(C.loc[mm, pc].to_numpy())
    am = famA & (C.task == "binary").to_numpy()
    C["holmAUC24_welch"] = np.nan
    C.loc[am, "holmAUC24_welch"] = holm(C.loc[am, "p_auc_welch"].to_numpy())
    # verdicts in family A (primary)
    sig = C["holmA48_welch"] < 0.05
    eq = C["holmA48_tost_0.01"] < 0.05

    def verdict(i):
        if not famA[i]:
            return ""
        if sig.iloc[i] and eq.iloc[i]:
            return ("model better" if C["diff"].iloc[i] > 0 else "CNN better") + ", by < 0.01 (also TOST-equivalent)"
        if sig.iloc[i]:
            return "model better" if C["diff"].iloc[i] > 0 else "CNN better"
        if eq.iloc[i]:
            return "equivalent (|Δ|<0.01)"
        return "not resolved"
    C["verdict_A48"] = [verdict(i) for i in range(len(C))]
    C.to_csv(R3 / "contrasts.csv", index=False)
    A48 = C[famA]

    def ids(df):
        return [f"{r.key}/{r.task}/{r.model}({r['diff']:+.4f})" for _, r in df.iterrows()]
    summ = {"B": B, "max_abs_check_bootstrap_point_vs_runs_long": float(max(checks)),
            "family_A48": {
                "welch_holm_survivors": ids(A48[A48.holmA48_welch < 0.05]),
                "paired_t_holm_survivors": ids(A48[A48.holmA48_paired_t < 0.05]),
                "boot_iid_holm_survivors": ids(A48[A48.holmA48_boot_iid < 0.05]),
                "boot_L1_holm_survivors": ids(A48[A48.holmA48_boot_L1 < 0.05]),
                "boot_L2_holm_survivors": ids(A48[A48.holmA48_boot_L2 < 0.05]),
                "tost_0.01_holm_equivalent": ids(A48[A48["holmA48_tost_0.01"] < 0.05]),
                "tost_0.005_holm_equivalent": ids(A48[A48["holmA48_tost_0.005"] < 0.05]),
                "tost_0.02_holm_equivalent": ids(A48[A48["holmA48_tost_0.02"] < 0.05]),
                "verdict_counts": A48.verdict_A48.value_counts().to_dict()},
            "family_B112_welch_holm_survivors": ids(C[C.holmB112_welch < 0.05]),
            "auc24_welch_holm_survivors": [f"{r.key}/{r.model}({r.auc_diff:+.4f})" for _, r in
                                           C[C.holmAUC24_welch < 0.05].iterrows()]}
    for k in ("welch_holm_survivors", "paired_t_holm_survivors", "boot_iid_holm_survivors", "boot_L1_holm_survivors",
              "boot_L2_holm_survivors", "tost_0.01_holm_equivalent"):
        summ["family_A48"][k.replace("survivors", "n").replace("equivalent", "n")] = len(summ["family_A48"][k])
    (R3 / "contrasts_summary.json").write_text(json.dumps(summ, indent=1), encoding="utf-8")
    log(f"contrasts done: Welch-Holm A48 {len(summ['family_A48']['welch_holm_survivors'])}, paired "
        f"{len(summ['family_A48']['paired_t_holm_survivors'])}, TOST0.01 "
        f"{len(summ['family_A48']['tost_0.01_holm_equivalent'])}")
    print(json.dumps(summ, indent=1))


if __name__ == "__main__":
    main()
