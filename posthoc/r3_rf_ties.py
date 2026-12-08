"""POST HOC (paper 4, round 3; TRIAGE E2, R1 M5(c)). Random-forest threshold with a tie-aware rule.

RF binary scores are s = log(p1 + 1e-6) - log(p0 + 1e-6) with p = vote fractions of 200 trees, so a run has at most
~201 distinct score values and the frozen rule (train/p4metrics.threshold_at_fpr: tau = k-th smallest validation
Normal score, alarm iff s > tau) can land on a tied block. For every RF binary run (8 splits x 5 seeds; stored
validation and test scores, runs_tab/, nothing refitted) this script reports three rules at the SAME tau:

  strict      s > tau                    (registered rule; reproduces out/r2/runs_long.csv)
  inclusive   s >= tau                   (the other extreme of tie handling)
  randomised  s > tau, and s == tau alarms with probability q, q chosen on VALIDATION so that the validation FPR
              equals the 1 % target exactly (Neyman-Pearson randomised test); test metrics from expected counts

plus the diagnostics that separate a tie effect from a shift effect: share of validation / test Normal rows tied at
tau, validation and test argmax FPR (p1 > p0), test ROC-AUC. Nothing is tuned on test data (q uses validation only).

  python r3_rf_ties.py -> out/r3/rf_ties_runs.csv, out/r3/rf_ties_summary.csv
"""
import json

import numpy as np
import pandas as pd

from r3_common import ALPHA_FPR, KEYS, R2, R3, log, p4data
import aggregate_ph as A


def bin_mf1(tp, fp, fn, tn):
    f1p = 2 * tp / max(2 * tp + fp + fn, 1e-12)
    f1n = 2 * tn / max(2 * tn + fn + fp, 1e-12)
    return (f1p + f1n) / 2


def main():
    rl = pd.read_csv(R2 / "runs_long.csv")
    rows = []
    for key in KEYS:
        D = p4data.load(key, parts=("val", "test"))
        ni = D["normal_index"]
        yv, yt = (D["y_val"] != ni), (D["y_test"] != ni)
        cfg = A.TAB_CH["rf"][A.par(key)]["binary"]["cfg"]
        for s in range(5):
            d = A.HERE / "runs_tab" / key / "binary" / "rf" / f"cfg{cfg}" / f"seed{s}"
            sv = np.load(d / "val_scores.npz")["score"]
            st = np.load(d / "test_scores.npz")["score"]
            tau = np.float32(json.loads((d / "run.json").read_text())["threshold"]["tau"])
            v0 = sv[~yv]
            gt, eq = int((v0 > tau).sum()), int((v0 == tau).sum())
            q = float(np.clip((ALPHA_FPR * len(v0) - gt) / eq, 0, 1)) if eq else 0.0
            r = {"key": key, "seed": s, "tau": float(tau), "val_normal_n": len(v0),
                 "val_normal_tied_at_tau": eq / len(v0), "test_normal_tied_at_tau": float((st[~yt] == tau).mean()),
                 "q_randomised": q, "val_fpr_argmax": float((v0 > 0).mean()),
                 "test_fpr_argmax": float((st[~yt] > 0).mean())}
            for name, a in (("strict", (st > tau).astype(float)), ("inclusive", (st >= tau).astype(float)),
                            ("randomised", np.where(st > tau, 1.0, np.where(st == tau, q, 0.0)))):
                tp, fn = a[yt].sum(), (1 - a[yt]).sum()
                fp, tn = a[~yt].sum(), (1 - a[~yt]).sum()
                r[f"test_fpr_{name}"] = fp / (~yt).sum()
                r[f"test_tpr_{name}"] = tp / yt.sum()
                r[f"test_macro_f1_{name}"] = bin_mf1(tp, fp, fn, tn)
            for name, a in (("strict", (v0 > tau)), ("inclusive", (v0 >= tau))):
                r[f"val_fpr_{name}"] = float(a.mean())
            r["val_fpr_randomised"] = (gt + q * eq) / len(v0)
            ref = rl[(rl.key == key) & (rl.task == "binary") & (rl.model == "rf") & (rl.seed == s)].iloc[0]
            assert abs(ref.test_macro_f1 - r["test_macro_f1_strict"]) < 1e-9, (key, s)
            r["roc_auc"] = float(ref.roc_auc)
            rows.append(r)
        log(f"rf_ties {key} done")
    R = pd.DataFrame(rows)
    R.to_csv(R3 / "rf_ties_runs.csv", index=False)
    cnn = rl[(rl.task == "binary") & (rl.model == "cnn")].groupby("key")
    S = R.groupby("key", sort=False).mean(numeric_only=True).drop(columns=["seed"])
    S["cnn_test_macro_f1"] = cnn.test_macro_f1.mean()
    S["cnn_test_fpr_tau"] = cnn.fpr_tau.mean()
    S["cnn_test_fpr_argmax"] = cnn.fpr_argmax.mean()
    S["cnn_roc_auc"] = cnn.roc_auc.mean()
    S.to_csv(R3 / "rf_ties_summary.csv")
    pd.set_option("display.width", 250)
    print(S[["val_normal_tied_at_tau", "test_normal_tied_at_tau", "q_randomised", "val_fpr_argmax", "test_fpr_argmax",
             "test_fpr_strict", "test_fpr_randomised", "test_fpr_inclusive", "test_macro_f1_strict",
             "test_macro_f1_randomised", "test_macro_f1_inclusive", "cnn_test_macro_f1", "roc_auc",
             "cnn_roc_auc"]].round(4).to_string())


if __name__ == "__main__":
    main()
