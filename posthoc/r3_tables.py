"""POST HOC (paper 4, round 3). Compact supplement tables from the round-3 outputs (no new computation).

Inputs: out/r2/runs_long.csv, out/r3/rf_ties_runs.csv, out/r3/contrasts.csv, out/r3/events_units.csv,
out/r3/events_calibration_unit.csv, out/r3/perclass_clustered.csv, out/r3/leakage_adjacency.csv,
out/r3/leakage_nn1.csv, out/nn_probe.json, out/edge_memorisation.csv.
Outputs (out/r3/): S_detection.tex, S_contrasts.tex, S_events.tex, S_perclass_cic.tex, S_perclass_xiiotid.tex,
S_leakage.tex, S_rfties.tex, and S_detection.csv / S_leakage.csv (the numbers in the .tex files).

  python r3_tables.py
"""
import numpy as np
import pandas as pd

from r3_common import KEY_SHORT, KEYS, MNAME, R2, R3, to_tex

DL = ["cnn", "lstm", "bilstm", "cnn_bilstm", "transformer"]


def per_seed():
    rl = pd.read_csv(R2 / "runs_long.csv")
    rt = pd.read_csv(R3 / "rf_ties_runs.csv").set_index(["key", "seed"])
    m = (rl.model == "rf") & (rl.task == "binary")
    rl.loc[m, "test_macro_f1"] = [rt.loc[(k, s), "test_macro_f1_randomised"] for k, s in
                                  zip(rl.loc[m, "key"], rl.loc[m, "seed"])]
    rl.loc[m, "fpr_tau"] = [rt.loc[(k, s), "test_fpr_randomised"] for k, s in zip(rl.loc[m, "key"], rl.loc[m, "seed"])]
    return rl


def detection(rl, nn):
    rows = []
    g = rl.groupby(["key", "task", "model"])
    mean = g.test_macro_f1.mean()
    sd = g.test_macro_f1.std(ddof=1)
    auc = g.roc_auc.mean()
    for key in KEYS:
        r = {"split": KEY_SHORT[key]}
        for task, t in (("binary", "bin"), ("multiclass", "multi")):
            for m in ("cnn", "xgb", "rf", "mlp"):
                r[f"{MNAME[m]} {t}"] = f"{mean[(key, task, m)]:.3f}"
            others = {m: mean[(key, task, m)] for m in DL[1:]}
            b = max(others, key=others.get)
            r[f"best other DL {t}"] = f"{others[b]:.3f} ({MNAME[b]})"
            q = nn[(nn.key == key) & nn.exclusion.str.startswith("none")].iloc[0]
            r[f"1-NN {t}"] = f"{q[f'nn1_{task}_macro_f1']:.3f}"
        r["CNN sd bin/multi"] = f"{sd[(key, 'binary', 'cnn')]:.3f}/{sd[(key, 'multiclass', 'cnn')]:.3f}"
        r["ROC-AUC CNN/XGB/RF"] = (f"{auc[(key, 'binary', 'cnn')]:.3f}/{auc[(key, 'binary', 'xgb')]:.3f}/"
                                   f"{auc[(key, 'binary', 'rf')]:.3f}")
        rows.append(r)
    T = pd.DataFrame(rows)
    T.to_csv(R3 / "S_detection.csv", index=False)
    cols = ["split", "CNN bin", "XGBoost bin", "RF bin", "MLP bin", "1-NN bin", "ROC-AUC CNN/XGB/RF", "CNN multi",
            "XGBoost multi", "RF multi", "MLP multi", "1-NN multi", "best other DL multi"]
    to_tex(T[cols].rename(columns={"XGBoost bin": "XGB bin", "XGBoost multi": "XGB multi"}), R3 / "S_detection.tex",
           "POST HOC detection workload results on every split (test macro-F1, mean over 5 seeds; binary at the "
           "validation-calibrated $\\tau$, RF with the tie-aware randomised threshold). 1-NN: nearest training row in "
           "model-input space. Random splits (X-IIoTID random, CIC random, Edge) contain temporally adjacent near-copies "
           "(Table~\\ref{tab:s-leakage}). Sources: posthoc/out/r2/runs\\_long.csv, posthoc/out/r3/rf\\_ties\\_runs.csv, "
           "posthoc/out/r3/leakage\\_nn1.csv.", "tab:s-detection", colfmt="l" + "r" * (len(cols) - 1), fit=True)
    return T


def contrasts():
    C = pd.read_csv(R3 / "contrasts.csv")
    A = C[C.model.isin(["xgb", "rf", "mlp"])]
    sym = {"model better": "+", "CNN better": "−"}
    rows = []
    for key in KEYS:
        for task in ("binary", "multiclass"):
            r = {"split": KEY_SHORT[key], "task": "bin" if task == "binary" else "multi"}
            for m in ("xgb", "rf", "mlp"):
                q = A[(A.key == key) & (A.task == task) & (A.model == m)].iloc[0]
                v = q.verdict_A48
                s = "≈" if v.startswith("equivalent") else (sym.get(v.split(",")[0], "") + ("≈" if "TOST" in v else ""))
                r[f"{MNAME[m]} − CNN"] = f"{q['diff']:+.3f} [{q.welch_lo:+.3f}, {q.welch_hi:+.3f}] {s}".rstrip()
            rows.append(r)
    T = pd.DataFrame(rows)
    to_tex(T, R3 / "S_contrasts.tex",
           "POST HOC contrasts with the selected CNN (test macro-F1; difference of 5-seed means with Welch 95\\% "
           "interval). Primary test: Welch t on per-seed values (seeds of different model families are independent, so "
           "not paired), Holm over the 48 contrasts shown. +/$-$: tabular model / CNN better (Holm $p<0.05$); "
           "$\\approx$: equivalent within $\\pm0.01$ (TOST, Holm $p<0.05$); no mark: not resolved, neither a difference "
           "nor equivalence is shown; +$\\approx$: better, but by less than 0.01 (both tests hold). RF binary uses the tie-aware threshold. Source: posthoc/out/r3/contrasts.csv.",
           "tab:s-contrasts", colfmt="llrrr")
    return T


def events():
    E = pd.read_csv(R3 / "events_units.csv")
    rows = []
    for ds, name in (("cic2025", "CIC IIoT 2025"), ("xiiotid", "X-IIoTID")):
        for _, q in E[(E.dataset == ds) & E.threshold.str.startswith("registered")].iterrows():
            rows.append({"dataset": name, "unit": q.unit,
                         "FPR [95% cluster CI]": f"{q.fpr:.4f} [{q.fpr_lo:.4f}, {q.fpr_hi:.4f}]",
                         "TPR [95% cluster CI]": (f"{q.tpr:.3f} [{q.tpr_lo:.3f}, {q.tpr_hi:.3f}]"
                                                  if np.isfinite(q.tpr) else ""),
                         "alarms / site-hour": f"{q.alarms_per_site_hour:,.0f} [{q.alarms_per_site_hour_lo:,.0f}, "
                                               f"{q.alarms_per_site_hour_hi:,.0f}]",
                         "clusters (benign / attack)": f"{int(q.fpr_n_clusters)} / {int(q.tpr_n_clusters)}"})
    T = pd.DataFrame(rows)
    to_tex(T, R3 / "S_events.tex",
           "POST HOC operating point of the attested binary releases at the registered $\\tau$ in every evaluation "
           "unit, FPR and TPR together. Ambiguous = raw rows of removed label-conflict vectors (CIC: mostly empty "
           "windows), weighted $w$. Intervals: cluster bootstrap ($B=2{,}000$; CIC: benign device, attack device "
           "$\\times$ run; X-IIoTID: host pair $\\times$ sub-attack $\\times$ hour). Alarms per site-hour = FPR "
           "$\\times$ benign rate (CIC 136,800 windows of 38 devices; X-IIoTID 1,686 flows per active hour). "
           "Source: posthoc/out/r3/events\\_units.csv.", "tab:s-events", colfmt="llrrrr")
    return T


def perclass():
    P = pd.read_csv(R3 / "perclass_clustered.csv")
    out = {}
    for ds, label, name in (("cic2025", "tab:s-perclass-cic", "CIC IIoT 2025"),
                            ("xiiotid", "tab:s-perclass-xiiotid", "X-IIoTID")):
        rows = []
        for task in ("binary", "multiclass"):
            g = P[(P.release == f"{ds}/{task}") & P.kind.isin(["fpr", "detection", "recall"])]
            cmpn = g.comparator.iloc[0]
            if rows:
                rows.append({"item": "\\midrule"})
            for _, q in g.iterrows():
                flag = "‡" if q.n_clusters_L1 < 5 else ""
                rows.append({
                    "item": f"{'bin.' if task == 'binary' else 'multi.'} {q['item']}{flag}", "n": f"{int(q.n_release):,}",
                    "clusters L1/L2": f"{int(q.n_clusters_L1)}/{int(q.n_clusters_L2)}",
                    "release [Wilson]": f"{q.release_value:.3f} [{q.release_wilson_lo:.3f}, {q.release_wilson_hi:.3f}]",
                    "release [cluster L1]": f"[{q.release_L1_lo:.3f}, {q.release_L1_hi:.3f}]",
                    f"comparator": f"{q.comparator_value:.3f} [{q.comparator_L1_lo:.3f}, {q.comparator_L1_hi:.3f}]",
                    "Δ [cluster L1 CI]": f"{q['diff']:+.3f} [{q.diff_L1_lo:+.3f}, {q.diff_L1_hi:+.3f}]",
                    "McNemar p exact / clustered (Holm)": f"{q.holm_p_mcnemar_exact:.2g} / "
                                                          f"{q.holm_p_mcnemar_clustered_L1:.2g}"})
        T = pd.DataFrame(rows).fillna("")
        cb = P[P.release == f"{ds}/binary"].comparator.iloc[0]
        cm = P[P.release == f"{ds}/multiclass"].comparator.iloc[0]
        to_tex(T, R3 / f"S_perclass_{ds}.tex",
               f"POST HOC per-class results of the attested {name} releases (binary: FPR and detection at $\\tau$; "
               f"multiclass: recall) against the tabular comparator chosen on validation (binary {cb}, multiclass "
               f"{cm}), on the same test rows. Wilson intervals treat rows as independent; cluster intervals resample "
               "L1 clusters (CIC: device $\\times$ capture run; X-IIoTID: sub-attack $\\times$ host pair $\\times$ "
               "hour) within the class ($B=2{,}000$; L2 = L1 $\\times$ 60-s block in the CSV). Comparator and $\\Delta$ "
               "intervals are L1 cluster intervals. McNemar: exact (rows independent) and Durkalski clustered (L1), "
               "Holm over the items of each release. ‡ fewer than 5 clusters: interval not reliable. Source: "
               "posthoc/out/r3/perclass\\_clustered.csv.", label, colfmt="lrrrrrrr", fit=True)
        out[ds] = T
    return out


def leakage(rl):
    Aj = pd.read_csv(R3 / "leakage_adjacency.csv")
    N = pd.read_csv(R3 / "leakage_nn1.csv")
    mem = pd.read_csv(R3.parent / "edge_memorisation.csv") if (R3.parent / "edge_memorisation.csv").exists() else None
    mean = rl.groupby(["key", "task", "model"]).test_macro_f1.mean()
    rows = []
    for key in KEYS:
        a = Aj[(Aj.key == key) & (Aj.group == "a")]
        b = Aj[(Aj.key == key) & (Aj.group == "b")]
        n0 = N[(N.key == key) & N.exclusion.str.startswith("none")].iloc[0]
        n5 = N[(N.key == key) & N.exclusion.str.contains("5 s") & ~N.exclusion.str.contains("60")]
        n60 = N[(N.key == key) & N.exclusion.str.contains("60 s") & N.exclusion.str.startswith("same")]
        rows.append({
            "split": KEY_SHORT[key], "random": "yes" if key in ("xiiotid_random", "cic2025", "edge8", "edge8_noseq")
            else "no",
            "≤1 s (a)": f"{a.share_le_1s.iloc[0]:.3f}" if len(a) else "n/a",
            "≤5 s (a)": f"{a.share_le_5s.iloc[0]:.3f}" if len(a) else "n/a",
            "≤1 s / ≤5 s (b)": f"{b.share_le_1s.iloc[0]:.3f} / {b.share_le_5s.iloc[0]:.3f}" if len(b) else "n/a",
            "1-NN bin": f"{n0.nn1_binary_macro_f1:.3f}", "CNN bin": f"{mean[(key, 'binary', 'cnn')]:.3f}",
            "1-NN multi": f"{n0.nn1_multiclass_macro_f1:.3f}", "CNN multi": f"{mean[(key, 'multiclass', 'cnn')]:.3f}",
            "XGB multi": f"{mean[(key, 'multiclass', 'xgb')]:.3f}",
            "1-NN multi excl. ±5 s / ±60 s": (f"{n5.nn1_multiclass_macro_f1.iloc[0]:.3f} / "
                                             f"{n60.nn1_multiclass_macro_f1.iloc[0]:.3f}") if len(n5) else "—"})
    T = pd.DataFrame(rows)
    T.to_csv(R3 / "S_leakage.csv", index=False)
    to_tex(T, R3 / "S_leakage.tex",
           "POST HOC near-copy leakage. Share of test rows with a training row of the same group within 1 s / 5 s: "
           "(a) CIC same device and capture run, X-IIoTID same host pair and sub-attack; (b) label-free: same device "
           "(CIC) or host pair (X-IIoTID). Edge-IIoTset timestamps lack month and day (n/a); there 99.6\\% of test rows "
           "equal a training row apart from tcp.seq/ack. 1-NN: nearest training row in model-input space (round-1 "
           "probe); `excl.': the training rows of group (b) within $\\pm$5 s / $\\pm$60 s of the test row removed "
           "(computed where that neighbourhood is non-empty for $\\geq$1\\% of test rows). CNN/XGB: 5-seed means. "
           "Sources: posthoc/out/r3/leakage\\_adjacency.csv, leakage\\_nn1.csv, posthoc/out/nn\\_probe.json.",
           "tab:s-leakage", colfmt="llrrrrrrrrr")
    return T


def rfties():
    S = pd.read_csv(R3 / "rf_ties_summary.csv")
    rows = []
    for _, q in S.iterrows():
        rows.append({"split": KEY_SHORT[q.key],
                     "tied at τ val/test": f"{q.val_normal_tied_at_tau:.3f}/{q.test_normal_tied_at_tau:.3f}",
                     "argmax FPR val/test": f"{q.val_fpr_argmax:.3f}/{q.test_fpr_argmax:.3f}",
                     "test FPR strict/rand./incl.": f"{q.test_fpr_strict:.4f}/{q.test_fpr_randomised:.4f}/"
                                                    f"{q.test_fpr_inclusive:.4f}",
                     "RF macro-F1 strict/rand.": f"{q.test_macro_f1_strict:.4f}/{q.test_macro_f1_randomised:.4f}",
                     "CNN macro-F1": f"{q.cnn_test_macro_f1:.4f}",
                     "ROC-AUC RF/CNN": f"{q.roc_auc:.3f}/{q.cnn_roc_auc:.3f}"})
    T = pd.DataFrame(rows)
    to_tex(T, R3 / "S_rfties.tex",
           "POST HOC random-forest threshold rules (5-seed means). Strict: registered rule $s>\\tau$; randomised: "
           "rows tied at $\\tau$ alarm with the probability that makes the validation FPR exactly 1\\%; inclusive: "
           "$s\\geq\\tau$. Large tie shares occur only on Edge (zero attack votes); on the chronological CIC splits the "
           "RF's high FPR comes from benign scores that shift between validation and test (argmax FPR), not from ties. "
           "Source: posthoc/out/r3/rf\\_ties\\_summary.csv.", "tab:s-rfties", colfmt="lrrrrrr")
    return T


def main():
    rl = per_seed()
    nn = pd.read_csv(R3 / "leakage_nn1.csv")
    for name, f in (("detection", lambda: detection(rl, nn)), ("contrasts", contrasts), ("events", events),
                    ("perclass", perclass), ("leakage", lambda: leakage(rl)), ("rfties", rfties)):
        T = f()
        print("==", name)
        if isinstance(T, dict):
            for k, v in T.items():
                print(k)
                print(v.to_string())
        else:
            print(T.to_string())


if __name__ == "__main__":
    main()
