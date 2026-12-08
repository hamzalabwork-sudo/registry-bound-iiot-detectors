"""POST HOC (paper 4, round 2; TRIAGE D1, R1 M1/M2, R4 m4, R7 M3). Per-event ("occurrence-weighted") false-alarm and
detection tables for ALL models and the attested releases on every split where they are computable, with false alarms
per site-hour, the ambiguous-row weight sensitivity (0 / 0.2 / 1) and the multiclass Normal->attack rate.

Units (weights.py, round 1): per vector (registered unit); per event, clean (raw rows of clean test vectors); ambiguous
(raw rows of removed label-conflict vectors, scored against their own raw label); per event incl. ambiguous with the
ambiguous rows weighted w (w = 0.2 is the round-1 choice = test share; 0 and 1 bracket it); stream:
  xiiotid, cic2025_time   test-period stream (round 1: raw rows in the test period of their class, incl. recurring
                          train/val vectors and ambiguous rows)
  cic2025_tblock          NEW: raw rows in the test period of their own capture run (label4), same rule per run
  cic2025_dev             NEW: unseen-device stream = every raw row whose (class, device) group is a test group of
                          the device-blocked split (incl. raw rows whose vector was kept from a train/val device and
                          the ambiguous rows of those devices)
For cic2025_tblock/dev the models' predictions on every clean vector and the conflict vectors come from
s28r2/allrows (deep models and MLP, re-loaded hash-checked runs, r2_run.py scoreall) and from deterministic refits of
the round-1 XGBoost/RF runs (step `tabrefit`; test predictions are checked to equal the round-1 stored ones).

  python r2_events.py tabrefit     # XGBoost/RF refits for tblock/dev (local, p4venv)
  python r2_events.py all          # -> out/r2/events_runs.csv, T3_events.csv/.tex, T3b_alarms.csv
"""
import json
import sys

import numpy as np
import pandas as pd

from r2_common import R2, fmt_ms, register_r2_keys, to_tex
from common import HERE, OUT, build_rawmap, key_mask, p4data
import aggregate_ph as A
from weights import evaluate, events

register_r2_keys()
TASKS = ["binary", "multiclass"]
REG = ["xiiotid", "xiiotid_random", "cic2025", "cic2025_time", "edge8", "edge8_noseq"]
PH = ["cic2025_tblock", "cic2025_dev"]
ALLROWS_DL = HERE / "s28r2" / "fetched" / "allrows"
ALLROWS_TAB = R2 / "allrows"
RATES = json.loads((OUT / "threshold.json").read_text())["rates"]
RATE = {"xiiotid": RATES["xiiotid"]["normal_per_active_hour_mean"],
        "xiiotid_median": RATES["xiiotid"]["normal_per_active_hour_median"],
        "edge8": RATES["edge8"]["normal_per_hour_single_day_assumption"],
        "cic2025": RATES["cic2025"]["normal_per_site_hour"]}
RATE_OF = {"xiiotid": "xiiotid", "xiiotid_random": "xiiotid", "edge8": "edge8", "edge8_noseq": "edge8",
           "cic2025": "cic2025", "cic2025_time": "cic2025", "cic2025_tblock": "cic2025", "cic2025_dev": "cic2025"}
ART = {"xiiotid": "xiiotid", "edge8": "edge8", "cic2025": "cic2025"}


def normal_of(key):
    return "benign" if key.startswith("cic") else "Normal"


# ---------------------------------------------------------------- tabular refits (tblock / dev)
def tabrefit():
    import tabular
    register_r2_keys()
    from p4metrics import binary_score  # noqa: F401
    z = np.load(p4data.cache_path("cic_iiot2025", "F_strict"), allow_pickle=False)
    Xall = np.vstack([z["X"], np.load(OUT / "extra_cic2025.npz")["X"]])
    log = []
    for key in PH:
        D = p4data.load(key, parts=("train", "val", "test"))
        ni = D["normal_index"]
        prep = p4data.Prep().fit(D["X_train"], D["features"], D["kinds"])
        Xtr, Xva, Xte = prep.transform(D["X_train"]), prep.transform(D["X_val"]), prep.transform(D["X_test"])
        Xa = prep.transform(Xall)
        for task in TASKS:
            if task == "binary":
                ytr, yva, K = (D["y_train"] != ni).astype(int), (D["y_val"] != ni).astype(int), 2
            else:
                ytr, yva, K = D["y_train"], D["y_val"], len(D["classes"])
            cw, cw_va = p4data.class_weights(ytr, K), p4data.class_weights(yva, K)
            for m in ("xgb", "rf"):
                k = A.TAB_CH[m]["cic2025"][task]["cfg"]
                for sd in range(5):
                    dst = ALLROWS_TAB / key / task / m / f"seed{sd}.npz"
                    if dst.exists():
                        continue
                    clf, logits, info = tabular.fit_predict(m, tabular.GRID[m][k], sd, Xtr, ytr, cw[ytr], Xva, yva,
                                                            cw_va[yva], K)
                    lt, la = logits(Xte), logits(Xa)
                    ref = np.load(HERE / "runs_tab" / key / task / m / f"cfg{k}" / f"seed{sd}" / "test_scores.npz")
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    if task == "binary":
                        st = (lt[:, 1] - lt[:, 0]).astype(np.float32)
                        same = float(np.abs(st - ref["score"]).max())
                        tau = json.loads((HERE / "runs_tab" / key / task / m / f"cfg{k}" / f"seed{sd}" /
                                          "run.json").read_text())["threshold"]["tau"]
                        np.savez_compressed(dst, score=(la[:, 1] - la[:, 0]).astype(np.float32), tau=np.float64(tau),
                                            n_cache=len(z["X"]))
                    else:
                        same = float((lt.argmax(1) != ref["pred"]).mean())
                        np.savez_compressed(dst, pred=la.argmax(1).astype(np.int8), n_cache=len(z["X"]))
                    log.append({"key": key, "task": task, "model": m, "seed": sd,
                                "test_max_abs_diff_or_mismatch_share_vs_round1": same})
                    print(log[-1], flush=True)
    old = pd.read_csv(R2 / "tabrefit_check.csv") if (R2 / "tabrefit_check.csv").exists() else pd.DataFrame()
    pd.concat([old, pd.DataFrame(log)]).to_csv(R2 / "tabrefit_check.csv", index=False)


# ---------------------------------------------------------------- registered keys (weights.evaluate)
def reg_rows():
    rows = []
    for key in REG:
        ev = events(key)
        nrm = normal_of(key)
        rl = ev["raw_label"]
        n0c = int((rl[ev["clean_test"]] == nrm).sum())
        n0a = int((rl[ev["amb"]] == nrm).sum())
        for task in TASKS:
            runs = []
            for m in A.ALL:
                for sd in range(5):
                    r = A.run(key, task, m, sd)
                    if r is not None and r["extra"] is not None and len(r["extra"]):
                        runs.append((m, sd, r["raw"], r["extra"], r["tau"]))
            if key in ART:
                z = np.load(OUT / f"art_scores_{key}_{task}.npz")
                if task == "binary":
                    runs.append(("release", -1, z["test"], z["extra"], float(z["tau"])))
                else:
                    runs.append(("release", -1, z["test"].astype(int), z["extra"].astype(int), None))
            for m, sd, pt, px, tau in runs:
                e = evaluate(key, task, pt, px, tau, normal=nrm, by_class=False)
                rows.append(flatten(key, task, m, sd, e, n0c, n0a))
        print("events", key, flush=True)
    return rows


def flatten(key, task, m, sd, e, n0c, n0a):
    row = {"key": key, "task": task, "model": m, "seed": sd}
    for g in ("per_vector", "per_event_clean", "ambiguous", "per_event_all", "period", "stream"):
        if g not in e:
            continue
        if task == "binary":
            row[f"{g}_fpr"], row[f"{g}_tpr"] = e[g]["fpr"], e[g]["tpr"]
            if g in ("period", "stream"):
                row[f"{g}_n_normal"] = e[g].get("n_normal_events")
        else:
            row[f"{g}_macro_f1"] = e[g].get("macro_f1")
            if "fpr_normal_to_any_attack" in e[g]:
                row[f"{g}_n2a"] = e[g]["fpr_normal_to_any_attack"]
    # ambiguous-weight sensitivity (w = 0, 0.2, 1)
    for w in (0.0, 0.2, 1.0):
        if task == "binary":
            fc, fa = e["per_event_clean"]["fpr"], e["ambiguous"]["fpr"]
            tc, ta = e["per_event_clean"]["tpr"], e["ambiguous"]["tpr"]
            n1c, n1a = e["per_event_clean"]["n_attack_events"], e["ambiguous"]["n_attack_events"]
            if fa is None:
                fa, n0a_ = 0.0, 0
            else:
                n0a_ = n0a
            row[f"w{w}_fpr"] = (fc * n0c + w * fa * n0a_) / (n0c + w * n0a_)
            row[f"w{w}_tpr"] = (tc * n1c + w * (ta or 0) * n1a) / (n1c + w * n1a)
        else:
            c, a = e["per_event_clean"].get("fpr_normal_to_any_attack"), e["ambiguous"].get("fpr_normal_to_any_attack")
            if c is not None:
                a = a or 0.0
                row[f"w{w}_n2a"] = (c * n0c + w * a * n0a) / (n0c + w * n0a)
    return row


# ---------------------------------------------------------------- post hoc CIC splits (tblock, dev)
def cic_raw_context():
    import datasets as dsmod
    rm = build_rawmap("cic_iiot2025", "F_strict")
    D = dsmod.load("cic_iiot2025")
    dev_raw = D["X"]["device_name"].to_numpy()[rm["raw_row"]]
    z = np.load(p4data.cache_path("cic_iiot2025", "F_strict"), allow_pickle=False)
    dev_clean = D["X"]["device_name"].to_numpy()[z["raw_row"]]
    fine_clean = D["labels"]["label4"].to_numpy(object)[z["raw_row"]].astype(str)
    return rm, dev_raw, dev_clean, fine_clean


def ph_streams():
    """Raw-row masks of the tblock run-test-period stream and the dev unseen-device stream."""
    rm, dev_raw, dev_clean, fine_clean = cic_raw_context()
    zph = np.load(HERE / "s28" / "cache" / "cic_iiot2025__F_strict__ph.npz", allow_pickle=False)
    lab = zph["label"]
    kind, vid = rm["kind"], rm["vid"]
    t = np.nan_to_num(rm["raw_time"], nan=np.inf)
    rr = rm["raw_row"]
    # first occurrence (time, raw row) of every clean vector
    first_t = np.full(len(lab), np.inf)
    first_r = np.full(len(lab), np.iinfo(np.int64).max)
    m = kind == 0
    order = np.lexsort((rr[m], t[m]))
    vs = vid[m][order]
    _, fi = np.unique(vs, return_index=True)
    first_t[vs[fi]], first_r[vs[fi]] = t[m][order][fi], rr[m][order][fi]
    out = {}
    # tblock: per label4 run, cut = earliest first occurrence among the run's TEST vectors
    s = zph["split_tblock"]
    fine_raw = rm["raw_fine"]
    in_p = np.zeros(len(rr), bool)
    cuts = {}
    for f in np.unique(fine_clean):
        tv = np.flatnonzero((fine_clean == f) & (s == 2))
        if len(tv) == 0:
            continue
        j = tv[np.lexsort((first_r[tv], first_t[tv]))[0]]
        cuts[f] = (first_t[j], first_r[j])
        rowf = fine_raw == f
        in_p |= rowf & ((t > first_t[j]) | ((t == first_t[j]) & (rr >= first_r[j])))
    out["cic2025_tblock"] = in_p
    # dev: (class, device) group of the raw row is a test group
    s = zph["split_dev"]
    grp = pd.DataFrame({"c": lab, "d": dev_clean, "s": s}).groupby(["c", "d"])["s"].agg(lambda q: q.mode().iloc[0])
    gmap = {k: v for k, v in grp.items()}
    pure = pd.DataFrame({"c": lab, "d": dev_clean, "s": s}).groupby(["c", "d"])["s"].nunique()
    gs = np.array([gmap.get((c, d), -1) for c, d in zip(rm["raw_label"], dev_raw)])
    out["cic2025_dev"] = gs == 2
    info = {"tblock_runs_with_cut": len(cuts), "tblock_stream_rows": int(in_p.sum()),
            "dev_groups": int(len(gmap)), "dev_groups_with_mixed_split (web: chronological)": int((pure > 1).sum()),
            "dev_raw_rows_without_group": int((gs == -1).sum()), "dev_stream_rows": int((gs == 2).sum())}
    return out, rm, info


def ph_rows():
    streams, rm, info = ph_streams()
    (R2 / "events_ph_streams.json").write_text(json.dumps(info, indent=1))
    kind, vid, rl = rm["kind"], rm["vid"], rm["raw_label"]
    rows = []
    for key in PH:
        keep, s, lab = key_mask(key)
        classes = sorted(set(lab.tolist()))
        te = np.flatnonzero(s == 2)
        n_cache = len(lab)
        pos = np.where(kind == 0, vid, n_cache + vid)               # index into allrows arrays
        clean_test = (kind == 0) & (s[np.where(kind == 0, vid, 0)] == 2)
        amb = kind == 1
        stream = streams[key]
        nrm = "benign"
        for task in TASKS:
            for m in A.ALL:
                for sd in range(5):
                    p = (ALLROWS_TAB if m in ("xgb", "rf") else ALLROWS_DL) / key / task / m / f"seed{sd}.npz"
                    if not p.exists():
                        continue
                    z = np.load(p)
                    r = A.run(key, task, m, sd)
                    if task == "binary":
                        tau = float(z["tau"])
                        al = z["score"] > np.float32(tau)
                        # consistency: per-vector alarms equal the stored test predictions
                        assert (al[te] == r["pred"].astype(bool)).mean() > 0.999, (key, task, m, sd)
                    else:
                        pr = z["pred"].astype(int)
                        assert (pr[te] == r["pred"]).mean() > 0.999, (key, task, m, sd)
                    e = {}
                    groups = {"per_vector": None, "per_event_clean": clean_test, "ambiguous": amb, "stream": stream}
                    for g, msk in groups.items():
                        if g == "per_vector":
                            yl = lab[te]
                            a = (al[te] if task == "binary" else pr[te])
                        else:
                            yl = rl[msk]
                            a = (al[pos[msk]] if task == "binary" else pr[pos[msk]])
                        if task == "binary":
                            yb = yl != nrm
                            e[g] = {"fpr": float(a[~yb].mean()) if (~yb).any() else None,
                                    "tpr": float(a[yb].mean()) if yb.any() else None,
                                    "n_normal_events": int((~yb).sum()), "n_attack_events": int(yb.sum())}
                        else:
                            from sklearn.metrics import f1_score
                            yi = np.array([classes.index(c) for c in yl])
                            e[g] = {"macro_f1": float(f1_score(yi, a, labels=sorted(set(yi.tolist())),
                                                               average="macro", zero_division=0)),
                                    "fpr_normal_to_any_attack": float((a[yl == nrm] != classes.index(nrm)).mean())
                                    if (yl == nrm).any() else None}
                    n0c = int((rl[clean_test] == nrm).sum())
                    n0a = int((rl[amb] == nrm).sum())
                    if task == "binary":
                        e["per_event_all"] = {
                            "fpr": (e["per_event_clean"]["fpr"] * n0c + 0.2 * e["ambiguous"]["fpr"] * n0a) /
                                   (n0c + 0.2 * n0a),
                            "tpr": (e["per_event_clean"]["tpr"] * e["per_event_clean"]["n_attack_events"] +
                                    0.2 * e["ambiguous"]["tpr"] * e["ambiguous"]["n_attack_events"]) /
                                   (e["per_event_clean"]["n_attack_events"] + 0.2 * e["ambiguous"]["n_attack_events"])}
                    rows.append(flatten(key, task, m, sd, e, n0c, n0a))
        print("events", key, flush=True)
    return rows


# ---------------------------------------------------------------- tables
LAB = {"xiiotid": "X-IIoTID chrono", "xiiotid_random": "X-IIoTID random", "cic2025": "CIC random",
       "cic2025_time": "CIC per-class chrono", "cic2025_tblock": "CIC time-blocked (ph)",
       "cic2025_dev": "CIC device-blocked (ph)", "edge8": "Edge 8-class", "edge8_noseq": "Edge no-seq"}
MN = {"release": "attested release", "cnn": "CNN", "lstm": "LSTM", "bilstm": "BiLSTM", "cnn_bilstm": "CNN-BiLSTM",
      "transformer": "Transformer", "xgb": "XGBoost", "rf": "RF", "mlp": "MLP"}


def tables(df):
    out, al = [], []
    for key in REG + PH:
        rate = RATE[RATE_OF[key]]
        for task in TASKS:
            for m in ["release"] + A.ALL:
                g = df[(df.key == key) & (df.task == task) & (df.model == m)]
                if g.empty:
                    continue
                r = {"split": LAB[key], "task": task, "model": MN[m], "n": len(g)}
                if task == "binary":
                    for col, nm in (("per_vector", "per vector"), ("per_event_clean", "per event clean"),
                                    ("per_event_all", "per event incl. ambig. (w=0.2)"),
                                    ("ambiguous", "ambiguous rows only"), ("period", "test-period stream"),
                                    ("stream", "stream (run test period / unseen devices)")):
                        if f"{col}_fpr" in g and g[f"{col}_fpr"].notna().any():
                            r[f"{nm} FPR"] = fmt_ms(g[f"{col}_fpr"].dropna().tolist())
                            r[f"{nm} TPR"] = fmt_ms(g[f"{col}_tpr"].dropna().tolist())
                    r["FPR w=0 / 0.2 / 1"] = " / ".join(fmt_ms(g[f"w{w}_fpr"].tolist()).split(" ±")[0]
                                                        for w in (0.0, 0.2, 1.0))
                    a = {"split": LAB[key], "model": MN[m], "benign events per hour": round(rate)}
                    for col, nm in (("per_vector", "per vector"), ("per_event_clean", "per event clean"),
                                    ("per_event_all", "per event incl. ambig."), ("period", "test-period stream"),
                                    ("stream", "stream")):
                        if f"{col}_fpr" in g and g[f"{col}_fpr"].notna().any():
                            a[f"alarms/h {nm}"] = round(float(g[f"{col}_fpr"].mean()) * rate, 1)
                    if RATE_OF[key] == "xiiotid":
                        for col in ("per_event_all", "period"):
                            if f"{col}_fpr" in g and g[f"{col}_fpr"].notna().any():
                                a[f"alarms/h {col} at median rate 913/h"] = round(float(g[f"{col}_fpr"].mean()) *
                                                                                    RATE["xiiotid_median"], 1)
                    a["task"] = "binary"
                    al.append(a)
                else:
                    for col, nm in (("per_vector", "per vector"), ("per_event_clean", "per event clean"),
                                    ("per_event_all", "per event incl. ambig."), ("ambiguous", "ambiguous"),
                                    ("period", "test-period stream"), ("stream", "stream")):
                        if f"{col}_macro_f1" in g and g[f"{col}_macro_f1"].notna().any():
                            r[f"{nm} macro-F1"] = fmt_ms(g[f"{col}_macro_f1"].dropna().tolist())
                        if f"{col}_n2a" in g and g[f"{col}_n2a"].notna().any():
                            r[f"{nm} Normal→attack"] = fmt_ms(g[f"{col}_n2a"].dropna().tolist())
                    if "w0.2_n2a" in g and g["w0.2_n2a"].notna().any():
                        r["Normal→attack w=0 / 0.2 / 1"] = " / ".join(fmt_ms(g[f"w{w}_n2a"].tolist()).split(" ±")[0]
                                                                      for w in (0.0, 0.2, 1.0))
                        a = {"split": LAB[key], "model": MN[m], "benign events per hour": round(rate), "task":
                             "multiclass"}
                        for col in ("per_event_clean", "period", "stream"):
                            if f"{col}_n2a" in g and g[f"{col}_n2a"].notna().any():
                                a[f"alarms/h {col} (Normal→attack)"] = round(float(g[f"{col}_n2a"].mean()) * rate, 1)
                        a["alarms/h incl. ambig. w=0.2 (Normal→attack)"] = round(float(g["w0.2_n2a"].mean()) * rate, 1)
                        al.append(a)
                out.append(r)
    T = pd.DataFrame(out)
    T.to_csv(R2 / "T3_events.csv", index=False)
    AL = pd.DataFrame(al)
    AL.to_csv(R2 / "T3b_alarms.csv", index=False)
    Tb = T[T.task == "binary"]
    cols = ["split", "model", "per vector FPR", "per event clean FPR", "per event incl. ambig. (w=0.2) FPR",
            "test-period stream FPR", "stream (run test period / unseen devices) FPR", "FPR w=0 / 0.2 / 1"]
    cols = [c for c in cols if c in Tb]
    to_tex(Tb[cols].fillna(""), R2 / "T3_events_binary.tex",
           "POST HOC: binary false-positive rate per unit, all models (mean $\\pm$ sd over 5 seeds) and the attested "
           "releases, at the calibrated $\\tau$. Source: posthoc/out/r2/T3\\_events.csv (events\\_runs.csv).",
           "tab:ph-events")
    Ab = AL[AL.task == "binary"].drop(columns=["task"]).dropna(axis=1, how="all")
    to_tex(Ab.fillna(""), R2 / "T3b_alarms_binary.tex",
           "POST HOC: binary false alarms per site-hour = FPR $\\times$ benign events per hour (X-IIoTID: mean over "
           "active hours, 1,686 flows/h; CIC: 38 devices $\\times$ 3,600 windows; Edge: one capture day assumed). "
           "Source: posthoc/out/r2/T3b\\_alarms.csv.", "tab:ph-alarms")
    print(T.head(30).to_string())


def main():
    step = sys.argv[1]
    if step == "tabrefit":
        tabrefit()
        return
    rows = reg_rows() + ph_rows()
    df = pd.DataFrame(rows)
    df.to_csv(R2 / "events_runs.csv", index=False)
    tables(df)


if __name__ == "__main__":
    main()
