"""POST HOC (paper 4, round 2; TRIAGE D3, R1 M3, R7 M5). Items that PROTOCOL_P4.md requires the paper to state or
report, computed from the frozen caches, the audit outputs and the existing runs (read-only):

  1. RDOS / Tampering one-vs-rest isolations (audit value + split-matched lookup on the registered splits + model F1)
  2. cross-dataset statement (feature-name intersections of the three kept variants; train/results_s28/cross_dataset.json)
  3. X-IIoTID Date vs Timestamp disagreement (> 1 day) on the registered splits, and how many clean rows would change part
     if the per-class chronological split were ordered by Date instead of Timestamp
  4. crypto-ransomware: timestamp availability, file order, split counts, per-model per-class results with Wilson CIs
  5. edge8_noseq: registered sensitivity run, class counts per split and per-class results

  python r2_protocol.py      -> out/r2/protocol_items.json, P*_*.csv
"""
import json

import numpy as np
import pandas as pd

from r2_common import R2, register_r2_keys, wilson
from common import DATA, OUT, RES, build_rawmap, p4data
import aggregate_ph as A

register_r2_keys()
import audit  # noqa: E402
import datasets as dsmod  # noqa: E402


def isolations():
    pc = pd.read_csv(DATA / "out" / "x_iiotid_B_noHostStats_perclass_shortcut.csv").set_index("class")
    z = np.load(p4data.cache_path("x_iiotid", "B_noHostStats"), allow_pickle=False)
    feats = z["features"].tolist()
    lab = z["label"]
    res = {}
    perclass = pd.read_csv(OUT / "baselines_perclass.csv")
    for cls, feat in (("RDOS", "Scr_bytes"), ("Tampering", "Service")):
        r = {"audit_feature": pc.loc[cls, "best_feature"], "audit_ovr_lookup_BA_50_50": float(pc.loc[cls, "ovr_lookup_BA"]),
             "audit_tree8_recall": float(pc.loc[cls, "tree8_multi_recall"])}
        x = z["X"][:, feats.index(feat)]
        codes = audit.exact_codes(x)
        y = (lab == cls).astype(int)
        for split in ("time_per_class", "random"):
            s = z[f"split_{split}"]
            tr, te = np.flatnonzero(s == 0), np.flatnonzero(s == 2)
            ba, cov, _ = audit.lookup(codes, y, tr, te, 2)
            # recall / precision of the one-vs-rest lookup on test
            C = np.bincount(codes[tr] * 2 + y[tr], minlength=(codes.max() + 1) * 2).reshape(-1, 2).astype(float)
            R = C / np.maximum(C.sum(0), 1)
            pred = (R[:, 1] > R[:, 0])[codes[te]].astype(int)
            tp = int(((pred == 1) & (y[te] == 1)).sum())
            r[f"{split}_ovr_lookup_test_BA"] = ba
            r[f"{split}_ovr_lookup_test_recall"] = tp / max(int(y[te].sum()), 1)
            r[f"{split}_ovr_lookup_test_precision"] = tp / max(int(pred.sum()), 1)
            r[f"{split}_test_coverage"] = cov
        key_of = {"time_per_class": "xiiotid", "random": "xiiotid_random"}
        for split, key in key_of.items():
            q = perclass[(perclass.key == key) & (perclass.task == "multiclass") & (perclass["class"] == cls)]
            r[f"{key}_multiclass_F1_mean_by_model"] = {m: round(float(v), 4) for m, v in zip(q.model, q["mean"])}
            qb = perclass[(perclass.key == key) & (perclass.task == "binary") & (perclass["class"] == cls)]
            r[f"{key}_binary_detection_at_tau_by_model"] = {m: round(float(v), 4) for m, v in zip(qb.model, qb["mean"])}
        res[cls] = r
    return res


def cross_dataset():
    feats = {}
    for name, (src, var) in {"X-IIoTID B": ("x_iiotid", "B_noHostStats"),
                             "Edge-IIoTset B": ("edge_iiotset", "B_aligned_noIDcounters"),
                             "Edge-IIoTset C": ("edge_iiotset", "C_aligned_strict"),
                             "CIC IIoT 2025 F_strict": ("cic_iiot2025", "F_strict")}.items():
        feats[name] = set(np.load(p4data.cache_path(src, var), allow_pickle=False)["features"].tolist())
    names = list(feats)
    inter = {f"{a} & {b}": sorted(feats[a] & feats[b]) for i, a in enumerate(names) for b in names[i + 1:]
             if not (a.startswith("Edge") and b.startswith("Edge"))}
    reg = json.loads((RES / "cross_dataset.json").read_text())
    return {"n_features": {k: len(v) for k, v in feats.items()}, "common_features": inter,
            "registered_cross_dataset_json": reg}


def xiiotid_time():
    sp = dsmod.SPECS["x_iiotid"]
    d = pd.read_csv(sp["path"], usecols=["Date", "Timestamp", "class1", "class2"], dtype=str, keep_default_na=False)
    ts = pd.to_datetime(pd.to_numeric(d.Timestamp, errors="coerce"), unit="s")
    dd = pd.to_datetime(d.Date, format="%d/%m/%Y", errors="coerce")
    diff = (ts.dt.normalize() - dd).dt.days
    flag = (diff.abs() > 1).to_numpy()
    unparse = (dd.isna() | ts.isna()).to_numpy()
    z = np.load(p4data.cache_path("x_iiotid", "B_noHostStats"), allow_pickle=False)
    rr, lab = z["raw_row"], z["label"]
    out = {"raw_rows": int(len(d)), "raw_rows_abs_day_diff_gt_1": int(flag.sum()),
           "raw_rows_by_class2": d.class2[flag].value_counts().to_dict()}
    rows = []
    for split, key in (("time_per_class", "xiiotid"), ("random", "xiiotid_random")):
        s = z[f"split_{split}"]
        f = flag[rr]
        for c in sorted(set(lab)):
            m = lab == c
            rows.append({"split": key, "class": c, "clean_rows": int(m.sum()),
                         **{f"flag_{p}": int((m & f & (s == i)).sum()) for i, p in enumerate(("train", "val", "test"))},
                         "flag_total": int((m & f).sum())})
    T = pd.DataFrame(rows)
    T.to_csv(R2 / "P3_xiiotid_date_vs_timestamp_by_split.csv", index=False)
    tc = T[T.split == "xiiotid"]
    out["clean_rows_flagged"] = int(tc.flag_total.sum())
    out["clean_rows_flagged_by_part_registered_chrono"] = {p: int(tc[f"flag_{p}"].sum()) for p in ("train", "val", "test")}
    # raw rows: where do the flagged raw rows land (clean vector split / removed conflict vector)?
    rm = build_rawmap("x_iiotid", "B_noHostStats")
    fr = flag[rm["raw_row"]]
    s = z["split_time_per_class"]
    part = np.where(rm["kind"] == 0, s[np.where(rm["kind"] == 0, rm["vid"], 0)], -1)
    out["raw_rows_flagged_by_part_registered_chrono"] = {
        "train": int((fr & (part == 0)).sum()), "val": int((fr & (part == 1)).sum()),
        "test": int((fr & (part == 2)).sum()), "conflict_vector_removed": int((fr & (part == -1)).sum())}
    # alternative: per-class chronological split ordered by Date (day), then Timestamp, then raw row
    t_ts = pd.to_numeric(d.Timestamp, errors="coerce").to_numpy()[rr]
    t_dd = (dd - pd.Timestamp("1970-01-01")).dt.total_seconds().to_numpy()[rr]
    reg_order = np.lexsort((rr, np.nan_to_num(t_ts, nan=np.inf)))
    ycodes = pd.factorize(pd.Series(lab))[0]
    s_reg = audit.stratified_assign(ycodes, reg_order)
    assert (s_reg == s).all(), "registered per-class chronological split not reproduced"
    alt_order = np.lexsort((rr, np.nan_to_num(t_ts, nan=np.inf), np.nan_to_num(t_dd, nan=np.inf)))
    s_alt = audit.stratified_assign(ycodes, alt_order)
    ch = []
    for c in sorted(set(lab)):
        m = lab == c
        ch.append({"class": c, "clean_rows": int(m.sum()), "rows_changing_part_if_ordered_by_Date": int((m & (s_alt != s)).sum()),
                   "test_rows_changing": int((m & (s == 2) & (s_alt != 2)).sum())})
    C = pd.DataFrame(ch)
    C.to_csv(R2 / "P3_xiiotid_date_order_alternative.csv", index=False)
    out["registered_split_reproduced_by_timestamp_order"] = True
    out["rows_changing_part_if_ordered_by_Date"] = int(C.rows_changing_part_if_ordered_by_Date.sum())
    out["test_rows_changing_part_if_ordered_by_Date"] = int(C.test_rows_changing.sum())
    # class time ranges by Timestamp and by Date (clean rows)
    rng = []
    for c in sorted(set(lab)):
        m = lab == c
        a, b = t_ts[m], t_dd[m]
        rng.append({"class": c, "timestamp_min": str(pd.to_datetime(np.nanmin(a), unit="s")) if np.isfinite(a).any() else "",
                    "timestamp_max": str(pd.to_datetime(np.nanmax(a), unit="s")) if np.isfinite(a).any() else "",
                    "date_min": str(pd.to_datetime(np.nanmin(b), unit="s").date()) if np.isfinite(b).any() else "",
                    "date_max": str(pd.to_datetime(np.nanmax(b), unit="s").date()) if np.isfinite(b).any() else "",
                    "no_timestamp": int((~np.isfinite(a)).sum())})
    pd.DataFrame(rng).to_csv(R2 / "P3_xiiotid_class_time_ranges.csv", index=False)
    # crypto-ransomware ordering
    m = lab == "crypto-ransomware"
    out["crypto_ransomware"] = {
        "clean_rows": int(m.sum()), "clean_rows_without_parseable_timestamp": int((m & ~np.isfinite(t_ts)).sum()),
        "raw_rows": int((d.class2 == "crypto-ransomware").sum()),
        "raw_rows_date_or_timestamp_unparseable": int(((d.class2 == "crypto-ransomware").to_numpy() & unparse).sum()),
        "split_counts_chrono": {p: int((m & (s == i)).sum()) for i, p in enumerate(("train", "val", "test"))},
        "chrono_split_equals_raw_file_order_for_rows_without_timestamp": bool(_file_order_check(rr, m, s, t_ts)),
        "raw_row_range_by_part": {p: [int(rr[m & (s == i)].min()), int(rr[m & (s == i)].max())]
                                  for i, p in enumerate(("train", "val", "test"))}}
    return out


def _file_order_check(rr, m, s, t_ts):
    idx = np.flatnonzero(m & ~np.isfinite(t_ts))
    o = idx[np.argsort(rr[idx])]
    sp = s[o]
    return bool((np.diff(sp.astype(int)) >= 0).all())


def perclass_rows(key, classes_of_interest):
    """Per-run per-class results with Wilson CIs (frozen metric output) for all models, for the given classes."""
    rows = []
    for task in ("binary", "multiclass"):
        for m in A.ALL:
            for sd in range(5):
                r = A.run(key, task, m, sd)
                if r is None:
                    continue
                t = r["test"]
                for c in classes_of_interest:
                    if task == "binary":
                        if c not in t["at_tau"]["detection_rate_by_class"]:
                            continue
                        v = t["at_tau"]["detection_rate_by_class"][c]
                        rows.append({"key": key, "task": task, "model": m, "seed": sd, "class": c, "metric": "detection@tau",
                                     "value": v["rate"], "lo": v["ci95"][0], "hi": v["ci95"][1], "n": v["n"]})
                    else:
                        if c not in t["per_class"]:
                            continue
                        v = t["per_class"][c]
                        rows.append({"key": key, "task": task, "model": m, "seed": sd, "class": c, "metric": "recall",
                                     "value": v["recall"], "lo": v["recall_ci95"][0], "hi": v["recall_ci95"][1],
                                     "n": v["support"], "f1": v["f1"], "precision": v["precision"]})
    return rows


def edge8_noseq():
    D = p4data.load("edge8_noseq", parts=("train", "val", "test"))
    cnt = {c: {p: int((D[f"y_{p}"] == i).sum()) for p in ("train", "val", "test")} for i, c in enumerate(D["classes"])}
    return {"classes": D["classes"], "counts": cnt, "registered_results": "train/results_s28/results.md "
            "(## edge8_noseq (sensitivity)); all 8 models in out/r2/T1_detection.csv"}


def main():
    res = {"isolations": isolations()}
    print("isolations done", flush=True)
    res["cross_dataset"] = cross_dataset()
    res["xiiotid_time"] = xiiotid_time()
    print("time done", flush=True)
    res["edge8_noseq"] = edge8_noseq()
    pr = perclass_rows("xiiotid", ["crypto-ransomware", "RDOS", "Tampering"]) + \
        perclass_rows("xiiotid_random", ["crypto-ransomware", "RDOS", "Tampering"]) + \
        perclass_rows("edge8_noseq", ["Normal", "Vulnerability_scanner", "SQL_injection", "DDoS_HTTP"])
    pd.DataFrame(pr).to_csv(R2 / "P4_perclass_small_classes_runs.csv", index=False)
    thr = json.loads((OUT / "threshold.json").read_text())
    res["crypto_ransomware_halving_shift_release"] = \
        thr["datasets"]["xiiotid"].get("per_class_halving", {}).get("crypto-ransomware")
    (R2 / "protocol_items.json").write_text(json.dumps(res, indent=1, default=str))
    print(json.dumps({k: v for k, v in res.items() if k != "isolations"}, indent=1, default=str)[:6000])


if __name__ == "__main__":
    main()
