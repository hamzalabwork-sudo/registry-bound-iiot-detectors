"""POST HOC (paper 4, round 3; TRIAGE D2, R4 M4). Per-class intervals that respect clustering, and paired tests of
each attested release against its validation-chosen comparator on the same test rows.

Releases and comparators are those of round 2 (out/r2/T4_comparator_choice.json: comparator = tabular model with the
highest mean validation macro-F1, median-validation seed; chosen without test data). Predictions: release = the
registered CNN run of the exported seed (identical to the release, out/art_check.json); comparator = stored test
predictions (binary at its own tau, registered strict rule s > tau).

Per item (binary: benign FPR and detection per attack class at tau; multiclass: recall, precision per class):
  * Wilson 95 % (rows independent; round-2 numbers)
  * cluster bootstrap 95 % percentile intervals, B = 2,000, clusters resampled within the true class:
      L1 = device x capture run (CIC) / sub-attack x host pair x clock hour (X-IIoTID)
      L2 = L1 x 60-s block
    with the number of clusters; items with < 5 clusters are flagged (interval not reliable)
  * paired difference release - comparator with its cluster-bootstrap interval (same draws for both models)
  * McNemar on the per-row correctness of the two models over the item's rows: exact (rows independent) and the
    Durkalski et al. (2003) clustered statistic over L1 clusters; Holm over the items of each release
  * overall McNemar on all test rows
Edge-IIoTset releases: no usable clusters (no time; 1-2 host pairs per attack class) -> Wilson and exact McNemar only.

  python r3_perclass.py -> out/r3/perclass_clustered.csv, out/r3/perclass_overall_mcnemar.csv
"""
import json

import numpy as np
import pandas as pd

from r3_common import (R2, R3, holm, log, mcnemar_clustered, mcnemar_exact, test_clusters, wilson)
import aggregate_ph as A

B = 2000
CHUNK = 250
CH = json.loads((R2 / "T4_comparator_choice.json").read_text())


def boot_ratio(cl, strata, items, rng):
    """items: list of (num_rel, num_cmp, den) per-row arrays (den may differ per model for precision: then a tuple
    (num_rel, den_rel, num_cmp, den_cmp)). Returns per item arrays (B,) of release ratio, comparator ratio."""
    ucl, inv = np.unique(cl, return_inverse=True)
    st_of = pd.Series(strata).groupby(inv).first().to_numpy()
    groups = [np.flatnonzero(st_of == v) for v in np.unique(st_of)]
    agg = []
    for it in items:
        agg.append([np.bincount(inv, weights=a.astype(float), minlength=len(ucl)) for a in it])
    out = [[np.empty(B), np.empty(B)] for _ in items]
    for b0 in range(0, B, CHUNK):
        nb = min(CHUNK, B - b0)
        W = np.zeros((nb, len(ucl)))
        for g in groups:
            d = g[rng.integers(0, len(g), size=(nb, len(g)))]
            for i in range(nb):
                W[i] += np.bincount(d[i], minlength=len(ucl))
        for k, a in enumerate(agg):
            nr, dr, nc, dc = a
            with np.errstate(invalid="ignore", divide="ignore"):
                out[k][0][b0:b0 + nb] = (W @ nr) / (W @ dr)
                out[k][1][b0:b0 + nb] = (W @ nc) / (W @ dc)
    return out, inv


def pct(a):
    a = a[np.isfinite(a)]
    return (float(np.percentile(a, 2.5)), float(np.percentile(a, 97.5))) if len(a) else (np.nan, np.nan)


def main():
    rng = np.random.default_rng(20261203)
    rows, overall = [], []
    for k, c in CH.items():
        key, task = k.split("/")
        rs, cm, cs = c["release_seed"], c["comparator"], c["comparator_seed"]
        rel, cmp_ = A.run(key, task, "cnn", rs), A.run(key, task, cm, cs)
        y, D = A.labels(key, "multiclass")
        classes, ni = D["classes"], D["normal_index"]
        pr, pc = rel["pred"].astype(int), cmp_["pred"].astype(int)
        if task == "binary":
            truth = (y != ni).astype(int)
        else:
            truth = y
        ok_r, ok_c = (pr == truth), (pc == truth)
        cl = test_clusters(key)
        # ---- items
        items, meta = [], []
        if task == "binary":
            m = y == ni
            items.append((pr * m, m, pc * m, m))
            meta.append(("FPR (benign)", "fpr", m))
            for ci, cn in enumerate(classes):
                if ci == ni or not (y == ci).any():
                    continue
                m = y == ci
                items.append((pr * m, m, pc * m, m))
                meta.append((f"detection {cn}", "detection", m))
        else:
            for ci, cn in enumerate(classes):
                if not (y == ci).any():
                    continue
                m = y == ci
                items.append(((pr == ci) * m, m, (pc == ci) * m, m))
                meta.append((f"recall {cn}", "recall", m))
                items.append(((pr == ci) & m, pr == ci, (pc == ci) & m, pc == ci))
                meta.append((f"precision {cn}", "precision", None))
        bt = {}
        if cl is not None:
            for lv in ("L1", "L2"):
                bt[lv], inv = boot_ratio(cl[lv], y, items, rng)
        for j, ((nr, dr, nc, dc), (name, kind, m)) in enumerate(zip(items, meta)):
            kr, kc, n_r, n_c = int(nr.sum()), int(nc.sum()), int(dr.sum()), int(dc.sum())
            r = {"release": k, "release_seed": rs, "comparator": f"{cm} seed{cs}", "item": name, "kind": kind,
                 "n_release": n_r, "n_comparator": n_c, "release_value": kr / n_r if n_r else np.nan,
                 "comparator_value": kc / n_c if n_c else np.nan}
            r["release_wilson_lo"], r["release_wilson_hi"] = wilson(kr, n_r)
            r["comparator_wilson_lo"], r["comparator_wilson_hi"] = wilson(kc, n_c)
            r["wilson_disjoint"] = bool(r["release_wilson_hi"] < r["comparator_wilson_lo"] or
                                        r["comparator_wilson_hi"] < r["release_wilson_lo"])
            r["diff"] = r["release_value"] - r["comparator_value"]
            if cl is not None:
                for lv in ("L1", "L2"):
                    rel_b, cmp_b = bt[lv][j]
                    mm = m if m is not None else (dr | dc).astype(bool)
                    r[f"n_clusters_{lv}"] = int(len(np.unique(cl[lv][mm])))
                    r[f"release_{lv}_lo"], r[f"release_{lv}_hi"] = pct(rel_b)
                    r[f"comparator_{lv}_lo"], r[f"comparator_{lv}_hi"] = pct(cmp_b)
                    r[f"diff_{lv}_lo"], r[f"diff_{lv}_hi"] = pct(rel_b - cmp_b)
                    r[f"diff_{lv}_excludes_0"] = bool(r[f"diff_{lv}_lo"] > 0 or r[f"diff_{lv}_hi"] < 0)
                r["few_clusters_flag"] = r["n_clusters_L1"] < 5
            if m is not None:
                b_ = int((ok_r & ~ok_c & m).sum())
                c_ = int((~ok_r & ok_c & m).sum())
                r.update({"mcnemar_release_only_correct": b_, "mcnemar_comparator_only_correct": c_,
                          "p_mcnemar_exact": mcnemar_exact(b_, c_)})
                if cl is not None:
                    g = cl["L1"][m]
                    bk = np.bincount(g, weights=(ok_r & ~ok_c)[m].astype(float), minlength=cl["L1"].max() + 1)
                    ck = np.bincount(g, weights=(~ok_r & ok_c)[m].astype(float), minlength=cl["L1"].max() + 1)
                    r["p_mcnemar_clustered_L1"] = mcnemar_clustered(bk, ck)
            rows.append(r)
        # overall McNemar on all rows
        b_, c_ = int((ok_r & ~ok_c).sum()), int((~ok_r & ok_c).sum())
        o = {"release": k, "comparator": f"{cm} seed{cs}", "n": len(y), "release_accuracy": float(ok_r.mean()),
             "comparator_accuracy": float(ok_c.mean()), "release_only_correct": b_, "comparator_only_correct": c_,
             "p_mcnemar_exact": mcnemar_exact(b_, c_)}
        if cl is not None:
            o["p_mcnemar_clustered_L1"] = mcnemar_clustered(
                np.bincount(cl["L1"], weights=(ok_r & ~ok_c).astype(float)),
                np.bincount(cl["L1"], weights=(~ok_r & ok_c).astype(float)))
            o["n_clusters_L1"] = int(cl["L1"].max() + 1)
        overall.append(o)
        log(f"perclass {k} done ({len(meta)} items; clusters: {'none' if cl is None else 'L1/L2'})")
    T = pd.DataFrame(rows)
    for col in ("p_mcnemar_exact", "p_mcnemar_clustered_L1"):
        T[f"holm_{col}"] = np.nan
        for rel, g in T.groupby("release"):
            mm = g[col].notna()
            if mm.any():
                T.loc[g.index[mm], f"holm_{col}"] = holm(g.loc[mm, col].to_numpy())
    T.to_csv(R3 / "perclass_clustered.csv", index=False)
    pd.DataFrame(overall).to_csv(R3 / "perclass_overall_mcnemar.csv", index=False)
    pd.set_option("display.width", 300)
    cols = ["release", "item", "n_release", "n_clusters_L1", "n_clusters_L2", "release_value", "release_wilson_lo",
            "release_wilson_hi", "release_L1_lo", "release_L1_hi", "comparator_value", "diff", "diff_L1_lo",
            "diff_L1_hi", "p_mcnemar_exact", "holm_p_mcnemar_clustered_L1"]
    print(T[[c for c in cols if c in T]].round(3).to_string())
    print(pd.DataFrame(overall).round(4).to_string())


if __name__ == "__main__":
    main()
