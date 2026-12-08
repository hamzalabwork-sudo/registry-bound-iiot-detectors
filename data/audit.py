"""Phase-1 data audit for paper 4 (no model training; depth-1/depth-8 decision trees are used only as
shortcut probes). For one dataset and one or more feature/class variants (datasets.VARIANTS):

  1. shape, column types, labels (binary + multiclass), class counts raw / after dedup
  2. column roles (identifier / payload / quasi-identifier drops with reasons; auto-drops: constant,
     identical-duplicate columns, categorical with > 1000 levels; columns that are a deterministic
     function of the multiclass label)
  3. missing / inf, constant columns, exact duplicate rows, label conflicts
  4. shortcut probes on a 50/50 split (stratified by multiclass label, seed 0) of the clean rows:
       stump      best depth-1 tree per feature, Normal vs attack, balanced accuracy (BA)
       lookup     value -> class-prior-weighted majority label of its training rows (exact values,
                  and <= 64 train-quantile bins); binary and multiclass BA, plus per class one-vs-rest
       tree8      depth-8 tree on all kept features (binary and multiclass BA)
  5. splits on the clean table (unique feature vectors with one multiclass label):
       stratified random 60/20/20 by class (seed 0); chronological (global and per class) if a usable
       time column exists; feature-identical rows across splits are counted (must be 0)

  python audit.py edge_iiotset [--variants A_ids B_strict ...]
Outputs: out/<ds>_*.csv, out/<ds>_summary.json, out/<ds>_<variant>_splits.npz (raw CSV row numbers,
0-based data rows), out/<ds>_report.md (tables used in DATA_AUDIT.md).
"""
import argparse
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.tree import DecisionTreeClassifier

from datasets import SPECS, VARIANTS, load

OUT = Path(__file__).resolve().parent / "out"
SEED = 0
MAX_CAT_LEVELS = 1000
FLAG = 0.95


# ------------------------------------------------------------------ helpers
def bal_acc(y, yhat, K):
    """Balanced accuracy = mean recall over classes present in y."""
    cm = np.bincount(y * K + yhat, minlength=K * K).reshape(K, K)
    sup = cm.sum(1)
    m = sup > 0
    return float(np.mean(np.diag(cm)[m] / sup[m]))


def row_hash(X):
    return pd.util.hash_pandas_object(X, index=False).to_numpy()


def exact_codes(x):
    codes, _ = pd.factorize(pd.Series(x), use_na_sentinel=False)
    return codes.astype(np.int64)


def binned_codes(x, tr, nbins=64):
    xs = pd.Series(x)
    if xs.nunique(dropna=True) <= nbins:
        return exact_codes(x)
    q = np.nanquantile(x[tr], np.linspace(0, 1, nbins + 1)[1:-1])
    edges = np.unique(q)
    c = np.searchsorted(edges, x, side="right").astype(np.int64)
    c[np.isnan(x)] = len(edges) + 1
    return c


def lookup(codes, y, tr, te, K):
    """Value-lookup classifier: each code -> argmax_k (train count[code,k] / train n_k).
    Unseen codes -> most frequent training class. Returns BA, coverage, train count matrix."""
    nb = int(codes.max()) + 1
    C = np.bincount(codes[tr] * K + y[tr], minlength=nb * K).reshape(nb, K).astype(float)
    nk = C.sum(0)
    R = C / np.maximum(nk, 1)
    seen = C.sum(1) > 0
    pred = R.argmax(1)
    pred[~seen] = int(nk.argmax())
    yhat = pred[codes[te]]
    return bal_acc(y[te], yhat, K), float(seen[codes[te]].mean()), C


def ovr_from_counts(Ctr, Cte):
    """Per-class one-vs-rest lookup BA from train/test count matrices [bins x K]."""
    nk = Ctr.sum(0)
    N = nk.sum()
    tot = Ctr.sum(1, keepdims=True)
    pos_rate = Ctr / np.maximum(nk, 1)
    neg_rate = (tot - Ctr) / np.maximum(N - nk, 1)
    predpos = pos_rate > neg_rate                       # bins x K
    te_k = Cte.sum(0)
    te_tot = Cte.sum(1, keepdims=True)
    tp = (Cte * predpos).sum(0)
    fp = ((te_tot - Cte) * predpos).sum(0)
    tpr = tp / np.maximum(te_k, 1)
    tnr = 1 - fp / np.maximum(te_k.sum() - te_k, 1)
    return (tpr + tnr) / 2


def stratified_assign(y, order, fracs=(0.6, 0.2, 0.2)):
    """Per class: take rows in `order` (permutation or time order), first 60% -> 0 (train), next 20%
    -> 1 (val), rest -> 2 (test)."""
    s = np.full(len(y), -1, np.int8)
    for k in np.unique(y):
        idx = order[y[order] == k]
        n = len(idx)
        a, b = int(round(fracs[0] * n)), int(round((fracs[0] + fracs[1]) * n))
        s[idx[:a]], s[idx[a:b]], s[idx[b:]] = 0, 1, 2
    return s


def group_keys(X, g):
    """Unordered endpoint-pair key per raw row (IP code, port) x (IP code, port) + extra columns."""
    A = X[g["a"]].fillna(-1).to_numpy(float)
    B = X[g["b"]].fillna(-1).to_numpy(float)
    swap = (A[:, 0] > B[:, 0]) | ((A[:, 0] == B[:, 0]) & (A[:, 1] > B[:, 1]))
    lo, hi = np.where(swap[:, None], B, A), np.where(swap[:, None], A, B)
    parts = [lo, hi] + ([X[g["extra"]].fillna(-1).to_numpy(float)] if g.get("extra") else [])
    return row_hash(pd.DataFrame(np.hstack(parts)))


def grouped_assign(y, gk, rng, fracs=(0.6, 0.2, 0.2)):
    """Connection-grouped split: every group goes to one split. Groups are labelled by their majority
    class; per class, groups are shuffled and filled into train/val/test by cumulative row count."""
    df = pd.DataFrame({"g": gk, "y": y})
    gy = df.groupby("g")["y"].agg(lambda s: s.value_counts().index[0])
    gn = df.groupby("g").size()
    gsplit = {}
    for k in np.unique(gy.to_numpy()):
        gs = gy.index[gy.to_numpy() == k].to_numpy()
        gs = gs[rng.permutation(len(gs))]
        cum = np.cumsum(gn.loc[gs].to_numpy()) / gn.loc[gs].sum()
        part = np.where(cum <= fracs[0], 0, np.where(cum <= fracs[0] + fracs[1], 1, 2))
        if len(gs) >= 3:   # make sure val and test get at least one group when possible
            part[-1] = 2
            if (part == 1).sum() == 0:
                part[-2] = 1
            if (part == 0).sum() == 0:
                part[0] = 0
        gsplit.update(dict(zip(gs.tolist(), part.tolist())))
    return df["g"].map(gsplit).to_numpy().astype(np.int8)


def xsplit_overlap(h, s):
    sets = [set(h[s == i].tolist()) for i in range(3)]
    return {"train_val": len(sets[0] & sets[1]), "train_test": len(sets[0] & sets[2]),
            "val_test": len(sets[1] & sets[2])}


# ------------------------------------------------------------------ main audit
def audit(ds, variants=None):
    t0 = time.time()
    sp = SPECS[ds]
    D = load(ds)
    X, L = D["X"], D["labels"]
    tvec = D["time"]
    multi = L[sp["multi"]].to_numpy(object)
    if sp["bin"]:
        ybin_raw = L[sp["bin"]].isin(sp["bin_attack_values"]).to_numpy().astype(np.int64)
    else:
        ybin_raw = (multi != sp["normal"]).astype(np.int64)
    # consistency of the binary label with the multiclass label
    bin_vs_multi = pd.crosstab(multi, ybin_raw)
    bin_inconsistent = int(((bin_vs_multi > 0).sum(1) > 1).sum())

    summary = {"dataset": ds, "path": str(sp["path"]), "rows_raw": D["n_raw"],
               "columns_raw": X.shape[1] + L.shape[1], "label_columns": list(L.columns),
               "binary_label": sp["bin"] or f"derived: {sp['multi']} != {sp['normal']}",
               "multiclass_label": sp["multi"], "fine_label": sp["fine"],
               "exact_duplicate_raw_rows": D["raw_dup_rows"],
               "classes_with_inconsistent_binary_label": bin_inconsistent, "variants": {}}
    if sp["fine"]:
        fm = pd.crosstab(L[sp["fine"]], L[sp["multi"]])
        summary["fine_to_multi_many_to_one"] = bool(((fm > 0).sum(1) == 1).all())

    # ---- column table (all non-label columns)
    ci = D["colinfo"].set_index("column")
    ci["n_unique"] = X.nunique(dropna=True)
    ci["nan_after_parse"] = X.isna().sum()
    ci["constant"] = ci["n_unique"] <= 1
    roles = {}
    for c in X.columns:
        if c in sp["drop_id"]:
            roles[c] = ("drop_id", sp["drop_id"][c])
        elif c in sp["drop_payload"]:
            roles[c] = ("drop_payload", sp["drop_payload"][c])
        elif c in sp["drop_quasi"]:
            roles[c] = ("drop_quasi", sp["drop_quasi"][c])
        elif ci.loc[c, "constant"]:
            roles[c] = ("auto_drop", "constant")
        elif ci.loc[c, "type"] == "categorical" and ci.loc[c, "n_unique"] > MAX_CAT_LEVELS:
            roles[c] = ("auto_drop", f"categorical with {ci.loc[c, 'n_unique']} levels (free text)")
        else:
            roles[c] = ("candidate", "")
    # identical duplicate columns among candidates
    cand = [c for c in X.columns if roles[c][0] == "candidate"]
    colhash = {c: pd.util.hash_pandas_object(X[c], index=False).sum() for c in cand}
    seen = {}
    for c in cand:
        hval = colhash[c]
        if hval in seen and X[c].equals(X[seen[hval]]):
            roles[c] = ("auto_drop", f"identical to {seen[hval]}")
        else:
            seen.setdefault(hval, c)
    # deterministic function of the multiclass label (constant within every class, varies across)
    detfun = []
    for c in X.columns:
        if roles[c][0] in ("candidate",):
            g = pd.Series(X[c].to_numpy()).groupby(multi).nunique(dropna=False)
            if (g <= 1).all() and ci.loc[c, "n_unique"] > 1:
                detfun.append(c)
                roles[c] = ("drop_label_function", "constant within every class (function of label)")
    ci["role"] = pd.Series({c: r[0] for c, r in roles.items()})
    ci["reason"] = pd.Series({c: r[1] for c, r in roles.items()})
    summary["deterministic_label_functions"] = detfun

    # probe dropped id/payload/quasi columns too (evidence for dropping): binary lookup BA, all rows
    rng = np.random.default_rng(SEED)
    perm_all = rng.permutation(len(multi))
    half = np.zeros(len(multi), bool)
    half[perm_all[: len(multi) // 2]] = True
    for c in X.columns:
        if roles[c][0] in ("drop_id", "drop_payload", "drop_quasi"):
            ba, cov, _ = lookup(exact_codes(X[c].to_numpy()), ybin_raw, half, ~half, 2)
            ci.loc[c, "raw_rows_lookup_bin_BA"] = round(ba, 4)
    ci.reset_index().to_csv(OUT / f"{ds}_columns.csv", index=False)

    raw_counts = pd.Series(multi).value_counts()
    variants = variants or list(VARIANTS[ds])
    for vname in variants:
        v = VARIANTS[ds][vname]
        print(f"[{ds}/{vname}] start ({time.time() - t0:.0f}s)", flush=True)
        drop_roles = {"drop_id", "drop_payload", "auto_drop", "drop_label_function"}
        quasi = set(sp["drop_quasi"]) if v["quasi"] is True else set(v["quasi"] or [])
        feats = [c for c in X.columns if roles[c][0] not in drop_roles and c not in v["extra_drop"]
                 and c not in quasi]
        rows = ~np.isin(multi, v["drop_classes"])
        Xv = X.loc[rows, feats].reset_index(drop=True)
        yv = multi[rows]
        rawid = np.flatnonzero(rows)
        tv = tvec[rows] if tvec is not None else None
        # order by time (stable) so that dedup keeps the earliest occurrence when time exists
        if tv is not None:
            order = np.lexsort((rawid, np.nan_to_num(tv, nan=np.inf)))
            Xv, yv, rawid, tv = Xv.iloc[order].reset_index(drop=True), yv[order], rawid[order], tv[order]
        hX = row_hash(Xv)
        hXy = row_hash(pd.concat([Xv, pd.Series(yv, name="__y__")], axis=1))
        dup_full = pd.Series(hXy).duplicated().to_numpy()
        # label conflicts among unique (features, label) rows
        keep = ~dup_full
        Xu, yu, hu, ridu = Xv[keep].reset_index(drop=True), yv[keep], hX[keep], rawid[keep]
        tu = tv[keep] if tv is not None else None
        nlab = pd.Series(yu).groupby(hu).nunique()
        conf_keys = nlab.index[nlab.to_numpy() > 1]
        conf = np.isin(hu, conf_keys)
        ybu = (yu != sp["normal"]).astype(int)
        nbl = pd.Series(ybu).groupby(hu).nunique()
        conf_bin = np.isin(hu, nbl.index[nbl.to_numpy() > 1])
        # feature-only duplicates in the (features+label) dedup table = conflicts by construction
        clean = ~conf
        Xc, yc, hc, ridc = Xu[clean].reset_index(drop=True), yu[clean], hu[clean], ridu[clean]
        tc = tu[clean] if tu is not None else None
        # all classes of the variant (a class can lose every row to conflicts; it stays in the tables)
        classes = sorted(pd.unique(yv), key=lambda k: (k != sp["normal"], k))
        kidx = {k: i for i, k in enumerate(classes)}
        y = np.array([kidx[k] for k in yc], np.int64)
        K = len(classes)
        yb = (yc != sp["normal"]).astype(np.int64)
        nmiss = Xc.isna().sum()
        ninf = np.isinf(Xc.to_numpy()).sum(0)
        cc = pd.DataFrame({
            "raw": raw_counts.reindex(classes),
            "after_dedup": pd.Series(yu).value_counts().reindex(classes),
            "multiclass_conflict_rows": pd.Series(yu[conf]).value_counts().reindex(classes),
            "binary_conflict_rows": pd.Series(yu[conf_bin]).value_counts().reindex(classes),
            "clean": pd.Series(yc).value_counts().reindex(classes)}).fillna(0).astype(int)
        vs = {"features_kept": feats, "n_features": len(feats), "classes_dropped": v["drop_classes"],
              "rows_in_variant": int(rows.sum()),
              "duplicate_rows_features_plus_label": int(dup_full.sum()),
              "duplicate_share_%": round(100 * dup_full.mean(), 2),
              "unique_rows": int(keep.sum()),
              "multiclass_conflict_rows": int(conf.sum()), "binary_conflict_rows": int(conf_bin.sum()),
              "clean_rows": int(clean.sum()),
              "missing_cells_clean": int(nmiss.sum()),
              "columns_with_missing": {c: int(n) for c, n in nmiss.items() if n > 0},
              "inf_cells_clean": int(ninf.sum())}

        # ---- shortcut probes: 50/50 split stratified by class (seed 0)
        rng = np.random.default_rng(SEED)
        sh = stratified_assign(y, rng.permutation(len(y)), (0.5, 0.5, 0.0))
        tr, te = sh == 0, sh == 1
        Xa = Xc.to_numpy(np.float64)
        # trees work in float32: map +-inf (counted above) and out-of-range values to finite sentinels
        big = float(np.finfo(np.float32).max) / 2
        Xt = np.clip(np.nan_to_num(Xa, nan=np.nan, posinf=big, neginf=-big), -big, big)
        rows_sc = []
        best_ovr = {k: (0.0, None) for k in classes}
        for j, c in enumerate(feats):
            x = Xa[:, j]
            st = DecisionTreeClassifier(max_depth=1, class_weight="balanced", random_state=SEED)
            xt = Xt[:, j]
            st.fit(xt[tr, None], yb[tr])
            s_ba = bal_acc(yb[te], st.predict(xt[te, None]).astype(np.int64), 2)
            ec = exact_codes(x)
            bc = binned_codes(x, tr)
            le_b, cov_e, _ = lookup(ec, yb, tr, te, 2)
            lb_b, _, _ = lookup(bc, yb, tr, te, 2)
            le_m, _, Ce = lookup(ec, y, tr, te, K)
            lb_m, _, Cb = lookup(bc, y, tr, te, K)
            # per-class one-vs-rest on exact and binned codes
            for codes, Ctr in ((ec, Ce), (bc, Cb)):
                nb = Ctr.shape[0]
                Cte = np.bincount(codes[te] * K + y[te], minlength=nb * K).reshape(nb, K)
                ovr = ovr_from_counts(Ctr, Cte)
                for i, k in enumerate(classes):
                    if ovr[i] > best_ovr[k][0]:
                        best_ovr[k] = (float(ovr[i]), c)
            rows_sc.append({"feature": c, "n_unique": int(pd.Series(x).nunique()),
                            "stump_bin_BA": round(s_ba, 4),
                            "lookup_exact_bin_BA": round(le_b, 4), "lookup_binned_bin_BA": round(lb_b, 4),
                            "lookup_exact_multi_BA": round(le_m, 4), "lookup_binned_multi_BA": round(lb_m, 4),
                            "test_value_coverage": round(cov_e, 4)})
        # missingness pattern alone (which features are NaN) as a lookup key
        mp = exact_codes(row_hash(Xc.isna()).astype(np.float64)) if Xc.isna().any().any() else None
        if mp is not None:
            vs["missingness_pattern_lookup"] = {"n_patterns": int(mp.max() + 1),
                                                "bin_BA": round(lookup(mp, yb, tr, te, 2)[0], 4),
                                                "multi_BA": round(lookup(mp, y, tr, te, K)[0], 4)}
            vs["missing_share_by_class_%"] = {k: round(100 * float(Xc[yc == k].isna().any(axis=1).mean()), 2)
                                              for k in classes}
        sc = pd.DataFrame(rows_sc)
        sc.to_csv(OUT / f"{ds}_{vname}_shortcuts.csv", index=False)
        t8b = DecisionTreeClassifier(max_depth=8, class_weight="balanced", random_state=SEED).fit(Xt[tr], yb[tr])
        t8m = DecisionTreeClassifier(max_depth=8, class_weight="balanced", random_state=SEED).fit(Xt[tr], y[tr])
        imp = pd.Series(t8b.feature_importances_, index=feats).sort_values(ascending=False)
        p8 = t8m.predict(Xt[te]).astype(np.int64)
        rec8 = {k: float(np.mean(p8[y[te] == i] == i)) if (y[te] == i).any() else np.nan
                for i, k in enumerate(classes)}
        ovr_df = pd.DataFrame([{"class": k, "best_feature": f, "ovr_lookup_BA": round(b, 4),
                                "tree8_multi_recall": round(rec8[k], 4),
                                "clean_rows": int(cc.loc[k, "clean"])} for k, (b, f) in best_ovr.items()])
        ovr_df.to_csv(OUT / f"{ds}_{vname}_perclass_shortcut.csv", index=False)
        vs["shortcut"] = {
            "tree8_bin_BA": round(bal_acc(yb[te], t8b.predict(Xt[te]).astype(np.int64), 2), 4),
            "tree8_multi_BA": round(bal_acc(y[te], t8m.predict(Xt[te]).astype(np.int64), K), 4),
            "tree8_bin_top_importances": {k: round(float(x), 3) for k, x in imp.head(5).items()},
            "top5_stump": sc.nlargest(5, "stump_bin_BA")[["feature", "stump_bin_BA"]].values.tolist(),
            "top5_lookup_exact_bin": sc.nlargest(5, "lookup_exact_bin_BA")[["feature", "lookup_exact_bin_BA"]].values.tolist(),
            "top5_lookup_binned_bin": sc.nlargest(5, "lookup_binned_bin_BA")[["feature", "lookup_binned_bin_BA"]].values.tolist(),
            "top5_lookup_exact_multi": sc.nlargest(5, "lookup_exact_multi_BA")[["feature", "lookup_exact_multi_BA"]].values.tolist(),
            "top5_lookup_binned_multi": sc.nlargest(5, "lookup_binned_multi_BA")[["feature", "lookup_binned_multi_BA"]].values.tolist(),
            "flag_ge_0.95_binary": sorted(set(sc.loc[(sc[["stump_bin_BA", "lookup_exact_bin_BA", "lookup_binned_bin_BA"]] >= FLAG).any(axis=1), "feature"])),
            "classes_isolated_by_one_feature_ovr_ge_0.99": {k: [f, round(b, 4)] for k, (b, f) in best_ovr.items() if b >= 0.99},
        }

        # ---- splits
        rng = np.random.default_rng(SEED)
        s_rand = stratified_assign(y, rng.permutation(len(y)))
        split_counts = {"random": s_rand}
        if tc is not None and np.isfinite(tc).mean() > 0.99:
            ok = np.isfinite(tc)
            tord = np.argsort(np.where(ok, tc, np.inf), kind="stable")
            s_tc = stratified_assign(y, tord)                     # per-class chronological
            s_tg = np.full(len(y), -1, np.int8)                   # global chronological
            a, b = int(0.6 * len(y)), int(0.8 * len(y))
            s_tg[tord[:a]], s_tg[tord[a:b]], s_tg[tord[b:]] = 0, 1, 2
            split_counts["time_per_class"] = s_tc
            split_counts["time_global"] = s_tg
            vs["time_missing_rows"] = int((~ok).sum())
            tr_ = pd.DataFrame({"cls": yc, "t": tc}).groupby("cls")["t"].agg(["min", "max"])
            vs["class_time_range_utc"] = {k: [str(pd.to_datetime(r["min"], unit="s")), str(pd.to_datetime(r["max"], unit="s"))]
                                          for k, r in tr_.iterrows()}
            vs["time_cut_points_utc"] = [str(pd.to_datetime(tc[tord[a]], unit="s")), str(pd.to_datetime(tc[tord[b]], unit="s"))]
        if sp.get("group"):
            gk = group_keys(X, sp["group"])[ridc]
            split_counts["grouped_connection"] = grouped_assign(y, gk, np.random.default_rng(SEED))
            vs["n_connection_groups"] = int(pd.Series(gk).nunique())
            gs = pd.Series(gk).value_counts()
            vs["largest_group_share_%"] = round(100 * gs.iloc[0] / len(gk), 2)
        split_tab = cc.copy()
        vs["splits"] = {}
        for name, s in split_counts.items():
            for i, part in enumerate(("train", "val", "test")):
                split_tab[f"{name}_{part}"] = pd.Series(yc[s == i]).value_counts().reindex(classes).fillna(0).astype(int)
            low = [k for k in classes if (split_tab.loc[k, [f"{name}_{p}" for p in ("train", "val", "test")]] < 100).any()]
            vs["classes_with_no_clean_rows"] = [k for k in classes if cc.loc[k, "clean"] == 0]
            vs["splits"][name] = {"sizes": [int((s == i).sum()) for i in range(3)],
                                  "feature_identical_rows_across_splits": xsplit_overlap(hc, s),
                                  "classes_with_<100_rows_in_some_split": low}
        split_tab.index.name = "class"
        split_tab.to_csv(OUT / f"{ds}_{vname}_class_counts.csv")
        np.savez_compressed(OUT / f"{ds}_{vname}_splits.npz", raw_row=ridc.astype(np.int64),
                            label=np.array(yc, dtype=str), features=np.array(feats, dtype=str),
                            **{f"split_{k}": s for k, s in split_counts.items()})
        summary["variants"][vname] = vs
        print(json.dumps({k: vs[k] for k in ("n_features", "clean_rows", "shortcut")}, default=str)[:1500], flush=True)
    with open(OUT / f"{ds}_summary.json", "w") as f:
        json.dump(summary, f, indent=1, default=str)
    print(f"[{ds}] done in {time.time() - t0:.0f}s", flush=True)
    return summary


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset", choices=list(SPECS))
    ap.add_argument("--variants", nargs="*")
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    audit(a.dataset, a.variants)
