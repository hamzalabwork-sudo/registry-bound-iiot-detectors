"""POST HOC (paper 4, v8 fix round; reviews/round7/TRIAGE.md A4 / A4b; R7 M1, M2, M5). EVERYTHING HERE IS POST HOC.

  python -I detector_stream_v8.py cic       A4b: CIC IIoT 2025 registered release (random split) and the device-blocked
                                            contrast: FPR / TPR on TRAFFIC-BEARING (non-empty) windows next to the
                                            all-window numbers, at the v7 stream tau; plus a POST HOC tau recalibrated
                                            on the NON-EMPTY validation windows (frozen rule). Existing v7 scores only
                                            (runs/v7/detector/work/cic_scores_s28.npz, posthoc allrows); no retraining;
                                            the data audit is unchanged.
  python -I detector_stream_v8.py xiiotid   A4: the v8 network-only X-IIoTID release (xiiotid_netonly_v8.py split +
                                            s28 training): tau on the raw validation stream (frozen rule), raw test
                                            stream (all test-period rows, v7-comparable) and SPLIT-CLEAN test stream
                                            (test-period rows of test-owned 25-feature vectors only), per unique
                                            25-feature vector, per sub-attack, per host pair.
  python -I detector_stream_v8.py tables    -> runs/v8/detector/tables_v8.md

Window classes (CIC): EMPTY = the window carries no packet and no log message (all 55 F_strict features 0 / NaN;
it is exactly one removed conflict vector, 69,185 benign + 9,674 attack windows); NON-EMPTY (traffic-bearing) = every
other window (packets and / or device log messages); PACKET-BEARING = network_packets_all_count > 0 (sensitivity);
CLEAN-VECTOR = windows of clean (non-conflict) vectors (R7's "clean-vector" figure, for comparability).
Clusters: CIC device x capture run (r3); X-IIoTID host pair x sub-attack x clock hour (r3 L1) AND host pair only.
"""
import os

for _v in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS"):
    os.environ.setdefault(_v, "4")

import datetime  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import site  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

site.addsitedir(site.getusersitepackages())
HERE = Path(__file__).resolve().parent
P4 = HERE.parent
sys.path.insert(0, str(HERE))
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

import detector_stream_v7 as D7  # noqa: E402  (read-only reuse of the v7 helpers and the posthoc imports)
from detector_stream_v7 import boot, calibrate, rates, f32_hex, threshold_at_fpr, build_rawmap, key_mask  # noqa: E402
from r3_events import boot_rates, raw_clusters  # noqa: E402

OUTD = HERE / "runs" / "v8" / "detector"
WORK = OUTD / "work"
W7 = HERE / "runs" / "v7" / "detector" / "work"
SEED_BOOT = 20261205
NORMAL = "Normal"


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def sha_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def log(msg):
    with open(OUTD / "PROGRESS_detector.md", "a", encoding="utf-8") as f:
        f.write(f"- {now()} {msg}\n")
    print(msg, flush=True)


def jd(o):
    if isinstance(o, np.integer):
        return int(o)
    if isinstance(o, np.floating):
        return float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, (np.bool_,)):
        return bool(o)
    if isinstance(o, Path):
        return str(o)
    raise TypeError(type(o))


# ============================================================================ CIC (A4b)
def cic_window_classes(rm):
    z = np.load(D7.p4data.cache_path("cic_iiot2025", "F_strict"), allow_pickle=False)
    F = z["features"].tolist()
    kind, vid = rm["kind"], rm["vid"]
    X = np.where((kind == 0)[:, None], z["X"][np.where(kind == 0, vid, 0)], rm["amb_X"][np.where(kind == 1, vid, 0)])
    empty = np.all(np.nan_to_num(X) == 0, axis=1)
    pk = np.nan_to_num(X[:, F.index("network_packets_all_count")]) > 0
    return empty, pk


def block(raw, yb, mask, tau, cl, rng, rate=None):
    al = raw[mask] > tau
    return boot(al, yb[mask], cl[mask], rng, rate)


def cmd_cic():
    rng = np.random.default_rng(SEED_BOOT)
    thr = json.loads(D7.THR.read_text())
    rm = build_rawmap("cic_iiot2025", "F_strict")
    kind, vid, rl = rm["kind"], rm["vid"], rm["raw_label"]
    yb = (rl != "benign").astype(int)
    empty, pk = cic_window_classes(rm)
    assert len(np.unique(vid[empty & (kind == 1)])) == 1 and (kind[empty] == 1).all()
    rcl = raw_clusters("cic2025")
    rate_all = thr["datasets"]["cic2025"]["false_alarms_per_hour"]["benign_events_per_hour"]     # 136,800 / h
    n_benign = int((yb == 0).sum())
    rate_ne = rate_all * float(((yb == 0) & ~empty).sum()) / n_benign      # non-empty benign windows per site-hour
    S = np.load(W7 / "cic_scores_s28.npz")
    score, n_cache = S["score"], int(S["n_cache"])
    raw = np.where(kind == 0, score[np.where(kind == 0, vid, 0)], score[n_cache + np.where(kind == 1, vid, 0)])
    split = np.load(W7 / "cic_split_seed0.npz")["split"]        # v7 primary assignment (seed 0), per raw window
    v7 = json.loads((HERE / "runs" / "v7" / "detector" / "detector_stream_v7.json").read_text())["cic2025"]
    tau7 = np.float32(v7["tau_new"])
    assert f32_hex(tau7) == "0xbf94e39c"
    man = json.loads((D7.CIC_EXPORT / "manifest.json").read_bytes())
    tau_reg = np.float32(float(man["threshold"]["tau"]))
    vn_all = (split == 1) & (yb == 0)
    vn_ne = vn_all & ~empty
    tau_ne, cal_ne = calibrate(raw[vn_ne])
    cal_ne.update({"rows": "every raw benign NON-EMPTY window whose split is validation (v7 primary assignment, seed 0): "
                           "windows of clean VAL vectors + non-empty conflict windows assigned to validation; the "
                           "empty window (no packet, no log message) excluded",
                   "n_raw_rows": int(vn_ne.sum()), "n_of_which_conflict_windows": int((vn_ne & (kind == 1)).sum()),
                   "raw_row_ids_sha256": hashlib.sha256(np.sort(rm["raw_row"][vn_ne]).astype(np.int64).tobytes()).hexdigest(),
                   "old_tau": float(tau7), "old_tau_f32_hex": f32_hex(tau7),
                   "val_stream_fpr_at_old_tau": float((raw[vn_ne] > tau7).mean())})
    tm = split == 2
    masks = {"all_windows": tm, "non_empty": tm & ~empty, "packet_bearing": tm & pk, "clean_vector": tm & (kind == 0),
             "empty_only": tm & empty}
    res = {"window_counts": {k: {"benign": int((m & (yb == 0)).sum()), "attack": int((m & (yb == 1)).sum())}
                             for k, m in masks.items()},
           "empty_window_vector_score": float(raw[empty][0]),
           "benign_windows_per_site_hour": {"all": rate_all, "non_empty": rate_ne,
                                            "note": "one 1-h benign capture, 38 devices: 136,800 windows, of which "
                                                    f"{int(((yb == 0) & ~empty).sum())} non-empty"}}
    taus = {"v7_stream_tau": tau7, "registered_tau": tau_reg, "nonempty_val_tau_v8": tau_ne}
    res["taus"] = {k: {"tau": float(v), "hex": f32_hex(v)} for k, v in taus.items()}
    res["calibration_nonempty"] = cal_ne
    res["val_stream"] = {nm: {"all_windows": rates((raw[split == 1] > tv).astype(float), yb[split == 1]),
                              "non_empty": rates((raw[(split == 1) & ~empty] > tv).astype(float),
                                                 yb[(split == 1) & ~empty])} for nm, tv in taus.items()}
    test = {}
    for nm, tv in taus.items():
        test[nm] = {}
        for mk, m in masks.items():
            r = block(raw, yb, m, tv, rcl, rng, rate_all if mk == "all_windows" else (rate_ne if mk == "non_empty"
                                                                                       else None))
            test[nm][mk] = r
        test[nm]["per_class_non_empty"] = {c: float((raw[masks["non_empty"] & (rl == c)] > tv).mean())
                                          for c in sorted(set(rl)) if c != "benign"}
    res["test_stream"] = test
    # per unique clean test vector (registered unit), at the new tau, for completeness
    keep, s, lab = key_mask("cic2025")
    te = np.flatnonzero(keep & (s == 2))
    ybv = (lab[te] != "benign").astype(int)
    res["test_per_unique_vector"] = {nm: rates((score[te] > tv).astype(float), ybv) for nm, tv in taus.items()}
    res["cic2025_dev"] = cic_dev(rm, kind, vid, rl, yb, empty, rcl, rng, rate_all, rate_ne)
    return res, tau_ne


def cic_dev(rm, kind, vid, rl, yb, empty, rcl, rng, rate_all, rate_ne):
    """Device-blocked contrast (v7 primary rule: every raw window -> split_dev of its own (label, device) group; web by
    its own position against the web cuts). Per seed: all windows and non-empty windows, at the v7 per-seed stream tau
    and at a per-seed tau calibrated on NON-EMPTY validation windows."""
    import datasets as dsmod
    keep, s, lab = key_mask("cic2025_dev")
    zf = np.load(D7.p4data.cache_path("cic_iiot2025", "F_strict"), allow_pickle=False)
    zph = np.load(D7.PH_CACHE, allow_pickle=False)
    assert np.array_equal(zph["raw_row"], zf["raw_row"]) and np.array_equal(zph["split_dev"], s)
    D = dsmod.load("cic_iiot2025")
    dev_raw = D["X"]["device_name"].to_numpy()[rm["raw_row"]]
    dev_vec = D["X"]["device_name"].to_numpy()[zf["raw_row"]]
    g = pd.DataFrame({"c": lab, "d": dev_vec, "s": s}).groupby(["c", "d"])["s"].agg(lambda x: sorted(set(x)))
    gmap = {k: v[0] for k, v in g.items() if len(v) == 1}
    t, rr, first_t, first_r = D7.first_occurrence(rm, len(lab))
    cv = D7.class_cut("web", keep, lab, s, 1, first_t, first_r)
    ct = D7.class_cut("web", keep, lab, s, 2, first_t, first_r)
    web_split = np.where(D7.at_or_after(t, rr, ct), 2, np.where(D7.at_or_after(t, rr, cv), 1, 0)).astype(np.int8)
    own = pd.Series(gmap).reindex(pd.MultiIndex.from_arrays([rl, dev_raw])).to_numpy()
    split = np.where(np.isnan(own), -1, own).astype(np.int8)
    split[rl == "web"] = web_split[rl == "web"]
    v7dev = json.loads((HERE / "runs" / "v7" / "detector" / "detector_stream_v7.json").read_text())["cic2025_dev"]
    seeds = {}
    for sd in range(5):
        z = np.load(D7.DEV_ALLROWS / f"seed{sd}.npz")
        n_cache = int(z["n_cache"])
        sc = z["score"].astype(np.float32)
        raw = np.where(kind == 0, sc[np.where(kind == 0, vid, 0)], sc[n_cache + np.where(kind == 1, vid, 0)])
        vn = (split == 1) & (yb == 0)
        tau7, _ = calibrate(raw[vn])
        assert np.float32(tau7) == np.float32(v7dev["per_seed"][str(sd)]["tau_stream"])
        tau_ne, cal = calibrate(raw[vn & ~empty])
        tm = split == 2
        r = {"tau_v7_stream": float(tau7), "tau_nonempty_val": float(tau_ne), "tau_nonempty_val_hex": f32_hex(tau_ne),
             "val_nonempty_n": int((vn & ~empty).sum()),
             "test_benign_windows": {"all": int((tm & (yb == 0)).sum()), "non_empty": int((tm & (yb == 0) & ~empty).sum())},
             "test_attack_windows": {"all": int((tm & (yb == 1)).sum()), "non_empty": int((tm & (yb == 1) & ~empty).sum())}}
        for nm, tv in (("v7_stream_tau", tau7), ("nonempty_val_tau", tau_ne)):
            for mk, m in (("all_windows", tm), ("non_empty", tm & ~empty)):
                al = raw[m] > tv
                rr_ = boot(al, yb[m], rcl[m], rng, rate_all if mk == "all_windows" else rate_ne)
                r[f"{nm}__{mk}"] = rr_
        seeds[sd] = r
    summ = {}
    for key in ("v7_stream_tau__all_windows", "v7_stream_tau__non_empty", "nonempty_val_tau__all_windows",
                "nonempty_val_tau__non_empty"):
        for mtr in ("fpr", "tpr", "alarms_per_site_hour"):
            v = np.array([seeds[k][key][mtr] for k in seeds])
            summ[f"{key}__{mtr}"] = {"mean": float(v.mean()), "min": float(v.min()), "max": float(v.max())}
    return {"rule": "v7 primary (own (label, device) group; web by own position)", "per_seed": seeds, "summary": summ,
            "split_counts": {str(k): int((split == k).sum()) for k in (-1, 0, 1, 2)}}


# ============================================================================ X-IIoTID (A4)
def cmd_xiiotid():
    rng = np.random.default_rng(SEED_BOOT)
    thr = json.loads(D7.THR.read_text())
    import datasets as dsmod
    sp = np.load(WORK / "xiiotid_v8_split.npz")
    period, u, row_owner, te_rows = sp["period"], sp["u"], sp["row_owner"], sp["te_rows"]
    rm = build_rawmap("x_iiotid", "B_noHostStats")
    assert np.array_equal(rm["raw_row"], sp["raw_row"])
    rl, fine, kind = rm["raw_label"], rm["raw_fine"], rm["kind"]
    yb = (rl != NORMAL).astype(int)
    S = np.load(WORK / "xiiotid_v8_scores.npz")
    tr = json.loads((WORK / "train_v8.json").read_text())
    es = int(tr["export_seed_median_rule"])
    chk = json.loads((WORK / "xiiotid_v8_scores_check.json").read_text())
    rate = thr["datasets"]["xiiotid"]["false_alarms_per_hour"]["benign_events_per_hour"]
    rcl = raw_clusters("xiiotid")
    D = dsmod.load("x_iiotid")
    a, b = D["X"]["Scr_IP"].to_numpy()[rm["raw_row"]], D["X"]["Des_IP"].to_numpy()[rm["raw_row"]]
    hp = np.array([f"{x:.0f}>{y:.0f}" for x, y in zip(a, b)])
    hcl = pd.factorize(pd.Series(hp) + np.where(yb == 1, "|attack", "|benign"))[0]   # host pair x binary label (clusters must nest in the label)
    res = {"export_seed": es, "train": tr, "score_check": chk, "per_seed": {}}
    split_desc = json.loads((OUTD / "split_v8.json").read_text())
    vn = (period == 1) & (yb == 0)
    tm_raw = period == 2
    tm_clean = te_rows.astype(bool)
    for sd in range(5):
        sc = S[f"seed{sd}"]
        raw = sc[u]
        tau, cal = calibrate(raw[vn])
        run_tau = np.float32(chk[f"seed{sd}"]["tau_run"])
        r = {"tau_stream": float(tau), "tau_stream_hex": f32_hex(tau), "tau_run_unique_val": float(run_tau),
             "tau_run_hex": f32_hex(run_tau), "val_macro_f1": tr["val_macro_f1"][str(sd)] if str(sd) in tr["val_macro_f1"]
             else tr["val_macro_f1"].get(sd),
             "test_raw_stream": rates((raw[tm_raw] > tau).astype(float), yb[tm_raw]),
             "test_clean_stream": rates((raw[tm_clean] > tau).astype(float), yb[tm_clean])}
        res["per_seed"][sd] = r
        if sd != es:
            continue
        cal.update({"rows": "every raw row with raw label Normal whose own (time, raw row) position lies in the "
                            "validation period of Normal (frozen per-class cuts); duplicates counted as often as they "
                            "occur; recurrences of train-owned vectors and rows of conflict vectors included (the raw "
                            "stream a gateway sees); validation rows only",
                    "n_raw_rows": int(vn.sum()),
                    "n_of_which_val_owned_vectors": int((vn & (row_owner == 1)).sum()),
                    "n_of_which_recurring_train_owned_vectors": int((vn & (row_owner == 0)).sum()),
                    "raw_row_ids_sha256": hashlib.sha256(np.sort(rm["raw_row"][vn]).astype(np.int64).tobytes()).hexdigest(),
                    "old_tau": float(run_tau), "old_tau_f32_hex": f32_hex(run_tau),
                    "val_stream_fpr_at_old_tau": float((raw[vn] > run_tau).mean()),
                    "val_cut_normal": split_desc["cuts"][NORMAL]["val_cut"],
                    "test_cut_normal": split_desc["cuts"][NORMAL]["test_cut"]})
        res["calibration"] = cal
        out = {}
        for nm, m in (("raw_test_stream", tm_raw), ("clean_test_stream", tm_clean)):
            d = {}
            for tn, tv in (("stream_tau", tau), ("run_tau", run_tau)):
                al = raw[m] > tv
                d[tn] = {"clusters_hostpair_subattack_hour": boot(al, yb[m], rcl[m], rng, rate),
                         "clusters_hostpair_only": boot(al, yb[m], hcl[m], rng, rate)}
            d["counts"] = {"rows": int(m.sum()), "normal": int((m & (yb == 0)).sum()), "attack": int((m & (yb == 1)).sum()),
                           "rows_of_vectors_owned_by_train_or_val": int((m & (row_owner < 2)).sum())}
            out[nm] = d
        res["test"] = out
        # per unique 25-feature test vector (test-owned), unit = (vector, binary label) pair
        df = pd.DataFrame({"u": u[tm_clean], "y": yb[tm_clean], "s": raw[tm_clean], "c": rcl[tm_clean],
                           "h": hcl[tm_clean]}).drop_duplicates(["u", "y"])
        pv = {}
        for tn, tv in (("stream_tau", tau), ("run_tau", run_tau)):
            al = (df["s"].to_numpy() > tv)
            pv[tn] = {"clusters_hostpair_subattack_hour": boot(al, df["y"].to_numpy(), df["c"].to_numpy(), rng),
                      "clusters_hostpair_only": boot(al, df["y"].to_numpy(), df["h"].to_numpy(), rng)}
        pv["units"] = {"pairs": int(len(df)), "vectors": int(df["u"].nunique()),
                       "vectors_with_both_labels": int((df.groupby("u").size() > 1).sum()),
                       "unit_definition": "one unit per distinct (25-feature test-owned vector, binary raw label) "
                                          "pair; cluster of the first test-period occurrence"}
        res["test_per_unique_vector"] = pv
        # per sub-attack (raw and clean test streams)
        tr_fine = set(fine[sp["tr_first"]])
        va_fine = set(fine[sp["va_first"]])
        rows = []
        for (c2, c1), g in pd.DataFrame({"c2": rl[tm_raw], "c1": fine[tm_raw]}).groupby(["c2", "c1"]):
            if c2 == NORMAL:
                continue
            idx = np.flatnonzero(tm_raw)[g.index.to_numpy()]
            idc = idx[tm_clean[idx]]
            al = raw[idx] > tau
            bb = boot_rates(al.astype(float), np.ones(len(idx), int), np.ones(len(idx)), rcl[idx], rng)
            rows.append({"class2": c2, "class1": c1, "unseen_in_training_set": c1 not in tr_fine,
                         "in_validation_set": c1 in va_fine, "raw_rows": int(len(idx)),
                         "detect_raw": float(al.mean()), "detect_raw_lo": bb.get("tpr_lo"),
                         "detect_raw_hi": bb.get("tpr_hi"), "clusters": bb.get("tpr_n_clusters"),
                         "clean_rows": int(len(idc)),
                         "detect_clean": float((raw[idc] > tau).mean()) if len(idc) else None})
        pd.DataFrame(rows).to_csv(OUTD / "xiiotid_netonly_v8_subattacks.csv", index=False)
        res["per_subattack"] = rows
        sub = pd.DataFrame(rows)
        un = sub[sub["unseen_in_training_set"]]
        res["unseen_summary"] = {"unseen": un["class1"].tolist(),
                                 "unseen_rows_share_raw": float(un["raw_rows"].sum() / sub["raw_rows"].sum()),
                                 "unseen_detect_raw": float((un["detect_raw"] * un["raw_rows"]).sum() / un["raw_rows"].sum()),
                                 "seen_detect_raw": float((sub[~sub["unseen_in_training_set"]]["detect_raw"] *
                                                           sub[~sub["unseen_in_training_set"]]["raw_rows"]).sum() /
                                                          sub[~sub["unseen_in_training_set"]]["raw_rows"].sum())}
        # per host pair FPR (raw test stream; host pairs with >= 100 benign test rows) at the stream tau
        hpr = []
        for nm, m in (("raw_test_stream", tm_raw), ("clean_test_stream", tm_clean)):
            dfh = pd.DataFrame({"hp": hp[m & (yb == 0)], "al": raw[m & (yb == 0)] > tau})
            gh = dfh.groupby("hp")["al"].agg(["size", "mean"]).reset_index()
            gh = gh[gh["size"] >= 100].sort_values("mean", ascending=False)
            hpr.append({"stream": nm, "host_pairs_with_ge_100_benign_rows": int(len(gh)),
                        "host_pairs_total_with_benign_rows": int(dfh["hp"].nunique()),
                        "n_above_2pct": int((gh["mean"] > 0.02).sum()),
                        "max_fpr": float(gh["mean"].max()) if len(gh) else None,
                        "median_fpr": float(gh["mean"].median()) if len(gh) else None,
                        "rows": [{"host_pair": h_, "benign_rows": int(n_), "fpr": float(f_)}
                                 for h_, n_, f_ in gh[["hp", "size", "mean"]].itertuples(index=False)]})
        res["per_host_pair"] = hpr
        res["raw_scores_test_export_seed_sha256"] = hashlib.sha256(raw.astype(np.float32).tobytes()).hexdigest()
        res["irreducible_25"] = irreducible(u, yb, tm_raw, tm_clean)
        # v7 release (same 25 features, old split, stream tau 0xbf030646) on the SAME streams, for comparison
        W7s = np.load(W7 / "netonly_scores_s28.npz")
        s7, n7 = W7s["score"], int(W7s["n_cache"])
        kd, vd = rm["kind"], rm["vid"]
        raw7 = np.where(kd == 0, s7[np.where(kd == 0, vd, 0)], s7[n7 + np.where(kd == 1, vd, 0)])
        tau7 = np.float32(-0.5118144750595093)
        assert f32_hex(tau7) == "0xbf030646"
        res["v7_release_same_streams"] = {
            nm: {"clusters_hostpair_subattack_hour": boot(raw7[m] > tau7, yb[m], rcl[m], rng, rate),
                 "clusters_hostpair_only": boot(raw7[m] > tau7, yb[m], hcl[m], rng, rate)}
            for nm, m in (("raw_test_stream", tm_raw), ("clean_test_stream", tm_clean))}
        res["v7_release_same_streams"]["note"] = ("v7 release (v6 network-only seed 2, stream tau 0xbf030646). The v8 "
                                                  "split-clean stream holds no vector of any train / val-period row, so "
                                                  "it is also disjoint from the v7 release's training vectors")
    for k in ("test_raw_stream", "test_clean_stream"):
        for mtr in ("fpr", "tpr"):
            v = np.array([res["per_seed"][s_][k][mtr] for s_ in res["per_seed"]])
            res.setdefault("over_seeds", {})[f"{k}_{mtr}"] = {"mean": float(v.mean()), "min": float(v.min()),
                                                              "max": float(v.max())}
    return res


def irreducible(u, yb, tm_raw, tm_clean):
    out = {}
    for nm, m in (("raw_test_stream", tm_raw), ("clean_test_stream", tm_clean)):
        df = pd.DataFrame({"u": u[m], "y": yb[m]})
        cnt = df.groupby(["u", "y"]).size().unstack(fill_value=0)
        both = cnt[(cnt[0] > 0) & (cnt[1] > 0)] if cnt.shape[1] == 2 else cnt.iloc[:0]
        out[nm] = {"vectors_with_both_labels_in_this_stream": int(len(both)),
                   "rows_in_such_vectors": int(both.values.sum()),
                   "rows_wrong_under_any_rule": int(both.min(axis=1).sum()) if len(both) else 0}
    return out


# ============================================================================ main
def cmd_analyze(which):
    p = OUTD / "detector_stream_v8.json"
    res = json.loads(p.read_text()) if p.exists() else {}
    res.update({"schema": "p4-v8-detector-stream/1", "post_hoc": True,
                "note": "POST HOC (v8 fix round, TRIAGE A4 / A4b). Nothing registered by this script.",
                "bootstrap": {"B": 2000, "seed": SEED_BOOT, "function": "posthoc/r3_events.boot_rates"}})
    res.setdefault("code_sha256", {})["chain/detector_stream_v8.py@" + which] = sha_file(__file__)
    if which == "cic":
        res["cic2025"], tau = cmd_cic()
        log(f"cic: non-empty-validation tau {tau} ({f32_hex(tau)}); v7 stream tau test FPR all / non-empty "
            f"{res['cic2025']['test_stream']['v7_stream_tau']['all_windows']['fpr']:.5f} / "
            f"{res['cic2025']['test_stream']['v7_stream_tau']['non_empty']['fpr']:.5f}")
    else:
        res["xiiotid_netonly_v8"] = cmd_xiiotid()
        c = res["xiiotid_netonly_v8"]["calibration"]
        log(f"xiiotid: export seed {res['xiiotid_netonly_v8']['export_seed']} stream tau {c['tau']} ({c['tau_f32_hex']})")
    p.write_text(json.dumps(res, indent=1, default=jd))


def P(x, d=2):
    return "" if x is None else f"{100 * x:.{d}f}"


def F4(x):
    return "" if x is None else f"{x:.4f}"


def ci(r, m, pct=True):
    f = P if pct else F4
    return f"{f(r.get(m))} [{f(r.get(m + '_lo'))}, {f(r.get(m + '_hi'))}]"


def cmd_tables():
    res = json.loads((OUTD / "detector_stream_v8.json").read_text())
    L = ["# v8 detector tables (POST HOC; generated by detector_stream_v8.py tables from detector_stream_v8.json)", ""]
    x = res.get("xiiotid_netonly_v8")
    if x:
        c = x["calibration"]
        L += ["## X-IIoTID network-only v8 release", "",
              f"Export seed {x['export_seed']} (median rule); stream tau {c['tau']} ({c['tau_f32_hex']}), run's own "
              f"per-vector tau {c['old_tau']} ({c['old_tau_f32_hex']}); n = {c['n_val_normal']} raw validation Normal "
              f"rows, k = {c['k']}, validation-stream FPR {P(c['val_fpr_at_tau'], 3)} %.", "",
              "| stream | tau | clusters | FPR % [95 % CI] | TPR [95 % CI] | alarms / active hour | clusters benign / attack |",
              "|---|---|---|---|---|---|---|"]
        for st in ("raw_test_stream", "clean_test_stream"):
            for tn in ("stream_tau", "run_tau"):
                for cl in ("clusters_hostpair_subattack_hour", "clusters_hostpair_only"):
                    r = x["test"][st][tn][cl]
                    L.append(f"| {st} | {tn} | {cl} | {ci(r, 'fpr')} | {ci(r, 'tpr', False)} | "
                             f"{r.get('alarms_per_site_hour', 0):.1f} [{r.get('alarms_per_site_hour_lo', 0):.1f}, "
                             f"{r.get('alarms_per_site_hour_hi', 0):.1f}] | {r.get('fpr_n_clusters')} / {r.get('tpr_n_clusters')} |")
        L += ["", "Counts: " + json.dumps({k: x["test"][k]["counts"] for k in x["test"]}), "",
              "Per unique 25-feature test-owned vector ((vector, binary label) units): " +
              json.dumps(x["test_per_unique_vector"]["units"]), ""]
        for tn in ("stream_tau", "run_tau"):
            for cl in ("clusters_hostpair_subattack_hour", "clusters_hostpair_only"):
                r = x["test_per_unique_vector"][tn][cl]
                L.append(f"- per vector, {tn}, {cl}: FPR {ci(r, 'fpr')} %, TPR {ci(r, 'tpr', False)}")
        L += ["", "| class2 | sub-attack | unseen in training | in validation | raw rows | detect raw [95 % CI] | "
                  "clusters | clean rows | detect clean |", "|---|---|---|---|---|---|---|---|---|"]
        for r in x["per_subattack"]:
            L.append(f"| {r['class2']} | {r['class1']} | {r['unseen_in_training_set']} | {r['in_validation_set']} | "
                     f"{r['raw_rows']} | {F4(r['detect_raw'])} [{F4(r['detect_raw_lo'])}, {F4(r['detect_raw_hi'])}] | "
                     f"{r['clusters']} | {r['clean_rows']} | {F4(r['detect_clean'])} |")
        L += ["", "Unseen summary: " + json.dumps(x["unseen_summary"]), ""]
        for h in x["per_host_pair"]:
            L += [f"Per host pair ({h['stream']}, stream tau): {h['host_pairs_with_ge_100_benign_rows']} host pairs "
                  f"with >= 100 benign test rows (of {h['host_pairs_total_with_benign_rows']}); {h['n_above_2pct']} "
                  f"above 2 %; median {P(h['median_fpr'])} %, max {P(h['max_fpr'])} %", "",
                  "| host pair | benign rows | FPR % |", "|---|---|---|"]
            L += [f"| {r['host_pair']} | {r['benign_rows']} | {P(r['fpr'])} |" for r in h["rows"]]
            L.append("")
        L += ["Per seed (stream tau of each seed): " + json.dumps(x["per_seed"]), "",
              "Over seeds: " + json.dumps(x.get("over_seeds")), "", "Irreducible: " + json.dumps(x["irreducible_25"]), ""]
    c = res.get("cic2025")
    if c:
        L += ["## CIC IIoT 2025 (A4b)", "", "Window counts (test): " + json.dumps(c["window_counts"]), "",
              "Taus: " + json.dumps(c["taus"]), "",
              "| tau | windows | FPR % [95 % CI] | TPR [95 % CI] | alarms / site-hour |", "|---|---|---|---|---|"]
        for tn, d in c["test_stream"].items():
            for mk, r in d.items():
                if mk == "per_class_non_empty":
                    continue
                aph = r.get("alarms_per_site_hour")
                aps = "" if aph is None else (f"{aph:.0f} [{r['alarms_per_site_hour_lo']:.0f}, "
                                              f"{r['alarms_per_site_hour_hi']:.0f}]")
                L.append(f"| {tn} | {mk} | {ci(r, 'fpr')} | {ci(r, 'tpr', False)} | {aps} |")
        L += ["", "Validation stream: " + json.dumps(c["val_stream"]), "",
              "Per class (non-empty test windows): " + json.dumps({k: v["per_class_non_empty"] for k, v in c["test_stream"].items()}),
              "", "Device-blocked summary: " + json.dumps(c["cic2025_dev"]["summary"]), ""]
    (OUTD / "tables_v8.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    log("tables: wrote tables_v8.md")


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "tables":
        cmd_tables()
    elif cmd in ("cic", "xiiotid"):
        cmd_analyze(cmd)
    else:
        raise SystemExit(__doc__)
