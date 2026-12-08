"""U4 - detector operating-point uncertainty (POST HOC UQ; uq/UQ_PLAN.md U4; DEVIATIONS D8, D11).

Inputs (read only; nothing is retrained or re-scored):
  posthoc/out/art_scores_{cic2025,xiiotid}_binary.npz  stored scores of the exported (attested) binary releases
                                                        (val / test / extra) and the deployed tau
  posthoc/out/extra_*_meta.npz, period_xiiotid.npy, rawmap_*.npz, train/cache/*.npz, data/cache/*.pkl
                                                        raw-row map, split masks and device / host-pair ids
  posthoc r3 code (r3_events.raw_clusters / vec_clusters, weights.events) imported read-only for the r3 unit and
  cluster definitions; train/p4metrics.threshold_at_fpr = the frozen 1 % rule.
Model:
  (a) cluster bootstrap (B draws, clusters resampled within benign / attack) of FPR and TPR at the deployed tau, per
      vector (registered unit), per event clean (occurrence-weighted stream) and, for X-IIoTID, the test-period stream;
  (b) per-site recalibration proxy: leave-one-device-group-out tau (frozen rule on the validation benign vectors of all
      other groups) -> tau shift and FPR on the held-out group's test benign events; own-site tau_g on the group's own
      validation benign vectors (groups with >= 100); bootstrap over groups for the across-group summaries.
No M (bootstrap only); the convergence check is a B-doubling check (D8).

python -I uq/u4_detector.py -> uq/out/u4_detector.json
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import uqcommon as U  # noqa: E402

sys.path.insert(0, str(U.P4 / "posthoc"))
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

import r3_events as E  # noqa: E402  (read-only use: cluster ids, events)
from common import OUT, build_rawmap, key_mask, p4data  # noqa: E402
from r3_common import clean_meta  # noqa: E402
from weights import events  # noqa: E402
import p4metrics  # noqa: E402  (frozen; train/ on sys.path via common)

MIN_N = 100
NORMAL = {"cic2025": "benign", "xiiotid": "Normal"}


def boot_rates(alarm, yb, w, cl, rng, B):
    ucl, inv = np.unique(cl, return_inverse=True)
    st = pd.Series(yb).groupby(inv).first().to_numpy()
    aw = np.bincount(inv, weights=alarm * w, minlength=len(ucl))
    nw = np.bincount(inv, weights=w, minlength=len(ucl))
    res = {}
    for lab, name in ((0, "fpr"), (1, "tpr")):
        idx = np.flatnonzero(st == lab)
        pt = aw[idx].sum() / nw[idx].sum()
        draw = idx[rng.integers(0, len(idx), size=(B, len(idx)))]
        bs = aw[draw].sum(1) / nw[draw].sum(1)
        res[name] = {"point": float(pt), "lo95": float(np.percentile(bs, 2.5)), "hi95": float(np.percentile(bs, 97.5)),
                     "boot_median": float(np.median(bs)), "n_clusters": int(len(idx)), "n_events": float(nw[idx].sum())}
    return res


_DS = {}


def group_keys(ds, rows_raw):
    """Device (CIC) or host pair (X-IIoTID) string for raw CSV rows."""
    import datasets as dsmod
    if ds not in _DS:
        _DS[ds] = dsmod.load(E.SRC[ds][0])
    D = _DS[ds]
    if ds == "cic2025":
        return D["X"]["device_name"].to_numpy()[rows_raw].astype(str)
    a, b = D["X"]["Scr_IP"].to_numpy()[rows_raw], D["X"]["Des_IP"].to_numpy()[rows_raw]
    return np.array([f"{x:.0f}>{y:.0f}" for x, y in zip(a, b)])


def tau_rule(scores):
    return float(p4metrics.threshold_at_fpr(scores)[0])


def analyse(ds, I, B, rng):
    src, var = E.SRC[ds]
    A = np.load(I.path(OUT / f"art_scores_{ds}_binary.npz"))
    for f in (OUT / f"extra_{ds}_meta.npz", OUT / f"rawmap_{src}__{var}.npz", p4data.cache_path(src, var)):
        I.path(f)
    if (OUT / f"period_{ds}.npy").exists():
        I.path(OUT / f"period_{ds}.npy")
    tau = np.float32(A["tau"])
    ev = events(ds)
    nrm = NORMAL[ds]
    allp = np.concatenate([A["test"], A["extra"]])
    rl = ev["raw_label"]
    yb_raw = (rl != nrm).astype(int)
    rcl = E.raw_clusters(ds)
    vcl = E.vec_clusters(ds)
    yb_vec = (ev["test_lab"] != nrm).astype(int)
    out = {"tau_deployed": float(tau)}
    # (a) cluster bootstrap at the deployed tau
    al_vec = (A["test"] > tau).astype(float)
    al_raw = (allp > tau).astype(float)
    m1 = ev["clean_test"]
    p1 = ev["pos"][m1]
    units = {"per_vector": boot_rates(al_vec, yb_vec, np.ones(len(yb_vec)), vcl, rng, B),
             "per_event_clean_stream": boot_rates(al_raw[p1], yb_raw[m1], np.ones(m1.sum()), rcl[m1], rng, B)}
    if ev["period"] is not None:
        mp = ev["period"] & (((ev["kind"] == 1) & np.isin(rl, ev["classes"])) | (ev["kind"] == 0))
        units["period_stream"] = boot_rates(al_raw[ev["pos"][mp]], yb_raw[mp], np.ones(mp.sum()), rcl[mp], rng, B)
    out["cluster_bootstrap_at_deployed_tau"] = units
    # (b) leave-one-group-out tau
    keep, s, lab = key_mask(ds)
    va = np.flatnonzero(keep & (s == 1))
    sv = A["val"]
    assert len(sv) == len(va)
    nm = lab[va] == nrm
    meta = clean_meta(src)
    g_val = group_keys(ds, meta["raw_row"][va[nm]])
    s_val = sv[nm].astype(np.float32)
    tau_re = tau_rule(s_val)
    out["frozen_rule_check"] = {"tau_recomputed_from_stored_val_scores": tau_re, "tau_deployed": float(tau),
                                "reproduces": bool(np.float32(tau_re) == tau)}
    rm = build_rawmap(src, var)
    mb = m1 & (yb_raw == 0)
    ma = m1 & (yb_raw == 1)
    g_tb = group_keys(ds, rm["raw_row"][mb])
    s_tb = allp[ev["pos"][mb]].astype(np.float32)
    g_ta = group_keys(ds, rm["raw_row"][ma])
    s_ta = allp[ev["pos"][ma]].astype(np.float32)
    groups = sorted(set(g_tb.tolist()) | set(g_val.tolist()))
    rows = []
    for g in groups:
        tb = s_tb[g_tb == g]
        vv = g_val == g
        if len(tb) < MIN_N and vv.sum() < MIN_N:
            continue
        r = {"group": g, "n_val_benign": int(vv.sum()), "n_test_benign_events": int(len(tb)),
             "n_test_attack_events": int((g_ta == g).sum())}
        if (~vv).sum() > 0:
            t_logo = tau_rule(s_val[~vv])
            r["tau_logo"] = t_logo
            r["tau_shift_logo"] = t_logo - float(tau)
            if len(tb) >= MIN_N:
                r["fpr_heldout_at_tau_logo"] = float((tb > np.float32(t_logo)).mean())
                r["fpr_heldout_at_tau_deployed"] = float((tb > tau).mean())
        if vv.sum() >= MIN_N:
            t_own = tau_rule(s_val[vv])
            r["tau_own"] = t_own
            r["tau_shift_own"] = t_own - float(tau)
            if len(tb) >= MIN_N:
                r["fpr_test_at_tau_own"] = float((tb > np.float32(t_own)).mean())
            ta = s_ta[g_ta == g]
            if len(ta) >= MIN_N:
                r["tpr_test_at_tau_own"] = float((ta > np.float32(t_own)).mean())
                r["tpr_test_at_tau_deployed"] = float((ta > tau).mean())
        rows.append(r)
    df = pd.DataFrame(rows)
    out["groups"] = rows
    out["n_groups_reported"] = len(rows)
    summ = {}
    for col in ("tau_shift_logo", "tau_shift_own", "fpr_heldout_at_tau_logo", "fpr_heldout_at_tau_deployed",
                "fpr_test_at_tau_own", "tpr_test_at_tau_own", "tpr_test_at_tau_deployed"):
        if col not in df:
            continue
        v = df[col].dropna().to_numpy(float)
        if len(v) == 0:
            continue
        bm = np.array([np.median(v[rng.integers(0, len(v), len(v))]) for _ in range(B)])
        d = {"n_groups": int(len(v)), "min": float(v.min()), "p10": float(np.percentile(v, 10)),
             "median": float(np.median(v)), "p90": float(np.percentile(v, 90)), "max": float(v.max()),
             "median_bootstrap_over_groups": U.summ(bm)}
        if col.startswith("fpr"):
            for thr in (0.02, 0.05):
                sh = np.array([np.mean(v[rng.integers(0, len(v), len(v))] > thr) for _ in range(B)])
                d[f"share_groups_fpr_gt_{thr}"] = float(np.mean(v > thr))
                d[f"share_groups_fpr_gt_{thr}_bootstrap"] = U.summ(sh)
        summ[col] = d
    out["across_group_summary"] = summ
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--B", type=int, default=U.B_DEFAULT)
    a = ap.parse_args()
    I = U.Inputs()
    I.path(U.P4 / "posthoc" / "r3_events.py")
    I.path(U.P4 / "posthoc" / "r3_common.py")
    I.path(U.P4 / "posthoc" / "common.py")
    I.path(U.P4 / "posthoc" / "weights.py")
    I.path(U.P4 / "train" / "p4metrics.py")
    I.path(U.P4 / "posthoc" / "out" / "r3" / "events_units.csv")
    res, res2 = {}, {}
    for ds in ("cic2025", "xiiotid"):
        res[ds] = analyse(ds, I, a.B, U.rng_for(4, 0))
        res2[ds] = analyse(ds, I, 2 * a.B, U.rng_for(4, 0))
        print(ds, "done", flush=True)
    r3 = pd.read_csv(U.P4 / "posthoc" / "out" / "r3" / "events_units.csv")
    r3x = r3[r3["threshold"].str.startswith("registered")][["dataset", "unit", "fpr", "fpr_lo", "fpr_hi", "tpr",
                                                             "tpr_lo", "tpr_hi"]].to_dict("records")
    conv = U.convergence({k: {kk: vv for kk, vv in v.items() if kk != "groups"} for k, v in res.items()},
                         {k: {kk: vv for kk, vv in v.items() if kk != "groups"} for k, v in res2.items()}, 0.01)
    conv["what"] = "B-doubling check (no M in U4): B vs 2B, every reported number"
    U.write("u4_detector.json", {
        "meta": U.meta("U4", I, a.B, None, extra_code=[U.P4 / "posthoc" / "r3_events.py"], notes=[
            "POST HOC UQ. Scores are the stored exported-release scores; no retraining, no re-scoring (D8).",
            "Groups: CIC = benign device; X-IIoTID = host pair. Min 100 validation benign vectors for an own-site tau, "
            "100 test benign events for a held-out FPR.",
            "Inference is conditional on the recorded test set; site = device / host pair is a PROXY for a plant site."]),
        "results": res, "r3_reference_events_units_registered_tau": r3x,
        "convergence_B_vs_2B": conv})


if __name__ == "__main__":
    main()
