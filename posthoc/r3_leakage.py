"""POST HOC (paper 4, round 3; TRIAGE E1, R7 M1, R1 M3). Near-copy (temporal-adjacency) leakage on every split.

For every TEST clean vector (kept occurrence = cache raw_row, the row the audit kept), the time gap to the nearest
TRAINING clean vector of the same group, for three group definitions:

  CIC IIoT 2025   a: same device AND same capture run (label4)      [R7's definition]
                  b: same device, any run                           (label-free)
                  c: same capture run, any device
  X-IIoTID        a: same host pair (Scr_IP, Des_IP) AND same sub-attack (class1)   [R7 used the class]
                  b: same host pair, any label                      (label-free)
                  c: same sub-attack, any host pair
  Edge-IIoTset    not computable: frame.time keeps only hh:mm:ss (month/day lost); reported as such, with the
                  round-1 tcp.seq/ack memorisation figure and the 1-NN probe instead

Shares of test rows with such a training row within 1 s, 5 s and 60 s; median gap. CIC windows are 1-s windows, so
"within 1 s" means the adjacent window; X-IIoTID Timestamps have 1-s resolution, so "within 1 s" includes the same
second. Rows without a Timestamp (X-IIoTID) are counted separately and left out of the shares.

1-NN (round-1 nn_probe.py method: frozen Prep fitted on train, Euclidean in model-input space) on the random keys
and, for contrast, every CIC/X-IIoTID key: (i) all training rows (reproduces out/nn_probe.json); (ii) excluding, for
each test row, the training rows of the same label-free group (b) within +-5 s; (iii) within +-60 s. A large drop from
(i) to (ii) means the 1-NN score is carried by temporally adjacent near-copies.

  python r3_leakage.py -> out/r3/leakage_adjacency.csv, out/r3/leakage_nn1.csv
"""
import json
import sys

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import f1_score

from r3_common import KEYS, OUT, R3, clean_meta, key_mask, log, p4data

GROUPS = {"a": ("host", "run"), "b": ("host",), "c": ("run",)}


def gaps(meta, tr, te, cols):
    """Nearest |t_test - t_train| within the same group (np.inf if none)."""
    g = pd.util.hash_pandas_object(pd.DataFrame({c: meta[c] for c in cols}), index=False).to_numpy()
    t = meta["time"]
    out = np.full(len(te), np.inf)
    dtr = pd.DataFrame({"g": g[tr], "t": t[tr]}).dropna().sort_values(["g", "t"])
    grp = {k: v.to_numpy() for k, v in dtr.groupby("g").t}
    dte = pd.DataFrame({"g": g[te], "t": t[te], "i": np.arange(len(te))})
    for k, d in dte.groupby("g"):
        if k not in grp:
            continue
        a = grp[k]
        tt = d.t.to_numpy()
        ok = np.isfinite(tt)
        p = np.searchsorted(a, tt[ok])
        lo = np.abs(tt[ok] - a[np.clip(p - 1, 0, len(a) - 1)])
        hi = np.abs(a[np.clip(p, 0, len(a) - 1)] - tt[ok])
        out[d.i.to_numpy()[ok]] = np.minimum(lo, hi)
    return out


def exclusion_ranges(meta, tr, te, W):
    """For each test row: the positions (in train order) of training rows of the same label-free group within +-W s."""
    g = meta["host"]
    t = meta["time"]
    order = np.lexsort((t[tr], g[tr]))           # train rows sorted by (group, time)
    gs, ts = g[tr][order], t[tr][order]
    key_s = pd.DataFrame({"g": gs, "t": ts})
    starts = {}
    for k, idx in key_s.groupby("g").indices.items():
        starts[k] = (idx.min(), idx.max() + 1)
    lo = np.zeros(len(te), np.int64)
    hi = np.zeros(len(te), np.int64)
    for i, (gg, tt) in enumerate(zip(g[te], t[te])):
        if gg not in starts or not np.isfinite(tt):
            continue
        a, b = starts[gg]
        lo[i] = a + np.searchsorted(ts[a:b], tt - W - 1e-6, side="left")
        hi[i] = a + np.searchsorted(ts[a:b], tt + W + 1e-6, side="right")
    return order, lo, hi


def nn1(Xte, Xtr, excl=None, chunk=512):
    Rt = torch.from_numpy(Xtr.astype(np.float64))
    rn = (Rt * Rt).sum(1)
    idx = np.empty(len(Xte), np.int64)
    for i in range(0, len(Xte), chunk):
        q = torch.from_numpy(Xte[i:i + chunk].astype(np.float64))
        d2 = (q * q).sum(1)[:, None] + rn[None, :] - 2 * q @ Rt.T
        if excl is not None:
            order, lo, hi = excl
            L, H = lo[i:i + chunk], hi[i:i + chunk]
            cnt = H - L
            if cnt.sum():
                rows = np.repeat(np.arange(len(L)), cnt)
                cols = order[np.concatenate([np.arange(a, b) for a, b in zip(L, H) if b > a])]
                d2[torch.from_numpy(rows), torch.from_numpy(cols)] = np.inf
        idx[i:i + chunk] = d2.argmin(1).numpy()
    return idx


def _from_probe(nnp, key, note):
    q = nnp[key]
    return {"key": key, "exclusion": note, "train_rows_excluded_per_test_row_mean": 0.0,
            "nn1_multiclass_macro_f1": q["nn1_multiclass_macro_f1"], "nn1_binary_macro_f1": q["nn1_binary_macro_f1"],
            "nn1_binary_fpr": q["nn1_binary_fpr"], "nn1_binary_tpr": q["nn1_binary_tpr"],
            "nn_probe_json_multiclass": q["nn1_multiclass_macro_f1"], "nn_probe_json_binary": q["nn1_binary_macro_f1"]}


def main():
    torch.set_num_threads(8)
    keys = sys.argv[1:] or KEYS
    nnp = json.loads((OUT / "nn_probe.json").read_text())
    adj_rows, nn_rows = [], []
    pa, pn = R3 / "leakage_adjacency.csv", R3 / "leakage_nn1.csv"
    if pa.exists() and sys.argv[1:]:
        adj_rows = pd.read_csv(pa).to_dict("records")
        adj_rows = [r for r in adj_rows if r["key"] not in keys]
        nn_rows = [r for r in pd.read_csv(pn).to_dict("records") if r["key"] not in keys] if pn.exists() else []
    for key in keys:
        spec = p4data.DATASETS[key]
        keep, s, lab = key_mask(key)
        tr, te = np.flatnonzero(keep & (s == 0)), np.flatnonzero(keep & (s == 2))
        if spec["src"] not in ("cic_iiot2025", "x_iiotid"):
            adj_rows.append({"key": key, "split": spec["split"], "group": "n/a", "n_test": len(te),
                             "note": "Edge-IIoTset: frame.time keeps hh:mm:ss only (month/day lost); not computable"})
            nn_rows.append(_from_probe(nnp, key, "none (out/nn_probe.json; no time for exclusion)"))
            pd.DataFrame(nn_rows).to_csv(pn, index=False)
            log(f"leakage {key}: adjacency not computable (no usable time)")
            continue
        meta = clean_meta(spec["src"])
        for gname, cols in GROUPS.items():
            gp = gaps(meta, tr, te, cols)
            has_t = np.isfinite(meta["time"][te])
            gpv = gp[has_t]
            adj_rows.append({"key": key, "split": spec["split"], "group": gname, "group_cols": "+".join(cols),
                             "n_test": len(te), "n_test_no_time": int((~has_t).sum()),
                             "share_le_1s": float((gpv <= 1.0 + 1e-6).mean()),
                             "share_le_2s": float((gpv <= 2.0 + 1e-6).mean()),
                             "share_le_5s": float((gpv <= 5.0 + 1e-6).mean()),
                             "share_le_60s": float((gpv <= 60.0 + 1e-6).mean()),
                             "median_gap_s": float(np.median(gpv)),
                             "share_no_train_row_in_group": float(np.isinf(gpv).mean())})
        pd.DataFrame(adj_rows).to_csv(pa, index=False)
        log(f"leakage adjacency {key}: " + ", ".join(f"{r['group']} {r['share_le_1s']:.3f}/{r['share_le_5s']:.3f}"
                                                   for r in adj_rows if r["key"] == key))
        # 1-NN with and without the temporal neighbourhood (recomputed only where the +-60 s label-free
        # neighbourhood holds training rows for >= 1 % of test rows; otherwise exclusion changes nothing)
        b60 = [r["share_le_60s"] for r in adj_rows if r["key"] == key and r["group"] == "b"][0]
        if b60 < 0.01:
            nn_rows.append(_from_probe(nnp, key, f"none (out/nn_probe.json; ±60 s neighbourhood empty for "
                                                 f"{100 * (1 - b60):.1f} % of test rows, exclusion not run)"))
            pd.DataFrame(nn_rows).to_csv(pn, index=False)
            continue
        D = p4data.load(key, parts=("train", "test"))
        prep = p4data.Prep().fit(D["X_train"], D["features"], D["kinds"])
        Xtr, Xte = prep.transform(D["X_train"]), prep.transform(D["X_test"])
        ytr, yte, ni = D["y_train"], D["y_test"], D["normal_index"]
        for W in (None, 5.0, 60.0):
            ex = exclusion_ranges(meta, tr, te, W) if W is not None else None
            j = nn1(Xte, Xtr, ex)
            pred = ytr[j]
            ybt, ybp = (yte != ni).astype(int), (pred != ni).astype(int)
            r = {"key": key, "exclusion": "none" if W is None else f"same group (b) within ±{W:.0f} s",
                 "train_rows_excluded_per_test_row_mean": 0.0 if ex is None else float((ex[2] - ex[1]).mean()),
                 "nn1_multiclass_macro_f1": float(f1_score(yte, pred, labels=sorted(set(yte.tolist())),
                                                           average="macro", zero_division=0)),
                 "nn1_binary_macro_f1": float(f1_score(ybt, ybp, average="macro")),
                 "nn1_binary_fpr": float(ybp[ybt == 0].mean()), "nn1_binary_tpr": float(ybp[ybt == 1].mean()),
                 "nn_probe_json_multiclass": nnp.get(key, {}).get("nn1_multiclass_macro_f1"),
                 "nn_probe_json_binary": nnp.get(key, {}).get("nn1_binary_macro_f1")}
            nn_rows.append(r)
            pd.DataFrame(nn_rows).to_csv(pn, index=False)
            log(f"leakage nn1 {key} excl={W}: multi {r['nn1_multiclass_macro_f1']:.4f} bin "
                f"{r['nn1_binary_macro_f1']:.4f} (nn_probe.json {r['nn_probe_json_multiclass']}, "
                f"{r['nn_probe_json_binary']}); excluded/test row {r['train_rows_excluded_per_test_row_mean']:.1f}")


if __name__ == "__main__":
    main()
