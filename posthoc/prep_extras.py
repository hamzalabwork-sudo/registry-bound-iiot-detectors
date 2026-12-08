"""POST HOC. Build, per dataset key, the extra feature vectors that the occurrence-weighted re-scoring needs besides the
registered test split, and the per-raw-row bookkeeping to weight them.

Per key (registered keys of train/p4data.DATASETS):
  extra vectors = (a) every removed label-conflict ("ambiguous") vector of the audit variant,
                  (b) clean vectors of classes the key does not use (e.g. Edge Password/XSS/Uploading),
                  (c) chronological keys only: clean TRAIN/VAL vectors of the key that recur (as raw rows) inside the
                      test period of their class (so a per-event test stream can be scored, see weights.py).
Writes out/extra_<key>.npz (X only; shipped to the GPU host) and out/extra_<key>_meta.npz (local bookkeeping).

  python prep_extras.py
"""
import numpy as np

from common import DATASETS, OUT, SRC_OF, build_rawmap, key_mask, p4data

KEYS = ["xiiotid", "xiiotid_random", "edge8", "edge8_noseq", "cic2025", "cic2025_time"]


def period_key(rm, cache_rr):
    """Audit order key per raw row: (time with NaN -> +inf, raw row id); returns a sortable float pair array."""
    t = rm.get("raw_time")
    if t is None:
        return None
    return np.nan_to_num(t, nan=np.inf)


def main():
    for key in KEYS:
        src, var = SRC_OF[key]
        rm = build_rawmap(src, var)
        cz = np.load(p4data.cache_path(src, var), allow_pickle=False)
        keep, s, lab = key_mask(key)
        classes = sorted(set(lab[keep].tolist()))
        n_amb = len(rm["amb_X"])
        excl = np.flatnonzero(~keep)                       # clean vectors of classes outside the key
        rec = np.zeros(0, np.int64)
        tests_cut = {}
        chrono = DATASETS[key]["split"] == "time_per_class"
        if chrono:
            t = np.nan_to_num(rm["raw_time"], nan=np.inf)
            rr = rm["raw_row"]
            # clean vector -> its first raw occurrence (audit keeps the earliest by (time, raw row))
            kind, vid = rm["kind"], rm["vid"]
            # cut per class = earliest (time, raw row) among the class's TEST vectors' first occurrences
            first_t = np.full(len(lab), np.inf)
            first_r = np.full(len(lab), np.iinfo(np.int64).max)
            m = kind == 0
            order = np.lexsort((rr[m], t[m]))
            v_sorted = vid[m][order]
            _, fi = np.unique(v_sorted, return_index=True)
            vv = v_sorted[fi]
            first_t[vv] = t[m][order][fi]
            first_r[vv] = rr[m][order][fi]
            in_period = np.zeros(len(rr), bool)
            for c in classes:
                tv = np.flatnonzero(keep & (lab == c) & (s == 2))
                j = tv[np.lexsort((first_r[tv], first_t[tv]))[0]]
                ct, cr = first_t[j], first_r[j]
                tests_cut[c] = [float(ct), int(cr)]
                rowc = rm["raw_label"] == c
                in_period |= rowc & ((t > ct) | ((t == ct) & (rr >= cr)))
            rv = vid[in_period & (kind == 0)]
            rv = np.unique(rv)
            rec = rv[keep[rv] & (s[rv] != 2)]
            np.save(OUT / f"period_{key}.npy", in_period)
        X = np.vstack([rm["amb_X"], cz["X"][excl], cz["X"][rec]]).astype(np.float64)
        np.savez_compressed(OUT / f"extra_{key}.npz", X=X)
        np.savez_compressed(OUT / f"extra_{key}_meta.npz", n_amb=n_amb, excl_idx=excl, rec_idx=rec,
                            classes=np.array(classes, dtype=str))
        print(key, "extra rows", len(X), "(ambiguous", n_amb, "excluded-class", len(excl), "recurring", len(rec), ")",
              "cut" if chrono else "", tests_cut if chrono else "", flush=True)


if __name__ == "__main__":
    main()
