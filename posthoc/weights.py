"""POST HOC (R1 M3, R4 M1, R7 M3). Occurrence-weighted ("per event") evaluation on the RAW rows.

Every raw row of an audit variant maps either to one clean vector (which lies in exactly one split) or to one removed
label-conflict ("ambiguous") vector (common.build_rawmap). Given a model's predictions on the registered test split
(cache order) and on the extra vectors of prep_extras.py, this module scores raw rows:

  per_vector       the registered unit: every clean test vector once (reproduces the registered metric)
  per_event_clean  raw rows whose vector is a clean TEST vector, each raw row counted (weight = multiplicity)
  ambiguous        all raw rows of removed conflict vectors whose raw label is one of the key's classes, each scored
                   against ITS OWN raw label (these vectors were never in any split, so the model never saw them);
                   the irreducible error is reported: for every conflict vector, the rows not carrying the vector's
                   majority label (multiclass) / majority binary label (binary) are wrong under ANY decision rule
  per_event_all    per_event_clean + the ambiguous raw rows weighted by 0.2 (the test share of a 60/20/20 split, as if
                   conflict vectors had been split like the clean ones) -- the per-event estimate for the gateway
  excluded_classes raw rows of classes the key does not model (Edge: DDoS_ICMP, Fingerprinting, Password, XSS,
                   Uploading; DDoS_UDP/MITM are column-misaligned and not scorable): binary detection only
  period           chronological keys only (xiiotid, cic2025_time): every raw row whose own position (time, raw row)
                   lies in the test period of its class -- clean test vectors, train/val vectors recurring in that
                   period, and ambiguous vectors -- i.e. the raw test-period stream a gateway would have seen
"""
import numpy as np
import pandas as pd
from sklearn.metrics import f1_score

from common import OUT, SRC_OF, build_rawmap, key_mask

AMB_TEST_SHARE = 0.2
_EV = {}


def events(key):
    """Per raw row of the variant: position in the concatenated prediction array [test (cache order), extra] or -1,
    raw label, and group flags."""
    if key in _EV:
        return _EV[key]
    src, var = SRC_OF[key]
    rm = build_rawmap(src, var)
    keep, s, lab = key_mask(key)
    meta = np.load(OUT / f"extra_{key}_meta.npz", allow_pickle=False)
    classes = meta["classes"].tolist()
    n_amb = int(meta["n_amb"])
    excl, rec = meta["excl_idx"], meta["rec_idx"]
    te = np.flatnonzero(keep & (s == 2))
    n_test = len(te)
    pos_clean = np.full(len(lab), -1, np.int64)
    pos_clean[te] = np.arange(n_test)
    pos_clean[excl] = n_test + n_amb + np.arange(len(excl))
    pos_clean[rec] = n_test + n_amb + len(excl) + np.arange(len(rec))
    kind, vid = rm["kind"], rm["vid"]
    pos = np.where(kind == 0, pos_clean[np.where(kind == 0, vid, 0)], n_test + vid)
    clean_test = (kind == 0) & (pos >= 0) & (pos < n_test)
    raw_lab = rm["raw_label"]
    in_scope = np.isin(raw_lab, classes)
    ev = {"pos": pos, "raw_label": raw_lab, "kind": kind, "vid": vid, "classes": classes, "n_test": n_test,
          "clean_test": clean_test, "amb": (kind == 1) & in_scope, "amb_out": (kind == 1) & ~in_scope,
          "excl": (kind == 0) & ~keep[np.where(kind == 0, vid, 0)], "test_idx": te, "test_lab": lab[te], "fine": rm.get("raw_fine")}
    pf = OUT / f"period_{key}.npy"
    ev["period"] = np.load(pf) if pf.exists() else None
    _EV[key] = ev
    return ev


def _binary(alarm, yb, w):
    w = w.astype(np.float64)
    neg, pos = yb == 0, yb == 1
    return {"fpr": float((w * alarm)[neg].sum() / w[neg].sum()) if w[neg].sum() > 0 else None,
            "tpr": float((w * alarm)[pos].sum() / w[pos].sum()) if w[pos].sum() > 0 else None,
            "n_normal_events": float(w[neg].sum()), "n_attack_events": float(w[pos].sum())}


def evaluate(key, task, pred_test, pred_extra, tau=None, normal="Normal", by_class=True):
    """pred_*: binary -> score arrays (alarm iff score > tau); multiclass -> class indices (key class order)."""
    ev = events(key)
    classes = ev["classes"]
    allp = np.concatenate([pred_test, pred_extra])
    rl = ev["raw_label"]
    yb_raw = (rl != normal).astype(int)
    res = {}
    if task == "binary":
        alarm_all = allp > np.float32(tau)
    groups = {"per_event_clean": ev["clean_test"], "ambiguous": ev["amb"]}
    if ev["period"] is not None:
        groups["period"] = ev["period"] & (((ev["kind"] == 1) & np.isin(rl, classes)) | (ev["kind"] == 0))
    for g, m in groups.items():
        p = ev["pos"][m]
        assert (p >= 0).all(), (key, g, int((p < 0).sum()))
        w = np.ones(int(m.sum()))
        if task == "binary":
            r = _binary(alarm_all[p], yb_raw[m], w)
            if by_class:
                r["detection_by_class"] = {c: float(alarm_all[p][rl[m] == c].mean()) for c in classes
                                           if c != normal and (rl[m] == c).any()}
        else:
            yi = np.array([classes.index(c) for c in rl[m]])
            pr = allp[p]
            r = {"macro_f1": float(f1_score(yi, pr, labels=sorted(set(yi.tolist())), average="macro",
                                            zero_division=0)),
                 "accuracy": float((yi == pr).mean()),
                 "fpr_normal_to_any_attack": float((pr[rl[m] == normal] != classes.index(normal)).mean())
                 if (rl[m] == normal).any() else None, "n_events": int(m.sum())}
        res[g] = r
    # per-vector (registered unit)
    te_lab = np.array([classes.index(c) for c in ev["test_lab"]])
    if task == "binary":
        res["per_vector"] = _binary(pred_test > np.float32(tau), (np.array(classes)[te_lab] != normal).astype(int),
                                    np.ones(len(te_lab)))
    else:
        res["per_vector"] = {"macro_f1": float(f1_score(te_lab, pred_test, labels=sorted(set(te_lab.tolist())),
                                                        average="macro", zero_division=0))}
    # combined: clean test raw rows + 0.2 x ambiguous raw rows
    m1, m2 = ev["clean_test"], ev["amb"]
    p = np.concatenate([ev["pos"][m1], ev["pos"][m2]])
    w = np.concatenate([np.ones(int(m1.sum())), np.full(int(m2.sum()), AMB_TEST_SHARE)])
    lab_c = np.concatenate([rl[m1], rl[m2]])
    if task == "binary":
        res["per_event_all"] = _binary(alarm_all[p], (lab_c != normal).astype(int), w)
        # irreducible binary error on the ambiguous rows
        a = pd.DataFrame({"v": ev["vid"][m2], "yb": yb_raw[m2]})
        cnt = a.groupby(["v", "yb"]).size().unstack(fill_value=0)
        res["ambiguous"]["irreducible_binary_error_rows"] = int(cnt.min(axis=1).sum()) if cnt.shape[1] == 2 else 0
        res["ambiguous"]["rows"] = int(m2.sum())
        mo = ev["amb_out"] | ev["excl"]
        if mo.any():
            po = ev["pos"][mo]
            ok = po >= 0
            res["excluded_classes"] = {c: {"raw_rows": int((rl[mo] == c).sum()),
                                           "detected_at_tau": float(alarm_all[po[ok & (rl[mo] == c)]].mean())
                                           if (ok & (rl[mo] == c)).any() else None}
                                       for c in sorted(set(rl[mo]))}
    else:
        yi = np.array([classes.index(c) for c in lab_c])
        pr = allp[p]
        res["per_event_all"] = {"macro_f1": float(f1_score(yi, pr, labels=sorted(set(yi.tolist())), average="macro",
                                                           sample_weight=w, zero_division=0))}
        a = pd.DataFrame({"v": ev["vid"][m2], "y": rl[m2]})
        cnt = a.groupby(["v", "y"]).size().unstack(fill_value=0)
        res["ambiguous"]["irreducible_error_rows"] = int((cnt.sum(1) - cnt.max(1)).sum())
        res["ambiguous"]["rows"] = int(m2.sum())
    return res
