"""POST HOC (paper 4, round 3; TRIAGE E2, R7 M2/M3, R1 M2/M5(b)). Operating point of the attested binary releases
in every evaluation unit, with FPR AND TPR side by side, cluster-bootstrap intervals and alarms per site-hour; and
the effect of the calibration unit of tau.

Units (round-1 weights.py; nothing new in the definitions):
  per vector         the registered unit (clean test vectors once each)
  per event, clean   raw rows of clean test vectors (multiplicity counted)
  ambiguous only     raw rows of removed label-conflict vectors (never in any split), each scored against its label
  incl. ambiguous    clean events + ambiguous rows weighted w; w = 0.2 (the test share; registered round-1 choice),
                     w = 1 (every raw row of the ambiguous vectors counted)
  period stream      X-IIoTID only: every raw row in its class's test period (round 1)
Intervals: cluster bootstrap B = 2,000, stratified by benign/attack. CIC: benign clusters = device (one benign capture
run, 38 devices), attack clusters = device x run; X-IIoTID: host pair x clock hour (L1 of r3_common). Raw rows get the
device / host pair / run / time of their own raw row.
Alarms per site-hour = FPR x benign rate (out/threshold.json: CIC 136,800 windows per site-hour = 38 devices x 3,600;
X-IIoTID 1,685.7 benign flows per active hour).
Calibration unit: tau of the release was set at 1 % FPR on unique validation vectors (frozen rule). For comparison,
tau_event = the same rule on validation clean raw events (each vector weighted by its multiplicity), computed from
validation scores only; its test operating point is reported. Removed conflict vectors belong to no split, so a
calibration that includes them cannot be done from validation data.

  python r3_events.py -> out/r3/events_units.csv, out/r3/events_calibration_unit.csv
"""
import json

import numpy as np
import pandas as pd

from r3_common import ALPHA_FPR, OUT, R3, clean_meta, key_mask, log, p4data
from common import build_rawmap
from weights import events

B = 2000
NORMAL = {"cic2025": "benign", "xiiotid": "Normal"}
SRC = {"cic2025": ("cic_iiot2025", "F_strict"), "xiiotid": ("x_iiotid", "B_noHostStats")}


def raw_clusters(ds):
    """Cluster code per RAW row of the variant (rawmap order)."""
    import datasets as dsmod
    src, var = SRC[ds]
    rm = build_rawmap(src, var)
    D = dsmod.load(src)
    rr = rm["raw_row"]
    if ds == "cic2025":
        dev = D["X"]["device_name"].to_numpy()[rr]
        df = pd.DataFrame({"d": dev, "r": np.where(rm["raw_label"] == "benign", "benign", rm["raw_fine"])})
    else:
        a, b = D["X"]["Scr_IP"].to_numpy()[rr], D["X"]["Des_IP"].to_numpy()[rr]
        t = rm["raw_time"]
        df = pd.DataFrame({"a": a, "b": b, "r": rm["raw_fine"], "h": np.where(np.isfinite(t), np.floor(t / 3600), -1)})
    return pd.factorize(pd.util.hash_pandas_object(df, index=False).to_numpy())[0]


def vec_clusters(ds):
    """Cluster code per clean TEST vector (test order), same definition as raw_clusters."""
    m = clean_meta(SRC[ds][0])
    keep, s, lab = key_mask(ds)
    te = np.flatnonzero(keep & (s == 2))
    if ds == "cic2025":
        df = pd.DataFrame({"d": m["host"][te], "r": np.where(lab[te] == "benign", "benign", m["run_name"][te])})
    else:
        t = m["time"][te]
        df = pd.DataFrame({"p": m["host"][te], "r": m["run_name"][te],
                           "h": np.where(np.isfinite(t), np.floor(t / 3600), -1)})
    return pd.factorize(pd.util.hash_pandas_object(df, index=False).to_numpy())[0]


def boot_rates(alarm, yb, w, cl, rng):
    """Weighted FPR, TPR and cluster-bootstrap percentile intervals (clusters nested in yb)."""
    ucl, inv = np.unique(cl, return_inverse=True)
    st = pd.Series(yb).groupby(inv).first().to_numpy()
    aw = np.bincount(inv, weights=alarm * w, minlength=len(ucl))
    nw = np.bincount(inv, weights=w, minlength=len(ucl))
    res = {}
    for lab, name in ((0, "fpr"), (1, "tpr")):
        idx = np.flatnonzero(st == lab)
        if nw[idx].sum() == 0:
            continue
        pt = aw[idx].sum() / nw[idx].sum()
        draw = idx[rng.integers(0, len(idx), size=(B, len(idx)))]
        bs = aw[draw].sum(1) / nw[draw].sum(1)
        res[name] = pt
        res[f"{name}_lo"], res[f"{name}_hi"] = float(np.percentile(bs, 2.5)), float(np.percentile(bs, 97.5))
        res[f"{name}_n_clusters"] = int(len(idx))
        res[f"{name}_n_events"] = float(nw[idx].sum())
    return res


def wquant_tau(s0, w0, alpha):
    """Smallest score t among validation Normal scores with weighted share(s > t) <= alpha (frozen rule, weighted)."""
    o = np.argsort(s0)
    ss, ww = s0[o], w0[o]
    above = ww.sum() - np.cumsum(ww)          # weight strictly above ss[i] if no ties
    # handle ties: weight strictly above value v = total - cumsum at the last index of v
    _, idx_last = np.unique(ss[::-1], return_index=True)
    idx_last = len(ss) - 1 - idx_last
    vals = ss[idx_last]
    share = above[idx_last] / ww.sum()
    ok = share <= alpha
    return float(vals[ok].min())


def main():
    rng = np.random.default_rng(20261203)
    thr = json.loads((OUT / "threshold.json").read_text())
    rows, cal = [], []
    for ds in ("cic2025", "xiiotid"):
        A = np.load(OUT / f"art_scores_{ds}_binary.npz")
        tau = float(A["tau"])
        ev = events(ds)
        nrm = NORMAL[ds]
        rate = thr["datasets"][ds]["false_alarms_per_hour"]["benign_events_per_hour"]
        allp = np.concatenate([A["test"], A["extra"]])
        rl = ev["raw_label"]
        yb_raw = (rl != nrm).astype(int)
        rcl = raw_clusters(ds)
        vcl = vec_clusters(ds)
        te_lab = ev["test_lab"]
        yb_vec = (te_lab != nrm).astype(int)

        def unit_rows(t, tag):
            out = []
            al_vec = (A["test"] > np.float32(t)).astype(float)
            r = boot_rates(al_vec, yb_vec, np.ones(len(yb_vec)), vcl, rng)
            out.append(("per vector", r))
            al_raw = (allp > np.float32(t)).astype(float)
            m1, m2 = ev["clean_test"], ev["amb"]
            p1, p2 = ev["pos"][m1], ev["pos"][m2]
            out.append(("per event, clean", boot_rates(al_raw[p1], yb_raw[m1], np.ones(m1.sum()), rcl[m1], rng)))
            out.append(("ambiguous only", boot_rates(al_raw[p2], yb_raw[m2], np.ones(m2.sum()), rcl[m2], rng)))
            for w in (0.2, 1.0):
                al = np.concatenate([al_raw[p1], al_raw[p2]])
                yy = np.concatenate([yb_raw[m1], yb_raw[m2]])
                ww = np.concatenate([np.ones(m1.sum()), np.full(m2.sum(), w)])
                cc = np.concatenate([rcl[m1], rcl[m2]])
                out.append((f"incl. ambiguous (w = {w:g})", boot_rates(al, yy, ww, cc, rng)))
            if ev["period"] is not None:
                mp = ev["period"] & (((ev["kind"] == 1) & np.isin(rl, ev["classes"])) | (ev["kind"] == 0))
                pp = ev["pos"][mp]
                out.append(("period stream", boot_rates(al_raw[pp], yb_raw[mp], np.ones(mp.sum()), rcl[mp], rng)))
            for unit, r in out:
                row = {"dataset": ds, "threshold": tag, "tau": t, "unit": unit, **r,
                       "alarms_per_site_hour": r.get("fpr", np.nan) * rate,
                       "alarms_per_site_hour_lo": r.get("fpr_lo", np.nan) * rate,
                       "alarms_per_site_hour_hi": r.get("fpr_hi", np.nan) * rate, "benign_rate_per_hour": rate}
                rows.append(row)
            return out

        reg = unit_rows(tau, "registered tau (unique validation vectors)")
        # cross-check against round 1 (threshold.json)
        t1 = thr["datasets"][ds]["at_tau"]
        chk = {"per vector": t1["per_vector"], "per event, clean": t1["per_event_clean"],
               "incl. ambiguous (w = 0.2)": t1["per_event_all"]}
        for unit, r in reg:
            if unit in chk:
                assert abs(r["fpr"] - chk[unit]["fpr"]) < 1e-9 and abs(r["tpr"] - chk[unit]["tpr"]) < 1e-9, (ds, unit)
        # calibration on validation raw events
        keep, s, lab = key_mask(ds)
        rm = build_rawmap(*SRC[ds])
        va = np.flatnonzero(keep & (s == 1))
        mult = np.bincount(rm["vid"][rm["kind"] == 0], minlength=len(lab))[va].astype(float)
        nm = lab[va] == nrm
        sv = A["val"]
        tau_ev = wquant_tau(sv[nm], mult[nm], ALPHA_FPR)
        tau_vec = wquant_tau(sv[nm], np.ones(nm.sum()), ALPHA_FPR)
        cal.append({"dataset": ds, "tau_registered": tau, "tau_vector_rule_recomputed": tau_vec,
                    "tau_event_calibrated": tau_ev,
                    "val_fpr_per_vector_at_tau": float((sv[nm] > np.float32(tau)).mean()),
                    "val_fpr_per_event_at_tau": float((mult[nm] * (sv[nm] > np.float32(tau))).sum() / mult[nm].sum()),
                    "val_fpr_per_vector_at_tau_event": float((sv[nm] > np.float32(tau_ev)).mean()),
                    "val_fpr_per_event_at_tau_event": float((mult[nm] * (sv[nm] > np.float32(tau_ev))).sum()
                                                            / mult[nm].sum()),
                    "val_normal_vectors": int(nm.sum()), "val_normal_events": float(mult[nm].sum())})
        unit_rows(tau_ev, "tau_event (validation raw events, post hoc)")
        log(f"events {ds}: tau {tau:.4f}, tau_event {tau_ev:.4f}")
    E = pd.DataFrame(rows)
    E.to_csv(R3 / "events_units.csv", index=False)
    pd.DataFrame(cal).to_csv(R3 / "events_calibration_unit.csv", index=False)
    pd.set_option("display.width", 300)
    print(E[["dataset", "threshold", "unit", "fpr", "fpr_lo", "fpr_hi", "fpr_n_clusters", "tpr", "tpr_lo", "tpr_hi",
             "tpr_n_clusters", "alarms_per_site_hour", "alarms_per_site_hour_lo", "alarms_per_site_hour_hi"]]
          .round(4).to_string())
    print(pd.DataFrame(cal).round(5).to_string())


if __name__ == "__main__":
    main()
