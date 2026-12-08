"""POST HOC (R1 M4, R4 M4, TRIAGE D5). Operating points of the three exported (attested) binary CNNs:

  * test FPR/TPR at the attested tau and at argmax (score > 0), per vector (registered unit) and per event
    (occurrence-weighted, weights.py: clean test raw rows; and incl. 0.2 x ambiguous raw rows)
  * validation FPR per vector and per event at tau (tau was calibrated per vector)
  * the tau shift that halves the test TPR (smallest tau' with TPR(tau') <= TPR(tau)/2), and the FPR there
  * the tau shift that halves per-class detection for the weakest classes
  * operational false alarms per hour per site = FPR x benign event rate, with the benign event rate derived from
    the capture where possible (X-IIoTID: Normal flows per active clock-hour of the Timestamp column; Edge-IIoTset:
    Normal packets over the clock span of frame.time, month/day lost, single-day assumption; CIC IIoT 2025: 3,600
    one-second windows per device-hour by construction, 38 benign devices)

  python threshold.py -> out/threshold.json
"""
import numpy as np
import pandas as pd

from common import OUT, build_rawmap, jdump, key_mask, p4data
from weights import evaluate, events

NORMAL = {"xiiotid": "Normal", "edge8": "Normal", "cic2025": "benign"}


def halving_shift(s, yb, tau):
    """Smallest tau' >= tau with TPR(tau') <= TPR(tau)/2 (alarm iff s > tau')."""
    sp = np.sort(s[yb == 1])
    t0 = float((sp > tau).mean())
    target = t0 / 2
    # TPR(t) = #(sp > t)/n; need #(sp > t) <= target*n -> t >= sp[n - floor(target*n) - 1]
    n = len(sp)
    k = int(np.floor(target * n))
    tprime = float(sp[n - k - 1])
    return tprime, t0, float((sp > tprime).mean())


def rates():
    out = {}
    rm = build_rawmap("x_iiotid", "B_noHostStats")
    t = rm["raw_time"][(rm["raw_label"] == "Normal") & np.isfinite(rm["raw_time"])]
    h = np.floor(t / 3600)
    vc = pd.Series(h).value_counts()
    out["xiiotid"] = {"unit": "flow (Zeek/Argus row)", "normal_raw_rows": int(len(t)),
                      "active_clock_hours": int(len(vc)), "normal_per_active_hour_mean": float(len(t) / len(vc)),
                      "normal_per_active_hour_median": float(vc.median()),
                      "span_hours": float((t.max() - t.min()) / 3600),
                      "source": "X-IIoTID Timestamp of raw Normal rows (posthoc/out/rawmap_x_iiotid__B_noHostStats.npz)"}
    out["edge8"] = {"unit": "packet", "normal_raw_rows": 1615643, "clock_span_hours": round((83429 - 4967) / 3600, 2),
                    "normal_per_hour_single_day_assumption": 1615643 / ((83429 - 4967) / 3600),
                    "source": "frame.time of the 1,615,643 raw Normal rows of DNN-EdgeIIoT-dataset.csv: year and "
                              "hh:mm:ss only (01:22:47 to 23:10:29); month/day lost, so the rate assumes one day"}
    out["cic2025"] = {"unit": "one device's 1-s window", "normal_per_device_hour": 3600, "benign_devices": 38,
                      "normal_per_site_hour": 3600 * 38,
                      "source": "benign capture = 136,800 raw windows = 38 devices x 3,600 s (DATA_AUDIT.md sec. 5; "
                                "rawmap_cic_iiot2025__F_strict.npz)"}
    return out


def val_per_event(ds, sval, tau):
    keep, s, lab = key_mask(ds)
    spec = p4data.DATASETS[ds]
    rm = build_rawmap(spec["src"], spec["variant"])
    va = np.flatnonzero(keep & (s == 1))
    mult = np.bincount(rm["vid"][rm["kind"] == 0], minlength=len(lab))[va]
    nm = lab[va] == NORMAL[ds]
    al = sval > np.float32(tau)
    return {"per_vector_fpr": float(al[nm].mean()), "per_event_fpr": float((mult * al)[nm].sum() / mult[nm].sum()),
            "per_event_fpr_argmax": float((mult * (sval > 0))[nm].sum() / mult[nm].sum())}


def main():
    R = rates()
    res = {"rates": R, "datasets": {}}
    for ds in ("xiiotid", "edge8", "cic2025"):
        A = np.load(OUT / f"art_scores_{ds}_binary.npz")
        tau = float(A["tau"])
        ev = events(ds)
        nrm = NORMAL[ds]
        yb = (ev["test_lab"] != nrm).astype(int)
        st = A["test"]
        r = {"tau": tau}
        for nm, t in (("at_tau", tau), ("at_argmax", 0.0)):
            e = evaluate(ds, "binary", st, A["extra"], t, normal=nrm, by_class=True)
            r[nm] = {"per_vector": e["per_vector"], "per_event_clean": e["per_event_clean"],
                     "per_event_all": e["per_event_all"], "ambiguous": e["ambiguous"]}
            if "period" in e:
                r[nm]["period_stream"] = e["period"]
            if "excluded_classes" in e:
                r[nm]["excluded_classes"] = e["excluded_classes"]
        r["validation"] = val_per_event(ds, A["val"], tau)
        tp, t0, t1 = halving_shift(st, yb, tau)
        r["tpr_halving"] = {"tau_prime": tp, "shift_logits": tp - tau, "tpr_at_tau": t0, "tpr_at_tau_prime": t1,
                            "fpr_at_tau_prime_per_vector": float((st[yb == 0] > np.float32(tp)).mean())}
        # per class: shift that halves the detection rate of each attack class
        pc = {}
        for c in sorted(set(ev["test_lab"]) - {nrm}):
            m = ev["test_lab"] == c
            sc = st[m]
            tq, a0, a1 = halving_shift(sc, np.ones(len(sc), int), tau)
            pc[c] = {"detect_at_tau": a0, "shift_to_halve": tq - tau,
                     "detect_at_tau_plus_5": float((sc > np.float32(tau + 5)).mean())}
        r["per_class_halving"] = pc
        # operational false alarms per hour (per site)
        rate = R[ds].get("normal_per_active_hour_mean") or R[ds].get("normal_per_hour_single_day_assumption") \
            or R[ds].get("normal_per_site_hour")
        ops = {}
        for nm in ("at_tau", "at_argmax"):
            for unit in ("per_vector", "per_event_clean", "per_event_all"):
                ops[f"{nm}/{unit}"] = r[nm][unit]["fpr"] * rate
        if ds == "cic2025":
            ops["at_tau/per_vector/per_device_hour"] = r["at_tau"]["per_vector"]["fpr"] * 3600
        r["false_alarms_per_hour"] = {"benign_events_per_hour": rate, **ops}
        res["datasets"][ds] = r
        print(ds, "tau", round(tau, 3), "halving shift", round(tp - tau, 2), "FPR vec/event/all",
              round(r["at_tau"]["per_vector"]["fpr"], 4), round(r["at_tau"]["per_event_clean"]["fpr"], 4),
              round(r["at_tau"]["per_event_all"]["fpr"], 4), "argmax", round(r["at_argmax"]["per_vector"]["fpr"], 4),
              round(r["at_argmax"]["per_event_clean"]["fpr"], 4), "alarms/h", {k: round(v) for k, v in ops.items()},
              flush=True)
    jdump(OUT / "threshold.json", res)


if __name__ == "__main__":
    main()
