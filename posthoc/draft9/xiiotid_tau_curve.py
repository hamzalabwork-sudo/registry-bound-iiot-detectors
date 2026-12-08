"""POST HOC (computed after every test number of the served X-IIoTID release had been seen; not pre-registered).

Served X-IIoTID network-only release (25 features, export seed 1, tau float32 0xbeeaf7e9). Question: how much of the
1.63 % FPR on the primary (split-clean) test unit comes from the calibration unit, and what does the operating curve
look like above tau?

Inputs (read only): chain/runs/v8/detector/work/xiiotid_v8_scores.npz (one score per distinct 25-feature vector, five
seeds), chain/runs/v8/detector/work/xiiotid_v8_split.npz (per raw row: period, vector index u, owner period, split-clean
test mask, binary label), chain/runs/v8/detector/work/train_v8.json (export seed), posthoc/out/threshold.json (benign
flows per active testbed hour).

Rule = the frozen one (train/p4metrics.threshold_at_fpr): tau = k-th smallest float32 benign validation score,
k = ceil(0.99 (n + 1)); alarm iff score > tau. Units:
  raw validation stream   = every raw validation-period benign row (79,906; what the served tau was set on)
  val-owned rows          = the raw validation benign rows whose vector occurs in no training row (the analogue of the
                            split-clean test unit; 45,467)
  recurrences             = raw validation benign rows of training-owned vectors (34,439)
  split-clean test stream = test-period rows of test-owned vectors (the primary unit of the paper)
Output: posthoc/draft9/xiiotid_tau_curve.json
"""
import json
import math
from pathlib import Path

import numpy as np

P4 = Path(__file__).resolve().parents[2]
W = P4 / "chain" / "runs" / "v8" / "detector" / "work"
OUT = Path(__file__).resolve().parent / "xiiotid_tau_curve.json"


def tau_rule(s, alpha=0.01):
    s = np.sort(np.asarray(s, np.float32))
    n = len(s)
    k = min(n, int(math.ceil((1 - alpha) * (n + 1))))
    return np.float32(s[k - 1])


def f32hex(x):
    return "0x" + np.asarray([x], np.float32).view("<u4")[0].item().to_bytes(4, "big").hex()


def rates(score, yb, tau, rate):
    a = score > np.float32(tau)
    fpr = float(a[yb == 0].mean())
    tpr = float(a[yb == 1].mean())
    return {"tau": float(np.float32(tau)), "fpr": fpr, "tpr": tpr, "alarms_per_1000_benign": 1000 * fpr,
            "alarms_per_testbed_hour": fpr * rate}


def main():
    sp = np.load(W / "xiiotid_v8_split.npz")
    S = np.load(W / "xiiotid_v8_scores.npz")
    tr = json.loads((W / "train_v8.json").read_text())
    es = int(tr["export_seed_median_rule"])
    rate = json.loads((P4 / "posthoc" / "out" / "threshold.json").read_text())["datasets"]["xiiotid"][
        "false_alarms_per_hour"]["benign_events_per_hour"]
    period, u, owner, te, yb = sp["period"], sp["u"], sp["row_owner"], sp["te_rows"].astype(bool), sp["yb"].astype(int)
    vn = (period == 1) & (yb == 0)
    vo = vn & (owner == 1)
    rc = vn & (owner == 0)
    out = {"label": "POST HOC: computed after the test numbers of the served release had been seen",
           "export_seed": es, "benign_flows_per_active_testbed_hour": rate,
           "n_val_raw_benign": int(vn.sum()), "n_val_owned": int(vo.sum()), "n_recurrences": int(rc.sum()),
           "n_test_clean_benign": int((te & (yb == 0)).sum()), "n_test_clean_attack": int((te & (yb == 1)).sum())}
    per_seed = {}
    for sd in range(5):
        raw = S[f"seed{sd}"][u]
        t_raw = tau_rule(raw[vn])
        t_vo = tau_rule(raw[vo])
        r = {"tau_raw_stream": float(t_raw), "tau_raw_stream_hex": f32hex(t_raw),
             "tau_val_owned": float(t_vo), "tau_val_owned_hex": f32hex(t_vo),
             "val_fpr_at_tau_raw": {"all": float((raw[vn] > t_raw).mean()), "val_owned": float((raw[vo] > t_raw).mean()),
                                    "recurrences": float((raw[rc] > t_raw).mean())},
             "clean_at_tau_raw": rates(raw[te], yb[te], t_raw, rate),
             "clean_at_tau_val_owned": rates(raw[te], yb[te], t_vo, rate)}
        per_seed[str(sd)] = r
        if sd != es:
            continue
        assert f32hex(t_raw) == "0xbeeaf7e9", f32hex(t_raw)   # reproduces the served tau
        out["served"] = r
        curve = []
        for d in (0.0, 0.5, 1.0, 2.0, 3.0, 5.0):
            curve.append({"tau_plus": d, **rates(raw[te], yb[te], np.float32(t_raw) + np.float32(d), rate)})
        out["clean_curve_above_served_tau"] = curve
        tg = []
        for a in (0.01, 0.005, 0.001):
            t = tau_rule(raw[vo], a)
            tg.append({"val_owned_target_fpr": a, "tau_hex": f32hex(t), **rates(raw[te], yb[te], t, rate)})
        out["clean_at_val_owned_targets"] = tg
    out["per_seed"] = per_seed
    tp = [per_seed[s]["clean_at_tau_raw"]["tpr"] for s in per_seed]
    fp = [per_seed[s]["clean_at_tau_raw"]["fpr"] for s in per_seed]
    tpv = [per_seed[s]["clean_at_tau_val_owned"]["tpr"] for s in per_seed]
    fpv = [per_seed[s]["clean_at_tau_val_owned"]["fpr"] for s in per_seed]
    out["seed_range"] = {"clean_tpr_at_tau_raw": [min(tp), max(tp)], "clean_fpr_at_tau_raw": [min(fp), max(fp)],
                         "clean_tpr_at_tau_val_owned": [min(tpv), max(tpv)], "clean_fpr_at_tau_val_owned": [min(fpv), max(fpv)]}
    OUT.write_text(json.dumps(out, indent=1))
    s = out["served"]
    print(f"served tau {s['tau_raw_stream_hex']}: val FPR all {100*s['val_fpr_at_tau_raw']['all']:.2f} %, val-owned "
          f"{100*s['val_fpr_at_tau_raw']['val_owned']:.2f} %, recurrences {100*s['val_fpr_at_tau_raw']['recurrences']:.2f} %")
    print(f"clean @served {100*s['clean_at_tau_raw']['fpr']:.2f} % / {s['clean_at_tau_raw']['tpr']:.3f}; "
          f"@val-owned tau {s['tau_val_owned_hex']} {100*s['clean_at_tau_val_owned']['fpr']:.2f} % / {s['clean_at_tau_val_owned']['tpr']:.3f}")
    for c in out["clean_curve_above_served_tau"]:
        print(f"  tau+{c['tau_plus']}: FPR {100*c['fpr']:.2f} % TPR {c['tpr']:.3f} alarms/h {c['alarms_per_testbed_hour']:.1f} per1000 {c['alarms_per_1000_benign']:.2f}")
    for c in out["clean_at_val_owned_targets"]:
        print(f"  val-owned target {c['val_owned_target_fpr']}: FPR {100*c['fpr']:.2f} % TPR {c['tpr']:.3f}")
    print("seed ranges", {k: [round(x, 4) for x in v] for k, v in out["seed_range"].items()})


if __name__ == "__main__":
    main()
