"""U2 v7 - POST HOC amendment after the round-6 reviews (uq/DEVIATIONS.md D12, D13, D15).

(1) Chain-regime scenarios for the ledger bytes per read and MB/day, from measured counters only (D12):
    regime B "1 block/s burst (with our heartbeat)" = freeze-2 W window (chain/runs/v6/harness_v6_W.json),
    regime S "no-heartbeat stall"                    = freeze-1 W window (chain/runs/v6/freeze1_results/harness_v6_W.json).
    Per regime and interval: mean of the 3 readers, min-max, Student-t 95 % interval for the mean (df = 2; valid only if
    the readers were independent normal units - they are not). Amended interval = regime envelope over all 6 readers.
(2) Held-out checks of the bandwidth model (D13): leave-one-interval-out as chain/bwmodel_v6.py; regime-B coefficients
    on the regime-S counters; the U2 counter model as coded (uq/u2_bandwidth.py, imported unchanged) at r = 0.

No random component. python -I uq/u2_bandwidth_v7.py -> uq/out/u2_bandwidth_v7.json
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import uqcommon as U  # noqa: E402
import u2_bandwidth as U2  # noqa: E402  (imported unchanged: fit(), counters())

import numpy as np  # noqa: E402
from scipy import stats  # noqa: E402

INTERVALS = [1, 10, 60]
DAY = 86400.0
T975_DF2 = float(stats.t.ppf(0.975, 2))


def readers_of(w, iv):
    row = [r for r in w["rows"] if r["cell"] == f"W6_ledger_{iv}s_bytes_per_read"][0]
    return [{"y": x["sock_per_read"], "calls": x["calls_per_read"], "headers": x["headers_fetched_per_read"],
             "proofs": x["proof_rounds_per_read"], "reads": x["reads"], "connects": x["connects"],
             "fresh_ok": x["fresh_ok"], "errors": x["errors"]} for x in row["readers"]]


def mbday(b, iv):
    return b * DAY / iv / 1e6


def stats3(vals, iv):
    v = np.asarray(vals, float)
    m, sd = float(v.mean()), float(v.std(ddof=1))
    half = T975_DF2 * sd / np.sqrt(len(v))
    out = {"readers": v.tolist(), "mean": m, "min": float(v.min()), "max": float(v.max()), "sd": sd,
           "t95_df2": [m - half, m + half]}
    out["mb_per_day"] = {"readers": [mbday(x, iv) for x in v], "mean": mbday(m, iv), "min": mbday(v.min(), iv),
                         "max": mbday(v.max(), iv), "t95_df2": [mbday(m - half, iv), mbday(m + half, iv)]}
    return out


def main():
    I = U.Inputs()
    wB = I.json(U.V6 / "harness_v6_W.json")
    wS = I.json(U.V6 / "freeze1_results" / "harness_v6_W.json")
    cen = I.json(U.V6 / "harness_v6_CEN.json")
    c51 = I.json(U.V5 / "purechain_block_census_1.json")
    bw = I.json(U.V6 / "bwmodel_v6.json")
    wt = I.json(U.V6 / "harness_v6_WT.json")
    w5t = I.json(U.V5 / "harness_v5_W_tuf.json")
    u2 = I.json(U.OUTDIR / "u2_bandwidth.json")

    RB = {iv: readers_of(wB, iv) for iv in INTERVALS}
    RS = {iv: readers_of(wS, iv) for iv in INTERVALS}
    cenB = [r for r in wB["rows"] if r["cell"] == "W6_census"][0]
    cenS = [r for r in wS["rows"] if r["cell"] == "W6_census"][0]
    cen6 = cen["rows"][0]["census"]

    # ---------------------------------------------------------------- (1) regimes
    regimes = {}
    for name, R, c in (("B_burst_1_block_per_s_with_heartbeat", RB, cenB), ("S_no_heartbeat_stall", RS, cenS)):
        regimes[name] = {"census": {k: c.get(k) for k in ("blocks", "empty", "seconds", "gap_max", "gap_hist",
                                                         "heartbeats_sent", "b_start", "b_end")},
                         "intervals": {}}
        for iv in INTERVALS:
            d = stats3([x["y"] for x in R[iv]], iv)
            d["counters_per_read_mean"] = {k: float(np.mean([x[k] for x in R[iv]]))
                                          for k in ("calls", "headers", "proofs")}
            d["connects_per_reader"] = [x["connects"] for x in R[iv]]
            d["reads_per_reader"] = [x["reads"] for x in R[iv]]
            d["fresh_ok_per_reader_reader_warm_flag"] = [x["fresh_ok"] for x in R[iv]]
            regimes[name]["intervals"][f"{iv}s"] = d
    envelope = {}
    for iv in INTERVALS:
        allv = [x["y"] for x in RB[iv]] + [x["y"] for x in RS[iv]]
        envelope[f"{iv}s"] = {"bytes_per_read": [float(min(allv)), float(max(allv))],
                              "mb_per_day": [mbday(min(allv), iv), mbday(max(allv), iv)],
                              "mixture_note": "MB/day(s) = (1 - s) x regime B + s x regime S for stall share s in "
                                              "[0, 1]; s is not estimated (D12(e))"}
    old = {f"{iv}s": u2["results"]["ledger"][f"I={iv}s|r=measured"]["mb_per_day_per_gateway"] for iv in INTERVALS}

    tuf = {}
    for iv in INTERVALS:
        row = [r for r in wt["rows"] if r["cell"] == f"T6_WT_{iv}s_body_bytes_per_read"][0]
        ka = [x["socket_per_read"] for x in row["readers"]]
        row5 = [r for r in w5t["rows"] if r["cell"] == f"W_tuf_{iv}s_bytes_per_read"][0]
        nk = row5["per_reader"]
        tuf[f"{iv}s"] = {"keepalive_v6_bytes_per_read_readers": ka, "keepalive_v6_mb_per_day": mbday(np.mean(ka), iv),
                         "one_handshake_per_read_v5_bytes_per_read_readers": nk,
                         "one_handshake_per_read_v5_mb_per_day": mbday(np.mean(nk), iv)}

    # ---------------------------------------------------------------- (2a) LOIO, as chain/bwmodel_v6.py
    rowsB = [(iv, x) for iv in INTERVALS for x in RB[iv]]
    A = np.array([[x["calls"], x["headers"], x["proofs"]] for _, x in rowsB])
    y = np.array([x["y"] for _, x in rowsB])
    full = np.linalg.lstsq(A, y, rcond=None)[0]
    loio = {}
    for ivh in INTERVALS:
        tr = [i for i, (iv, _) in enumerate(rowsB) if iv != ivh]
        te = [i for i, (iv, _) in enumerate(rowsB) if iv == ivh]
        c2, _, rank, sv = np.linalg.lstsq(A[tr], y[tr], rcond=None)
        pr = A[te] @ c2
        meas = float(y[te].mean())
        pm = float(pr.mean())
        loio[f"{ivh}s"] = {"trained_on_intervals_s": [iv for iv in INTERVALS if iv != ivh],
                           "fold_coef_f_h_p": c2.tolist(), "train_design_rank": int(rank),
                           "train_design_condition_number": float(sv[0] / sv[-1]),
                           "measured_mean": meas, "predicted_mean": pm, "signed_error_bytes": pm - meas,
                           "signed_error_pct_of_measured": 100.0 * (pm - meas) / meas,
                           "per_reader": [{"measured": float(y[i]), "predicted": float(p)} for i, p in zip(te, pr)],
                           "predicted_mb_per_day": mbday(pm, ivh), "measured_mb_per_day": mbday(meas, ivh)}
    bw_loio = {f"{int(x['held_out_interval'])}s": x["predicted_mean"] for x in bw["leave_one_interval_out"]}
    repro = {k: {"bwmodel_v6_json": bw_loio[k], "this_script": loio[k]["predicted_mean"],
                 "abs_diff": abs(bw_loio[k] - loio[k]["predicted_mean"])} for k in bw_loio}

    # ---------------------------------------------------------------- (2b) held-out regime
    f_, h_, p_ = full
    xreg = {}
    for iv in INTERVALS:
        per = []
        for x in RS[iv]:
            pr = f_ * x["calls"] + h_ * x["headers"] + p_ * x["proofs"]
            per.append({"measured": x["y"], "predicted": float(pr), "counters": [x["calls"], x["headers"], x["proofs"]]})
        meas = float(np.mean([q["measured"] for q in per]))
        pm = float(np.mean([q["predicted"] for q in per]))
        xreg[f"{iv}s"] = {"measured_mean": meas, "predicted_mean": pm, "signed_error_bytes": pm - meas,
                          "signed_error_pct_of_measured": 100.0 * (pm - meas) / meas, "per_reader": per}
    # U2 counter model as coded, at r = 0 (validation() conventions, all-9 coefficients)
    r_meas = cenB["blocks"] / cenB["seconds"]
    lam_ne = (cenB["blocks"] - cenB["empty"]) / cenB["seconds"]
    readers_u2 = {iv: [{"y": x["y"], "calls": x["calls"], "headers": x["headers"], "proofs": x["proofs"]}
                       for x in RB[iv]] for iv in INTERVALS}
    full_u2 = U2.fit([x for iv in INTERVALS for x in readers_u2[iv]])
    kappa = np.mean([x["headers"] / (r_meas * iv) for iv in (1, 10) for x in readers_u2[iv]])
    tip_h = np.mean([x["headers"] for x in readers_u2[60]])
    u2r0 = {}
    for iv in INTERVALS:
        c0, _, _ = U2.counters(r_meas, iv, kappa, tip_h, 0.0, lam_ne)
        extra = np.mean([x["calls"] for x in readers_u2[iv]]) - float(c0)
        meas = float(np.mean([x["y"] for x in RS[iv]]))
        o = {"measured_regime_S_mean": meas}
        for pm_name in ("periodic", "random"):
            c, hd, q = U2.counters(np.array([0.0]), iv, kappa, tip_h, extra, lam_ne, pm_name)
            pred = float(full_u2[0] * c[0] + full_u2[1] * hd[0] + full_u2[2] * q[0])
            o[pm_name] = {"predicted": pred, "signed_error_bytes": pred - meas,
                          "signed_error_pct_of_measured": 100.0 * (pred - meas) / meas,
                          "model_counters_calls_headers_proofs": [float(c[0]), float(hd[0]), float(q[0])]}
        u2r0[f"{iv}s"] = o

    val = u2["validation"]
    restated = {"in_sample_rel_error_periodic": {k: v["rel_error_periodic"]
                                                 for k, v in val["v6_in_sample_counter_model"].items()},
                "v5_out_of_sample_rel_error": {k: v["rel_error"] for k, v in val["v5_out_of_sample"].items()}}

    U.write("u2_bandwidth_v7.json", {
        "meta": U.meta("U2", I, None, None, extra_code=[Path(U2.__file__).resolve()], notes=[
            "POST HOC AMENDMENT v7 after the round-6 reviews (DEVIATIONS D12, D13, D15). No random component.",
            "Regime S bytes are those of a reader whose head does not advance: a gateway with max_block_age 30 s is "
            "stale in that regime; not a cheaper operating point.",
            "fresh_ok in the W harness = reader warm flag (time_fresh = not cold), not a block-age check.",
            "Heartbeat tx bytes, alert traffic and stall catch-up reads are not included."]),
        "t975_df2": T975_DF2,
        "regimes": regimes, "regime_envelope": envelope,
        "superseded_u2_intervals_mb_per_day": old,
        "tuf_reference": tuf,
        "stall_events_same_regime_no_bytes_measured": {"v6_CEN_gap_hist": cen6["gap_hist"],
                                                        "v5_census_1_gap_max_s": c51["gap_max"]},
        "held_out_checks": {"leave_one_interval_out": loio, "loio_reproduces_bwmodel_v6": repro,
                            "all9_coef_f_h_p": full.tolist(), "bwmodel_v6_coef": bw["coef"],
                            "regimeB_coef_on_regimeS_counters": xreg,
                            "u2_counter_model_as_coded_at_r0_vs_regimeS": u2r0,
                            "u2_counter_model_params": {"kappa": float(kappa), "tip_sync_headers": float(tip_h),
                                                        "lambda_ne_per_s": lam_ne, "r_meas_per_s": r_meas}},
        "restated_from_u2_bandwidth_json": restated})


if __name__ == "__main__":
    main()
