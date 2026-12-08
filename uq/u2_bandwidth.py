"""U2 - bandwidth and cost envelope, TUF vs ledger (POST HOC UQ; uq/UQ_PLAN.md U2; DEVIATIONS D2, D6).

Ledger per read:  bytes = f x calls + h x headers + p x proofs   (bwmodel_v6 form; f, h, p refitted per bootstrap draw
                  from the 9 v6 W readers resampled WITHIN interval - the reader is the unit, D2)
  g        = r x I new blocks per read interval
  headers  = kappa x g            if g <= 16 (full linking; kappa = measured fetched / expected, per reader)
           = measured tip-sync headers per read (60-s readers)   if g > 16
  proofs   = q = min(1, lambda_ne x I)   (state root changes only with non-empty blocks; in the measured window the
             non-empty blocks were our periodic heartbeats: lambda_ne = non-empty blocks / s of the W6 census)
             sensitivity: q = 1 - exp(-min(r, lambda_ne) x I) (random, Poisson non-empty blocks)
  calls    = 1 + min(1, r x I) + q + measured residual calls (per reader)
TUF per read: measured socket bytes (keep-alive, v6 WT) or measured v5 bytes (one TLS handshake per read).
Block rate: {measured distribution (v5 census_2 full minutes + v6 W window mean), 0.1, 0.33, 1} blocks/s;
interval {1, 10, 60} s; fleet {10, 100, 1,000}. M = 10,000 simulated reads per draw (only the measured-distribution
block rate is random; for a fixed rate the model is deterministic given the draw).

python -I uq/u2_bandwidth.py -> uq/out/u2_bandwidth.json
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import uqcommon as U  # noqa: E402

import numpy as np  # noqa: E402

INTERVALS = [1, 10, 60]
RATES = ["measured", 0.1, 0.33, 1.0]
FLEETS = [10, 100, 1000]
DAY = 86400.0


def load(I):
    w6 = I.json(U.V6 / "harness_v6_W.json")
    bw = I.json(U.V6 / "bwmodel_v6.json")
    wt = I.json(U.V6 / "harness_v6_WT.json")
    w5l = I.json(U.V5 / "harness_v5_W_ledger.json")
    w5t = I.json(U.V5 / "harness_v5_W_tuf.json")
    gt = I.json(U.V6 / "harness_v6_GT.json")
    c52 = I.json(U.V5 / "purechain_block_census_2.json")
    readers = {}
    for iv in INTERVALS:
        row = [r for r in w6["rows"] if r["cell"] == f"W6_ledger_{iv}s_bytes_per_read"][0]
        readers[iv] = [{"y": x["sock_per_read"], "calls": x["calls_per_read"], "headers": x["headers_fetched_per_read"],
                        "proofs": x["proof_rounds_per_read"], "reads": x["reads"]} for x in row["readers"]]
    cen = [r for r in w6["rows"] if r["cell"] == "W6_census"][0]
    r_meas = cen["blocks"] / cen["seconds"]
    lam_ne = (cen["blocks"] - cen["empty"]) / cen["seconds"]
    tuf = {}
    for iv in INTERVALS:
        row = [r for r in wt["rows"] if r["cell"] == f"T6_WT_{iv}s_body_bytes_per_read"][0]
        tuf[iv] = [x["socket_per_read"] for x in row["readers"]]
    tuf5 = {}
    for iv in INTERVALS:
        row = [r for r in w5t["rows"] if r["cell"] == f"W_tuf_{iv}s_bytes_per_read"][0]
        tuf5[iv] = row["per_reader"]
    v5 = {}
    for iv in INTERVALS:
        row = [r for r in w5l["rows"] if r["cell"] == f"W_ledger_{iv}s_bytes_per_read"][0]
        v5[iv] = [{"y": x["bytes_per_read"], "calls": x["bw"]["calls"] / x["reads"],
                   "headers": x["bw"]["headers_linked"] / x["reads"], "proofs": x["bw"]["proof_rounds"] / x["reads"]}
                  for x in row["readers"]]
    gtv = {}
    for n in (10, 100, 1000):
        g = {r["cell"]: r["value"] for r in gt["rows"]}
        gtv[n] = {"v6_fleet_bytes_per_release": g[f"T6_GT_v6_N{n}_fleet_bytes_per_release"],
                  "v6_fleet_bytes_per_new_track": g[f"T6_GT_v6_N{n}_fleet_bytes_per_new_track"],
                  "v6_per_read_after_release_mean_bytes": g[f"T6_GT_v6_N{n}_per_read_after_release_mean_bytes"],
                  "v6_cold_start_bytes": g[f"T6_GT_v6_N{n}_cold_start_bytes"],
                  "v5_fleet_bytes_per_release": g[f"T6_GT_v5_N{n}_fleet_bytes_per_release"]}
    full_min = np.array(list(c52["blocks_per_minute"].values())[1:-1], float) / 60.0
    rate_units = np.concatenate([full_min, [r_meas]])
    return readers, r_meas, lam_ne, tuf, tuf5, v5, gtv, rate_units, bw


def fit(rows):
    X = np.array([[r["calls"], r["headers"], r["proofs"]] for r in rows])
    y = np.array([r["y"] for r in rows])
    return np.linalg.lstsq(X, y, rcond=None)[0]


def counters(r, I, kappa, tip_h, extra_calls, lam_ne, proof_model="periodic"):
    r = np.asarray(r, float)
    g = r * I
    headers = np.where(g <= 16, kappa * g, tip_h)
    if proof_model == "periodic":
        q = np.minimum(1.0, lam_ne * I) * np.ones_like(g)
    else:   # random (Poisson) non-empty blocks at rate min(r, lambda_ne)
        q = 1.0 - np.exp(-np.minimum(r, lam_ne) * I)
    calls = 1.0 + np.minimum(1.0, g) + q + extra_calls
    return calls, headers, q


def one_draw(readers, r_meas, lam_ne, rate_units, rng, M, proof_model, I_list=INTERVALS, rates=RATES, rng_m=None):
    rs = {iv: [readers[iv][k] for k in rng.integers(0, 3, 3)] for iv in INTERVALS}
    coef = fit([x for iv in INTERVALS for x in rs[iv]])
    f, h, p = coef
    kappa = np.mean([x["headers"] / (r_meas * iv) for iv in (1, 10) for x in rs[iv]])
    tip_h = np.mean([x["headers"] for x in rs[60]])
    # residual calls at the measured condition
    extra = {}
    for iv in INTERVALS:
        c0, _, _ = counters(r_meas, iv, kappa, tip_h, 0.0, lam_ne)
        extra[iv] = np.mean([x["calls"] for x in rs[iv]]) - float(c0)
    units = rate_units[rng.integers(0, len(rate_units), len(rate_units))]
    out = {}
    for I in I_list:
        ex = extra.get(I, float(np.mean(list(extra.values()))))
        for rr in rates:
            if rr == "measured":
                rv = units[rng_m.integers(0, len(units), M)]
            else:
                rv = np.array([rr])
            calls, hdr, q = counters(rv, I, kappa, tip_h, ex, lam_ne, proof_model)
            out[(I, rr)] = float(np.mean(f * calls + h * hdr + p * q))
    return coef, kappa, tip_h, extra, out


def run(M, B, data, stream, proof_model="periodic"):
    readers, r_meas, lam_ne, tuf, tuf5, v5, gtv, rate_units, bw = data
    rng = U.rng_for(2, stream)   # bootstrap stream: identical in the M and 2M runs
    rng_m = np.random.default_rng(np.random.SeedSequence([U.MASTER_SEED, 2, stream, 1, M]))   # Monte Carlo reads
    coefs, draws = [], []
    fine_I = [1, 2, 5, 10, 15, 20, 30, 45, 60, 90, 120, 300, 600]
    fine = []
    for b in range(B):
        coef, kappa, tip_h, extra, o = one_draw(readers, r_meas, lam_ne, rate_units, rng, M, proof_model, rng_m=rng_m)
        coefs.append(coef)
        draws.append(o)
        # fine interval grid for the figure (fixed rates only; same draw's coefficients)
        f, h, p = coef
        row = {}
        for rr in (0.1, 0.33, 1.0):
            for I in fine_I:
                ex = extra.get(I, float(np.mean(list(extra.values()))))
                c, hd, q = counters(np.array([rr]), I, kappa, tip_h, ex, lam_ne, proof_model)
                row[(I, rr)] = float(f * c[0] + h * hd[0] + p * q[0])
        fine.append(row)
    coefs = np.array(coefs)
    tuf_ka = float(np.mean([np.mean(tuf[iv]) for iv in INTERVALS]))
    tuf_nk = float(np.mean([np.mean(tuf5[iv]) for iv in INTERVALS]))
    res = {"coefficients": {n: U.summ(coefs[:, i]) for i, n in enumerate(["f_per_call", "h_per_header", "p_per_proof"])},
           "ledger": {}, "tuf": {}, "crossover": {}}
    for I in INTERVALS:
        for rr in RATES:
            v = np.array([d[(I, rr)] for d in draws])
            key = f"I={I}s|r={rr}"
            res["ledger"][key] = {"bytes_per_read": U.summ(v), "mb_per_day_per_gateway": U.summ(v * DAY / I / 1e6),
                                  "mb_per_day_fleet": {str(n): U.summ(n * v * DAY / I / 1e6) for n in FLEETS},
                                  "p_ledger_le_tuf_keepalive": float(np.mean(v <= tuf_ka)),
                                  "p_ledger_le_tuf_no_keepalive": float(np.mean(v <= tuf_nk))}
        tk = np.array(tuf[I])
        res["tuf"][f"I={I}s"] = {
            "keepalive_bytes_per_read_readers": tk.tolist(),
            "keepalive_bytes_per_read": U.summ(tk[rng.integers(0, len(tk), (B, len(tk)))].mean(1)),
            "keepalive_mb_per_day_per_gateway": U.summ(tk.mean() * DAY / I / 1e6),
            "keepalive_mb_per_day_fleet": {str(n): n * float(tk.mean()) * DAY / I / 1e6 for n in FLEETS},
            "no_keepalive_v5_bytes_per_read_readers": tuf5[I],
            "no_keepalive_mb_per_day_per_gateway": float(np.mean(tuf5[I])) * DAY / I / 1e6,
            "no_keepalive_mb_per_day_fleet": {str(n): n * float(np.mean(tuf5[I])) * DAY / I / 1e6 for n in FLEETS}}
    fine_res = {}
    for rr in (0.1, 0.33, 1.0):
        for I in fine_I:
            v = np.array([d[(I, rr)] for d in fine])
            fine_res[f"I={I}s|r={rr}"] = {"I": I, "r": rr, "bytes_per_read": U.summ(v),
                                          "mb_per_day": U.summ(v * DAY / I / 1e6),
                                          "p_ledger_le_tuf_keepalive": float(np.mean(v <= tuf_ka)),
                                          "p_ledger_le_tuf_no_keepalive": float(np.mean(v <= tuf_nk))}
    res["fine_grid_for_figure"] = fine_res
    res["tuf_reference_bytes_per_read"] = {"keepalive_v6": tuf_ka, "no_keepalive_v5": tuf_nk}
    cross = {}
    for k, v in list(res["ledger"].items()) + list(fine_res.items()):
        cross[k] = {"vs_keepalive": v["p_ledger_le_tuf_keepalive"], "vs_no_keepalive": v["p_ledger_le_tuf_no_keepalive"]}
    res["crossover"] = {"definition": "fraction of bootstrap draws in which ledger bytes/read <= TUF bytes/read "
                                      "(per-read comparison; MB/day ratio is the same at equal interval)",
                        "cells": cross,
                        "cells_with_p_ge_0.5_vs_keepalive": [k for k, v in cross.items() if v["vs_keepalive"] >= 0.5],
                        "cells_with_p_ge_0.5_vs_no_keepalive": [k for k, v in cross.items()
                                                                if v["vs_no_keepalive"] >= 0.5]}
    return res, coefs


def validation(data, coefs):
    readers, r_meas, lam_ne, tuf, tuf5, v5, gtv, rate_units, bw = data
    full = fit([x for iv in INTERVALS for x in readers[iv]])
    out = {"refit_all_9_readers": full.tolist(), "bwmodel_v6_coef": bw["coef"]}
    # counter model + full-fit coefficients at the measured condition vs measured mean per interval
    kappa = np.mean([x["headers"] / (r_meas * iv) for iv in (1, 10) for x in readers[iv]])
    tip_h = np.mean([x["headers"] for x in readers[60]])
    per = {}
    for iv in INTERVALS:
        c0, hd, q = counters(r_meas, iv, kappa, tip_h, 0.0, lam_ne)
        extra = np.mean([x["calls"] for x in readers[iv]]) - float(c0)
        pred = full[0] * (float(c0) + extra) + full[1] * float(hd) + full[2] * float(q)
        meas = float(np.mean([x["y"] for x in readers[iv]]))
        c1, hd1, q1 = counters(r_meas, iv, kappa, tip_h, extra, lam_ne, "random")
        pred_r = full[0] * float(c1) + full[1] * float(hd1) + full[2] * float(q1)
        per[f"{iv}s"] = {"measured_mean": meas, "predicted_periodic_proofs": pred,
                         "rel_error_periodic": (pred - meas) / meas, "predicted_random_proofs": pred_r,
                         "rel_error_random": (pred_r - meas) / meas,
                         "measured_proofs_per_read": float(np.mean([x["proofs"] for x in readers[iv]])),
                         "model_q_periodic": float(q), "model_q_random": float(q1)}
    out["v6_in_sample_counter_model"] = per
    out["note_in_sample"] = ("coefficients fitted on the same 9 readers; the counters are predicted from (r, I) by the "
                             "counter model, so this checks the counter model, not the coefficients")
    # v5 out-of-sample: v6 coefficients applied to the v5 readers' measured counters
    v5o = {}
    for iv in INTERVALS:
        ys = np.array([x["y"] for x in v5[iv]])
        X = np.array([[x["calls"], x["headers"], x["proofs"]] for x in v5[iv]])
        pred = X @ full
        predb = X @ coefs.T
        v5o[f"{iv}s"] = {"measured_mean": float(ys.mean()), "predicted_with_v6_coef": float(pred.mean()),
                         "rel_error": float((pred.mean() - ys.mean()) / ys.mean()),
                         "rel_error_bootstrap": U.summ((predb.mean(0) - ys.mean()) / ys.mean()),
                         "v5_counters_per_read": {"calls": X[:, 0].mean(), "headers_linked": X[:, 1].mean(),
                                                  "proof_rounds": X[:, 2].mean()}}
    out["v5_out_of_sample"] = v5o
    out["v5_refit_own_coefficients"] = fit([x for iv in INTERVALS for x in v5[iv]]).tolist()
    out["note_v5"] = ("v5 reader design differs (re-fetched unconfirmed headers, proofs on every new block, larger proof "
                      "sets); reported, not tuned")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--B", type=int, default=U.B_DEFAULT)
    ap.add_argument("--M", type=int, default=U.M_DEFAULT)
    a = ap.parse_args()
    I = U.Inputs()
    data = load(I)
    readers, r_meas, lam_ne, tuf, tuf5, v5, gtv, rate_units, bw = data
    res, coefs = run(a.M, a.B, data, 0)
    res2, _ = run(2 * a.M, a.B, data, 0)
    conv = U.convergence(res, res2, 0.01)
    sens, _ = run(a.M, a.B, data, 1, proof_model="random")
    val = validation(data, coefs)
    U.write("u2_bandwidth.json", {
        "meta": U.meta("U2", I, a.B, a.M, notes=[
            "POST HOC UQ. Bootstrap unit = reader (3 per interval, v6 W); D2, D6.",
            "Block rates 0.1 / 0.33 / 1 per s and fleet sizes are scenarios; 'measured' = v5 census_2 full minutes + "
            "the v6 W window mean rate.",
            "TUF per-read counters are identical across readers: TUF intervals collapse to points.",
            "No release frequency was measured: TUF metadata growth is reported per release, not per day."]),
        "measured_condition": {"blocks_per_s_W6": r_meas, "nonempty_blocks_per_s_W6": lam_ne,
                               "rate_units_blocks_per_s": rate_units.tolist()},
        "results": res, "validation": val, "sensitivity_random_traffic_proofs": {
            "ledger": sens["ledger"], "coefficients": sens["coefficients"]},
        "tuf_metadata_vs_tracks_v6_GT": gtv,
        "heartbeat_note": "ledger freshness needs an operator heartbeat (v6 CEN); its transaction bytes were not "
                          "measured and are not included (8,640 tx / day per deployment at one per 10 s)",
        "convergence_M_vs_2M": conv})


if __name__ == "__main__":
    main()
