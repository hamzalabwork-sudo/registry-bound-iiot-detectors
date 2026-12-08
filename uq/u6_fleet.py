"""U6 - fleet revocation propagation (POST HOC UQ; uq/UQ_PLAN.md U6; DEVIATIONS D3, D10).

Inputs: v5 FL (harness_v5_FL_ledger.json, harness_v5_FL_tuf.json: 20 concurrent readers x 5 revocations, read every
2 s; per-revocation summaries), runs/v5/work/fl_out_ledger_*.jsonl (raw ledger reader events, used as a check), v5 X
and B push / gossip delays, v6 W / WT read intervals (1 / 10 / 60 s).
Model: gateway delay = C_e + phase, C_e = the revocation's recorded minimum delay (fastest of 20 readers; the time the
revocation became readable, common to the fleet), phase ~ U(0, I) independent per gateway. Time until 95 % / 100 % of
N gateways refuse = C_e + I x (order statistic of N uniforms), sampled exactly (Beta(k, N + 1 - k)).
B bootstrap draws over the 5 revocations; M simulated fleets per draw.
Push channel: per-gateway delay = a draw from the 6 measured push / gossip delays (parallel delivery assumed).

python -I uq/u6_fleet.py -> uq/out/u6_fleet.json
"""
import argparse
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import uqcommon as U  # noqa: E402

import numpy as np  # noqa: E402

NS = [10, 100, 1000]
INTERVALS = [1, 10, 60]


def load(I):
    fl = {}
    for bk in ("ledger", "tuf"):
        rows = I.json(U.V5 / f"harness_v5_FL_{bk}.json")["rows"]
        revs = [r for r in rows if r["cell"].startswith(f"FL_{bk}_propagation#")]
        fl[bk] = [{"min": r["dist"]["min"], "p25": r["dist"]["p25"], "median": r["dist"]["median"],
                   "p75": r["dist"]["p75"], "max": r["dist"]["max"], "mean": r["dist"]["mean"], "n": r["dist"]["n"]}
                  for r in revs]
        assert len(fl[bk]) == 5
    x = {r["cell"]: r for r in I.json(U.V5 / "harness_v5_X.json")["rows"]}
    bl = {r["cell"]: r for r in I.json(U.V5 / "harness_v5_B_ledger.json")["rows"]}
    bt = {r["cell"]: r for r in I.json(U.V5 / "harness_v5_B_tuf.json")["rows"]}
    b51 = {r["cell"]: r for r in I.json(U.V5 / "harness_v51_B.json")["rows"]}
    push = {"X01_plant_push_ledger": x["X01_censored_revocation_via_push"]["value"],
            "X02_gossip_peer_ledger": x["X02_censored_revocation_via_gossip_peer"]["value"],
            "X07_tuf_push": x["X07_tuf_withheld_revocation_via_push"]["value"],
            "B_ledger_04_push": bl["B_ledger_04_withheld_revocation_pushed"]["value"],
            "V51_B_ledger_04_push": b51["V51_B_ledger_04_withheld_revocation_pushed"]["value"],
            "B_tuf_04_push": bt["B_tuf_04_withheld_revocation_pushed"]["value"]}
    lat = {"ledger_v5": [r["value"] for c, r in bl.items() if c.startswith("B_ledger_02_revocation_latency#")
                         and r["value"] is not None],
           "ledger_v51": [r["value"] for c, r in b51.items() if c.startswith("V51_B_ledger_02_revocation_latency#")],
           "tuf_v5": [r["value"] for c, r in bt.items() if c.startswith("B_tuf_02_revocation_latency#")]}
    jl = sorted((U.V5 / "work").glob("fl_out_ledger_*.jsonl"))
    raw = [json.loads(s) for s in I.path(jl[0]).read_text().splitlines()] if jl else []
    return fl, push, lat, raw


def ledger_check(fl, raw):
    """Reconstruct per-reader ledger delays: t0 = last refusal time - recorded max; compare with recorded min/median."""
    out = []
    mhs = []
    for r in raw:
        if r["code"] == 4 and r["mh"] not in mhs:
            mhs.append(r["mh"])
    for e, mh in enumerate(mhs):
        ts = np.array(sorted(r["t"] for r in raw if r["mh"] == mh and r["code"] == 4))
        t0 = ts.max() - fl["ledger"][e]["max"]
        d = ts - t0
        out.append({"n_readers": int(len(ts)), "min_reconstructed": float(d.min()), "min_recorded": fl["ledger"][e]["min"],
                    "median_reconstructed": float(np.median(d)), "median_recorded": fl["ledger"][e]["median"],
                    "spread_max_minus_min": float(d.max() - d.min()),
                    "within_revocation_residuals_s": (d - d.min()).round(3).tolist()})
    return out


def sim(C, I, N, M, rng_m):
    """C: array of common delays (resampled revocations). Returns T95, T100 arrays of length M."""
    ce = C[rng_m.integers(0, len(C), M)]
    k95 = math.ceil(0.95 * N)
    t95 = ce + I * rng_m.beta(k95, N + 1 - k95, M)
    t100 = ce + I * rng_m.beta(N, 1, M)
    return t95, t100


def run(M, B, fl, push, stream):
    rng_b = U.rng_for(6, stream)
    rng_m = np.random.default_rng(np.random.SeedSequence([U.MASTER_SEED, 6, stream, 1, M]))
    res = {"pull": {}, "validation_I2_N20": {}, "push": {}}
    for bk in ("ledger", "tuf"):
        C0 = np.array([r["min"] for r in fl[bk]])
        draws = [C0[rng_b.integers(0, 5, 5)] for _ in range(B)]
        for I in INTERVALS:
            for N in NS:
                med95, med100, all95, all100 = [], [], [], []
                for C in draws:
                    t95, t100 = sim(C, I, N, M, rng_m)
                    med95.append(np.median(t95))
                    med100.append(np.median(t100))
                    all95.append(np.percentile(t95, [2.5, 97.5]))
                    all100.append(np.percentile(t100, [2.5, 97.5]))
                all95, all100 = np.array(all95), np.array(all100)
                res["pull"][f"{bk}|I={I}s|N={N}"] = {
                    "t95_median_over_fleets": U.summ(med95), "t100_median_over_fleets": U.summ(med100),
                    "t95_fleet_predictive_95": [float(np.median(all95[:, 0])), float(np.median(all95[:, 1]))],
                    "t100_fleet_predictive_95": [float(np.median(all100[:, 0])), float(np.median(all100[:, 1]))]}
        # validation at the measured setting (I = 2 s, N = 20): per-revocation median and max of 20 gateways
        sm, sx = [], []
        for C in draws[:200]:
            ce = C[rng_m.integers(0, 5, M)]
            ph = 2.0 * rng_m.random((M, 20))
            d = ce[:, None] + ph
            sm.append(np.median(d, 1).mean())
            sx.append(d.max(1).mean())
        res["validation_I2_N20"][bk] = {
            "model_mean_of_per_revocation_median": U.summ(sm), "model_mean_of_per_revocation_max": U.summ(sx),
            "measured_mean_of_per_revocation_median": float(np.mean([r["median"] for r in fl[bk]])),
            "measured_mean_of_per_revocation_max": float(np.mean([r["max"] for r in fl[bk]])),
            "measured_per_revocation": fl[bk]}
    pv = np.array(list(push.values()), float) / 1000.0
    for N in NS:
        mx = []
        for _ in range(B):
            sv = np.sort(pv[rng_b.integers(0, len(pv), len(pv))])
            F = np.arange(1, len(sv) + 1) / len(sv)          # empirical CDF at the sorted values
            mx.append(float(sv[np.argmax(F ** N >= 0.5)]))    # exact median of the max of N iid draws
        res["push"][f"N={N}"] = {"t100_median_over_fleets_s": U.summ(mx),
                                 "method": "exact: median of max of N draws from the resampled empirical distribution"}
    res["push"]["measured_single_values_ms"] = push
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--B", type=int, default=U.B_DEFAULT)
    ap.add_argument("--M", type=int, default=U.M_DEFAULT)
    a = ap.parse_args()
    I = U.Inputs()
    fl, push, lat, raw = load(I)
    res = run(a.M, a.B, fl, push, 0)
    res2 = run(2 * a.M, a.B, fl, push, 0)
    conv = U.convergence(res, res2, 0.01)
    U.write("u6_fleet.json", {
        "meta": U.meta("U6", I, a.B, a.M, notes=[
            "POST HOC UQ (D3, D10). Fleet sizes and read intervals 1 / 10 / 60 s are scenarios; the propagation delay "
            "C_e is measured (v5 FL, 2-s reads, 20 readers, desktop ledger / s28 loopback TUF).",
            "v6 has no revocation-latency part; v5 / v5.1 code measured these delays.",
            "Push: 6 single measurements of different channels / backends; parallel delivery assumed (not measured "
            "for a fleet)."]),
        "inputs_used": {"fl": fl, "push_ms": push, "revocation_latency_submit_to_unavailable_s": lat},
        "ledger_reader_reconstruction_check": ledger_check(fl, raw),
        "results": res, "convergence_M_vs_2M": conv})


if __name__ == "__main__":
    main()
