"""U3 - memory-fault detection vs self-check interval (POST HOC UQ; uq/UQ_PLAN.md U3; DEVIATIONS D7).

Inputs: v6 M6 fault-injection cells (harness_v6_M.json; 3 targets x {single, multi} x {persistent, transient 50 ms},
n = 20 each) and v5 Part M (harness_v5_M.json, freeze 10; harness_v5_M_freeze4.json; labelled v5).
  * Beta(1, 1) prior -> Beta(1 + k, 1 + n - k) posterior of P(detect) per fault class (B posterior draws).
  * Analytic transient model P(detect | d, c) = min(1, d / c) (uniform phase); Monte Carlo of the jittered check
    schedule (interval c x U(0.5, 1.5), as M6) with M simulated faults per (d, c), d in {10, 50, 250, 1000} ms,
    c in {0.25, 1} s.
  * Empirical vs analytic at the measured point (d = 50 ms, c = 0.25 s); persistent faults: time to detect vs the
    analytic residual-time distribution of the jittered schedule.
  * Expected wrong decisions before detection = rows/s x detection delay (plan; every served decision counted) and
    x the measured wrong share per class (Beta posterior).
  * Exploratory: one-parameter extension delta (effective detection window d + delta) fitted to the single measured
    transient point, propagated to the other (d, c) - an extrapolation, labelled as such.

python -I uq/u3_faults.py -> uq/out/u3_faults.json
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import uqcommon as U  # noqa: E402

import numpy as np  # noqa: E402
from scipy import stats  # noqa: E402

D_MS = [10, 50, 250, 1000]
C_S = [0.25, 1.0]
ROWS_PER_S = 50.0   # M6 configuration (50 inference requests / s)


def cells_v6(rows):
    out = {}
    for tgt in ("weights", "tau", "preprocessing"):
        for mult in ("single", "multi"):
            for kind in ("persistent", "transient"):
                base = f"M6_{tgt}_{mult}_{kind}"
                rr = [r for r in rows if r["cell"].startswith(base + "#") and r["observed"] != "precondition_failed"]
                pre = sum(1 for r in rows if r["cell"].startswith(base + "#") and r["observed"] == "precondition_failed")
                assert len(rr) == 20, (base, len(rr))
                out[base] = {"target": tgt, "mult": mult, "kind": kind, "n": 20,
                             "k": sum(r["observed"] == "detected" for r in rr),
                             "ttd_ms": [r["value"] for r in rr if r["observed"] == "detected"],
                             "wrong": [r["wrong"] for r in rr], "served": [r["served"] for r in rr],
                             "precondition_failed_rows_excluded": pre}
    return out


def cells_v5(rows, tag):
    out = {}
    for base, kind in (("M1_SUP_persistent_flip", "persistent"), ("M2_SUP_flip_and_restore_50ms", "transient")):
        rr = [r for r in rows if r["cell"].startswith(base + "#") and r["observed"] != "precondition_failed"]
        assert len(rr) == 20, (base, len(rr))
        out[f"v5_{tag}_{base}"] = {"kind": kind, "n": 20, "k": sum(r["observed"] == "detected" for r in rr),
                                   "ttd_ms": [r["value"] for r in rr if r["observed"] == "detected" and r["value"]],
                                   "wrong": [r["wrong"] for r in rr], "served": [r["served"] for r in rr],
                                   "hold_ms": [r.get("hold_ms") for r in rr if r.get("hold_ms")]}
    return out


def residual_samples(c, M, rng, n_int=20000):
    """Residual time to the next check START from a uniformly random instant (jittered renewal schedule)."""
    gaps = c * rng.uniform(0.5, 1.5, n_int)
    t = np.cumsum(gaps)
    t0 = rng.uniform(t[0], t[-2], M)
    nxt = t[np.searchsorted(t, t0, side="left")]
    return nxt - t0


def run(M, B, cells, stream):
    rng = U.rng_for(3, stream)   # posterior / bootstrap draws: identical in the M and 2M runs
    rng_m = np.random.default_rng(np.random.SeedSequence([U.MASTER_SEED, 3, stream, 1, M]))   # simulated faults
    res = {"posterior": {}, "curves": {}, "comparison": {}, "persistent_ttd": {}, "wrong_decisions": {},
           "exploratory_delta": {}}
    for name, c in cells.items():
        k, n = c["k"], c["n"]
        draws = rng.beta(1 + k, 1 + n - k, B)
        res["posterior"][name] = {"k": k, "n": n, "posterior_median": float(stats.beta.median(1 + k, 1 + n - k)),
                                  "cri95": [float(stats.beta.ppf(0.025, 1 + k, 1 + n - k)),
                                            float(stats.beta.ppf(0.975, 1 + k, 1 + n - k))],
                                  "draws_summary": U.summ(draws)}
    # model curves (analytic + jittered MC); MC repeated B times? -> one M-sample per (d, c) per draw is costly;
    # the MC itself has no input uncertainty: B independent M-samples give its Monte Carlo spread.
    stats_c = {}
    for c in C_S:
        pd_ = np.zeros((B, len(D_MS)))
        mdelay = np.zeros(B)
        first = None
        for b in range(B):
            r = residual_samples(c, M, rng_m)
            pd_[b] = [(r <= d / 1000.0).mean() for d in D_MS]
            mdelay[b] = r.mean()
            if first is None:
                first = r
        stats_c[c] = {"p": pd_, "delay": mdelay, "first": first}
        for i, d in enumerate(D_MS):
            res["curves"][f"d={d}ms|c={c}s"] = {"analytic_min1_d_over_c": min(1.0, d / 1000.0 / c),
                                                "mc_jittered": U.summ(pd_[:, i])}
    # empirical vs analytic at d = 50 ms, c = 0.25 s
    tr = {k: v for k, v in cells.items() if v["kind"] == "transient" and not k.startswith("v5")}
    groups = {"pooled_v6_transient": list(tr)}
    for tgt in ("weights", "tau", "preprocessing"):
        groups[f"{tgt}_v6_transient"] = [k for k in tr if tr[k]["target"] == tgt]
    v5tr = [k for k, v in cells.items() if k.startswith("v5") and v["kind"] == "transient"]
    for k in v5tr:
        groups[k] = [k]
    pm = stats_c[0.25]["p"][:, D_MS.index(50)]
    for gname, members in groups.items():
        k = sum(cells[m]["k"] for m in members)
        n = sum(cells[m]["n"] for m in members)
        post = rng.beta(1 + k, 1 + n - k, B)
        an = 0.05 / 0.25
        # two-sided exact binomial test of the analytic value (exploratory)
        p_binom = float(stats.binomtest(k, n, an).pvalue)
        res["comparison"][gname] = {
            "k": k, "n": n, "empirical": k / n,
            "posterior_cri95": [float(stats.beta.ppf(0.025, 1 + k, 1 + n - k)),
                                float(stats.beta.ppf(0.975, 1 + k, 1 + n - k))],
            "analytic": an, "mc_jittered": U.summ(pm),
            "analytic_inside_cri95": bool(stats.beta.ppf(0.025, 1 + k, 1 + n - k) <= an <=
                                          stats.beta.ppf(0.975, 1 + k, 1 + n - k)),
            "posterior_p_empirical_gt_analytic": float(np.mean(post > an)),
            "binomial_test_p_vs_analytic": p_binom}
        if gname.startswith("v5"):
            hold = np.array(cells[members[0]]["hold_ms"]) / 1000.0
            res["comparison"][gname]["analytic_with_measured_hold"] = float(np.mean(np.minimum(1, hold / 0.25)))
    # persistent: time to detect vs analytic residual distribution at c = 0.25
    resid = stats_c[0.25]["first"] * 1000.0
    an_mean = 0.25 * (1 + 1 / 12) / 2 * 1000.0   # E[X^2] / (2 E[X]) for X = c U(0.5, 1.5)
    pers = {k: v for k, v in cells.items() if v["kind"] == "persistent"}
    for name, c in pers.items():
        t = np.array(c["ttd_ms"], float)
        bm = np.array([np.median(t[rng.integers(0, len(t), len(t))]) for _ in range(B)])
        bmean = np.array([np.mean(t[rng.integers(0, len(t), len(t))]) for _ in range(B)])
        ks = stats.ks_2samp(t, resid)
        res["persistent_ttd"][name] = {"n_detected": len(t), "median_ms": float(np.median(t)),
                                       "median_bootstrap": U.summ(bm), "mean_ms": float(t.mean()),
                                       "mean_bootstrap": U.summ(bmean), "max_ms": float(t.max()),
                                       "ks_vs_analytic_residual_p": float(ks.pvalue)}
    res["persistent_ttd"]["analytic_residual_c0.25"] = {"mean_ms": an_mean, "median_mc_ms": float(np.median(resid)),
                                                        "max_ms": 0.25 * 1.5 * 1000.0}
    # wrong decisions before detection (persistent faults; the rebuild ends them)
    rate_check = {}
    for name, c in pers.items():
        rate_check[name] = sum(c["served"]) / (sum(c["ttd_ms"]) / 1000.0) if sum(c["ttd_ms"]) > 0 else None
    for cint in C_S:
        delay = stats_c[cint]["delay"]   # mean detection delay (s) per MC sample
        for name, c in pers.items():
            w, s = sum(c["wrong"]), sum(c["served"])
            share = rng.beta(1 + w, 1 + s - w, B)
            res["wrong_decisions"][f"{name}|c={cint}s"] = {
                "plan_bound_rows_per_s_x_delay": U.summ(ROWS_PER_S * delay),
                "with_measured_wrong_share": U.summ(ROWS_PER_S * delay * share),
                "wrong_total": w, "served_total": s}
    res["served_rate_check_per_s"] = rate_check
    # exploratory: effective window extension delta from the pooled v6 transient point
    k, n = res["comparison"]["pooled_v6_transient"]["k"], res["comparison"]["pooled_v6_transient"]["n"]
    post = rng.beta(1 + k, 1 + n - k, B)
    delta = post * 0.25 - 0.05
    res["exploratory_delta"]["delta_s"] = U.summ(delta)
    for cint in C_S:
        for d in D_MS:
            res["exploratory_delta"][f"d={d}ms|c={cint}s"] = U.summ(np.clip((d / 1000.0 + delta) / cint, 0, 1))
    res["exploratory_delta"]["note"] = ("extrapolation of one measured point (d = 50 ms, c = 0.25 s) under the "
                                        "uniform-phase model; not validated at other (d, c)")
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--B", type=int, default=U.B_DEFAULT)
    ap.add_argument("--M", type=int, default=U.M_DEFAULT)
    a = ap.parse_args()
    I = U.Inputs()
    m6 = I.json(U.V6 / "harness_v6_M.json")["rows"]
    m5 = I.json(U.V5 / "harness_v5_M.json")["rows"]
    m5f4 = I.json(U.V5 / "harness_v5_M_freeze4.json")["rows"]
    c6 = I.json(U.V6 / "harness_v6_C.json")["rows"]
    cells = cells_v6(m6)
    cells.update(cells_v5(m5, "freeze10"))
    cells.update(cells_v5(m5f4, "freeze4"))
    q = {r["cell"]: (r.get("value"), r.get("per_run")) for r in m6 if r["cell"].startswith("M6_Q_")}
    res = run(a.M, a.B, cells, 0)
    res2 = run(2 * a.M, a.B, cells, 0)
    conv = U.convergence(res, res2, 0.01)
    selfcheck_cost = [{k: v for k, v in r.items() if k in ("cell", "value", "observed")} for r in c6
                      if "selfcheck" in r["cell"].lower() or "self_check" in r["cell"].lower()]
    U.write("u3_faults.json", {
        "meta": U.meta("U3", I, a.B, a.M, notes=[
            "POST HOC UQ. M = simulated faults per (d, c) and draw; B = posterior / bootstrap draws; D7.",
            "v5 cells labelled v5 (freeze 10 final, freeze 4 first run).",
            "Rows marked precondition_failed are excluded (the run was repeated on a fresh supervisor); "
            "v6 weights_single_transient has one such row although RESULTS_V6 5.5 says 0 precondition restarts.",
            "Self-check = fault detector, not a defence against a ptrace-capable attacker (RESULTS_V6 sec. 15)."]),
        "cells": cells, "quarantine_cells_v6": q, "selfcheck_cost_rows_v6_C": selfcheck_cost,
        "results": res, "convergence_M_vs_2M": conv})


if __name__ == "__main__":
    main()
