"""U1 - availability and the choice of the offline budget B_off (POST HOC UQ; uq/UQ_PLAN.md U1; DEVIATIONS D4, D5).

Alternating-renewal timeline of M simulated days per bootstrap draw (B draws). Registry-unreachable episodes
(outage type, measured offsets of the v6 A6 / AL outage cells) or natural ledger stalls (chain reachable, no new block)
arrive at rate lambda during up-time (scenario grid); durations = scenario grid {30 s, 5 min, 1 h} or bootstrap from
the measured gap multisets (N1 = v6 CEN gap histogram, N1-hb = heartbeat window, N2 = stalls > max_block_age).
Reboots arrive as a Poisson process (scenario {0, 1/week}). Policies: fail_closed, degraded, bounded(B_off) for
B_off in {10, 30, 60, 120, 300, 600} s. Every measured 5-run set is bootstrapped (runs resampled with their fields
paired) in every draw; per episode one run of the resampled set is drawn.

SCENARIO GRIDS (lambda, durations, reboot rate) ARE SCENARIOS, NOT ESTIMATES OF PLANT BEHAVIOUR.

python -I uq/u1_availability.py [--B 2000] [--M 10000] [--workers 8] [--no-convergence]
  -> uq/out/u1_availability.json
"""
import argparse
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import uqcommon as U  # noqa: E402

import numpy as np  # noqa: E402

DAY = 86400.0
BOFF = [10, 30, 60, 120, 300, 600]
COLS = ["fail_closed", "degraded"] + [f"bounded_{b}" for b in BOFF]
LAMBDAS = {"1/h": 1 / 3600.0, "1/day": 1 / DAY, "1/week": 1 / (7 * DAY)}
REBOOTS = {"0": 0.0, "1/week": 1 / (7 * DAY)}
SCEN_D = {"30s": 30.0, "5min": 300.0, "1h": 3600.0}
MAX_BLOCK_AGE = 30.0
CONF_DEPTH = 2
BLOCK_INTERVAL = 1.0   # measured (v6 W / CEN: 1-s gaps)
STALL_TTB = MAX_BLOCK_AGE - CONF_DEPTH * BLOCK_INTERVAL   # D5(d): 28 s, configuration-derived


# ------------------------------------------------------------------ inputs
def runs(rows, cell, fields):
    out = []
    for r in rows:
        c = r["cell"]
        if c.startswith(cell + "#"):
            out.append([np.nan if r.get(f) is None else float(r[f]) for f in fields])
    a = np.array(out, float)
    assert len(a) == 5, (cell, len(a))
    return a


def load_inputs(I):
    v6A = I.json(U.V6 / "harness_v6_A.json")["rows"]
    v6AL = I.json(U.V6 / "harness_v6_AL.json")["rows"]
    v5AD = I.json(U.V5 / "harness_v5_AD_ledger.json")["rows"]
    v5AT = I.json(U.V5 / "harness_v5_A_tuf.json")["rows"]
    v51L = I.json(U.V5 / "harness_v51_A_ledger.json")["rows"]
    v51T = I.json(U.V5 / "harness_v51_A_tuf.json")["rows"]
    cen = I.json(U.V6 / "harness_v6_CEN.json")
    w6 = I.json(U.V6 / "harness_v6_W.json")
    c51 = I.json(U.V5 / "purechain_block_census_1.json")
    c52 = I.json(U.V5 / "purechain_block_census_2.json")
    D = {}
    for bk, v6, v5, v51, pre5 in (("ledger", v6AL, v5AD, v51L, "A_ledger"), ("tuf", v6A, v5AT, v51T, "A_tuf")):
        p6 = f"A6_{bk}"
        D[bk] = {
            "fc_out": runs(v6, f"{p6}_fail_closed_outage", ["value", "recover_s"]),
            "b_out": runs(v6, f"{p6}_bounded_outage", ["value", "last_ok_s", "recover_s"]),
            "b_rr": runs(v6, f"{p6}_bounded_repeated_reboots", ["last_ok_s", "recover_s"]),
            "deg_rb": runs(v5, f"{pre5}_degraded_reboot", ["recover_s"]),
            "fc_rb": runs(v5, f"{pre5}_fail_closed_reboot", ["recover_s"]),
            "R": runs(v51, f"V51_{pre5}_bounded_reboot", ["gap"]),
            "deg_out_never_blind": [r["observed"] for r in v5 if r["cell"].startswith(f"{pre5}_degraded_outage#")],
        }
    # gap multisets
    hist = cen["rows"][0]["census"]["gap_hist"]
    n1 = np.repeat(np.array([float(k) for k in hist]), [int(v) for v in hist.values()])
    wc = [r for r in w6["rows"] if r["cell"] == "W6_census"][0]
    n1hb = np.repeat(np.array([float(k) for k in wc["gap_hist"]]), [int(v) for v in wc["gap_hist"].values()])
    n2 = np.array([float(c51["gap_max"])] + [float(k) for k in hist if float(k) > MAX_BLOCK_AGE])
    full_min = list(c52["blocks_per_minute"].values())[1:-1]
    stall_info = {
        "N1_v6_CEN_gaps": {"n": int(len(n1)), "hist": hist, "seconds": cen["rows"][0]["census"]["seconds"]},
        "N1hb_v6_W_freeze2_gaps": {"n": int(len(n1hb)), "hist": wc["gap_hist"], "seconds": wc["seconds"],
                                   "heartbeats_sent": wc["heartbeats_sent"]},
        "N2_stalls_over_max_block_age_s": n2.tolist(),
        "census_exposure_s": {"v5_census_1": c51["t_span_s"], "v5_census_2": c52["t_span_s"],
                              "v6_CEN": cen["rows"][0]["census"]["seconds"]},
        "v5_census_2_min_full_minute_blocks": int(min(full_min)),
        "stalls_over_30s_observed": int(len(n2)),
        "census_seconds_total": float(c51["t_span_s"] + c52["t_span_s"] + cen["rows"][0]["census"]["seconds"]),
        "heartbeat_window_seconds_without_gap_over_1s": float(wc["seconds"]),
        "rule_of_three_upper_rate_per_h_with_heartbeat": 3.0 / float(wc["seconds"]) * 3600.0,
        "note": "observed in our census windows (mixed traffic); not an estimate of plant or chain behaviour",
    }
    return D, {"N1": n1, "N1hb": n1hb, "N2": n2}, stall_info


# ------------------------------------------------------------------ per-day accumulation
def day_add(sec, anyd, s, e, T):
    e = np.minimum(e, T)
    m = e > s
    s, e = s[m], e[m]
    if len(s) == 0:
        return
    nd = len(sec)
    d0 = np.minimum(np.floor(s / DAY).astype(np.int64), nd - 1)
    d1 = np.minimum(np.floor((e - 1e-6) / DAY).astype(np.int64), nd - 1)
    d1 = np.maximum(d1, d0)
    assert np.all(d1 - d0 <= 1)
    same = d0 == d1
    sec += np.bincount(d0[same], weights=(e - s)[same], minlength=len(sec))
    df = ~same
    if df.any():
        sec += np.bincount(d0[df], weights=((d0[df] + 1) * DAY - s[df]), minlength=len(sec))
        sec += np.bincount(d1[df], weights=(e[df] - d1[df] * DAY), minlength=len(sec))
    anyd[d0] = True
    anyd[d1] = True


def sim_group(job):
    g, D, gaps, B, M, seed = job
    bk, kind, dsrc, lam, rho = g["backend"], g["kind"], g["dur"], g["lambda"], g["reboot"]
    # separate streams: bootstrap resampling (identical in the M and 2M runs) and Monte Carlo draws
    rng_b = np.random.default_rng(np.random.SeedSequence(seed + [0]))
    rng = np.random.default_rng(np.random.SeedSequence(seed + [1, M]))
    T = M * DAY
    d_ = D[bk]
    ncol = len(COLS)
    out = {k: np.zeros((B, ncol)) for k in ("p_any", "blind", "p_any_epi", "blind_epi", "expo")}
    eff_rate, ignored_multi = [], 0
    for b in range(B):
        def bs(a):
            return a[rng_b.integers(0, len(a), len(a))]
        fc_out, b_out, b_rr = bs(d_["fc_out"]), bs(d_["b_out"]), bs(d_["b_rr"])
        deg_rb, fc_rb, R = bs(d_["deg_rb"])[:, 0], bs(d_["fc_rb"])[:, 0], bs(d_["R"])[:, 0]
        if dsrc in SCEN_D:
            dur_val = SCEN_D[dsrc]
            mean_d = dur_val
        else:
            pool = bs(gaps[dsrc])
            mean_d = float(pool.mean())
        n = int(T / (1 / lam + mean_d) * 1.05 + 10 * np.sqrt(T * lam) + 100)
        while True:
            up = rng.exponential(1 / lam, n)
            d = np.full(n, dur_val) if dsrc in SCEN_D else pool[rng.integers(0, len(pool), n)]
            s = np.cumsum(up + np.concatenate([[0.0], d[:-1]]))
            if s[-1] >= T:
                break
            n = int(n * 1.5)
        keep = s < T
        s, d = s[keep], d[keep]
        e = s + d
        ne = len(s)
        eff_rate.append(ne / M)
        j = rng.integers(0, 5, ne)     # run index per episode (fail_closed / bounded outage cells)
        j2 = rng.integers(0, 5, ne)    # run index for reboot-related offsets
        base = STALL_TTB if kind == "stall" else 0.0
        if kind == "stall":
            ttb_fc = np.full(ne, STALL_TTB)
        else:
            ttb_fc = fc_out[j, 0]
        rec_fc = fc_out[j, 1]
        ov = b_out[j, 0] - 30.0
        gap_lt = b_out[j, 0] - b_out[j, 1]
        rec_b = b_out[j, 2]
        # reboots
        nr = rng.poisson(rho * T) if rho > 0 else 0
        tr = np.sort(rng.uniform(0, T, nr))
        Rr = R[rng.integers(0, 5, nr)]
        k = np.searchsorted(s, tr, side="right") - 1
        inside = (k >= 0) & (tr < e[np.maximum(k, 0)])
        kin, tin, Rin = k[inside], tr[inside], Rr[inside]
        if len(kin):
            _, first = np.unique(kin, return_index=True)
            ignored_multi += len(kin) - len(first)
            kin, tin, Rin = kin[first], tin[first], Rin[first]
        tout, Rout = tr[~inside], Rr[~inside]
        u = tin - s[kin]
        for ci, col in enumerate(COLS):
            sec_e = np.zeros(M)
            any_e = np.zeros(M, bool)
            sec_x = np.zeros(M)
            any_x = np.zeros(M, bool)
            if col == "fail_closed":
                ttb = ttb_fc.copy()
                rec = rec_fc.copy()
                if len(kin):
                    ttb[kin] = np.minimum(ttb[kin], u)
                    rec[kin] = fc_rb[j2[kin]]
                v = d > ttb
                day_add(sec_e, any_e, (s + ttb)[v], (e + rec)[v], T)
                expo_end = s + np.minimum(d, ttb)
                day_add(sec_x, any_x, s, expo_end, T)
            elif col == "degraded":
                if len(kin):
                    day_add(sec_e, any_e, tin, e[kin] + deg_rb[j2[kin]], T)
                expo_end = e.copy()
                if len(kin):
                    expo_end[kin] = tin
                day_add(sec_x, any_x, s, expo_end, T)
            else:
                boff = float(col.split("_")[1])
                ttb = base + boff + ov
                rec = rec_b.copy()
                expo_end = s + np.minimum(d, ttb)
                if len(kin):
                    ttb_r = base + boff + (b_rr[j2[kin], 0] - 30.0) + gap_lt[kin]
                    ttb[kin] = ttb_r
                    rec[kin] = b_rr[j2[kin], 1]
                    before = u < ttb_r
                    rs = tin[before]
                    re_ = np.where(d[kin][before] > ttb_r[before], np.minimum(tin[before] + Rin[before],
                                                                              s[kin][before] + ttb_r[before]),
                                   tin[before] + Rin[before])
                    day_add(sec_e, any_e, rs, re_, T)
                    expo_end[kin] = s[kin] + np.minimum(d[kin], ttb_r)
                    # exposure excludes the restart gap
                    ov_lo = np.maximum(rs, s[kin][before])
                    ov_hi = np.minimum(re_, expo_end[kin][before])
                    cut = np.maximum(0.0, ov_hi - ov_lo)
                    sec_x -= np.bincount(np.minimum(np.floor(rs / DAY).astype(np.int64), M - 1), weights=cut, minlength=M)
                v = d > ttb
                day_add(sec_e, any_e, (s + ttb)[v], (e + rec)[v], T)
                day_add(sec_x, any_x, s, expo_end, T)
            # restart gaps outside episodes (every policy)
            sec_all, any_all = sec_e.copy(), any_e.copy()
            if len(tout):
                day_add(sec_all, any_all, tout, tout + Rout, T)
            out["p_any"][b, ci] = any_all.mean()
            out["blind"][b, ci] = sec_all.mean()
            out["p_any_epi"][b, ci] = any_e.mean()
            out["blind_epi"][b, ci] = sec_e.mean()
            out["expo"][b, ci] = sec_x.mean()
    res = {}
    names = {"p_any": "p_any_blindness_per_day", "blind": "blind_s_per_day",
             "p_any_epi": "p_any_blindness_per_day_episodes_only", "blind_epi": "blind_s_per_day_episodes_only",
             "expo": "stale_serving_exposure_s_per_day"}
    for ci, col in enumerate(COLS):
        res[col] = {names[k]: U.summ(out[k][:, ci]) for k in out}
    return g["key"], {"group": {k: v for k, v in g.items() if k != "key"},
                      "episodes_per_day": U.summ(eff_rate), "reboots_in_same_episode_ignored": int(ignored_multi),
                      "policies": res}


def analytic_check(D, gaps, g):
    """Expected blind seconds per day without reboots, from the un-bootstrapped inputs (renewal-reward)."""
    bk, kind, dsrc, lam = g["backend"], g["kind"], g["dur"], g["lambda"]
    d = np.array([SCEN_D[dsrc]]) if dsrc in SCEN_D else gaps[dsrc]
    fc, bo = D[bk]["fc_out"], D[bk]["b_out"]
    cyc = 1 / lam + d.mean()
    out = {}
    ttbs = {"fail_closed": (np.full(5, STALL_TTB) if kind == "stall" else fc[:, 0], fc[:, 1])}
    base = STALL_TTB if kind == "stall" else 0.0
    for bo_ in BOFF:
        ttbs[f"bounded_{bo_}"] = (base + bo_ + bo[:, 0] - 30.0, bo[:, 2])
    for col, (tt, rc) in ttbs.items():
        per = np.mean([np.mean(np.where(d > t, d - t + r, 0.0)) for t, r in zip(tt, rc)])
        out[col] = DAY / cyc * per
    out["degraded"] = 0.0
    return out


def run(M, B, workers, D, gaps, stream):
    groups = []
    for bk in ("ledger", "tuf"):
        for dn in SCEN_D:
            for ln, lv in LAMBDAS.items():
                for rn, rv in REBOOTS.items():
                    groups.append({"key": f"{bk}|outage|{dn}|{ln}|reboot {rn}", "backend": bk, "kind": "outage",
                                   "dur": dn, "lambda": lv, "lambda_name": ln, "reboot": rv, "reboot_name": rn})
    for dn in ("N1", "N1hb", "N2"):
        for ln, lv in LAMBDAS.items():
            for rn, rv in REBOOTS.items():
                groups.append({"key": f"ledger|stall|{dn}|{ln}|reboot {rn}", "backend": "ledger", "kind": "stall",
                               "dur": dn, "lambda": lv, "lambda_name": ln, "reboot": rv, "reboot_name": rn})
    jobs = [(g, D, gaps, B, M, [U.MASTER_SEED, 1, stream, gi]) for gi, g in enumerate(groups)]
    res = {}
    with ProcessPoolExecutor(max_workers=workers) as ex:
        for key, r in ex.map(sim_group, jobs):
            res[key] = r
            print("done", key, flush=True)
    checks = {}
    for g in groups:
        if g["reboot"] == 0:
            a = analytic_check(D, gaps, g)
            mc = {c: res[g["key"]]["policies"][c]["blind_s_per_day"]["median"] for c in a}
            checks[g["key"]] = {"analytic_blind_s_per_day": a, "mc_median_blind_s_per_day": mc}
    return res, checks


def attacker_timer(D, B, rng):
    """A network attacker who blocks the registry path obtains B_off + overshoot of stale serving (bounded)."""
    out = {}
    for bk in ("ledger", "tuf"):
        ov = D[bk]["b_out"][:, 0] - 30.0
        means = np.array([ov[rng.integers(0, 5, 5)].mean() for _ in range(B)])
        single = np.array([ov[rng.integers(0, 5)] for _ in range(B)])
        out[bk] = {"overshoot_runs_s": ov.tolist(),
                   "overshoot_mean_bootstrap": U.summ(means),
                   "stale_serving_window_s": {str(b): {"mean_bootstrap": U.summ(b + means),
                                                       "single_episode_predictive": U.summ(b + single)}
                                              for b in BOFF},
                   "fail_closed_time_to_blind_runs_s": D[bk]["fc_out"][:, 0].tolist()}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--B", type=int, default=U.B_DEFAULT)
    ap.add_argument("--M", type=int, default=U.M_DEFAULT)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--no-convergence", action="store_true")
    ap.add_argument("--out", default="u1_availability.json")
    a = ap.parse_args()
    I = U.Inputs()
    D, gaps, stall_info = load_inputs(I)
    res, checks = run(a.M, a.B, a.workers, D, gaps, 0)
    conv = None
    if not a.no_convergence:
        res2, _ = run(2 * a.M, a.B, a.workers, D, gaps, 0)
        conv = U.convergence(res, res2, 0.01)
        conv["what"] = "every reported number (medians and 95 % interval ends) of the M run vs the 2M run"
        U.write(a.out.replace(".json", "_2M.json"), {"meta": U.meta("U1", I, a.B, 2 * a.M), "results": res2})
    atk = attacker_timer(D, a.B, U.rng_for(1, 9))
    inputs_used = {bk: {k: (v.tolist() if hasattr(v, "tolist") else v) for k, v in D[bk].items()} for bk in D}
    U.write(a.out, {
        "meta": U.meta("U1", I, a.B, a.M, notes=[
            "POST HOC UQ. lambda, scenario durations and reboot rates are SCENARIOS, not estimates of plant behaviour.",
            "Deviations D4, D5 (uq/DEVIATIONS.md).",
            f"Ledger stall: fail_closed blind {STALL_TTB} s into the gap (max_block_age 30 s - c 2 x 1 s).",
            "p_any_blindness_per_day includes restart gaps from reboots; *_episodes_only excludes restart gaps outside "
            "episodes."]),
        "inputs_used": inputs_used, "stall_info": stall_info, "attacker_timer": atk,
        "analytic_check_no_reboot": checks, "results": res, "convergence_M_vs_2M": conv})


if __name__ == "__main__":
    main()
