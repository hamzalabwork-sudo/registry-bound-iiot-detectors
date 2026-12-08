"""U1 v7 - POST HOC amendment after the round-6 reviews (uq/DEVIATIONS.md D14, D15): what 5 offsets imply.

(a) The 5 measured offsets per set (from uq/out/u1_availability.json inputs_used; no new measurement).
(b) Per-episode blind seconds over the 5 runs (d - time to blind + recovery; min / max run) - deterministic.
(c) Day-level predictive Monte Carlo with the U1 model WITHOUT the bootstrap layer: alternating renewal (Exp up-times
    at lambda = 1/day, fixed scenario duration 30 s / 5 min / 1 h), per-episode offsets drawn from the 5 measured runs,
    no reboots; per simulated day: blind seconds and stale-serving seconds (u1_availability.day_add, imported
    unchanged). Reported: P(blind > 0), mean, median, p90, p99, max per day; episodes-per-day distribution. Compared
    with the U1 bootstrap interval for the EXPECTED blind seconds per day.
Seed SeedSequence([20261204, 1, 7]); M = 200,000 days; convergence: same seed with 2M.

SCENARIOS, NOT ESTIMATES. python -I uq/u1_offsets_v7.py -> uq/out/u1_offsets_v7.json
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import uqcommon as U  # noqa: E402
import u1_availability as U1  # noqa: E402  (imported unchanged: day_add)

import numpy as np  # noqa: E402

DAY = 86400.0
LAM = 1 / DAY
DURS = {"30s": 30.0, "5min": 300.0, "1h": 3600.0}
POLICIES = ["fail_closed", "bounded_30", "bounded_120", "bounded_300", "bounded_600"]


def ttb_rec(D, pol):
    """per-run (time to blind, recovery) arrays (5 runs) for an outage episode, as in U1 without reboots."""
    if pol == "fail_closed":
        return np.asarray(D["fc_out"])[:, 0], np.asarray(D["fc_out"])[:, 1]
    b = float(pol.split("_")[1])
    bo = np.asarray(D["b_out"])
    return b + bo[:, 0] - 30.0, bo[:, 2]


def q(x):
    x = np.asarray(x, float)
    return {"p_gt0": float(np.mean(x > 0)), "mean": float(x.mean()), "median": float(np.median(x)),
            "p90": float(np.percentile(x, 90)), "p99": float(np.percentile(x, 99)), "max": float(x.max()),
            "sd": float(x.std(ddof=1))}   # sd added by D16 (post hoc diagnostic)


def simulate(D_all, M, seed):
    rng = np.random.default_rng(np.random.SeedSequence(seed))
    T = M * DAY
    out = {}
    for bk in ("ledger", "tuf"):
        D = D_all[bk]
        for dn, d in DURS.items():
            n = int(T * LAM * 1.2 + 10 * np.sqrt(T * LAM) + 100)
            while True:
                up = rng.exponential(1 / LAM, n)
                s = np.cumsum(up + np.concatenate([[0.0], np.full(n - 1, d)]))
                if s[-1] >= T:
                    break
                n = int(n * 1.5)
            s = s[s < T]
            e = s + d
            ne = len(s)
            j = rng.integers(0, 5, ne)
            cnt = np.bincount(np.minimum(np.floor(s / DAY).astype(np.int64), M - 1), minlength=M)
            epi = {"p0": float(np.mean(cnt == 0)), "p1": float(np.mean(cnt == 1)), "p2": float(np.mean(cnt == 2)),
                   "p_ge3": float(np.mean(cnt >= 3)), "mean": float(cnt.mean()), "max": int(cnt.max())}
            pols = {}
            for pol in POLICIES:
                ttb_r, rec_r = ttb_rec(D, pol)
                ttb, rec = ttb_r[j], rec_r[j]
                blind, anyb = np.zeros(M), np.zeros(M, bool)
                stale, anys = np.zeros(M), np.zeros(M, bool)
                v = d > ttb
                U1.day_add(blind, anyb, (s + ttb)[v], (e + rec)[v], T)
                U1.day_add(stale, anys, s, s + np.minimum(d, ttb), T)
                pols[pol] = {"blind_s_per_day": q(blind), "stale_serving_s_per_day": q(stale)}
            out[f"{bk}|outage|{dn}|1/day|reboot 0"] = {"episodes_per_day": epi, "policies": pols}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--M", type=int, default=200000)
    a = ap.parse_args()
    I = U.Inputs()
    u1 = I.json(U.OUTDIR / "u1_availability.json")
    U1_M = int(u1["meta"]["M"])
    D_all = u1["inputs_used"]
    offsets = {}
    for bk in ("ledger", "tuf"):
        D = D_all[bk]
        fc, bo, rr = np.asarray(D["fc_out"]), np.asarray(D["b_out"]), np.asarray(D["b_rr"])
        offsets[bk] = {
            "fail_closed_outage_time_to_blind_s": fc[:, 0].tolist(), "fail_closed_outage_recovery_s": fc[:, 1].tolist(),
            "bounded30_outage_time_to_blind_s": bo[:, 0].tolist(), "bounded_overshoot_over_30s": (bo[:, 0] - 30).tolist(),
            "bounded30_outage_recovery_s": bo[:, 2].tolist(),
            "bounded_repeated_reboots_last_answer_s": rr[:, 0].tolist(), "bounded_repeated_reboots_recovery_s":
                rr[:, 1].tolist(),
            "restart_gap_s_v51": np.asarray(D["R"])[:, 0].tolist(),
            "degraded_reboot_recovery_s_v5": np.asarray(D["deg_rb"])[:, 0].tolist(),
            "fail_closed_reboot_recovery_s_v5": np.asarray(D["fc_rb"])[:, 0].tolist(),
            "n_runs_per_set": 5}
    per_episode = {}
    for bk in ("ledger", "tuf"):
        for dn, d in DURS.items():
            for pol in POLICIES:
                ttb, rec = ttb_rec(D_all[bk], pol)
                be = np.where(d > ttb, d - ttb + rec, 0.0)
                st = np.minimum(d, ttb)
                per_episode[f"{bk}|{dn}|{pol}"] = {"blind_s_runs": be.tolist(), "blind_min": float(be.min()),
                                                   "blind_max": float(be.max()), "stale_min": float(st.min()),
                                                   "stale_max": float(st.max())}
    seed = [U.MASTER_SEED, 1, 7]
    res = simulate(D_all, a.M, seed)
    res2 = simulate(D_all, 2 * a.M, seed)
    conv = U.convergence(res, res2, 0.01)
    comp = {}
    for k in res:
        for pol in POLICIES:
            u1c = u1["results"][k]["policies"][pol]
            comp[f"{k}|{pol}"] = {"u1_expected_blind_s_per_day_bootstrap": u1c["blind_s_per_day"],
                                  "u1_expected_stale_s_per_day_bootstrap": u1c["stale_serving_exposure_s_per_day"],
                                  "day_level_blind": res[k]["policies"][pol]["blind_s_per_day"],
                                  "day_level_stale": res[k]["policies"][pol]["stale_serving_s_per_day"]}
            # D16 (post hoc diagnostic): Monte Carlo noise of a mean over U1's M = 10,000 days vs the U1 half width
            for nm, dl, uu in (("blind", res[k]["policies"][pol]["blind_s_per_day"], u1c["blind_s_per_day"]),
                               ("stale", res[k]["policies"][pol]["stale_serving_s_per_day"],
                                u1c["stale_serving_exposure_s_per_day"])):
                se = dl["sd"] / np.sqrt(U1_M)
                comp[f"{k}|{pol}"][f"d16_{nm}"] = {
                    "day_level_sd": dl["sd"], "mc_se_of_mean_over_u1_M_days": se, "mc_95_half_width": 1.96 * se,
                    "u1_95_half_width": (uu["hi95"] - uu["lo95"]) / 2.0,
                    "share_of_u1_half_width_from_mc": (1.96 * se / ((uu["hi95"] - uu["lo95"]) / 2.0)
                                                       if uu["hi95"] > uu["lo95"] else None)}
    U.write("u1_offsets_v7.json", {
        "meta": U.meta("U1", I, None, a.M, extra_code=[Path(U1.__file__).resolve()], notes=[
            "POST HOC AMENDMENT v7 after the round-6 reviews (DEVIATIONS D14, D15).",
            "lambda = 1/day and the durations are SCENARIOS, not estimates. No bootstrap layer: offsets drawn from the 5 "
            "measured runs per episode. No reboots.",
            "For 5 exchangeable continuous offsets, P(new offset in [min, max]) = 4/6, P(above max) = 1/6."]),
        "seed": seed, "offsets_5_runs": offsets, "per_episode_blind_over_5_runs": per_episode,
        "exchangeable_n5": {"p_new_in_min_max": 4 / 6, "p_new_above_max": 1 / 6, "p_new_below_min": 1 / 6},
        "day_level": res, "comparison_with_u1_expectation_interval": comp,
        "convergence_M_vs_2M": conv})


if __name__ == "__main__":
    main()
