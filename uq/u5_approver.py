"""U5 - approver differential test with valid bounds for a proportion (POST HOC re-analysis of v5; uq/UQ_PLAN.md U5;
DEVIATIONS D9). The v6 pre-registered corrected approver test (RESULTS_V6 sec. 9(b)) is separate and takes precedence.

Inputs: chain/runs/v5/backdoor_v5_{xiiotid, xiiotid_random, cic2025, cic2025_time, cic2025_dev}.json
  honest references: 5 honest fine-tunes (seeds 11-15) + 4 retrain seeds; backdoored fine-tunes: seeds 11-15.
  T2 = probe_lost_detection = k / n on the argmax probe cell (n = rows_accepted; support [0, 1]).
Rules (level 99.5 %, the v5 level):
  registered   the recorded v5 decision (t-band on 4-5 references; bounds > 1 possible) - INVALID for a proportion
  BB-quantile  beta-binomial ML fit to the 9 honest (k, n); bound = 0.995 quantile of the fitted Beta
  BB-predictive  beta-binomial predictive P(K >= k_bd | n_bd) < 0.005
  CP-pooled    one-sided 99.5 % Clopper-Pearson upper bound of the pooled honest proportion (ignores between-reference
               variation: anti-conservative, reported for completeness)
  bootstrap    honest references resampled B times; BB-quantile bound refitted (method of moments for speed and
               stability); share of draws in which the backdoored value exceeds the bound
  permutation  exact one-sided permutation p of mean(backdoored) - mean(honest) over C(14, 5) = 2,002 labellings
  AUC          Mann-Whitney AUC of T2 (backdoored vs honest) with a stratified bootstrap interval
T1 (validation disagreement) is reported with the permutation / AUC / rank rules only (its n is not recorded).

python -I uq/u5_approver.py -> uq/out/u5_approver.json
"""
import argparse
import itertools
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import uqcommon as U  # noqa: E402

import numpy as np  # noqa: E402
from scipy import optimize, special, stats  # noqa: E402

SPLITS = ["xiiotid", "xiiotid_random", "cic2025", "cic2025_time", "cic2025_dev"]
LEVEL = 0.995


def bb_loglik(params, k, n):
    a, b = np.exp(params)
    return -np.sum(special.gammaln(n + 1) - special.gammaln(k + 1) - special.gammaln(n - k + 1)
                   + special.betaln(k + a, n - k + b) - special.betaln(a, b))


def bb_fit(k, n):
    p = k / n
    m, v = p.mean(), p.var(ddof=1) if len(p) > 1 else 0.0
    if v <= 0 or m <= 0 or m >= 1:
        x0 = np.log([1.0, 1.0])
    else:
        c = max(m * (1 - m) / v - 1, 1e-3)
        x0 = np.log([m * c, (1 - m) * c])
    r = optimize.minimize(bb_loglik, x0, args=(k, n), method="Nelder-Mead",
                          options={"xatol": 1e-8, "fatol": 1e-10, "maxiter": 20000})
    a, b = np.exp(r.x)
    return float(a), float(b), bool(r.success)


def mom_bound(p):
    m, v = p.mean(), p.var(ddof=1)
    if v <= 0 or m <= 0 or m >= 1:
        return float(p.max())
    c = m * (1 - m) / v - 1
    if c <= 0:
        return 1.0
    return float(stats.beta.ppf(LEVEL, m * c, (1 - m) * c))


def bb_pred_p(kb, nb, a, b):
    """P(K >= kb) under BetaBinomial(nb, a, b)."""
    return float(stats.betabinom.sf(kb - 1, nb, a, b))


def perm_p(h, bd):
    allv = np.concatenate([h, bd])
    nb = len(bd)
    obs = bd.mean() - h.mean()
    cnt, tot = 0, 0
    for idx in itertools.combinations(range(len(allv)), nb):
        m = np.zeros(len(allv), bool)
        m[list(idx)] = True
        st = allv[m].mean() - allv[~m].mean()
        cnt += st >= obs - 1e-12
        tot += 1
    return cnt / tot, tot


def auc(h, bd):
    return float(np.mean([(x > y) + 0.5 * (x == y) for x in bd for y in h]))


def analyse(d, B, rng):
    ap = d["approver"]
    hon = ap["honest_ft"] + ap["honest_rt"]
    bdr = ap["backdoor"]
    hp = np.array([x["T2_probe_lost_detection"] for x in hon])
    hn = np.array([x["T2_argmax_cell"]["rows_accepted"] for x in hon], float)
    hk = np.round(hp * hn)
    bp = np.array([x["T2_probe_lost_detection"] for x in bdr])
    bn = np.array([x["T2_argmax_cell"]["rows_accepted"] for x in bdr], float)
    bk = np.round(bp * bn)
    out = {"honest_T2": hp.tolist(), "honest_n": hn.tolist(), "backdoored_T2": bp.tolist(), "backdoored_n": bn.tolist()}
    # registered decision as recorded
    bands = bdr[0]["decision"]["bands"]["T2_probe_lost_detection"]
    out["registered"] = {"T2_band_union": bands["union"], "T2_band_ft": bands["ft"], "T2_band_rt": bands["rt"],
                         "band_exceeds_1": bool(bands["union"] > 1),
                         "noticed_T2_union": int(sum(x["decision"]["union"]["T2_alarm"] for x in bdr)),
                         "noticed_recorded_approvers_notice": int(sum(x["decision"]["approvers_notice"] for x in bdr)),
                         "honest_loo_false_alarms_recorded": int(d["summary"]["honest_false_alarms_loo"])}
    # beta-binomial
    a, b, ok = bb_fit(hk, hn)
    bq = float(stats.beta.ppf(LEVEL, a, b))
    predp = [bb_pred_p(int(k), int(n), a, b) for k, n in zip(bk, bn)]
    loo_q, loo_pred = 0, 0
    for i in range(len(hp)):
        m = np.arange(len(hp)) != i
        a_, b_, _ = bb_fit(hk[m], hn[m])
        loo_q += hp[i] > stats.beta.ppf(LEVEL, a_, b_)
        loo_pred += bb_pred_p(int(hk[i]), int(hn[i]), a_, b_) < 1 - LEVEL
    out["bb_quantile"] = {"alpha": a, "beta": b, "fit_converged": ok, "bound": bq,
                          "noticed": int(np.sum(bp > bq)), "honest_loo_false_alarms": int(loo_q)}
    out["bb_predictive"] = {"p_values": predp, "noticed": int(np.sum(np.array(predp) < 1 - LEVEL)),
                            "honest_loo_false_alarms": int(loo_pred)}
    # Clopper-Pearson pooled
    K, N = hk.sum(), hn.sum()
    cp = float(stats.beta.ppf(LEVEL, K + 1, N - K)) if K < N else 1.0
    loo_cp = 0
    for i in range(len(hp)):
        m = np.arange(len(hp)) != i
        Ki, Ni = hk[m].sum(), hn[m].sum()
        loo_cp += hp[i] > stats.beta.ppf(LEVEL, Ki + 1, Ni - Ki)
    out["cp_pooled"] = {"bound": cp, "pooled_k": K, "pooled_n": N, "noticed": int(np.sum(bp > cp)),
                        "honest_loo_false_alarms": int(loo_cp), "note": "ignores between-reference variation"}
    # rank rule (exceeds every honest reference)
    out["rank_max"] = {"bound": float(hp.max()), "noticed": int(np.sum(bp > hp.max())),
                       "note": "with 9 references the max is a ~90 % (not 99.5 %) prediction bound"}
    # bootstrap over honest references (MoM beta bound)
    bnds = np.array([mom_bound(hp[rng.integers(0, len(hp), len(hp))]) for _ in range(B)])
    out["bootstrap_mom_bound"] = {"bound": U.summ(bnds), "share_draws_bound_ge_1": float(np.mean(bnds >= 1)),
                                  "per_seed_share_draws_noticed": [float(np.mean(x > bnds)) for x in bp],
                                  "noticed_majority_of_draws": int(sum(np.mean(x > bnds) > 0.5 for x in bp))}
    # permutation and AUC
    p, tot = perm_p(hp, bp)
    out["permutation"] = {"p_one_sided": p, "n_labellings": tot, "min_attainable": 1 / tot}
    A = auc(hp, bp)
    ab = np.array([auc(hp[rng.integers(0, len(hp), len(hp))], bp[rng.integers(0, len(bp), len(bp))])
                   for _ in range(B)])
    out["auc"] = {"auc": A, "bootstrap": U.summ(ab)}
    # T1
    h1 = np.array([x["T1_val_disagreement"] for x in hon])
    b1 = np.array([x["T1_val_disagreement"] for x in bdr])
    p1, _ = perm_p(h1, b1)
    a1 = np.array([auc(h1[rng.integers(0, 9, 9)], b1[rng.integers(0, 5, 5)]) for _ in range(B)])
    out["T1"] = {"honest": h1.tolist(), "backdoored": b1.tolist(), "permutation_p_one_sided": p1,
                 "auc": auc(h1, b1), "auc_bootstrap": U.summ(a1), "rank_max_noticed": int(np.sum(b1 > h1.max()))}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--B", type=int, default=U.B_DEFAULT)
    a = ap.parse_args()
    I = U.Inputs()
    data = {s: I.json(U.V5 / f"backdoor_v5_{s}.json") for s in SPLITS}
    ref = I.json(U.V6 / "posthoc_v6_backdoor_reanalysis.json")
    res = {s: analyse(data[s], a.B, U.rng_for(5, 0)) for s in SPLITS}
    res2 = {s: analyse(data[s], 2 * a.B, U.rng_for(5, 0)) for s in SPLITS}
    conv = U.convergence(res, res2, 0.01)
    conv["what"] = "B-doubling check (no M in U5)"
    table = {s: {"registered_T2_union": res[s]["registered"]["noticed_T2_union"],
                 "registered_recorded": res[s]["registered"]["noticed_recorded_approvers_notice"],
                 "bb_quantile": res[s]["bb_quantile"]["noticed"], "bb_predictive": res[s]["bb_predictive"]["noticed"],
                 "cp_pooled": res[s]["cp_pooled"]["noticed"], "rank_max": res[s]["rank_max"]["noticed"],
                 "bootstrap_majority": res[s]["bootstrap_mom_bound"]["noticed_majority_of_draws"],
                 "permutation_p": res[s]["permutation"]["p_one_sided"], "auc": res[s]["auc"]["auc"]}
             for s in SPLITS}
    U.write("u5_approver.json", {
        "meta": U.meta("U5", I, a.B, None, notes=[
            "POST HOC re-analysis of v5 data (D9). The v6 pre-registered corrected approver test (RESULTS_V6 9(b)) is "
            "separate and takes precedence.",
            "Trigger-family probes mirror the attacker's trigger family: an upper bound on what approvers notice; "
            "an evasion-aware backdoor escaped the v6 trigger-family test on 25/25 seeds (RESULTS_V6 9(b))."]),
        "noticed_table_of_5": table, "results": res,
        "v6_posthoc_reanalysis_p_one_sided_reference": ref.get("p_one_sided"),
        "convergence_B_vs_2B": conv})


if __name__ == "__main__":
    main()
