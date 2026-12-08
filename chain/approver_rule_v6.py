"""Bounded reference bands for proportion-valued approver statistics (v6, work item 9; round-5 TRIAGE C2, R1 M1,
R4 M2, R9 M1).

The v5 approver rule (backdoor_v5.py docstring item 5) used U = mean + t_{0.995, n-1} sd sqrt(1 + 1/n) on statistics
that are PROPORTIONS (T1 = share of validation rows decided differently, T2 = largest share of lost probe detections).
With n = 4 or 5 honest references the bound exceeded 1 on three splits (1.42 / 2.02 / 2.02), so the test could not
fire there. This module gives bands that live inside [0, 1] and says explicitly when a band cannot be exceeded by any
attainable value ("test undefined", reported as None, never as "not noticed").

Every function takes the honest reference values of one statistic and returns a dict
  {"rule", "U", "n", "defined", ...}
and `notice(x, band)` -> True (x above the band), False (not above), None (band undefined: no attainable value can
exceed it, or fewer than 2 references).

Rules
  t_v5         the v5 formula (unbounded; kept for the side-by-side comparison). defined iff U < 1.
  logit_t      values clipped to [eps, 1 - eps], logit-transformed; one-sided prediction bound
               m + t_{p, n-1} s sqrt(1 + 1/n) on the logit scale, mapped back with the logistic function. Lies in
               (0, 1); defined iff U < 1 - eps (the largest attainable clipped value). Assumes logit-normal honest
               values; includes the parameter uncertainty of a sample of n (t quantile, sqrt(1 + 1/n)).
  beta_mom     Beta(a, b) fitted to the clipped values by the method of moments; U = its p-quantile (plug-in: no
               parameter uncertainty, so optimistic for small n). Variance 0 -> U = the common value ("degenerate");
               variance >= m(1 - m) (no Beta fits) -> undefined.
  rank_max     distribution-free: U = max of the n honest values. Under exchangeability of an honest candidate with
               the references, P(honest candidate > max) <= 1 / (n + 1) (level reported). defined iff U < 1.
eps: T1 (decision disagreement over all validation rows) EPS_T1 = 1e-5; T2 (probe cells need >= 50 rows that the
approved release alarms on) EPS_T2 = 0.5 / 50 = 0.01.
"""
import math

import numpy as np

P_ONE_SIDED = 0.995
EPS_T1 = 1e-5
EPS_T2 = 0.5 / 50


def _t(p, df):
    from scipy.stats import t
    return float(t.ppf(p, df))


def _clean(vals):
    return np.asarray([float(v) for v in vals if v is not None and np.isfinite(v)], np.float64)


def t_v5(vals, p=P_ONE_SIDED):
    v = _clean(vals)
    n = len(v)
    if n < 2:
        return {"rule": "t_v5", "U": None, "n": n, "defined": False, "why": "fewer than 2 references"}
    U = float(v.mean() + _t(p, n - 1) * v.std(ddof=1) * math.sqrt(1 + 1 / n))
    return {"rule": "t_v5", "U": U, "n": n, "p": p, "defined": bool(U < 1.0), "max_attainable": 1.0,
            "why": None if U < 1.0 else "bound >= 1: no proportion can exceed it"}


def logit_t(vals, eps, p=P_ONE_SIDED):
    v = _clean(vals)
    n = len(v)
    if n < 2:
        return {"rule": "logit_t", "U": None, "n": n, "defined": False, "why": "fewer than 2 references"}
    c = np.clip(v, eps, 1 - eps)
    z = np.log(c / (1 - c))
    u = float(z.mean() + _t(p, n - 1) * z.std(ddof=1) * math.sqrt(1 + 1 / n))
    U = float(1 / (1 + math.exp(-u)))
    ok = U < 1 - eps
    return {"rule": "logit_t", "U": U, "n": n, "p": p, "eps": eps, "defined": bool(ok), "max_attainable": 1 - eps,
            "logit_mean": float(z.mean()), "logit_sd": float(z.std(ddof=1)),
            "why": None if ok else "bound >= largest attainable clipped value"}


def beta_mom(vals, eps, p=P_ONE_SIDED):
    v = _clean(vals)
    n = len(v)
    if n < 2:
        return {"rule": "beta_mom", "U": None, "n": n, "defined": False, "why": "fewer than 2 references"}
    c = np.clip(v, eps, 1 - eps)
    m, var = float(c.mean()), float(c.var(ddof=1))
    if var <= 0:
        return {"rule": "beta_mom", "U": m, "n": n, "p": p, "eps": eps, "defined": bool(m < 1 - eps),
                "degenerate": True, "max_attainable": 1 - eps, "why": "zero variance: U = the common value"}
    if var >= m * (1 - m):
        return {"rule": "beta_mom", "U": None, "n": n, "p": p, "eps": eps, "defined": False,
                "why": "variance >= m(1-m): no Beta distribution has these moments"}
    from scipy.stats import beta
    k = m * (1 - m) / var - 1
    a, b = m * k, (1 - m) * k
    U = float(beta.ppf(p, a, b))
    ok = U < 1 - eps
    return {"rule": "beta_mom", "U": U, "n": n, "p": p, "eps": eps, "a": a, "b": b, "defined": bool(ok),
            "max_attainable": 1 - eps, "why": None if ok else "bound >= largest attainable clipped value"}


def rank_max(vals):
    v = _clean(vals)
    n = len(v)
    if n < 1:
        return {"rule": "rank_max", "U": None, "n": 0, "defined": False, "why": "no references"}
    U = float(v.max())
    return {"rule": "rank_max", "U": U, "n": n, "honest_false_alarm_level": 1 / (n + 1), "defined": bool(U < 1.0),
            "max_attainable": 1.0, "why": None if U < 1.0 else "an honest reference already reached 1"}


def with_floor(band, f):
    """Minimum effect: U_eff = max(U, f). A band from honest references that are all (near) zero would otherwise
    flag a candidate for a single extra lost row; f is the smallest difference an approver would act on."""
    if band.get("U") is None:
        return dict(band, floor=f)
    return dict(band, U_raw=band["U"], U=max(band["U"], f), floor=f, floored=bool(f > band["U"]))


def notice(x, band):
    """True / False / None (undefined band or missing value)."""
    if x is None or band is None or not band.get("defined") or band.get("U") is None:
        return None
    eps = band.get("eps")
    xc = float(np.clip(x, eps, 1 - eps)) if eps is not None else float(x)
    return bool(xc > band["U"])


def union(*bands):
    """Attacker-favourable union (the wider band): undefined if any part is undefined."""
    bs = [b for b in bands if b is not None]
    if not bs or any(not b.get("defined") for b in bs):
        us = [b.get("U") for b in bs]
        return {"rule": "union(" + ",".join(b.get("rule", "?") for b in bs) + ")",
                "U": max(us) if us and all(u is not None for u in us) else None, "parts": us, "defined": False,
                "why": "a component band is undefined"}
    top = max(bs, key=lambda b: b["U"])
    return dict(top, rule="union(" + ",".join(b["rule"] for b in bs) + ")", parts=[b["U"] for b in bs])


def all_above_pvalue(cands, refs):
    """Exact permutation p-value of the observed difference in means (candidates - references), one-sided, under
    exchangeability of all values (ties count against the candidates)."""
    from itertools import combinations
    c, r = _clean(cands), _clean(refs)
    allv = np.concatenate([c, r])
    n, k = len(allv), len(c)
    if k == 0 or len(r) == 0:
        return None
    obs = c.mean() - r.mean()
    tot = allv.sum()
    hits = cnt = 0
    for idx in combinations(range(n), k):
        s = allv[list(idx)].sum()
        d = s / k - (tot - s) / (n - k)
        hits += d >= obs - 1e-12
        cnt += 1
    return {"p": hits / cnt, "permutations": cnt, "n_candidates": k, "n_references": len(r),
            "min_candidate_above_max_reference": bool(c.min() > r.max())}
