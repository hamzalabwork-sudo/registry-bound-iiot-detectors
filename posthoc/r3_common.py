"""POST HOC (paper 4, revision round 3; TRIAGE D2, E1, E2). Shared helpers for the round-3 scripts (r3_*.py).

Nothing here writes a frozen or earlier post hoc file. Frozen code (train/, data/) is imported read-only through
common.py; earlier post hoc outputs (out/, out/r2/) are only read. Outputs go to out/r3/.

Contents
  * cluster identifiers of the CLEAN vectors of every key (kept occurrence = the cache raw_row, as in the audit):
      CIC IIoT 2025  L1 = device x capture run (label4; benign is one run)        L2 = L1 x 60-s clock block
      X-IIoTID       L1 = sub-attack (class1) x host pair (Scr_IP, Des_IP) x clock hour   L2 = same with 60-s block
                     (rows without a Timestamp -- 295 of 301 crypto-ransomware rows -- form one block per host pair)
      Edge-IIoTset   no usable time (frame.time lost month/day) and 1-2 host pairs per attack class: not clustered
  * Welch / TOST / Holm / McNemar (exact and the Durkalski clustered form)
  * a stratified cluster-bootstrap weight generator
  * LaTeX writer (booktabs) with the round-3 header
"""
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import stats

import common  # noqa: F401  (sys.path to frozen train/ and data/, read-only)
from common import HERE, OUT, key_mask, p4data, register_posthoc_keys

register_posthoc_keys()
R2 = OUT / "r2"
R3 = OUT / "r3"
R3.mkdir(parents=True, exist_ok=True)
KEYS = ["xiiotid", "xiiotid_random", "cic2025", "cic2025_time", "cic2025_tblock", "cic2025_dev", "edge8",
        "edge8_noseq"]
RANDOM_KEYS = ["xiiotid_random", "cic2025", "edge8", "edge8_noseq"]
KEY_SHORT = {"xiiotid": "X-IIoTID per-class chrono", "xiiotid_random": "X-IIoTID random",
             "cic2025": "CIC random", "cic2025_time": "CIC per-class chrono", "cic2025_tblock": "CIC time-blocked",
             "cic2025_dev": "CIC device-blocked", "edge8": "Edge 8-class", "edge8_noseq": "Edge no-seq"}
KEY_ROLE = {"xiiotid": "registered main", "xiiotid_random": "registered robustness", "cic2025": "registered main",
            "cic2025_time": "registered robustness", "cic2025_tblock": "post hoc", "cic2025_dev": "post hoc",
            "edge8": "registered main, demoted post hoc", "edge8_noseq": "registered sensitivity"}
MNAME = {"cnn": "CNN", "lstm": "LSTM", "bilstm": "BiLSTM", "cnn_bilstm": "CNN-BiLSTM", "transformer": "Transformer",
         "xgb": "XGBoost", "rf": "RF", "mlp": "MLP", "nn1": "1-NN"}
ALPHA_FPR = 0.01   # frozen threshold target (train/p4metrics.TARGET_FPR)


# ------------------------------------------------------------------ identifiers of clean vectors
_META = {}


def clean_meta(src):
    """Per clean vector (cache order of the variant used by the keys): device/host, run/sub-attack, time."""
    if src in _META:
        return _META[src]
    import datasets as dsmod   # paper4/data/datasets.py (read-only)
    D = dsmod.load(src)
    X = D["X"]
    if src == "cic_iiot2025":
        z = np.load(p4data.cache_path("cic_iiot2025", "F_strict"), allow_pickle=False)
        rr = z["raw_row"]
        m = {"raw_row": rr, "host": X["device_name"].to_numpy()[rr].astype(np.int64),
             "run": pd.factorize(pd.Series(D["labels"]["label4"].to_numpy(object)[rr]))[0],
             "run_name": D["labels"]["label4"].to_numpy(object)[rr].astype(str),
             "time": D["time"][rr].astype(np.float64), "label": z["label"]}
    elif src == "x_iiotid":
        z = np.load(p4data.cache_path("x_iiotid", "B_noHostStats"), allow_pickle=False)
        rr = z["raw_row"]
        a, b = X["Scr_IP"].to_numpy()[rr], X["Des_IP"].to_numpy()[rr]
        pair = pd.factorize(pd.Series([f"{x:.0f}>{y:.0f}" for x, y in zip(a, b)]))[0]
        m = {"raw_row": rr, "host": pair.astype(np.int64),
             "run": pd.factorize(pd.Series(D["labels"]["class1"].to_numpy(object)[rr]))[0],
             "run_name": D["labels"]["class1"].to_numpy(object)[rr].astype(str),
             "time": D["time"][rr].astype(np.float64), "label": z["label"]}
    else:
        raise KeyError(src)
    _META[src] = m
    return m


def test_clusters(key):
    """-> dict(L1, L2) cluster codes (int) for the TEST rows of `key` in test order, or None (Edge)."""
    spec = p4data.DATASETS[key]
    if spec["src"] not in ("cic_iiot2025", "x_iiotid"):
        return None
    m = clean_meta(spec["src"])
    keep, s, lab = key_mask(key)
    te = np.flatnonzero(keep & (s == 2))
    host, run, t = m["host"][te], m["run"][te], m["time"][te]
    if spec["src"] == "cic_iiot2025":
        l1 = pd.DataFrame({"h": host, "r": run})
        blk = np.floor(t / 60)
    else:
        hr = np.where(np.isfinite(t), np.floor(t / 3600), -1)
        l1 = pd.DataFrame({"h": host, "r": run, "b": hr})
        blk = np.where(np.isfinite(t), np.floor(t / 60), -1)
    l2 = l1.assign(b2=blk)
    c1 = pd.util.hash_pandas_object(l1, index=False).to_numpy()
    c2 = pd.util.hash_pandas_object(l2, index=False).to_numpy()
    return {"L1": pd.factorize(c1)[0], "L2": pd.factorize(c2)[0], "te": te}


def boot_cluster_weights(strata, cl, B, rng):
    """Stratified cluster bootstrap: within every stratum (true class), resample its clusters with replacement.
    Returns (W, ucl): W is B x n_clusters (how often each cluster is drawn), ucl the cluster code order.
    Clusters are assumed nested in strata (true for L1/L2, which contain the run / sub-attack)."""
    ucl, inv = np.unique(cl, return_inverse=True)
    st_of = pd.Series(strata).groupby(inv).first().to_numpy()
    W = np.zeros((B, len(ucl)), np.float64)
    for sv in np.unique(st_of):
        idx = np.flatnonzero(st_of == sv)
        draw = rng.integers(0, len(idx), size=(B, len(idx)))
        for b in range(B):
            W[b] += np.bincount(idx[draw[b]], minlength=len(ucl))
    return W, inv


# ------------------------------------------------------------------ tests
def welch(a, b, conf=0.95):
    """Welch (unequal-variance) difference mean(a) - mean(b): diff, se, df, CI, two-sided p."""
    a, b = np.asarray(a, float), np.asarray(b, float)
    va, vb = a.var(ddof=1) / len(a), b.var(ddof=1) / len(b)
    d = a.mean() - b.mean()
    se = np.sqrt(va + vb)
    if se == 0:
        return {"diff": d, "se": 0.0, "df": np.nan, "lo": d, "hi": d, "p": 0.0 if d != 0 else 1.0}
    df = (va + vb) ** 2 / ((va ** 2 / (len(a) - 1) if va > 0 else 0) + (vb ** 2 / (len(b) - 1) if vb > 0 else 0))
    tq = stats.t.ppf(0.5 + conf / 2, df)
    p = 2 * stats.t.sf(abs(d) / se, df)
    return {"diff": d, "se": se, "df": df, "lo": d - tq * se, "hi": d + tq * se, "p": float(p)}


def tost(a, b, delta):
    """TOST with Welch se/df: H0 |mean(a)-mean(b)| >= delta. p = max of the two one-sided p-values."""
    w = welch(a, b)
    if w["se"] == 0:
        return 0.0 if abs(w["diff"]) < delta else 1.0
    p_lo = stats.t.sf((w["diff"] + delta) / w["se"], w["df"])     # H0: diff <= -delta
    p_hi = stats.t.cdf((w["diff"] - delta) / w["se"], w["df"])    # H0: diff >= +delta
    return float(max(p_lo, p_hi))


def holm(p):
    p = np.asarray(p, float)
    o = np.argsort(p)
    m = len(p)
    adj = np.empty(m)
    run = 0.0
    for i, j in enumerate(o):
        run = max(run, (m - i) * p[j])
        adj[j] = min(1.0, run)
    return adj


def mcnemar_exact(b, c):
    """Exact two-sided McNemar (binomial on the discordant pairs)."""
    n = b + c
    if n == 0:
        return 1.0
    return float(stats.binomtest(int(min(b, c)), int(n), 0.5).pvalue)


def mcnemar_clustered(bk, ck):
    """Durkalski et al. (2003) clustered McNemar: X2 = (sum(b_k - c_k))^2 / sum((b_k - c_k)^2), 1 df."""
    d = np.asarray(bk, float) - np.asarray(ck, float)
    den = (d ** 2).sum()
    if den == 0:
        return 1.0
    return float(stats.chi2.sf(d.sum() ** 2 / den, 1))


def wilson(k, n, z=1.959963984540054):
    if n == 0:
        return (np.nan, np.nan)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (float(c - h), float(c + h))


def macro_f1_from_cm(cm):
    """cm: (..., K, K) confusion counts (rows = true). Macro over classes with support > 0."""
    tp = np.diagonal(cm, axis1=-2, axis2=-1)
    sup, prd = cm.sum(-1), cm.sum(-2)
    f = np.where(sup + prd > 0, 2 * tp / np.maximum(sup + prd, 1e-12), 0.0)
    pres = sup > 0
    return (f * pres).sum(-1) / np.maximum(pres.sum(-1), 1)


# ------------------------------------------------------------------ LaTeX
def tex_escape(s):
    return (str(s).replace("\\", "\\textbackslash{}").replace("_", "\\_").replace("&", "\\&").replace("%", "\\%")
            .replace("±", "$\\pm$").replace("#", "\\#").replace("→", "$\\to$").replace("−", "$-$")
            .replace("τ", "$\\tau$").replace("Δ", "$\\Delta$").replace("≥", "$\\geq$").replace("≤", "$\\leq$")
            .replace("×", "$\\times$").replace("†", "$^\\dagger$").replace("‡", "$^\\ddagger$")
            .replace("δ", "$\\delta$").replace("≈", "$\\approx$").replace("—", "---"))


def to_tex(df, path, caption, label, colfmt=None, star=True, size="\\scriptsize", fit=False):
    """fit=True wraps the tabular in \\resizebox{\\textwidth}{!}{...} (graphicx) for tables wider than the page."""
    cols = list(df.columns)
    colfmt = colfmt or ("l" * min(2, len(cols)) + "r" * (len(cols) - min(2, len(cols))))
    env = "table*" if star else "table"
    lines = ["% POST HOC (paper 4, round 3). Generated by posthoc/r3_*.py; do not edit by hand.",
             f"\\begin{{{env}}}[t]", "\\centering", size, "\\caption{" + caption.replace("‡", "$^\\ddagger$") + "}", f"\\label{{{label}}}",
             "\\setlength{\\tabcolsep}{3pt}", "\\resizebox{\\textwidth}{!}{%" if fit else "%",
             f"\\begin{{tabular}}{{{colfmt}}}", "\\toprule", " & ".join(tex_escape(c) for c in cols) + " \\\\",
             "\\midrule"]
    for _, r in df.iterrows():
        if str(r.values[0]).startswith("\\midrule"):
            lines.append("\\midrule")
            continue
        lines.append(" & ".join(tex_escape("" if (isinstance(x, float) and np.isnan(x)) else x) for x in r.values)
                     + " \\\\")
    lines += ["\\bottomrule", "\\end{tabular}" + ("}" if fit else ""), f"\\end{{{env}}}", ""]
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def log(msg):
    import datetime
    with open(R3 / "PROGRESS.md", "a", encoding="utf-8") as f:
        f.write(f"- {datetime.datetime.now().strftime('%H:%M')} {msg}\n")
    print(msg, flush=True)
