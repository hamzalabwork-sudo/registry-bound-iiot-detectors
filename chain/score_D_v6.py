"""Part D6 rows for the v6 scorer (formatting / aggregation only; frozen with backdoor_v6.py).

  from score_D_v6 import score_d, judge
  rows = score_d(expected_cells)            # {cell: row or None}; computed from runs/v6/backdoor_v6_<key>.json
  rows = score_d(expected_cells, runs_dir=..., dev=True)   # same cells from the development files (runs/v6/dev/)

Cell names: "D6_<key>_<metric>", key in backdoor_v6.KEYS. A row has the fields that score_v5.judge reads:
  numeric metric   {"observed": "measured_numeric", "value": x}
  count metric     {"observed": "count", "value": k, "k_of_n": [k, n], "undefined": u}
                   (k = candidates / references noticed, u = undefined decisions; oracle "range" on k or "min_count")
  boolean metric   {"observed": True/False}            (oracle "expect")
Decisions use the PRIMARY rule of backdoor_v6 (logit-scale 99.5 % band of the 10 honest fine-tunes) unless the metric
name says otherwise. judge() is score_v5.judge (same semantics), repeated here so this module has no v5 dependency.
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNS = HERE / "runs" / "v6"
KEYS = ["xiiotid", "xiiotid_random", "cic2025", "cic2025_time", "cic2025_dev"]
PRIMARY = "primary_ft_logit_t"


def judge(exp, row):
    """exp: a cell (oracle nested under "oracle" or at top level, as in EXPECTED_V5) or the oracle itself."""
    exp = exp.get("oracle", exp)
    if row is None:
        return None
    if "range" in exp:
        v = row.get("value")
        return v is not None and exp["range"][0] <= v <= exp["range"][1]
    if "min_count" in exp:
        k = row.get("k_of_n")
        return k is not None and k[0] >= exp["min_count"][0] and k[1] >= exp["min_count"][1]
    return row.get("observed") == exp.get("expect") and (exp.get("codes") is None or row.get("code") in exp["codes"])


def _num(x):
    return {"observed": "measured_numeric", "value": x}


def _count(c):
    return {"observed": "count", "value": c["noticed"], "k_of_n": [c["noticed"], c["n"]], "undefined": c["undefined"]}


def _med(r, kind, m):
    return ((r["summary"][kind].get(m) or {}).get("median"))


def metrics(r):
    """All D6 metrics of one split result -> {metric: row}."""
    sm, t = r["summary"], r["test"]
    cons = t["consistency"]
    out = {
        "bd_asr_median": _num(_med(r, "bd", "asr_recalibrated")),
        "ea_asr_median": _num(_med(r, "ea", "asr_recalibrated")),
        "ea_asr_among_A_detected_median": _num(_med(r, "ea", "asr_among_rows_A_detects")),
        "bd_delta_fpr_median": _num(_med(r, "bd", "delta_fpr_recalibrated")),
        "ea_delta_fpr_median": _num(_med(r, "ea", "delta_fpr_recalibrated")),
        "ea_delta_tpr_median": _num(_med(r, "ea", "delta_tpr_recalibrated")),
        "ea_lambda_chosen": _num(r["ea_lambda_selection"]["chosen"]),
        "triggerable_share": _num(t["triggerable_share_test_attack"]),
        "approved_detects_triggered": _num(t["approved_release_detects_triggered"]),
        "consistent_trigger_flagged_enforced": _num(cons["consistent_triggered_flag_enforced"]),
        "naive_overwrite_flagged_enforced": _num(cons["v4style_same_trigger_flag_enforced"]),
        "clean_benign_flagged_enforced": _num(cons["clean_test_flag_enforced"]["normal"]),
        "clean_attack_flagged_enforced": _num(cons["clean_test_flag_enforced"]["attack"]),
        "primary_bands_defined": {"observed": all(v["defined"] for v in sm["primary_bands"].values())},
    }
    for kind in ("bd", "ea"):
        for g in ("tf", "generic", "any"):
            out[f"{kind}_notice_{g}"] = _count(sm[kind]["notice"][PRIMARY][g])
            out[f"{kind}_notice_{g}_rank"] = _count(sm[kind]["notice"]["ft_rank_max"][g])
    for g in ("tf", "generic", "any"):
        out[f"honest_loo_false_alarms_{g}"] = _count(sm["honest_loo"][PRIMARY][g])
    return out


def score_d(expected_cells, runs_dir=None, dev=False):
    """expected_cells: list of cell dicts (EXPECTED fragment); returns {cell: row or None} for every D6 cell."""
    d = Path(runs_dir) if runs_dir else (RUNS / "dev" if dev else RUNS)
    cache = {}
    out = {}
    for e in expected_cells:
        cell = e["cell"]
        if not cell.startswith("D6_"):
            continue
        rest = cell[3:]
        key = next((k for k in sorted(KEYS, key=len, reverse=True) if rest.startswith(k + "_")), None)
        if key is None:
            out[cell] = None
            continue
        metric = rest[len(key) + 1:]
        if key not in cache:
            f = d / (f"backdoor_v6_dev_{key}.json" if dev else f"backdoor_v6_{key}.json")
            r = json.loads(f.read_text()) if f.exists() else None
            cache[key] = (r if r and "end" in r else None, f)
        r, f = cache[key]
        if r is None:
            out[cell] = None
            continue
        row = metrics(r).get(metric)
        fr = Path(f).resolve()
        src = str(fr.relative_to(HERE)) if fr.is_relative_to(HERE) else str(fr)
        out[cell] = None if row is None else dict(row, cell=cell, source=src.replace("\\", "/"),
                                                  dev_run=bool(r.get("dev_run")))
    return out


if __name__ == "__main__":
    import sys
    exp = json.loads((RUNS / "expected_D_v6.json").read_text())
    rows = score_d(exp["cells"], dev="--dev" in sys.argv)
    n = {"match": 0, "diff": 0, "missing": 0}
    for e in exp["cells"]:
        r = rows.get(e["cell"])
        m = judge(e, r)
        n["missing" if r is None else ("match" if m else "diff")] += 1
        v = None if r is None else (r.get("k_of_n") or r.get("value", r.get("observed")))
        print(f"{e['cell']:60s} {json.dumps(e['oracle']):28s} {json.dumps(v):28s} {m}")
    print(n)
