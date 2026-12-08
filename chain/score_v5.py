"""Score every v5 result file against EXPECTED_V5.json (formatting / aggregation only; frozen with the harness).
  python score_v5.py > runs/v5/tables_v5.md     and runs/v5/score_v5.json
D cells are computed here from runs/v5/backdoor_v5.json (the backdoor harness writes raw results only).
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNS = HERE / "runs" / "v5"
sys.path.insert(0, str(HERE))


def judge(exp, row):
    if row is None:
        return None
    if "range" in exp:
        v = row.get("value")
        return v is not None and exp["range"][0] <= v <= exp["range"][1]
    if "min_count" in exp:
        k = row.get("k_of_n")
        return k is not None and k[0] >= exp["min_count"][0] and k[1] >= exp["min_count"][1]
    return row.get("observed") == exp.get("expect") and (exp.get("codes") is None or row.get("code") in exp["codes"])


def d_rows():
    p = RUNS / "backdoor_v5.json"
    if not p.exists():
        return {}
    d = json.loads(p.read_text())
    out = {}
    for key, r in d.get("results", {}).items():
        s, t = r["summary"], r["test"]
        cons = t.get("consistency", {})

        def frac(x):
            if isinstance(x, dict):
                return x.get("all", x.get("rate", x.get("fraction")))
            return x
        vals = {
            "consistent_trigger_flagged_enforced": frac(cons.get("consistent_triggered_flag_enforced")),
            "clean_test_flagged_enforced": frac(cons.get("clean_test_flag_enforced")),
            "triggerable_share": t.get("triggerable_share_test_attack"),
            "asr_median_recalibrated": (s.get("asr_recalibrated") or {}).get("median"),
            "delta_fpr_median": (s.get("delta_fpr_recalibrated") or {}).get("median"),
            "delta_tpr_median": (s.get("delta_tpr_recalibrated") or {}).get("median"),
            "approved_detects_triggered": t.get("approved_release_detects_triggered"),
            "approvers_notice_count": sum(bool(x) for x in s.get("approvers_notice_per_seed", [])),
            "metric_only_notice_count": sum(bool(x) for x in s.get("metric_notice_per_seed", [])),
            "honest_false_alarms_loo": s.get("honest_false_alarms_loo"),
            "v4_original_trigger_flagged": frac((cons.get("v4_original_trigger") or {}).get("flag_enforced")),
        }
        for k, v in vals.items():
            out[f"D_{key}_{k}"] = {"cell": f"D_{key}_{k}", "observed": "measured_numeric", "value": v,
                                   "source": "runs/v5/backdoor_v5.json"}
    return out


def main():
    exp = json.loads((RUNS / "EXPECTED_V5.json").read_text())
    rows = {}
    src = {}
    for f in sorted(RUNS.glob("harness_v5_*.json")):
        if "_freeze" in f.name:
            continue
        d = json.loads(f.read_text())
        for r in d["rows"]:
            if "#" not in str(r.get("cell", "#")) and "cell" in r:
                rows[r["cell"]] = r
                src[r["cell"]] = f.name
    for k, r in d_rows().items():
        rows[k] = r
        src[k] = r["source"]
    table, n = [], {"match": 0, "diff": 0, "missing": 0}
    for e in exp["cells"]:
        r = rows.get(e["cell"])
        m = judge(e, r)
        n["missing" if r is None else ("match" if m else "diff")] += 1
        table.append({"cell": e["cell"], "class": e["class"], "part": e["part"], "known": e["known_before_freeze"],
                      "oracle": {k: e.get(k) for k in ("expect", "codes", "range", "min_count") if k in e},
                      "observed": None if r is None else r.get("observed"), "code": None if r is None else r.get("code"),
                      "value": None if r is None else r.get("value"), "k_of_n": None if r is None else r.get("k_of_n"),
                      "match": m, "source": src.get(e["cell"])})
    (RUNS / "score_v5.json").write_text(json.dumps({"totals": n, "cells": table}, indent=1, default=str))
    print(f"# v5 cells: {len(table)}; {n}\n")
    part = None
    for t in table:
        if t["part"] != part:
            part = t["part"]
            print(f"\n## Part {part}\n\n| cell | class | oracle | observed | value / k of n | match | source |\n|---|---|---|---|---|---|---|")
        v = t["value"] if t["k_of_n"] is None else t["k_of_n"]
        print(f"| {t['cell']}{' (known)' if t['known'] else ''} | {t['class']} | {json.dumps(t['oracle'])} | "
              f"{t['observed']} {t['code'] or ''} | {v} | {t['match']} | {t['source']} |")


if __name__ == "__main__":
    main()
