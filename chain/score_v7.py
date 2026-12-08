"""Score every v7 result file against runs/v7/EXPECTED_V7.json and COMPUTE the confirmatory count with the
pre-stated exclusion rule (EXPECTED_V7.json rules.confirmatory_definition) coded here, not reconstructed by hand.
  python score_v7.py > runs/v7/tables_v7.md        (+ runs/v7/score_v7.json)
Result files: runs/v7/harness_v7_<part>.json (current); earlier runs of a part that were superseded after a fix are
kept in runs/v7/superseded/ and make every cell of that part non-confirmatory on later freezes.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNS = HERE / "runs" / "v7"


def judge(o, row):
    if row is None:
        return None
    if "range" in o:
        v = row.get("value")
        return v is not None and o["range"][0] <= v <= o["range"][1]
    if "min_count" in o:
        k = row.get("k_of_n")
        return k is not None and k[0] >= o["min_count"][0] and k[1] >= o["min_count"][1]
    return row.get("observed") == o.get("expect") and (o.get("codes") is None or row.get("code") in o["codes"])


def freeze_index(name):
    try:
        return int(str(name).split("freeze")[-1].split(".")[0])
    except ValueError:
        return None


def load_results():
    cur, sup = {}, {}
    for f in sorted(RUNS.glob("harness_v7_*.json")):
        d = json.loads(f.read_text())
        cur[f.stem.replace("harness_v7_", "")] = d
    for f in sorted((RUNS / "superseded").glob("harness_v7_*.json")) if (RUNS / "superseded").exists() else []:
        d = json.loads(f.read_text())
        part = f.stem.replace("harness_v7_", "").split("__")[0]
        sup.setdefault(part, []).append({"file": f.name, "freeze": (d.get("code") or {}).get("freeze_file")})
    return cur, sup


def main():
    exp = json.loads((RUNS / "EXPECTED_V7.json").read_text())
    cur, sup = load_results()
    out, by_class = [], {}
    for c in exp["cells"]:
        part = c["part"]
        d = cur.get(part)
        row = None
        meta = {}
        if d is not None:
            rows = [r for r in d["rows"] if r.get("cell") == c["cell"]]
            row = rows[-1] if rows else None
            code = d.get("code") or {}
            meta = {"freeze": code.get("freeze_file"), "equals_freeze": code.get("equals_freeze"),
                    "started": d.get("started")}
        o = c["oracle"]
        m = judge(o, row)
        error = row is not None and row.get("observed") == "error"
        earlier = [s for s in sup.get(part, []) if freeze_index(s["freeze"]) is not None and meta.get("freeze") and
                   freeze_index(s["freeze"]) <= freeze_index(meta["freeze"])]
        reasons = []
        if c["known_before_freeze"]:
            reasons.append("known_before_freeze")
        if row is None:
            reasons.append("not_observed")
        if not meta.get("equals_freeze"):
            reasons.append("code_not_equal_freeze")
        if earlier:
            reasons.append("ran_on_earlier_freeze")
        if error:
            reasons.append("harness_error")
        conf = not reasons
        r = {"cell": c["cell"], "part": part, "class": c["class"], "oracle": o, "observed": None if row is None else
             row.get("observed"), "code": None if row is None else row.get("code"),
             "value": None if row is None else row.get("value"), "k_of_n": None if row is None else row.get("k_of_n"),
             "match": m, "confirmatory": conf, "excluded_because": reasons, **meta}
        out.append(r)
        b = by_class.setdefault(c["class"], {"cells": 0, "match": 0, "diff": 0, "missing": 0, "confirmatory": 0,
                                             "confirmatory_match": 0})
        b["cells"] += 1
        b["match" if m else ("missing" if m is None else "diff")] += 1
        b["confirmatory"] += conf
        b["confirmatory_match"] += conf and bool(m)
    desc = {}
    for part, d in cur.items():
        reg = {c["cell"] for c in exp["cells"]}
        desc[part] = [r["cell"] for r in d["rows"] if "#" not in r.get("cell", "#") and r.get("cell") not in reg
                      and r.get("observed") is not None]
    tot = {"cells": len(out), "match": sum(1 for r in out if r["match"]), "diff": sum(1 for r in out if r["match"] is
           False), "missing": sum(1 for r in out if r["match"] is None),
           "confirmatory": sum(r["confirmatory"] for r in out),
           "confirmatory_match": sum(1 for r in out if r["confirmatory"] and r["match"]),
           "confirmatory_diff": [r["cell"] for r in out if r["confirmatory"] and r["match"] is False]}
    (RUNS / "score_v7.json").write_text(json.dumps({"totals": tot, "by_class": by_class, "cells": out,
                                                    "descriptive_rows": desc}, indent=1))
    print("# v7 scored cells (score_v7.py; oracles in runs/v7/EXPECTED_V7.json)\n")
    print(f"- **{tot['cells']} registered cells: {tot['match']} as registered, {tot['diff']} different, "
          f"{tot['missing']} not observed**")
    print(f"- confirmatory (rule coded in score_v7.py): **{tot['confirmatory']}**, of which {tot['confirmatory_match']} "
          f"matched; confirmatory DIFFs: {tot['confirmatory_diff'] or 'none'}")
    print("\n| class | cells | match | diff | missing | confirmatory | confirmatory matched |\n|---|---|---|---|---|---|---|")
    for k, b in sorted(by_class.items()):
        print(f"| {k} | {b['cells']} | {b['match']} | {b['diff']} | {b['missing']} | {b['confirmatory']} | "
              f"{b['confirmatory_match']} |")
    print("\n| cell | class | oracle | observed | code | value | k/n | match | confirmatory | excluded because | freeze |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for r in out:
        o = r["oracle"]
        os_ = o.get("expect", "") + (f" {o['range']}" if "range" in o else "") + (
            f" >= {o['min_count'][0]}/{o['min_count'][1]}" if "min_count" in o else "")
        print(f"| {r['cell']} | {r['class']} | {os_} | {r['observed']} | {r['code'] or ''} | "
              f"{'' if r['value'] is None else r['value']} | {r['k_of_n'] or ''} | "
              f"{ {True: 'yes', False: 'DIFF', None: 'missing'}[r['match']]} | {'yes' if r['confirmatory'] else 'no'} | "
              f"{', '.join(r['excluded_because'])} | {r.get('freeze') or ''} |")
    print("\nDescriptive (unregistered) rows per part: " + "; ".join(f"{p}: {len(v)}" for p, v in desc.items()))


if __name__ == "__main__":
    sys.exit(main())
