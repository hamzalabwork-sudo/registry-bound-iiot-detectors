"""Score the v5.1 result files (runs/v5/harness_v51_*.json) against runs/v5/EXPECTED_V5_1.json.
  python score_v51.py > runs/v5/tables_v51.md     and runs/v5/score_v51.json
Same judge as score_v5.py; v5 results are not touched.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNS = HERE / "runs" / "v5"
sys.path.insert(0, str(HERE))
from score_v5 import judge  # noqa: E402


def main():
    exp = json.loads((RUNS / "EXPECTED_V5_1.json").read_text())
    rows, src, conf = {}, {}, {}
    for f in sorted(RUNS.glob("harness_v51_*.json")):
        d = json.loads(f.read_text())
        for r in d["rows"]:
            if "cell" in r and "#" not in str(r["cell"]):
                rows[r["cell"]] = r
                src[r["cell"]] = f.name
                conf[r["cell"]] = (d["code"]["freeze_file"], d["confirmatory_code"])
    table, n = [], {"match": 0, "diff": 0, "missing": 0}
    for e in exp["cells"]:
        r = rows.get(e["cell"])
        m = judge(e, r)
        n["missing" if r is None else ("match" if m else "diff")] += 1
        table.append({"cell": e["cell"], "class": e["class"], "part": e["part"], "host": e.get("host"),
                      "known": e["known_before_freeze"],
                      "oracle": {k: e.get(k) for k in ("expect", "codes", "range", "min_count") if k in e},
                      "observed": None if r is None else r.get("observed"), "code": None if r is None else r.get("code"),
                      "value": None if r is None else r.get("value"), "k_of_n": None if r is None else r.get("k_of_n"),
                      "match": m, "source": src.get(e["cell"]), "freeze": conf.get(e["cell"])})
    (RUNS / "score_v51.json").write_text(json.dumps({"totals": n, "cells": table}, indent=1, default=str))
    print(f"# v5.1 cells: {len(table)}; {n}\n")
    part = None
    for t in table:
        if t["part"] != part:
            part = t["part"]
            print(f"\n## Part {part}\n\n| cell | class | oracle | observed | value / k of n | match | source (freeze, "
                  f"code equals freeze) |\n|---|---|---|---|---|---|---|")
        v = t["value"] if t["k_of_n"] is None else t["k_of_n"]
        if isinstance(v, float):
            v = round(v, 3)
        print(f"| {t['cell']}{' (known)' if t['known'] else ''} | {t['class']} | {json.dumps(t['oracle'])} | "
              f"{t['observed']} {t['code'] or ''} | {v} | {t['match']} | {t['source']} {t['freeze']} |")


if __name__ == "__main__":
    main()
