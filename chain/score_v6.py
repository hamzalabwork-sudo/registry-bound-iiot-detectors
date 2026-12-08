"""Score every v6 result file against runs/v6/EXPECTED_V6.json (formatting / aggregation only; frozen with the harness).
  python score_v6.py > runs/v6/tables_v6.md        (+ runs/v6/score_v6.json)
Result rows: runs/v6/harness_v6_*.json (ledger / gateway / s28 parts and the TUF parts KT / ST / FT / WT / GT);
D6 backdoor cells via score_D_v6.score_d (computed from runs/v6/backdoor_v6_<key>.json). The scorer also reports,
per cell, the freeze recorded in the result file and whether the cell is confirmatory under the pre-stated rule
(first run on that freeze, not known before the freeze, the result file's code equals that freeze).
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNS = HERE / "runs" / "v6"
sys.path.insert(0, str(HERE))


def judge(exp, row):
    o = {**exp, **exp.get("oracle", {})}
    if row is None:
        return None
    if "range" in o:
        v = row.get("value")
        return v is not None and o["range"][0] <= v <= o["range"][1]
    if "min_count" in o:
        k = row.get("k_of_n")
        ok = k is not None and k[0] >= o["min_count"][0] and k[1] >= o["min_count"][1]
        return ok
    return row.get("observed") == o.get("expect") and (o.get("codes") is None or row.get("code") in o["codes"])


def freezes():
    out = {}
    for f in sorted(RUNS.glob("FROZEN_V6_freeze*.txt"), key=lambda x: int(x.stem.split("freeze")[-1])):
        out[f.name] = {ln.split("  ", 1)[1]: ln.split("  ", 1)[0] for ln in f.read_text().splitlines()
                       if ln and not ln.startswith("#")}
    return out


def match_freeze(code_sha, fz):
    """TUF-worker result files carry {file name: sha256}; -> the LATEST freeze whose listing equals all of them."""
    best = None
    for name, listing in fz.items():
        if all(listing.get("chain/" + f) == h for f, h in code_sha.items() if "chain/" + f in listing):
            best = name
    return best


def main():
    fz = freezes()
    exp = json.loads((RUNS / "EXPECTED_V6.json").read_text())
    rows, src, meta = {}, {}, {}
    for f in sorted(RUNS.glob("harness_v6_*.json")):
        if "_freeze" in f.name or f.name.endswith(".blind.json"):
            continue
        d = json.loads(f.read_text())
        code = d.get("code") or {}
        if code:
            m = {"freeze": code.get("freeze_file"), "equals_freeze": code.get("equals_freeze"),
                 "started": d.get("started")}
        else:
            fzn = match_freeze(d.get("code_sha256") or {}, fz)
            m = {"freeze": fzn, "equals_freeze": fzn is not None, "started": d.get("start_utc")}
        for r in d.get("rows", []):
            c = r.get("cell")
            if c and "#" not in str(c):
                rows[c] = r
                src[c] = f.name
                meta[c] = m
    try:
        from score_D_v6 import score_d
        drows = score_d([c for c in exp["cells"] if c["cell"].startswith("D6_") and c.get("part") == "D6"])
        for k, r in drows.items():
            if r is not None:
                rows[k], src[k] = r, r.get("source", "backdoor_v6.json")
                meta[k] = {"freeze": r.get("freeze"), "equals_freeze": r.get("equals_freeze")}
    except Exception as ex:  # noqa: BLE001
        print(f"(D6 scoring unavailable: {type(ex).__name__}: {ex})", file=sys.stderr)
    table, n = [], {"match": 0, "diff": 0, "missing": 0}
    for e in exp["cells"]:
        r = rows.get(e["cell"])
        m = judge(e, r)
        n["missing" if r is None else ("match" if m else "diff")] += 1
        mt = meta.get(e["cell"], {})
        conf = (r is not None and not e.get("known_before_freeze") and bool(mt.get("equals_freeze")))
        o = {**e, **e.get("oracle", {})}
        table.append({"cell": e["cell"], "class": e.get("class"), "part": e.get("part"),
                      "known": e.get("known_before_freeze"),
                      "oracle": {k: o.get(k) for k in ("expect", "codes", "range", "min_count") if k in o},
                      "observed": None if r is None else r.get("observed"), "code": None if r is None else r.get("code"),
                      "value": None if r is None else r.get("value"), "k_of_n": None if r is None else r.get("k_of_n"),
                      "match": m, "source": src.get(e["cell"]), "freeze": mt.get("freeze"),
                      "confirmatory_candidate": conf})
    (RUNS / "score_v6.json").write_text(json.dumps({"totals": n, "cells": table}, indent=1, default=str))
    print(f"# v6 cells: {len(table)}; {n}\n")
    part = None
    for t in table:
        if t["part"] != part:
            part = t["part"]
            print(f"\n## Part {part}\n\n| cell | class | oracle | observed | value / k of n | match | source / freeze |"
                  "\n|---|---|---|---|---|---|---|")
        v = t["value"] if t["k_of_n"] is None else t["k_of_n"]
        print(f"| {t['cell']}{' (known)' if t['known'] else ''} | {t['class']} | {json.dumps(t['oracle'])} | "
              f"{t['observed']} {t['code'] or ''} | {v} | {t['match']} | {t['source']} / {t['freeze']} |")


if __name__ == "__main__":
    main()
