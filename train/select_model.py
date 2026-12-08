"""Model-selection rule of PROTOCOL_P4.md sec. 7 (validation data and cost measurements only; no test data).

  S_m   = mean over the main datasets D and tasks {binary, multiclass} of
          mean_{seeds 1..4} validation macro-F1 (argmax) of model m at its chosen configuration
          (seed 0 chose the configuration, so it is left out of S_m)
  tie set T = { m : S_m >= max_m S_m - 0.005 }   (0.5 percentage points)
  in T: lowest L_m = mean over D of the CPU batch-1 median latency of the binary model (bench.json);
        latencies within 5 % of the lowest count as tied -> smaller mean weights-file size -> alphabetical.
Also fixed here, per dataset x task, the seed whose weights become the artefact: the median of the five seeds by
validation macro-F1 (3rd of 5 when sorted by (F1, seed)).

  python select_model.py --root results            # final: every main dataset must be ready and complete
  python select_model.py --root dev --dev          # dev: allows missing datasets/seeds (seed 0 used if 1-4 absent)
"""
import argparse
import json
import statistics
from pathlib import Path

from make_jobs import SEEDS, TASKS, run_dir
from p4common import dump_json, sha256_file, write_canon
from p4data import MAIN, ready
from p4models import MODELS

TIE_F1 = 0.005
TIE_LAT = 0.05


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="results")
    ap.add_argument("--dev", action="store_true")
    a = ap.parse_args()
    root = Path(a.root)
    choice = json.loads((root / "config_choice.json").read_text())
    bench = json.loads((root / "bench.json").read_text())["results"]
    D = [d for d in MAIN if ready(d) and d in choice]
    if not a.dev and (len(D) != len(MAIN)):
        raise SystemExit(f"final selection needs every main dataset ready: {MAIN}, have {D}")
    flags = []
    S, cells, export_seed = {}, {}, {}
    for m in MODELS:
        vals = []
        for ds in D:
            for task in TASKS:
                cfg = choice[ds][task][m]["cfg"]
                f1 = {}
                for s in SEEDS:
                    p = run_dir(root, ds, task, m, cfg, s) / "run.json"
                    if p.exists():
                        f1[s] = json.loads(p.read_text())["best_val_macro_f1"]
                used = [f1[s] for s in SEEDS[1:] if s in f1]
                if len(used) < 4:
                    if not a.dev:
                        raise SystemExit(f"missing seeds for {ds}/{task}/{m}/cfg{cfg}: have {sorted(f1)}")
                    flags.append(f"{ds}/{task}/{m}: seeds 1-4 incomplete ({sorted(f1)}); dev fallback to available")
                    used = used or [f1[0]]
                cell = statistics.fmean(used)
                cells.setdefault(m, {})[f"{ds}/{task}"] = {"cfg": cfg, "val_macro_f1_by_seed": f1, "mean_used": cell}
                vals.append(cell)
                ranked = sorted(f1.items(), key=lambda kv: (kv[1], kv[0]))     # ascending F1, ties by seed
                export_seed.setdefault(ds, {}).setdefault(task, {})[m] = ranked[(len(ranked) - 1) // 2][0]
        S[m] = statistics.fmean(vals)
    best = max(S.values())
    T = sorted(m for m in MODELS if S[m] >= best - TIE_F1)

    def lat(m):
        return statistics.fmean(bench[ds]["binary"][m]["cpu"]["batch1"]["median_us"] for ds in D)

    def size(m):
        return statistics.fmean(bench[ds]["binary"][m]["weights_bytes"] for ds in D)

    L = {m: lat(m) for m in T}
    Lmin = min(L.values())
    T2 = sorted(m for m in T if L[m] <= Lmin * (1 + TIE_LAT))
    winner = min(T2, key=lambda m: (size(m), m))
    doc = {"rule": {"score": "mean over main datasets x {binary, multiclass} of mean validation macro-F1 over seeds 1-4 "
                             "at the chosen configuration", "tie_f1": TIE_F1,
                    "tie_break_1": "lowest mean CPU batch-1 median latency of the binary model (1 thread)",
                    "tie_latency_rel": TIE_LAT, "tie_break_2": "smaller mean weights-file bytes", "tie_break_3": "name",
                    "export_seed": "median of the 5 seeds by validation macro-F1 (sorted by (F1, seed); element (n-1)//2)"},
           "main_datasets_used": D, "dev": a.dev, "flags": flags,
           "S": S, "tie_set": T, "latency_us_tie_set": L, "tie_set_after_latency": T2,
           "size_bytes_tie_set": {m: size(m) for m in T2}, "selected_model": winner, "cells": cells,
           "export_seed": export_seed,
           "inputs_sha256": {"config_choice.canon.json": sha256_file(root / "config_choice.canon.json"),
                             "bench.json": sha256_file(root / "bench.json")}}
    h = write_canon(root / "selection.json", doc)
    dump_json(root / "selection_readable.json", doc)
    print("S:", {m: round(v, 5) for m, v in S.items()}, "tie set", T, "->", winner, "| selection.json sha256", h)
    if flags:
        print("DEV FLAGS:", *flags, sep="\n  ")


if __name__ == "__main__":
    main()
