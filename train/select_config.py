"""Stage-1 configuration choice (validation only): for every main dataset x task x model, pick the configuration
(of 6) with the highest seed-0 validation macro-F1; |difference| < 1e-4 counts as a tie, broken by fewer parameters,
then by the lower configuration index. Writes <root>/config_choice.json (canonical JSON).

  python select_config.py --root results [--allow-missing]   (--allow-missing: dev only)
"""
import argparse
import json
from pathlib import Path

from make_jobs import TASKS, run_dir
from p4common import dump_json, write_canon
from p4data import MAIN, ready
from p4models import GRID, MODELS

TIE = 1e-4


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="results")
    ap.add_argument("--allow-missing", action="store_true")
    ap.add_argument("--datasets", default=None)
    a = ap.parse_args()
    out = {}
    missing = []
    for ds in (a.datasets.split(",") if a.datasets else [k for k in MAIN if ready(k)]):
        out[ds] = {}
        for task in TASKS:
            out[ds][task] = {}
            for model in MODELS:
                cands = []
                for cfg in range(len(GRID[model])):
                    p = run_dir(a.root, ds, task, model, cfg, 0) / "run.json"
                    if not p.exists():
                        missing.append(str(p))
                        continue
                    r = json.loads(p.read_text())
                    cands.append({"cfg": cfg, "val_macro_f1": r["best_val_macro_f1"], "n_params": r["n_params"],
                                  "best_epoch": r["best_epoch"]})
                if not cands:
                    continue
                top = max(c["val_macro_f1"] for c in cands)
                tied = [c for c in cands if top - c["val_macro_f1"] < TIE]
                best = min(tied, key=lambda c: (c["n_params"], c["cfg"]))
                out[ds][task][model] = {"cfg": best["cfg"], "config": GRID[model][best["cfg"]],
                                        "seed0_val_macro_f1": best["val_macro_f1"], "candidates": cands,
                                        "n_tied": len(tied)}
    if missing and not a.allow_missing:
        raise SystemExit(f"{len(missing)} tuning runs missing, e.g. {missing[:3]}")
    doc = {"rule": "max seed-0 validation macro-F1 over the 6 configurations; ties (<1e-4) -> fewer parameters -> "
                   "lower index", "missing_runs": len(missing), "choice": out}
    root = Path(a.root)
    write_canon(root / "config_choice.canon.json", doc)
    dump_json(root / "config_choice.json", out)
    for ds in out:
        for task in out[ds]:
            print(ds, task, {m: (v["cfg"], round(v["seed0_val_macro_f1"], 4)) for m, v in out[ds][task].items()})


if __name__ == "__main__":
    main()
