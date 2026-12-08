"""Write job files (one run per line: <dataset> <task> <model> <cfg> <seed> <out dir> [extra train_run.py flags]).

  python make_jobs.py tune     --root results              # stage 1: 6 configs x seed 0, main datasets
  python make_jobs.py seeds    --root results              # stage 2: chosen config, seeds 1-4 (main) and
                                                           #          inherited config, seeds 0-4 (sensitivity/robustness)
  python make_jobs.py workload --root results              # after selection: chosen architecture on WUSTL (seed 0)
Options: --datasets a,b (default: every ready dataset of the right role), --extra "--smoke 300,100,100 --max-epochs 3"
"""
import argparse
import json
from pathlib import Path

from p4data import DATASETS, MAIN, ready
from p4models import GRID, MODELS

TASKS = ["binary", "multiclass"]
SEEDS = [0, 1, 2, 3, 4]


def run_dir(root, ds, task, model, cfg, seed):
    return Path(root) / "runs" / ds / task / model / f"cfg{cfg}" / f"seed{seed}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["tune", "seeds", "workload"])
    ap.add_argument("--root", default="results")
    ap.add_argument("--datasets", default=None)
    ap.add_argument("--extra", default="")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    root = Path(a.root)
    want = a.datasets.split(",") if a.datasets else None
    lines = []

    def add(ds, task, model, cfg, seed):
        d = run_dir(a.root, ds, task, model, cfg, seed).as_posix()
        lines.append(f"{ds} {task} {model} {cfg} {seed} {d} {a.extra}".rstrip())

    if a.stage == "tune":
        for ds in (want or [k for k in MAIN if ready(k)]):
            assert DATASETS[ds]["role"] == "main", ds
            for task in TASKS:
                for model in MODELS:
                    for cfg in range(len(GRID[model])):
                        add(ds, task, model, cfg, 0)
    elif a.stage == "seeds":
        choice = json.loads((root / "config_choice.json").read_text())
        dss = want or [k for k, v in DATASETS.items() if v["role"] in ("main", "sensitivity", "robustness") and ready(k)]
        for ds in dss:
            spec = DATASETS[ds]
            par = ds if spec["role"] == "main" else spec["parent"]
            seeds = SEEDS[1:] if spec["role"] == "main" else SEEDS
            for task in TASKS:
                for model in MODELS:
                    cfg = choice[par][task][model]["cfg"]
                    for s in seeds:
                        add(ds, task, model, cfg, s)
    else:
        sel = json.loads((root / "selection.json").read_text())
        choice = json.loads((root / "config_choice.json").read_text())
        arch = sel["selected_model"]
        for ds in (want or [k for k, v in DATASETS.items() if v["role"] == "workload"]):
            par = DATASETS[ds]["parent"]
            for task in TASKS:
                add(ds, task, arch, choice[par][task][arch]["cfg"], 0)
    out = Path(a.out or root / f"jobs_{a.stage}.txt")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", newline="\n")
    print(f"{len(lines)} jobs -> {out}")


if __name__ == "__main__":
    main()
