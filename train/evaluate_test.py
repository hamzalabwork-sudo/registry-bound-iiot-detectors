"""Test-split evaluation. Refuses to run unless <root>/selection.json exists (the selection rule has been applied on
validation data); every output records that file's SHA-256. Evaluates every model (not only the selected one) at its
chosen configuration, all available seeds, on every main / sensitivity / robustness dataset. The workload dataset
(WUSTL) gets no test evaluation (no detection claim). Weights and preprocessing are re-hashed before use.
Runs on CPU by default (the deployed gateway executes on CPU).

  python evaluate_test.py --root results
"""
import argparse
import json
from pathlib import Path

import torch

from make_jobs import SEEDS, TASKS, run_dir
from p4common import dump_json, sha256_file
from p4data import DATASETS, load, ready
from p4load import load_run
from p4metrics import binary_metrics, multiclass_metrics
from p4models import MODELS, predict_logits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="results")
    ap.add_argument("--datasets", default=None)
    ap.add_argument("--smoke", default=None, help="dev only (must match the training runs)")
    ap.add_argument("--device", default="cpu", help="cpu (default): the gateway executes on CPU, so the reported "
                                                    "test metrics are those of the CPU execution")
    a = ap.parse_args()
    root = Path(a.root)
    if not (root / "selection.json").exists():
        raise SystemExit("selection.json missing: apply the selection rule (select_model.py) before any test evaluation")
    sel_sha = sha256_file(root / "selection.json")
    choice = json.loads((root / "config_choice.json").read_text())
    dev = torch.device(a.device)
    smoke = tuple(int(v) for v in a.smoke.split(",")) if a.smoke else None
    dss = a.datasets.split(",") if a.datasets else [k for k, v in DATASETS.items()
                                                     if v["role"] in ("main", "sensitivity", "robustness") and ready(k)]
    allres = {"selection_sha256": sel_sha, "results": {}}
    for ds in dss:
        spec = DATASETS[ds]
        par = ds if spec["role"] == "main" else spec["parent"]
        if par not in choice:
            continue
        T = load(ds, smoke=smoke, parts=("test",))
        for task in TASKS:
            for m in MODELS:
                cfg = choice[par][task][m]["cfg"]
                for s in SEEDS:
                    rd = run_dir(root, ds, task, m, cfg, s)
                    if not (rd / "run.json").exists():
                        continue
                    run, net, prep = load_run(rd, dev)
                    lg = predict_logits(net, prep.transform(T["X_test"]), dev)
                    if task == "binary":
                        met = binary_metrics(T["y_test"], T["normal_index"], lg, run["threshold"]["tau"], T["classes"])
                    else:
                        met = multiclass_metrics(T["y_test"], lg, T["normal_index"], T["classes"])
                    doc = {"selection_sha256": sel_sha, "weights_sha256": run["hashes"]["weights_sha256"],
                           "test_split_desc": T["split_desc"], "test": met}
                    dump_json(rd / "test_metrics.json", doc)
                    allres["results"].setdefault(ds, {}).setdefault(task, {}).setdefault(m, {})[s] = met
                    key = met["at_tau"]["macro_f1"] if task == "binary" else met["macro_f1"]
                    print(ds, task, m, f"seed{s}", "test macro-F1 %.4f" % key, flush=True)
    dump_json(root / "test_all.json", allres)


if __name__ == "__main__":
    main()
