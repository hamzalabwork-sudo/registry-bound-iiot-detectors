"""Result tables (markdown + CSV) from run.json / test_metrics.json / bench.json / selection.json.

  python aggregate.py --root results [--title "..."]
Mean and sample std over the seeds of the chosen configuration of each model; the reference row per dataset is the
best single-feature probe of the phase-1 audit (balanced accuracy on the audit's 50/50 split, NOT the test split).
"""
import argparse
import json
import statistics
from pathlib import Path

import pandas as pd

from make_jobs import SEEDS, TASKS, run_dir
from p4common import DATA_DIR
from p4data import DATASETS, ready
from p4models import MODELS


def ms(v):
    v = [x for x in v if x is not None]
    if not v:
        return ""
    return f"{statistics.fmean(v):.4f}" + (f" ± {statistics.stdev(v):.4f}" if len(v) > 1 else "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="results")
    ap.add_argument("--title", default="Paper 4 phase-3 results")
    a = ap.parse_args()
    root = Path(a.root)
    choice = json.loads((root / "config_choice.json").read_text())
    bench = json.loads((root / "bench.json").read_text()) if (root / "bench.json").exists() else {"results": {}}
    sel = json.loads((root / "selection.json").read_bytes()) if (root / "selection.json").exists() else None
    L = [f"# {a.title}", ""]
    if sel:
        L += [f"Selected model: **{sel['selected_model']}** (S = " +
              ", ".join(f"{m} {v:.4f}" for m, v in sel["S"].items()) + f"; tie set {sel['tie_set']})", ""]
        if sel.get("flags"):
            L += [f"Selection flags ({len(sel['flags'])}): " + "; ".join(sel["flags"][:3]) +
                  ("; ..." if len(sel["flags"]) > 3 else "") + " (full list in selection.json)", ""]
    rows = []
    for ds, spec in DATASETS.items():
        par = ds if spec["role"] == "main" else spec.get("parent")
        if not ready(ds) or par not in choice or spec["role"] == "workload":
            continue
        sc = DATA_DIR / "out" / f"{spec['src']}_{spec['variant']}_shortcuts.csv"
        for task in TASKS:
            L += [f"## {ds} ({spec['role']}) — {task}", "", spec["note"], ""]
            if sc.exists():
                s = pd.read_csv(sc)
                col = "lookup_binned_bin_BA" if task == "binary" else "lookup_binned_multi_BA"
                b = s.loc[s[col].idxmax()]
                L += [f"Audit reference (single feature, value lookup, BA on the audit 50/50 split of all classes): "
                      f"{b['feature']} {b[col]:.4f}", ""]
            hdr = ["model", "cfg", "seeds", "val macro-F1", "test acc", "test macro-F1", "test weighted-F1", "test BA"]
            hdr += (["FPR@τ", "TPR@τ", "ROC-AUC", "macro-F1 argmax"] if task == "binary" else ["FPR (Normal→attack)"])
            hdr += ["params", "size B", "CPU b1 µs", "CPU b256 µs/row", "GPU b1 µs", "GPU b256 µs/row"]
            L += ["| " + " | ".join(hdr) + " |", "|" + "---|" * len(hdr)]
            for m in MODELS:
                cfg = choice[par][task][m]["cfg"]
                runs, tests = [], []
                for s_ in SEEDS:
                    rd = run_dir(root, ds, task, m, cfg, s_)
                    if (rd / "run.json").exists():
                        runs.append(json.loads((rd / "run.json").read_text()))
                        if (rd / "test_metrics.json").exists():
                            tests.append(json.loads((rd / "test_metrics.json").read_text())["test"])
                if not runs:
                    continue
                g = (lambda k: [t["at_tau"][k] for t in tests]) if task == "binary" else (lambda k: [t[k] for t in tests])
                r = [m, cfg, len(runs), ms([x["best_val_macro_f1"] for x in runs]), ms(g("accuracy")),
                     ms(g("macro_f1")), ms(g("weighted_f1")), ms(g("balanced_accuracy"))]
                if task == "binary":
                    r += [ms(g("fpr")), ms(g("tpr")), ms([t["roc_auc"] for t in tests]),
                          ms([t["at_argmax"]["macro_f1"] for t in tests])]
                else:
                    r += [ms([t["fpr_normal_to_any_attack"] for t in tests])]
                bb = bench["results"].get(ds, {}).get(task, {}).get(m)
                r += [runs[0]["n_params"], runs[0]["hashes"]["weights_bytes"]]
                if bb:
                    r += [f"{bb['cpu']['batch1']['median_us']:.0f}", f"{bb['cpu']['batch256']['per_row_us']:.1f}"]
                    r += ([f"{bb['cuda']['batch1']['median_us']:.0f}", f"{bb['cuda']['batch256']['per_row_us']:.2f}"]
                          if "cuda" in bb else ["", ""])
                else:
                    r += ["", "", "", ""]
                L.append("| " + " | ".join(map(str, r)) + " |")
                rows.append(dict(zip(["dataset", "task"] + hdr, [ds, task] + r)))
            # per-class F1 (multiclass) / per-attack detection rate at tau (binary), mean over seeds
            L += [""]
            pcs = {}
            for m in MODELS:
                cfg = choice[par][task][m]["cfg"]
                for s_ in SEEDS:
                    p = run_dir(root, ds, task, m, cfg, s_) / "test_metrics.json"
                    if p.exists():
                        t = json.loads(p.read_text())["test"]
                        d = ({c: v["rate"] for c, v in t["at_tau"]["detection_rate_by_class"].items()} if task == "binary"
                             else {c: v["f1"] for c, v in t["per_class"].items()})
                        for c, v in d.items():
                            pcs.setdefault(c, {}).setdefault(m, []).append(v)
            if pcs:
                what = "detection rate at τ per attack class" if task == "binary" else "per-class F1"
                L += [f"Test {what} (mean over seeds):", "", "| class | " + " | ".join(MODELS) + " |",
                      "|---|" + "---|" * len(MODELS)]
                for c in sorted(pcs):
                    L.append(f"| {c} | " + " | ".join(f"{statistics.fmean(pcs[c][m]):.3f}" if m in pcs[c] else ""
                                                       for m in MODELS) + " |")
                L += [""]
    (root / "results.md").write_text("\n".join(L) + "\n", encoding="utf-8", newline="\n")
    pd.DataFrame(rows).to_csv(root / "results.csv", index=False)
    print("wrote", root / "results.md")


if __name__ == "__main__":
    main()
