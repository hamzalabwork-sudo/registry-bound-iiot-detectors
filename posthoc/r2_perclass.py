"""POST HOC (paper 4, round 2; TRIAGE D3, R1 M3(iii), R7 M5.4). Per-class results with Wilson 95 % intervals for each
of the six attested releases, next to the best tabular baseline.

The comparator is chosen WITHOUT test data, by the release-export rule of the frozen protocol (sec. 7.5) applied to the
tabular models: among XGBoost, RF and MLP, the model with the highest mean validation macro-F1 over seeds 0-4 on that
dataset x task; of its five seeds, the median by validation macro-F1 (sorted by (F1, seed), element 3 of 5). Release
metrics are the registered test metrics of the exported run (identical to the release, out/art_check.json). Wilson
intervals are the frozen p4metrics ones stored with every run. 5-seed means of the CNN and of the comparator are added
for context.

  python r2_perclass.py  -> out/r2/T4_perclass.csv, T4_perclass_<key>_<task>.tex, T4_comparator_choice.json
"""
import json

import numpy as np
import pandas as pd

from r2_common import R2, register_r2_keys, to_tex
from common import RES
import aggregate_ph as A

register_r2_keys()
TEST_ALL = json.loads((RES / "test_all.json").read_text())["results"]
REL = {}
for k in ("xiiotid", "edge8", "cic2025"):
    for t in ("binary", "multiclass"):
        man = json.loads((RES / "artifacts" / k / t / "manifest.json").read_bytes())
        REL[(k, t)] = int(man["training"]["seed"])


def choose(key, task):
    cand = {}
    for m in ("xgb", "rf", "mlp"):
        v = {s: A.run(key, task, m, s)["val_f1"] for s in range(5) if A.run(key, task, m, s) is not None}
        cand[m] = v
    best = max(cand, key=lambda m: np.mean(list(cand[m].values())))
    srt = sorted(((f, s) for s, f in cand[best].items()))
    return best, srt[2][1], {m: float(np.mean(list(v.values()))) for m, v in cand.items()}


def fmt(v, lo, hi, nd=3):
    return f"{v:.{nd}f} [{lo:.{nd}f}, {hi:.{nd}f}]"


def main():
    rows, choice = [], {}
    for (key, task), seed in REL.items():
        best, bseed, vals = choose(key, task)
        choice[f"{key}/{task}"] = {"release_seed": seed, "comparator": best, "comparator_seed": bseed,
                                   "mean_val_macro_f1": vals}
        rt = TEST_ALL[key][task]["cnn"][str(seed)]
        ct = A.run(key, task, best, bseed)["test"]
        cnn5 = [TEST_ALL[key][task]["cnn"][str(s)] for s in range(5)]
        cmp5 = [A.run(key, task, best, s)["test"] for s in range(5)]
        if task == "binary":
            a, b = rt["at_tau"], ct["at_tau"]
            items = [("FPR (Normal)", a["fpr"], a["fpr_ci95"], b["fpr"], b["fpr_ci95"],
                      int(a["per_class"]["Normal"]["support"]),
                      np.mean([t["at_tau"]["fpr"] for t in cnn5]), np.mean([t["at_tau"]["fpr"] for t in cmp5]))]
            for c, v in a["detection_rate_by_class"].items():
                w = b["detection_rate_by_class"][c]
                items.append((f"detection {c}", v["rate"], v["ci95"], w["rate"], w["ci95"], v["n"],
                              np.mean([t["at_tau"]["detection_rate_by_class"][c]["rate"] for t in cnn5]),
                              np.mean([t["at_tau"]["detection_rate_by_class"][c]["rate"] for t in cmp5])))
        else:
            items = []
            for c, v in rt["per_class"].items():
                w = ct["per_class"][c]
                items.append((f"recall {c}", v["recall"], v["recall_ci95"], w["recall"], w["recall_ci95"],
                              v["support"], np.mean([t["per_class"][c]["recall"] for t in cnn5]),
                              np.mean([t["per_class"][c]["recall"] for t in cmp5]),
                              v["precision"], v["precision_ci95"], w["precision"], w["precision_ci95"], v["f1"], w["f1"],
                              np.mean([t["per_class"][c]["f1"] for t in cnn5]),
                              np.mean([t["per_class"][c]["f1"] for t in cmp5])))
        for it in items:
            r = {"key": key, "task": task, "comparator": f"{best} seed{bseed}", "row": it[0], "n": it[5],
                 "release": it[1], "release_lo": it[2][0], "release_hi": it[2][1],
                 "comparator_value": it[3], "comparator_lo": it[4][0], "comparator_hi": it[4][1],
                 "cnn_5seed_mean": it[6], "comparator_5seed_mean": it[7],
                 "wilson_disjoint": bool(it[2][1] < it[4][0] or it[4][1] < it[2][0])}
            if task == "multiclass":
                r.update({"release_precision": it[8], "release_precision_lo": it[9][0], "release_precision_hi": it[9][1],
                          "comparator_precision": it[10], "comparator_precision_lo": it[11][0],
                          "comparator_precision_hi": it[11][1], "release_f1": it[12], "comparator_f1": it[13],
                          "cnn_5seed_mean_f1": it[14], "comparator_5seed_mean_f1": it[15]})
            rows.append(r)
    T = pd.DataFrame(rows)
    T.to_csv(R2 / "T4_perclass.csv", index=False)
    (R2 / "T4_comparator_choice.json").write_text(json.dumps(choice, indent=1))
    names = {"xgb": "XGBoost", "rf": "RF", "mlp": "MLP"}
    for (key, task), g in T.groupby(["key", "task"]):
        cmpn = g.comparator.iloc[0]
        d = pd.DataFrame({"class / metric": g.row, "n": g.n,
                          "attested CNN [Wilson 95%]": [fmt(a, b, c) for a, b, c in
                                                        zip(g.release, g.release_lo, g.release_hi)],
                          f"{names[cmpn.split()[0]]} ({cmpn.split()[1]}) [Wilson 95%]":
                              [fmt(a, b, c) for a, b, c in zip(g.comparator_value, g.comparator_lo, g.comparator_hi)],
                          "disjoint": ["yes" if x else "" for x in g.wilson_disjoint]})
        if task == "multiclass":
            d["F1 CNN / tab."] = [f"{a:.3f} / {b:.3f}" for a, b in zip(g.release_f1, g.comparator_f1)]
        to_tex(d, R2 / f"T4_perclass_{key}_{task}.tex",
               f"POST HOC: per-class test results of the attested {key} {task} release and the best tabular baseline "
               "(chosen on validation; median-validation seed), with Wilson 95\\% intervals. Source: "
               "posthoc/out/r2/T4\\_perclass.csv.", f"tab:ph-perclass-{key}-{task}")
    pd.set_option("display.width", 250)
    print(T[["key", "task", "comparator", "row", "n", "release", "release_lo", "release_hi", "comparator_value",
             "comparator_lo", "comparator_hi", "wilson_disjoint"]].round(3).to_string())


if __name__ == "__main__":
    main()
