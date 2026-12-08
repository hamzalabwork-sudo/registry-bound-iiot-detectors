"""POST HOC (paper 4, round 2; TRIAGE D3, R7 M4). CIC IIoT 2025 F_strict sensitivity without the TCP-stack / host
properties network_window-size_min and network_mss_* (variant `nowsmss`), and, as a wider variant, without all
network_window-size_* and network_mss_* columns (`nowinmss`).

Same clean rows, same labels, same registered stratified random split as `cic2025` (no re-deduplication; vectors that
become identical after the column drop are counted and reported). Models at their registered / round-1 configuration
for cic2025 (no tuning on these variants): CNN (registered cfg; trained on the GPU host by s28r2/r2_run.py with the
frozen train_run.py loop), XGBoost and RF (round-1 post hoc cfg; tabular.py code path, run here). Seeds 0-4.

  python r2_nows.py build        # caches -> s28r2/cache, duplicate/conflict counts, single-feature probes
  python r2_nows.py tab          # XGBoost + RF, 5 seeds x 2 tasks x 2 variants (local, p4venv)
  python r2_nows.py agg          # -> out/r2/nows_runs.csv, out/r2/T6_nows.csv/.tex
"""
import json
import sys

import numpy as np
import pandas as pd
from scipy import stats

from r2_common import DROP, R2, R2_CACHE, fmt_ms, register_r2_keys, to_tex
from common import HERE, OUT, RES, p4data
from p4common import array_sha256, sha256_file

register_r2_keys()
import audit  # noqa: E402  (paper4/data/audit.py, read-only use of its probe helpers)

RUNS = R2 / "runs_nows"
FETCH = HERE / "s28r2" / "fetched" / "runs_nows"
TASKS = ["binary", "multiclass"]


def build():
    R2_CACHE.mkdir(parents=True, exist_ok=True)
    src = p4data.cache_path("cic_iiot2025", "F_strict")
    z = dict(np.load(src, allow_pickle=False))
    feats = z["features"].tolist()
    lab, s = z["label"], z["split_random"]
    info = {}
    for v, drop in DROP.items():
        keep = [i for i, f in enumerate(feats) if f not in drop]
        assert len(keep) == len(feats) - len(drop)
        zz = dict(z)
        zz["X"] = np.ascontiguousarray(z["X"][:, keep])
        zz["features"] = z["features"][keep]
        zz["kinds"] = z["kinds"][keep]
        out = R2_CACHE / f"cic_iiot2025__F_strict_{v}__r2.npz"
        np.savez_compressed(out, **zz)
        meta = json.loads(src.with_suffix(".meta.json").read_text())
        meta.update({"variant": f"F_strict_{v}__r2", "posthoc": "POST HOC R2: frozen F_strict cache with columns "
                     "removed (posthoc/r2_nows.py)", "removed_columns": drop, "frozen_cache_sha256": sha256_file(src),
                     "array_sha256": {k: array_sha256(a) for k, a in zz.items()}})
        out.with_suffix(".meta.json").write_text(json.dumps(meta, indent=1, sort_keys=True))
        # duplicates / conflicts created by the column drop (on the reduced vectors)
        h = audit.row_hash(pd.DataFrame(zz["X"]))
        df = pd.DataFrame({"h": h, "y": lab, "s": s})
        g = df.groupby("h")
        nlab = g["y"].nunique()
        nsplit = g["s"].nunique()
        size = g.size()
        conf_rows = int(size[nlab > 1].sum())
        xs = audit.xsplit_overlap(h, s)
        # rows of the TEST split whose reduced vector also occurs in train (with any label / with another label)
        tr = df[df.s == 0].groupby("h")["y"].agg(lambda q: set(q))
        te = df[df.s == 2]
        in_tr = te.h.isin(tr.index)
        other = np.array([(hh in tr.index) and (yy not in tr[hh] or len(tr[hh]) > 1)
                          for hh, yy in zip(te.h.to_numpy(), te.y.to_numpy())])
        info[v] = {"removed_columns": drop, "n_features": len(keep), "rows": int(len(lab)),
                   "distinct_reduced_vectors": int(len(size)), "rows_in_duplicated_vectors": int(size[size > 1].sum()),
                   "rows_in_label_conflict_vectors": int(conf_rows),
                   "vectors_in_more_than_one_split": int((nsplit > 1).sum()), "cross_split_identical": xs,
                   "test_rows_identical_to_a_train_row": int(in_tr.sum()),
                   "test_rows_identical_to_a_train_row_with_other_label": int(other.sum()),
                   "cache": str(out.relative_to(HERE)), "cache_sha256": sha256_file(out)}
        # single-feature probes on the registered random split (train -> test), binary and multiclass, exact and
        # binned value lookup (audit helpers); best feature by VALIDATION BA, reported on test
        info[v]["single_feature_probe"] = probe(zz["X"], zz["features"].tolist(), lab, s)
    info["F_strict_reference"] = {"single_feature_probe": probe(z["X"], feats, lab, s)}
    (R2 / "nows_build.json").write_text(json.dumps(info, indent=1))
    print(json.dumps({k: {kk: vv for kk, vv in v.items() if kk != "single_feature_probe"} for k, v in info.items()},
                     indent=1))


def probe(X, feats, lab, s, normal="benign"):
    classes = sorted(set(lab.tolist()))
    y = np.array([classes.index(c) for c in lab])
    yb = (lab != normal).astype(int)
    tr, va, te = np.flatnonzero(s == 0), np.flatnonzero(s == 1), np.flatnonzero(s == 2)
    res = {}
    for task, yy, K in (("binary", yb, 2), ("multiclass", y, len(classes))):
        best = None
        for j, f in enumerate(feats):
            x = X[:, j]
            for kind, codes in (("exact", audit.exact_codes(x)), ("binned", audit.binned_codes(x, tr))):
                bv, _, _ = audit.lookup(codes, yy, tr, va, K)
                if best is None or bv > best["val_BA"]:
                    bt, cov, _ = audit.lookup(codes, yy, tr, te, K)
                    best = {"feature": f, "lookup": kind, "val_BA": bv, "test_BA": bt, "test_coverage": cov}
        res[task] = best
    return res


def tab():
    import tabular
    register_r2_keys()   # tabular re-registers the round-1 cache resolver; put the R2 resolver back on top
    tabular.RUNS = RUNS
    for model in ("xgb", "rf"):
        ch = json.loads((OUT / f"tab_config_choice_{model}.json").read_text())
        for v in DROP:
            for task in TASKS:
                k = ch["cic2025"][task]["cfg"]
                for sd in range(5):
                    tabular.run(f"cic2025_{v}", task, model, k, sd, with_test=True)


def _metric(task, t):
    return t["at_tau"]["macro_f1"] if task == "binary" else t["macro_f1"]


def agg():
    CH = json.loads((RES / "config_choice.json").read_text())
    TEST_ALL = json.loads((RES / "test_all.json").read_text())["results"]
    TCH = {m: json.loads((OUT / f"tab_config_choice_{m}.json").read_text()) for m in ("xgb", "rf")}
    rows = []
    for task in TASKS:
        for sd in range(5):
            # reference (registered CNN on cic2025; round-1 post hoc tabular runs on cic2025)
            ref = {"cnn": TEST_ALL["cic2025"][task]["cnn"][str(sd)]}
            for m in ("xgb", "rf"):
                p = HERE / "runs_tab" / "cic2025" / task / m / f"cfg{TCH[m]['cic2025'][task]['cfg']}" / f"seed{sd}"
                ref[m] = json.loads((p / "test_metrics.json").read_text())["test"]
            for m, t in ref.items():
                rows.append(_row("F_strict (registered split)", task, m, sd, t))
            for v in DROP:
                key = f"cic2025_{v}"
                for m in ("cnn", "xgb", "rf"):
                    if m == "cnn":
                        p = FETCH / key / task / "cnn" / f"seed{sd}" / "test_metrics.json"
                    else:
                        p = RUNS / key / task / m / f"cfg{TCH[m]['cic2025'][task]['cfg']}" / f"seed{sd}" / \
                            "test_metrics.json"
                    if not p.exists():
                        print("missing", p)
                        continue
                    rows.append(_row(v, task, m, sd, json.loads(p.read_text())["test"]))
    df = pd.DataFrame(rows)
    df.to_csv(R2 / "nows_runs.csv", index=False)
    out = []
    for task in TASKS:
        for m in ("cnn", "xgb", "rf"):
            base = df[(df.variant == "F_strict (registered split)") & (df.task == task) & (df.model == m)] \
                .set_index("seed")
            for v in ["F_strict (registered split)"] + list(DROP):
                g = df[(df.variant == v) & (df.task == task) & (df.model == m)].set_index("seed")
                if g.empty:
                    continue
                r = {"task": task, "model": m.upper() if m != "cnn" else "CNN", "variant": v, "n_seeds": len(g),
                     "macro_F1": fmt_ms(g.macro_f1.tolist())}
                if task == "binary":
                    r.update({"ROC_AUC": fmt_ms(g.roc_auc.tolist()), "FPR@tau": fmt_ms(g.fpr_tau.tolist()),
                              "TPR@tau": fmt_ms(g.tpr_tau.tolist()),
                              "bruteforce_det@tau": fmt_ms(g.bruteforce_det.tolist(), 3)})
                else:
                    r.update({"Normal_to_attack": fmt_ms(g.normal_to_attack.tolist()),
                              "bruteforce_F1": fmt_ms(g.bruteforce_f1.tolist(), 3)})
                if v != "F_strict (registered split)":
                    j = g.index.intersection(base.index)
                    d = (g.macro_f1[j] - base.macro_f1[j]).to_numpy()
                    tq = stats.t.ppf(0.975, len(d) - 1)
                    se = d.std(ddof=1) / np.sqrt(len(d))
                    r["delta_vs_F_strict [seed-t 95% CI]"] = f"{d.mean():+.4f} [{d.mean() - tq * se:+.4f}, " \
                                                            f"{d.mean() + tq * se:+.4f}]"
                    r["p_paired_t"] = float(stats.ttest_rel(g.macro_f1[j], base.macro_f1[j]).pvalue)
                out.append(r)
    T = pd.DataFrame(out)
    T.to_csv(R2 / "T6_nows.csv", index=False)
    to_tex(T.fillna(""), R2 / "T6_nows.tex",
           "POST HOC sensitivity: CIC IIoT 2025 F\\_strict without TCP-stack/host properties (nowsmss: "
           "window-size\\_min and the four MSS columns; nowinmss: all window-size and MSS columns). Registered "
           "random split, same rows, configurations inherited (no tuning), 5 seeds, mean $\\pm$ sd. "
           "Source: posthoc/out/r2/nows\\_runs.csv.", "tab:ph-nows")
    print(T.to_string())


def _row(v, task, m, sd, t):
    r = {"variant": v, "task": task, "model": m, "seed": sd, "macro_f1": _metric(task, t)}
    if task == "binary":
        r.update({"roc_auc": t.get("roc_auc"), "pr_auc": t.get("pr_auc"), "fpr_tau": t["at_tau"]["fpr"],
                  "tpr_tau": t["at_tau"]["tpr"],
                  "bruteforce_det": t["at_tau"]["detection_rate_by_class"]["bruteforce"]["rate"]})
    else:
        r.update({"normal_to_attack": t["fpr_normal_to_any_attack"], "bruteforce_f1": t["per_class"]["bruteforce"]["f1"]})
    return r


if __name__ == "__main__":
    {"build": build, "tab": tab, "agg": agg}[sys.argv[1]]()
