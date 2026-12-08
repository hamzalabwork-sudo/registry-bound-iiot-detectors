"""POST HOC CPU cost of the tabular baselines next to the exported CNN, measured in ONE session on ONE host (so the
comparison is relative; the host is shared, its load is recorded). Binary models of the main datasets, seed 0 at the
chosen configuration (XGBoost/RF are re-fitted with the same seed; fits are deterministic), the exported CNN release
and the MLP (seed 0, chosen configuration). Single thread for every model. Model forward only (the preprocessing is
identical for all models and measured separately).

  batch 1: median and p95 over 1,000 calls (100 warm-up); batch 256: median per row over 100 calls
  size: XGBoost save_raw('ubj') bytes; RF pickle bytes (protocol 5); CNN/MLP canonical safetensors bytes

  python bench_tab.py -> out/bench_tab.json   (run with the venv that has xgboost)
"""
import json
import os
import pickle
import platform
import statistics
import time

import numpy as np

from common import HERE, OUT, art_logits, jdump, load_artifact, p4data
import tabular

tabular.NJOBS = 1


def tcalls(f, xs, reps, warm):
    t = []
    for i in range(warm + reps):
        x = xs[i % len(xs)]
        a = time.perf_counter_ns()
        f(x)
        if i >= warm:
            t.append((time.perf_counter_ns() - a) / 1e3)
    t.sort()
    return {"median_us": statistics.median(t), "p95_us": t[int(0.95 * (len(t) - 1))]}


def main():
    import torch
    torch.set_num_threads(1)
    os.environ["OMP_NUM_THREADS"] = "1"
    res = {"host": platform.node(), "cpu": platform.processor(), "threads": 1, "results": {}}
    try:
        import psutil
        res["cpu_percent_before"] = psutil.cpu_percent(interval=1.0)
    except ImportError:
        pass
    for ds in ("xiiotid", "edge8", "cic2025"):
        D = p4data.load(ds, parts=("train", "val"))
        ni = D["normal_index"]
        prep = p4data.Prep().fit(D["X_train"], D["features"], D["kinds"])
        Xtr, Xva = prep.transform(D["X_train"]), prep.transform(D["X_val"])
        ytr, yva = (D["y_train"] != ni).astype(int), (D["y_val"] != ni).astype(int)
        cw, cwv = p4data.class_weights(ytr, 2), p4data.class_weights(yva, 2)
        xs1 = [Xva[i:i + 1] for i in range(1000)]
        nb = len(Xva) // 256
        xs256 = [Xva[(i % nb) * 256:((i % nb) + 1) * 256] for i in range(100)]
        out = {}
        for m in ("xgb", "rf"):
            ch = json.loads((OUT / f"tab_config_choice_{m}.json").read_text())[ds]["binary"]["cfg"]
            clf, logits, info = tabular.fit_predict(m, tabular.GRID[m][ch], 0, Xtr, ytr, cw[ytr], Xva, yva, cwv[yva], 2)
            if m == "xgb":
                clf.set_params(n_jobs=1)
                booster = clf.get_booster()
                size = len(booster.save_raw("ubj"))
                f = lambda x: booster.inplace_predict(x, iteration_range=(0, clf.best_iteration + 1))
            else:
                clf.set_params(n_jobs=1)
                size = len(pickle.dumps(clf, protocol=5))
                f = clf.predict_proba
            b1 = tcalls(f, xs1, 1000, 100)
            b256 = tcalls(f, xs256, 100, 10)
            out[m] = {"cfg": ch, "batch1": b1, "batch256_per_row_us": b256["median_us"] / 256, "size_bytes": size,
                      **info}
        art = load_artifact(ds, "binary")
        net = art["net"]
        with torch.inference_mode():
            f = lambda x: net(torch.from_numpy(x))
            out["cnn_exported"] = {"batch1": tcalls(f, xs1, 1000, 100),
                                   "batch256_per_row_us": tcalls(f, xs256, 100, 10)["median_us"] / 256,
                                   "size_bytes": art["manifest"]["weights"]["bytes"],
                                   "n_params": art["manifest"]["architecture"]["n_params"]}
        mch = OUT / "tab_config_choice_mlp.json"
        if mch.exists():
            import sys
            sys.path.insert(0, str(HERE / "s28"))
            import ph_run  # noqa: F401  (registers the MLP in p4models for this process)
            from p4load import load_run
            cfg = json.loads(mch.read_text())[ds]["binary"]["cfg"]
            rd = HERE / "s28" / "fetched" / "runs_mlp" / ds / "binary" / "mlp" / f"cfg{cfg}" / "seed0"
            if (rd / "run.json").exists():
                run, mnet, _ = load_run(rd, "cpu")
                with torch.inference_mode():
                    f = lambda x: mnet(torch.from_numpy(x))
                    out["mlp"] = {"cfg": cfg, "batch1": tcalls(f, xs1, 1000, 100),
                                  "batch256_per_row_us": tcalls(f, xs256, 100, 10)["median_us"] / 256,
                                  "size_bytes": run["hashes"]["weights_bytes"], "n_params": run["n_params"]}
        t = time.perf_counter_ns()
        for x in xs1[:200]:
            prep.transform(D["X_val"][:1])
        out["preprocess_batch1_us"] = (time.perf_counter_ns() - t) / 1e3 / 200
        res["results"][ds] = out
        print(ds, {k: (round(v["batch1"]["median_us"], 1), v["size_bytes"]) for k, v in out.items()
                   if isinstance(v, dict)}, flush=True)
    try:
        import psutil
        res["cpu_percent_after"] = psutil.cpu_percent(interval=1.0)
    except ImportError:
        pass
    jdump(OUT / "bench_tab.json", res)


if __name__ == "__main__":
    main()
