"""Inference cost of the chosen configuration of every model (no detection metric is computed here).

For each dataset x task x model at the chosen configuration (config_choice.json; seed 0 -- cost does not depend on
the seed), measure on validation rows (already preprocessed; model forward only):
  CPU, torch.set_num_threads(1): batch 1 (median and p95 of single calls) and batch 256 (median per batch, per row)
  GPU (if available): the same with torch.cuda.synchronize() around every call
plus parameter count and canonical weights-file size. Run it ALONE on the host (no training jobs in parallel); the
host, CPU model and load average are recorded.

  python bench.py --root results [--reps1 1000 --reps256 100] [--datasets ...]
"""
import argparse
import json
import os
import platform
import statistics
import time
from pathlib import Path

import numpy as np
import torch

from make_jobs import TASKS, run_dir
from p4common import dump_json, write_canon
from p4data import DATASETS, load, ready
from p4load import load_run
from p4models import MODELS, n_params


def cpu_name():
    try:
        if platform.system() == "Linux":
            for line in open("/proc/cpuinfo"):
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor()


def time_calls(net, xs, device, reps, warm):
    times = []
    sync = device.type == "cuda"
    with torch.inference_mode():
        for i in range(warm + reps):
            x = xs[i % len(xs)]
            if sync:
                torch.cuda.synchronize()
            t = time.perf_counter_ns()
            net(x)
            if sync:
                torch.cuda.synchronize()
            if i >= warm:
                times.append((time.perf_counter_ns() - t) / 1e3)      # microseconds
    times.sort()
    return {"median_us": statistics.median(times), "p95_us": times[int(0.95 * (len(times) - 1))],
            "mean_us": statistics.fmean(times), "reps": reps}


def bench_one(rd, Xv, reps1, reps256, devices):
    out = {}
    for dname in devices:
        dev = torch.device(dname)
        run, net, prep = load_run(rd, dev)
        X = torch.from_numpy(prep.transform(Xv)).to(dev)
        x1 = [X[i:i + 1] for i in range(min(256, len(X)))]
        nb = max(1, len(X) // 256)
        x256 = [X[(i % nb) * 256:(i % nb) * 256 + 256] for i in range(nb)] if len(X) >= 256 else \
            [X.repeat(256 // len(X) + 1, 1)[:256]]
        if dev.type == "cpu":
            torch.set_num_threads(1)
        b1 = time_calls(net, x1, dev, reps1, warm=min(100, reps1))
        b256 = time_calls(net, x256, dev, reps256, warm=min(10, reps256))
        b256["per_row_us"] = b256["median_us"] / 256
        out[dname] = {"batch1": b1, "batch256": b256}
        # preprocessing cost (numpy, CPU): one 256-row batch and single rows
        if dname == "cpu":
            t = time.perf_counter()
            for _ in range(20):
                prep.transform(Xv[:256])
            out["preprocess_cpu_batch256_us_per_row"] = (time.perf_counter() - t) / 20 / 256 * 1e6
            t = time.perf_counter()
            for i in range(200):
                prep.transform(Xv[i % len(Xv):i % len(Xv) + 1])
            out["preprocess_cpu_batch1_us"] = (time.perf_counter() - t) / 200 * 1e6
        out["n_params"] = n_params(net)
        out["weights_bytes"] = (Path(rd) / "weights.safetensors").stat().st_size
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="results")
    ap.add_argument("--reps1", type=int, default=1000)
    ap.add_argument("--reps256", type=int, default=100)
    ap.add_argument("--datasets", default=None)
    ap.add_argument("--no-gpu", action="store_true")
    ap.add_argument("--smoke", default=None, help="dev only (must match the training runs)")
    a = ap.parse_args()
    root = Path(a.root)
    choice = json.loads((root / "config_choice.json").read_text())
    devices = ["cpu"] + (["cuda"] if torch.cuda.is_available() and not a.no_gpu else [])
    dss = a.datasets.split(",") if a.datasets else [k for k, v in DATASETS.items()
                                                     if v["role"] in ("main", "sensitivity", "robustness") and ready(k)]
    res = {"host": platform.node(), "cpu": cpu_name(), "torch": torch.__version__,
           "gpu": torch.cuda.get_device_name(0) if "cuda" in devices else None,
           "loadavg_start": os.getloadavg() if hasattr(os, "getloadavg") else None, "cpu_threads": 1,
           "inputs": "validation rows (preprocessed); forward pass only", "results": {}}
    for ds in dss:
        spec = DATASETS[ds]
        par = ds if spec["role"] == "main" else spec["parent"]
        if par not in choice:
            continue
        smoke = tuple(int(v) for v in a.smoke.split(",")) if a.smoke else None
        Xv = load(ds, smoke=smoke, parts=("val",))["X_val"]
        for task in TASKS:
            for model in MODELS:
                rd = run_dir(root, ds, task, model, choice[par][task][model]["cfg"], 0)
                if not (rd / "run.json").exists():
                    print("missing", rd)
                    continue
                r = bench_one(rd, Xv, a.reps1, a.reps256, devices)
                res["results"].setdefault(ds, {}).setdefault(task, {})[model] = r
                print(ds, task, model, "cpu b1 median %.1f us" % r["cpu"]["batch1"]["median_us"],
                      "b256 %.1f us/row" % r["cpu"]["batch256"]["per_row_us"], "params", r["n_params"], flush=True)
    res["loadavg_end"] = os.getloadavg() if hasattr(os, "getloadavg") else None
    dump_json(root / "bench.json", res)


if __name__ == "__main__":
    main()
