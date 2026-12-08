"""Run-time estimate of the full phase-3 grid from measured step times (synthetic inputs of the right width).

For every model x capacity and every dataset shape (input width d, classes K, train/val rows), time `--steps`
optimiser steps at batch 512 and validation forward passes at batch 4096 on the chosen device, then
  epoch time = ceil(n_train / 512) * t_step + ceil(n_val / 4096) * t_val
  run time   = E * epoch time   (E = 30 = budget upper bound; E = --expected-epochs for a typical early stop)
Grid: tuning = main datasets x 2 tasks x 5 models x 6 configs (seed 0); seeds = main x 2 x 5 x 4 seeds (medium
capacity assumed) + sensitivity/robustness x 2 x 5 x 5 seeds; workload = 2 runs. Workers sharing a GPU are not
modelled (wall time = GPU time / effective parallelism).

  python estimate_runtime.py --device cuda          # on s28 (a ~2-minute measurement, no training)
  python estimate_runtime.py --device cpu --threads 6
"""
import argparse
import json
import math
import time

import torch

from p4models import CAPACITY, GRID, MODELS, build

# (input width, train rows, val rows, K multiclass); widths measured by `python p4data.py info ...`
SHAPES = {"xiiotid": (71, 261139, 87045, 10), "edge8": (41, 223241, 74412, 8), "cic2025": (62, 57055, 19017, 8),
          "edge8_noseq": (39, 1878, 627, 4), "xiiotid_random": (71, 261139, 87045, 10),
          "cic2025_time": (62, 57055, 19017, 8), "wustl": (31, 686715, 228904, 5)}
MAIN = ["xiiotid", "edge8", "cic2025"]
SENS = ["edge8_noseq", "xiiotid_random", "cic2025_time"]


def time_model(model, cap, d, K, dev, steps):
    torch.manual_seed(0)
    cfg = dict(CAPACITY[model][cap], lr=1e-3)
    net = build(model, d, K, cfg).to(dev)
    opt = torch.optim.Adam(net.parameters(), 1e-3)
    x = torch.randn(512, d, device=dev)
    y = torch.randint(0, K, (512,), device=dev)
    lf = torch.nn.CrossEntropyLoss()
    sync = (lambda: torch.cuda.synchronize()) if dev.type == "cuda" else (lambda: None)
    for i in range(steps + 5):
        if i == 5:
            sync()
            t0 = time.perf_counter()
        loss = lf(net(x), y)
        opt.zero_grad()
        loss.backward()
        torch.nn.utils.clip_grad_norm_(net.parameters(), 1.0)
        opt.step()
    sync()
    t_step = (time.perf_counter() - t0) / steps
    net.eval()
    xv = torch.randn(4096, d, device=dev)
    with torch.inference_mode():
        net(xv)
        sync()
        t0 = time.perf_counter()
        for _ in range(3):
            net(xv)
        sync()
    t_val = (time.perf_counter() - t0) / 3
    return t_step, t_val


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--device", default="cuda" if torch.cuda.is_available() else "cpu")
    ap.add_argument("--threads", type=int, default=None)
    ap.add_argument("--steps", type=int, default=20)
    ap.add_argument("--expected-epochs", type=float, default=15)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    if a.threads:
        torch.set_num_threads(a.threads)
    dev = torch.device(a.device)
    meas, cache = {}, {}
    for ds, (d, ntr, nva, K) in SHAPES.items():
        for m in MODELS:
            for cap in range(3):
                if (d, K, m, cap) not in cache:                       # identical shapes are timed once
                    cache[(d, K, m, cap)] = time_model(m, cap, d, K, dev, a.steps)
                ts, tv = cache[(d, K, m, cap)]
                ep = math.ceil(ntr / 512) * ts + math.ceil(nva / 4096) * tv
                meas[(ds, m, cap)] = ep
                print(f"{ds:15s} {m:12s} cap{cap}: step {ts * 1e3:7.2f} ms  val4096 {tv * 1e3:7.1f} ms  "
                      f"epoch {ep:7.1f} s", flush=True)

    def total(E):
        tune = sum(E * meas[(ds, m, cap)] * 2 * 2 for ds in MAIN for m in MODELS for cap in range(3))  # 2 lr x 2 tasks
        seeds = sum(E * meas[(ds, m, 1)] * 2 * 4 for ds in MAIN for m in MODELS)
        sens = sum(E * meas[(ds, m, 1)] * 2 * 5 for ds in SENS for m in MODELS)
        work = E * meas[("wustl", "transformer", 1)] * 2
        return {"tune_h": tune / 3600, "seeds_h": seeds / 3600, "sens_rob_h": sens / 3600, "workload_h": work / 3600,
                "total_h": (tune + seeds + sens + work) / 3600}
    n_runs = len(MAIN) * 2 * 5 * 6 + len(MAIN) * 2 * 5 * 4 + len(SENS) * 2 * 5 * 5 + 2
    res = {"device": str(dev), "device_name": torch.cuda.get_device_name(0) if dev.type == "cuda" else "cpu",
           "threads": torch.get_num_threads(), "n_runs": n_runs,
           "upper_bound_30_epochs": total(30), f"expected_{a.expected_epochs:g}_epochs": total(a.expected_epochs),
           "epoch_seconds": {f"{k[0]}/{k[1]}/cap{k[2]}": v for k, v in meas.items()}}
    print(json.dumps({k: v for k, v in res.items() if k != "epoch_seconds"}, indent=1))
    if a.out:
        with open(a.out, "w") as f:
            json.dump(res, f, indent=1)


if __name__ == "__main__":
    main()
