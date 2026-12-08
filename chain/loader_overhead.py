"""Phase 5: loader overhead and time-to-detect with the REAL CNN artefacts on this PC's CPU.

  python loader_overhead.py --backend local      [--seconds 10] [--reps 20]
  python loader_overhead.py --backend purechain  (read-only: uses the production registrations written by
                                                  bench_p5.py --backend purechain; no transactions)

For each of the six artefacts (results_s28/artifacts/<ds>/<task>):
  * load() and reverify() cost (n = reps), split into manifest hash / registry read / file hashes / deserialise /
    weights digest (load) and in-memory hashes / registry read (reverify)
  * inference throughput with the background re-verification monitor OFF and at intervals 0.25 / 0.5 / 1 / 2 s:
    batches of 256 raw test rows (preprocessing + CNN + alarm rule) for `seconds` each; overhead = 1 - rows/s with
    the monitor / rows/s without; per-batch latency p50 / p99
  * time to detect in-memory tampering at each interval (n = reps, tamper at a random phase): binary artefacts:
    tau + 5 and a weight perturbation; multiclass: weight perturbation (no threshold)
torch threads = 2 (inference and monitor share the process, as on a gateway). Registry: local = in-process py-evm
(fresh deployment, the six manifests registered); purechain = live reads of the production registry.
Results: runs/<tag>/loader_overhead_<backend>.json
"""
import argparse
import json
import random
import shutil
import sys
import time
from pathlib import Path

import numpy as np
import torch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from chain import Chain, EvmReader  # noqa: E402
from formats import _train_modules  # noqa: E402
from harness import EvmEnv, dist  # noqa: E402
from loader import GatewayLoader, Policy, Refused  # noqa: E402
from bench_p5 import artefacts  # noqa: E402

INTERVALS = (0.25, 0.5, 1.0, 2.0)


def throughput(L, X, seconds, bs=256):
    lat, rows, t_end = [], 0, time.perf_counter() + seconds
    i = 0
    while time.perf_counter() < t_end:
        b = X[(i * bs) % (len(X) - bs):][:bs]
        t0 = time.perf_counter()
        try:
            L.infer(b)
        except Refused:
            raise RuntimeError("detector refused during the overhead run")
        lat.append((time.perf_counter() - t0) * 1e3)
        rows += bs
        i += 1
    return {"rows_per_s": rows / seconds, "batch_ms_p50": float(np.percentile(lat, 50)),
            "batch_ms_p99": float(np.percentile(lat, 99)), "batches": len(lat)}


def ttd(mk_loader, d, tamper, interval, reps):
    out, codes = [], set()
    for _ in range(reps):
        L = mk_loader(interval)
        assert L.load(d)["ok"]
        L.start_monitor()
        time.sleep(random.uniform(0, interval))
        t0 = time.perf_counter()
        tamper(L)
        ev = None
        while time.perf_counter() - t0 < 3 * interval + 10:
            ev = L.first_alarm_after(t0)
            if ev:
                break
            time.sleep(0.002)
        L.stop_monitor()
        codes.add(ev["code"] if ev else "NOT_DETECTED")
        if ev:
            out.append((ev["t_perf"] - t0) * 1e3)
    return {**(dist(out) or {}), "codes": sorted(codes)}


def perturb_weights(L):
    with torch.no_grad():
        next(L.active.model.parameters()).view(-1)[0] += 1e-3


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", default="local", choices=["local", "purechain"])
    ap.add_argument("--seconds", type=float, default=10.0)
    ap.add_argument("--reps", type=int, default=20)
    ap.add_argument("--tag", default="p5")
    a = ap.parse_args()
    random.seed(0)
    torch.set_num_threads(2)
    _, p4data, _ = _train_modules()
    arts = artefacts()
    if a.backend == "local":
        env = EvmEnv("local")
        gws = {}
        for k, d, mh in arts:
            gw = f"{k.split('/')[0]}/site-A/gw-01/{k.split('/')[1]}"
            env.register(gw, 1, mh)
            gws[k] = gw
        ch, addr = env.ch, env.R.address
    else:
        b = json.loads((HERE / "runs" / a.tag / "bench_p5_purechain.json").read_text())
        ch, addr = Chain("purechain"), b["registry_address"]
        gws = {k: v["gateway"] for k, v in b["production"].items()}
    work = HERE / "runs" / a.tag / f"_overhead_{a.backend}"
    shutil.rmtree(work, ignore_errors=True)
    res = {"backend": a.backend, "registry_address": addr, "chain_id": ch.chain_id, "torch_threads": 2,
           "batch_rows": 256, "seconds_per_setting": a.seconds, "reps": a.reps,
           "started": time.strftime("%Y-%m-%d %H:%M:%S"), "artefacts": {}}
    data = {}
    for k, d0, mh in arts:
        ds, task = k.split("/")
        d = work / k.replace("/", "_")
        shutil.copytree(d0, d)
        if ds not in data:
            D = p4data.load(ds, parts=("test",))
            rng = np.random.default_rng(0)
            data[ds] = D["X_test"][rng.permutation(len(D["X_test"]))[:20_000]]
        X = data[ds]

        def mk(interval, gw=gws[k]):
            return GatewayLoader(gw, EvmReader(ch, addr), Policy(reverify_interval_s=interval))
        r = {}
        L = mk(0)
        loads = [L.load(d) for _ in range(a.reps)]
        assert all(e["ok"] for e in loads)
        revs = [L.reverify("bench") for _ in range(a.reps)]
        assert all(e["ok"] for e in revs)
        r["load_ms"] = {x: dist([e["timings_ms"][x] for e in loads]) for x in loads[0]["timings_ms"]}
        r["reverify_ms"] = {x: dist([e["timings_ms"][x] for e in revs]) for x in revs[0]["timings_ms"]}
        r["throughput"] = {"off": throughput(L, X, a.seconds)}
        for I in INTERVALS:
            Lm = mk(I)
            assert Lm.load(d)["ok"]
            Lm.policy.inline_reverify = False          # background monitor only
            Lm.start_monitor()
            tp = throughput(Lm, X, a.seconds)
            Lm.stop_monitor()
            n_rev = sum(1 for e in Lm.events if e["kind"] == "reverify")
            tp["reverifications"] = n_rev
            tp["overhead_vs_off"] = 1 - tp["rows_per_s"] / r["throughput"]["off"]["rows_per_s"]
            r["throughput"][str(I)] = tp
        r["ttd_ms"] = {}
        if task == "binary":
            r["ttd_ms"]["threshold_plus5"] = {str(I): ttd(mk, d, lambda L: setattr(L.active, "threshold",
                                                                                    L.active.threshold + 5.0), I, a.reps)
                                              for I in INTERVALS}
        r["ttd_ms"]["weight_perturbation"] = {str(I): ttd(mk, d, perturb_weights, I, a.reps) for I in INTERVALS}
        res["artefacts"][k] = r
        off = r["throughput"]["off"]["rows_per_s"]
        print(f"{k}: load {r['load_ms']['total']['median']:.1f} ms, reverify {r['reverify_ms']['total']['median']:.1f} ms; "
              f"throughput off {off:,.0f} rows/s; overhead "
              + ", ".join(f"{I}s {100 * r['throughput'][str(I)]['overhead_vs_off']:+.1f}%" for I in INTERVALS)
              + "; TTD(weights) medians " + ", ".join(f"{I}s {r['ttd_ms']['weight_perturbation'][str(I)].get('median')}"
                                                       for I in INTERVALS), flush=True)
    shutil.rmtree(work, ignore_errors=True)
    out = HERE / "runs" / a.tag / f"loader_overhead_{a.backend}.json"
    out.write_text(json.dumps(res, indent=1, default=str))
    print(f"-> {out}")


if __name__ == "__main__":
    main()
