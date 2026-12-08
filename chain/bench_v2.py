"""v2 gateway-side measurements on this PC (registry: ModelRegistryV2 on a local anvil node, own process).

  python bench_v2.py throughput [--reps 10 --seconds 4]     paired, randomised order, A/A noise floor, 95 % CIs
  python bench_v2.py memory                                  RSS / USS (psutil) per configuration, fresh processes
  python bench_v2.py latency [--n 2000]                      batch-1 end-to-end latency incl. preprocessing
  python bench_v2.py ttd [--trials 100]                      time to detect tau+5, >= 100 trials per interval
Results: runs/v2/bench_v2_<what>.json

Settings (throughput / latency): off = verified DetectorV2 called directly (no loader, no monitor); inproc = loader_v2
with its in-process monitor (local 0.5 s, registry 2 s); outproc_nomon = gateway_v2 path (plant -> supervisor ->
worker) with the monitor stopped (= the IPC cost alone); outproc = the same with the monitor (local 0.5 s, registry
2 s); outproc_audit = + audit of 5 % of the rows. off_B is a second "off" run in every repetition: the A/A
difference is the measured noise floor. torch threads = 2 in every process.
"""
import argparse
import json
import math
import os
import random
import statistics
import sys
import time
from pathlib import Path

import numpy as np
import torch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import formats_v2 as F  # noqa: E402
from harness_v2 import DS, Ledger, fresh_copy, make_gateway, mh_of  # noqa: E402
from loader_v2 import GatewayLoaderV2, ListSink, PolicyV2  # noqa: E402

V2 = HERE / "runs" / "v2"
ART = V2 / "artefacts_v2"
TAG = [""]
KEYS = [f"{ds}/{t}" for ds in ("xiiotid", "edge8", "cic2025") for t in ("binary", "multiclass")]
BS = 256


def ci95(xs):
    xs = [x for x in xs if x is not None]
    n = len(xs)
    if n < 2:
        return {"n": n, "mean": xs[0] if xs else None}
    from scipy import stats
    m, sd = statistics.mean(xs), statistics.stdev(xs)
    h = stats.t.ppf(0.975, n - 1) * sd / math.sqrt(n)
    return {"n": n, "mean": round(m, 4), "sd": round(sd, 4), "ci95": [round(m - h, 4), round(m + h, 4)],
            "min": round(min(xs), 4), "max": round(max(xs), 4)}


def pct(xs):
    a = np.asarray(xs)
    return {"n": len(a), "p50": round(float(np.percentile(a, 50)), 4), "p95": round(float(np.percentile(a, 95)), 4),
            "p99": round(float(np.percentile(a, 99)), 4), "mean": round(float(a.mean()), 4),
            "max": round(float(a.max()), 4)}


def host_info():
    import platform
    import psutil
    return {"platform": platform.platform(), "cpu_logical": os.cpu_count(), "torch": torch.__version__,
            "python": platform.python_version(), "cpu_percent_before": psutil.cpu_percent(interval=2),
            "mem_available_gb": round(psutil.virtual_memory().available / 2 ** 30, 2),
            "mem_total_gb": round(psutil.virtual_memory().total / 2 ** 30, 2)}


class Setup:
    """One artefact: a direct detector, an in-process loader and an out-of-process gateway, all kept alive."""

    def __init__(self, led, key, data):
        ds, task = key.split("/")
        self.key = key
        self.bundle = fresh_copy(ART / ds / task, V2 / "work" / "bench" / key.replace("/", "_"))
        gw = f"bench/{key}"
        led.register(gw, 1, mh_of(self.bundle))
        self.v, self.det = F.verify_bundle(self.bundle)
        self.L = GatewayLoaderV2(gw, led.reader(), PolicyV2(local_interval_s=0.5, registry_interval_s=2.0),
                                 sink=ListSink())
        assert self.L.load(self.bundle)["ok"]
        self.G = make_gateway(led, gw, self.bundle, PolicyV2(local_interval_s=0.5, registry_interval_s=2.0))
        self.G._call("stop_monitor")
        self.X = data[ds]
        self.mon_g = False

    def mode(self, m):
        """Puts the configuration into setting m and returns the inference callable."""
        if m in ("inproc",):
            self.L.start_monitor()
        else:
            self.L.stop_monitor()
        want_g = m in ("outproc", "outproc_audit")
        if want_g and not self.mon_g:
            self.G.start()
        if not want_g and self.mon_g:
            self.G._call("stop_monitor")
        self.mon_g = want_g
        self.G.set_policy(audit_fraction=0.05 if m == "outproc_audit" else 0.0)
        if m in ("off_A", "off_B"):
            return self.det.predict
        if m == "inproc":
            return self.L.infer
        return self.G.infer

    def close(self):
        self.L.stop_monitor()
        self.G.close()


def throughput(a):
    torch.set_num_threads(2)
    led = Ledger()
    data = {ds: DS(ds).X for ds in ("xiiotid", "edge8", "cic2025")}
    modes = ["off_A", "off_B", "inproc", "outproc_nomon", "outproc", "outproc_audit"]
    out = {"host": host_info(), "batch": BS, "seconds_per_window": a.seconds, "reps": a.reps, "modes": modes,
           "artefacts": {}}
    try:
        for key in KEYS:
            s = Setup(led, key, data)
            X = s.X
            res = {m: [] for m in modes}
            for rep in range(a.reps):
                order = modes[:]
                random.Random(rep).shuffle(order)
                for m in order:
                    f = s.mode(m)
                    time.sleep(0.3)
                    rows, i, t_end = 0, 0, time.perf_counter() + a.seconds
                    while time.perf_counter() < t_end:
                        b = X[(i * BS) % (len(X) - BS):][:BS]
                        f(b)
                        rows += BS
                        i += 1
                    res[m].append(rows / a.seconds)
                print(key, rep, {m: round(res[m][-1]) for m in modes}, flush=True)
            s.close()
            ov = {}
            for m in modes[1:]:
                rel = [100 * (1 - r / b) for r, b in zip(res[m], res["off_A"])]
                ov[m] = {"slowdown_pct_vs_off_A": ci95(rel), "slower_in": sum(1 for x in rel if x > 0)}
            out["artefacts"][key] = {"rows_per_s": {m: ci95(v) for m, v in res.items()}, "paired": ov,
                                     "raw_rows_per_s": res}
            (V2 / f"bench_v2_throughput{TAG[0]}.json").write_text(json.dumps(out, indent=1))
    finally:
        led.close()


def latency(a):
    torch.set_num_threads(2)
    led = Ledger()
    data = {ds: DS(ds).X for ds in ("xiiotid", "edge8", "cic2025")}
    out = {"host": host_info(), "n": a.n, "artefacts": {}}
    try:
        for key in KEYS:
            s = Setup(led, key, data)
            X = s.X
            r = {}
            for m in ("off_A", "inproc", "outproc_nomon", "outproc"):
                f = s.mode(m)
                lat = []
                for i in range(a.n + 50):
                    x = X[i:i + 1]
                    t0 = time.perf_counter()
                    f(x)
                    if i >= 50:
                        lat.append((time.perf_counter() - t0) * 1e3)
                r[m] = pct(lat)
            pre, fwd = [], []
            for i in range(a.n):
                x = X[i:i + 1]
                t0 = time.perf_counter()
                z = s.det.prep.transform(np.asarray(x, dtype=np.float64))
                t1 = time.perf_counter()
                with torch.inference_mode():
                    s.det.model(torch.as_tensor(z))
                t2 = time.perf_counter()
                pre.append((t1 - t0) * 1e3)
                fwd.append((t2 - t1) * 1e3)
            r["preprocessing_only"], r["forward_only"] = pct(pre), pct(fwd)
            out["artefacts"][key] = r
            print(key, {k: v["p50"] for k, v in r.items()}, flush=True)
            s.close()
            (V2 / f"bench_v2_latency{TAG[0]}.json").write_text(json.dumps(out, indent=1))
    finally:
        led.close()


# ------------------------------------------------------------------ memory (fresh processes)
def _mem_child(kind, bundle, spec, q):
    import psutil
    torch.set_num_threads(2)
    sys.path.insert(0, str(HERE))
    import formats_v2 as F2
    from chain_v2 import reader_from_spec
    from loader_v2 import GatewayLoaderV2 as GL, PolicyV2 as PV
    me = psutil.Process()
    base = me.memory_full_info()
    v, det = F2.verify_bundle(bundle)
    X = np.random.default_rng(0).random((256, len(det.feature_schema["raw_features"])))
    extra = {}
    if kind == "detector":
        for _ in range(50):
            det.predict(X)
    elif kind == "inproc":
        L = GL(spec["gw"], reader_from_spec(spec["reader"]), PV(local_interval_s=0.5, registry_interval_s=2.0))
        L.load(bundle)
        L.start_monitor()
        for _ in range(50):
            L.infer(X)
        time.sleep(3)
    elif kind == "v1":
        from loader import GatewayLoader, Policy

        class OKR:
            def verify(self, *a_):
                return {"code": 0, "block": 1}
        L = GatewayLoader("gw", OKR(), Policy(reverify_interval_s=0.5, on_failure="keep_last_verified"))
        L.load(spec["v1_bundle"])
        L.start_monitor()
        Xv = np.random.default_rng(0).random((256, len(L.active.feature_schema["raw_features"])))
        for _ in range(50):
            L.infer(Xv)
        time.sleep(3)
    elif kind == "outproc":
        from gateway_v2 import GatewayHandle
        G = GatewayHandle(spec["gw"], spec["reader"], PV(local_interval_s=0.5, registry_interval_s=2.0).__dict__)
        G.load(bundle)
        G.start()
        for _ in range(50):
            G.infer(X)
        time.sleep(3)
        st = G.status()
        for name, pid in (("supervisor", G.pid), ("worker", st["worker_pid"])):
            mi = psutil.Process(pid).memory_full_info()
            extra[name] = {"rss_mb": round(mi.rss / 2 ** 20, 1), "uss_mb": round(mi.uss / 2 ** 20, 1)}
        G.close()
    mi = me.memory_full_info()
    q.put({"kind": kind, "process_rss_mb": round(mi.rss / 2 ** 20, 1), "process_uss_mb": round(mi.uss / 2 ** 20, 1),
           "process_peak_mb": round(getattr(mi, "peak_wset", 0) / 2 ** 20, 1),
           "baseline_rss_mb_after_imports": round(base.rss / 2 ** 20, 1), **extra})


def memory(a):
    import multiprocessing as mp
    ctx = mp.get_context("spawn")
    led = Ledger()
    out = {"host": host_info(), "note": "fresh process per configuration; numbers include Python + torch + numpy "
                                        "(+ web3 for the loaders); 'outproc' = plant-side process plus supervisor "
                                        "and worker processes", "artefacts": {}}
    try:
        for key in ("xiiotid/binary", "cic2025/multiclass"):
            ds, task = key.split("/")
            bundle = str(fresh_copy(ART / ds / task, V2 / "work" / "mem" / key.replace("/", "_")))
            gw = f"mem/{key}"
            led.register(gw, 1, mh_of(bundle))
            spec = {"gw": gw, "reader": {"kind": "evm", "url": led.node.url, "address": led.R.address},
                    "v1_bundle": str(HERE.parent / "train" / "results_s28" / "artifacts" / ds / task)}
            r = {}
            for kind in ("detector", "v1", "inproc", "outproc"):
                vals = []
                for rep in range(3):
                    q = ctx.Queue()
                    p = ctx.Process(target=_mem_child, args=(kind, bundle, spec, q))
                    p.start()
                    vals.append(q.get(timeout=300))
                    p.join(30)
                r[kind] = vals
                print(key, kind, [v["process_rss_mb"] for v in vals], flush=True)
            out["artefacts"][key] = r
        (V2 / f"bench_v2_memory{TAG[0]}.json").write_text(json.dumps(out, indent=1))
    finally:
        led.close()


# ------------------------------------------------------------------ TTD
def ttd(a):
    torch.set_num_threads(2)
    led = Ledger()
    key = "xiiotid/binary"
    bundle = fresh_copy(ART / "xiiotid" / "binary", V2 / "work" / "ttd" / "xb")
    gw = "ttd/xb"
    led.register(gw, 1, mh_of(bundle))
    out = {"host": host_info(), "artefact": key, "tamper": "tau + 5 in memory (restored after each detection)",
           "registry_interval_s": 5.0, "trials": a.trials,
           "definition": "time from the tamper (perf_counter in the tampering process) to the alert (perf_counter in "
                         "the detecting process; QueryPerformanceCounter is system-wide on Windows)", "modes": {}}
    try:
        for mode in ("L2", "L3"):
            out["modes"][mode] = {}
            for iv in (0.25, 0.5, 1.0, 2.0):
                pol = PolicyV2(local_interval_s=iv, registry_interval_s=5.0, measure_only=True)
                if mode == "L2":
                    L = GatewayLoaderV2(gw, led.reader(), pol, sink=ListSink())
                    assert L.load(bundle)["ok"]
                    good = L.det.threshold
                    L.start_monitor()
                else:
                    G = make_gateway(led, gw, bundle, pol)
                    good = float(F.verify_bundle(bundle)[1].threshold)
                ttds, missed = [], 0
                for t in range(a.trials):
                    time.sleep(random.uniform(0, iv))
                    if mode == "L2":
                        t0 = time.perf_counter()
                        L.det.threshold = np.float32(good + 5)
                        get = L.first_alarm_after
                    else:
                        t0 = G.attack("tau_plus")["t_perf"]
                        get = G.first_alarm_after
                    ev = None
                    t_end = time.perf_counter() + 3 * iv + 3
                    while time.perf_counter() < t_end:
                        ev = get(t0)
                        if ev and ev.get("code") == "THRESHOLD_MISMATCH":
                            break
                        ev = None
                        time.sleep(0.002)
                    if ev:
                        ttds.append((ev["t_perf"] - t0) * 1e3)
                    else:
                        missed += 1
                    if mode == "L2":
                        L.det.threshold = good
                    else:
                        G.attack("set_threshold_raw", value=np.float32(good))
                    time.sleep(0.05)
                if mode == "L2":
                    L.stop_monitor()
                else:
                    G.close()
                a_ = np.asarray(ttds)
                boot = [float(np.median(np.random.default_rng(i).choice(a_, len(a_)))) for i in range(2000)]
                out["modes"][mode][str(iv)] = {**pct(ttds), "median": round(float(np.median(a_)), 2),
                                               "median_ci95_bootstrap": [round(float(np.percentile(boot, 2.5)), 2),
                                                                         round(float(np.percentile(boot, 97.5)), 2)],
                                               "missed": missed, "ttd_ms": [round(x, 2) for x in ttds]}
                print(mode, iv, out["modes"][mode][str(iv)]["median"], "missed", missed, flush=True)
                (V2 / f"bench_v2_ttd{TAG[0]}.json").write_text(json.dumps(out, indent=1))
    finally:
        led.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=["throughput", "memory", "latency", "ttd"])
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--seconds", type=float, default=4.0)
    ap.add_argument("--n", type=int, default=2000)
    ap.add_argument("--trials", type=int, default=100)
    ap.add_argument("--keys", nargs="*")
    ap.add_argument("--tag", default="")
    a = ap.parse_args()
    if a.keys:
        KEYS[:] = a.keys
    TAG[0] = a.tag
    random.seed(0)
    np.random.seed(0)
    {"throughput": throughput, "memory": memory, "latency": latency, "ttd": ttd}[a.what](a)
