"""Costs of the SECURE configuration (triage E3, F1-F3): gateway_v3 with the supervisor serving every decision.

Configurations (each a set of OS processes that serve decisions; the load generator is this process):
  bare_A, bare_B   the verified detector alone in one child process behind the same framed pipe (no checks, no
                   registry) - two identical settings = the A/A noise floor
  ss               gateway_v3, supervisor serves; local checks every 0.25 s, authenticated registry read every 1 s
                   (ProofReaderV3 against a local anvil node with 1 s heartbeats; the security-test settings)
  wk               gateway_v3 worker mode (weaker variant), audit p = 0.05, same intervals
Measurements (python bench_v3.py <what>):
  rates      batch-1 Poisson arrivals at 0.5 / 5 / 20 / 40 rows/s: CPU of all serving processes (% of one core and
             CPU-ms per 1,000 decisions), latency p50 / p99; `--reps` paired repetitions, configs in random order
  saturation 256-row batches for 4 s; rows/s; paired slowdown against bare_A with t-based 95 % CI; A/A floor
  intervals  idle CPU of ss at (local, registry) = (0.25,1) (0.5,2) (1,5) (2,10) s and of wk at (0.25,1)
  pinned     rates 20 rows/s + saturation with every serving process pinned to 2 logical CPUs (affinity)
  memory     USS + private bytes (commit) + RSS summed over the serving processes, steady state, for every config;
             peak private bytes during a staged release switch (ss, wk; 20 ms sampling)
  lifecycle  boot-to-ready, first load, first decision, worker restart, release switch, supervisor kill -> recovery
Nothing else may run during these measurements (the script refuses to start if another harness / bench is running).
Outputs: runs/v3/bench_v3_<what>.json (each with code hashes and host load before/after).
"""
import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from gateway_v3 import recv, send  # noqa: E402
from harness_v3 import (DS, V3, WORK, AnvilEnv, host_info, new_gateway, v3_bundle, wait_event)  # noqa: E402
from frozen_v3 import code_hashes  # noqa: E402

RATES = (0.5, 5.0, 20.0, 40.0)
WINDOW = {0.5: 60.0, 5.0: 30.0, 20.0: 30.0, 40.0: 30.0}


def ci95(xs):
    from statistics import mean, stdev
    xs = [x for x in xs if x is not None]
    n = len(xs)
    if n < 2:
        return {"mean": xs[0] if xs else None, "lo": None, "hi": None, "n": n}
    t = {2: 12.71, 3: 4.30, 4: 3.18, 5: 2.78, 6: 2.57, 7: 2.45, 8: 2.36, 9: 2.31, 10: 2.26, 11: 2.23, 12: 2.20,
         15: 2.14, 20: 2.09}.get(n, 2.0)
    m, s = mean(xs), stdev(xs)
    return {"mean": round(m, 3), "lo": round(m - t * s / n ** 0.5, 3), "hi": round(m + t * s / n ** 0.5, 3), "n": n}


def pct(xs, q):
    return round(float(np.percentile(xs, q)), 3) if len(xs) else None


# ============================================================================ bare detector child
def serve_bare(bundle, threads):
    import torch
    torch.set_num_threads(threads)
    import formats_v3 as F
    v, det = F.verify_bundle_v3(bundle)
    out, inp = sys.stdout.buffer, sys.stdin.buffer
    send(out, {"type": "READY", "pid": os.getpid()})
    while True:
        try:
            h, arrs = recv(inp)
        except EOFError:
            return
        if h.get("cmd") == "infer":
            send(out, {"type": "RESP", "st": "ok", "rid": h.get("rid")}, [np.asarray(det.decide(arrs[0])[0], np.int64)])
        else:
            return


class Bare:
    def __init__(self, bundle, threads=2, affinity=None):
        self.proc = subprocess.Popen([sys.executable, str(HERE / "bench_v3.py"), "serve-bare", str(bundle),
                                      str(threads)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, cwd=str(HERE))
        if affinity:
            import psutil
            psutil.Process(self.proc.pid).cpu_affinity(affinity)
        h, _ = recv(self.proc.stdout)
        assert h["type"] == "READY"
        self.pid = self.proc.pid

    def infer(self, x):
        send(self.proc.stdin, {"cmd": "infer"}, [np.asarray(x, np.float64)])
        h, arrs = recv(self.proc.stdout)
        return arrs[0]

    def pids(self):
        return [self.pid]

    def close(self):
        try:
            send(self.proc.stdin, {"cmd": "exit"})
        except Exception:  # noqa: BLE001
            pass
        self.proc.kill()


class Gw:
    def __init__(self, env, tag, bundle, mh, affinity=None, inbox=None):
        gid = f"bench/{tag}/{time.time_ns()}"
        env.register(gid, mh)
        self.G, ev = new_gateway(f"bench_{tag}", gid, env.proof_spec(), bundle, affinity=affinity, inbox=inbox,
                                 boot_check="full")
        assert ev["ok"], ev
        self.ev, self.gid = ev, gid
        self.affinity = affinity

    def infer(self, x):
        return self.G.infer(x)

    def pids(self):
        st = self.G.status()
        ps = [self.G.pid] + ([st["worker_pid"]] if st.get("worker_pid") else [])
        if self.affinity:
            import psutil
            for p in ps:
                try:
                    psutil.Process(p).cpu_affinity(self.affinity)
                except Exception:  # noqa: BLE001
                    pass
        return ps

    def close(self):
        self.G.close()


def cpu_s(pids):
    import psutil
    t = 0.0
    for p in pids:
        try:
            c = psutil.Process(p).cpu_times()
            t += c.user + c.system
        except Exception:  # noqa: BLE001
            pass
    return t


def run_rate(S, d, rate, window, rng):
    pids = S.pids()
    lat, n = [], 0
    c0, t0 = cpu_s(pids), time.perf_counter()
    nxt = t0
    i = 0
    while time.perf_counter() - t0 < window:
        nxt += rng.expovariate(rate)
        delay = nxt - time.perf_counter()
        if delay > 0:
            time.sleep(delay)
        x = d.X[d.idx[i % len(d.idx)]][None, :].astype(np.float64)
        s = time.perf_counter()
        S.infer(x)
        lat.append((time.perf_counter() - s) * 1e3)
        n += 1
        i += 1
    wall = time.perf_counter() - t0
    c1 = cpu_s(S.pids())
    cpu = c1 - c0
    return {"rate": rate, "n": n, "wall_s": round(wall, 2), "cpu_s": round(cpu, 3),
            "cpu_pct_one_core": round(100 * cpu / wall, 2), "cpu_ms_per_1000": round(1e6 * cpu / max(n, 1), 1),
            "p50_ms": pct(lat, 50), "p99_ms": pct(lat, 99), "max_ms": round(max(lat), 3) if lat else None}


def run_sat(S, d, seconds=4.0, bs=256):
    pids = S.pids()
    n, i = 0, 0
    c0, t0 = cpu_s(pids), time.perf_counter()
    while time.perf_counter() - t0 < seconds:
        k = d.idx[(i * bs) % (len(d.idx) - bs):][:bs]
        S.infer(d.X[k].astype(np.float64))
        n += bs
        i += 1
    wall = time.perf_counter() - t0
    return {"rows_s": round(n / wall, 1), "cpu_pct_one_core": round(100 * (cpu_s(pids) - c0) / wall, 1)}


def mem(pids):
    import psutil
    out = {"uss_mb": 0.0, "private_mb": 0.0, "rss_mb": 0.0}
    for p in pids:
        try:
            pr = psutil.Process(p)
            fi = pr.memory_full_info()
            out["uss_mb"] += fi.uss / 1e6
            out["rss_mb"] += fi.rss / 1e6
            out["private_mb"] += getattr(pr.memory_info(), "private", 0) / 1e6
        except Exception:  # noqa: BLE001
            pass
    return {k: round(v, 1) for k, v in out.items()}


def busy_guard():
    import psutil
    me = os.getpid()
    mine = {me} | {a.pid for a in psutil.Process(me).parents()} | {c.pid for c in psutil.Process(me).children(True)}
    for p in psutil.process_iter(["pid", "cmdline", "name"]):
        if p.info["pid"] in mine or "python" not in (p.info["name"] or "").lower():
            continue
        try:
            cl = " ".join(p.info["cmdline"] or [])
        except Exception:  # noqa: BLE001
            continue
        if p.info["pid"] != me and any(k in cl for k in ("harness_v3", "bench_v3.py rates", "bench_v3.py sat",
                                                         "fleet_v3", "mutate_v3")):
            raise SystemExit(f"another measurement is running (pid {p.info['pid']}): refusing (timing isolation)")


# ============================================================================ commands
def make_configs(env, d, affinity=None):
    b, mh = v3_bundle("xiiotid", "export", {"confirmations": 0, "max_block_age_s": 30}, "ss")
    bw, mhw = v3_bundle("xiiotid", "export", {"mode": "worker", "audit_fraction": 0.05, "confirmations": 0},
                        "wk_bound")
    return {"bare_A": lambda: Bare(b, affinity=affinity), "bare_B": lambda: Bare(b, affinity=affinity),
            "ss": lambda: Gw(env, "ss", b, mh, affinity=affinity),
            "wk": lambda: Gw(env, "wk", bw, mhw, affinity=affinity)}


def cmd_rates_sat(a, what, affinity=None):
    env = AnvilEnv(heartbeat_s=1.0)
    d = DS("xiiotid")
    rng = random.Random(7)
    cfgs = make_configs(env, d, affinity)
    servers = {k: f() for k, f in cfgs.items()}
    time.sleep(3)
    res = []
    try:
        for rep in range(a.reps):
            order = list(servers)
            rng.shuffle(order)
            for k in order:
                if what in ("rates", "pinned"):
                    for rate in (a.rates or RATES):
                        r = run_rate(servers[k], d, rate, a.window or WINDOW[rate], rng)
                        res.append({"rep": rep, "config": k, **r})
                        print(res[-1], flush=True)
                if what in ("saturation", "pinned"):
                    r = run_sat(servers[k], d)
                    res.append({"rep": rep, "config": k, "saturation": True, **r})
                    print(res[-1], flush=True)
        mem_steady = {k: mem(s.pids()) for k, s in servers.items()}
    finally:
        for s in servers.values():
            s.close()
        env.close()
    return {"results": res, "memory_steady": mem_steady}


def cmd_intervals(a):
    env = AnvilEnv(heartbeat_s=1.0)
    out = []
    try:
        settings = [("ss", 0.25, 1.0), ("ss", 0.5, 2.0), ("ss", 1.0, 5.0), ("ss", 2.0, 10.0), ("wk", 0.25, 1.0)]
        for rep in range(a.reps):
            for mode, loc, reg in settings:
                pol = {"confirmations": 0, "max_block_age_s": 30, "local_interval_s": loc, "registry_interval_s": reg}
                if mode == "wk":
                    pol.update(mode="worker", audit_fraction=0.05)
                b, mh = v3_bundle("xiiotid", "export", pol, f"int_{mode}_{loc}_{reg}")
                S = Gw(env, f"int{mode}{loc}", b, mh)
                time.sleep(3)
                pids = S.pids()
                c0, t0 = cpu_s(pids), time.perf_counter()
                time.sleep(a.window or 30)
                wall = time.perf_counter() - t0
                cpu = cpu_s(pids) - c0
                st = S.G.status()
                out.append({"rep": rep, "mode": mode, "local_s": loc, "registry_s": reg,
                            "idle_cpu_pct_one_core": round(100 * cpu / wall, 2),
                            "reader_bytes_per_read": round((st["reader"]["bandwidth"]["bytes_in"] +
                                                            st["reader"]["bandwidth"]["bytes_out"]) /
                                                           max(st["reader"]["reads"], 1), 1)})
                print(out[-1], flush=True)
                S.close()
    finally:
        env.close()
    return {"results": out}


def cmd_memory_lifecycle(a):
    import psutil
    env = AnvilEnv(heartbeat_s=1.0)
    d = DS("xiiotid")
    res = {"switch_peak": [], "lifecycle": []}
    try:
        b1, mh1 = v3_bundle("xiiotid", "export", {"confirmations": 0, "max_block_age_s": 30}, "ss")
        b2, mh2 = v3_bundle("xiiotid", "seedB", {"confirmations": 0, "max_block_age_s": 30}, "ss")
        w1, mw1 = v3_bundle("xiiotid", "export", {"mode": "worker", "audit_fraction": 0.05, "confirmations": 0},
                            "wk_bound")
        w2, mw2 = v3_bundle("xiiotid", "seedB", {"mode": "worker", "audit_fraction": 0.05, "confirmations": 0},
                            "wk_bound")
        for rep in range(a.reps):
            for tag, (ba, ma, bb, mb) in (("ss", (b1, mh1, b2, mh2)), ("wk", (w1, mw1, w2, mw2))):
                inbox = WORK / f"bench_inbox_{tag}"
                shutil.rmtree(inbox, ignore_errors=True)
                inbox.mkdir(parents=True)
                shutil.copytree(bb, inbox / "next")
                t_spawn = time.perf_counter()
                S = Gw(env, f"mem{tag}", ba, ma, inbox=inbox)
                G = S.G
                lc = {"rep": rep, "config": tag, "boot_to_ready_s": round(G.ready_s, 3), "boot": G.boot.get("boot"),
                      "first_load_ms": round(S.ev.get("load_ms", 0), 1)}
                s = time.perf_counter()
                G.infer(d.X[:1].astype(np.float64))
                lc["first_decision_ms"] = round((time.perf_counter() - s) * 1e3, 2)
                lc["spawn_to_first_decision_s"] = round(time.perf_counter() - t_spawn, 3)
                time.sleep(2)
                steady = mem(S.pids())
                # staged switch: register the next release, sample private bytes + RSS every 20 ms
                peak = {"private_mb": 0.0, "rss_mb": 0.0, "processes_max": 0}
                stop = threading.Event()

                def sampler():
                    while not stop.is_set():
                        tot_p = tot_r = 0.0
                        procs = [psutil.Process(G.pid)]
                        try:
                            procs += psutil.Process(G.pid).children(recursive=True)
                        except Exception:  # noqa: BLE001
                            pass
                        for p in procs:
                            try:
                                mi = p.memory_info()
                                tot_p += getattr(mi, "private", 0) / 1e6
                                tot_r += mi.rss / 1e6
                            except Exception:  # noqa: BLE001
                                pass
                        peak["private_mb"] = max(peak["private_mb"], tot_p)
                        peak["rss_mb"] = max(peak["rss_mb"], tot_r)
                        peak["processes_max"] = max(peak["processes_max"], len(procs))
                        time.sleep(0.02)
                th = threading.Thread(target=sampler, daemon=True)
                th.start()
                t0 = time.perf_counter()
                env.register(S.gid, mb)
                e = wait_event(G, t0, {"SWITCHED"}, 20)
                time.sleep(1.0)
                stop.set()
                th.join()
                lc["switch_ms"] = round(e["switch_ms"], 1) if e else None
                res["switch_peak"].append({"rep": rep, "config": tag, "steady": steady,
                                           "peak_private_mb": round(peak["private_mb"], 1),
                                           "peak_rss_mb": round(peak["rss_mb"], 1),
                                           "processes_max": peak["processes_max"]})
                if tag == "wk":                       # worker restart time: kill the worker, wait for RESTARTED
                    wp = G.status()["worker_pid"]
                    t1 = time.perf_counter()
                    psutil.Process(wp).kill()
                    e2 = wait_event(G, t1, {"WORKER_RESTARTED"}, 30)
                    lc["worker_restart_s"] = round(e2["t_recv"] - t1, 3) if e2 else None
                S.close()
                # supervisor kill -> service-manager restart -> serving again
                gid = f"bench/kill/{tag}/{time.time_ns()}"
                env.register(gid, ma)
                G2, ev = new_gateway(f"bench_kill_{tag}", gid, env.proof_spec(), ba, restart=True, hb_timeout_s=1.5)
                t2 = time.perf_counter()
                psutil.Process(G2.pid).kill()
                e3 = wait_event(G2, t2, {"SUPERVISOR_RESTARTED"}, 60)
                ok = False
                while time.perf_counter() - t2 < 60 and not ok:
                    try:
                        G2.infer(d.X[:1].astype(np.float64))
                        ok = True
                    except Exception:  # noqa: BLE001
                        time.sleep(0.05)
                lc["kill_to_restarted_s"] = round(e3["t_recv"] - t2, 3) if e3 else None
                lc["kill_to_serving_s"] = round(time.perf_counter() - t2, 3) if ok else None
                G2.close()
                res["lifecycle"].append(lc)
                print(lc, flush=True)
        bare = Bare(b1)
        time.sleep(2)
        res["bare_memory"] = mem(bare.pids())
        bare.close()
    finally:
        env.close()
    return res


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "serve-bare":
        return serve_bare(sys.argv[2], int(sys.argv[3]))
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=["rates", "saturation", "intervals", "pinned", "memory"])
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--rates", nargs="*", type=float)
    ap.add_argument("--window", type=float)
    ap.add_argument("--omp", choices=["passive", "default"], default="passive",
                    help="passive: KMP_BLOCKTIME=0 + OMP_WAIT_POLICY=PASSIVE for every serving process (OpenMP worker "
                         "threads sleep instead of spinning ~200 ms after each inference); default: torch's default")
    a = ap.parse_args()
    if a.omp == "passive":
        os.environ["KMP_BLOCKTIME"] = "0"
        os.environ["OMP_WAIT_POLICY"] = "PASSIVE"
    busy_guard()
    import torch
    torch.set_num_threads(2)
    h0 = host_info()
    t0 = time.time()
    if a.what in ("rates", "saturation"):
        out = cmd_rates_sat(a, a.what)
    elif a.what == "pinned":
        out = cmd_rates_sat(a, "pinned", affinity=[2, 3])
        out["affinity"] = [2, 3]
    elif a.what == "intervals":
        out = cmd_intervals(a)
    else:
        out = cmd_memory_lifecycle(a)
    out.update({"code": code_hashes(), "host_before": h0, "host_after": host_info(), "args": vars(a),
                "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0)),
                "duration_s": round(time.time() - t0, 1)})
    dev = os.environ.get("P4_V3_DEV")
    p = V3 / ("dev" if dev else "") / f"bench_v3_{a.what}{'' if a.omp == 'passive' else '_ompdefault'}.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(out, indent=1, default=str))
    print("->", p)


if __name__ == "__main__":
    main()
