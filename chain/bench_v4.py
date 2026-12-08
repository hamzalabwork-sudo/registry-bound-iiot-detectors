"""Costs of the SECURE configuration v4 (round-3 triage F1-F3), against the LIVE PureChain registry.

Secure configuration = gateway_v4, supervisor serves; local checks every 0.25 s (jittered), an authenticated read
every 1 s through HTTPS to https://purechainnode.com with c = 2, clique seals checked against the pinned sealers,
approver signatures checked by the gateway, proofs fetched only when a new block is confirmed; every byte on the
reader's socket counted (netsim_v4.CountingProxy: TLS records incl. handshakes, HTTP headers; TCP/IP headers not).
One heartbeat sender at 3 s keeps PureChain producing blocks (modest load).

Configurations (all alive during a run; traffic goes to one at a time):
  bare_A, bare_B   the verified detector alone in one isolated child process (no checks, no registry): A/A floor
  ss               the secure configuration above
  wk               worker mode (supervisor + worker), same reader - memory and lifecycle only
Commands:
  rates      batch-1 Poisson arrivals at 5 and 40 rows/s, 30 s windows, >= 10 interleaved repetitions (order shuffled
             per repetition): CPU in % of ONE core (absolute), p50 / p99 latency, paired differences with t-based 95 %
             CIs, A/A floor; reader counters (reads, proof rounds, cached answers, seal / signature recovery time,
             socket and payload bytes) for ss
  memory     RSS, USS and private bytes (commit) of every configuration, steady state, 3 repetitions
  tuf        TUF delegation baseline vs ledger reads (local): (a) one group revocation reaching N = 10 / 100 TUF clients
             and N = 10 / 100 ledger readers (anvil, one revokeSigned); (b) client bytes per poll and per day at 1 s
             polling, socket-level, keep-alive, for both

  python bench_v4.py rates --reps 10 ; python bench_v4.py memory --reps 3 ; python bench_v4.py tuf
"""
import argparse
import hashlib
import json
import os
import random
import subprocess
import sys
import threading
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from gateway_v4 import recv, send  # noqa: E402     (light: numpy only; the bare child imports nothing else)

if not (len(sys.argv) > 1 and sys.argv[1] == "serve-bare"):
    from frozen_v4 import code_hashes  # noqa: E402
    from harness_v4 import DEV, SRC3, V4, WORK, Env4, Rows, host_info, new_gw, sample, write  # noqa: E402
    from netsim_v4 import CountingProxy, KeepAliveStaticServer  # noqa: E402

RATES = (5.0, 40.0)
WINDOW = 30.0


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


# ============================================================================ bare detector (isolated child)
def serve_bare(bundle, runtime_sha, model_code_json, threads):
    import torch
    torch.set_num_threads(threads)
    from gateway_v4 import MODEL_LIB_SRC
    sys.path.insert(0, str(MODEL_LIB_SRC))                 # the same model library files as the runtime image
    import formats_v4 as F
    v, det = F.verify_bundle_v4(bundle, runtime_sha, json.loads(model_code_json))
    out, inp = sys.stdout.buffer, sys.stdin.buffer
    send(out, {"type": "READY", "pid": os.getpid()})
    while True:
        try:
            h, arrs = recv(inp)
        except EOFError:
            return
        if h.get("cmd") == "infer":
            send(out, {"type": "RESP", "st": "ok"}, [np.asarray(det.decide(arrs[0])[0], np.int64)])
        else:
            return


class Bare:
    def __init__(self, bundle, threads=2):
        from harness_v4 import ENV, lock_body
        lb = lock_body()
        env = dict(os.environ, **ENV)
        self.proc = subprocess.Popen([sys.executable, str(HERE / "bench_v4.py"), "serve-bare", str(bundle),
                                      lb["runtime_doc_sha256"], json.dumps(lb["model_code"]), str(threads)],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     cwd=str(HERE), env=env)
        h, _ = recv(self.proc.stdout)
        assert h["type"] == "READY", h
        self.pid = self.proc.pid

    def infer(self, x):
        send(self.proc.stdin, {"cmd": "infer"}, [np.asarray(x, np.float64)])
        return recv(self.proc.stdout)[1][0]

    def pids(self):
        return [self.pid]

    def close(self):
        try:
            send(self.proc.stdin, {"cmd": "exit"})
        except Exception:  # noqa: BLE001
            pass
        self.proc.kill()


class Gw:
    def __init__(self, tag, bundle, spec, gid):
        self.G, ev = new_gw(f"bench_{tag}", gid, spec, bundle)
        assert ev["ok"], ev
        self.ev = ev

    def infer(self, x):
        return self.G.infer(x)

    def pids(self):
        st = self.G.status()
        return [self.G.pid] + ([st["worker_pid"]] if st.get("worker_pid") else [])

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


def run_rate(S, X, rate, window, rng):
    pids = S.pids()
    lat, n = [], 0
    c0, t0 = cpu_s(pids), time.perf_counter()
    nxt = t0
    while time.perf_counter() - t0 < window:
        nxt += rng.expovariate(rate)
        delay = nxt - time.perf_counter()
        if delay > 0:
            time.sleep(delay)
        x = X[n % len(X)][None, :]
        s = time.perf_counter()
        S.infer(x)
        lat.append((time.perf_counter() - s) * 1e3)
        n += 1
    wall = time.perf_counter() - t0
    cpu = cpu_s(S.pids()) - c0
    return {"rate": rate, "n": n, "wall_s": round(wall, 2), "cpu_s": round(cpu, 3),
            "cpu_pct_one_core": round(100 * cpu / wall, 2), "p50_ms": pct(lat, 50), "p99_ms": pct(lat, 99),
            "max_ms": round(max(lat), 3) if lat else None}


# ============================================================================ PureChain setup for the gateways
def pc_setup():
    from harness_v4pc import PCEnv, pc_bundle
    env = PCEnv()
    env.start_hb(6 * 3600)
    time.sleep(6)
    return env, pc_bundle


def pc_gateway(env, pc_bundle, tag, px, worker=False):
    from convert_v4 import make_bundle
    from harness_v4pc import POL_PC
    from manifest import gateway_key
    gid = f"bench4/{tag}/{time.time_ns()}"
    pol = dict(POL_PC, mode="worker", audit_fraction=0.05) if worker else POL_PC
    b, mh = make_bundle(SRC3 / "export__ss", V4 / "bundles" / "xiiotid" / f"bench_{tag}", pol, f"bench {tag}")
    env.register(gateway_key(gid), mh, 1)
    time.sleep(8)
    return Gw(tag, b, env.spec(px.addr), gid), b


# ============================================================================ commands
def cmd_rates(a):
    X, _ = sample()
    X = X[:5000]
    env, pcb = pc_setup()
    px = CountingProxy()
    rng = random.Random(11)
    res, reader_snaps = [], []
    try:
        ss, b = pc_gateway(env, pcb, "ss", px)
        servers = {"bare_A": Bare(b), "bare_B": Bare(b), "ss": ss}
        time.sleep(5)
        for rep in range(a.reps):
            order = list(servers)
            rng.shuffle(order)
            for k in order:
                for rate in RATES:
                    s0 = ss.G.status() if k == "ss" else None
                    c0 = px.counters()
                    r = run_rate(servers[k], X, rate, a.window, rng)
                    if k == "ss":
                        s1, c1 = ss.G.status(), px.counters()
                        bw0, bw1 = s0["reader"]["bandwidth"], s1["reader"]["bandwidth"]
                        reads = s1["reader"]["reads"] - s0["reader"]["reads"]
                        r["reader"] = {"reads": reads,
                                       "proof_rounds": bw1["proof_rounds"] - bw0["proof_rounds"],
                                       "cached_answers": bw1["cached_answers"] - bw0["cached_answers"],
                                       "socket_bytes": c1["bytes_up"] + c1["bytes_down"] - c0["bytes_up"] - c0["bytes_down"],
                                       "payload_bytes": bw1["bytes_in"] + bw1["bytes_out"] - bw0["bytes_in"] - bw0["bytes_out"],
                                       "seal_s": round(bw1["seal_s"] - bw0["seal_s"], 4),
                                       "seal_recoveries": bw1["seal_recoveries"] - bw0["seal_recoveries"],
                                       "sig_s": round(bw1["sig_s"] - bw0["sig_s"], 4),
                                       "read_s": round(s1["counters"]["registry_read_s"] - s0["counters"]["registry_read_s"], 3),
                                       "local_check_s": round(s1["counters"]["local_check_s"] - s0["counters"]["local_check_s"], 3),
                                       "state": s1["state"]}
                    res.append({"rep": rep, "config": k, **r})
                    print(res[-1], flush=True)
        mem_steady = {k: mem(s.pids()) for k, s in servers.items()}
        reader_snaps.append(ss.G.status()["reader"])
    finally:
        for s in list(locals().get("servers", {}).values()):
            s.close()
        env.stop_hb()
        px.close()
    summ = {}
    for rate in RATES:
        base = {r["rep"]: r for r in res if r["config"] == "bare_A" and r["rate"] == rate}
        for k in ("bare_A", "bare_B", "ss"):
            rr = [r for r in res if r["config"] == k and r["rate"] == rate]
            summ[f"{k}@{rate}"] = {"cpu_pct_one_core": ci95([r["cpu_pct_one_core"] for r in rr]),
                                   "p50_ms": ci95([r["p50_ms"] for r in rr]), "p99_ms": ci95([r["p99_ms"] for r in rr])}
            if k != "bare_A":
                summ[f"{k}-bare_A@{rate}"] = {
                    "cpu_pp": ci95([r["cpu_pct_one_core"] - base[r["rep"]]["cpu_pct_one_core"] for r in rr]),
                    "p99_ms": ci95([r["p99_ms"] - base[r["rep"]]["p99_ms"] for r in rr])}
    rd = [r["reader"] for r in res if r["config"] == "ss"]
    tot = {k: sum(x[k] for x in rd) for k in ("reads", "proof_rounds", "cached_answers", "socket_bytes", "payload_bytes",
                                              "seal_recoveries")}
    tot.update(seal_s=sum(x["seal_s"] for x in rd), sig_s=sum(x["sig_s"] for x in rd),
               read_s=sum(x["read_s"] for x in rd), wall_s=sum(r["wall_s"] for r in res if r["config"] == "ss"))
    tot["socket_bytes_per_read"] = round(tot["socket_bytes"] / max(1, tot["reads"]), 1)
    tot["socket_gb_per_day"] = round(tot["socket_bytes"] / tot["wall_s"] * 86400 / 1e9, 3)
    tot["share_reads_with_proofs"] = round(tot["proof_rounds"] / max(1, tot["reads"]), 3)
    tot["seal_ms_per_recovery"] = round(1e3 * tot["seal_s"] / max(1, tot["seal_recoveries"]), 2)
    tot["read_ms_mean"] = round(1e3 * tot["read_s"] / max(1, tot["reads"]), 1)
    out = {"code": code_hashes(), "dev_run": DEV, "host_after": host_info(), "settings": {
        "rates": RATES, "window_s": a.window, "reps": a.reps, "registry": env.R.address, "c": 2, "local_s": 0.25,
        "registry_s": 1.0, "heartbeat_s": 3.0, "threads": 2, "env": {"KMP_BLOCKTIME": "0", "OMP_WAIT_POLICY": "PASSIVE"}},
        "results": res, "summary": summ, "reader_totals_ss": tot, "memory_steady_end": mem_steady,
        "reader_final": reader_snaps}
    p = V4 / ("dev" if DEV else "") / "bench_v4_rates.json"
    p.write_text(json.dumps(out, indent=1, default=str))
    print(json.dumps({"summary": summ, "reader": tot}, indent=1))


def cmd_memory(a):
    env, pcb = pc_setup()
    px = CountingProxy()
    res = []
    try:
        for rep in range(a.reps):
            for k in ("bare", "ss", "wk"):
                t0 = time.perf_counter()
                if k == "bare":
                    from harness_v4 import bundle
                    S = Bare(bundle("export", {"confirmations": 0})[0])
                    ready = time.perf_counter() - t0
                else:
                    S, _ = pc_gateway(env, pcb, f"{k}{rep}", px, worker=(k == "wk"))
                    ready = S.G.ready_s
                time.sleep(10)
                m = mem(S.pids())
                res.append({"rep": rep, "config": k, "processes": len(S.pids()), **m, "ready_s": round(ready, 2),
                            "load_ms": getattr(S, "ev", {}).get("load_ms") if hasattr(S, "ev") else None})
                print(res[-1], flush=True)
                S.close()
    finally:
        env.stop_hb()
        px.close()
    summ = {k: {f: ci95([r[f] for r in res if r["config"] == k]) for f in ("rss_mb", "uss_mb", "private_mb")}
            for k in ("bare", "ss", "wk")}
    out = {"code": code_hashes(), "dev_run": DEV, "host_after": host_info(), "results": res, "summary": summ}
    (V4 / ("dev" if DEV else "") / "bench_v4_memory.json").write_text(json.dumps(out, indent=1, default=str))
    print(json.dumps(summ, indent=1))


def cmd_tuf(a):
    """(a) group revocation to N clients: TUF delegation vs ledger readers; (b) bytes per poll, socket level."""
    from lightclient_v4 import ProofReaderV4
    from manifest import gateway_key
    from tufrepo_v4 import TufGroupReader, TufRepoDelegated
    rows = Rows()
    t0 = time.time()
    out = {}
    for N in (10, 100):
        # ---------------- TUF: one delegated targets update revokes the group
        repo = TufRepoDelegated(WORK / "tuf" / f"repo{N}", ts_expiry_s=30)
        srv = KeepAliveStaticServer(repo.dir)
        px = CountingProxy()
        gws = [f"{i:064x}" for i in range(N)]
        repo.add_group("G", gws, repo.approvers[:2])
        mh = hashlib.sha256(b"tuf release").hexdigest()
        repo.group_release("G", 1, mh, int(time.time()) + 86400, repo.approvers[:2])
        rds = [TufGroupReader(WORK / "tuf" / f"c{N}" / str(i), srv.url + "/live/metadata", repo.root_bytes(), g,
                              proxy=px.addr) for i, g in enumerate(gws)]
        assert all(r.verify(mh, int(time.time()))["code"] == "OK" for r in rds)
        px.reset()
        polls = 0
        for _ in range(5):                                 # steady polls, timestamp re-signed between rounds
            repo.heartbeat()
            for r in rds:
                r.verify(mh, int(time.time()))
                polls += 1
        c = px.counters()
        steady = (c["bytes_up"] + c["bytes_down"]) / polls
        px.reset()
        t_rev = time.perf_counter()
        repo.group_revoke("G", mh, repo.approvers[:2])
        n_rev, t_all = 0, None
        for r in rds:                                      # every client's next poll after the update
            if r.verify(mh, int(time.time()))["code"] == "REVOKED":
                n_rev += 1
        t_all = (time.perf_counter() - t_rev) * 1e3
        c2 = px.counters()
        rows.add(f"TUF_group_revocation_N{N}", "all_refused" if n_rev == N else "not_all", "REVOKED",
                 one_update=True, time_all_clients_ms=round(t_all, 1),
                 bytes_per_client_after_update=round((c2["bytes_up"] + c2["bytes_down"]) / N, 1),
                 bytes_per_steady_poll=round(steady, 1),
                 gb_per_day_at_1s=round(steady * 86400 / 1e9, 4))
        out[f"tuf_{N}"] = {"steady_poll_bytes": steady}
        px.close()
        srv.stop()
        # ---------------- ledger: one revokeSigned revokes the group track for N readers (anvil, dev mode)
        env = Env4(heartbeat_s=1.0)
        px = CountingProxy()
        try:
            track = gateway_key(f"tuf-cmp/G{N}")
            gids = [gateway_key(f"tuf-cmp/{N}/{i}") for i in range(N)]
            for i in range(0, N, 50):
                env.assign(track, gids[i:i + 50])
            mhb = hashlib.sha256(b"ledger release").digest()
            env.register(track, mhb)
            rdl = [ProofReaderV4(env.R.address, env.node.url, env.ch.chain_id, [x.address for x in env.A], 2,
                                 mode="dev", confirmations=0, proxy=px.addr) for _ in range(N)]
            assert all(r.verify(g, mhb)["code"] == 0 for r, g in zip(rdl, gids))
            time.sleep(1.2)
            px.reset()
            for r, g in zip(rdl, gids):
                r.verify(g, mhb)
            cst = px.counters()
            steady_l = (cst["bytes_up"] + cst["bytes_down"]) / N
            px.reset()
            t_rev = time.perf_counter()
            env.revoke(mhb)
            n_rev = sum(1 for r, g in zip(rdl, gids) if r.verify(g, mhb)["code"] == 4)
            t_all = (time.perf_counter() - t_rev) * 1e3
            c2 = px.counters()
            rows.add(f"LEDGER_group_revocation_N{N}", "all_refused" if n_rev == N else "not_all", "REVOKED",
                     one_tx=True, time_all_readers_ms=round(t_all, 1),
                     bytes_per_reader_after_update=round((c2["bytes_up"] + c2["bytes_down"]) / N, 1),
                     bytes_per_steady_read_new_block=round(steady_l, 1), note="anvil, dev mode (no seals), c = 0")
        finally:
            px.close()
            env.close()
    write("bench_v4_tuf", rows, {"what": "TUF delegation vs ledger group revocation and client bytes"}, t0)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "serve-bare":
        serve_bare(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]))
        return
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["rates", "memory", "tuf"])
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--window", type=float, default=WINDOW)
    a = ap.parse_args()
    {"rates": cmd_rates, "memory": cmd_memory, "tuf": cmd_tuf}[a.cmd](a)


if __name__ == "__main__":
    main()
