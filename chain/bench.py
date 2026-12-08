"""Cost of the attestation layer: gas, confirmation latency, throughput, loader verification latency.

  python bench.py --backend local     --reps 50 --burst 60 [--ksweep]
  python bench.py --backend besu      --reps 20 --burst 120          (Besu running; stop it afterwards)
  python bench.py --backend signedlog --reps 50
  python bench.py --ttd --reps 20                                     (time-to-detect vs re-verify interval, local)

PureChain is measured by `harness.py --backend purechain --smoke` only (a handful of transactions).

Per backend: deploy gas; per repetition, on a fresh gateway id:
  propose (approver 0) -> approve (approver 1, reaches k = 2) -> activate (approver 0)      approval path v1
  registerSigned(k = 2 signatures, activateNow) by a relayer                               signature path v2
  revoke(v2) (approver 2)
Latency = signed tx submitted -> receipt observed (polling 20 ms Besu / in-process local).
Throughput: `burst` pre-signed propose txs from 3 approvers sent back-to-back; tx/s = burst / (last receipt -
first send). Loader: load() breakdown for the placeholder model and the 0.1 M / 1 M / 10 M parameter models,
reverify() and the bare registry read, `reps` times each.
Results: runs/<tag>/bench_<backend>.json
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
from chain import Chain, EvmReader, Registry  # noqa: E402
from harness import ART, RUNS, TTL, EvmEnv, Harness, LogEnv, dist, stage  # noqa: E402
from loader import GatewayLoader, Policy  # noqa: E402
from manifest import gateway_key, manifest_hash  # noqa: E402

SCALE = ["gw01_v1", "scale_0.1M", "scale_1M", "scale_10M"]


def tx_costs(env, reps, sc="bench"):
    R, ch = env.R, env.ch
    rows = {k: [] for k in ("propose", "approve", "activate", "registerSigned", "revoke")}
    for i in range(reps):
        gw = f"bench/{env.backend}/{time.time_ns()}/{i}"
        gk = gateway_key(gw)
        exp = env.expires(TTL)
        mh1, mh2 = manifest_hash({"b": 1, "gw": gw}), manifest_hash({"b": 2, "gw": gw})
        rid, recs = R.register_k(gk, 1, mh1, exp, ch.approvers[:2])
        for r in recs:
            rows[r["fn"]].append(r)
        d = R.digest(gk, 2, mh2, exp)
        r = R.register_signed(ch.relayer, gk, 2, mh2, exp, R.signatures(ch.approvers[:2], d))
        assert r["ok"], r["revert"]
        rows["registerSigned"].append(r)
        rid2 = next(a["id"] for n, a in r["events"] if n == "ReleaseProposed")
        r = R.revoke(ch.approvers[2], rid2)
        assert r["ok"], r["revert"]
        rows["revoke"].append(r)
    out = {}
    for k, rs in rows.items():
        out[k] = {"gas": dist([r["gas"] for r in rs]), "latency_ms": dist([r["latency_s"] * 1e3 for r in rs])}
    tot = [sum(rows[k][i]["gas"] for k in ("propose", "approve", "activate")) for i in range(reps)]
    out["approval_path_total"] = {"gas": dist(tot),
                                  "latency_ms": dist([sum(rows[k][i]["latency_s"] for k in ("propose", "approve", "activate")) * 1e3
                                                      for i in range(reps)])}
    return out


def ksweep(n=5):
    """Gas vs k (n = 5) on the local EVM: approval path and registerSigned."""
    out = {}
    for k in range(1, n + 1):
        ch = Chain("local", n_approvers=n)
        R = Registry(ch)
        dep = R.deploy(ch.approvers, k)
        gk = gateway_key(f"ksweep/{k}")
        exp = ch.now() + TTL
        # warm-up release so that later ones pay the steady-state (non-zero -> non-zero) storage costs
        R.register_k(gk, 1, manifest_hash({"w": k}), exp, ch.approvers[:k])
        rid, recs = R.register_k(gk, 2, manifest_hash({"a": k}), exp, ch.approvers[:k])
        mh = manifest_hash({"s": k})
        d = R.digest(gk, 3, mh, exp)
        rs = R.register_signed(ch.relayer, gk, 3, mh, exp, R.signatures(ch.approvers[:k], d))
        assert rs["ok"], rs["revert"]
        out[k] = {"deploy_gas": dep["gas"], "approval_path_gas": sum(r["gas"] for r in recs),
                  "approval_path_txs": len(recs), "registerSigned_gas": rs["gas"]}
        print(f"  k={k}/{n}: approval path {out[k]['approval_path_gas']} gas in {len(recs)} txs; "
              f"registerSigned {rs['gas']} gas", flush=True)
    return out


def burst(env, m):
    R, ch = env.R, env.ch
    exp = env.expires(TTL)
    pre = []
    for i in range(m):
        a = ch.approvers[i % len(ch.approvers)]
        gk = gateway_key(f"burst/{time.time_ns()}/{i}")
        raw, tx = R.build_raw(a, "propose", [gk, 1, manifest_hash({"burst": i, "t": time.time_ns()}), exp])
        ch.nonce[a.address] += 1
        pre.append((a, raw, tx))
    t0 = time.perf_counter()
    pend = []
    for a, raw, tx in pre:
        p = ch.send_raw(raw, a, "propose", tx, consume_nonce=False)
        pend.append(p)
    recs = [ch.wait(p) for p in pend]
    t1 = time.perf_counter()
    ok = sum(r["ok"] for r in recs)
    blocks = sorted({r["block"] for r in recs})
    return {"txs": m, "ok": ok, "wall_s": round(t1 - t0, 3), "tx_per_s": round(ok / (t1 - t0), 2),
            "latency_ms": dist([r["latency_s"] * 1e3 for r in recs]), "blocks": len(blocks)}


def loader_costs(env, reps, kind):
    out = {}
    for name in SCALE:
        gw = f"bench/loader/{name}/{time.time_ns()}"
        d, mh = stage(name, gw, 1, RUNS / "_bench_bundles" / name)
        env.register(gw, 1, mh, sc="bench-loader")
        if kind == "evm":
            env.ch.sync()
        L = GatewayLoader(gw, env.new_reader(), Policy(reverify_interval_s=0))
        loads, rev = [], []
        for _ in range(reps):
            ev = L.load(d)
            assert ev["ok"], ev["code"]
            loads.append(ev["timings_ms"])
        for _ in range(reps):
            ev = L.reverify("bench")
            assert ev["ok"], ev["code"]
            rev.append(ev["timings_ms"])
        size = (d / "model.pt").stat().st_size
        out[name] = {"model_file_bytes": size,
                     "load_ms": {k: dist([x[k] for x in loads if k in x]) for k in loads[0]},
                     "reverify_ms": {k: dist([x[k] for x in rev if k in x]) for k in rev[0]}}
        print(f"  {name:10s} {size/1e6:7.2f} MB  load median {out[name]['load_ms']['total']['median']:.2f} ms "
              f"(registry {out[name]['load_ms']['registry_rpc']['median']:.2f}); reverify median "
              f"{out[name]['reverify_ms']['total']['median']:.2f} ms", flush=True)
    return out


def log_scaling(reps):
    """Signed-log verify cost vs log length (full replay per read, as implemented)."""
    from signedlog import SignedLogReader, SignedLogWriter, load_or_create_key, public_bytes
    from harness import OPERATOR_KEY
    priv = load_or_create_key(OPERATOR_KEY)
    out = {}
    tmp = RUNS / "_log_scaling.jsonl"
    for n in (10, 100, 1000, 10000):
        if tmp.exists():
            tmp.unlink()
        w = SignedLogWriter(tmp, priv)
        app = []
        for i in range(n):
            app.append(w.release(gateway_key(f"g{i}").hex(), 1, manifest_hash({"i": i}).hex(),
                                 int(time.time()) + TTL)["latency_s"] * 1e3)
        r = SignedLogReader(tmp, public_bytes(priv))
        lat = []
        for _ in range(max(3, reps // (1 if n < 1000 else 10))):
            t0 = time.perf_counter()
            res = r.verify(gateway_key("g0"), manifest_hash({"i": 0}), int(time.time()))
            lat.append((time.perf_counter() - t0) * 1e3)
            assert res["code"] == 0
        out[n] = {"append_ms": dist(app), "verify_ms": dist(lat)}
        print(f"  log of {n:6d} entries: append median {out[n]['append_ms']['median']:.3f} ms, "
              f"verify (full replay) median {out[n]['verify_ms']['median']:.2f} ms", flush=True)
    tmp.unlink()
    return out


def ttd_sweep(reps, intervals=(0.25, 0.5, 1.0, 2.0)):
    """In-memory threshold tampering: time to detect vs re-verification interval (local EVM)."""
    env = EvmEnv("local")
    out = {}
    for I in intervals:
        h = Harness(env, Policy(on_failure="fail_closed", reverify_interval_s=I), RUNS / "_ttd", reps, I)
        gw = f"ttd/{I}"
        d, mh = stage("gw01_v1", gw, 1, RUNS / "_ttd" / str(I))
        env.register(gw, 1, mh)
        ttds = []
        for _ in range(reps):
            L = h.loader(gw)
            assert L.load(d)["ok"]
            ev, ttd = h.in_session(L, lambda L=L: setattr(L.active, "threshold", 0.99999))
            assert ev and ev["code"] == "THRESHOLD_MISMATCH", ev
            ttds.append(ttd * 1e3)
        out[I] = dist(ttds)
        print(f"  interval {I:4.2f} s: TTD median {out[I]['median']:.1f} ms, mean {out[I]['mean']:.1f}, "
              f"p95 {out[I]['p95']:.1f}, max {out[I]['max']:.1f} (n={reps})", flush=True)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", default="local", choices=["local", "besu", "signedlog"])
    ap.add_argument("--reps", type=int, default=50)
    ap.add_argument("--burst", type=int, default=60)
    ap.add_argument("--ksweep", action="store_true")
    ap.add_argument("--ttd", action="store_true")
    ap.add_argument("--tag", default="dev")
    a = ap.parse_args()
    random.seed(0)
    torch.set_num_threads(2)
    (RUNS / a.tag).mkdir(parents=True, exist_ok=True)
    res = {"backend": a.backend, "reps": a.reps, "development_run": True,
           "started": time.strftime("%Y-%m-%d %H:%M:%S"), "torch_threads": 2}
    if a.ttd:
        res["ttd_vs_interval"] = ttd_sweep(a.reps)
        path = RUNS / a.tag / "bench_ttd_local.json"
    elif a.backend == "signedlog":
        env = LogEnv(RUNS / a.tag / "_bench_log")
        print("loader costs (signed log)")
        res["loader"] = loader_costs(env, a.reps, "log")
        print("log scaling")
        res["log_scaling"] = log_scaling(a.reps)
        path = RUNS / a.tag / "bench_signedlog.json"
    else:
        env = EvmEnv(a.backend)
        res["deploy_gas"] = env.txs[0]["gas"]
        res["deploy_latency_ms"] = env.txs[0]["latency_ms"]
        res["chain_id"] = env.ch.chain_id
        res["registry_address"] = env.R.address
        print(f"deploy: {res['deploy_gas']} gas")
        print("tx costs")
        res["tx"] = tx_costs(env, a.reps)
        for k, v in res["tx"].items():
            print(f"  {k:20s} gas median {v['gas']['median']:>9.0f}  latency median {v['latency_ms']['median']:8.1f} ms "
                  f"p95 {v['latency_ms']['p95']:8.1f}")
        print("loader costs")
        res["loader"] = loader_costs(env, a.reps, "evm")
        rd = EvmReader(env.ch, env.R.address)
        lat = []
        gk, mh = gateway_key("bench/none"), manifest_hash({"none": 1})
        for _ in range(a.reps):
            t0 = time.perf_counter()
            rd.verify(gk, mh, int(time.time()))
            lat.append((time.perf_counter() - t0) * 1e3)
        res["registry_read_ms"] = dist(lat)
        print(f"  bare registry read median {res['registry_read_ms']['median']:.2f} ms")
        if a.burst:
            print(f"burst of {a.burst} propose txs")
            res["burst"] = burst(env, a.burst)
            print(f"  {res['burst']}")
        if a.ksweep and a.backend == "local":
            print("k sweep (n = 5)")
            res["ksweep"] = ksweep()
        path = RUNS / a.tag / f"bench_{a.backend}.json"
    path.write_text(json.dumps(res, indent=1, default=str))
    shutil.rmtree(RUNS / "_bench_bundles", ignore_errors=True)
    shutil.rmtree(RUNS / "_ttd", ignore_errors=True)
    print(f"-> {path}")


if __name__ == "__main__":
    main()
