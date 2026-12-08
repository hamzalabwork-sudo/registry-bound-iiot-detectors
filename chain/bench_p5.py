"""Phase 5 chain measurements with the REAL artefacts (paper4/train/results_s28/artifacts, six manifests).

  python bench_p5.py --backend purechain --reps 20 --burst 12 --loads 20
  python bench_p5.py --backend local     --reps 50 --burst 60 --loads 50
  python bench_p5.py --backend besu      ...                       (only with Besu running)

Steps (one fresh ModelRegistry deployment per run, n = 3 approvers, k = 2):
  1. production registrations: each of the six artefacts registered for its own gateway
     "<ds>/site-A/gw-01/<task>" through the approval path (propose, approve, activate)
  2. `reps` repetitions on fresh gateways "p5bench/<run>/<i>", with real manifest hashes:
     propose(artefact i mod 6, v1) -> approve -> activate -> registerSigned(artefact i+1 mod 6, v2, 2 signatures,
     activate) -> revoke(v2)                                     => reps samples per operation type
  3. `loads` loader load() + `loads` re-verifications per production artefact (real CNNs, real chain reads), and
     `loads` bare verify() reads
  4. a burst of `burst` pre-signed propose transactions from the 3 approvers, sent back-to-back
Latency = signed tx submitted -> receipt observed. After every tx the client waits until the RPC node it reads from
has the receipt's block (PureChain load-balancer lag; not included in the latency). Status always from receipts.
Results: runs/<tag>/bench_p5_<backend>.json
"""
import argparse
import hashlib
import json
import shutil
import sys
import time
from pathlib import Path

import numpy as np
import torch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from chain import EvmReader  # noqa: E402
from harness import TTL, EvmEnv, dist  # noqa: E402
from loader import GatewayLoader, Policy  # noqa: E402
from manifest import gateway_key  # noqa: E402

ART = HERE.parent / "train" / "results_s28" / "artifacts"


def artefacts():
    idx = json.loads((ART / "index.json").read_text())
    out = []
    for k in sorted(idx):
        d = ART / k
        mh = hashlib.sha256((d / "manifest.json").read_bytes()).digest()
        assert mh.hex() == idx[k]["manifest_sha256"] == (d / "manifest.sha256").read_text().strip()
        out.append((k, d, mh))
    return out


def rec_row(r):
    return {"fn": r["fn"], "ok": r["ok"], "gas": r["gas"], "latency_ms": round(r["latency_s"] * 1e3, 2),
            "block": r["block"], "revert": r["revert"]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", default="local", choices=["local", "purechain", "besu"])
    ap.add_argument("--reps", type=int, default=20)
    ap.add_argument("--burst", type=int, default=12)
    ap.add_argument("--loads", type=int, default=20)
    ap.add_argument("--tag", default="p5")
    a = ap.parse_args()
    torch.set_num_threads(2)
    arts = artefacts()
    t_start = time.time()
    env = EvmEnv(a.backend)
    ch, R = env.ch, env.R
    res = {"backend": a.backend, "chain_id": ch.chain_id, "registry_address": R.address, "reps": a.reps,
           "loads": a.loads, "burst": a.burst, "started": time.strftime("%Y-%m-%d %H:%M:%S"),
           "deploy": env.txs[0], "artefacts": {k: mh.hex() for k, _, mh in arts}}
    txs = []

    def tx(r, label):
        assert r["ok"], f"{label}: {r['revert']}"
        txs.append({**rec_row(r), "label": label})
        ch.sync(r["block"])
        return r

    run_id = int(time.time())
    # 1. production registrations
    prod = {}
    print("production registrations", flush=True)
    for k, d, mh in arts:
        gw = f"{k.split('/')[0]}/site-A/gw-01/{k.split('/')[1]}"
        gk, exp = gateway_key(gw), env.expires(TTL)
        r = tx(R.propose(ch.approvers[0], gk, 1, mh, exp), "prod.propose")
        rid = next(x["id"] for n, x in r["events"] if n == "ReleaseProposed")
        tx(R.approve(ch.approvers[1], rid), "prod.approve")
        tx(R.activate(ch.approvers[0], rid), "prod.activate")
        prod[k] = {"gateway": gw, "release_id": rid}
        print(f"  {k}: release {rid} active for {gw}", flush=True)
    res["production"] = prod
    # 2. repeated operation cycles
    print(f"{a.reps} operation cycles", flush=True)
    for i in range(a.reps):
        gw = f"p5bench/{run_id}/{i}"
        gk, exp = gateway_key(gw), env.expires(TTL)
        mh1, mh2 = arts[i % len(arts)][2], arts[(i + 1) % len(arts)][2]
        r = tx(R.propose(ch.approvers[0], gk, 1, mh1, exp), "propose")
        rid = next(x["id"] for n, x in r["events"] if n == "ReleaseProposed")
        tx(R.approve(ch.approvers[1], rid), "approve")
        tx(R.activate(ch.approvers[0], rid), "activate")
        dg = R.digest(gk, 2, mh2, exp)
        r = tx(R.register_signed(ch.relayer, gk, 2, mh2, exp, R.signatures(ch.approvers[:2], dg)), "registerSigned")
        rid2 = next(x["id"] for n, x in r["events"] if n == "ReleaseProposed")
        tx(R.revoke(ch.approvers[2], rid2), "revoke")
        if (i + 1) % 5 == 0:
            print(f"  cycle {i + 1}/{a.reps}", flush=True)
    ops = {}
    for lab in ("propose", "approve", "activate", "registerSigned", "revoke", "prod.propose", "prod.approve",
                "prod.activate"):
        xs = [t for t in txs if t["label"] == lab]
        if xs:
            ops[lab] = {"gas": dist([t["gas"] for t in xs]), "latency_ms": dist([t["latency_ms"] for t in xs])}
    res["ops"] = ops
    # 3. loader with the real models + bare reads
    print("loader verification with the real artefacts", flush=True)
    work = HERE / "runs" / a.tag / f"_bench_p5_{a.backend}"
    shutil.rmtree(work, ignore_errors=True)
    loader = {}
    stale = 0
    for k, d, mh in arts:
        dst = work / k.replace("/", "_")
        shutil.copytree(d, dst)
        rd = EvmReader(ch, R.address)
        L = GatewayLoader(prod[k]["gateway"], rd, Policy(reverify_interval_s=0))
        loads = [L.load(dst) for _ in range(a.loads)]
        assert all(e["ok"] for e in loads), [e["code"] for e in loads if not e["ok"]][:3]
        revs = [L.reverify("bench") for _ in range(a.loads)]
        assert all(e["ok"] for e in revs), [e["code"] for e in revs if not e["ok"]][:3]
        loader[k] = {"load_ms": {x: dist([e["timings_ms"][x] for e in loads]) for x in loads[0]["timings_ms"]},
                     "reverify_ms": {x: dist([e["timings_ms"][x] for e in revs]) for x in revs[0]["timings_ms"]},
                     "reads": rd.reads, "stale_reads_retried": rd.stale_reads,
                     "weights_bytes": (dst / "weights.safetensors").stat().st_size}
        stale += rd.stale_reads
        print(f"  {k}: load median {loader[k]['load_ms']['total']['median']:.1f} ms "
              f"(registry {loader[k]['load_ms']['registry_rpc']['median']:.1f}), reverify median "
              f"{loader[k]['reverify_ms']['total']['median']:.1f} ms, stale reads {rd.stale_reads}", flush=True)
    shutil.rmtree(work, ignore_errors=True)
    res["loader"] = loader
    rd = EvmReader(ch, R.address)
    lat = []
    k0, _, mh0 = arts[0]
    for _ in range(max(a.loads, 20)):
        t0 = time.perf_counter()
        r = rd.verify(gateway_key(prod[k0]["gateway"]), mh0, int(time.time()))
        lat.append((time.perf_counter() - t0) * 1e3)
        assert r["code"] == 0
    res["verify_read_ms"] = dist(lat)
    res["verify_read_stale_retried"] = rd.stale_reads
    print(f"  bare verify read median {res['verify_read_ms']['median']:.1f} ms (n={len(lat)})", flush=True)
    # 4. burst
    if a.burst:
        print(f"burst of {a.burst} propose txs", flush=True)
        exp = env.expires(TTL)
        pre = []
        for i in range(a.burst):
            acct = ch.approvers[i % len(ch.approvers)]
            gk = gateway_key(f"p5burst/{run_id}/{i}")
            raw, t = R.build_raw(acct, "propose", [gk, 1, arts[i % len(arts)][2], exp])
            ch.nonce[acct.address] += 1
            pre.append((acct, raw, t))
        t0 = time.perf_counter()
        pend = [ch.send_raw(raw, acct, "propose", t, consume_nonce=False) for acct, raw, t in pre]
        t_sent = time.perf_counter()
        recs = [ch.wait(p) for p in pend]
        t1 = time.perf_counter()
        ok = sum(r["ok"] for r in recs)
        res["burst_result"] = {"txs": a.burst, "ok": ok, "submit_s": round(t_sent - t0, 3), "wall_s": round(t1 - t0, 3),
                               "tx_per_s": round(ok / (t1 - t0), 3), "blocks": len({r["block"] for r in recs}),
                               "latency_ms": dist([r["latency_s"] * 1e3 for r in recs]),
                               "gas": dist([r["gas"] for r in recs])}
        txs += [{**rec_row(r), "label": "burst.propose"} for r in recs]
        print(f"  {res['burst_result']}", flush=True)
    res["txs"] = txs
    res["n_txs"] = len(txs) + 1
    res["duration_s"] = round(time.time() - t_start, 1)
    out = HERE / "runs" / a.tag / f"bench_p5_{a.backend}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=1, default=str))
    for lab, v in ops.items():
        print(f"{lab:16s} gas median {v['gas']['median']:>9.0f}  latency median {v['latency_ms']['median']:8.1f} ms "
              f"p95 {v['latency_ms']['p95']:8.1f} (n={v['gas']['n']})")
    print(f"{res['n_txs']} transactions; -> {out}")


if __name__ == "__main__":
    main()
