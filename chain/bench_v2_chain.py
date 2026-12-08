"""ModelRegistryV2 on a live / local chain: deployment, the six v2 artefacts, repeated operations, end-to-end
revocation latency.

  python bench_v2_chain.py --backend purechain --reps 20 --revocations 10
  python bench_v2_chain.py --backend anvil     --reps 20 --revocations 10        (local reference, own process)
  python bench_v2_chain.py --backend besu ...                                     (only with Besu running)

1. deploy (n = 3, k = 2, suspectTtl 3600 s, rotationDelay 86400 s); deployment record in deployments/v2_<backend>_*.json
2. production: the six v2 manifests (runs/v2/artefacts_v2) registered for "<ds>/site-A/gw-01/<task>/v2" through the
   on-chain approval path (proposeRelease(activateNow) + approve -> executes and activates)
3. `reps` cycles on fresh gateways: proposeRelease, approve (k-th: creates + activates), registerSigned (2 EIP-712
   signatures, activate, nonce), flagSuspect, proposeRevoke, approve (k-th: revokes), heartbeat; 50 verify() reads
4. `revocations` end-to-end trials: a gateway (loader_v2, registry interval 1 s) runs a release; the two revocation
   transactions are submitted; latency from submitting the FIRST revocation tx (and from the k-th receipt) to the
   gateway refusing (R2 minor 2: measured from submission, not only from the receipt)
Latency = signed tx submitted -> receipt observed (receipt polling 100 ms on PureChain; legacy type-0 txs, gas price 0).
PureChain node lag: after each tx the client waits until the node it reads from has the receipt's block (not counted);
status always from receipts. Results: runs/v2/bench_v2_chain_<backend>.json
"""
import argparse
import hashlib
import json
import secrets
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from chain_v2 import AnvilNode, ChainV2, EvmReaderV2, RegistryV2  # noqa: E402
from loader_v2 import GatewayLoaderV2, ListSink, PolicyV2  # noqa: E402
from manifest import gateway_key  # noqa: E402

V2 = HERE / "runs" / "v2"
ART = V2 / "artefacts_v2"


def pct(xs):
    a = np.asarray([x for x in xs if x is not None], dtype=float)
    if not len(a):
        return None
    return {"n": int(len(a)), "median": round(float(np.median(a)), 1), "p95": round(float(np.percentile(a, 95)), 1),
            "max": round(float(a.max()), 1), "min": round(float(a.min()), 1)}


def row(r):
    return {"fn": r["fn"], "ok": r["ok"], "gas": r["gas"], "latency_ms": round(r["latency_s"] * 1e3, 1),
            "block": r["block"], "revert": r["revert"]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", default="anvil", choices=["anvil", "purechain", "besu"])
    ap.add_argument("--reps", type=int, default=20)
    ap.add_argument("--revocations", type=int, default=10)
    ap.add_argument("--reads", type=int, default=50)
    a = ap.parse_args()
    node = AnvilNode() if a.backend == "anvil" else None
    ch = ChainV2(a.backend, url=node.url if node else None)
    R = RegistryV2(ch)
    A = ch.approvers
    txs = []
    t_start = time.time()

    def rec(r, phase):
        txs.append({**row(r), "phase": phase})
        if ch.backend != "anvil":
            ch.sync(r["block"])
        return r

    d = rec(R.deploy(A, 2, 3600, 86400, record=True, label="v2 bench + six v2 artefacts"), "deploy")
    print("deployed", R.address, d["gas"], flush=True)
    exp = lambda: int(time.time()) + 30 * 86400  # noqa: E731
    prod = {}
    for ds in ("xiiotid", "edge8", "cic2025"):
        for task in ("binary", "multiclass"):
            mh = hashlib.sha256((ART / ds / task / "manifest.json").read_bytes()).digest()
            gw = f"{ds}/site-A/gw-01/{task}/v2"
            r1 = rec(R.propose_release(A[0], gateway_key(gw), 1, mh, exp(), True), "production")
            aid = R.ev(r1, "ActionProposed", "actionId")
            r2 = rec(R.approve(A[1], aid), "production")
            rid = R.ev(r2, "ReleaseCreated", "id")
            prod[f"{ds}/{task}"] = {"gateway": gw, "manifest_sha256": mh.hex(), "release_id": rid,
                                    "ok": r1["ok"] and r2["ok"]}
            print("registered", ds, task, rid, flush=True)
    ops = {k: [] for k in ("proposeRelease", "approve_execute_release", "registerSigned", "flagSuspect",
                           "proposeRevoke", "approve_execute_revoke", "heartbeat")}
    gas = {k: [] for k in ops}
    run = secrets.token_hex(3)
    for i in range(a.reps):
        gw = gateway_key(f"v2bench/{run}/{i}")
        mh1, mh2 = hashlib.sha256(f"{run}/{i}/1".encode()).digest(), hashlib.sha256(f"{run}/{i}/2".encode()).digest()
        steps = []
        r = rec(R.propose_release(A[0], gw, 1, mh1, exp(), True), "cycle"); steps.append(("proposeRelease", r))  # noqa: E702
        r = rec(R.approve(A[1], R.ev(r, "ActionProposed", "actionId")), "cycle"); steps.append(("approve_execute_release", r))  # noqa: E702,E501
        b = R.bundle(A[:2], gw, 2, mh2, exp())
        r = rec(R.relay(ch.relayer, b), "cycle"); steps.append(("registerSigned", r))  # noqa: E702
        rid2 = R.ev(r, "ReleaseCreated", "id")
        r = rec(R.flag_suspect(A[2], rid2), "cycle"); steps.append(("flagSuspect", r))  # noqa: E702
        r = rec(R.call_tx(A[0], "proposeRevoke", [rid2, b"bench".ljust(32, b"\0")]), "cycle"); steps.append(("proposeRevoke", r))  # noqa: E702,E501
        r = rec(R.approve(A[1], R.ev(r, "ActionProposed", "actionId")), "cycle"); steps.append(("approve_execute_revoke", r))  # noqa: E702,E501
        r = rec(R.heartbeat(ch.relayer), "cycle"); steps.append(("heartbeat", r))  # noqa: E702
        for k, r in steps:
            ops[k].append(r["latency_s"] * 1e3)
            gas[k].append(r["gas"])
        print("cycle", i, all(r["ok"] for _, r in steps), flush=True)
    reader = EvmReaderV2(R.address, chain=ch)
    reads = []
    g0 = prod["xiiotid/binary"]
    for _ in range(a.reads):
        t0 = time.perf_counter()
        v = reader.verify(gateway_key(g0["gateway"]), bytes.fromhex(g0["manifest_sha256"]), int(time.time()))
        reads.append((time.perf_counter() - t0) * 1e3)
    # end-to-end revocation latency with a running loader (registry interval 1 s)
    e2e = []
    bundle = ART / "xiiotid" / "binary"
    mhx = hashlib.sha256((bundle / "manifest.json").read_bytes()).digest()
    for i in range(a.revocations):
        gwn = f"v2bench/{run}/revoke/{i}"
        r1 = rec(R.propose_release(A[0], gateway_key(gwn), 1, mhx, exp(), True), "revocation")
        r2 = rec(R.approve(A[1], R.ev(r1, "ActionProposed", "actionId")), "revocation")
        rid = R.ev(r2, "ReleaseCreated", "id")
        rd = EvmReaderV2(R.address, url=ch.url if ch.url else node.url, poa=ch.backend == "purechain")
        if ch.backend == "purechain":
            import truststore
            truststore.inject_into_ssl()
        L = GatewayLoaderV2(gwn, rd, PolicyV2(local_interval_s=0.5, registry_interval_s=1.0), sink=ListSink())
        for _ in range(20):
            ev = L.load(bundle)
            if ev["ok"]:
                break
            time.sleep(0.5)
        if not ev["ok"]:
            e2e.append({"trial": i, "error": ev["code"]})
            continue
        L.start_monitor()
        time.sleep(np.random.uniform(0.2, 1.2))
        t_sub = time.perf_counter()
        r3 = rec(R.call_tx(A[0], "proposeRevoke", [rid, b"e2e".ljust(32, b"\0")]), "revocation")
        r4 = R.approve(A[1], R.ev(r3, "ActionProposed", "actionId"))
        t_rcpt = time.perf_counter()
        txs.append({**row(r4), "phase": "revocation"})
        ev = None
        t_end = time.perf_counter() + 60
        while time.perf_counter() < t_end:
            ev = next((e for e in L.events if e["t_perf"] >= t_sub and e["code"] == "REVOKED"), None)
            if ev:
                break
            time.sleep(0.01)
        L.stop_monitor()
        e2e.append({"trial": i, "from_first_submission_ms": round((ev["t_perf"] - t_sub) * 1e3, 1) if ev else None,
                    "from_kth_receipt_ms": round((ev["t_perf"] - t_rcpt) * 1e3, 1) if ev else None,
                    "stale_reads": rd.stale_reads})
        print("revocation", e2e[-1], flush=True)
    out = {"backend": a.backend, "chain_id": ch.chain_id, "registry": R.address, "started_unix": t_start,
           "duration_s": round(time.time() - t_start, 1), "n_txs": len(txs), "all_ok":
           all(t["ok"] for t in txs), "deploy_gas": d["gas"], "production": prod,
           "latency_ms": {k: pct(v) for k, v in ops.items()}, "gas": {k: sorted(set(v)) for k, v in gas.items()},
           "verify_read_ms": pct(reads), "revocation_e2e": e2e,
           "revocation_e2e_summary": {"from_first_submission_ms": pct([x.get("from_first_submission_ms") for x in e2e]),
                                      "from_kth_receipt_ms": pct([x.get("from_kth_receipt_ms") for x in e2e])},
           "txs": txs, "note": "legacy type-0 txs; gas price 0 on PureChain/Besu; receipt polling interval "
                               f"{ch.poll * 1000:.0f} ms"}
    (V2 / f"bench_v2_chain_{a.backend}.json").write_text(json.dumps(out, indent=1, default=str))
    print(json.dumps({k: out[k] for k in ("n_txs", "all_ok", "deploy_gas", "latency_ms", "verify_read_ms",
                                          "revocation_e2e_summary")}, indent=1))
    if node:
        node.stop()


if __name__ == "__main__":
    main()
