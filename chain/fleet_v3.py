"""Fleet WRITE scaling (triage A8, F4): transactions, gas and time to roll out / revoke a model for N gateways,
per-gateway releases (one registerSigned / revokeSigned per gateway) versus a group track (assignment once, then ONE
release / ONE revocation for the whole fleet).

  python fleet_v3.py anvil [--ns 1 10 100 1000]        -> runs/v3/fleet_v3_anvil.json
  python fleet_v3.py purechain --registry 0x.. [--n 10] -> runs/v3/fleet_v3_purechain.json

Transactions are signed off chain and submitted back to back (pipelined); time = first submission -> last receipt.
"""
import argparse
import json
import secrets
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from chain_v3 import AnvilNode, ChainV3, RegistryV3  # noqa: E402
from frozen_v3 import code_hashes  # noqa: E402
from manifest import gateway_key  # noqa: E402

OUT = HERE / "runs" / "v3"
CHUNK = 250                                       # gateways per assignment action (block gas limit)


def pipeline(ch, R, acct, calls):
    """calls: list of (fn, args). Submit all, then wait for all receipts."""
    t0 = time.perf_counter()
    pend = []
    for fn, args in calls:
        raw, tx = R.build_raw(acct, fn, args)
        pend.append(ch.send_raw(raw, acct, fn, tx))
    recs = [ch.wait(p, timeout=600) for p in pend]
    return {"tx": len(recs), "ok": sum(r["ok"] for r in recs), "gas": sum(r["gas"] for r in recs),
            "seconds": round(time.perf_counter() - t0, 3), "blocks": len({r["block"] for r in recs})}


def scenario(ch, R, A, n, now, tag):
    gws = [gateway_key(f"fleet/{tag}/{n}/{i}") for i in range(n)]
    mh = secrets.token_bytes(32)
    out = {"n": n}
    # per-gateway rollout (signatures computed off chain: 2 per gateway)
    t0 = time.perf_counter()
    bundles = [R.bundle(A[:2], g, 1, mh, now() + 86400, True, deadline=now() + 3600) for g in gws]
    sign_s = time.perf_counter() - t0
    calls = [("registerSigned", [(b["track"], b["version"], b["mh"], b["expires_at"], b["activate"], b["deadline"],
                                  b["nonce"]), b["sigs"]]) for b in bundles]
    out["per_gateway_rollout"] = {**pipeline(ch, R, ch.relayer, calls), "signing_s": round(sign_s, 3),
                                  "signatures": 2 * n}
    rids = [R.view("activeRelease", g) for g in gws]
    rbs = [R.revoke_bundle(A[:2], rid, b"fleet", deadline=now() + 3600) for rid in rids]
    calls = [("revokeSigned", [b["rid"], b["reason"], b["deadline"], b["nonce"], b["sigs"]]) for b in rbs]
    out["per_gateway_revocation"] = pipeline(ch, R, ch.relayer, calls)
    # group track: assignment (k on-chain approvals per chunk), then one release and one revocation
    gws2 = [gateway_key(f"fleet/{tag}/{n}/g{i}") for i in range(n)]
    track = gateway_key(f"fleet/{tag}/{n}/track")
    t0 = time.perf_counter()
    tx = gas = 0
    for c in range(0, n, CHUNK):
        _, recs = R.assign_track_k(track, gws2[c:c + CHUNK], A[:2])
        tx += len(recs)
        gas += sum(r["gas"] for r in recs)
        assert all(r["ok"] for r in recs), [r["revert"] for r in recs]
    out["group_assignment_once"] = {"tx": tx, "gas": gas, "seconds": round(time.perf_counter() - t0, 3),
                                    "chunks": (n + CHUNK - 1) // CHUNK}
    b = R.bundle(A[:2], track, 1, mh, now() + 86400, True, deadline=now() + 3600)
    out["group_rollout"] = pipeline(ch, R, ch.relayer, [("registerSigned", [(b["track"], b["version"], b["mh"],
                                                                              b["expires_at"], b["activate"],
                                                                              b["deadline"], b["nonce"]), b["sigs"]])])
    rid = R.view("activeRelease", track)
    rb = R.revoke_bundle(A[:2], rid, b"fleet", deadline=now() + 3600)
    out["group_revocation"] = pipeline(ch, R, ch.relayer, [("revokeSigned", [rb["rid"], rb["reason"], rb["deadline"],
                                                                             rb["nonce"], rb["sigs"]])])
    ok = all(R.verify(g, mh, now())["code"] == 4 for g in gws2[:5])
    out["group_members_revoked_checked"] = ok
    print(json.dumps(out), flush=True)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("backend", choices=["anvil", "purechain"])
    ap.add_argument("--ns", nargs="*", type=int, default=[1, 10, 100, 1000])
    ap.add_argument("--n", type=int, default=10)
    ap.add_argument("--registry")
    a = ap.parse_args()
    t_start = time.time()
    if a.backend == "anvil":
        node = AnvilNode()
        try:
            ch = ChainV3("anvil", url=node.url)
            R = RegistryV3(ch)
            R.deploy(ch.approvers, 2, 600, 3600, 3600, 3600, 3)

            def now():
                return max(int(time.time()), ch.now())
            res = [scenario(ch, R, ch.approvers, n, now, "anvil") for n in a.ns]
            gl = ch.w3.eth.get_block("latest")["gasLimit"]
        finally:
            node.stop()
    else:
        ch = ChainV3("purechain")
        R = RegistryV3(ch, a.registry)

        def now():
            return int(time.time())
        res = [scenario(ch, R, ch.approvers, a.n, now, f"pc{int(time.time())}")]
        gl = ch.w3.eth.get_block("latest")["gasLimit"]
    doc = {"code": code_hashes(), "backend": a.backend, "block_gas_limit": gl, "chunk": CHUNK, "results": res,
           "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t_start)),
           "duration_s": round(time.time() - t_start, 1)}
    import os
    out = OUT / ("dev" if os.environ.get("P4_V3_DEV") else "") / f"fleet_v3_{a.backend}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=1))
    print("->", out)


if __name__ == "__main__":
    main()
