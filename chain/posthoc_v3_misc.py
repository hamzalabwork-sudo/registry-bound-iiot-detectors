"""POST HOC checks after the v3 runs (not pre-registered; none changes a pre-registered outcome).

  python posthoc_v3_misc.py lockcheck   time of boot_v3's pre-import check of the runtime lock (5 repetitions)
  python posthoc_v3_misc.py chain       PureChain: who produced the blocks of the evaluation window; block times
                                        around the heartbeat-stop test (read-only)
  python posthoc_v3_misc.py grouprevoke PureChain: the group revocation that fleet_v3.py failed to send (it read the
                                        active release id from a lagging node); 1 transaction, timed
Output: runs/v3/posthoc_misc_v3.json (one key per command).
"""
import json
import statistics as st
import sys
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
V3 = HERE / "runs" / "v3"
OUT = V3 / "posthoc_misc_v3.json"


def save(key, val):
    d = json.loads(OUT.read_text()) if OUT.exists() else {"posthoc": True}
    d[key] = val
    OUT.write_text(json.dumps(d, indent=1))
    print(json.dumps({key: val}, indent=1)[:3000])


def lockcheck():
    sys.path.insert(0, str(HERE))
    import boot_v3
    files = json.loads((V3 / "runtime.json").read_text())["files"]
    inst = V3 / "work" / "install_ref"
    res = []
    for _ in range(5):
        n, nb, ms = boot_v3.check_lock(files, str(inst), "full")
        res.append(ms)
    save("lockcheck", {"files": n, "bytes": nb, "ms": res, "median_ms": st.median(res),
                       "note": "warm file cache; a cold cache (after reboot) is slower"})


def w3pc():
    import truststore
    truststore.inject_into_ssl()
    from web3 import Web3
    from web3.middleware import ExtraDataToPOAMiddleware
    from chain import PURECHAIN_RPC
    w3 = Web3(Web3.HTTPProvider(PURECHAIN_RPC, request_kwargs={"timeout": 60}))
    w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
    return w3


def chain():
    w3 = w3pc()
    dep = json.loads((V3 / "purechain_v3.json").read_text())
    pc = json.loads((V3 / "harness_PC.json").read_text())
    ours = {dep["address"].lower()}
    lo, hi = dep["block"], w3.eth.block_number
    to_counter, empty, ts = Counter(), 0, {}
    for n in range(lo, hi + 1):
        b = w3.eth.get_block(n, full_transactions=True)
        ts[n] = b["timestamp"]
        if not b["transactions"]:
            empty += 1
        for tx in b["transactions"]:
            to = (tx["to"] or "create").lower()
            to_counter["ours" if to in ours else to] += 1
    hb = json.loads((V3 / "posthoc_chain_events_v3.json").read_text())["heartbeat_senders"]
    out = {"blocks": [lo, hi], "n_blocks": hi - lo + 1, "empty_blocks": empty, "tx_by_destination": dict(to_counter),
           "heartbeat_senders": hb}
    # block timestamps around the heartbeat stop (service sender's longest gap)
    s = max(hb.values(), key=lambda v: v["gap_max_s"] or 0)
    srt = sorted(ts.items())
    gaps = sorted(((b[1] - a[1], a[0], b[0]) for a, b in zip(srt, srt[1:])), reverse=True)[:5]
    out["largest_block_gaps_s"] = [{"gap_s": g, "from_block": a, "to_block": b} for g, a, b in gaps]
    out["pc_run_started"] = pc["started"]
    save("chain", out)


def grouprevoke():
    sys.path.insert(0, str(HERE))
    from chain_v3 import ChainV3, RegistryV3
    from manifest import gateway_key
    fl = json.loads((V3 / "fleet_v3_purechain.json").read_text())
    # the fleet run used tag pc<int(time)>; find the track by scanning recent ReleaseCreated events is costly, so we
    # recompute candidate track ids for the run's start time window
    ch = ChainV3("purechain")
    dep = json.loads((V3 / "purechain_v3.json").read_text())
    R = RegistryV3(ch, dep["address"])
    t0 = int(time.mktime(time.strptime(fl["started"], "%Y-%m-%d %H:%M:%S")))
    track, rid = None, 0
    for t in range(t0 - 5, t0 + 60):
        cand = gateway_key(f"fleet/pc{t}/10/track")
        for _ in range(5):
            rid = R.view("activeRelease", cand)
            if rid:
                break
            time.sleep(0.2)
        if rid:
            track = cand
            break
    if not rid:
        return save("grouprevoke", {"error": "group track not found"})
    rb = R.revoke_bundle(ch.approvers[:2], rid, b"fleet posthoc", deadline=int(time.time()) + 3600)
    t1 = time.perf_counter()
    rec = R.relay_revoke(ch.relayer, rb)
    dt = time.perf_counter() - t1
    gws = [gateway_key(f"fleet/pc{t}/10/g{i}") for i in range(10)]
    ok = all(R.verify(g, bytes(R.view("releases", rid)[1]), int(time.time()))["code"] == 4 for g in gws[:10])
    save("grouprevoke", {"release_id": rid, "tx_ok": rec["ok"], "gas": rec["gas"], "seconds": round(dt, 3),
                         "members_revoked": ok, "revert": rec.get("revert")})


if __name__ == "__main__":
    {"lockcheck": lockcheck, "chain": chain, "grouprevoke": grouprevoke}[sys.argv[1]]()
