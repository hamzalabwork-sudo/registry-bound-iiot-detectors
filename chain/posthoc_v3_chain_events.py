"""POST HOC (written after the v3 runs; not pre-registered): reconstruct the heartbeat / spam / harness transactions on
PureChain from the registry's own events, because heartbeat_v3.py's receipt-logging thread stopped after a few receipts
(an unguarded eth_getBlock on a lagging node raised inside the thread; the sending loop kept running). Read-only.

  python posthoc_v3_chain_events.py   -> runs/v3/posthoc_chain_events_v3.json
"""
import json
import statistics as st
import time
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
V3 = HERE / "runs" / "v3"


def main():
    import truststore
    truststore.inject_into_ssl()
    from web3 import Web3
    from web3.middleware import ExtraDataToPOAMiddleware
    from chain import PURECHAIN_RPC
    w3 = Web3(Web3.HTTPProvider(PURECHAIN_RPC, request_kwargs={"timeout": 60}))
    w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
    dep = json.loads((V3 / "purechain_v3.json").read_text())
    art = json.loads((HERE / "ModelRegistryV3.json").read_text())
    c = w3.eth.contract(address=dep["address"], abi=art["abi"])
    head = w3.eth.block_number
    names = {"0x" + Web3.keccak(text=f"{e['name']}({','.join(i['type'] for i in e['inputs'])})").hex().lstrip("0x").rjust(64, "0"): e["name"]
             for e in art["abi"] if e["type"] == "event"}
    logs = []
    lo = dep["block"]
    while lo <= head:
        hi = min(head, lo + 2000)
        logs += w3.eth.get_logs({"address": dep["address"], "fromBlock": lo, "toBlock": hi})
        lo = hi + 1
    by_name = Counter()
    hb = defaultdict(list)
    blocks = set()
    for lg in logs:
        t0 = "0x" + bytes(lg["topics"][0]).hex()
        nm = names.get("0x" + t0[2:].rjust(64, "0"), t0)
        by_name[nm] += 1
        blocks.add(lg["blockNumber"])
        if nm == "Heartbeat":
            sender = "0x" + bytes(lg["topics"][1]).hex()[-40:]
            ts = int.from_bytes(bytes(lg["data"])[-32:], "big")
            hb[Web3.to_checksum_address(sender)].append((lg["blockNumber"], ts))
    out = {"posthoc": True, "registry": dep["address"], "from_block": dep["block"], "to_block": head,
           "events": dict(by_name), "blocks_with_registry_events": len(blocks), "heartbeat_senders": {}}
    for s, xs in hb.items():
        xs.sort()
        ts = [t for _, t in xs]
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        out["heartbeat_senders"][s] = {"heartbeats": len(xs), "first_ts": ts[0], "last_ts": ts[-1],
                                       "gap_median_s": st.median(gaps) if gaps else None,
                                       "gap_max_s": max(gaps) if gaps else None}
    # block production over the run window: all blocks (anyone's), timestamps
    first = dep["block"]
    tss = []
    for n in range(first, head + 1, max(1, (head - first) // 400 or 1)):
        tss.append(w3.eth.get_block(n)["timestamp"])
    out["blocks_total_in_window"] = head - first + 1
    out["sampled_block_interval_median_s"] = st.median([b - a for a, b in zip(tss, tss[1:])]) if len(tss) > 2 else None
    out["queried_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    (V3 / "posthoc_chain_events_v3.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
