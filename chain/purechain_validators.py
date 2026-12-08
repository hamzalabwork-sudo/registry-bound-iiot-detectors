"""What the public PureChain RPC endpoint reveals about the validator set (read-only; no transactions).

  python purechain_validators.py [--blocks 400]   -> runs/v2/purechain_validators.json

Probes: web3_clientVersion, net_version, net_peerCount, admin_nodeInfo / admin_peers (usually disabled), the clique
API (clique_getSigners, clique_getSnapshot, clique_status), eth_syncing, the genesis block and the latest blocks
(miner field, difficulty, extraData length). For clique-style extraData (32 B vanity + signers + 65 B seal), the seal
signer of each sampled block is recovered from the header (go-ethereum clique sigHash rule) and compared with
clique_getSigners. Everything printed is public chain data.
"""
import argparse
import json
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
RPC = "https://purechainnode.com"
FULL_HEADER = True


def rpc(w3, method, params=()):
    try:
        r = w3.provider.make_request(method, list(params))
        if "error" in r:
            return {"error": r["error"]}
        return {"result": r.get("result")}
    except Exception as ex:  # noqa: BLE001
        return {"error": f"{type(ex).__name__}: {str(ex)[:120]}"}


def clique_signer(blk):
    """Recover the clique seal signer (sigHash = keccak(rlp(header with extraData minus the 65-byte seal)))."""
    import rlp
    from eth_keys import keys
    from eth_utils import keccak, to_bytes
    extra = to_bytes(hexstr=blk["extraData"])
    if len(extra) < 32 + 65:
        return None, "extraData shorter than vanity + seal"
    seal = extra[-65:]
    fields = [to_bytes(hexstr=blk["parentHash"]), to_bytes(hexstr=blk["sha3Uncles"]), to_bytes(hexstr=blk["miner"]),
              to_bytes(hexstr=blk["stateRoot"]), to_bytes(hexstr=blk["transactionsRoot"]),
              to_bytes(hexstr=blk["receiptsRoot"]), to_bytes(hexstr=blk["logsBloom"]), int(blk["difficulty"], 16),
              int(blk["number"], 16), int(blk["gasLimit"], 16), int(blk["gasUsed"], 16), int(blk["timestamp"], 16),
              extra[:-65], to_bytes(hexstr=blk["mixHash"]), to_bytes(hexstr=blk["nonce"])]
    if blk.get("baseFeePerGas") is not None:
        fields.append(int(blk["baseFeePerGas"], 16))
    if FULL_HEADER:     # Shanghai / Cancun fields (PureChain headers carry them)
        for k, kind in (("withdrawalsRoot", "b"), ("blobGasUsed", "i"), ("excessBlobGas", "i"),
                        ("parentBeaconBlockRoot", "b")):
            if blk.get(k) is not None:
                fields.append(to_bytes(hexstr=blk[k]) if kind == "b" else int(blk[k], 16))
    h = keccak(rlp.encode(fields))
    sig = keys.Signature(seal[:64] + bytes([seal[64] % 27 if seal[64] >= 27 else seal[64]]))
    return sig.recover_public_key_from_msg_hash(h).to_checksum_address(), None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--blocks", type=int, default=400)
    a = ap.parse_args()
    import truststore
    truststore.inject_into_ssl()
    from web3 import Web3
    w3 = Web3(Web3.HTTPProvider(RPC, request_kwargs={"timeout": 30}))
    out = {"rpc": RPC, "queried_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "probes": {}}
    for m, p in [("web3_clientVersion", []), ("net_version", []), ("eth_chainId", []), ("net_peerCount", []),
                 ("net_listening", []), ("eth_syncing", []), ("eth_mining", []), ("eth_coinbase", []),
                 ("admin_nodeInfo", []), ("admin_peers", []), ("clique_getSigners", []), ("clique_status", []),
                 ("clique_getSnapshot", ["latest"]), ("istanbul_getValidators", []), ("ibft_getValidatorsByBlockNumber",
                                                                                     ["latest"]),
                 ("txpool_status", []), ("eth_gasPrice", [])]:
        r = rpc(w3, m, p)
        if m == "clique_getSnapshot" and "result" in r and r["result"]:
            res = r["result"]
            r = {"result": {"number": res.get("number"), "signers": sorted(res.get("signers", {})),
                            "recents": res.get("recents"), "votes": res.get("votes"), "tally": res.get("tally")}}
        out["probes"][m] = r
    g = rpc(w3, "eth_getBlockByNumber", ["0x0", False]).get("result") or {}
    out["genesis"] = {k: g.get(k) for k in ("hash", "timestamp", "extraData", "miner", "difficulty", "gasLimit")}
    ex = bytes.fromhex(g.get("extraData", "0x")[2:]) if g else b""
    if len(ex) >= 97 and (len(ex) - 97) % 20 == 0:
        out["genesis"]["clique_initial_signers"] = ["0x" + ex[32 + 20 * i: 52 + 20 * i].hex()
                                                    for i in range((len(ex) - 97) // 20)]
    latest = int(rpc(w3, "eth_blockNumber")["result"], 16)
    out["latest_block"] = latest
    sealers, miners, diffs, ext_len, errs, ts = Counter(), Counter(), Counter(), Counter(), Counter(), []
    for n in range(max(1, latest - a.blocks + 1), latest + 1):
        b = rpc(w3, "eth_getBlockByNumber", [hex(n), False]).get("result")
        if not b:
            errs["missing block"] += 1
            continue
        miners[b["miner"]] += 1
        diffs[int(b["difficulty"], 16)] += 1
        ext_len[len(b["extraData"]) // 2 - 1] += 1
        ts.append(int(b["timestamp"], 16))
        try:
            s, e = clique_signer(b)
            if s:
                sealers[s] += 1
            else:
                errs[e] += 1
        except Exception as ex2:  # noqa: BLE001
            errs[f"{type(ex2).__name__}"] += 1
    gaps = sorted(b - a_ for a_, b in zip(ts, ts[1:]))
    out["sample"] = {"blocks": [max(1, latest - a.blocks + 1), latest], "miner_field": dict(miners),
                     "difficulty": dict(diffs), "extraData_bytes": dict(ext_len),
                     "recovered_seal_signers": dict(sealers), "recover_errors": dict(errs),
                     "block_interval_s": {"median": gaps[len(gaps) // 2] if gaps else None,
                                          "max": gaps[-1] if gaps else None},
                     "first_ts": ts[0] if ts else None, "last_ts": ts[-1] if ts else None}
    sig = out["probes"].get("clique_getSigners", {}).get("result")
    out["consistent_with_clique_signers"] = (sorted(map(str.lower, sealers)) <= sorted(map(str.lower, sig))
                                             if sig and sealers else None)
    p = HERE / "runs" / "v2" / "purechain_validators.json"
    p.write_text(json.dumps(out, indent=1))
    print(json.dumps({k: out[k] for k in ("probes", "sample", "consistent_with_clique_signers")}, indent=1)[:4000])


if __name__ == "__main__":
    main()
