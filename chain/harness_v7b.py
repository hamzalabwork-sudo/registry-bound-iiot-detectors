"""v7 harness, desktop + PureChain: register the two POST HOC stream-calibrated releases on the frozen ModelRegistryV6
(0x9bEf1cd6..., deployed in v6; no contract change in v7) with k-of-n approver signatures (2 of 3, the v6 test keys in
chain/.secrets/v6_keys.json - never printed), then a short END-TO-END SERVE CHECK of each: a v7 gateway on the desktop
(Windows; ledger reader in clique mode against PureChain through the anchor runs/v6/anchor_purechain_v6.json, heartbeat
transactions every 5 s for freshness) loads the release after the reader verifies it (seals, proofs, signatures) and
serves 200 REAL test rows (100 attack, 100 benign; runs/v7/detector/e2e_rows_*.npz); the served decisions are compared
with the decisions of the same verified bundle computed offline.
  python harness_v7b.py --part PC
Outputs: runs/v7/harness_v7_PC.json and runs/v7/purechain_v7_releases.json (addresses, tx, block, signed digest,
signatures, signer addresses, manifest hashes, gateway ids, runtime ids).
"""
import argparse
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import numpy as np  # noqa: E402

import harness_v7_common as H  # noqa: E402

DET = HERE / "runs" / "v7" / "detector"
RELEASES = {"xiiotid_netonly": ("export_xiiotid_netonly_stream", "relations_xiiotid_netonly.json", "xiiotid"),
            "cic2025": ("export_cic2025_stream", "relations_cic2025.json", "cic2025")}
PC_URL = "https://purechainnode.com"


def part_pc(rows, tmp):
    import channel_v6 as C
    import formats_v6 as F
    from chain_v6 import ChainV6, K, RegistryV6, own_track, payload_release
    from harness_v6b import PureChainHB
    from manifest import gateway_key
    dep = json.loads((HERE / "runs" / "v6" / "purechain_v6.json").read_text())
    ch = ChainV6("purechain", v6keys=True)
    R = RegistryV6(ch, dep["address"])
    hb = PureChainHB(5.0)
    record = {"registry": dep["address"], "chain_id": ch.chain_id, "approver_set_epoch": int(R.view("epoch")),
              "anchor": "runs/v6/anchor_purechain_v6.json", "releases": {}}
    port = 47991
    try:
        for name, (exp, rel, kind) in RELEASES.items():
            gid = f"p4v7-{name}-{int(time.time())}"
            kit = H.GatewayKit(tmp / name, gid)
            schema = json.loads((DET / exp / "feature_schema.json").read_text())
            names = [r_["name"] for r_ in schema["raw_features"]]
            ex = kit.PV.extractor_xiiotid(names) if kind == "xiiotid" else kit.PV.extractor_cic2025(names)
            b, mh = kit.PV.make_bundle_v6(DET / exp, tmp / name / "bundle", [kit.runtime_id], DET / rel,
                                          {"on_failure": "fail_closed", "registry_interval_s": 5.0,
                                           "max_block_age_s": 60, "local_interval_s": 1.0},
                                          note=f"v7 POST HOC stream-calibrated {name}", extractor=ex)
            gw = gateway_key(gid)
            exp_at = int(time.time()) + 30 * 86400
            ph = payload_release(own_track(gw), 1, mh, exp_at)
            signers = ch.approvers[:2]
            dl, nc, sg = R.auth(signers, K["Release"], ph)
            digest = R.digest(K["Release"], ph, None, dl, nc)
            rec = R.register_own(ch.relayer, signers, gw, 1, mh, exp_at, deadline=dl, nonce=nc, sigs=sg)
            m = json.loads((b / "manifest.json").read_text())
            entry = {"gateway_id": gid, "gateway_key": gw.hex(), "track": own_track(gw).hex(), "version": 1,
                     "manifest_sha256": mh.hex(), "expires_at": exp_at, "tau_float32_hex": m["alarm_rule"].get("tau_hex")
                     if isinstance(m.get("alarm_rule"), dict) else None,
                     "alarm_rule": m.get("alarm_rule"), "runtime_id": kit.runtime_id,
                     "signed_digest": "0x" + bytes(digest).hex(), "deadline": dl, "nonce": nc,
                     "signers": sorted(a.address for a in signers), "signatures": ["0x" + bytes(s).hex() for s in sg],
                     "tx": {k: (v if isinstance(v, (int, float, str, bool)) or v is None else str(v))
                            for k, v in rec.items() if k not in ("events", "receipt")}}
            record["releases"][name] = entry
            rows.add(f"PC7_register_{name}", "registered" if rec.get("ok") else "reverted",
                     block=rec.get("block"), manifest=mh.hex())
            # end-to-end serve check
            sink = C.SinkReceiver(0, {gid: kit.pub}, host="127.0.0.1")
            kit.configure({"bundle": str(b), "extractor": ex, "sinks": [["127.0.0.1", sink.port]],
                           "plant_address": ["127.0.0.1", port], "persist_min_s": 10.0, "gossip_port": None,
                           "reader": {"kind": "proof", "anchor": str(HERE / "runs" / "v6" / "anchor_purechain_v6.json"),
                                      "url": PC_URL, "mode": "clique", "confirmations": 2, "timeout": 30,
                                      "max_anchor_age_s": 30 * 86400}})
            port += 1
            t0 = time.time()
            kit.launch()
            ok = H.wait_for(lambda: [e for e in sink.since(t0, gid, "load") if e.get("ok")], 300, step=1.0)
            load_codes = [(e.get("code"), e.get("detail", "")[:80]) for e in sink.since(t0, gid, "load")][:6]
            z = np.load(DET / f"e2e_rows_{name}.npz", allow_pickle=False)
            X, truth = z["X"], z["truth"]
            v, det = F.verify_bundle_v6(b, kit.runtime_id, m["model_code"])
            ref = det.decide(X)[0]
            served = None
            if ok:
                pc = C.PlantClient(("127.0.0.1", port - 1), kit.plant_key, timeout=60)
                h, a = pc.infer(X, F.extractor_sha256(ex))
                served = np.asarray(a[0]) if h.get("st") == "ok" else None
                st = pc.call("status")[0]["status"]
                pc.close()
            else:
                h, st = {"st": "not_loaded"}, None
            match = served is not None and bool(np.array_equal(served, ref))
            entry["e2e"] = {"load_codes": load_codes, "load_seconds": round(time.time() - t0, 1),
                            "infer_status": h.get("st"), "rows": int(len(X)), "decisions_equal_reference": match,
                            "tpr_on_sample": float(np.mean(served[truth == 1])) if served is not None else None,
                            "fpr_on_sample": float(np.mean(served[truth == 0])) if served is not None else None,
                            "reader": (st or {}).get("reader", {}).get("events") if st else None,
                            "state": (st or {}).get("state") if st else None}
            rows.add(f"PC7_e2e_serve_{name}", "served_equal_reference" if match else
                     f"other:{h.get('st')}", load_codes=load_codes, value=int(len(X)),
                     tpr_sample=entry["e2e"]["tpr_on_sample"], fpr_sample=entry["e2e"]["fpr_on_sample"])
            kit.stop()
            sink.close()
    finally:
        hb.stop.set()
        record["heartbeats"] = {"sent": hb.sent, "errors": hb.errors}
        outd = Path(__import__("os").environ["P4_BLIND"]) if H.BLIND else H.RUNS
        (outd / "purechain_v7_releases.json").write_text(json.dumps(record, indent=1, default=str))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True, choices=["PC"])
    ap.parse_args()
    import tempfile
    rows = H.Rows()
    t0, h0 = time.time(), H.host_info()
    with tempfile.TemporaryDirectory() as td:
        H.cell(rows, "PC7_part", lambda: part_pc(rows, Path(td)))
    H.write("harness_v7_PC", rows, {"part": "PC"}, t0, h0)


if __name__ == "__main__":
    main()
