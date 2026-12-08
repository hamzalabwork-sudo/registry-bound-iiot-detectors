"""POST HOC (v8, TRIAGE A4 / A4b): register the v8 detector releases on the frozen ModelRegistryV6 on PureChain
(0x9bEf1cd6a1a89aeA86782B34681D04e0C30e0439; deployed in v6, unchanged) with k-of-n approver signatures (2 of 3, the
v6 test keys in chain/.secrets/v6_keys.json - read by chain_v6.ChainV6(v6keys=True); never printed, logged or
copied), then an END-TO-END SERVE CHECK of each: a v8 gateway on the desktop (gateway_v8.SupervisorV8 launched by the
v8 harness kit; ledger reader lightclient_v8.ProofReaderV8 in clique mode against PureChain through the anchor
runs/v6/anchor_purechain_v6.json; heartbeat transactions every 5 s for freshness) loads the release after the reader
verifies it (seals, proofs, signatures) and serves 200 REAL test rows (runs/v8/detector/e2e_rows_*.npz: X-IIoTID from
the v8 split-clean test stream, CIC from the registered test split); the served decisions are compared with the
decisions of the same verified bundle computed offline.

EVERYTHING HERE IS POST HOC and labelled so; these rows are NOT registered cells (no oracle in EXPECTED_V8.json).
Run ONLY when the main agent says so (after the v8 code freeze):
  python harness_v8b.py [--releases xiiotid_netonly_v8,cic2025_nonempty]
Outputs: runs/v8/detector/harness_v8b_posthoc.json and runs/v8/detector/purechain_v8_releases.json.
DRY mode (no PureChain contact at all; harness check only): the same bundles, gateway kits, offline reference and
serve check, but the registry is a LOCAL anvil stand-in (ModelRegistryV6 deployed on anvil, throw-away anvil approver
keys, reader in dev mode with 0 confirmations):
  ANVIL=<anvil.exe> python harness_v8b.py --dry          -> runs/v8/detector/harness_v8b_dry.json
"""
import argparse
import json
import os
import sys
import tempfile
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import numpy as np  # noqa: E402

DET = HERE / "runs" / "v8" / "detector"
RELEASES = {"xiiotid_netonly_v8": ("export_xiiotid_netonly_v8_stream", "relations_xiiotid_netonly_v8.json", "xiiotid",
                                   "e2e_rows_xiiotid_netonly_v8.npz"),
            "cic2025_nonempty": ("export_cic2025_nonempty_v8", "../../v7/detector/relations_cic2025.json", "cic2025",
                                 "e2e_rows_cic2025_nonempty.npz")}
PC_URL = "https://purechainnode.com"


POLICY = {"on_failure": "fail_closed", "registry_interval_s": 5.0, "max_block_age_s": 60, "local_interval_s": 1.0}


def make_bundle(kit, tmp, name, policy=POLICY):
    exp, rel, kind, rows_f = RELEASES[name]
    schema = json.loads((DET / exp / "feature_schema.json").read_text())
    fnames = [r_["name"] for r_ in schema["raw_features"]]
    ex = kit.PV.extractor_xiiotid(fnames) if kind == "xiiotid" else kit.PV.extractor_cic2025(fnames)
    b, mh = kit.PV.make_bundle_v6(DET / exp, tmp / name / "bundle", [kit.runtime_id], (DET / rel).resolve(), policy,
                                  note=f"v8 POST HOC {name}", extractor=ex)
    return b, mh, ex, rows_f


def serve_check(H, kit, gid, name, b, ex, reader, rows_f, port, m):
    """Launch the v8 gateway, wait for a verified load, serve the 200 real rows over the plant channel, compare with
    the same verified bundle computed offline. -> (e2e dict, result row)."""
    import channel_v6 as C
    import formats_v6 as F
    sink = C.SinkReceiver(0, {gid: kit.pub}, host="127.0.0.1")
    try:
        kit.configure({"bundle": str(b), "extractor": ex, "sinks": [["127.0.0.1", sink.port]],
                       "plant_address": ["127.0.0.1", port], "persist_min_s": 10.0, "gossip_port": None,
                       "reader": reader})
        t0 = time.time()
        kit.launch()
        ok = H.wait_for(lambda: [e for e in sink.since(t0, gid, "load") if e.get("ok")], 300, step=1.0)
        load_codes = [(e.get("code"), e.get("detail", "")[:80]) for e in sink.since(t0, gid, "load")][:6]
        z = np.load(DET / rows_f, allow_pickle=False)
        X, truth = z["X"], z["truth"]
        v, det = F.verify_bundle_v6(b, kit.runtime_id, m["model_code"])
        ref = det.decide(X)[0]
        served, st = None, None
        if ok:
            pc = C.PlantClient(("127.0.0.1", port), kit.plant_key, timeout=60)
            h, a = pc.infer(X, F.extractor_sha256(ex))
            served = np.asarray(a[0]) if h.get("st") == "ok" else None
            st = pc.call("status")[0]["status"]
            pc.close()
        else:
            h = {"st": "not_loaded"}
        match = served is not None and bool(np.array_equal(served, ref))
        e2e = {"load_codes": load_codes, "load_seconds": round(time.time() - t0, 1), "runtime_id": kit.runtime_id,
               "infer_status": h.get("st"), "rows": int(len(X)), "decisions_equal_reference": match,
               "reference_tpr_on_sample": float(np.mean(ref[truth == 1])),
               "reference_fpr_on_sample": float(np.mean(ref[truth == 0])),
               "tpr_on_sample": float(np.mean(served[truth == 1])) if served is not None else None,
               "fpr_on_sample": float(np.mean(served[truth == 0])) if served is not None else None,
               "reader_events": (st or {}).get("reader", {}).get("events") if st else None,
               "state": (st or {}).get("state") if st else None,
               "stderr_tail": None if ok else kit.stderr_tail()[-600:]}
        row = {"cell": f"PC8D_e2e_serve_{name}", "observed": "served_equal_reference" if match else
               f"other:{h.get('st')}", "load_codes": load_codes, "rows": int(len(X)),
               "tpr_sample": e2e["tpr_on_sample"], "fpr_sample": e2e["fpr_on_sample"], "post_hoc": True}
        return e2e, row
    finally:
        kit.stop()
        sink.close()


def dry(H, rows, tmp, names):
    """Harness check without PureChain: local anvil registry stand-in, throw-away anvil approver keys."""
    from chain_v6 import AnvilNode, ChainV6, RegistryV6
    from manifest import gateway_key
    node = AnvilNode()
    port = 48191
    out = {"dry": True, "note": "LOCAL anvil stand-in; no PureChain contact; harness check only", "releases": {}}
    try:
        ch = ChainV6("anvil", url=node.url)
        R = RegistryV6(ch)
        R.deploy(ch.approvers[:3], 2)
        anchor = tmp / "anchor_anvil.json"
        anchor.write_text(json.dumps(H.anchor_for_anvil(ch, R, ch.approvers[:3])))
        for name in names:
            gid = f"p4v8dry-{name}-{int(time.time())}"
            kit = H.GatewayKit(tmp / name, gid)
            b, mh, ex, rows_f = make_bundle(kit, tmp, name, dict(POLICY, max_block_age_s=3600))
            gw = gateway_key(gid)
            rec = R.register_own(ch.relayer, ch.approvers[:2], gw, 1, mh, int(time.time()) + 86400)
            rows.append({"cell": f"PC8D_dry_register_{name}", "observed": "registered" if rec.get("ok") else "reverted"})
            m = json.loads((b / "manifest.json").read_text())
            reader = {"kind": "proof", "anchor": str(anchor), "url": node.url, "mode": "dev", "confirmations": 0,
                      "future_tolerance_s": 3600}
            e2e, row = serve_check(H, kit, gid, name, b, ex, reader, rows_f, port, m)
            port += 1
            row["cell"] = row["cell"].replace("PC8D_", "PC8D_dry_")
            rows.append(row)
            out["releases"][name] = {"manifest_sha256": mh.hex(), "alarm_rule": m.get("alarm_rule"), "e2e": e2e}
    finally:
        node.stop()
    return out


def common():
    try:
        import harness_v8_common as H      # main agent's v8 kit (provision / launch -> gateway_v8.SupervisorV8)
    except ImportError as ex:
        raise SystemExit(f"harness_v8_common not available ({ex}); the v8 gateway kit is needed") from None
    import gateway_v8  # noqa: F401  (must exist: the serve check runs the v8 supervisor)
    import lightclient_v8  # noqa: F401
    return H


def register_and_serve(H, rows, tmp, names):
    from chain_v6 import ChainV6, K, RegistryV6, own_track, payload_release
    from harness_v6b import PureChainHB
    from manifest import gateway_key
    dep = json.loads((HERE / "runs" / "v6" / "purechain_v6.json").read_text())
    ch = ChainV6("purechain", v6keys=True)
    R = RegistryV6(ch, dep["address"])
    hb = PureChainHB(5.0)
    record = {"post_hoc": True, "note": "POST HOC (v8, TRIAGE A4 / A4b) releases; not registered cells",
              "registry": dep["address"], "chain_id": ch.chain_id, "approver_set_epoch": int(R.view("epoch")),
              "anchor": "runs/v6/anchor_purechain_v6.json", "releases": {}}
    port = 48091
    try:
        for name in names:
            gid = f"p4v8-{name}-{int(time.time())}"
            kit = H.GatewayKit(tmp / name, gid)
            b, mh, ex, rows_f = make_bundle(kit, tmp, name)
            gw = gateway_key(gid)
            exp_at = int(time.time()) + 30 * 86400
            ph = payload_release(own_track(gw), 1, mh, exp_at)
            signers = ch.approvers[:2]
            dl, nc, sg = R.auth(signers, K["Release"], ph)
            digest = R.digest(K["Release"], ph, None, dl, nc)
            rec = R.register_own(ch.relayer, signers, gw, 1, mh, exp_at, deadline=dl, nonce=nc, sigs=sg)
            m = json.loads((b / "manifest.json").read_text())
            entry = {"gateway_id": gid, "gateway_id_key_hash": gw.hex(), "track": own_track(gw).hex(), "version": 1,
                     "manifest_sha256": mh.hex(), "expires_at": exp_at,
                     "export_manifest_sha256": json.loads((DET / "exports_v8.json").read_text())[name]["manifest_sha256"],
                     "alarm_rule": m.get("alarm_rule"), "runtime_id": kit.runtime_id,
                     "signed_digest": "0x" + bytes(digest).hex(), "deadline": dl, "nonce": nc,
                     "signers": sorted(a.address for a in signers), "signatures": ["0x" + bytes(s).hex() for s in sg],
                     "tx": {k: (v if isinstance(v, (int, float, str, bool)) or v is None else str(v))
                            for k, v in rec.items() if k not in ("events", "receipt", "raw", "raw_tx")}}
            record["releases"][name] = entry
            rows.append({"cell": f"PC8D_register_{name}", "observed": "registered" if rec.get("ok") else "reverted",
                         "block": rec.get("block"), "manifest": mh.hex(), "post_hoc": True})
            reader = {"kind": "proof", "anchor": str(HERE / "runs" / "v6" / "anchor_purechain_v6.json"),
                      "url": PC_URL, "mode": "clique", "confirmations": 2, "timeout": 30, "max_anchor_age_s": 30 * 86400}
            entry["e2e"], row = serve_check(H, kit, gid, name, b, ex, reader, rows_f, port, m)
            port += 1
            rows.append(row)
    finally:
        hb.stop.set()
        record["heartbeats"] = {"sent": hb.sent, "errors": hb.errors}
        (DET / "purechain_v8_releases.json").write_text(json.dumps(record, indent=1, default=str))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--releases", default=",".join(RELEASES))
    ap.add_argument("--dry", action="store_true", help="local anvil stand-in; no PureChain contact")
    a = ap.parse_args()
    names = [n for n in a.releases.split(",") if n]
    H = common()
    rows, t0 = [], time.time()
    with tempfile.TemporaryDirectory() as td:
        dry_rec = None
        try:
            if a.dry:
                dry_rec = dry(H, rows, Path(td), names)
            else:
                register_and_serve(H, rows, Path(td), names)
        except Exception as ex:  # noqa: BLE001
            rows.append({"cell": "PC8D_part", "observed": "error", "error": f"{ex} {traceback.format_exc()[-900:]}"})
    out = {"post_hoc": True, "started": time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(t0)),
           "duration_s": round(time.time() - t0, 1), "host": H.host_info() if hasattr(H, "host_info") else None,
           "code": H.code_hashes() if hasattr(H, "code_hashes") else None, "rows": rows}
    if a.dry:
        out["dry"] = dry_rec
    (DET / ("harness_v8b_dry.json" if a.dry else "harness_v8b_posthoc.json")).write_text(json.dumps(out, indent=1, default=str))
    for r in rows:
        print(r.get("cell"), r.get("observed"), {k: r[k] for k in ("tpr_sample", "fpr_sample") if k in r}, flush=True)


if __name__ == "__main__":
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    main()
