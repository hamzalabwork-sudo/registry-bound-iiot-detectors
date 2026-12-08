"""Functional smoke test of the v7 gateway (copy of the v6 smoke + plant load without inbox refused, A8) (development, pre-freeze; no attack): GatewayKit provisioning (runtime id),
launch through launch_v6.py, registry = ModelRegistryV6 on anvil (dev reader, own mode), plant-channel infer, alarm and
load events at the sink, a pushed k-signed revocation -> unavailable.
  ANVIL=<anvil> python -m pytest tests/test_gateway_v6.py -q -s"""
import json
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import channel_v6 as C  # noqa: E402
import formats_v6 as F  # noqa: E402
import harness_v7_common as H  # noqa: E402
from chain_v6 import AnvilNode, ChainV6, RegistryV6  # noqa: E402
from manifest import gateway_key  # noqa: E402


def test_gateway_v7_boot_infer_revoke(tmp_path):
    t0 = time.time()
    kit = H.GatewayKit(tmp_path / "g", "gw7-smoke")
    print(f"lock {len(kit.lock['modules'])} modules / {len(kit.lock['native'])} native; runtime id "
          f"{kit.runtime_id[:12]}; {time.time() - t0:.1f} s")
    b, mh = kit.bundle(tmp_path / "g" / "bundle", policy={"on_failure": "bounded", "registry_interval_s": 1.0,
                                                          "local_interval_s": 0.5})
    node = AnvilNode()
    try:
        ch = ChainV6("anvil", url=node.url)
        R = RegistryV6(ch)
        R.deploy(ch.approvers, 2)
        assert R.register_own(ch.relayer, ch.approvers[:2], gateway_key(kit.gw), 1, mh, int(time.time()) + 86400)["ok"]
        (tmp_path / "anchor.json").write_text(json.dumps(H.anchor_for_anvil(ch, R, ch.approvers)))
        sink = C.SinkReceiver(0, {kit.gw: kit.pub}, host="127.0.0.1")
        names = [r["name"] for r in json.loads((b / "feature_schema.json").read_text())["raw_features"]]
        ex = kit.PV.extractor_xiiotid(names)
        kit.configure({"bundle": str(b), "extractor": ex, "sinks": [["127.0.0.1", sink.port]],
                       "plant_address": ["127.0.0.1", 47971], "persist_min_s": 2.0,
                       "reader": {"kind": "proof", "anchor": str(tmp_path / "anchor.json"), "url": node.url,
                                  "mode": "dev", "confirmations": 0, "future_tolerance_s": 3600}})
        kit.launch()
        ok = H.wait_for(lambda: sink.since(0, kit.gw, "load"), 180)
        assert ok, kit.stderr_tail()
        evs = sink.since(0, kit.gw)
        print([(e["kind"], e["code"]) for e in evs][:12])
        boot = next(e for e in evs if e["code"] == "BOOT")["boot"]
        print("boot", {k: boot.get(k) for k in ("boot_ms", "lock_modules", "hardening", "launch")})
        pc = C.PlantClient(("127.0.0.1", 47971), kit.plant_key)
        es = F.extractor_sha256(ex)
        X = np.abs(np.random.default_rng(0).normal(0, 3, (64, len(names))))
        # cold start: fresh only after a block newer than the provisioning-time floor -> mine one
        ch.plain_tx(ch.relayer)
        time.sleep(3)
        h, a = pc.infer(X, es)
        print("infer", h, int(a[0].sum()))
        assert h["st"] == "ok"
        st = pc.call("status")[0]["status"]
        print("status", st["state"], st["runtime_id"][:12], st["reader"]["cold"], st["threads"])
        r = pc.call("load", bundle=str(b))[0]
        print("plant load (no inbox provisioned)", r)
        assert r.get("st") == "error" and "no inbox" in r.get("detail", "")
        b2 = R.revoke_bundle(ch.approvers[:2], mh)
        msg = {"type": "revocation", "mh": mh.hex(), "reason": b2["reason"].hex(), "epoch": 0,
               "deadline": b2["deadline"], "nonce": b2["nonce"], "sigs": [s.hex() for s in b2["sigs"]]}
        print("push", pc.call("push", msg=msg)[0])
        assert H.wait_for(lambda: pc.infer(X[:1], es)[0]["st"] == "unavailable", 10)
        print("events", [(e["kind"], e["code"]) for e in sink.since(0, kit.gw) if e["kind"] != "hb"])
    finally:
        kit.stop()
        node.stop()
