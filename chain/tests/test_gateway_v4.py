"""Functional smoke test of the v4 gateway (pytest of new code; NO attack scenario - those are pre-registered harness
cells): anvil + ModelRegistryV4, a data-only v4 bundle, an isolated installation with its runtime lock, provisioning,
boot (python -I -S -B), a fresh authenticated read with signature checks, load, inference with input-domain flags.

  ANVIL=<anvil.exe> python -m pytest tests/test_gateway_v4.py -q
"""
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from chain_v4 import AnvilNode, ChainV4, RegistryV4  # noqa: E402
from convert_v4 import make_bundle  # noqa: E402
from gateway_v4 import GatewayHandleV4, install_gateway, make_lock_body, provision  # noqa: E402
from manifest import gateway_key  # noqa: E402

WORK = HERE / "runs" / "v4" / "work" / "pytest"
SRC = HERE / "runs" / "v3" / "bundles" / "xiiotid" / "export__ss"


def test_boot_load_infer():
    node = AnvilNode()
    try:
        ch = ChainV4("anvil", url=node.url)
        R = RegistryV4(ch)
        R.deploy(ch.approvers, 2, 600, 3600, 86400, 3, 86400, 86400, 10)
        b, mh = make_bundle(SRC, WORK / "bundle", {"confirmations": 0, "max_block_age_s": 30}, "pytest")
        gid = "pytest/gw"
        assert R.register(ch.relayer, ch.approvers[:2], gateway_key(gid), 1, mh, int(time.time()) + 86400)["ok"]
        R.heartbeat(ch.outsider)
        inst = install_gateway(WORK / "gw" / "inst")
        lock = make_lock_body(inst, HERE / "runs" / "v4" / "runtime_v4.json", b)
        spec = {"kind": "proof", "address": R.address, "url": node.url, "chain_id": ch.chain_id, "mode": "dev",
                "confirmations": 0, "approvers": [a.address for a in ch.approvers], "k": 2}
        cp = provision(WORK / "gw" / "state", {"gateway_id": gid, "install_dir": str(inst),
                                               "state_dir": str(WORK / "gw" / "state"), "reader": spec,
                                               "env": {"KMP_BLOCKTIME": "0", "OMP_WAIT_POLICY": "PASSIVE"}}, lock)
        G = GatewayHandleV4(cp, inst)
        try:
            assert G.boot["boot"]["isolated"] is True
            ev = G.load(b)
            assert ev["ok"] and ev["code"] == "OK", ev
            x = np.zeros((4, 50))
            st = G.status()
            n = len(st["policy"]) and None
            import json
            feats = [r["name"] for r in json.loads((b / "feature_schema.json").read_text())["raw_features"]]
            dom = json.loads((b / "input_domain.json").read_text())["features"]
            j = next(i for i, f in enumerate(feats) if dom.get(f, {}).get("kind") == "numeric" and dom[f]["min"])
            x = np.array([[float(dom[f]["min"]) if dom.get(f, {}).get("min") is not None else 0.0 for f in feats]] * 4)
            x[1, j] = np.nan
            x[2, j] = 1e30
            d, (nonfin, outside) = G.infer(x, flags=True)
            assert d.shape == (4,) and nonfin.tolist() == [False, True, False, False]
            assert outside[2]
            del n
        finally:
            G.close()
    finally:
        node.stop()
