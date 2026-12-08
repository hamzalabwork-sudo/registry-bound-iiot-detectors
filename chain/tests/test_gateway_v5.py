"""Functional smoke test of the v5 gateway (development, pre-freeze; no attack scenario): provisioning (install, launch
lock, runtime document, v5 bundle), launch through launch_v5.py (verify-on-load hook), registry = ModelRegistryV5 on
anvil (dev reader), plant channel infer, signed events at a sink.
  ANVIL=<anvil> GW_PYTHON=<python> python -m pytest tests/test_gateway_v5.py -q -s
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import channel_v5 as C  # noqa: E402
import lightclient_v5 as LC  # noqa: E402
import provision_v5 as PV  # noqa: E402
from chain_v5 import AnvilNode, ChainV5, RegistryV5  # noqa: E402
from manifest import gateway_key  # noqa: E402

REF = HERE / "runs" / "v3" / "bundles" / "xiiotid" / "export__ss"
REL = HERE / "runs" / "v5" / "relations_xiiotid.json"


def test_gateway_boot_and_infer(tmp_path):
    py = os.environ.get("GW_PYTHON", sys.executable)
    inst = PV.install(tmp_path / "install")
    warm, _ = PV.make_bundle_v5(REF, tmp_path / "warm", ["0" * 64], REL, note="warm-up only")
    kd = tmp_path / "keys"
    pub = PV.new_keys(kd)
    key = (kd / "supervisor.key").read_bytes()
    t0 = time.time()
    lock, doc, raw = PV.make_lock(inst, PV.default_roots(py), key, tmp_path / "launch.lock", warm, python=py)
    print(f"lock: {len(lock['modules'])} modules, {len(lock['native'])} native, {len(lock['absent'])} absent, "
          f"{len(lock['startup'])} startup, {time.time() - t0:.1f} s")
    rsha = lock["runtime_doc_sha256"]
    b, mh = PV.make_bundle_v5(REF, tmp_path / "bundle", [rsha], REL, policy={"on_failure": "bounded",
                                                                             "registry_interval_s": 1.0,
                                                                             "local_interval_s": 0.5})
    node = AnvilNode()
    try:
        ch = ChainV5("anvil", url=node.url)
        R = RegistryV5(ch)
        R.deploy(ch.approvers, 2, 600, 5, 86400, 3, 86400, 86400, 10)
        gw = "gw-smoke"
        assert R.register(ch.relayer, ch.approvers[:2], gateway_key(gw), 1, mh, int(time.time()) + 86400)["ok"]
        from eth_utils import keccak
        body = {"schema": "p4-trust-anchor/5", "backend": "ledger", "chain_id": ch.chain_id, "registry": R.address,
                "code_keccak": "0x" + keccak(bytes(ch.w3.eth.get_code(R.address))).hex(), "sealers": [],
                "approvers": [a.address for a in ch.approvers], "k": 2, "checkpoint": None, "issued_at": 0}
        (tmp_path / "anchor.json").write_text(json.dumps(LC.make_anchor(body, ch.approvers[:2])))
        sink = C.SinkReceiver(0, {gw: pub}, host="127.0.0.1")
        names = json.loads((b / "feature_schema.json").read_text())["raw_features"]
        ex = PV.extractor_xiiotid([r["name"] for r in names])
        cfg = {"gateway_id": gw, "install_dir": str(inst), "bundle": str(b), "threads": 2, "extractor": ex,
               "sinks": [["127.0.0.1", sink.port]], "plant_address": ["127.0.0.1", 0 or 47911],
               "reader": {"kind": "proof", "anchor": str(tmp_path / "anchor.json"), "url": node.url, "mode": "dev",
                          "confirmations": 0, "future_tolerance_s": 3600}}
        PV.provision(tmp_path / "state", kd, cfg)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("LD_", "PYTHON"))}
        p = subprocess.Popen(PV.launch_cmd(inst, kd, tmp_path / "launch.lock", python=py), cwd=str(tmp_path),
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        t_end = time.time() + 120
        while time.time() < t_end and not sink.since(0, gw, "load"):
            if p.poll() is not None:
                raise AssertionError(p.stderr.read().decode()[-3000:])
            time.sleep(0.2)
        evs = sink.since(0, gw)
        print([(e["kind"], e["code"]) for e in evs][:12])
        boot = next(e for e in evs if e["code"] == "BOOT")["boot"]
        print("boot", {k: boot[k] for k in ("import_ms", "boot_ms", "native_hash_ms", "lock_modules", "lock_native")})
        assert any(e["kind"] == "load" and e["ok"] for e in evs)
        pc = C.PlantClient(("127.0.0.1", 47911), (kd / "plant.key").read_bytes())
        X = np.zeros((8, len(names)))
        h, a = pc.infer(X, PV.hashlib.sha256(json.dumps({k: ex[k] for k in
                                                         ("name", "window", "padding", "missing",
                                                          "timestamp_resolution", "features", "features_sha256")},
                                                        sort_keys=True, separators=(",", ":")).encode()).hexdigest())
        print(h)
        assert h["st"] == "ok" and len(a[0]) == 8
        h, _ = pc.call("exit")
        assert h["st"] == "error"
        h, _ = pc.call("status")
        print("records", h["status"]["records"])
        assert h["status"]["state"] == "RUNNING"
        pc.close()
        p.kill()
        sink.close()
    finally:
        node.stop()
