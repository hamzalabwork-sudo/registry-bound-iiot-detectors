"""Functional smoke test of the v5 gateway over the TUF backend (development, pre-freeze; no attack scenario):
local repository over plain HTTP, AF_UNIX plant channel on Linux (TCP on Windows), signed events at a sink.
  python -m pytest tests/test_gateway_v5_tuf.py -q -s
"""
import http.server
import json
import os
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import channel_v5 as C  # noqa: E402
import formats_v5 as F  # noqa: E402
import provision_v5 as PV  # noqa: E402
import tuf_v5 as T  # noqa: E402
from manifest import gateway_key  # noqa: E402

REF = HERE / "runs" / "v3" / "bundles" / "xiiotid" / "export__ss"
REL = HERE / "runs" / "v5" / "relations_xiiotid.json"


class _Q(http.server.SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass


def test_gateway_tuf(tmp_path):
    py = os.environ.get("GW_PYTHON", sys.executable)
    inst = PV.install(tmp_path / "install")
    warm, _ = PV.make_bundle_v5(REF, tmp_path / "warm", ["0" * 64], REL, note="warm-up only")
    kd = tmp_path / "keys"
    pub = PV.new_keys(kd)
    key = (kd / "supervisor.key").read_bytes()
    t0 = time.time()
    lock, doc, raw = PV.make_lock(inst, PV.default_roots(py), key, tmp_path / "launch.lock", warm, python=py)
    print(f"lock: {len(lock['modules'])} modules, {len(lock['native'])} native, {time.time() - t0:.1f} s")
    b, mh = PV.make_bundle_v5(REF, tmp_path / "bundle", [lock["runtime_doc_sha256"]], REL,
                              policy={"on_failure": "bounded", "registry_interval_s": 1.0, "local_interval_s": 0.5})
    repo = T.TufRepoV5(tmp_path / "repo")
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), lambda *x, **k: _Q(*x, directory=str(repo.dir), **k))
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/metadata/"
    gw = "gw-tuf-smoke"
    repo.release("t1", 1, mh.hex(), int(time.time()) + 86400)
    repo.assign(gateway_key(gw).hex(), "t1")
    (tmp_path / "anchor.json").write_text(json.dumps(T.make_tuf_anchor(repo.root_bytes(1), url, b"")))
    sink = C.SinkReceiver(0, {gw: pub}, host="127.0.0.1")
    names = [r["name"] for r in json.loads((b / "feature_schema.json").read_text())["raw_features"]]
    ex = PV.extractor_xiiotid(names)
    addr = str(tmp_path / "plant.sock") if os.name != "nt" else ["127.0.0.1", 47912]
    cfg = {"gateway_id": gw, "install_dir": str(inst), "bundle": str(b), "threads": 2, "extractor": ex,
           "sinks": [["127.0.0.1", sink.port]], "plant_address": addr,
           "reader": {"kind": "tuf", "anchor": str(tmp_path / "anchor.json"), "url": url}}
    PV.provision(tmp_path / "state", kd, cfg)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("LD_", "PYTHON"))}
    p = subprocess.Popen(PV.launch_cmd(inst, kd, tmp_path / "launch.lock", python=py), cwd=str(tmp_path),
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    try:
        t_end = time.time() + 120
        while time.time() < t_end and not sink.since(0, gw, "load"):
            if p.poll() is not None:
                raise AssertionError(p.stderr.read().decode()[-3000:])
            time.sleep(0.2)
        evs = sink.since(0, gw)
        print([(e["kind"], e["code"]) for e in evs][:12])
        boot = next(e for e in evs if e["code"] == "BOOT")["boot"]
        print("boot", {k: boot.get(k) for k in ("import_ms", "boot_ms", "native_hash_ms", "lock_modules",
                                                 "lock_native", "uid")})
        time.sleep(1.0)
        pc = C.PlantClient(tuple(addr) if isinstance(addr, list) else addr, (kd / "plant.key").read_bytes())
        h, a = pc.infer(np.zeros((8, len(names))), F.extractor_sha256(ex))
        print(h)
        assert h["st"] == "ok" and len(a[0]) == 8
        repo.revoke(mh.hex())
        t1 = time.time()
        while time.time() - t1 < 15:
            h, _ = pc.infer(np.zeros((2, len(names))), F.extractor_sha256(ex))
            if h["st"] != "ok":
                break
            time.sleep(0.2)
        print("after revoke", h, round(time.time() - t1, 2))
        assert h["st"] == "unavailable"
        h, _ = pc.call("status")
        print("records", h["status"]["records"], h["status"]["state"], h["status"]["reason"])
        pc.close()
    finally:
        p.kill()
        sink.close()
        srv.shutdown()
