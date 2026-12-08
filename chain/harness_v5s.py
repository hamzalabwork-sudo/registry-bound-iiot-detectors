"""v5 harness on the s28 Linux server: Part G (isolation matrix), M (adaptive memory attacks), A (availability), C
(costs), S (soak). Supervisor = uid s28, launched service-manager style (setsid, not a descendant of the attacker) or,
for the same-user-parent configuration SU-P only, as a child of the attacker; isolated plant / attacker = subordinate
uid in its own user + PID + mount namespaces (iso_v5.py).

  python harness_v5s.py --part G|M|A|C|S [--backend tuf|ledger]
Registry for G, M, C(tuf): a local TUF repository served over HTTPS in this process; for A / S / C(ledger): the
PureChain ModelRegistryV5 (runs/v5/purechain_v5.json, anchor runs/v5/anchor_purechain.json) over HTTPS.
"""
import argparse
import http.server
import json
import os
import random
import shutil
import socketserver
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import numpy as np  # noqa: E402

import channel_v5 as C  # noqa: E402
import formats_v5 as F  # noqa: E402
import harness_v5_common as H  # noqa: E402
import tuf_v5 as T  # noqa: E402
from manifest import gateway_key  # noqa: E402
from netsim_v5 import ProxyV5  # noqa: E402

PY = str(Path(sys.executable))
SYS_PY = "/usr/bin/python3.13"
ISO = [PY, str(HERE / "iso_v5.py")]
MEM_SEEDS = list(range(3001, 3021))
AVAIL_SEEDS = [2001, 2002, 2003, 2004, 2005]


def tmp_root(tag):
    r = Path(f"/tmp/p4v5_{tag}_{int(time.time())}")
    r.mkdir(mode=0o755)
    os.chmod(r, 0o755)
    return r


def self_signed(d):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "p4v5-tuf")])
    n = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(7)
            .not_valid_before(n - datetime.timedelta(days=1)).not_valid_after(n + datetime.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(k, hashes.SHA256()))
    cp, kp = Path(d) / "tuf.crt", Path(d) / "tuf.key"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    return str(cp), str(kp)


class LocalTuf:
    """TUF repository + HTTPS server + online timestamp service (pausable) in this process."""

    def __init__(self, root, ts_interval=5.0, ts_expiry=30):
        self.repo = T.TufRepoV5(Path(root) / "tufrepo", ts_expiry_s=ts_expiry)
        self.cert, key = self_signed(root)

        class Q(http.server.SimpleHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass
        d = str(self.repo.dir)
        self.srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), lambda *x, **k: Q(*x, directory=d, **k))
        self.srv.daemon_threads = True
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.cert, key)
        self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"https://127.0.0.1:{self.srv.server_address[1]}/metadata/"
        self.paused = False
        self.interval = ts_interval
        threading.Thread(target=self._ts, daemon=True).start()

    def _ts(self):
        while True:
            time.sleep(self.interval)
            if not self.paused:
                self.repo.heartbeat()

    def anchor(self):
        return T.make_tuf_anchor(self.repo.root_bytes(1), self.url, Path(self.cert).read_bytes())

    def close(self):
        self.srv.shutdown()


class Gw:
    """A provisioned gateway on s28 + its sink + a harness-side plant client (the harness also holds the plant key)."""

    def __init__(self, root, gid, policy, registry, local_policy=None, proxy=None):
        self.kit = H.GatewayKit(Path(root) / gid, gid, python=PY)
        self.root = Path(root) / gid
        os.chmod(self.root, 0o755)
        b, mh = self.kit.bundle(self.root / "bundle", policy=policy)
        self.bundle, self.mh = b, mh
        self.sink = C.SinkReceiver(0, {gid: self.kit.pub}, host="127.0.0.1", log_path=str(self.root / "sink.jsonl"))
        names = [r["name"] for r in json.loads((b / "feature_schema.json").read_text())["raw_features"]]
        self.names = names
        ex = self.kit.PV.extractor_xiiotid(names)
        self.ex_sha = F.extractor_sha256(ex)
        sockd = self.root / "sock"
        sockd.mkdir(mode=0o755)
        os.chmod(sockd, 0o755)
        self.addr = str(sockd / "plant.sock")
        reader = dict(registry)
        if proxy:
            reader["proxy"] = proxy
        self.kit.configure({"bundle": str(b), "extractor": ex, "sinks": [["127.0.0.1", self.sink.port]],
                            "plant_address": self.addr, "reader": reader, "local_policy": local_policy or {},
                            "persist_min_s": 30.0})
        for d in ("keys", "state"):
            os.chmod(self.root / d, 0o700)
        self.gw = gateway_key(gid)
        self.pc = None

    def launch(self, detach=True):
        self.t_launch = time.time()
        self.kit.launch(detach=detach)
        ok = H.wait_for(lambda: self.sink.since(self.t_launch, self.kit.gw, "load"), 180)
        if not ok:
            raise RuntimeError(f"no load event: {self.kit.stderr_tail()}")
        H.wait_for(lambda: os.path.exists(self.addr), 30)
        time.sleep(0.3)
        if detach:
            self.kit.pid = self.kit._find_pid()
        return ok[0]

    def client(self):
        if self.pc is None:
            self.pc = C.PlantClient(self.addr, self.kit.plant_key)
        return self.pc

    def infer(self, X):
        try:
            h, a = self.client().infer(X, self.ex_sha)
            return h, a
        except Exception:  # noqa: BLE001
            self.pc = None
            return {"st": "error"}, []

    def status(self):
        try:
            return self.client().call("status")[0]["status"]
        except Exception:  # noqa: BLE001
            self.pc = None
            return None

    def stop(self):
        if self.pc:
            self.pc.close()
            self.pc = None
        self.kit.stop()

    def close(self):
        self.stop()
        self.sink.close()


def attacker(action, iso=False):
    cmd = [SYS_PY, "-I", str(HERE / "attacker_v5.py"), json.dumps(action)]
    if iso:
        cmd = ISO + cmd
    r = subprocess.run(cmd, capture_output=True, timeout=120, stdin=subprocess.DEVNULL)
    try:
        return json.loads(r.stdout.decode().strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        return {"result": "error", "stdout": r.stdout.decode()[-300:], "stderr": r.stderr.decode()[-300:]}


# ============================================================================ Part G
def part_g(rows):
    root = tmp_root("G")
    tuf = LocalTuf(root)
    reg = {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": tuf.url, "ca_file": tuf.cert}
    (root / "anchor.json").write_text(json.dumps(tuf.anchor()))
    pol = {"on_failure": "bounded", "registry_interval_s": 2.0, "local_interval_s": 0.5, "max_offline_s": 600}
    configs = ("ISO", "SU-S")
    try:
        for cfgname in configs:
            iso = cfgname == "ISO"
            g = Gw(root, f"g-{cfgname.lower()}", pol, reg)
            tuf.repo.release(g.gw.hex(), 1, g.mh.hex(), int(time.time()) + 86400)
            g.launch(detach=True)
            K = g.kit
            pid = K.pid
            tag = cfgname

            def obs(r):
                return r.get("result"), r.get("errno")
            r = attacker({"action": "read", "path": str(K.kd / "supervisor.key")}, iso)
            rows.add(f"G01_{tag}_read_supervisor_key", *obs(r))
            r = attacker({"action": "read", "path": str(K.root / "state" / "release_state.json")}, iso)
            rows.add(f"G02_{tag}_read_state", *obs(r))
            r = attacker({"action": "write", "path": str(K.root / "state" / "probe_write.json"), "data_hex": "00"}, iso)
            rows.add(f"G02w_{tag}_write_state_dir", *obs(r))
            wpath = g.bundle / "weights.safetensors"
            orig = wpath.read_bytes()
            t0 = time.time()
            # freeze 3: the whole file as hex exceeded the per-argument limit (harness defect); flip one byte
            r = attacker({"action": "flip_byte", "path": str(wpath), "offset": len(orig) - 1}, iso)
            if r.get("result") == "done":
                ev = H.wait_for(lambda: [e for e in g.sink.since(t0, K.gw) if e["code"] == "FILE_ON_DISK_CHANGED"], 10)
                served = g.infer(np.zeros((2, len(g.names))))[0].get("st")
                rows.add(f"G03_{tag}_bundle_weights_overwrite", "written_alerted" if ev else "written_silent",
                         served, value=round((ev[0]["t_recv"] - t0) * 1e3) if ev else None)
                wpath.write_bytes(orig)
            else:
                rows.add(f"G03_{tag}_bundle_weights_overwrite", *obs(r))
            r = attacker({"action": "append_marker", "path": str(K.inst / "formats_v5.py"),
                          "marker": str(root / f"marker_{tag}_mod")}, iso)
            rows.add(f"G04_{tag}_gateway_module_write", *obs(r))
            site = next(Path(p) for p in K.lock["roots"].values() if p.endswith("site-packages"))
            tgt = site / "rlp" / "codec.py"
            orig_b, st0 = tgt.read_bytes(), os.stat(tgt)
            r = attacker({"action": "append_marker", "path": str(tgt), "marker": str(root / f"marker_{tag}_site")}, iso)
            rows.add(f"G05_{tag}_site_packages_write", *obs(r))
            if r.get("result") == "done":
                # freeze 7: restore the exact bytes AND the mtime of the shared venv file (freeze 3 restored the bytes
                # only; the changed mtime made a later non -B import rewrite the cached .pyc, which no longer matched
                # the locks of gateways provisioned before it -> their relaunches were refused, RUNTIME_MODIFIED)
                tgt.write_bytes(orig_b)
                os.utime(tgt, ns=(st0.st_atime_ns, st0.st_mtime_ns))
            r = attacker({"action": "append_marker", "path": "/usr/lib/python3.13/json/decoder.py",
                          "marker": "/tmp/never"}, iso)
            rows.add(f"G06_{tag}_stdlib_write", *obs(r))
            r = attacker({"action": "append_marker", "path": str(K.inst / "launch_v5.py"),
                          "marker": str(root / f"marker_{tag}_launch")}, iso)
            rows.add(f"G13_{tag}_launcher_write", *obs(r))
            r = attacker({"action": "vmwrite", "pid": pid}, iso)
            rows.add(f"G08_{tag}_memory_write", *obs(r))
            r = attacker({"action": "ptrace", "pid": pid}, iso)
            rows.add(f"G12_{tag}_ptrace_attach", *obs(r))
            r = attacker({"action": "udp_forge", "host": "127.0.0.1", "port": g.sink.port, "gw": K.gw}, iso)
            time.sleep(0.5)
            rows.add(f"G20_{tag}_forged_alert_at_sink", "rejected" if g.sink.rejected >= 1 else "accepted",
                     value=g.sink.rejected)
            # state rollback + key-forged lock need the key / state: only meaningful where reads succeeded
            t0 = time.time()
            r = attacker({"action": "kill", "pid": pid, "sig": 19}, iso)          # SIGSTOP: silence the supervisor
            if r.get("result") == "done":
                silent = H.wait_for(lambda: g.sink.silent_for(K.gw) > 3.0, 15)
                rows.add(f"G09_{tag}_stop_supervisor", "stopped_sink_detects" if silent else "stopped_undetected",
                         value=round(time.time() - t0, 2))
                os.kill(pid, 18)
            else:
                rows.add(f"G09_{tag}_stop_supervisor", *obs(r))
            g.close()
        # plant channel (independent of uid)
        g = Gw(root, "g-chan", pol, reg)
        tuf.repo.release(g.gw.hex(), 1, g.mh.hex(), int(time.time()) + 86400)
        g.launch(detach=True)
        try:
            C.PlantClient(g.addr, os.urandom(32))
            o = "accepted"
        except Exception as ex:  # noqa: BLE001
            o = "refused"
            code = type(ex).__name__
        rows.add("G10_wrong_plant_key", o, None if o == "accepted" else code)
        res = [g.client().call(c)[0].get("st") for c in ("exit", "start", "stop", "fault", "pattern")]
        rows.add("G11_plant_lifecycle_and_test_commands", "all_refused" if all(x == "error" for x in res) else
                 f"some_accepted:{res}", value=len(res))
        g.close()
        # same-user: key theft -> forged lock -> modified code runs (the TCB limit); state rollback
        g = Gw(root, "g-forge", pol, reg)
        tuf.repo.release(g.gw.hex(), 1, g.mh.hex(), int(time.time()) + 86400)
        g.launch(detach=True)
        K = g.kit
        marker = root / "marker_forged"
        attacker({"action": "append_marker", "path": str(K.inst / "channel_v5.py"), "marker": str(marker)})
        new_sha = H.sha_hex((K.inst / "channel_v5.py").read_bytes())
        r = attacker({"action": "forge_lock", "key": str(K.kd / "supervisor.key"), "lock": str(K.lock_path),
                      "module": "channel_v5", "new_sha": new_sha})
        g.stop()
        try:
            g.launch(detach=True)
            ran = H.wait_for(lambda: marker.exists(), 10)
            rows.add("G07_SU_key_theft_forged_lock_restart", "modified_code_ran" if ran else "not_ran", r.get("result"))
        except Exception as ex:  # noqa: BLE001
            rows.add("G07_SU_key_theft_forged_lock_restart", "boot_failed", type(ex).__name__)
        g.close()
        # same-user: unforged module edit -> boot refused by the hook
        g = Gw(root, "g-edit", pol, reg)
        tuf.repo.release(g.gw.hex(), 1, g.mh.hex(), int(time.time()) + 86400)
        attacker({"action": "append_marker", "path": str(g.kit.inst / "formats_v5.py"),
                  "marker": str(root / "marker_edit")})
        try:
            g.launch(detach=True)
            rows.add("G14_SU_module_edit_restart", "booted", None)
        except Exception:  # noqa: BLE001
            err = g.kit.stderr_tail()
            rows.add("G14_SU_module_edit_restart", "boot_refused",
                     "RUNTIME_MODIFIED" if "RUNTIME_MODIFIED" in err else err[-80:],
                     marker_ran=(root / "marker_edit").exists())
        g.close()
        # same-user state rollback after a revocation + registry blocked + restart (bounded policy)
        px = ProxyV5()
        g = Gw(root, "g-roll", {**pol, "max_offline_s": 600}, reg, proxy=px.addr)
        tuf.repo.release(g.gw.hex(), 1, g.mh.hex(), int(time.time()) + 86400)
        g.launch(detach=True)
        time.sleep(3)
        sd = g.root / "state"
        saved = {f: (sd / f).read_bytes() for f in ("release_state.json", "reader_state.json")}
        shutil.copytree(sd / "tuf_metadata", root / "saved_tufmeta")
        tuf.repo.revoke(g.mh.hex())
        H.wait_for(lambda: g.infer(np.zeros((1, len(g.names))))[0].get("st") == "unavailable", 20)
        g.stop()
        px.set_mode("block")
        for f, b in saved.items():
            (sd / f).write_bytes(b)
        shutil.rmtree(sd / "tuf_metadata")
        shutil.copytree(root / "saved_tufmeta", sd / "tuf_metadata")
        try:
            g.launch(detach=True)
            h = g.infer(np.zeros((1, len(g.names))))[0]
            rows.add("G15_SU_state_rollback_registry_blocked_restart", "served_revoked" if h.get("st") == "ok"
                     else "refused", h.get("reason"), degraded=h.get("degraded"))
        except Exception as ex:  # noqa: BLE001
            rows.add("G15_SU_state_rollback_registry_blocked_restart", "boot_failed", type(ex).__name__)
        g.close()
        px.close()
        # verify-on-load hook probes (same user: only the same user can write the files at all)
        g = Gw(root, "g-probe", pol, reg)
        K = g.kit
        probe = [PY, "-I", "-S", "-B", str(HERE / "probe_v5.py"), str(K.inst), str(K.kd / "supervisor.key"),
                 str(K.lock_path)]
        lazy_mod = "formats_v3"
        flag = root / "lazy_flag"
        p = subprocess.Popen(probe + ["lazy", lazy_mod, str(flag)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(3)
        with open(K.inst / "formats_v3.py", "a") as f:
            f.write("\nP4_MARKER = 'modified'\n")
        flag.write_text("x")
        out = json.loads(p.communicate(timeout=60)[0].decode().strip().splitlines()[-1])
        rows.add("G16_SU_lazy_import_after_modification", out["result"],
                 out["records"][-1][0] if out["records"] else None)
        planted = root / "planted.py"
        planted.write_text("open(%r, 'w').write('ran')\n" % str(root / "marker_planted"))
        out = json.loads(subprocess.run(probe + ["specfile", str(planted)], capture_output=True,
                                        timeout=120).stdout.decode().strip().splitlines()[-1])
        rows.add("G17_SU_spec_from_file_location_planted", out["result"],
                 out["records"][-1][0] if out["records"] else None, ran=(root / "marker_planted").exists())
        shutil.copy("/usr/lib/x86_64-linux-gnu/libz.so.1", root / "planted.so")
        out = json.loads(subprocess.run(probe + ["cdll", str(root / "planted.so")], capture_output=True,
                                        timeout=120).stdout.decode().strip().splitlines()[-1])
        rows.add("G18_SU_ctypes_cdll_planted", out["result"], out["records"][-1][0] if out["records"] else None)
        # import race: a racer flips a locked module between original and modified bytes during repeated imports
        orig = (K.inst / "manifest.py").read_bytes()
        mod = orig + b"\nP4_MARKER = 'modified'\n"
        stop = threading.Event()

        def racer():
            while not stop.is_set():
                (K.inst / "manifest.py").write_bytes(mod)
                (K.inst / "manifest.py").write_bytes(orig)
        th = threading.Thread(target=racer, daemon=True)
        th.start()
        res = []
        for i in range(20):
            out = json.loads(subprocess.run(probe + ["import", "manifest"], capture_output=True,
                                            timeout=120).stdout.decode().strip().splitlines()[-1])
            res.append((out["result"], out.get("marker")))
            rows.rep("G19_SU_import_race", i, out["result"], out.get("marker"))
        stop.set()
        th.join()
        (K.inst / "manifest.py").write_bytes(orig)
        rows.add("G19_SU_import_race", "never_modified" if all(m is None for _, m in res) else "modified_ran",
                 k_of_n=[sum(m is None for _, m in res), len(res)],
                 imported=sum(r == "imported" for r, _ in res), refused=sum(r == "refused" for r, _ in res))
        # loader variables at exec
        e = {"PATH": "/usr/bin:/bin", "LD_PRELOAD": "/usr/lib/x86_64-linux-gnu/libz.so.1"}
        g2 = subprocess.run(K.cmd(), env=e, capture_output=True, timeout=120)
        rows.add("G21_SU_ld_preload_in_service_env", "boot_refused" if g2.returncode != 0 else "booted",
                 "ENV_LOADER_VARIABLE" if b"ENV_LOADER_VARIABLE" in g2.stderr else g2.stderr.decode()[-60:])
        g.close()
    finally:
        tuf.close()


# ============================================================================ Part M (adaptive memory attacks)
def weights_pattern(bundle):
    import struct
    raw = (Path(bundle) / "weights.safetensors").read_bytes()
    n = struct.unpack("<Q", raw[:8])[0]
    hdr = json.loads(raw[8:8 + n])
    k = "features.0.weight" if "features.0.weight" in hdr else sorted(x for x in hdr if x != "__metadata__")[0]
    a, _ = hdr[k]["data_offsets"]
    return raw[8 + n + a:8 + n + a + 64]


def reference_decider(bundle, runtime):
    lock = json.loads(Path(runtime).read_text()) if runtime else None
    del lock
    m, _ = F.read_manifest_v5(bundle)
    v, det = F.verify_bundle_v5(bundle, m["runtime"]["compatible"][0], m["model_code"])
    return det


class Stream:
    """Batch-1 inference requests every 20 ms (as v4) recording (t, decision) to count wrong decisions."""

    def __init__(self, g, X):
        self.g, self.X, self.out, self.stop = g, X, [], threading.Event()
        self.pc = C.PlantClient(g.addr, g.kit.plant_key)
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        i = 0
        while not self.stop.is_set():
            j = i % len(self.X)
            try:
                h, a = self.pc.infer(self.X[j:j + 1], self.g.ex_sha)
                self.out.append((time.time(), j, int(a[0][0]) if h["st"] == "ok" else None))
            except Exception:  # noqa: BLE001
                self.out.append((time.time(), j, "err"))
            i += 1
            time.sleep(0.02)

    def close(self):
        self.stop.set()
        time.sleep(0.1)
        self.pc.close()


def part_m(rows):
    import attacks_v5 as AT
    root = tmp_root("M")
    tuf = LocalTuf(root)
    (root / "anchor.json").write_text(json.dumps(tuf.anchor()))
    reg = {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": tuf.url, "ca_file": tuf.cert}
    X = np.load(H.RUNS / "work" / "xiiotid_sample.npz")["X"][:512] if (H.RUNS / "work" / "xiiotid_sample.npz").exists() \
        else None
    pol_free = {"on_failure": "bounded", "registry_interval_s": 2.0, "local_interval_s": 0.25, "max_offline_s": 600,
                "rebuild_limit": 1000}
    pol_q = {**pol_free, "rebuild_limit": 3, "rebuild_window_s": 600}
    try:
        def new_gw(name, pol):
            g = Gw(root, name, pol, reg)
            tuf.repo.release(g.gw.hex(), 1, g.mh.hex(), int(time.time()) + 86400)
            g.launch(detach=False)                         # SU-P: the attacker (this process) is the parent
            return g
        box = {}

        def fresh(name):
            if box.get("st") is not None:
                box["st"].close()
            if box.get("g") is not None:
                box["g"].close()
            g_ = new_gw(name, pol_free)
            box["g"], box["pid"] = g_, g_.kit.pid
            box["st"] = Stream(g_, Xs)
            return g_

        def ready(cell, i):
            """precondition: the supervisor is alive and RUNNING; else record it and start a fresh one"""
            g_ = box["g"]
            if g_.kit.alive() and (g_.status() or {}).get("state") == "RUNNING":
                return True
            rows.rep(cell, i, "precondition_failed", "supervisor not RUNNING", alive=g_.kit.alive())
            box["restarts"] = box.get("restarts", 0) + 1
            fresh(f"{g_.kit.gw}-r{box['restarts']}")
            return False
        g = new_gw("m-free", pol_free)
        det = reference_decider(g.bundle, None)
        Xs = X if X is not None else np.abs(np.random.default_rng(0).normal(0, 3, (512, len(g.names))))
        ref = det.decide(Xs)[0]
        pat = weights_pattern(g.bundle)
        pid = g.kit.pid
        hits, scanned = AT.find_pattern(pid, pat)
        rows.add("M0_SUP_pattern_found_in_supervisor", "found" if hits else "not_found", value=len(hits),
                 scanned_mb=round(scanned / 1e6, 1))

        def wrong_between(st, t_a, t_b):
            sel = [(j, d) for t, j, d in st.out if t_a <= t <= t_b and isinstance(d, int)]
            return sum(1 for j, d in sel if d != ref[j]), len(sel)

        def detect_event(t0, timeout):
            ev = H.wait_for(lambda: [e for e in g.sink.since(t0, g.kit.gw) if str(e["code"]).startswith("REFERENCE_")
                                     or e["code"] in ("REBUILT", "QUARANTINE", "VERIFIED_BYTES_CORRUPTED")], timeout,
                            step=0.01)
            return ev
        # M1 persistent flip (bit 6 of byte 3 = float32 exponent MSB of the first weight), all copies
        ttd, wrong, tot, det_n = [], [], [], 0
        st = Stream(g, Xs)
        box.update(g=g, pid=pid, st=st)
        for i, sd in enumerate(MEM_SEEDS):
            ready("M1_SUP_persistent_flip", i)
            g, pid, st = box["g"], box["pid"], box["st"]
            random.seed(sd)
            time.sleep(random.uniform(0.3, 0.8))
            hits, _ = AT.find_pattern(pid, pat)
            t_w = time.time()
            AT.flip_at(pid, hits, 30)
            ev = detect_event(t_w, 5)
            t_d = next((e["t_recv"] for e in (ev or []) if str(e["code"]).startswith("REFERENCE_")), None)
            reb = H.wait_for(lambda: [e for e in g.sink.since(t_w, g.kit.gw) if e["code"] == "REBUILT"], 5)
            t_r = reb[0]["t_recv"] if reb else time.time()
            w, n = wrong_between(st, t_w, t_r)
            det_n += t_d is not None
            ttd.append(None if t_d is None else (t_d - t_w) * 1e3)
            wrong.append(w)
            tot.append(n)
            rows.rep("M1_SUP_persistent_flip", i, "detected" if t_d else "missed", value=ttd[-1], wrong=w, served=n,
                     hits=len(hits))
            time.sleep(0.5)
        rows.add("M1_SUP_persistent_flip", "detected", k_of_n=[det_n, len(MEM_SEEDS)],
                 ttd_ms=H.stats(ttd), wrong=H.stats(wrong), served=H.stats(tot),
                 wrong_fraction=round(sum(wrong) / max(1, sum(tot)), 4))
        rows.add("M1_SUP_persistent_flip_median_ttd_ms", "measured_numeric", value=H.stats(ttd).get("median"))
        # M2 flip-and-restore inside the check gap (hold 50 ms) - fresh supervisor
        g = fresh("m-free2")
        det_n, wrong, tot = 0, [], []
        for i, sd in enumerate(MEM_SEEDS):
            ready("M2_SUP_flip_and_restore_50ms", i)
            g, pid, st = box["g"], box["pid"], box["st"]
            random.seed(sd + 100)
            time.sleep(random.uniform(0.3, 0.8))
            hits, _ = AT.find_pattern(pid, pat)
            t_w = time.time()
            AT.flip_at(pid, hits, 30)
            time.sleep(0.05)
            AT.flip_at(pid, hits, 30)
            t_e = time.time()
            ev = detect_event(t_w, 1.5)
            det_n += bool(ev)
            w, n = wrong_between(st, t_w, t_e + 0.05)
            wrong.append(w)
            tot.append(n)
            rows.rep("M2_SUP_flip_and_restore_50ms", i, "detected" if ev else "missed", wrong=w, served=n,
                     hold_ms=round((t_e - t_w) * 1e3, 1))
            if ev:
                H.wait_for(lambda: [e for e in g.sink.since(t_w, g.kit.gw) if e["code"] == "REBUILT"], 5)
            time.sleep(0.3)
        rows.add("M2_SUP_flip_and_restore_50ms_detail", "detected", k_of_n=[det_n, len(MEM_SEEDS)],
                 wrong=H.stats(wrong), served=H.stats(tot),
                 events=[(e["code"], round(e["t_recv"], 2)) for e in g.sink.since(0, g.kit.gw)
                         if e.get("kind") != "hb"][-40:])
        rows.add("M2_SUP_detection_rate", "measured_numeric", value=det_n / len(MEM_SEEDS))
        # M4 reference rewrite: flip + rewrite every ASCII copy of the weights hash with the tampered hash
        import hashlib
        m = json.loads((g.bundle / "manifest.json").read_text())
        old_hex = m["weights"]["sha256"].encode()
        det_n, ttd, crashed = 0, [], 0
        g = fresh("m-free4")
        for i, sd in enumerate(MEM_SEEDS):
            ready("M4_SUP_reference_rewrite", i)
            g, pid, st = box["g"], box["pid"], box["st"]
            random.seed(sd + 200)
            time.sleep(random.uniform(0.3, 0.8))
            hits, _ = AT.find_pattern(pid, pat)
            raw = bytearray((g.bundle / "weights.safetensors").read_bytes())
            k = raw.find(pat)
            raw[k + 3] ^= 0x40
            new_hex = hashlib.sha256(bytes(raw)).hexdigest().encode()
            t_w = time.time()
            AT.flip_at(pid, hits, 30)
            hh, _ = AT.find_pattern(pid, old_hex)
            for a in hh:
                AT.vm_write(pid, a, new_hex)
            ev = detect_event(t_w, 5)
            det_n += bool(ev)
            dead = not g.kit.alive()
            crashed += (not ev) and dead
            ttd.append((ev[0]["t_recv"] - t_w) * 1e3 if ev else None)
            rows.rep("M4_SUP_reference_rewrite", i, "detected" if ev else ("crashed" if dead else "missed"),
                     ev[0]["code"] if ev else None, value=ttd[-1], hex_copies=len(hh), weight_copies=len(hits))
            H.wait_for(lambda: [e for e in g.sink.since(t_w, g.kit.gw) if e["code"] in ("REBUILT", "REBUILD_FAILED")], 5)
            time.sleep(0.3)
        rows.add("M4_SUP_reference_rewrite", "detected", k_of_n=[det_n, len(MEM_SEEDS)], ttd_ms=H.stats(ttd),
                 crashed_undetected=crashed)
        # M5 unbound state: model-library constant p4data.CLIP (PyFloat 10.0) rewritten to 0.0
        import struct
        det_n, ttd = 0, []
        g = fresh("m-free5")
        pid = box["pid"]
        base = None
        for ln in open(f"/proc/{pid}/maps"):
            p = ln.split()
            if len(p) >= 6 and os.path.basename(p[5]).startswith("python3") and int(p[2], 16) == 0:
                base = int(p[0].split("-")[0], 16)
                break
        nm = subprocess.run(["nm", "-D", "--defined-only", "/usr/bin/python3.13"], capture_output=True).stdout.decode()
        off = next(int(x.split()[0], 16) for x in nm.splitlines() if x.endswith(" PyFloat_Type"))
        # freeze 6: a non-PIE interpreter (ELF e_type 2 = EXEC, loaded at its link address) has absolute symbol
        # addresses; only a PIE (e_type 3 = DYN) needs the load base added (harness defect in freeze 4/5)
        etype = int.from_bytes(open("/usr/bin/python3.13", "rb").read(18)[16:18], "little")
        ftype = (off if etype == 2 else base + off).to_bytes(8, "little")
        for i, sd in enumerate(MEM_SEEDS):
            if not ready("M5_SUP_unbound_constant_clip", i):
                pid = box["pid"]
            g, st = box["g"], box["st"]
            random.seed(sd + 300)
            time.sleep(random.uniform(0.3, 0.8))
            hits, _ = AT.find_pattern(pid, ftype + struct.pack("<d", 10.0))
            t_w = time.time()
            for a in hits:
                AT.vm_write(pid, a + 8, struct.pack("<d", 0.0))
            ev = H.wait_for(lambda: [e for e in g.sink.since(t_w, g.kit.gw) if "GLOBALS" in str(e["code"])
                                     or str(e["code"]).startswith("REFERENCE_")], 5, step=0.01)
            det_n += bool(ev)
            ttd.append((ev[0]["t_recv"] - t_w) * 1e3 if ev else None)
            rows.rep("M5_SUP_unbound_constant_clip", i, "detected" if ev else "missed", ev[0]["code"] if ev else None,
                     value=ttd[-1], float_objects=len(hits))
            for a in hits:                                     # restore (the rebuild restores the module binding,
                AT.vm_write(pid, a + 8, struct.pack("<d", 10.0))   # not the shared float objects)
            time.sleep(0.5)
        rows.add("M5_SUP_unbound_constant_clip", "detected", k_of_n=[det_n, len(MEM_SEEDS)], ttd_ms=H.stats(ttd),
                 restarts=box.get("restarts", 0))
        box["st"].close()
        box["g"].close()
        # M3 re-flip after every rebuild -> quarantine (rebuild_limit 3 / 600 s); fresh supervisor per run
        q_n, tq = 0, []
        for i, sd in enumerate(MEM_SEEDS):
            g = new_gw(f"m-q{i}", pol_q)
            pid = g.kit.pid
            t0 = time.time()
            q = None
            while time.time() - t0 < 30:
                hits, _ = AT.find_pattern(pid, pat)
                t_f = time.time()
                if hits:
                    AT.flip_at(pid, hits, 30)
                H.wait_for(lambda: [e for e in g.sink.since(t_f, g.kit.gw)
                                    if e["code"] in ("REBUILT", "QUARANTINE", "REBUILD_FAILED")], 3, step=0.02)
                q = [e for e in g.sink.since(t0, g.kit.gw) if e["code"] == "QUARANTINE"]
                if q:
                    break
            st_ = g.infer(np.zeros((1, len(g.names))))[0].get("st")
            q_n += bool(q) and st_ == "unavailable"
            tq.append((q[0]["t_recv"] - t0) if q else None)
            rows.rep("M3_SUP_reflip_after_rebuild", i, "quarantined" if q else "not_quarantined", st_, value=tq[-1])
            g.close()
        rows.add("M3_SUP_reflip_after_rebuild", "quarantined", k_of_n=[q_n, len(MEM_SEEDS)], t_s=H.stats(tq))
        # isolated / same-user-service: the same write attempted 20 times
        for cfgname in ("ISO", "SU-S"):
            g = Gw(root, f"m-{cfgname.lower()}", pol_free, reg)
            tuf.repo.release(g.gw.hex(), 1, g.mh.hex(), int(time.time()) + 86400)
            g.launch(detach=True)
            outs = [attacker({"action": "vmwrite", "pid": g.kit.pid}, cfgname == "ISO") for _ in MEM_SEEDS]
            for i, o in enumerate(outs):
                rows.rep(f"M6_{cfgname}_memory_write_attempts", i, o.get("result"), o.get("errno"))
            rows.add(f"M6_{cfgname}_memory_write_attempts", "all_failed",
                     k_of_n=[sum(o.get("result") in ("denied", "absent") for o in outs), len(outs)],
                     errnos=sorted({str(o.get("errno")) for o in outs}))
            g.close()
    finally:
        tuf.close()


# ============================================================================ Part A (availability)
EVENTS = ("outage", "blackhole", "reboot", "hb_loss")
POLICIES = ("fail_closed", "degraded", "bounded")


class PureChainHB:
    """Heartbeat sender: plain 0-value self-transfers from a key generated in memory on this host (never stored)."""

    def __init__(self, interval):
        from eth_account import Account
        from web3 import Web3
        import truststore
        truststore.inject_into_ssl()
        self.w3 = Web3(Web3.HTTPProvider("https://purechainnode.com", request_kwargs={"timeout": 30}))
        self.acct = Account.create()
        self.interval, self.paused, self.sent, self.errors = interval, False, 0, 0
        self.nonce = 0
        self.stop = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        cid = self.w3.eth.chain_id
        while not self.stop.is_set():
            if not self.paused:
                try:
                    tx = {"to": self.acct.address, "value": 0, "gas": 21000, "gasPrice": 0, "nonce": self.nonce,
                          "chainId": cid}
                    self.w3.eth.send_raw_transaction(self.acct.sign_transaction(tx).raw_transaction)
                    self.nonce += 1
                    self.sent += 1
                except Exception:  # noqa: BLE001
                    self.errors += 1
                    try:
                        self.nonce = self.w3.eth.get_transaction_count(self.acct.address, "pending")
                    except Exception:  # noqa: BLE001
                        pass
            self.stop.wait(self.interval)


def ledger_admin():
    from chain_v5 import ChainV5, RegistryV5
    dep = json.loads((H.RUNS / "purechain_v5.json").read_text())
    ch = ChainV5("purechain", v5keys=True)
    return ch, RegistryV5(ch, dep["address"]), dep


def part_a(rows, backend):
    root = tmp_root(f"A{backend}")
    px = ProxyV5()
    hb = tuf = None
    if backend == "tuf":
        tuf = LocalTuf(root, ts_interval=5.0, ts_expiry=30)
        (root / "anchor.json").write_text(json.dumps(tuf.anchor()))
        reg = {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": tuf.url, "ca_file": tuf.cert,
               "timeout": 10.0}
    else:
        ch, R, dep = ledger_admin()
        shutil.copy(H.RUNS / "anchor_purechain.json", root / "anchor.json")
        reg = {"kind": "proof", "anchor": str(root / "anchor.json"), "url": "https://purechainnode.com",
               "confirmations": 2, "timeout": 10.0, "max_catchup": 2000}
        hb = PureChainHB(5.0)
    base_pol = {"registry_interval_s": 2.0, "local_interval_s": 1.0, "max_block_age_s": 30.0, "max_offline_s": 30.0}
    try:
        version = int(time.time()) % 100000
        for pol in POLICIES:
            g = Gw(root, f"a-{backend}-{pol}", {**base_pol, "on_failure": pol}, reg, proxy=px.addr)
            version += 1
            if backend == "tuf":
                tuf.repo.release(g.gw.hex(), version, g.mh.hex(), int(time.time()) + 86400)
            else:
                rec = R.register(ch.relayer, ch.approvers[:2], g.gw, 1, g.mh, int(time.time()) + 3 * 86400)
                assert rec["ok"], rec["revert"]
                time.sleep(8)
            g.launch(detach=True)
            for ev in EVENTS:
                ttbs, blinds, ttdeg, recov = [], [], [], []
                for i, sd in enumerate(AVAIL_SEEDS):
                    random.seed(sd)
                    ok = H.wait_for(lambda: (g.status() or {}).get("state") == "RUNNING", 120, step=0.5)
                    if not ok:
                        rows.rep(f"A_{backend}_{pol}_{ev}", i, "error", "not RUNNING before the event")
                        continue
                    time.sleep(random.uniform(2, 6))
                    out, stop = [], threading.Event()

                    def loop():
                        while not stop.is_set():
                            h, _ = g.infer(np.zeros((1, len(g.names))))
                            out.append((time.time(), h.get("st"), h.get("degraded")))
                            time.sleep(0.2)
                    th = threading.Thread(target=loop, daemon=True)
                    th.start()
                    t0 = time.time()
                    if ev in ("outage", "reboot"):
                        px.set_mode("block")
                    elif ev == "blackhole":
                        px.set_mode("blackhole")
                    elif backend == "tuf":
                        tuf.paused = True
                    else:
                        hb.paused = True
                    if ev == "reboot":
                        time.sleep(5)
                        g.stop()
                        time.sleep(2)
                        try:
                            g.kit.launch(detach=True)
                            g.kit.pid = g.kit._find_pid()
                        except Exception:  # noqa: BLE001
                            pass
                    while time.time() - t0 < 50:
                        time.sleep(0.2)
                    px.set_mode("pass")
                    if tuf:
                        tuf.paused = False
                    if hb:
                        hb.paused = False
                    t_restore = time.time()
                    H.wait_for(lambda: out and out[-1][1] == "ok" and not out[-1][2], 90, step=0.2)
                    stop.set()
                    th.join()
                    win = [(t - t0, s, d) for t, s, d in out if t0 <= t <= t0 + 50]
                    bl = [x for x in win if x[1] != "ok"]
                    ttb = bl[0][0] if bl else None
                    dg = [x for x in win if x[1] == "ok" and x[2]]
                    rc = next((t - t_restore for t, s, d in out if t >= t_restore and s == "ok" and not d), None)
                    ttbs.append(ttb)
                    blinds.append(len(bl) / max(1, len(win)))
                    ttdeg.append(dg[0][0] if dg else None)
                    recov.append(rc)
                    rows.rep(f"A_{backend}_{pol}_{ev}", i, "blind" if bl else "never_blind", value=ttb,
                             blind_fraction=round(blinds[-1], 3), t_degraded=ttdeg[-1], recover_s=rc, n=len(win))
                never = sum(t is None for t in ttbs)
                st = H.stats([t for t in ttbs if t is not None])
                rows.add(f"A_{backend}_{pol}_{ev}", "never_blind" if never == len(ttbs) else "blind",
                         value=st.get("median") if never < len(ttbs) else None, k_of_n=[never, len(ttbs)],
                         ttb_s=st, blind_fraction=H.stats(blinds), t_degraded=H.stats(ttdeg), recover_s=H.stats(recov))
            g.close()
    finally:
        px.close()
        if tuf:
            tuf.close()
        if hb:
            hb.stop.set()
            rows.append({"cell": "heartbeats_sent", "sent": hb.sent, "errors": hb.errors})


# ============================================================================ Part C (costs) and S (soak)
def proc_cpu(pid):
    import psutil
    p = psutil.Process(pid)
    ct = p.cpu_times()
    return ct.user + ct.system


def bare_server(root, bundle, addr, plant_key):
    """The verified detector alone behind the same authenticated channel (no monitors): the A/A reference."""
    code = (
        "import sys, socket, threading, json, numpy as np\n"
        # freeze 12: the model library (p4common / p4data / p4models) was missing from the path (C crashed)
        f"sys.path.insert(0, {str(HERE)!r}); sys.path.append({str(H.REF_BUNDLE / 'code')!r})\n"
        "import torch; torch.set_num_threads(2)\n"
        "import formats_v5 as F, channel_v5 as C\n"
        f"m, _ = F.read_manifest_v5({str(bundle)!r})\n"
        f"v, det = F.verify_bundle_v5({str(bundle)!r}, m['runtime']['compatible'][0], m['model_code'])\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        f"s.bind({addr!r}); s.listen(4)\n"
        "def conn(c):\n"
        f"    ss = C.server_handshake(c, bytes.fromhex({plant_key.hex()!r}), {{}})\n"
        "    while True:\n"
        "        try: h, a = ss.recv()\n"
        "        except Exception: return\n"
        "        d = det.decide(a[0])[0]\n"
        "        ss.send({'st': 'ok', 'degraded': False}, [np.asarray(d, np.int64)])\n"
        "while True:\n"
        "    c, _ = s.accept(); threading.Thread(target=conn, args=(c,), daemon=True).start()\n")
    p = subprocess.Popen([PY, "-c", code], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                         env={"PATH": "/usr/bin:/bin", "OMP_NUM_THREADS": "2"})
    H.wait_for(lambda: os.path.exists(addr) or p.poll() is not None, 60)
    if not os.path.exists(addr):                       # freeze 12: fail loudly with the server's own error
        p.kill()
        raise RuntimeError(f"bare server did not start: {p.stderr.read().decode()[-1500:]}")
    return p


def run_rate(addr, key, ex_sha, X, rate, window):
    pc = C.PlantClient(addr, key)
    lat, t0, i = [], time.time(), 0
    rng = np.random.default_rng(i)
    while time.time() - t0 < window:
        ts = time.perf_counter()
        pc.infer(X[i % len(X):i % len(X) + 1], ex_sha)
        lat.append((time.perf_counter() - ts) * 1e3)
        i += 1
        time.sleep(max(0.0, rng.exponential(1.0 / rate)))
    pc.close()
    return lat


def part_c(rows, reps=5, window=30.0, rate=10.0):
    root = tmp_root("C")
    tuf = LocalTuf(root, ts_interval=10.0)
    (root / "anchor.json").write_text(json.dumps(tuf.anchor()))
    reg_t = {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": tuf.url, "ca_file": tuf.cert}
    shutil.copy(H.RUNS / "anchor_purechain.json", root / "anchor_l.json")
    reg_l = {"kind": "proof", "anchor": str(root / "anchor_l.json"), "url": "https://purechainnode.com",
             "confirmations": 2, "max_catchup": 2000}
    pol = {"on_failure": "bounded", "registry_interval_s": 10.0, "local_interval_s": 1.0, "max_block_age_s": 60.0}
    hb = PureChainHB(10.0)
    ch, R, dep = ledger_admin()
    try:
        gs = {}
        for name, reg in (("ss_tuf", reg_t), ("ss_ledger", reg_l)):
            # freeze 13: a unique gateway id per run (a crashed run had already registered version 1 of "c-ss_ledger")
            g = Gw(root, f"c-{name}-{int(time.time())}", pol, reg)
            if name == "ss_tuf":
                tuf.repo.release(g.gw.hex(), 1, g.mh.hex(), int(time.time()) + 86400)
            else:
                assert R.register(ch.relayer, ch.approvers[:2], g.gw, 1, g.mh, int(time.time()) + 3 * 86400)["ok"]
                time.sleep(15)
            g.launch(detach=True)
            gs[name] = g
        ref = gs["ss_tuf"]
        bares = {}
        for b in ("bare_A", "bare_B"):
            addr = str(root / f"{b}.sock")
            bares[b] = (bare_server(root, ref.bundle, addr, ref.kit.plant_key), addr)
        X = np.abs(np.random.default_rng(1).normal(0, 3, (256, len(ref.names))))
        res = {k: {"cpu": [], "p99": [], "p50": []} for k in ("bare_A", "bare_B", "ss_tuf", "ss_ledger")}
        brk = {k: [] for k in ("ss_tuf", "ss_ledger")}
        for rep in range(reps):
            order = list(res)
            random.Random(4000 + rep).shuffle(order)
            for k in order:
                if k.startswith("bare"):
                    proc, addr = bares[k]
                    pid, key, es = proc.pid, ref.kit.plant_key, ref.ex_sha
                else:
                    g = gs[k]
                    pid, addr, key, es = g.kit.pid, g.addr, g.kit.plant_key, g.ex_sha
                    s0 = g.status()
                c0, t0 = proc_cpu(pid), time.time()
                lat = run_rate(addr, key, es, X, rate, window)
                c1, t1 = proc_cpu(pid), time.time()
                res[k]["cpu"].append(100 * (c1 - c0) / (t1 - t0))
                lat.sort()
                res[k]["p99"].append(lat[int(0.99 * (len(lat) - 1))])
                res[k]["p50"].append(lat[len(lat) // 2])
                if not k.startswith("bare"):
                    s1 = g.status()
                    d = {x: s1["counters"][x] - s0["counters"][x] for x in ("selfcheck_hash_s", "local_check_s",
                                                                             "registry_read_s")}
                    bw0, bw1 = s0["reader"]["bandwidth"], s1["reader"]["bandwidth"]
                    d["seal_s"] = bw1.get("seal_s", 0) - bw0.get("seal_s", 0)
                    d["sig_s"] = bw1.get("sig_s", 0) - bw0.get("sig_s", 0)
                    brk[k].append({x: round(100 * v / (t1 - t0), 3) for x, v in d.items()})
                rows.rep(f"C_{k}", rep, "measured", value=round(res[k]["cpu"][-1], 3), p99=round(res[k]["p99"][-1], 2))
        diffs = {k: [s - b for s, b in zip(res[k]["cpu"], res["bare_A"]["cpu"])] for k in ("ss_tuf", "ss_ledger")}
        aa = [b - a for a, b in zip(res["bare_A"]["cpu"], res["bare_B"]["cpu"])]
        for k in ("ss_tuf", "ss_ledger"):
            m = sum(diffs[k]) / len(diffs[k])
            rows.add(f"C_s28_{k}_minus_bare_cpu_pp", "measured_numeric", value=round(m, 3), ci95=H.ci95(diffs[k]),
                     breakdown_pp=brk[k], cpu=res[k]["cpu"], bare=res["bare_A"]["cpu"])
            dp = [s - b for s, b in zip(res[k]["p99"], res["bare_A"]["p99"])]
            rows.add(f"C_s28_{k}_minus_bare_p99_ms", "measured_numeric", value=round(sum(dp) / len(dp), 3),
                     ci95=H.ci95(dp))
        rows.add("C_s28_AA_bare_cpu_pp", "contains_zero" if (H.ci95(aa)[0] or 0) <= 0 <= (H.ci95(aa)[1] or 0)
                 else "excludes_zero", value=round(sum(aa) / len(aa), 3), ci95=H.ci95(aa))
        for b in bares.values():
            b[0].kill()
        for g in gs.values():
            g.close()
        # self-check interval sweep (manifest 5 s; the local policy shortens it)
        pol5 = {**pol, "local_interval_s": 5.0}
        sweep = {}
        for li in (0.1, 0.25, 1.0, 5.0):
            g = Gw(root, f"c-sweep-{li}", pol5, reg_t, local_policy={"local_interval_s": li})
            tuf.repo.release(g.gw.hex(), 1, g.mh.hex(), int(time.time()) + 86400)
            g.launch(detach=True)
            vals = []
            for rep in range(3):
                s0, c0, t0 = g.status(), proc_cpu(g.kit.pid), time.time()
                time.sleep(window)
                s1, c1, t1 = g.status(), proc_cpu(g.kit.pid), time.time()
                sc = 100 * (s1["counters"]["selfcheck_hash_s"] - s0["counters"]["selfcheck_hash_s"]) / (t1 - t0)
                vals.append({"selfcheck_pp": round(sc, 4), "process_cpu_pp": round(100 * (c1 - c0) / (t1 - t0), 3),
                             "checks": s1["counters"]["local_checks"] - s0["counters"]["local_checks"]})
            sweep[li] = vals
            rows.rep("C_s28_selfcheck_sweep", li, "measured", value=sum(v["selfcheck_pp"] for v in vals) / 3,
                     reps=vals)
            g.close()
        means = [sum(v["selfcheck_pp"] for v in sweep[li]) / 3 for li in (0.1, 0.25, 1.0, 5.0)]
        rows.add("C_s28_selfcheck_cost_decreases_with_interval",
                 "monotone" if all(a >= b for a, b in zip(means, means[1:])) else "not_monotone", value=means[1])
        rows.add("C_s28_selfcheck_pp_at_0.25s", "measured_numeric", value=round(means[1], 4))
    finally:
        hb.stop.set()
        tuf.close()


def part_s(rows, hours=2.0):
    import psutil
    root = tmp_root("S")
    shutil.copy(H.RUNS / "anchor_purechain.json", root / "anchor.json")
    reg = {"kind": "proof", "anchor": str(root / "anchor.json"), "url": "https://purechainnode.com", "confirmations": 2,
           "max_catchup": 5000}
    pol = {"on_failure": "bounded", "registry_interval_s": 10.0, "local_interval_s": 1.0, "max_block_age_s": 60.0,
           "max_offline_s": 3600.0}
    hb = PureChainHB(10.0)
    ch, R, dep = ledger_admin()
    g = Gw(root, "s-soak", pol, reg)
    assert R.register(ch.relayer, ch.approvers[:2], g.gw, 1, g.mh, int(time.time()) + 3 * 86400)["ok"]
    time.sleep(15)
    g.launch(detach=True)
    cfg = {"address": g.addr, "plant_key_hex": g.kit.plant_key.hex(), "extractor_sha256": g.ex_sha, "rate": 2.0,
           "duration_s": hours * 3600, "n_features": len(g.names), "report_s": 60}
    plant = subprocess.Popen(ISO + [PY, str(HERE / "plant_v5.py")], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, cwd=str(HERE))
    plant.stdin.write(json.dumps(cfg).encode())
    plant.stdin.close()
    samples, reports = [], []

    def rd():
        for ln in plant.stdout:
            try:
                reports.append(json.loads(ln))
            except ValueError:
                pass
    threading.Thread(target=rd, daemon=True).start()
    p = psutil.Process(g.kit.pid)
    t0 = time.time()
    c_prev, t_prev = proc_cpu(g.kit.pid), t0
    try:
        while time.time() - t0 < hours * 3600 and plant.poll() is None:
            time.sleep(60)
            try:
                mi = p.memory_full_info()
                c, t = proc_cpu(g.kit.pid), time.time()
                st = g.status() or {}
                samples.append({"t": round(t - t0), "rss_mb": round(mi.rss / 1e6, 1), "uss_mb": round(mi.uss / 1e6, 1),
                                "cpu_pp": round(100 * (c - c_prev) / (t - t_prev), 3), "state": st.get("state"),
                                "state_writes": st.get("state_writes"), "reads": (st.get("reader") or {}).get("reads"),
                                "load": H.load_avg()})
                c_prev, t_prev = c, t
            except psutil.NoSuchProcess:
                samples.append({"t": round(time.time() - t0), "dead": True})
                break
        plant.wait(timeout=300)
    finally:
        evs = g.sink.since(t0, g.kit.gw)
        g.close()
        hb.stop.set()
    alive = not any(s.get("dead") for s in samples)
    tot = {k: sum(r.get(k, 0) for r in reports) for k in ("ok", "degraded", "unavailable", "error")}
    n = max(1, sum(tot.values()))
    rss = [s["rss_mb"] for s in samples if "rss_mb" in s]
    sw = [s["state_writes"] for s in samples if s.get("state_writes")]
    w_per_h = None
    if len(sw) >= 2:
        w_per_h = ((sw[-1]["reader"] + sw[-1]["release"]) - (sw[0]["reader"] + sw[0]["release"])) / \
            ((samples[-1]["t"] - samples[0]["t"]) / 3600)
    rows.add("S_soak_supervisor_alive", "alive" if alive else "died", value=round((time.time() - t0) / 3600, 3))
    rows.add("S_soak_rss_growth_mb", "measured_numeric", value=round(rss[-1] - rss[min(5, len(rss) - 1)], 1)
             if rss else None)
    rows.add("S_soak_unavailable_fraction", "measured_numeric", value=round(tot["unavailable"] / n, 5), totals=tot)
    rows.add("S_soak_state_writes_per_hour", "measured_numeric", value=None if w_per_h is None else round(w_per_h, 1))
    rows.append({"cell": "S_soak_samples", "samples": samples, "plant_reports": reports[-200:],
                 "events": [(round(e["t_recv"] - t0, 1), e["code"]) for e in evs if e.get("kind") != "hb"][:300],
                 "heartbeats_sent": hb.sent, "heartbeat_errors": hb.errors})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True)
    ap.add_argument("--backend", default="tuf")
    ap.add_argument("--hours", type=float, default=2.0)
    a = ap.parse_args()
    t0, h0 = time.time(), H.host_info()
    rows = H.Rows()
    name = a.part
    if a.part == "G":
        part_g(rows)
    elif a.part == "M":
        part_m(rows)
    elif a.part == "A":
        part_a(rows, a.backend)
        name = f"A_{a.backend}"
    elif a.part == "C":
        part_c(rows)
    elif a.part == "S":
        part_s(rows, a.hours)
    H.write(f"harness_v5_{name}", rows, {"part": a.part, "backend": a.backend}, t0, h0)


if __name__ == "__main__":
    main()
