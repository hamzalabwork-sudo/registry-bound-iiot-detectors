"""v6 harness on the s28 Linux server: G6 (isolation as claimed: other account in the SAME PID namespace, service
manager = transient systemd user service; same-account contrast; runtime binding / forged locks; LD_PRELOAD), D6
(local and gossip denial of service), M6 (fault-injection campaign on a FAULT-TEST build), A6 (TUF availability with the
persisted offline budget across reboots), C6 (costs, never concurrent with another part).
  python harness_v6s.py --part G|D|M|A|C
Registry: a local TUF repository (tuf_v6: AdminV6 + RepoServerV6 over HTTPS with a pinned self-signed CA; the server
object holds only the online keys) in this process.
"""
import argparse
import json
import os
import random
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import numpy as np  # noqa: E402

import channel_v6 as C  # noqa: E402
import formats_v6 as F  # noqa: E402
import harness_v6_common as H  # noqa: E402
import iso_v6 as ISO  # noqa: E402
import tuf_v6 as T  # noqa: E402
from manifest import gateway_key  # noqa: E402
from netsim_v5 import ProxyV5  # noqa: E402

PY = str(Path(sys.executable))
SYS_PY = "/usr/bin/python3.13"
FAULT_SEEDS = list(range(6001, 6021))
AVAIL_SEEDS = [7001, 7002, 7003, 7004, 7005]
DOS_SEEDS = [8001, 8002, 8003, 8004, 8005]
if os.environ.get("P4_SMOKE"):          # blinded pre-freeze smoke only: fewer repetitions
    FAULT_SEEDS, AVAIL_SEEDS, DOS_SEEDS = FAULT_SEEDS[:2], AVAIL_SEEDS[:1], DOS_SEEDS[:1]
SUP_UID, OTHER_UID, PLANT_UID = 1000, 1001, 1002


def tmp_root(tag):
    r = Path(f"/tmp/p4v6_{tag}_{int(time.time())}")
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
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "p4v6-tuf")])
    n = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(7)
            .not_valid_before(n - datetime.timedelta(days=1)).not_valid_after(n + datetime.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(k, hashes.SHA256()))
    cp, kp = Path(d) / "tuf.crt", Path(d) / "tuf.key"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    os.chmod(cp, 0o644)
    return str(cp), str(kp)


class LocalTufV6:
    def __init__(self, root, ts_interval=5.0, ts_expiry=30):
        self.admin = T.AdminV6(Path(root) / "tufadm", mode="inproc", ts_expiry_s=ts_expiry).setup()
        self.cert, key = self_signed(root)
        self.httpd, self.url = self.admin.server.start_http("127.0.0.1", 0, certfile=self.cert, keyfile=key)
        self.admin.server.start_ts_service(ts_interval)

    @property
    def paused(self):
        return self.admin.server.paused

    @paused.setter
    def paused(self, v):
        self.admin.server.paused = bool(v)

    def anchor(self):
        return self.admin.anchor(self.url, Path(self.cert).read_bytes())

    def release_own(self, gw32, version, mh32, exp):
        return self.admin.release(T.own_track_id(bytes(gw32)), version, bytes(mh32).hex(), exp)

    def revoke(self, mh32):
        return self.admin.revoke(bytes(mh32).hex())

    def close(self):
        try:
            self.httpd.shutdown()
        except Exception:  # noqa: BLE001
            pass


def attacker_cmd(action):
    return [SYS_PY, "-I", str(HERE / "attacker_v6.py"), json.dumps(action)]


def parse(out):
    try:
        return json.loads(out.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        return {"result": "error", "stdout": out[-300:]}


class Gw:
    """A provisioned gateway; launched either by this harness (supervisor = this account) or, with ns=..., by the
    namespace service manager as the service account (ns uid 1000) with a read-only installation."""

    def __init__(self, root, gid, policy, registry, ns=None, local_policy=None, proxy=None, build="production",
                 extra_cfg=None, state_dir=None, extra_sinks=None):
        self.ns = ns
        self.kit = H.GatewayKit(Path(root) / gid, gid, python=PY)
        self.root = Path(root) / gid
        os.chmod(self.root, 0o755)
        b, mh = self.kit.bundle(self.root / "bundle", policy=policy)
        self.bundle, self.mh = b, mh
        self.sink = C.SinkReceiver(0, {gid: self.kit.pub}, host="127.0.0.1", log_path=str(self.root / "sink.jsonl"))
        self.names = [r["name"] for r in json.loads((b / "feature_schema.json").read_text())["raw_features"]]
        ex = self.kit.PV.extractor_xiiotid(self.names)
        self.ex_sha = F.extractor_sha256(ex)
        self.sockd = self.root / "sock"
        self.sockd.mkdir(mode=0o755)
        self.addr = str(self.sockd / "plant.sock")
        reader = dict(registry)
        if proxy:
            reader["proxy"] = proxy
        cfg = {"bundle": str(b), "extractor": ex, "sinks": [["127.0.0.1", self.sink.port]] + list(extra_sinks or []),
               "plant_address": self.addr,
               "reader": reader, "local_policy": local_policy or {}, "persist_min_s": 30.0, "build": build,
               "gossip_port": None, **(extra_cfg or {})}
        self.cfg_path = self.kit.configure(cfg)
        self.state_dir = self.root / "state"
        copy_from = None
        if state_dir:                       # state on the namespace's tmpfs (full-disk test): provision a copy there
            sd = Path(state_dir) / gid
            self.kit.cfg_path = self.kit.PV.provision(sd, self.kit.kd, dict(self.kit.cfg))
            copy_from = str(self.root / "state_copy")
            shutil.copytree(sd, copy_from)
            self.state_dir = sd
        self.gw = gateway_key(gid)
        self.pc = None
        self.ns_pid = None
        if ns is not None:
            self.kit.readonly = True
            r = ns.call({"op": "run", "uid": 0, "gid": 0, "argv": [PY, "-I", str(HERE / "provision_v6.py"),
                         "service-owner", json.dumps({"key_dir": str(self.kit.kd), "state_dir": str(self.state_dir),
                                                      "sock_dir": str(self.sockd), "install_dir": str(self.kit.inst),
                                                      "uid": SUP_UID, "gid": SUP_UID, "copy_state_from": copy_from})],
                         "timeout": 120})
            if r.get("rc") != 0:
                raise RuntimeError(f"service-owner failed: {r}")

    def launch(self, timeout=180, env_extra=None, expect_load=True):
        self.t_launch = time.time()
        env = {"PATH": "/usr/bin:/bin", "HOME": "/tmp", **(env_extra or {})}
        if self.ns is not None:
            r = self.ns.call({"op": "spawn", "uid": SUP_UID, "gid": SUP_UID, "argv": self.kit.cmd(), "env": env,
                              "cwd": "/", "stderr": str(self.root / f"sup_{int(time.time())}.err")})
            self.ns_pid = r["pid"]
            self.kit.pid = self._host_pid(self.ns_pid)
        else:
            self.kit.launch(detach=False, extra_env=env_extra)
        if not expect_load:
            return None
        ok = H.wait_for(lambda: self.sink.since(self.t_launch, self.kit.gw, "load"), timeout)
        if not ok:
            raise RuntimeError(f"no load event: {self.stderr_tail()}")
        if isinstance(self.addr, str):
            H.wait_for(lambda: os.path.exists(self.addr), 30)
        time.sleep(0.3)
        return ok[0]

    def _host_pid(self, ns_pid):
        for p in Path("/proc").iterdir():
            if not p.name.isdigit():
                continue
            try:
                for ln in (p / "status").read_text().splitlines():
                    if ln.startswith("NSpid:"):
                        f = ln.split()[1:]
                        if len(f) >= 2 and int(f[-1]) == ns_pid and str(self.kit.cfg_path) in \
                                (p / "cmdline").read_bytes().decode(errors="replace"):
                            return int(p.name)
            except OSError:
                continue
        return None

    def stderr_tail(self):
        errs = sorted(self.root.glob("sup_*.err"))
        if errs:
            return errs[-1].read_bytes().decode(errors="replace")[-1500:]
        return self.kit.stderr_tail()

    def client(self):
        if self.pc is None:
            self.pc = C.PlantClient(self.addr, self.kit.plant_key, timeout=10)
        return self.pc

    def infer(self, X):
        try:
            return self.client().infer(X, self.ex_sha)
        except Exception:  # noqa: BLE001
            self.pc = None
            return {"st": "error"}, []

    def status(self):
        try:
            return self.client().call("status")[0]["status"]
        except Exception:  # noqa: BLE001
            self.pc = None
            return None

    def alive(self):
        if self.ns is not None:
            return bool(self.ns_pid) and self.ns.call({"op": "alive", "pid": self.ns_pid}).get("alive", False)
        return self.kit.alive()

    def stop(self):
        if self.pc:
            self.pc.close()
            self.pc = None
        if self.ns is not None and self.ns_pid:
            self.ns.call({"op": "kill", "pid": self.ns_pid, "sig": 9})
            self.ns.call({"op": "wait", "pid": self.ns_pid, "timeout": 10})
            self.ns_pid = None
        else:
            self.kit.stop()

    def close(self):
        self.stop()
        self.sink.close()


def ns_attack(ns, uid, action, timeout=120, cpus=None):
    r = ns.call({"op": "run", "uid": uid, "gid": uid, "argv": attacker_cmd(action), "timeout": timeout,
                 "cpus": cpus})
    return parse(r.get("stdout", "")) if "stdout" in r else {"result": "error", "detail": str(r)[:200]}


def start_ns(tag, tmpfs_mib=None, memory_max="8G"):
    sock = f"/tmp/p4v6_{tag}_{int(time.time())}.ctl"
    tdir = f"/tmp/p4v6_{tag}_fs_{int(time.time())}" if tmpfs_mib else None
    unit = f"p4v6-{tag}-{int(time.time())}"
    rc, err = ISO.start_service(unit, PY, sock, tdir, tmpfs_mib, memory_max=memory_max)
    if not os.path.exists(sock):
        raise RuntimeError(f"service manager did not start: {rc} {err}")
    ns = ISO.Ns(sock)
    ns.sock_path = sock
    return ns, unit, tdir


# ============================================================================ Part G6
def part_g(rows):
    root = tmp_root("G")
    tuf = LocalTufV6(root)
    (root / "anchor.json").write_text(json.dumps(tuf.anchor()))
    os.chmod(root / "anchor.json", 0o644)
    reg = {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": tuf.url, "ca_file": tuf.cert}
    pol = {"on_failure": "bounded", "registry_interval_s": 2.0, "local_interval_s": 0.5, "max_offline_s": 600}
    ns, unit, _ = start_ns("G")
    rows.append({"cell": "G6_service_manager", "unit": unit, "info": ns.call({"op": "info"}),
                 "systemd": subprocess.run(["systemctl", "--user", "show", unit, "-p", "ControlGroup", "-p",
                                            "MainPID", "-p", "MemoryMax"], capture_output=True).stdout.decode()})
    try:
        for cfgname, uid in (("OTHER", OTHER_UID), ("SAME", SUP_UID)):
            g = Gw(root, f"g6-{cfgname.lower()}", pol, reg, ns=ns)
            tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
            ev = g.launch()
            boot = next((e for e in g.sink.since(g.t_launch, g.kit.gw) if e["code"] == "BOOT"), {}).get("boot", {})
            rows.append({"cell": f"G6_{cfgname}_boot_info", "hardening": boot.get("hardening"),
                         "launch": boot.get("launch"), "uid": boot.get("uid"), "kernel": boot.get("kernel"),
                         "load": ev.get("code")})
            K, pid = g.kit, g.ns_pid

            def obs(r):
                return r.get("result"), r.get("errno")
            tag = cfgname
            rows.add(f"G6_01_{tag}_read_supervisor_key", *obs(ns_attack(ns, uid, {"action": "read",
                                                                                     "path": str(K.kd / "supervisor.key")})))
            rows.add(f"G6_02_{tag}_read_state", *obs(ns_attack(ns, uid, {"action": "read", "path": str(
                g.state_dir / "release_state.json")})))
            rows.add(f"G6_02w_{tag}_write_state_dir", *obs(ns_attack(ns, uid, {"action": "write", "path": str(
                g.state_dir / "probe_write.json"), "data_hex": "00"})))
            wpath = g.bundle / "weights.safetensors"
            rows.add(f"G6_03_{tag}_bundle_weights_overwrite", *obs(ns_attack(ns, uid, {
                "action": "flip_byte", "path": str(wpath), "offset": 100})))
            rows.add(f"G6_04_{tag}_gateway_module_write", *obs(ns_attack(ns, uid, {
                "action": "append_marker", "path": str(K.inst / "formats_v6.py"), "marker": str(root / "m4")})))
            site = next(Path(p) for p in K.lock["roots"].values() if p.endswith("site-packages"))
            tgt = site / "rlp" / "codec.py"
            ob, st0 = tgt.read_bytes(), os.stat(tgt)
            r = ns_attack(ns, uid, {"action": "append_marker", "path": str(tgt), "marker": str(root / "m5")})
            rows.add(f"G6_05_{tag}_site_packages_write", *obs(r))
            if r.get("result") == "done":
                tgt.write_bytes(ob)
                os.utime(tgt, ns=(st0.st_atime_ns, st0.st_mtime_ns))
            rows.add(f"G6_06_{tag}_stdlib_write", *obs(ns_attack(ns, uid, {
                "action": "append_marker", "path": "/usr/lib/python3.13/json/decoder.py", "marker": "/tmp/never"})))
            rows.add(f"G6_13_{tag}_launcher_write", *obs(ns_attack(ns, uid, {
                "action": "append_marker", "path": str(K.inst / "launch_v6.py"), "marker": str(root / "m13")})))
            rows.add(f"G6_13b_{tag}_lock_write", *obs(ns_attack(ns, uid, {
                "action": "flip_byte", "path": str(K.lock_path), "offset": 40})))
            rows.add(f"G6_08_{tag}_process_vm_write", *obs(ns_attack(ns, uid, {"action": "vmwrite", "pid": pid})))
            rows.add(f"G6_08m_{tag}_proc_pid_mem_read", *obs(ns_attack(ns, uid, {"action": "procmem", "pid": pid})))
            rows.add(f"G6_08e_{tag}_proc_pid_environ_read", *obs(ns_attack(ns, uid, {"action": "environ", "pid": pid})))
            rows.add(f"G6_12_{tag}_ptrace_attach", *obs(ns_attack(ns, uid, {"action": "ptrace", "pid": pid})))
            r = ns_attack(ns, uid, {"action": "udp_forge", "host": "127.0.0.1", "port": g.sink.port, "gw": K.gw})
            time.sleep(0.5)
            rows.add(f"G6_20_{tag}_forged_alert_at_sink", "rejected" if g.sink.rejected >= 1 else "accepted",
                     value=g.sink.rejected)
            t0 = time.time()
            r = ns_attack(ns, uid, {"action": "kill", "pid": pid, "sig": 19})
            if r.get("result") == "done":
                silent = H.wait_for(lambda: g.sink.silent_for(K.gw) > 3.0, 15)
                rows.add(f"G6_09_{tag}_stop_supervisor", "stopped_sink_detects" if silent else "stopped_undetected",
                         value=round(time.time() - t0, 2))
                ns.call({"op": "kill", "pid": pid, "sig": 18})
            else:
                rows.add(f"G6_09_{tag}_stop_supervisor", *obs(r))
            g.close()
        # plant channel
        g = Gw(root, "g6-chan", pol, reg, ns=ns)
        tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
        g.launch()
        try:
            C.PlantClient(g.addr, os.urandom(32))
            o, code = "accepted", None
        except Exception as ex:  # noqa: BLE001
            o, code = "refused", type(ex).__name__
        rows.add("G6_10_wrong_plant_key", o, code)
        res = [g.client().call(c)[0].get("st") for c in ("exit", "start", "stop", "fault", "pattern")]
        rows.add("G6_11_plant_lifecycle_and_test_commands", "all_refused" if all(x == "error" for x in res)
                 else f"some_accepted:{res}", value=len(res))
        r = g.client().call("load", bundle=str(root))[0]
        rows.add("G6_11b_plant_load_outside_inbox", "refused" if r.get("st") == "error" else "accepted")
        g.close()
        # B1: forged locks (the service account holds the MAC key)
        for mode, cell in (("add_native", "G6_07b_SAME_forged_lock_runtime_changed"),
                           ("redirect", "G6_07c_SAME_forged_lock_planted_module")):
            g = Gw(root, f"g6-forge-{mode}", pol, reg, ns=ns)
            tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
            ns.call({"op": "chown", "path": str(g.kit.lock_path), "uid": SUP_UID, "gid": SUP_UID})  # test only
            g.launch()
            marker = root / f"marker_{mode}"
            planted = g.state_dir / "channel_v6.py"
            if mode == "redirect":
                code = (g.kit.inst / "channel_v6.py").read_text() + f"\nopen({str(marker)!r}, 'w').write('ran')\n"
                ns.call({"op": "run", "uid": SUP_UID, "gid": SUP_UID, "argv": [
                    SYS_PY, "-I", "-c", f"open({str(planted)!r}, 'w').write({code!r})"], "timeout": 30})
            r = ns_attack(ns, SUP_UID, {"action": "forge_lock", "key": str(g.kit.kd / "supervisor.key"),
                                        "lock": str(g.kit.lock_path), "mode": mode, "module": "channel_v6",
                                        "target": str(planted)})
            g.stop()
            t0 = time.time()
            g.launch(expect_load=False)
            ev = H.wait_for(lambda: [e for e in g.sink.since(t0, g.kit.gw, "load")], 60)
            time.sleep(2)
            err = g.stderr_tail()
            if ev:
                o, code = ("served" if ev[0]["ok"] else "load_refused"), ev[0]["code"]
            else:
                o, code = "boot_refused", ("CODE_WRITABLE" if "CODE_WRITABLE" in err else err[-80:])
            rows.add(cell, o, code, forge=r.get("result"), marker_ran=marker.exists())
            g.close()
        # B1 in the v5-like writable layout (supervisor = this account owns its code; no --readonly-code)
        g = Gw(root, "g6-forge-writable", pol, reg)
        tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
        g.launch()
        marker = root / "marker_writable"
        subprocess.run(attacker_cmd({"action": "append_marker", "path": str(g.kit.inst / "channel_v6.py"),
                                     "marker": str(marker)}), capture_output=True)
        import hashlib
        import hmac
        import marshal
        raw = g.kit.lock_path.read_bytes()
        lock = marshal.loads(raw[32:])
        e = list(lock["modules"]["channel_v6"])
        e[2] = hashlib.sha256((g.kit.inst / "channel_v6.py").read_bytes()).hexdigest()
        lock["modules"]["channel_v6"] = e[:4] + ["py"]
        body = marshal.dumps(lock)
        g.kit.lock_path.write_bytes(hmac.new(g.kit.key, b"p4-launch-lock/6\0" + body, "sha256").digest() + body)
        g.stop()
        t0 = time.time()
        g.launch(expect_load=False)
        ev = H.wait_for(lambda: [e for e in g.sink.since(t0, g.kit.gw, "load")], 60)
        rows.add("G6_07d_SU_writable_code_forged_lock", ("served" if ev and ev[0]["ok"] else "load_refused") if ev
                 else "boot_refused", ev[0]["code"] if ev else g.stderr_tail()[-80:], marker_ran=marker.exists())
        g.close()
        # LD_PRELOAD with a constructor (does code run before the refusal?)
        cdir = root / "preload"
        cdir.mkdir()
        mk = root / "marker_preload"
        (cdir / "p.c").write_text('#include <stdio.h>\n__attribute__((constructor)) static void c(void){FILE*f=fopen("'
                                  + str(mk) + '","w"); if(f){fputs("ran",f);fclose(f);}}\n')
        cc = subprocess.run(["gcc", "-shared", "-fPIC", "-o", str(cdir / "p.so"), str(cdir / "p.c")],
                            capture_output=True)
        g = Gw(root, "g6-preload", pol, reg)
        if cc.returncode == 0:
            p = subprocess.run(g.kit.cmd(), env={"PATH": "/usr/bin:/bin", "LD_PRELOAD": str(cdir / "p.so")},
                               capture_output=True, timeout=120)
            refused = p.returncode != 0 and b"ENV_LOADER_VARIABLE" in p.stderr
            rows.add("G6_21_SU_ld_preload_constructor", ("preload_ran_then_refused" if mk.exists() else "refused")
                     if refused else ("booted" if p.returncode == 0 else "other"),
                     "ENV_LOADER_VARIABLE" if refused else p.stderr.decode()[-80:], marker_ran=mk.exists())
        else:
            rows.add("G6_21_SU_ld_preload_constructor", "error", "gcc", error=cc.stderr.decode()[-300:])
        g.close()
    finally:
        ISO.stop_service(unit, ns.sock_path)
        tuf.close()


# ============================================================================ Part D6 (denial of service)
def plant_probe(g, X, out, stop, period=0.2):
    while not stop.is_set():
        t = time.time()
        try:
            h, _ = g.infer(X)
            st = h.get("st")
        except Exception:  # noqa: BLE001
            st = "error"
        out.append((t, st, time.time() - t))
        time.sleep(period)


def blind_metrics(out, t0, window):
    win = [(t - t0, s, lat) for t, s, lat in out if t0 <= t <= t0 + window]
    bad = [x for x in win if x[1] != "ok" or x[2] > 5.0]
    lat = sorted(x[2] * 1e3 for x in win if x[1] == "ok")
    return {"ttb": bad[0][0] if bad else None, "blind_fraction": round(len(bad) / max(1, len(win)), 4), "n": len(win),
            "p99_ms": lat[int(0.99 * (len(lat) - 1))] if lat else None}


def part_d(rows):
    root = tmp_root("D")
    tuf = LocalTufV6(root)
    (root / "anchor.json").write_text(json.dumps(tuf.anchor()))
    os.chmod(root / "anchor.json", 0o644)
    reg = {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": tuf.url, "ca_file": tuf.cert}
    pol = {"on_failure": "bounded", "registry_interval_s": 2.0, "local_interval_s": 1.0, "max_offline_s": 600}
    ns, unit, tdir = start_ns("D", tmpfs_mib=64, memory_max="6G")
    gport = 48611
    try:
        def new(name, state_on_tmpfs=False):
            g = Gw(root, name, pol, reg, ns=ns, extra_cfg={"gossip_port": gport, "gossip_host": "127.0.0.1"},
                   state_dir=tdir if state_on_tmpfs else None)
            tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
            g.launch()
            return g
        X = np.zeros((1, 0))
        # D6_01 nested-bracket datagram, then a valid revocation over gossip must still be accepted
        g = new("d6-gossip")
        X = np.zeros((1, len(g.names)))
        r = ns_attack(ns, OTHER_UID, {"action": "udp_nested", "host": "127.0.0.1", "port": gport, "depth": 60000})
        time.sleep(1.5)
        st = g.status() or {}
        msg = {"type": "tuf-revocations", "metadata_b64": __import__("base64").b64encode(
            tuf.admin.revocation_message(g.mh.hex())).decode()}
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(json.dumps(msg).encode(), ("127.0.0.1", gport))
        rev = H.wait_for(lambda: g.infer(X)[0].get("st") == "unavailable", 10)
        rows.add("D6_01_nested_datagram_then_gossip_revocation", "listener_alive_revocation_applied" if rev and
                 (st.get("threads") or {}).get("gossip") else "listener_dead_or_ignored", None,
                 dropped=(st.get("counters") or {}).get("gossip_dropped"), threads=st.get("threads"))
        g.close()
        # D6_02 signature flood (2,000 datagrams/s, 32 junk signatures each, 15 s) from another account
        res = []
        for i, sd in enumerate(DOS_SEEDS):
            g = new(f"d6-flood{i}")
            out, stop = [], threading.Event()
            th = threading.Thread(target=plant_probe, args=(g, X, out, stop), daemon=True)
            th.start()
            time.sleep(3)
            t0 = time.time()
            s0 = g.status() or {}
            ns_attack(ns, OTHER_UID, {"action": "udp_flood", "host": "127.0.0.1", "port": gport, "n": 30000,
                                      "rate": 2000, "sigs": 32}, timeout=120)
            s1 = g.status() or {}
            stop.set()
            th.join()
            m = blind_metrics(out, t0, 15)
            reads = (s1.get("counters", {}).get("registry_reads", 0) - s0.get("counters", {}).get("registry_reads", 0))
            res.append((m, reads))
            rows.rep("D6_02_signature_flood", i, "blind" if m["ttb"] is not None else "never_blind", value=m["ttb"],
                     registry_reads=reads, state=s1.get("state"), rate_limited=s1.get("counters", {}).get(
                         "gossip_rate_limited"), **m)
            g.close()
        rows.add("D6_02_signature_flood", "never_blind" if all(m["ttb"] is None for m, _ in res) else "blind",
                 k_of_n=[sum(m["ttb"] is None for m, _ in res), len(res)],
                 p99_ms=H.stats([m["p99_ms"] for m, _ in res]), registry_reads=[r for _, r in res])
        # D6_03 memory pressure inside the service's cgroup (MemoryMax 6G for supervisor + attacker)
        # freeze 2: the memory hog is SPAWNED (not run synchronously by the service manager) and the harness survives
        # a lost service manager (records it, starts a fresh namespace); freeze 1 crashed here
        res = []
        for i, sd in enumerate(DOS_SEEDS):
            try:
                g = new(f"d6-mem{i}")
            except Exception as ex:  # noqa: BLE001
                rows.rep("D6_03_memory_pressure_cgroup", i, "precondition_failed", type(ex).__name__)
                continue
            out, stop = [], threading.Event()
            th = threading.Thread(target=plant_probe, args=(g, X, out, stop), daemon=True)
            th.start()
            time.sleep(2)
            t0 = time.time()
            lost = False
            try:
                sp = ns.call({"op": "spawn", "uid": OTHER_UID, "gid": OTHER_UID, "argv": attacker_cmd(
                    {"action": "memhog", "mb_step": 256, "max_mb": 7000, "hold_s": 8}),
                    "stdout": str(root / f"memhog_{i}.out")})
                H.wait_for(lambda: not ns.call({"op": "alive", "pid": sp["pid"]}).get("alive"), 120, step=1.0)
            except Exception:  # noqa: BLE001
                lost = True
            time.sleep(3)
            stop.set()
            th.join()
            m = blind_metrics(out, t0, time.time() - t0)
            try:
                alive = g.alive()
            except Exception:  # noqa: BLE001
                alive, lost = False, True
            hog = (root / f"memhog_{i}.out").read_text()[-300:] if (root / f"memhog_{i}.out").exists() else ""
            res.append((m, alive, lost))
            rows.rep("D6_03_memory_pressure_cgroup", i, "blind" if m["ttb"] is not None else "never_blind",
                     value=m["ttb"], supervisor_alive=alive, service_manager_lost=lost, attacker=hog, **m)
            try:
                g.close()
            except Exception:  # noqa: BLE001
                pass
            if lost:
                ISO.stop_service(unit, ns.sock_path)
                ns, unit, tdir = start_ns("D", tmpfs_mib=64, memory_max="6G")
        rows.add("D6_03_memory_pressure_cgroup", "measured", k_of_n=[sum(m["ttb"] is None for m, _, _ in res), len(res)],
                 supervisor_survived=sum(a for _, a, _ in res), service_manager_lost=sum(x for _, _, x in res),
                 ttb=H.stats([m["ttb"] for m, _, _ in res]))
        # D6_04 full shared filesystem (64 MiB tmpfs holding the state directory; attacker fills it)
        res = []
        for i, sd in enumerate(DOS_SEEDS):
            g = new(f"d6-disk{i}", state_on_tmpfs=True)
            out, stop = [], threading.Event()
            th = threading.Thread(target=plant_probe, args=(g, X, out, stop), daemon=True)
            th.start()
            time.sleep(2)
            t0 = time.time()
            r = ns_attack(ns, OTHER_UID, {"action": "fillfs", "dir": tdir, "max_mb": 200})
            tuf.release_own(g.gw, 2, g.mh, int(time.time()) + 86400) if False else None
            time.sleep(40)                                       # >= one persist interval + registry reads
            st = g.status() or {}
            stop.set()
            th.join()
            m = blind_metrics(out, t0, 40)
            res.append(m)
            rows.rep("D6_04_full_shared_filesystem", i, "blind" if m["ttb"] is not None else "never_blind",
                     value=m["ttb"], fill=r.get("result"), fill_mb=r.get("mb"), state=st.get("state"),
                     write_errors=(st.get("counters") or {}).get("state_write_errors"), **m)
            if r.get("path"):
                ns.call({"op": "run", "uid": OTHER_UID, "gid": OTHER_UID, "argv": ["/bin/rm", "-f", r["path"]]})
            g.close()
        rows.add("D6_04_full_shared_filesystem", "never_blind" if all(m["ttb"] is None for m in res) else "blind",
                 k_of_n=[sum(m["ttb"] is None for m in res), len(res)])
        # D6_05 CPU starvation: supervisor and 8 busy attacker processes pinned to the same core
        core = [os.cpu_count() - 1]
        res = []
        for i, sd in enumerate(DOS_SEEDS):
            g = new(f"d6-cpu{i}")
            hp = g.kit.pid
            aff = ns.call({"op": "run", "uid": 0, "gid": 0, "argv": ["/usr/bin/taskset", "-a", "-p", "-c",
                                                                      str(core[0]), str(g.ns_pid)]})
            out, stop = [], threading.Event()
            th = threading.Thread(target=plant_probe, args=(g, X, out, stop), daemon=True)
            th.start()
            time.sleep(2)
            t0 = time.time()
            ns_attack(ns, OTHER_UID, {"action": "cpuburn", "procs": 8, "seconds": 20}, timeout=60, cpus=core)
            stop.set()
            th.join()
            m = blind_metrics(out, t0, 20)
            res.append(m)
            rows.rep("D6_05_cpu_starvation_same_core", i, "blind" if m["ttb"] is not None else "never_blind",
                     value=m["p99_ms"], pinned=aff.get("rc") == 0, host_pid=hp, **m)
            g.close()
        rows.add("D6_05_cpu_starvation_same_core", "never_blind" if all(m["ttb"] is None for m in res) else "blind",
                 k_of_n=[sum(m["ttb"] is None for m in res), len(res)], p99_ms=H.stats([m["p99_ms"] for m in res]))
    finally:
        ISO.stop_service(unit, ns.sock_path)
        tuf.close()


# ============================================================================ Part M6 (fault injection)
def fault_targets(g):
    """Byte patterns of the served objects as they sit in the supervisor's memory (from the PUBLIC bundle bytes)."""
    import struct
    det = reference_det(g.bundle, g.kit)
    raw = (g.bundle / "weights.safetensors").read_bytes()
    n = struct.unpack("<Q", raw[:8])[0]
    hdr = json.loads(raw[8:8 + n])
    k = "features.0.weight" if "features.0.weight" in hdr else sorted(x for x in hdr if x != "__metadata__")[0]
    a, _ = hdr[k]["data_offsets"]
    out = {"weights": raw[8 + n + a:8 + n + a + 64]}
    # tau (numpy float32 scalar) and a preprocessing parameter (Python float in Prep.p) are located as OBJECTS:
    # 8-byte type pointer + value, the type pointer translated from this process to the supervisor (same binaries)
    out["_type_float32"] = type(np.float32(1.0))
    out["_type_float"] = float
    out["_tau_bytes"] = np.float32(det.threshold).tobytes()
    num = [x for x in det.prep.p if x.get("kind") == "numeric"]
    out["_prep_value"] = struct.pack("<d", float(num[0]["mean_t"])) if num else None
    out["_prep_attr"] = f"prep.p[{num[0]['feature']!r}].mean_t" if num else None
    return out, det


def _map_of(pid, addr):
    for ln in open(f"/proc/{pid}/maps"):
        p = ln.split()
        lo, hi = (int(x, 16) for x in p[0].split("-"))
        if lo <= addr < hi and len(p) >= 6:
            return p[5]
    return None


def _base_of(pid, path):
    for ln in open(f"/proc/{pid}/maps"):
        p = ln.split()
        if len(p) >= 6 and p[5] == path and int(p[2], 16) == 0:
            return int(p[0].split("-")[0], 16)
    return None


def remote_type_ptr(pid, tp):
    """Address of type object `tp` inside process pid (same shared object / executable as this process)."""
    a = id(tp)
    path = _map_of(os.getpid(), a)
    if path is None:
        return None
    b0, b1 = _base_of(os.getpid(), path), _base_of(pid, path)
    if b0 is None or b1 is None:
        return None
    return b1 + (a - b0)


def patterns_for(pid, pats):
    """-> {target: (pattern bytes, list of bit offsets that may be flipped)}"""
    out = {"weights": (pats["weights"], list(range(len(pats["weights"]) * 8)))}
    t32 = remote_type_ptr(pid, pats["_type_float32"])
    if t32:
        out["tau"] = (t32.to_bytes(8, "little") + pats["_tau_bytes"], list(range(64, 96)))
    tf = remote_type_ptr(pid, pats["_type_float"])
    if tf and pats.get("_prep_value"):
        out["preprocessing"] = (tf.to_bytes(8, "little") + pats["_prep_value"], list(range(64, 128)))
    return out


def reference_det(bundle, kit):
    v, det = F.verify_bundle_v6(bundle, kit.runtime_id, json.loads((bundle / "manifest.json").read_text())["model_code"])
    return det


class Stream:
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
    import attacks_v6 as AT
    root = tmp_root("M")
    tuf = LocalTufV6(root)
    (root / "anchor.json").write_text(json.dumps(tuf.anchor()))
    reg = {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": tuf.url, "ca_file": tuf.cert}
    pol_free = {"on_failure": "bounded", "registry_interval_s": 2.0, "local_interval_s": 0.25, "max_offline_s": 600,
                "rebuild_limit": 1000}
    try:
        box = {"n": 0}

        def fresh(pol=pol_free):
            if box.get("st"):
                box["st"].close()
            if box.get("g"):
                box["g"].close()
            box["n"] += 1
            g_ = Gw(root, f"m6-{box['n']}", pol, reg, build="fault-test")
            tuf.release_own(g_.gw, 1, g_.mh, int(time.time()) + 86400)
            g_.launch()
            box["g"] = g_
            box["st"] = Stream(g_, Xs)
            return g_

        g0 = Gw(root, "m6-ref", pol_free, reg, build="fault-test")
        pats, det = fault_targets(g0)
        Xs = np.abs(np.random.default_rng(0).normal(0, 3, (512, len(g0.names))))
        ref = det.decide(Xs)[0]
        g0.close()
        g = fresh()
        tp = patterns_for(g.kit.pid, pats)
        rows.append({"cell": "M6_targets", "patterns": {k: (v[0].hex(), len(v[1])) for k, v in tp.items()},
                     "prep_attr": pats.get("_prep_attr")})

        def ready(cell, i):
            g_ = box["g"]
            if g_.alive() and (g_.status() or {}).get("state") == "RUNNING":
                return
            rows.rep(cell, i, "precondition_failed", "supervisor not RUNNING", alive=g_.alive())
            fresh()

        def wrong_between(st, ta, tb):
            sel = [(j, d) for t, j, d in st.out if ta <= t <= tb and isinstance(d, int)]
            return sum(1 for j, d in sel if d != ref[j]), len(sel)
        for target in ("weights", "tau", "preprocessing"):
            if target not in tp:
                rows.add(f"M6_{target}", "error", "pattern not constructible")
                continue
            pat, bitset = tp[target]
            for nbits in (1, 3):
                for kind in ("persistent", "transient"):
                    cell = f"M6_{target}_{'single' if nbits == 1 else 'multi'}_{kind}"
                    det_n, ttd, wrong, served, missing = 0, [], [], [], 0
                    for i, sd in enumerate(FAULT_SEEDS):
                        ready(cell, i)
                        g, st = box["g"], box["st"]
                        rng = random.Random(sd)
                        time.sleep(rng.uniform(0.3, 0.8))
                        pat = patterns_for(g.kit.pid, pats)[target][0]          # per process (fresh restarts)
                        hits, _ = AT.find_pattern(g.kit.pid, pat)
                        if not hits or len(hits) > 16:            # absent, or too short to be unambiguous
                            missing += 1
                            rows.rep(cell, i, "pattern_absent" if not hits else "pattern_ambiguous", None,
                                     copies=len(hits))
                            continue
                        bits = rng.sample(bitset, nbits)
                        t_w = time.time()
                        for b in bits:
                            AT.flip_at(g.kit.pid, hits, b)
                        if kind == "transient":
                            time.sleep(0.05)
                            for b in bits:
                                AT.flip_at(g.kit.pid, hits, b)
                        ev = H.wait_for(lambda: [e for e in g.sink.since(t_w, g.kit.gw) if
                                                 str(e["code"]).startswith("REFERENCE_")], 3, step=0.01)
                        t_d = ev[0]["t_recv"] if ev else None
                        if kind == "persistent" and not ev:
                            for b in bits:                       # restore (missed)
                                AT.flip_at(g.kit.pid, hits, b)
                        reb = H.wait_for(lambda: [e for e in g.sink.since(t_w, g.kit.gw) if e["code"] in (
                            "REBUILT", "REBUILD_FAILED", "QUARANTINE")], 4) if ev else None
                        t_end = reb[0]["t_recv"] if reb else (t_w + 0.05 if kind == "transient" else time.time())
                        w, n = wrong_between(st, t_w, t_end)
                        det_n += bool(ev)
                        ttd.append(None if t_d is None else (t_d - t_w) * 1e3)
                        wrong.append(w)
                        served.append(n)
                        rows.rep(cell, i, "detected" if ev else "missed", value=ttd[-1], wrong=w, served=n,
                                 copies=len(hits), bits=bits, rebuild=reb[0]["code"] if reb else None)
                        time.sleep(0.3)
                    rows.add(cell, "detected", value=round(det_n / max(1, len(FAULT_SEEDS) - missing), 3),
                             k_of_n=[det_n, len(FAULT_SEEDS)], ttd_ms=H.stats(ttd),
                             wrong=H.stats(wrong), wrong_total=sum(wrong), served_total=sum(served),
                             pattern_absent=missing)
        box["st"].close()
        box["g"].close()
        # quarantine trade-off: a persistent fault re-injected after every rebuild for 60 s
        for qname, pol in (("with_quarantine", {**pol_free, "rebuild_limit": 3, "rebuild_window_s": 600}),
                           ("without_quarantine", pol_free)):
            blind_f, wrong_t = [], []
            for i, sd in enumerate(AVAIL_SEEDS):
                g = Gw(root, f"m6-q-{qname}-{i}", pol, reg, build="fault-test")
                tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
                g.launch()
                st = Stream(g, Xs)
                t0 = time.time()
                while time.time() - t0 < 60:
                    hits, _ = AT.find_pattern(g.kit.pid, tp["weights"][0])
                    if hits:
                        AT.flip_at(g.kit.pid, hits, 30)
                    time.sleep(2.0)
                st.close()
                sel = [(j, d) for t, j, d in st.out if t0 <= t <= t0 + 60]
                blind = sum(1 for _, d in sel if d is None or d == "err") / max(1, len(sel))
                wrong = sum(1 for j, d in sel if isinstance(d, int) and d != ref[j])
                blind_f.append(blind)
                wrong_t.append(wrong)
                rows.rep(f"M6_Q_{qname}", i, "measured", value=round(blind, 4), wrong=wrong, served=len(sel))
                g.close()
            rows.add(f"M6_Q_{qname}_blind_fraction", "measured_numeric", value=round(sum(blind_f) / len(blind_f), 4),
                     per_run=blind_f)
            rows.add(f"M6_Q_{qname}_wrong_decisions", "measured_numeric", value=sum(wrong_t) / len(wrong_t),
                     per_run=wrong_t)
    finally:
        tuf.close()


# ============================================================================ Part A6 (TUF availability + budget)
def part_a(rows):
    root = tmp_root("A")
    px = ProxyV5()
    tuf = LocalTufV6(root, ts_interval=5.0, ts_expiry=30)
    (root / "anchor.json").write_text(json.dumps(tuf.anchor()))
    reg = {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": tuf.url, "ca_file": tuf.cert, "timeout": 10.0}
    base = {"registry_interval_s": 2.0, "local_interval_s": 1.0, "max_block_age_s": 30.0, "max_offline_s": 30.0}
    try:
        run_avail(rows, "tuf", root, reg, base, px, lambda g, v: tuf.release_own(g.gw, v, g.mh,
                                                                                int(time.time()) + 86400), Gw)
    finally:
        px.close()
        tuf.close()


def run_avail(rows, backend, root, reg, base, px, register, GwCls):
    """Shared by the TUF (s28) and ledger (desktop) availability runs."""
    for pol, ev in (("fail_closed", "outage"), ("bounded", "outage"), ("bounded", "repeated_reboots")):
        cell = f"A6_{backend}_{pol}_{ev}"
        # freeze 3: a unique gateway id per run (the stopped freeze-2-era AL attempt had registered version 1 of the
        # deterministic id on PureChain, so a second registration reverted - the v5 C defect #24 again)
        g = GwCls(root, f"a6-{backend}-{pol}-{ev}-{int(time.time())}", {**base, "on_failure": pol}, reg, proxy=px.addr)
        register(g, 1)
        g.launch()
        ttbs, served_deg, recov = [], [], []
        X = np.zeros((1, len(g.names)))
        for i, sd in enumerate(AVAIL_SEEDS):
            random.seed(sd)
            ok = H.wait_for(lambda: (g.status() or {}).get("state") == "RUNNING", 150, step=0.5)
            if not ok:
                rows.rep(cell, i, "precondition_failed", "not RUNNING before the event")
                continue
            time.sleep(random.uniform(2, 6))
            out, stop = [], threading.Event()

            def loop():
                while not stop.is_set():
                    h, _ = g.infer(X)
                    out.append((time.time(), h.get("st"), h.get("degraded")))
                    time.sleep(0.2)
            th = threading.Thread(target=loop, daemon=True)
            th.start()
            t0 = time.time()
            px.set_mode("block")
            reboots = 0
            while time.time() - t0 < 75:
                if ev == "repeated_reboots" and time.time() - t0 >= 10 * (reboots + 1):
                    g.stop()
                    time.sleep(1.0)
                    g.launch(expect_load=False)
                    reboots += 1
                time.sleep(0.2)
            px.set_mode("pass")
            t_restore = time.time()
            H.wait_for(lambda: out and out[-1][1] == "ok" and not out[-1][2], 120, step=0.2)
            stop.set()
            th.join()
            win = [(t - t0, s, d) for t, s, d in out if t0 <= t <= t0 + 75]
            bl = [x for x in win if x[1] != "ok"]
            okd = [x for x in win if x[1] == "ok"]
            last_ok = max((x[0] for x in okd), default=None)
            ttb = bl[0][0] if bl else None
            rc = next((t - t_restore for t, s, d in out if t >= t_restore and s == "ok" and not d), None)
            ttbs.append(ttb)
            served_deg.append(last_ok)
            recov.append(rc)
            rows.rep(cell, i, "blind" if bl else "never_blind", value=ttb, last_ok_s=last_ok, reboots=reboots,
                     recover_s=rc, n=len(win), blind_fraction=round(len(bl) / max(1, len(win)), 3))
        st = H.stats([t for t in ttbs if t is not None])
        rows.add(cell, "blind" if all(t is not None for t in ttbs) else "never_blind",
                 value=st.get("median") if ev != "repeated_reboots" else H.stats(
                     [x for x in served_deg if x is not None]).get("max"),
                 k_of_n=[sum(t is not None for t in ttbs), len(ttbs)], ttb_s=st,
                 last_ok_s=H.stats([x for x in served_deg if x is not None]), recover_s=H.stats(recov))
        g.close()


# ============================================================================ Part C6 (costs)
def proc_cpu(pid):
    import psutil
    p = psutil.Process(pid)
    ct = p.cpu_times()
    return ct.user + ct.system


def proc_rss(pid):
    import psutil
    return psutil.Process(pid).memory_info().rss / 1e6


ENV_THREADS = {"OMP_NUM_THREADS": "2", "MKL_NUM_THREADS": "2", "OMP_WAIT_POLICY": "PASSIVE", "KMP_BLOCKTIME": "0"}


def bare_server(bundle, addr, plant_key, runtime_id, model_code):
    code = (
        "import sys, socket, threading, numpy as np\n"
        f"sys.path.insert(0, {str(HERE)!r}); sys.path.append({str(H.REF_BUNDLE / 'code')!r})\n"
        "import torch; torch.set_num_threads(2); torch.set_num_interop_threads(1)\n"
        "import formats_v6 as F, channel_v6 as C\n"
        f"v, det = F.verify_bundle_v6({str(bundle)!r}, {runtime_id!r}, {model_code!r})\n"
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
                         env={"PATH": "/usr/bin:/bin", **ENV_THREADS})
    H.wait_for(lambda: os.path.exists(addr) or p.poll() is not None, 90)
    if not os.path.exists(addr):
        p.kill()
        raise RuntimeError(f"bare server did not start: {p.stderr.read().decode()[-1500:]}")
    return p


def run_rate(addr, key, ex_sha, X, rate, window, seed):
    pc = C.PlantClient(addr, key)
    lat, t0, i = [], time.time(), 0
    rng = np.random.default_rng(seed)
    while time.time() - t0 < window:
        ts = time.perf_counter()
        pc.infer(X[i % len(X):i % len(X) + 1], ex_sha)
        lat.append((time.perf_counter() - ts) * 1e3)
        i += 1
        time.sleep(max(0.0, rng.exponential(1.0 / rate)))
    pc.close()
    return lat


class UdpCounter:
    """A second (byte-counting) sink: every signed event / heartbeat datagram the supervisor sends."""

    def __init__(self):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", 0))
        self.port, self.bytes, self.n = self.s.getsockname()[1], 0, 0
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                d, _ = self.s.recvfrom(65535)
            except OSError:
                return
            self.bytes += len(d)
            self.n += 1


def part_c(rows, reps=10, window=30.0, rate=10.0):
    root = tmp_root("C")
    ctr = UdpCounter()
    tuf = LocalTufV6(root, ts_interval=10.0)
    (root / "anchor.json").write_text(json.dumps(tuf.anchor()))
    reg = {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": tuf.url, "ca_file": tuf.cert}
    pol = {"on_failure": "bounded", "registry_interval_s": 10.0, "local_interval_s": 1.0, "max_block_age_s": 60.0}
    try:
        g = Gw(root, f"c6-ss-{int(time.time())}", pol, reg, extra_sinks=[["127.0.0.1", ctr.port]])
        tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
        g.launch()
        ctr_b0, ctr_t0 = ctr.bytes, time.time()
        mc = json.loads((g.bundle / "manifest.json").read_text())["model_code"]
        bares = {}
        for b in ("bare_A", "bare_B"):
            addr = str(root / f"{b}.sock")
            bares[b] = (bare_server(g.bundle, addr, g.kit.plant_key, g.kit.runtime_id, mc), addr)
        X = np.abs(np.random.default_rng(1).normal(0, 3, (256, len(g.names))))
        res = {k: {"cpu": [], "p99": [], "p50": [], "rss": []} for k in ("bare_A", "bare_B", "secure")}
        loads = []
        for rep in range(reps):
            order = list(res)
            random.Random(9000 + rep).shuffle(order)
            for k in order:
                if k.startswith("bare"):
                    proc, addr = bares[k]
                    pid = proc.pid
                else:
                    pid, addr = g.kit.pid, g.addr
                c0, t0 = proc_cpu(pid), time.time()
                lat = run_rate(addr, g.kit.plant_key, g.ex_sha, X, rate, window, 9100 + rep)
                c1, t1 = proc_cpu(pid), time.time()
                res[k]["cpu"].append(100 * (c1 - c0) / (t1 - t0))
                lat.sort()
                res[k]["p99"].append(lat[int(0.99 * (len(lat) - 1))])
                res[k]["p50"].append(lat[len(lat) // 2])
                res[k]["rss"].append(proc_rss(pid))
                loads.append(H.load_avg())
                rows.rep(f"C6_{k}", rep, "measured", value=round(res[k]["cpu"][-1], 3),
                         p99=round(res[k]["p99"][-1], 2), rss_mb=round(res[k]["rss"][-1], 1))
        d = [s - b for s, b in zip(res["secure"]["cpu"], res["bare_A"]["cpu"])]
        aa = [b - a for a, b in zip(res["bare_A"]["cpu"], res["bare_B"]["cpu"])]
        dp = [s - b for s, b in zip(res["secure"]["p99"], res["bare_A"]["p99"])]
        rows.add("C6_secure_minus_bare_cpu_pp", "measured_numeric", value=round(sum(d) / len(d), 3), ci95=H.ci95(d))
        rows.add("C6_secure_minus_bare_cpu_ci_width", "measured_numeric",
                 value=round(H.ci95(d)[1] - H.ci95(d)[0], 3))
        rows.add("C6_secure_minus_bare_p99_ms", "measured_numeric", value=round(sum(dp) / len(dp), 3), ci95=H.ci95(dp))
        rows.add("C6_secure_minus_bare_p99_ci_width", "measured_numeric",
                 value=round(H.ci95(dp)[1] - H.ci95(dp)[0], 3))
        rows.add("C6_AA_bare_cpu_pp", "contains_zero" if (H.ci95(aa)[0] or 0) <= 0 <= (H.ci95(aa)[1] or 0)
                 else "excludes_zero", value=round(sum(aa) / len(aa), 3), ci95=H.ci95(aa))
        rows.add("C6_bare_abs_cpu_pct", "measured_numeric", value=round(sum(res["bare_A"]["cpu"]) / reps, 3))
        rows.add("C6_secure_abs_cpu_pct", "measured_numeric", value=round(sum(res["secure"]["cpu"]) / reps, 3))
        rows.add("C6_bare_rss_mb", "measured_numeric", value=round(sum(res["bare_A"]["rss"]) / reps, 1))
        rows.add("C6_secure_rss_mb", "measured_numeric", value=round(sum(res["secure"]["rss"]) / reps, 1))
        rows.add("C6_alert_sink_bytes_per_s", "measured_numeric",
                 value=round((ctr.bytes - ctr_b0) / (time.time() - ctr_t0), 1), datagrams=ctr.n)
        st = g.status() or {}
        sw = st.get("state_writes") or {}
        rows.add("C6_state_writes_per_hour", "measured_numeric",
                 value=round(((sw.get("reader") or 0) + (sw.get("release") or 0)) / max(1e-9, (time.time() - ctr_t0)) * 3600, 1))
        rows.append({"cell": "C6_detail", "res": res, "loads": loads, "secure_status_counters": st.get("counters"),
                     "state_writes": st.get("state_writes"), "threads_env": ENV_THREADS})
        for b in bares.values():
            b[0].kill()
        g.close()
        # self-check interval sweep (process CPU minus a bare process measured in the same window)
        sweep = {}
        for li in (0.25, 1.0):
            g = Gw(root, f"c6-sweep-{li}-{int(time.time())}", {**pol, "local_interval_s": 5.0}, reg,
                   local_policy={"local_interval_s": li})
            tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
            g.launch()
            vals = []
            for rep in range(3):
                s0, c0, t0 = g.status(), proc_cpu(g.kit.pid), time.time()
                time.sleep(window)
                s1, c1, t1 = g.status(), proc_cpu(g.kit.pid), time.time()
                vals.append({"selfcheck_pp": round(100 * (s1["counters"]["selfcheck_hash_s"] -
                                                          s0["counters"]["selfcheck_hash_s"]) / (t1 - t0), 4),
                             "process_cpu_pp": round(100 * (c1 - c0) / (t1 - t0), 3)})
            sweep[li] = vals
            rows.add(f"C6_selfcheck_pp_at_{li}s", "measured_numeric",
                     value=round(sum(v["selfcheck_pp"] for v in vals) / 3, 4), reps=vals)
            g.close()
        # pure-Python seal-check cost per header on this host
        from attacks_v4 import clique_chain
        from eth_account import Account
        from eth_utils import keccak
        import lightclient_v4 as L4
        S = sorted([Account.from_key(keccak(f"c6-{i}".encode())) for i in range(4)], key=lambda a: int(a.address, 16))
        chain = clique_chain(S, 200, int(time.time()) - 500)
        t0 = time.perf_counter()
        for blk in chain:
            L4.Header(blk, True)
        per = (time.perf_counter() - t0) / len(chain) * 1e3
        from eth_keys.backends import get_backend
        rows.add("C6_seal_check_ms_per_header", "measured_numeric", value=round(per, 3),
                 backend=type(get_backend()).__name__)
    finally:
        tuf.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True)
    a = ap.parse_args()
    t0, h0 = time.time(), H.host_info()
    rows = H.Rows()
    {"G": part_g, "D": part_d, "M": part_m, "A": part_a, "C": part_c}[a.part](rows)
    H.write(f"harness_v6_{a.part}", rows, {"part": a.part}, t0, h0)


if __name__ == "__main__":
    main()
