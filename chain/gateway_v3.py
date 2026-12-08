"""Gateway v3 (round-2 triage B1-B6): the trusted supervisor SERVES every decision from its own verified copy.

Processes (no pickle anywhere: length-prefixed JSON headers + raw arrays of whitelisted dtypes, see send/recv):
  plant      GatewayHandleV3: starts the supervisor through boot_v3.py, sends rows, receives decisions, alerts and
             heartbeats; MONITOR_SILENT watchdog; optional service-manager restart of a dead supervisor
  supervisor boot_v3.py checks the sealed config and the sealed runtime lock BEFORE importing this module; then
             GatewaySupervisorV3: authenticated registry reads (lightclient_v3.ProofReaderV3), verify-before-execute
             (formats_v3), policy bound by H, sealed persisted state (last confirmed release, terminal revocations,
             reader checkpoint), self-check of its own reference copy and of the verified bytes in memory, re-hash of
             the bundle and of the gateway code on disk, staged activation (make-before-break), and inference
  worker     OPTIONAL, explicitly weaker mode (policy.mode == "worker"): a separate serving process that loads
             plug-ins; its answers are validated (dtype, shape, value range), time-limited (worker_timeout_ms ->
             WORKER_SLOW, served by the supervisor) and audited on a random share p (DECISION_MISMATCH); its
             self-reported integrity report is ADVISORY only (an attacker in the worker can forge it).

What no in-process check can do (stated, measured in harness_v3 Part A/U): code running inside the serving process
can change anything in it, including the checks. In supervisor_serves mode nothing untrusted runs in the serving
process; the remaining same-user vectors (process injection, editing files a restart imports, rewriting state with
the key, killing the supervisor) are measured, not prevented, unless the supervisor runs under its own OS account.
"""
import hashlib
import json
import os
import queue
import secrets
import struct
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
DTYPES = {"<f8": np.float64, "<f4": np.float32, "<i8": np.int64, "|u1": np.uint8}
MAX_HEADER, MAX_ARRAY = 1 << 20, 1 << 28
GATEWAY_FILES = ["boot_v3.py", "gateway_v3.py", "formats_v3.py", "formats_v2.py", "lightclient_v3.py", "chain_v3.py",
                 "chain_v2.py", "chain.py", "manifest.py", "ModelRegistryV3.json"]


# ============================================================================ framing (no pickle)
def send(stream, header, arrays=(), lock=None):
    arrs = [np.ascontiguousarray(a) for a in arrays]
    header = dict(header)
    header["arrays"] = [{"dtype": a.dtype.str, "shape": list(a.shape)} for a in arrs]
    hb = json.dumps(header, default=str).encode()
    payload = struct.pack(">I", len(hb)) + hb + b"".join(a.tobytes() for a in arrs)
    if lock:
        with lock:
            stream.write(payload)
            stream.flush()
    else:
        stream.write(payload)
        stream.flush()


def _readn(stream, n):
    b = bytearray()
    while len(b) < n:
        c = stream.read(n - len(b))
        if not c:
            raise EOFError
        b += c
    return bytes(b)


def recv(stream):
    n = struct.unpack(">I", _readn(stream, 4))[0]
    if n > MAX_HEADER:
        raise ValueError("header too large")
    h = json.loads(_readn(stream, n))
    arrs = []
    for spec in h.get("arrays", []):
        dt = DTYPES.get(spec["dtype"])
        if dt is None:
            raise ValueError(f"dtype {spec['dtype']} not allowed")
        shape = [int(x) for x in spec["shape"]]
        size = int(np.prod(shape)) * np.dtype(dt).itemsize
        if size > MAX_ARRAY or any(x < 0 for x in shape):
            raise ValueError("array too large")
        arrs.append(np.frombuffer(_readn(stream, size), dtype=dt).reshape(shape).copy())
    return h, arrs


# ============================================================================ install / config (provisioning)
def install_gateway(dst, files=GATEWAY_FILES, src=HERE):
    """Copy the gateway code to an installation directory (what a package would install)."""
    dst = Path(dst)
    dst.mkdir(parents=True, exist_ok=True)
    for f in files:
        (dst / f).write_bytes((Path(src) / f).read_bytes())
    (dst / "plugins").mkdir(exist_ok=True)
    return dst


def seal_json(path, body, key, label):
    import hmac
    b = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    mac = hmac.new(key, label.encode() + b"\0" + b, "sha256").hexdigest()
    Path(path).write_text(json.dumps({"body": body, "mac": mac}))


def provision(state_dir, cfg):
    """Create the supervisor key and the sealed configuration (provisioning step, done by the operator)."""
    from lightclient_v3 import load_or_create_key
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    key = load_or_create_key(sd / "supervisor.key")
    seal_json(sd / "config.json", cfg, key, "config")
    return sd / "config.json"


# ============================================================================ supervisor
class Refused(RuntimeError):
    pass


def _make_reader(spec, state):
    kind = spec["kind"]
    if kind == "proof":
        from lightclient_v3 import ProofReaderV3
        return ProofReaderV3(spec["address"], spec["url"], spec["chain_id"], mode=spec.get("mode", "clique"),
                             signers=spec.get("signers"), confirmations=spec.get("confirmations", 2), state=state,
                             timeout=spec.get("timeout", 10.0))
    if kind == "evm":                                   # weak variant: unauthenticated eth_call (v2 reader)
        from chain_v3 import EvmReaderV3
        return EvmReaderV3(spec["address"], url=spec["url"], state_file=spec.get("state_file"),
                           poa=spec.get("poa", False), timeout=spec.get("timeout", 10.0))
    if kind == "stub":
        from chain_v2 import StubReader
        return StubReader()
    raise ValueError(kind)


CODES = {0: "OK", 1: "NO_ACTIVE", 2: "MISMATCH", 3: "EXPIRED", 4: "REVOKED", 5: "NOT_ACTIVE", 6: "STALE", 8: "SUSPECT"}


class GatewaySupervisorV3:
    def __init__(self, cfg, out, out_lock, boot_info):
        from formats_v3 import effective_policy
        from lightclient_v3 import SealedState
        self.cfg, self.out, self.out_lock, self.boot = cfg, out, out_lock, boot_info
        self.install = Path(cfg["install_dir"])
        self.sd = Path(cfg["state_dir"])
        self.key = (self.sd / "supervisor.key").read_bytes()
        from manifest import gateway_key
        self.gw = gateway_key(cfg["gateway_id"])
        self.st_reader = SealedState(self.sd / "reader_state.json", self.key, "reader")
        self.st_release = SealedState(self.sd / "release_state.json", self.key, "release")
        self.st_lock = SealedState(self.sd / "runtime_lock.json", self.key, "runtime")
        self.reader = _make_reader(cfg["reader"], self.st_reader)
        self.local = cfg.get("local_policy", {})
        self.policy, _ = effective_policy({}, self.local)
        self.v = self.det = self.expected = None
        self.state, self.reason = "EMPTY", None
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.monitor_thread = None
        self.worker = None
        self.rng = np.random.default_rng(secrets.randbits(64))
        self.n_local = 0
        self.canary = bytearray(b"P4CANARY" + os.urandom(24))      # target of the memory-write demonstration
        self.canary_h = hashlib.sha256(self.canary).digest()
        self.gw_code = {f: self._hash(self.install / f) for f in GATEWAY_FILES if (self.install / f).exists()}
        self.counters = {"served": 0, "served_by_reference_in_worker_mode": 0, "audited": 0, "audit_mismatch": 0,
                         "worker_slow": 0, "worker_invalid": 0, "worker_restarts": 0}
        self.last_reg_ok = None
        self._alerted = set()
        for name, st in (("reader", self.st_reader), ("release", self.st_release), ("runtime", self.st_lock)):
            if st.status == "forged":
                self.event("boot", "STATE_FORGED", False, "ignore state (alert)", f"{name} state fails its MAC")

    @staticmethod
    def _hash(p):
        return hashlib.sha256(Path(p).read_bytes()).hexdigest()

    # ------------------------------------------------------------------ events
    def event(self, kind, code, ok, action="", detail="", **kw):
        ev = {"type": "EV", "kind": kind, "code": code, "ok": ok, "action": action, "state": self.state,
              "detail": str(detail)[:300], "t_wall": time.time(), "t_mono": time.monotonic(), **kw}
        try:
            send(self.out, ev, lock=self.out_lock)
        except Exception:  # noqa: BLE001
            pass
        return ev

    def alert_once(self, code, detail):
        if code not in self._alerted:
            self._alerted.add(code)
            self.event("alert", code, False, "alert", detail)

    # ------------------------------------------------------------------ registry
    def registry(self, mh):
        t0 = time.perf_counter()
        try:
            r = self.reader.verify(self.gw, mh, int(time.time()))
        except Exception as ex:  # noqa: BLE001
            code = getattr(ex, "code", None)
            name = type(ex).__name__
            if name == "StaleRead":
                return None, "STALE", {"rpc_ms": (time.perf_counter() - t0) * 1e3}
            if code and code != "UNREACHABLE":
                return None, f"READ_REJECTED_{code}", {"rpc_ms": (time.perf_counter() - t0) * 1e3,
                                                       "detail": str(ex)[:120]}
            return None, "REGISTRY_UNREACHABLE", {"rpc_ms": (time.perf_counter() - t0) * 1e3,
                                                  "detail": str(ex)[:80]}
        info = {"rpc_ms": round((time.perf_counter() - t0) * 1e3, 2), "block": r.get("block")}
        code = CODES.get(r["code"], str(r["code"]))
        if r.get("block_ts") is not None:
            age = time.time() - r["block_ts"]
            info["block_age_s"] = round(age, 2)
            if code in ("OK", "SUSPECT") and age > self.policy["max_block_age_s"]:
                code = "STALE"
        if code in ("OK", "SUSPECT"):
            self.last_reg_ok = time.monotonic()
        if code == "REVOKED":
            self._terminal_revoke(mh, r)
        return r, code, info

    def _terminal_revoke(self, mh, r):
        d = dict(self.st_release.data) if self.st_release.status != "forged" else {}
        rv = set(d.get("revoked", []))
        if mh.hex() not in rv:
            rv.add(mh.hex())
            d["revoked"] = sorted(rv)
            d["revoked_block"] = r.get("block")
            self.st_release.save(d)

    def _is_terminally_revoked(self, mh):
        return self.st_release.status == "ok" and mh.hex() in self.st_release.data.get("revoked", [])

    # ------------------------------------------------------------------ load / install
    def verify_candidate(self, bundle_dir):
        import formats_v3 as F
        try:
            m, mh = F.read_manifest_v3(bundle_dir)
        except F.BundleError as ex:
            return None, None, ex.code, None
        except Exception as ex:  # noqa: BLE001
            return None, None, f"MANIFEST_INVALID ({type(ex).__name__})", None
        if self._is_terminally_revoked(mh):
            return None, None, "REVOKED_TERMINAL", None
        r, code, info = self.registry(mh)
        if code not in ("OK", "SUSPECT"):
            cold = (self.st_release.status == "ok" and self.st_release.data.get("last_confirmed") == mh.hex())
            pol = {**F.DEFAULT_POLICY, **(m.get("policy") or {})}
            failc = "fail_closed" in (pol.get("on_failure"), self.local.get("on_failure"))
            if code.startswith(("REGISTRY_UNREACHABLE", "STALE", "READ_REJECTED")) and cold and not failc:
                code = "COLD_START_" + code
            else:
                return None, None, code, r
        try:
            v, det = F.verify_bundle_v3(bundle_dir)
        except F.BundleError as ex:
            return None, None, ex.code, r
        if v.mh != mh:
            return None, None, "MANIFEST_CHANGED", r
        rc, detail = F.check_runtime(v.runtime, self.install)
        if rc in ("RUNTIME_VERSION_MISMATCH", "RUNTIME_FILE_MISSING", "RUNTIME_FILE_MODIFIED"):
            return None, None, rc, {"detail": detail}
        if rc == "RUNTIME_UNLISTED":
            self.event("load", rc, False, "alert", detail)
        return v, det, code, r

    def load(self, bundle_dir):
        with self.lock:
            t0 = time.perf_counter()
            v, det, code, r = self.verify_candidate(bundle_dir)
            ms = (time.perf_counter() - t0) * 1e3
            if v is None:
                act = "keep_running" if self.state in ("RUNNING", "DEGRADED") else "refuse"
                det_ = r.get("detail") if isinstance(r, dict) and r.get("detail") else str(bundle_dir)
                return self.event("load", code, False, act, det_, load_ms=ms)
            self._install(v, det)
            if code.startswith("COLD_START_"):
                self.state = "DEGRADED"
                return self.event("load", code, False, "run last confirmed release (alert)", str(bundle_dir),
                                  load_ms=ms, manifest=v.mh.hex())
            d = dict(self.st_release.data) if self.st_release.status == "ok" else {}
            d.update(last_confirmed=v.mh.hex(), release_id=r.get("id"), block=r.get("block"),
                     bundle=str(bundle_dir))
            self.st_release.save(d)
            self.st_release.status = "ok"
            self.st_lock.save({"files": v.runtime["files"], "python": v.runtime["python"],
                               "torch": v.runtime["torch"], "numpy": v.runtime["numpy"], "manifest": v.mh.hex()})
            ev = self.event("load", code, True, "run", str(bundle_dir), load_ms=ms, manifest=v.mh.hex(),
                            policy=self.policy)
            if code == "SUSPECT":
                self.alert_once("SUSPECT", "registry flags the release SUSPECT (alert, keeps running)")
            return ev

    def _install(self, v, det):
        import formats_v3 as F
        pol, ignored = F.effective_policy(v.m["policy"], self.local)
        if ignored:
            self.event("config", "CONFIG_POLICY_IGNORED", False, "use the manifest policy",
                       f"local settings weaker than the manifest policy: {ignored}")
        new_worker = None
        if pol["mode"] == "worker":
            try:
                new_worker = WorkerHandleV3(self, v, pol)    # make-before-break
            except Exception as ex:  # noqa: BLE001
                self.event("worker", "WORKER_START_FAILED", False, "supervisor serves", f"{type(ex).__name__}: {ex}")
        with self.lock:
            old = self.worker
            self.v, self.det, self.expected = v, det, v.expected(det)
            self.policy = pol
            if getattr(self.reader, "backend", "") == "evm-proof":
                self.reader.c = max(self.reader.c, pol["confirmations"])
            self.worker = new_worker
            self.state, self.reason = "RUNNING", None
            self._alerted.clear()
        if old is not None:
            old.kill()

    def refuse(self, reason):
        self.state, self.reason = "REFUSED", reason

    # ------------------------------------------------------------------ checks
    def local_check(self):
        import formats_v3 as F
        self.n_local += 1
        if hashlib.sha256(self.canary).digest() != self.canary_h:
            return "SUPERVISOR_MEMORY_WRITTEN"
        code = F.compare(F.integrity_report(self.det, self.v), self.expected)    # own copy (faults, not attackers)
        if code is not None:
            return "REFERENCE_" + code
        if self.n_local % 8 == 0:
            try:
                if not self.v.blobs_ok():
                    return "VERIFIED_BYTES_CORRUPTED"
            except F.BundleError:
                return "VERIFIED_BYTES_CORRUPTED"
        try:
            F.F2.check_files(self.v.dir, self.v.m)
        except F.BundleError as ex:
            return "CODE_ON_DISK_CHANGED" if ex.code == "CODE_HASH_MISMATCH" else "FILE_ON_DISK_CHANGED"
        for f, h in self.gw_code.items():
            p = self.install / f
            if not p.exists() or self._hash(p) != h:
                return "GATEWAY_CODE_CHANGED"
        if self.worker is not None and not self.worker.alive():
            return "WORKER_DEAD"
        return None

    def do_local(self):
        with self.lock:
            if self.v is None:
                return None
            t0 = time.perf_counter()
            code = self.local_check()
            ms = (time.perf_counter() - t0) * 1e3
            if code is None:
                return {"code": "OK", "check_ms": ms}
            if code in ("FILE_ON_DISK_CHANGED", "CODE_ON_DISK_CHANGED", "GATEWAY_CODE_CHANGED",
                        "SUPERVISOR_MEMORY_WRITTEN"):
                # serving continues from the verified copy in memory; a restart would refuse the changed files
                self.alert_once(code, "files / memory changed outside the supervisor's control")
                return {"code": code, "check_ms": ms}
            if code == "WORKER_DEAD":
                self.event("local", code, False, "restart worker", check_ms=ms)
                self._restart_worker()
                return {"code": code}
            # the supervisor's own reference or verified bytes are corrupted: rebuild / re-read from disk
            self.event("local", code, False, "rebuild reference", check_ms=ms)
            ok = self._rebuild(code)
            self.event("local", "REBUILT" if ok else "REBUILD_FAILED", ok, "run" if ok else "refuse")
            if not ok:
                self.refuse("integrity")
            return {"code": code}

    def _rebuild(self, code):
        import formats_v3 as F
        try:
            if code == "VERIFIED_BYTES_CORRUPTED":
                v, det = F.verify_bundle_v3(self.v.dir)
                if v.mh != self.v.mh:
                    return False
                self.v = v
            else:
                det = self.v.build()
            self.det = det
            return F.compare(F.integrity_report(det, self.v), self.expected) is None
        except Exception:  # noqa: BLE001
            return False

    def do_registry(self):
        with self.lock:
            if self.v is None:
                return None
            r, code, info = self.registry(self.v.mh)
            p = self.policy
            if code == "OK":
                if self.state == "REFUSED" and self.reason == "registry":
                    self.state, self.reason = "RUNNING", None
                    self._alerted.clear()
                    return self.event("registry", "RESUMED", True, "run", **info)
                if self.state == "DEGRADED":
                    self.state = "RUNNING"
                    self.event("registry", "CONFIRMED", True, "run", **info)
                self._alerted.clear()
                return {"code": code, **info}
            if code == "SUSPECT":
                self.alert_once("SUSPECT", "release flagged SUSPECT by an approver (keeps running)")
                return {"code": code, **info}
            if code in ("NOT_ACTIVE", "MISMATCH", "NO_ACTIVE", "REVOKED") and r is not None:
                sw = self._auto_reload(r)
                if sw is not None:
                    return sw
            if code == "REVOKED":
                if self.state == "REFUSED" and self.reason == "revoked":
                    return {"code": code, **info}
                self.refuse("revoked")
                return self.event("registry", code, False, "refuse", "release revoked by k approvers", **info)
            if p["on_failure"] == "fail_closed":
                self.refuse("registry" if code not in ("EXPIRED", "NOT_ACTIVE", "MISMATCH", "NO_ACTIVE") else "release")
                return self.event("registry", code, False, "refuse", **info)
            self.state = "DEGRADED"
            if code not in self._alerted:
                self._alerted.add(code)
                return self.event("registry", code, False, "keep_last_verified (alert)", **info)
            return {"code": code, **info}

    def _auto_reload(self, r):
        inbox = self.cfg.get("inbox")
        am = r.get("active_manifest")
        if not inbox or not am or am == b"\0" * 32 or not Path(inbox).exists():
            return None
        for d in sorted(Path(inbox).iterdir()):
            mf = d / "manifest.json"
            if not mf.exists() or hashlib.sha256(mf.read_bytes()).digest() != am:
                continue
            t0 = time.perf_counter()
            v, det, code, rr = self.verify_candidate(d)
            if v is None or code.startswith("COLD_START"):
                return None
            prev = self.state
            self._install(v, det)
            dd = dict(self.st_release.data) if self.st_release.status == "ok" else {}
            dd.update(last_confirmed=v.mh.hex(), release_id=rr.get("id"), block=rr.get("block"), bundle=str(d))
            self.st_release.save(dd)
            return self.event("registry", "SWITCHED", True, "run", f"staged {d.name} (previous state {prev})",
                              switch_ms=(time.perf_counter() - t0) * 1e3, manifest=v.mh.hex())
        return None

    # ------------------------------------------------------------------ monitor
    def start_monitor(self):
        self.stop.clear()

        def loop():
            t_local = time.monotonic() + self.policy["local_interval_s"]
            t_reg = time.monotonic() + self.policy["registry_interval_s"]
            while not self.stop.is_set():
                now = time.monotonic()
                nxt = min(t_local, t_reg)
                if now < nxt:
                    self.stop.wait(min(nxt - now, 0.05))
                    continue
                try:
                    if now >= t_local:
                        self.do_local()
                        t_local = time.monotonic() + self.policy["local_interval_s"]
                    if now >= t_reg:
                        self.do_registry()
                        t_reg = time.monotonic() + self.policy["registry_interval_s"]
                except Exception as ex:  # noqa: BLE001
                    self.event("monitor", "MONITOR_ERROR", False, "continue", f"{type(ex).__name__}: {ex}")
        self.monitor_thread = threading.Thread(target=loop, name="monitor", daemon=True)
        self.monitor_thread.start()

    # ------------------------------------------------------------------ inference
    def infer(self, x):
        if self.state in ("REFUSED", "EMPTY"):
            raise Refused(self.reason or "no verified detector")
        det, w = self.det, self.worker
        if w is None:                                   # supervisor serves (the secure configuration)
            self.counters["served"] += len(x)
            return det.decide(x)[0]
        return self._infer_worker(w, det, x)

    def _infer_worker(self, w, det, x):
        p = self.policy
        t0 = time.perf_counter()
        try:
            d, s = w.infer(x, timeout=p["worker_timeout_ms"] / 1e3)
        except TimeoutError:
            self.counters["worker_slow"] += 1
            self.event("worker", "WORKER_SLOW", False, "serve from reference; restart worker",
                       f"no answer within {p['worker_timeout_ms']} ms")
            threading.Thread(target=self._restart_worker, daemon=True).start()
            self.counters["served_by_reference_in_worker_mode"] += len(x)
            return det.decide(x)[0]
        except Exception as ex:  # noqa: BLE001
            self.counters["worker_invalid"] += 1
            self.event("worker", "WORKER_OUTPUT_INVALID", False, "serve from reference; restart worker",
                       f"{type(ex).__name__}: {str(ex)[:100]}")
            threading.Thread(target=self._restart_worker, daemon=True).start()
            self.counters["served_by_reference_in_worker_mode"] += len(x)
            return det.decide(x)[0]
        lat = (time.perf_counter() - t0) * 1e3
        mask = self.rng.random(len(x)) < p["audit_fraction"]
        if mask.any():
            dr, sr = det.decide(x[mask])
            self.counters["audited"] += int(mask.sum())
            bad = np.abs(s[mask] - sr) > 1e-3
            if det.rule == "binary_margin_gt":
                bad |= (d[mask] != dr) & (np.abs(sr - det.threshold) > 1e-4)
            else:
                bad |= d[mask] != dr
            if bad.any():
                self.counters["audit_mismatch"] += int(bad.sum())
                act = "measure_only" if self.cfg.get("measure_only") else "serve batch from reference; restart worker"
                self.event("audit", "DECISION_MISMATCH", False, act,
                           f"{int(bad.sum())} of {int(mask.sum())} audited rows differ", batch_rows=len(x))
                if not self.cfg.get("measure_only"):
                    d = det.decide(x)[0]
                    threading.Thread(target=self._restart_worker, daemon=True).start()
        self.counters["served"] += len(x)
        self.last_worker_ms = lat
        return d

    def _restart_worker(self):
        with self.lock:
            if getattr(self, "_restarting", False):
                return
            self._restarting = True
            old = self.worker
            self.worker = None
        try:
            self._do_restart(old)
        finally:
            self._restarting = False

    def _do_restart(self, old):
        if old is not None:
            old.kill()
        if self.policy["mode"] != "worker":
            return
        try:
            nw = WorkerHandleV3(self, self.v)
            self.counters["worker_restarts"] += 1
            with self.lock:
                if self.policy["mode"] == "worker":
                    self.worker = nw
                else:
                    nw.kill()
            self.event("worker", "WORKER_RESTARTED", True, "run", pid=nw.proc.pid)
        except Exception as ex:  # noqa: BLE001
            self.event("worker", "WORKER_START_FAILED", False, "supervisor serves", f"{type(ex).__name__}: {ex}")

    def status(self):
        return {"state": self.state, "reason": self.reason, "manifest": self.v.mh.hex() if self.v else None,
                "policy": self.policy, "counters": self.counters, "pid": os.getpid(),
                "worker_pid": self.worker.proc.pid if self.worker else None,
                "reader": {"reads": getattr(self.reader, "reads", None),
                           "bandwidth": self.reader.bandwidth() if hasattr(self.reader, "bandwidth") else None,
                           "state_status": getattr(self.reader, "state_status", None),
                           "max_block": getattr(self.reader, "max_block", None),
                           "events": getattr(self.reader, "events", [])[-5:]},
                "boot": self.boot, "release_state": self.st_release.status}


# ============================================================================ worker (optional, weaker mode)
class WorkerHandleV3:
    def __init__(self, sup, v, pol=None):
        self.sup = sup
        pol = pol or sup.policy
        env = dict(os.environ)
        env["PYTHON_DISABLE_REMOTE_DEBUG"] = "1"
        plug = Path(sup.cfg["install_dir"]) / "plugins"
        lock = v.runtime["files"]
        if pol.get("bind_plugins", True):        # plug-ins must be part of the approved runtime (checked pre-spawn)
            for f in sorted(plug.glob("*.py")):
                key = f"gateway:plugins/{f.name}"
                if lock.get(key) != hashlib.sha256(f.read_bytes()).hexdigest():
                    raise RuntimeError(f"WORKER_PLUGIN_UNBOUND {f.name}")
        cfg = {"bundle": str(v.dir), "manifest": v.mh.hex(), "plugins": str(plug), "install_dir": sup.cfg["install_dir"],
               "state_dir": sup.cfg["state_dir"], "threads": sup.cfg.get("threads", 2),
               "lock_files": lock if sup.cfg.get("boot_check", "full") != "off" else {},
               "boot_check": sup.cfg.get("boot_check", "full")}
        cpath = Path(sup.cfg["state_dir"]) / f"worker_cfg_{secrets.token_hex(4)}.json"
        cpath.write_text(json.dumps(cfg))
        self.proc = subprocess.Popen([sys.executable, str(Path(sup.cfg["install_dir"]) / "boot_v3.py"), "worker",
                                      str(cpath)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, cwd=sup.cfg["install_dir"], env=env,
                                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self.lock = threading.Lock()
        self.q = queue.Queue()
        threading.Thread(target=self._reader, daemon=True).start()
        h, _ = self.q.get(timeout=120)
        cpath.unlink(missing_ok=True)
        if h.get("type") != "READY":
            self.kill()
            raise RuntimeError(f"worker refused: {h}")
        self.info = h

    def _reader(self):
        try:
            while True:
                self.q.put(recv(self.proc.stdout))
        except Exception:  # noqa: BLE001
            self.q.put(({"type": "EOF"}, []))

    def infer(self, x, timeout):
        with self.lock:
            send(self.proc.stdin, {"cmd": "infer"}, [np.asarray(x, np.float64)])
            try:
                h, arrs = self.q.get(timeout=timeout)
            except queue.Empty:
                raise TimeoutError from None
        if h.get("type") != "OK" or len(arrs) != 2:
            raise ValueError(f"worker answer {h.get('type')} with {len(arrs)} arrays")
        d, s = arrs
        n = len(x)
        if d.dtype != np.int64 or s.dtype != np.float32 or d.shape != (n,) or s.shape != (n,):
            raise ValueError(f"shape/dtype {d.dtype}{d.shape} {s.dtype}{s.shape} for {n} rows")
        lim = 2 if self.sup.det.rule == "binary_margin_gt" else self.sup.det.n_outputs
        if d.min(initial=0) < 0 or d.max(initial=0) >= lim or not np.isfinite(s).all():
            raise ValueError("decision out of range or non-finite score")
        return d, s

    def attest(self, timeout=2.0):
        with self.lock:
            nonce = secrets.token_hex(8)
            send(self.proc.stdin, {"cmd": "attest", "nonce": nonce})
            h, _ = self.q.get(timeout=timeout)
        return h

    def alive(self):
        return self.proc.poll() is None

    def kill(self):
        try:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait(5)
        except Exception:  # noqa: BLE001
            pass


def worker_main(cfg, out):
    import torch
    torch.set_num_threads(int(cfg.get("threads", 2)))
    import formats_v3 as F
    v, det = F.verify_bundle_v3(cfg["bundle"])
    if v.mh.hex() != cfg["manifest"]:
        send(out, {"type": "ERROR", "detail": "manifest differs from the supervisor's"})
        return

    class RT:
        pass
    rt = RT()
    rt.v, rt.det, rt.F = v, det, F
    plug = Path(cfg["plugins"])
    for f in sorted(plug.glob("*.py")) if plug.exists() else []:      # the "compromised plug-in" vector
        ns = {"__name__": f"plugin_{f.stem}", "__file__": str(f)}
        exec(compile(f.read_bytes(), str(f), "exec"), ns)              # noqa: S102
        if "plugin_init" in ns:
            ns["plugin_init"](rt)
    send(out, {"type": "READY", "pid": os.getpid(), "manifest": v.mh.hex()})
    inp = sys.stdin.buffer
    while True:
        try:
            h, arrs = recv(inp)
        except EOFError:
            return
        cmd = h.get("cmd")
        if cmd == "infer":
            hook = getattr(rt, "on_infer", None)
            if hook:
                hook(arrs[0])
            d, s = rt.det.decide(arrs[0])
            send(out, {"type": "OK"}, [np.asarray(d, np.int64), np.asarray(s, np.float32)])
        elif cmd == "attest":
            rep = F.integrity_report(rt.det, rt.v)
            send(out, {"type": "OK", "report": rep, "nonce": h.get("nonce")})
        else:
            send(out, {"type": "ERROR", "detail": f"unknown {cmd}"})


# ============================================================================ supervisor main (called by boot_v3)
def supervisor_main(cfg, out, boot_info):
    import torch
    torch.set_num_threads(int(cfg.get("threads", 2)))
    if cfg.get("affinity"):
        try:
            import psutil
            psutil.Process().cpu_affinity(cfg["affinity"])
        except Exception:  # noqa: BLE001
            pass
    out_lock = threading.Lock()
    sup = GatewaySupervisorV3(cfg, out, out_lock, boot_info)

    def heartbeat():
        while True:
            time.sleep(sup.policy["heartbeat_s"])
            try:
                send(out, {"type": "HB", "state": sup.state, "t_wall": time.time()}, lock=out_lock)
            except Exception:  # noqa: BLE001
                os._exit(3)
    threading.Thread(target=heartbeat, daemon=True).start()
    send(out, {"type": "READY", "pid": os.getpid(), "boot": boot_info}, lock=out_lock)
    inp = sys.stdin.buffer
    while True:
        try:
            h, arrs = recv(inp)
        except EOFError:
            break
        cmd, rid = h.get("cmd"), h.get("rid")
        try:
            if cmd == "infer":
                try:
                    d = sup.infer(arrs[0])
                    send(out, {"type": "RESP", "rid": rid, "st": "ok"}, [np.asarray(d, np.int64)], lock=out_lock)
                except Refused as ex:
                    send(out, {"type": "RESP", "rid": rid, "st": "refused", "detail": str(ex)}, lock=out_lock)
            elif cmd == "load":
                ev = sup.load(h["bundle"])
                send(out, {"type": "RESP", "rid": rid, "st": "ok", "ev": ev}, lock=out_lock)
            elif cmd == "start":
                sup.start_monitor()
                send(out, {"type": "RESP", "rid": rid, "st": "ok"}, lock=out_lock)
            elif cmd == "check":
                r = sup.do_local() if h.get("kind", "local") == "local" else sup.do_registry()
                send(out, {"type": "RESP", "rid": rid, "st": "ok", "ev": r}, lock=out_lock)
            elif cmd == "status":
                send(out, {"type": "RESP", "rid": rid, "st": "ok", "status": sup.status()}, lock=out_lock)
            elif cmd == "attest_worker":
                rep = sup.worker.attest() if sup.worker else None
                send(out, {"type": "RESP", "rid": rid, "st": "ok", "report": rep}, lock=out_lock)
            elif cmd == "exit":
                sup.stop.set()
                if sup.worker:
                    sup.worker.kill()
                send(out, {"type": "RESP", "rid": rid, "st": "ok"}, lock=out_lock)
                break
            else:
                send(out, {"type": "RESP", "rid": rid, "st": "error", "detail": f"unknown {cmd}"}, lock=out_lock)
        except Exception as ex:  # noqa: BLE001
            send(out, {"type": "RESP", "rid": rid, "st": "error",
                       "detail": f"{type(ex).__name__}: {ex} {traceback.format_exc()[-300:]}"}, lock=out_lock)


# ============================================================================ plant side
class GatewayHandleV3:
    """Starts the supervisor (boot_v3.py from the installation directory), talks to it, watches its heartbeats.
    restart=True: acts as a service manager (restarts a dead supervisor and re-loads the last bundle)."""

    def __init__(self, config_path, install_dir, hb_timeout_s=2.0, hardened=True, restart=False, affinity=None,
                 start_timeout=180):
        self.config_path, self.install = Path(config_path), Path(install_dir)
        self.hb_timeout_s, self.hardened, self.restart, self.affinity = hb_timeout_s, hardened, restart, affinity
        self.start_timeout = start_timeout
        self.events, self._lock = [], threading.Lock()
        self.last_bundle = None
        self.monitor_started = False
        self.restarts = []
        self._closing = False
        self._spawn()
        threading.Thread(target=self._watchdog, daemon=True).start()

    def _spawn(self):
        env = dict(os.environ)
        if self.hardened:
            env["PYTHON_DISABLE_REMOTE_DEBUG"] = "1"
        else:
            env.pop("PYTHON_DISABLE_REMOTE_DEBUG", None)
        self.t_spawn = time.perf_counter()
        self.proc = subprocess.Popen([sys.executable, str(self.install / "boot_v3.py"), "supervisor",
                                      str(self.config_path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, cwd=str(self.install), env=env,
                                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if self.affinity:
            try:
                import psutil
                psutil.Process(self.proc.pid).cpu_affinity(self.affinity)
            except Exception:  # noqa: BLE001
                pass
        self.pid = self.proc.pid
        self.resp = queue.Queue()
        self.hb_last = None
        self._silent = False
        self._wlock = threading.Lock()
        self._rid = 0
        threading.Thread(target=self._drain, args=(self.proc,), daemon=True).start()
        h = self._wait_type("READY", self.start_timeout)
        self.ready_s = time.perf_counter() - self.t_spawn
        self.boot = h

    def _wait_type(self, typ, timeout):
        t_end = time.time() + timeout
        while time.time() < t_end:
            try:
                h, arrs = self.resp.get(timeout=0.1)
            except queue.Empty:
                if self.proc.poll() is not None:
                    raise RuntimeError(f"supervisor exited ({self.proc.returncode}); events: "
                                       f"{[e.get('code') for e in self.events[-3:]]}")
                continue
            if h.get("type") == typ:
                return h
            if h.get("type") == "FATAL":
                raise RuntimeError(f"supervisor refused to start: {h}")
        raise TimeoutError(typ)

    def _drain(self, proc):
        try:
            while True:
                h, arrs = recv(proc.stdout)
                now = time.perf_counter()
                h["t_recv"] = now
                t = h.get("type")
                if t == "HB":
                    self.hb_last = now
                    self._silent = False
                elif t in ("EV", "FATAL"):
                    with self._lock:
                        self.events.append(h)
                    if t == "FATAL":
                        self.resp.put((h, arrs))
                else:
                    self.resp.put((h, arrs))
        except Exception:  # noqa: BLE001
            pass

    def _watchdog(self):
        while not self._closing:
            time.sleep(0.05)
            now = time.perf_counter()
            if self.hb_last is not None and now - self.hb_last > self.hb_timeout_s and not self._silent:
                self._silent = True
                with self._lock:
                    self.events.append({"type": "SINK", "kind": "watchdog", "code": "MONITOR_SILENT", "ok": False,
                                        "t_recv": now, "detail": f"no heartbeat for {self.hb_timeout_s} s"})
                if self.restart and not self._closing:
                    t0 = time.perf_counter()
                    try:
                        if self.proc.poll() is None:
                            self.proc.kill()
                        self._spawn()
                        ev = self.load(self.last_bundle) if self.last_bundle else None
                        if self.monitor_started:
                            self.start()
                        rec = {"t_kill_detected": now, "restart_s": time.perf_counter() - t0,
                               "ready_s": self.ready_s, "load_code": ev and ev.get("code"), "t_done": time.perf_counter()}
                    except Exception as ex:  # noqa: BLE001
                        rec = {"error": f"{type(ex).__name__}: {ex}"}
                    self.restarts.append(rec)
                    with self._lock:
                        self.events.append({"type": "SINK", "kind": "service", "code": "SUPERVISOR_RESTARTED",
                                            "ok": "error" not in rec, "t_recv": time.perf_counter(), **rec})

    def call(self, cmd, arrays=(), timeout=300, **kw):
        with self._wlock:
            self._rid += 1
            rid = self._rid
            send(self.proc.stdin, {"cmd": cmd, "rid": rid, **kw}, arrays)
            t_end = time.time() + timeout
            while True:
                try:
                    h, arrs = self.resp.get(timeout=max(0.01, t_end - time.time()))
                except queue.Empty:
                    raise TimeoutError(cmd) from None
                if h.get("rid") == rid:
                    break
        if h.get("st") == "refused":
            raise Refused(h.get("detail"))
        if h.get("st") != "ok":
            raise RuntimeError(h.get("detail"))
        return h, arrs

    def load(self, bundle):
        self.last_bundle = str(bundle)
        return self.call("load", bundle=str(bundle))[0]["ev"]

    def start(self):
        self.monitor_started = True
        return self.call("start")

    def infer(self, x, timeout=60):
        return self.call("infer", [np.asarray(x, np.float64)], timeout=timeout)[1][0]

    def check(self, kind="local"):
        return self.call("check", kind=kind)[0].get("ev")

    def status(self):
        return self.call("status")[0]["status"]

    def alive(self):
        return self.proc.poll() is None

    def first_alarm_after(self, t_perf, codes=None):
        with self._lock:
            for ev in self.events:
                if ev.get("t_recv", 0) >= t_perf and not ev.get("ok", True) and (codes is None or ev["code"] in codes):
                    return ev
        return None

    def close(self):
        self._closing = True
        try:
            if self.proc.poll() is None:
                self.call("exit", timeout=10)
        except Exception:  # noqa: BLE001
            pass
        try:
            self.proc.kill()
            self.proc.wait(5)
        except Exception:  # noqa: BLE001
            pass
