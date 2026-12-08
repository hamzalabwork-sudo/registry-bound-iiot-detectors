"""Gateway v4 (round-3 triage B1, B3, C1-C3, C5): the supervisor serves every decision from its own verified copy.

Differences from gateway_v3:
  C1  started as `python -I -S -B -X disable-remote-debug boot_v4.py` (no script-dir / cwd shadowing, no PYTHON*
      variables, no .pth / site hooks); the runtime lock is MANDATORY (missing or forged -> boot refused, alarm);
      unexpected .py/.pth/.dll/.pyd/.pyc files in the controlled directories -> boot refused; the native-library
      environment (OMP_*, KMP_*, MKL_*, TORCH*, ...) is bound by the MAC-protected configuration.
  C2  no cold start from persisted state: a release is served only after a FRESH authenticated registry read in this
      process (OK / SUSPECT and block age <= max_block_age_s); otherwise the boot load is refused with an alert
      (COLD_START_REFUSED_*). Degraded mode exists only after a verified load. Persisted files are MAC-protected
      (not "sealed": no platform binding, no freshness); missing or deleted state files raise STATE_MISSING /
      STATE_DELETED.
  C3  data-only bundles (formats_v4): the model code is part of the runtime image; nothing from a bundle is executed;
      files in the bundle directory that the manifest does not name raise BUNDLE_EXTRA_FILE and are never read.
  B1  the reader (lightclient_v4) verifies the approvers' k-of-n signatures itself; B3 clock floor + header times.
  C5  input-domain enforcement at serving (NaN / inf / outside the training range -> per-row flags to the plant and
      an alert); local checks on a jittered schedule in their own thread (a slow registry read never delays them);
      registry reads (pure-Python seal / signature recovery) run outside the supervisor lock; the worker (optional,
      weaker mode) gets its configuration over its stdin pipe, never from a file.
SUSPECT never refuses, in either policy (one approver key must not be able to stop detection); it alerts.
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
DTYPES = {"<f8": np.float64, "<f4": np.float32, "<i8": np.int64, "|u1": np.uint8, "|b1": np.bool_}
MAX_HEADER, MAX_ARRAY = 1 << 20, 1 << 28
GATEWAY_FILES = ["boot_v4.py", "gateway_v4.py", "formats_v4.py", "formats_v3.py", "formats_v2.py", "lightclient_v4.py",
                 "manifest.py", "ModelRegistryV4.json"]
MODEL_LIB_SRC = HERE / "runs" / "v3" / "bundles" / "xiiotid" / "export__ss" / "code"
MODEL_LIB = ["p4common.py", "p4data.py", "p4models.py"]
STATE_FILES = ("config.json", "runtime_lock.json", "reader_state.json", "release_state.json")
PY_FLAGS = ["-I", "-S", "-B"]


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


def py_cmd(script, *args, hardened=True):
    x = ["-X", "disable-remote-debug"] if hardened else []      # freeze 3: CPython 3.14 spelling (hyphens)
    return [sys.executable, *PY_FLAGS, *x, str(script), *map(str, args)]


# ============================================================================ install / provisioning
def install_gateway(dst, src=HERE):
    """Copy the gateway code and the model library (the runtime image's own files) to an installation directory."""
    dst = Path(dst)
    dst.mkdir(parents=True, exist_ok=True)
    for f in GATEWAY_FILES:
        (dst / f).write_bytes((Path(src) / f).read_bytes())
    for f in MODEL_LIB:
        (dst / f).write_bytes((MODEL_LIB_SRC / f).read_bytes())
    return dst


def mac_json(path, body, key, label):
    import hmac
    b = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    mac = hmac.new(key, label.encode() + b"\0" + b, "sha256").hexdigest()
    Path(path).write_text(json.dumps({"body": body, "mac": mac}))


def make_lock_body(install_dir, approved_doc, warm_bundle):
    out = Path(install_dir).parent / "lock_body.json"
    r = subprocess.run(py_cmd(Path(install_dir) / "boot_v4.py", "lock", install_dir, approved_doc, out, warm_bundle),
                       capture_output=True, cwd=str(install_dir), timeout=600)
    if r.returncode != 0:
        raise RuntimeError(f"lock creation refused: {r.stdout.decode()[-400:]} {r.stderr.decode()[-400:]}")
    body = json.loads(out.read_text())
    out.unlink()
    return body


def provision(state_dir, cfg, lock_body):
    """Operator step: supervisor key, MAC-protected configuration, runtime lock and initial (empty) state files.
    After this, a missing state file is an alarm, not a first boot."""
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    kp = sd / "supervisor.key"
    if not kp.exists():
        kp.write_bytes(os.urandom(32))
    key = kp.read_bytes()
    cfg = {**cfg, "provisioned_at": time.time()}
    mac_json(sd / "config.json", cfg, key, "config")
    mac_json(sd / "runtime_lock.json", lock_body, key, "runtime")
    mac_json(sd / "reader_state.json", {"provisioned": True}, key, "reader")
    mac_json(sd / "release_state.json", {"provisioned": True}, key, "release")
    return sd / "config.json"


# ============================================================================ supervisor
class Refused(RuntimeError):
    pass


def _make_reader(spec, state):
    kind = spec["kind"]
    if kind == "proof":
        from lightclient_v4 import ProofReaderV4
        return ProofReaderV4(spec["address"], spec["url"], spec["chain_id"], spec["approvers"], spec["k"],
                             mode=spec.get("mode", "clique"), signers=spec.get("signers"),
                             confirmations=spec.get("confirmations", 2), state=state, timeout=spec.get("timeout", 10.0),
                             max_catchup=spec.get("max_catchup", 5000), proxy=spec.get("proxy"),
                             check_signatures=spec.get("check_signatures", True),
                             future_tolerance_s=spec.get("future_tolerance_s", 15.0))
    raise ValueError(kind)


CODES = {0: "OK", 1: "NO_ACTIVE", 2: "MISMATCH", 3: "EXPIRED", 4: "REVOKED", 5: "NOT_ACTIVE", 6: "STALE",
         8: "SUSPECT", 9: "BELOW_FLOOR"}


class GatewaySupervisorV4:
    def __init__(self, cfg, lock_doc, out, out_lock, boot_info):
        from formats_v4 import effective_policy
        from lightclient_v4 import MacState
        self.cfg, self.lock_doc, self.out, self.out_lock, self.boot = cfg, lock_doc, out, out_lock, boot_info
        self.install = Path(cfg["install_dir"])
        self.sd = Path(cfg["state_dir"])
        self.key = (self.sd / "supervisor.key").read_bytes()
        from manifest import gateway_key
        self.gw = gateway_key(cfg["gateway_id"])
        self.st_reader = MacState(self.sd / "reader_state.json", self.key, "reader")
        self.st_release = MacState(self.sd / "release_state.json", self.key, "release")
        self.reader = _make_reader(cfg["reader"], self.st_reader)
        self.local = cfg.get("local_policy", {})
        self.policy, _ = effective_policy({}, self.local)
        self.v = self.det = self.expected = self.domain = None
        self.state, self.reason = "EMPTY", None
        self.verified_load = False                 # degraded operation only after a fresh verified load
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.worker = None
        self.rng = np.random.default_rng(secrets.randbits(64))
        self.n_local = 0
        self.canary = bytearray(b"P4CANARY" + os.urandom(24))      # instrument of the memory-write demonstration
        self.canary_h = hashlib.sha256(self.canary).digest()
        self.gw_code = {k.split(":", 1)[1]: h for k, h in lock_doc["files"].items()
                        if k.startswith("gateway:") and not k.endswith(".pyc")}
        self.counters = {"served": 0, "audited": 0, "audit_mismatch": 0, "worker_slow": 0, "worker_invalid": 0,
                         "worker_restarts": 0, "rows_nonfinite": 0, "rows_out_of_domain": 0, "registry_reads": 0,
                         "registry_read_s": 0.0, "local_checks": 0, "local_check_s": 0.0}
        self.last_reg_ok = None
        self._alerted = {}
        for name, st in (("reader", self.st_reader), ("release", self.st_release)):
            if st.status == "forged":
                self.event("boot", "STATE_FORGED", False, "ignore state (alert)", f"{name} state fails its MAC")
            elif st.status == "missing":
                self.event("boot", "STATE_MISSING", False, "alert", f"{name} state missing after provisioning")

    # ------------------------------------------------------------------ events
    def event(self, kind, code, ok, action="", detail="", **kw):
        ev = {"type": "EV", "kind": kind, "code": code, "ok": ok, "action": action, "state": self.state,
              "detail": str(detail)[:300], "t_wall": time.time(), "t_mono": time.monotonic(), **kw}
        try:
            send(self.out, ev, lock=self.out_lock)
        except Exception:  # noqa: BLE001
            pass
        return ev

    def alert_once(self, code, detail, rearm_s=None, **kw):
        t = self._alerted.get(code)
        if t is None or (rearm_s is not None and time.monotonic() - t > rearm_s):
            self._alerted[code] = time.monotonic()
            return self.event("alert", code, False, "alert", detail, **kw)
        return None

    # ------------------------------------------------------------------ registry (no supervisor lock held)
    def registry(self, mh):
        t0 = time.perf_counter()
        try:
            r = self.reader.verify(self.gw, mh)
        except Exception as ex:  # noqa: BLE001
            code = getattr(ex, "code", None)
            info = {"rpc_ms": round((time.perf_counter() - t0) * 1e3, 2), "detail": str(ex)[:160]}
            if code and code != "UNREACHABLE":
                return None, f"READ_REJECTED_{code}", info
            return None, "REGISTRY_UNREACHABLE", info
        finally:
            self.counters["registry_reads"] += 1
            self.counters["registry_read_s"] += time.perf_counter() - t0
        info = {"rpc_ms": round((time.perf_counter() - t0) * 1e3, 2), "block": r.get("block")}
        code = CODES.get(r["code"], str(r["code"]))
        age = r["now_eff"] - r["block_ts"]
        info["block_age_s"] = round(age, 2)
        if code in ("OK", "SUSPECT") and age > self.policy["max_block_age_s"]:
            code = "STALE"
        if code in ("OK", "SUSPECT"):
            self.last_reg_ok = time.monotonic()
        if code == "REVOKED":                      # signatures of the revocation were checked by the reader
            self._terminal_revoke(mh, r)
        return r, code, info

    def _terminal_revoke(self, mh, r):
        d = dict(self.st_release.data) if self.st_release.status == "ok" else {}
        rv = set(d.get("revoked", []))
        if mh.hex() not in rv:
            rv.add(mh.hex())
            d["revoked"] = sorted(rv)
            d["revoked_block"] = r.get("block")
            self.st_release.save(d)
            self.st_release.status = "ok"

    def _is_terminally_revoked(self, mh):
        return self.st_release.status == "ok" and mh.hex() in self.st_release.data.get("revoked", [])

    # ------------------------------------------------------------------ load
    def verify_candidate(self, bundle_dir, cold):
        import formats_v4 as F
        try:
            m, mh = F.read_manifest_v4(bundle_dir)
        except F.BundleError as ex:
            return None, None, ex.code, None
        except Exception as ex:  # noqa: BLE001
            return None, None, f"MANIFEST_INVALID ({type(ex).__name__})", None
        if self._is_terminally_revoked(mh):
            return None, None, "REVOKED_TERMINAL", None
        r, code, info = self.registry(mh)
        if code not in ("OK", "SUSPECT"):
            return None, None, ("COLD_START_REFUSED_" + code) if cold else code, {**(info or {}), "r": r}
        try:
            v, det = F.verify_bundle_v4(bundle_dir, self.lock_doc["runtime_doc_sha256"], self.lock_doc["model_code"])
        except F.BundleError as ex:
            return None, None, ex.code, r
        if v.mh != mh:
            return None, None, "MANIFEST_CHANGED", r
        extra = F.extra_files(bundle_dir, v.m)
        if extra:
            self.event("load", "BUNDLE_EXTRA_FILE", False, "ignored (never read)", ",".join(extra[:5]))
        return v, det, code, r

    def load(self, bundle_dir):
        with self.lock:
            t0 = time.perf_counter()
            cold = not self.verified_load
            v, det, code, r = self.verify_candidate(bundle_dir, cold)
            ms = (time.perf_counter() - t0) * 1e3
            if v is None:
                act = "keep_running" if self.state in ("RUNNING", "DEGRADED") else "refuse"
                det_ = r.get("detail") if isinstance(r, dict) and r.get("detail") else str(bundle_dir)
                return self.event("load", code, False, act, det_, load_ms=ms)
            self._install(v, det)
            self.verified_load = True
            d = dict(self.st_release.data) if self.st_release.status == "ok" else {}
            d.update(last_confirmed=v.mh.hex(), release_id=r.get("id"), block=r.get("block"), bundle=str(bundle_dir))
            self.st_release.save(d)
            self.st_release.status = "ok"
            ev = self.event("load", code, True, "run", str(bundle_dir), load_ms=ms, manifest=v.mh.hex(),
                            policy=self.policy)
            if code == "SUSPECT":
                self.alert_once("SUSPECT", "registry flags the release SUSPECT (alert, keeps running)")
            return ev

    def _install(self, v, det):
        import formats_v4 as F
        pol, ignored = F.effective_policy(v.m["policy"], self.local)
        if ignored:
            self.event("config", "CONFIG_POLICY_IGNORED", False, "use the manifest policy",
                       f"local settings weaker than the manifest policy: {ignored}")
        new_worker = None
        if pol["mode"] == "worker":
            try:
                new_worker = WorkerHandleV4(self, v, pol)
            except Exception as ex:  # noqa: BLE001
                self.event("worker", "WORKER_START_FAILED", False, "supervisor serves", f"{type(ex).__name__}: {ex}")
        with self.lock:
            old = self.worker
            self.v, self.det, self.expected = v, det, v.expected(det)
            self.domain = F.DomainCheck(v.domain, det.feature_schema)
            self.policy = pol
            self.reader.c = max(self.reader.c, pol["confirmations"])
            self.worker = new_worker
            self.state, self.reason = "RUNNING", None
            self._alerted.clear()
        if old is not None:
            old.kill()

    def refuse(self, reason):
        self.state, self.reason = "REFUSED", reason

    # ------------------------------------------------------------------ local checks
    def local_check(self):
        import formats_v4 as F
        self.n_local += 1
        if hashlib.sha256(self.canary).digest() != self.canary_h:
            return "SUPERVISOR_MEMORY_WRITTEN"
        code = F.compare(F.integrity_report(self.det, self.v), self.expected)
        if code is not None:
            return "REFERENCE_" + code
        if self.n_local % 8 == 0 and not self.v.blobs_ok():
            return "VERIFIED_BYTES_CORRUPTED"
        try:
            F.check_files_v4(self.v.dir, self.v.m)
        except F.BundleError:
            return "FILE_ON_DISK_CHANGED"
        for f, h in self.gw_code.items():
            p = self.install / f
            if not p.exists() or F.hash_file(p) != h:
                return "GATEWAY_CODE_CHANGED"
        for f in STATE_FILES:
            if not (self.sd / f).exists():
                return "STATE_DELETED"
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
            self.counters["local_checks"] += 1
            self.counters["local_check_s"] += ms / 1e3
            if code is None:
                return {"code": "OK", "check_ms": ms}
            if code in ("FILE_ON_DISK_CHANGED", "GATEWAY_CODE_CHANGED", "SUPERVISOR_MEMORY_WRITTEN", "STATE_DELETED"):
                self.alert_once(code, "files / memory changed outside the supervisor's control")
                return {"code": code, "check_ms": ms}
            if code == "WORKER_DEAD":
                self.event("local", code, False, "restart worker", check_ms=ms)
                self._restart_worker()
                return {"code": code}
            t_det = time.perf_counter()
            self.event("local", code, False, "rebuild reference", check_ms=ms, t_detect_perf=t_det)
            ok = self._rebuild(code)
            self.event("local", "REBUILT" if ok else "REBUILD_FAILED", ok, "run" if ok else "refuse",
                       rebuild_ms=(time.perf_counter() - t_det) * 1e3)
            if not ok:
                self.refuse("integrity")
            return {"code": code}

    def _rebuild(self, code):
        import formats_v4 as F
        try:
            v, det = F.verify_bundle_v4(self.v.dir, self.lock_doc["runtime_doc_sha256"], self.lock_doc["model_code"])
            if v.mh != self.v.mh:
                return False
            self.v, self.det = v, det
            self.expected = v.expected(det)
            return F.compare(F.integrity_report(det, self.v), self.expected) is None
        except Exception:  # noqa: BLE001
            return False

    # ------------------------------------------------------------------ registry decisions
    def do_registry(self):
        v = self.v
        if v is None:
            return None
        r, code, info = self.registry(v.mh)                   # outside the lock (slow crypto / slow RPC)
        with self.lock:
            if self.v is not v:
                return None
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
                self.alert_once("SUSPECT", "release flagged SUSPECT by an approver (keeps running in every policy)")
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
                if self.state == "REFUSED":
                    return {"code": code, **info}
                self.refuse("registry" if code not in ("EXPIRED", "NOT_ACTIVE", "MISMATCH", "NO_ACTIVE",
                                                        "BELOW_FLOOR") else "release")
                return self.event("registry", code, False, "refuse", **info)
            self.state = "DEGRADED"
            if code not in self._alerted:
                self._alerted[code] = time.monotonic()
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
            v, det, code, rr = self.verify_candidate(d, cold=False)
            if v is None:
                return None
            prev = self.state
            self._install(v, det)
            dd = dict(self.st_release.data) if self.st_release.status == "ok" else {}
            dd.update(last_confirmed=v.mh.hex(), release_id=rr.get("id"), block=rr.get("block"), bundle=str(d))
            self.st_release.save(dd)
            return self.event("registry", "SWITCHED", True, "run", f"staged {d.name} (previous state {prev})",
                              switch_ms=(time.perf_counter() - t0) * 1e3, manifest=v.mh.hex())
        return None

    # ------------------------------------------------------------------ monitor: two threads
    def start_monitor(self):
        self.stop.clear()

        def local_loop():
            while not self.stop.is_set():
                dl = self.policy["local_interval_s"]
                self.stop.wait(dl * (0.5 + secrets.randbelow(1000) / 1000.0))     # jittered (mean = interval)
                try:
                    self.do_local()
                except Exception as ex:  # noqa: BLE001
                    self.event("monitor", "MONITOR_ERROR", False, "continue", f"local {type(ex).__name__}: {ex}")

        def registry_loop():
            while not self.stop.is_set():
                t0 = time.monotonic()
                try:
                    self.do_registry()
                except Exception as ex:  # noqa: BLE001
                    self.event("monitor", "MONITOR_ERROR", False, "continue", f"registry {type(ex).__name__}: {ex}")
                self.stop.wait(max(0.0, self.policy["registry_interval_s"] - (time.monotonic() - t0)))

        threading.Thread(target=local_loop, name="local", daemon=True).start()
        threading.Thread(target=registry_loop, name="registry", daemon=True).start()

    # ------------------------------------------------------------------ inference
    def infer(self, x):
        if self.state in ("REFUSED", "EMPTY"):
            raise Refused(self.reason or "no verified detector")
        det, w, dom = self.det, self.worker, self.domain
        nonfinite = outside = None
        if dom is not None and self.policy.get("enforce_input_domain", True):
            nonfinite, outside = dom(x)
            nn, no = int(nonfinite.sum()), int(outside.sum())
            if nn:
                self.counters["rows_nonfinite"] += nn
                self.alert_once("INPUT_NONFINITE", f"{nn} of {len(x)} rows with NaN / inf (imputed as in training)",
                                rearm_s=30, rows=nn)
            if no:
                self.counters["rows_out_of_domain"] += no
                self.alert_once("INPUT_OUT_OF_DOMAIN", f"{no} of {len(x)} rows outside the training range",
                                rearm_s=30, rows=no)
        if w is None:
            self.counters["served"] += len(x)
            d = det.decide(x)[0]
        else:
            d = self._infer_worker(w, det, x)
        return d, nonfinite, outside

    def _infer_worker(self, w, det, x):
        p = self.policy
        try:
            d, s = w.infer(x, timeout=p["worker_timeout_ms"] / 1e3)
        except TimeoutError:
            self.counters["worker_slow"] += 1
            self.event("worker", "WORKER_SLOW", False, "serve from reference; restart worker")
            threading.Thread(target=self._restart_worker, daemon=True).start()
            return det.decide(x)[0]
        except Exception as ex:  # noqa: BLE001
            self.counters["worker_invalid"] += 1
            self.event("worker", "WORKER_OUTPUT_INVALID", False, "serve from reference; restart worker", str(ex)[:100])
            threading.Thread(target=self._restart_worker, daemon=True).start()
            return det.decide(x)[0]
        mask = self.rng.random(len(x)) < p["audit_fraction"]
        if mask.any():
            dr, sr = det.decide(x[mask])
            self.counters["audited"] += int(mask.sum())
            bad = (d[mask] != dr) | (np.abs(s[mask] - sr) > 1e-3)
            if bad.any():
                self.counters["audit_mismatch"] += int(bad.sum())
                self.event("audit", "DECISION_MISMATCH", False, "serve batch from reference; restart worker")
                d = det.decide(x)[0]
                threading.Thread(target=self._restart_worker, daemon=True).start()
        self.counters["served"] += len(x)
        return d

    def _restart_worker(self):
        with self.lock:
            if getattr(self, "_restarting", False):
                return
            self._restarting = True
            old, self.worker = self.worker, None
        try:
            if old is not None:
                old.kill()
            if self.policy["mode"] == "worker":
                nw = WorkerHandleV4(self, self.v)
                self.counters["worker_restarts"] += 1
                with self.lock:
                    self.worker = nw
                self.event("worker", "WORKER_RESTARTED", True, "run", pid=nw.proc.pid)
        except Exception as ex:  # noqa: BLE001
            self.event("worker", "WORKER_START_FAILED", False, "supervisor serves", f"{type(ex).__name__}: {ex}")
        finally:
            self._restarting = False

    def status(self):
        rd = self.reader
        return {"state": self.state, "reason": self.reason, "manifest": self.v.mh.hex() if self.v else None,
                "policy": self.policy, "counters": self.counters, "pid": os.getpid(),
                "worker_pid": self.worker.proc.pid if self.worker else None,
                "reader": {"reads": rd.reads, "bandwidth": rd.bandwidth(), "state_status": rd.state_status,
                           "max_block": rd.max_block, "max_block_ts": rd.max_block_ts, "now_eff": rd.now(),
                           "floor_version": rd.floor_version, "epochs": sorted(rd.sets),
                           "events": rd.events[-8:]},
                "boot": self.boot, "release_state": self.st_release.status, "verified_load": self.verified_load}


# ============================================================================ worker (optional, weaker mode)
class WorkerHandleV4:
    """The worker gets its configuration (incl. the lock it checks before import) over its stdin pipe."""

    def __init__(self, sup, v, pol=None):
        self.sup = sup
        cfg = {"bundle": str(v.dir), "manifest": v.mh.hex(), "install_dir": sup.cfg["install_dir"],
               "threads": sup.cfg.get("threads", 2), "lock": sup.lock_doc, "env": sup.cfg.get("env", {})}
        self.proc = subprocess.Popen(py_cmd(Path(sup.cfg["install_dir"]) / "boot_v4.py", "worker"),
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     cwd=sup.cfg["install_dir"], env={k: v_ for k, v_ in os.environ.items()},
                                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        b = json.dumps(cfg).encode()
        self.proc.stdin.write(struct.pack(">I", len(b)) + b)
        self.proc.stdin.flush()
        self.lock = threading.Lock()
        self.q = queue.Queue()
        threading.Thread(target=self._reader, daemon=True).start()
        h, _ = self.q.get(timeout=180)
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
            raise ValueError(f"worker answer {h.get('type')}")
        d, s = arrs
        n = len(x)
        if d.dtype != np.int64 or s.dtype != np.float32 or d.shape != (n,) or s.shape != (n,):
            raise ValueError("shape/dtype")
        if d.min(initial=0) < 0 or d.max(initial=0) >= 2 or not np.isfinite(s).all():
            raise ValueError("decision out of range or non-finite score")
        return d, s

    def alive(self):
        return self.proc.poll() is None

    def kill(self):
        try:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait(5)
        except Exception:  # noqa: BLE001
            pass


def worker_main(cfg, out, boot_info):
    import torch
    torch.set_num_threads(int(cfg.get("threads", 2)))
    import formats_v4 as F
    lk = cfg["lock"]
    v, det = F.verify_bundle_v4(cfg["bundle"], lk["runtime_doc_sha256"], lk["model_code"])
    if v.mh.hex() != cfg["manifest"]:
        send(out, {"type": "ERROR", "detail": "manifest differs from the supervisor's"})
        return
    send(out, {"type": "READY", "pid": os.getpid(), "manifest": v.mh.hex(), "boot": boot_info})
    inp = sys.stdin.buffer
    while True:
        try:
            h, arrs = recv(inp)
        except EOFError:
            return
        if h.get("cmd") == "infer":
            d, s = det.decide(arrs[0])
            send(out, {"type": "OK"}, [np.asarray(d, np.int64), np.asarray(s, np.float32)])
        else:
            send(out, {"type": "ERROR", "detail": "unknown"})


# ============================================================================ supervisor main (called by boot_v4)
def supervisor_main(cfg, lock_doc, out, boot_info):
    import torch
    torch.set_num_threads(int(cfg.get("threads", 2)))
    if cfg.get("affinity"):
        try:
            import psutil
            psutil.Process().cpu_affinity(cfg["affinity"])
        except Exception:  # noqa: BLE001
            pass
    out_lock = threading.Lock()
    sup = GatewaySupervisorV4(cfg, lock_doc, out, out_lock, boot_info)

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
                    d, nf, oo = sup.infer(arrs[0])
                    a = [np.asarray(d, np.int64)]
                    if nf is not None:
                        a += [np.asarray(nf, np.bool_), np.asarray(oo, np.bool_)]
                    send(out, {"type": "RESP", "rid": rid, "st": "ok", "t_served": time.perf_counter()}, a,
                         lock=out_lock)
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
            elif cmd == "pattern":                # harness: byte patterns of the live weights / tau (attack target)
                sd = sup.det.model.state_dict()
                name = h.get("tensor") or next(iter(sd))
                t = sd[name].detach().contiguous().numpy().tobytes()
                tau = np.asarray([sup.det.threshold], np.float32).tobytes()
                send(out, {"type": "RESP", "rid": rid, "st": "ok", "tensor": name, "pattern_hex": t[:64].hex(),
                           "tau_hex": tau.hex()}, lock=out_lock)
            elif cmd == "fault" and cfg.get("fault_injection"):     # harness-only fault injection (MAC'd config)
                with sup.lock:
                    b = bytearray(np.asarray([sup.det.threshold], np.float32).tobytes())
                    bit = int(h.get("bit", 30))
                    b[bit // 8] ^= 1 << (bit % 8)
                    sup.det.threshold = np.frombuffer(bytes(b), np.float32)[0]
                send(out, {"type": "RESP", "rid": rid, "st": "ok", "t_fault": time.perf_counter(),
                           "tau_after": float(sup.det.threshold)}, lock=out_lock)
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
class GatewayHandleV4:
    """Starts the supervisor (python -I -S -B -X disable-remote-debug boot_v4.py), talks to it, watches heartbeats.
    restart=True: acts as a service manager (restarts a dead supervisor and re-loads the last bundle)."""

    def __init__(self, config_path, install_dir, hb_timeout_s=2.0, hardened=True, restart=False, affinity=None,
                 start_timeout=180, isolated=True, env=None):
        self.config_path, self.install = Path(config_path), Path(install_dir)
        self.hb_timeout_s, self.hardened, self.restart, self.affinity = hb_timeout_s, hardened, restart, affinity
        self.start_timeout, self.isolated, self.env = start_timeout, isolated, env
        self.events, self._lock = [], threading.Lock()
        self.last_bundle = None
        self.monitor_started = False
        self.restarts = []
        self._closing = False
        self._spawn()
        threading.Thread(target=self._watchdog, daemon=True).start()

    def _spawn(self):
        env = dict(self.env if self.env is not None else os.environ)
        args = py_cmd(self.install / "boot_v4.py", "supervisor", self.config_path, hardened=self.hardened)
        if not self.isolated:                       # reproduction of the v3 launch (no isolation flags)
            args = [sys.executable, str(self.install / "boot_v4.py"), "supervisor", str(self.config_path)]
        self.t_spawn = time.perf_counter()
        self.proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     cwd=str(self.install), env=env,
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
                    fatal = [e for e in self.events if e.get("type") == "FATAL"]
                    raise RuntimeError(f"supervisor exited ({self.proc.returncode}); "
                                       f"{fatal[-1] if fatal else 'no FATAL frame'}")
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
                        rec = {"restart_s": time.perf_counter() - t0, "ready_s": self.ready_s,
                               "load_code": ev and ev.get("code"), "t_done": time.perf_counter()}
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

    def infer(self, x, timeout=60, flags=False):
        h, a = self.call("infer", [np.asarray(x, np.float64)], timeout=timeout)
        return (a[0], a[1:]) if flags else a[0]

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
