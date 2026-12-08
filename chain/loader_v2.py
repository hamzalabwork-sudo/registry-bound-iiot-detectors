"""Gateway loader v2 (in-process variant; gateway_v2.py runs the same logic in a separate supervisor process).

Changes against loader.py (v1), each answering a round-1 review point:
  * code + graph binding (formats_v2): the model definition and preprocessing code are executed from the hashed
    bytes in the bundle; the module graph (incl. dropout p, BN eps/momentum, train/eval mode), the absence of hooks,
    the task / alarm rule and the float32 bits of tau (tau_f32_hex), the vocabulary and the code of every function on
    the alarm path are part of what is verified at load and re-verified at run time (R3 M4, R5 M3, R6 M3, R9 W1/W2).
  * two intervals: local integrity every local_interval_s, registry every registry_interval_s (R5 M2); optional
    exponential (jittered) schedule with the same mean, so the next check time is not predictable (R3 M4, R9 W1).
  * safe degraded mode (default): on registry outage, stale answers, expiry, SUSPECT or a superseded release the
    last verified detector keeps running and an operator alert goes to a pluggable sink; fail_closed stays available.
    REVOKED (k approvals in ModelRegistryV2) always stops that model (R2 M1, R5 M2, R6 M4, R9 W3).
  * staged activation (make-before-break): a newer release is verified completely before it replaces the running one;
    auto-reload: when the registry names a newer active manifest and the bundle is in the inbox, it is staged and
    switched to without a gap; after a registry-caused refusal the detector resumes automatically (R5 M2).
  * freshness: the registry answer carries block number and block timestamp; answers older than max_block_age_s are
    STALE; the highest block seen is persisted by the reader (chain_v2.EvmReaderV2) (R2 M2, R3 M2, R9 W3).
The in-process monitor shares the address space with an in-process attacker (A2): it can be stopped or lied to.
That limit is measured in the harness and is the reason for the out-of-process supervisor (gateway_v2.py).
"""
import json
import queue
import random
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path

import formats_v2 as F
from chain_v2 import CODES_V2, StaleRead


@dataclass
class PolicyV2:
    on_failure: str = "degraded"              # | "fail_closed"
    local_interval_s: float = 0.5
    registry_interval_s: float = 2.0
    jitter: bool = False                      # exponential waits with the configured means
    max_block_age_s: float = None             # None = no freshness check
    registry_grace_s: float = 0.0             # fail_closed: tolerated registry outage / staleness
    recheck_files: bool = True                # re-hash bundle files (incl. code) at every local check
    inbox: str = None                         # directory of candidate bundles (staged activation / auto-reload)
    audit_fraction: float = 0.0               # out-of-process only: share of real rows re-computed by the supervisor
    heartbeat_s: float = 0.5                  # out-of-process only: supervisor -> sink heartbeat
    measure_only: bool = False                # TTD measurement: alert on a local failure, take no action
    last_verified_file: str = None            # persisted last verified manifest hash: degraded cold start after a
                                              # restart while the registry is unreachable / stale


class Refused(RuntimeError):
    pass


# ============================================================================ alert sinks
class ListSink:
    def __init__(self):
        self.items, self._lock = [], threading.Lock()

    def emit(self, ev):
        with self._lock:
            self.items.append(ev)


class QueueSink:
    def __init__(self, q):
        self.q = q

    def emit(self, ev):
        try:
            self.q.put_nowait({k: v for k, v in ev.items() if k != "registry_raw"})
        except Exception:  # noqa: BLE001
            pass


class FileSink:
    def __init__(self, path):
        self.path, self._lock = Path(path), threading.Lock()

    def emit(self, ev):
        with self._lock, open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev, default=str) + "\n")


ALERT_CODES_RUN = {"SUSPECT", "EXPIRED", "NOT_ACTIVE", "MISMATCH", "NO_ACTIVE", "STALE", "REGISTRY_UNREACHABLE",
                   "METADATA_REJECTED", "LOG_INVALID"}


class GatewayLoaderV2:
    def __init__(self, gateway_id, reader, policy=None, sink=None, clock=time.time, name="gw"):
        from manifest import gateway_key
        self.gateway_id, self.gw = gateway_id, gateway_key(gateway_id)
        self.reader, self.policy, self.sink, self.clock, self.name = reader, policy or PolicyV2(), sink, clock, name
        self.v = None                 # Verified bundle (reference)
        self.det = None               # detector used by infer() (in process)
        self.expected = None
        self.state = "EMPTY"          # RUNNING | DEGRADED | REFUSED | EMPTY
        self.reason = None
        self.events = []
        self.last_registry_ok = None
        self.last_reg = None
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread = None
        self._alerted = set()

    # ------------------------------------------------------------------ events / alerts
    def _event(self, kind, code, ok, action="", detail="", **kw):
        ev = {"kind": kind, "code": code, "ok": ok, "action": action, "state": self.state, "detail": detail,
              "t_perf": time.perf_counter(), "t_wall": time.time(), "gateway": self.gateway_id, **kw}
        self.events.append(ev)
        if not ok and self.sink is not None:
            self.sink.emit({**ev, "type": "ALERT"})
        return ev

    def first_alarm_after(self, t_perf):
        for ev in list(self.events):
            if ev["t_perf"] >= t_perf and not ev["ok"]:
                return ev
        return None

    # ------------------------------------------------------------------ registry
    def _registry(self, mh):
        t0 = time.perf_counter()
        try:
            r = self.reader.verify(self.gw, mh, int(self.clock()))
        except StaleRead as ex:
            return None, "STALE", {"rpc_ms": (time.perf_counter() - t0) * 1e3, "rpc_detail": str(ex)[:80]}
        except Exception as ex:  # noqa: BLE001
            return None, "REGISTRY_UNREACHABLE", {"rpc_ms": (time.perf_counter() - t0) * 1e3,
                                                  "rpc_detail": type(ex).__name__}
        info = {"rpc_ms": (time.perf_counter() - t0) * 1e3}
        code = CODES_V2.get(r["code"], str(r["code"]))
        age = None
        if r.get("block_ts") is not None:
            age = self.clock() - r["block_ts"]
            info["block_age_s"] = round(age, 3)
        if code in ("OK", "SUSPECT") and self.policy.max_block_age_s is not None and age is not None \
                and age > self.policy.max_block_age_s:
            code = "STALE"
        if code in ("OK", "SUSPECT"):
            self.last_registry_ok = time.perf_counter()
        self.last_reg = r
        return r, code, info

    # ------------------------------------------------------------------ load (make-before-break)
    def verify_candidate(self, bundle_dir):
        """Full verification of a bundle WITHOUT touching the running detector. Returns (v, det, code, reg)."""
        try:
            m, mh = F.read_manifest(bundle_dir)
        except F.BundleError as ex:
            return None, None, ex.code, None
        except Exception as ex:  # noqa: BLE001
            return None, None, f"MANIFEST_INVALID ({type(ex).__name__})", None
        r, code, info = self._registry(mh)
        if code not in ("OK", "SUSPECT"):
            p = self.policy
            if not (p.on_failure == "degraded" and code in ("REGISTRY_UNREACHABLE", "STALE") and
                    p.last_verified_file and Path(p.last_verified_file).exists() and
                    json.loads(Path(p.last_verified_file).read_text()).get("manifest") == mh.hex()):
                return None, None, code, r
            code = "COLD_START_" + code       # last verified release, registry not confirming: degraded start
        try:
            v, det = F.verify_bundle(bundle_dir)
        except F.BundleError as ex:
            return None, None, ex.code, r
        return v, det, code, r

    def load(self, bundle_dir):
        with self._lock:
            t0 = time.perf_counter()
            v, det, code, r = self.verify_candidate(bundle_dir)
            dt = (time.perf_counter() - t0) * 1e3
            if v is None:
                act = "keep_running" if self.state in ("RUNNING", "DEGRADED") else "refuse"
                return self._event("load", code, False, act, str(bundle_dir), load_ms=dt)
            self._install(v, det)
            if code.startswith("COLD_START_"):
                self.state = "DEGRADED"
                return self._event("load", code[len("COLD_START_"):], False, "keep_last_verified (alert)",
                                   "cold start with the persisted last verified release", load_ms=dt,
                                   manifest=v.mh.hex())
            if self.policy.last_verified_file:
                Path(self.policy.last_verified_file).write_text(json.dumps({"manifest": v.mh.hex(),
                                                                            "bundle": str(bundle_dir),
                                                                            "t": time.time()}))
            ev = self._event("load", code, code == "OK", "run", str(bundle_dir), load_ms=dt,
                             manifest=v.mh.hex())
            if code == "SUSPECT":
                ev["ok"] = True
                self._alert_once("SUSPECT", "registry flags the release SUSPECT (alert, keeps running)")
            return ev

    def _install(self, v, det):
        self.v, self.det = v, det
        self.expected = v.expected(det)
        self.state, self.reason = "RUNNING", None
        self._alerted.clear()

    def _alert_once(self, code, detail):
        if code not in self._alerted:
            self._alerted.add(code)
            self._event("alert", code, False, "alert", detail)

    # ------------------------------------------------------------------ checks
    def local_check(self):
        """In-process integrity: the live objects against the verified expectation (+ files on disk)."""
        if self.v is None or self.det is None:
            return None
        rep = F.integrity_report(self.det, self.v)
        code = F.compare(rep, self.expected)
        if code is None and self.policy.recheck_files:
            try:
                F.check_files(self.v.dir, self.v.m)
            except F.BundleError as ex:
                code = "FILE_ON_DISK_CHANGED" if ex.code != "CODE_HASH_MISMATCH" else "CODE_ON_DISK_CHANGED"
        return code

    def restore(self):
        """Rebuild the detector from the verified bytes kept in memory by the loader."""
        try:
            det = self.v.build()
        except Exception:  # noqa: BLE001
            return False
        self.det = det
        return F.compare(F.integrity_report(det, self.v), self.expected) is None

    def refuse(self, reason):
        self.state, self.reason = "REFUSED", reason

    def do_local(self, reason="periodic"):
        with self._lock:
            if self.v is None or self.state == "REFUSED" and self.reason not in ("registry",):
                return None
            t0 = time.perf_counter()
            code = self.local_check()
            ms = (time.perf_counter() - t0) * 1e3
            if code is None:
                return self._event("local", "OK", True, "run", reason, check_ms=ms)
            if self.policy.measure_only:
                return self._event("local", code, False, "measure_only", reason, check_ms=ms)
            if self.policy.on_failure == "degraded":
                ev = self._event("local", code, False, "restore_from_verified_bytes", reason, check_ms=ms)
                t1 = time.perf_counter()
                if self.restore():
                    self._event("local", "RESTORED", True, "run", code, restore_ms=(time.perf_counter() - t1) * 1e3)
                    return ev
                self.refuse("integrity")
                self._event("local", "RESTORE_FAILED", False, "refuse", code)
                return ev
            self.refuse("integrity")
            return self._event("local", code, False, "refuse", reason, check_ms=ms)

    def do_registry(self, reason="periodic"):
        with self._lock:
            if self.v is None:
                return None
            r, code, info = self._registry(self.v.mh)
            p = self.policy
            if code == "OK":
                if self.state == "REFUSED" and self.reason == "registry":
                    ok = self.restore()
                    self.state, self.reason = ("RUNNING", None) if ok else ("REFUSED", "integrity")
                    self._alerted.clear()
                    return self._event("registry", "RESUMED", True, "run", "registry answers again", **info)
                if self.state == "DEGRADED":
                    self.state, self.reason = "RUNNING", None
                self._alerted.clear()
                return self._event("registry", code, True, "run", reason, **info)
            if code == "SUSPECT":
                self._alert_once("SUSPECT", "release flagged SUSPECT by an approver (keeps running)")
                return self._event("registry", code, True, "run (alert)", reason, **info)
            if code in ("NOT_ACTIVE", "MISMATCH", "NO_ACTIVE") and r is not None:
                sw = self._auto_reload(r)
                if sw is not None:
                    return sw
            if code == "REVOKED":
                sw = self._auto_reload(r) if r is not None else None
                if sw is not None:
                    return sw
                self.refuse("revoked")
                return self._event("registry", code, False, "refuse", "release revoked by k approvers", **info)
            if code in ("REGISTRY_UNREACHABLE", "STALE", "METADATA_REJECTED", "LOG_INVALID") and \
                    p.on_failure == "fail_closed":
                age = time.perf_counter() - (self.last_registry_ok or -1e18)
                if age <= p.registry_grace_s:
                    return self._event("registry", code, False, "keep (grace)", reason, **info)
                self.refuse("registry")
                return self._event("registry", code, False, "refuse", reason, **info)
            if p.on_failure == "fail_closed":
                self.refuse("registry" if code in ("EXPIRED",) else "release")
                return self._event("registry", code, False, "refuse", reason, **info)
            self.state = "DEGRADED"
            return self._event("registry", code, False, "keep_last_verified (alert)", reason, **info)

    def _auto_reload(self, r):
        """Registry names another active manifest: stage it from the inbox (verify fully), then switch."""
        inbox = self.policy.inbox
        am = r.get("active_manifest")
        if not inbox or not am or am == b"\0" * 32:
            return None
        for d in sorted(Path(inbox).iterdir()):
            mf = d / "manifest.json"
            if not mf.exists():
                continue
            import hashlib
            if hashlib.sha256(mf.read_bytes()).digest() != am:
                continue
            t0 = time.perf_counter()
            v, det, code, _ = self.verify_candidate(d)
            if v is None:
                return None
            gap_state = self.state
            self._install(v, det)
            return self._event("registry", "SWITCHED", True, "run", f"staged {d.name} (previous state {gap_state})",
                               switch_ms=(time.perf_counter() - t0) * 1e3, manifest=v.mh.hex())
        return None

    # ------------------------------------------------------------------ inference
    def infer(self, x):
        det = self.det
        if self.state in ("REFUSED", "EMPTY") or det is None:
            raise Refused(self.reason or "no verified detector")
        return det.predict(x)

    # ------------------------------------------------------------------ monitor (two schedules)
    def _wait(self, mean):
        return random.expovariate(1.0 / mean) if self.policy.jitter else mean

    def start_monitor(self):
        self._stop.clear()

        def loop():
            p = self.policy
            t_local = time.perf_counter() + self._wait(p.local_interval_s)
            t_reg = time.perf_counter() + self._wait(p.registry_interval_s)
            while not self._stop.is_set():
                now = time.perf_counter()
                nxt = min(t_local, t_reg)
                if now < nxt:
                    self._stop.wait(min(nxt - now, 0.05))
                    continue
                if now >= t_local:
                    self.do_local()
                    t_local = time.perf_counter() + self._wait(self.policy.local_interval_s)
                if now >= t_reg:
                    self.do_registry()
                    t_reg = time.perf_counter() + self._wait(self.policy.registry_interval_s)
        self._thread = threading.Thread(target=loop, name=f"{self.name}-monitor", daemon=True)
        self._thread.start()

    def stop_monitor(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None

    def policy_dict(self):
        return asdict(self.policy)
