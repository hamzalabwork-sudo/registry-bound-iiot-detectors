"""Attested gateway loader: runs a detector only if what is in memory matches the registry.

Bundle formats (formats.py, chosen by the manifest's schema): the dev placeholder format
"p4-manifest/1" (MANIFEST.md) and the paper4/train artefact "p4-model-manifest/1" (PROTOCOL_P4 sec. 9).

Load (before each inference session), verify-before-deserialise order:
  1. read the manifest, H = SHA-256 (dev: of its canonical JSON; train: of the canonical file bytes)
  2. dev format: manifest.gateway_id must be this gateway (train format: binding = registry entry)
  3. registry.verify(gateway, H, now) must return OK         (EVM backends or signed log)
  4. weights file / feature schema / preprocessing: SHA-256 of the bytes == manifest (before parsing)
  5. deserialise the verified bytes, build the architecture named in the manifest, load the state dict
  6. in-memory weights digest == manifest; threshold = the manifest's threshold
Re-verification (periodic, configurable interval; background thread or inline before inference):
  in-memory weights hash, threshold actually used, preprocessing arrays actually used, feature schema,
  in-memory manifest hash, optional re-hash of the model file on disk, and a fresh registry read
  (catches revocation / expiry / a newer activation).

Policy.on_failure:
  "fail_closed"          refuse to run (no detector) and raise an alarm
  "keep_last_verified"   alarm, keep (or restore from the verified snapshot) the last verified
                         detector, but only while the registry still says that manifest is OK;
                         a revoked/expired/superseded release is never kept. Registry unreachable:
                         keep for registry_grace_s after the last successful registry check.

Every step returns a structured Event (dict) with millisecond timings.
"""
import copy
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from formats import detect_format
from manifest import file_sha256, gateway_key

REG_CODES = {0: "OK", 1: "NO_ACTIVE", 2: "MISMATCH", 3: "EXPIRED", 4: "REVOKED", 5: "NOT_ACTIVE", 6: "STALE",
             7: "LOG_INVALID"}


@dataclass
class Policy:
    on_failure: str = "fail_closed"          # | "keep_last_verified"
    reverify_interval_s: float = 5.0         # 0/None = only at load
    recheck_file: bool = False               # re-hash the model file on disk at each re-verification
    registry_grace_s: float = 0.0            # keep_last_verified only: tolerated registry outage
    inline_reverify: bool = True             # infer() re-verifies first if the interval has elapsed


class Event(dict):
    pass


class Refused(RuntimeError):
    pass


class GatewayLoader:
    def __init__(self, gateway_id, reader, policy=None, clock=time.time, name="loader"):
        self.gateway_id, self.gw = gateway_id, gateway_key(gateway_id)
        self.reader, self.policy, self.clock, self.name = reader, policy or Policy(), clock, name
        self.active = None            # Detector actually used by infer()
        self.verified = None          # last verified record (manifest, hash, snapshot)
        self.events = []
        self.alarms = []
        self.last_verify_perf = None
        self.last_registry_ok_perf = None
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread = None

    # ------------------------------------------------------------------ helpers
    def _event(self, kind, ok, code, detail="", timings=None, **kw):
        ev = Event(kind=kind, ok=ok, code=code, detail=detail, t_wall=self.clock(), t_perf=time.perf_counter(),
                   timings_ms={k: round(v * 1000, 4) for k, v in (timings or {}).items()}, **kw)
        self.events.append(ev)
        if not ok:
            self.alarms.append(ev)
        return ev

    def _registry(self, mh, t):
        t0 = time.perf_counter()
        try:
            r = self.reader.verify(self.gw, mh, int(self.clock()))
        except Exception as ex:  # noqa: BLE001
            t["registry_rpc"] = time.perf_counter() - t0
            return None, f"REGISTRY_UNREACHABLE ({type(ex).__name__})"
        t["registry_rpc"] = time.perf_counter() - t0
        code = REG_CODES.get(r["code"], str(r["code"]))
        if code == "OK":
            self.last_registry_ok_perf = time.perf_counter()
        return r, code

    # ------------------------------------------------------------------ load
    def load(self, bundle_dir, manifest_name="manifest.json"):
        """bundle_dir holds manifest.json, the model file named in it, feature_schema.json,
        preprocessing.json. Returns the load Event; self.active is set only on success."""
        with self._lock:
            return self._load(Path(bundle_dir), manifest_name)

    def _load(self, d, manifest_name):
        t, T0 = {}, time.perf_counter()
        info = {"bundle": str(d)}

        def fail(code, detail="", reg=None):
            t["total"] = time.perf_counter() - T0
            ev = self._event("load", False, code, detail, t, registry=reg, **info)
            ev["action"] = self._on_failure(code)
            return ev

        t0 = time.perf_counter()
        try:
            fmt = detect_format(d)
            m, mh, problem = fmt.read_manifest(d)
        except Exception as ex:  # noqa: BLE001
            return fail("MANIFEST_INVALID", f"{type(ex).__name__}: {str(ex)[:80]}")
        if problem:
            return fail("MANIFEST_INVALID", problem)
        t["manifest_hash"] = time.perf_counter() - t0
        info.update(manifest_hash=mh.hex(), version=m.get("version"), format=fmt.name)
        gp = fmt.gateway_problem(m, self.gateway_id)
        if gp:
            return fail(gp, f"manifest for {m.get('gateway_id')!r}")
        reg, code = self._registry(mh, t)
        if code != "OK":
            return fail(code, "registry rejected the manifest hash", reg)
        t0 = time.perf_counter()
        code, aux = fmt.check_files(d, m)            # hashes only: nothing deserialised yet
        t["file_hashes"] = time.perf_counter() - t0
        if code:
            return fail(code, "file differs from the manifest", reg)
        t0 = time.perf_counter()
        try:
            det = fmt.build(m, aux)
        except Exception as ex:  # noqa: BLE001
            return fail("LOAD_ERROR", f"{type(ex).__name__}: {str(ex)[:80]}", reg)
        t["deserialize"] = time.perf_counter() - t0
        t0 = time.perf_counter()
        wh = fmt.weights_digest(det)
        t["weights_hash"] = time.perf_counter() - t0
        if wh != fmt.expected_weights(m):
            return fail("WEIGHTS_HASH_MISMATCH", "", reg)
        snap = {k: v.detach().clone() for k, v in det.model.state_dict().items()}
        self.active = det
        self.verified = {"manifest": copy.deepcopy(m), "mh": mh, "snapshot": snap, "aux": aux, "fmt": fmt,
                         "dir": d}
        self.last_verify_perf = time.perf_counter()
        t["total"] = time.perf_counter() - T0
        ev = self._event("load", True, "OK", "", t, registry=reg, **info)
        ev["action"] = "run"
        return ev

    # ------------------------------------------------------------------ re-verification
    def reverify(self, reason="periodic"):
        with self._lock:
            return self._reverify(reason)

    def _local_integrity(self, det, t):
        """Returns None if what is in memory matches the verified manifest, else a code."""
        v, m, fmt = self.verified, self.verified["manifest"], self.verified["fmt"]
        t0 = time.perf_counter()
        if fmt.hash_obj(m) != v["mh"]:
            return "MANIFEST_MEMORY_TAMPERED"
        if det is None:
            return "NO_DETECTOR"
        code = fmt.integrity(det, m, v["aux"])
        t["memory_hashes"] = time.perf_counter() - t0
        if code:
            return code
        if self.policy.recheck_file:
            t0 = time.perf_counter()
            try:
                fh = file_sha256(v["aux"]["file"])
            except OSError:
                fh = None
            t["file_hash"] = time.perf_counter() - t0
            if fh != v["aux"]["file_sha256"]:
                return "FILE_ON_DISK_CHANGED"
        return None

    def _reverify(self, reason):
        t, T0 = {}, time.perf_counter()
        if self.verified is None:
            return self._event("reverify", False, "NOTHING_VERIFIED", reason, t, action="refuse")
        local = self._local_integrity(self.active, t)
        reg, code = self._registry(self.verified["mh"], t)
        self.last_verify_perf = time.perf_counter()
        t["total"] = time.perf_counter() - T0
        info = {"manifest_hash": self.verified["mh"].hex(), "version": self.verified["manifest"].get("version"),
                "reason": reason}
        if local is None and code == "OK":
            return self._event("reverify", True, "OK", "", t, registry=reg, action="run", **info)
        if local is not None:
            ev = self._event("reverify", False, local, f"registry={code}", t, registry=reg, **info)
            ev["action"] = self._on_failure(local, registry_code=code)
            return ev
        ev = self._event("reverify", False, code, "", t, registry=reg, **info)
        ev["action"] = self._on_failure(code, registry_code=code)
        return ev

    # ------------------------------------------------------------------ policy
    def _on_failure(self, code, registry_code=None):
        """Applies the configured policy; returns the action taken."""
        if self.policy.on_failure != "keep_last_verified" or self.verified is None:
            self.active = None
            return "refuse"
        # keep_last_verified: only a release the registry still accepts may keep running
        if registry_code is None or code.startswith("REGISTRY_UNREACHABLE"):
            reg, registry_code = self._registry(self.verified["mh"], {})
        if registry_code.startswith("REGISTRY_UNREACHABLE"):
            ok_age = (time.perf_counter() - self.last_registry_ok_perf) if self.last_registry_ok_perf else 1e18
            if ok_age > self.policy.registry_grace_s:
                self.active = None
                return "refuse (registry unreachable beyond grace)"
        elif registry_code != "OK":
            self.active = None
            return f"refuse (last verified release is {registry_code})"
        tt = {}
        if self.active is not None and self._local_integrity(self.active, tt) is None:
            return "keep_last_verified"
        self.active = self._restore()
        return "restored_last_verified" if self.active is not None else "refuse (snapshot corrupted)"

    def _restore(self):
        v, m, fmt = self.verified, self.verified["manifest"], self.verified["fmt"]
        if fmt.snapshot_digest(v["snapshot"]) != fmt.expected_weights(m):
            return None
        return fmt.build(m, v["aux"], state=v["snapshot"])

    # ------------------------------------------------------------------ inference
    def infer(self, x):
        p = self.policy
        if (p.inline_reverify and p.reverify_interval_s and self.last_verify_perf is not None
                and time.perf_counter() - self.last_verify_perf >= p.reverify_interval_s):
            self.reverify("inline")
        det = self.active
        if det is None:
            self._event("infer", False, "REFUSED", "no verified detector", action="refuse")
            raise Refused("no verified detector")
        return det.predict(x)

    # ------------------------------------------------------------------ background monitor
    def start_monitor(self):
        if not self.policy.reverify_interval_s:
            return
        self._stop.clear()

        def loop():
            while not self._stop.wait(self.policy.reverify_interval_s):
                if self.verified is not None and self.active is not None:   # refused: wait for a new load()
                    self.reverify("periodic")
        self._thread = threading.Thread(target=loop, name=f"{self.name}-monitor", daemon=True)
        self._thread.start()

    def stop_monitor(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None

    def first_alarm_after(self, t_perf, kinds=("load", "reverify", "infer")):
        for ev in self.events:
            if ev["t_perf"] >= t_perf and not ev["ok"] and ev["kind"] in kinds:
                return ev
        return None


def summarize(ev):
    """Short JSON-safe view of an event."""
    out = {k: ev.get(k) for k in ("kind", "ok", "code", "detail", "action", "version", "timings_ms")}
    reg = ev.get("registry")
    if reg:
        out["registry"] = {k: (v.hex() if isinstance(v, bytes) else v) for k, v in reg.items()}
    return out

