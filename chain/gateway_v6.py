"""Gateway supervisor v6 (round-5 R3 M1/M3/M5, R6 M2, R8 M2, R9; work items 2-4): an independent service.

As v5 (independent supervisor started by the service manager through launch_v6 / boot_v6; authenticated plant channel;
signed events + heartbeat to EXTERNAL sinks; three availability policies; in-memory self-check outside the inference
lock; quarantine after repeated rebuilds; input-domain and consistency flags; extractor binding) with these changes:
  * SECURE TIME: a registry answer is fresh only if the reader says time_fresh (after a cold start: a signed time
    strictly newer than anything the gateway may have seen before) AND its age is <= max_block_age_s.
  * BOUNDED BUDGET PERSISTED: the offline budget max_offline_s is CONSUMED in monotonic time while the gateway serves
    without a fresh confirmation; the consumption is persisted (fsync, MAC'd state) every P = min(max_offline_s / 4,
    60) s of consumption, and every cold start charges P more than was persisted (pessimistic), so reboots can never
    extend the total degraded service beyond max_offline_s. No wall-clock arithmetic is involved.
  * RUNTIME IDENTITY: a release is installed only if it lists the runtime id the LAUNCHER recomputed from the enforced
    lock and its model_code equals the enforced model-library hashes (formats_v6).
  * GOSSIP / EXTERNAL CHANNEL HARDENING: datagrams > 16 KiB dropped; nesting pre-scan (<= 32 brackets) before
    json.loads; EVERY exception caught per datagram; per-source and global token buckets; the reader does count / format
    checks before any signature recovery and recovers outside its lock; only k-signed revocations are accepted and
    forwarded (no withdrawals, no rotation cancellations - removed in v6).
  * WATCHDOG: every monitor / server thread is supervised; a dead thread raises a signed THREAD_DIED alert and is
    restarted.
  * ALARMS (decisions flagged as attacks) also go to the external signed sink (aggregated, at most one event per
    alarm_report_s).
  * plant channel: at most max_plant_conns concurrent connections; frames <= 16 MiB (channel_v6).
"""
import hashlib
import json
import os
import secrets
import socket
import threading
import time
import traceback
from pathlib import Path

import numpy as np

import channel_v6 as C

CODES = {0: "OK", 1: "NO_ACTIVE", 2: "MISMATCH", 3: "EXPIRED", 4: "REVOKED", 5: "NOT_ACTIVE"}
STATE_FILES = ("reader_state.json", "release_state.json")
MAX_DGRAM, MAX_BRACKETS = 16384, 32


class Unavailable(RuntimeError):
    pass


def _make_reader(spec, state, state_dir, group_mode, persist_min_s):
    if spec["kind"] == "proof":
        import lightclient_v6 as LC
        anchor = json.loads(Path(spec["anchor"]).read_text())
        return LC.ProofReaderV6(anchor, spec["url"], mode=spec.get("mode", "clique"),
                                confirmations=spec.get("confirmations", 2), state=state,
                                timeout=spec.get("timeout", 10.0), proxy=spec.get("proxy"),
                                future_tolerance_s=spec.get("future_tolerance_s", 15.0), group_mode=group_mode,
                                persist_min_s=persist_min_s, follow=spec.get("follow", "auto"),
                                tip_threshold=spec.get("tip_threshold", 16))
    if spec["kind"] == "tuf":
        import tuf_v6 as T
        anchor = json.loads(Path(spec["anchor"]).read_text())
        return T.TufReaderV6(anchor, spec["url"], Path(state_dir) / "tuf_metadata", state=state, group_mode=group_mode,
                             persist_min_s=persist_min_s, ca_file=spec.get("ca_file"), proxy=spec.get("proxy"),
                             timeout=spec.get("timeout", 10.0))
    raise ValueError(spec["kind"])


class TokenBucket:
    def __init__(self, rate, burst):
        self.rate, self.burst, self.tokens, self.t = float(rate), float(burst), float(burst), time.monotonic()

    def take(self):
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.t) * self.rate)
        self.t = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


class SupervisorV6:
    def __init__(self, cfg, key, lock_doc, records, boot_info):
        import formats_v6 as F
        from lightclient_v6 import MacStateV6
        from manifest import gateway_key
        self.cfg, self.lock_doc, self.records, self.boot = cfg, lock_doc, records, boot_info
        self.build = cfg.get("build", "production")
        self.runtime_id = (boot_info.get("launch") or {}).get("runtime_id")
        self.model_code = (boot_info.get("launch") or {}).get("model_code")
        self.sd = Path(cfg["state_dir"])
        self.key = key
        self.gw = gateway_key(cfg["gateway_id"])
        self.boot_id = secrets.token_hex(8)
        raw = Path(cfg["alert_key_file"]).read_bytes()
        self.alerts = C.AlertSender(C.ed25519_load(raw), cfg.get("sinks", []), cfg["gateway_id"], self.boot_id,
                                    self.build)
        self.plant_key = Path(cfg["plant_key_file"]).read_bytes()
        pm = float(cfg.get("persist_min_s", 30.0))
        self.st_reader = MacStateV6(self.sd / "reader_state.json", key, "reader", pm)
        self.st_release = MacStateV6(self.sd / "release_state.json", key, "release", 0.0)
        self.reader = _make_reader(cfg["reader"], self.st_reader, self.sd, bool(cfg.get("group_mode", False)), pm)
        self.local = cfg.get("local_policy", {})
        self.policy, _ = F.effective_policy({}, self.local)
        self.v = self.det = self.expected = self.domain = self.consistency = None
        self.state, self.reason = "EMPTY", None
        self.verified_load = False
        self.offline_used = 0.0             # budget consumed since the last fresh confirmation (s, monotonic)
        self.offline_persisted = 0.0
        self._off_t = None
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.rebuilds = []
        self.n_local = 0
        self.stat_ref = {}
        self.records_seen = 0
        self.gossip_seen = set()
        self.bucket_src, self.bucket_all = {}, TokenBucket(cfg.get("gossip_rate_all", 50), 100)
        self.threads = {}
        self.plant_conns = 0
        self.alarm_acc = {"rows": 0, "alarms": 0, "t": time.monotonic()}
        self.counters = {"served": 0, "unavailable": 0, "degraded_served": 0, "rows_nonfinite": 0,
                         "rows_out_of_domain": 0, "rows_inconsistent": 0, "registry_reads": 0, "registry_read_s": 0.0,
                         "local_checks": 0, "local_check_s": 0.0, "selfcheck_hash_s": 0.0, "state_writes": 0,
                         "external_accepted": 0, "external_rejected": 0, "gossip_dropped": 0, "gossip_rate_limited": 0,
                         "thread_restarts": 0, "alarms": 0, "alarm_events": 0, "plant_conn_refused": 0,
                         "state_write_errors": 0}
        self._alerted = {}
        self.ex_sha = F.extractor_sha256(cfg["extractor"]) if cfg.get("extractor") else None
        for name, st in (("reader", self.st_reader), ("release", self.st_release)):
            if st.status == "forged":
                self.event("boot", "STATE_FORGED", False, "ignore state (alert)", f"{name} state fails its MAC")
            elif st.status == "missing":
                self.event("boot", "STATE_MISSING", False, "alert", f"{name} state missing after provisioning")
        hd = (boot_info or {}).get("hardening") or {}
        if hd.get("yama_ptrace_scope") == 0:
            self.event("boot", "YAMA_SCOPE_0", False, "alert", "kernel.yama.ptrace_scope = 0")
        self.event("boot", "BOOT", True, "start", build=self.build, boot=boot_info)

    # ------------------------------------------------------------------ events (signed, external)
    def event(self, kind, code, ok, action="", detail="", **kw):
        ev = {"kind": kind, "code": code, "ok": ok, "action": action, "state": self.state, "detail": str(detail)[:300],
              "t_wall": time.time(), "t_mono": time.monotonic(), **kw}
        try:
            self.alerts.send(ev)
        except Exception:  # noqa: BLE001
            pass
        return ev

    def alert_once(self, code, detail, rearm_s=None, **kw):
        t = self._alerted.get(code)
        if t is None or (rearm_s is not None and time.monotonic() - t > rearm_s):
            self._alerted[code] = time.monotonic()
            return self.event("alert", code, False, "alert", detail, **kw)
        return None

    # ------------------------------------------------------------------ state
    def _rel_state(self):
        return dict(self.st_release.data) if self.st_release.status == "ok" else {}

    def _save_rel(self, d):
        try:
            self.st_release.save(d)
            self.counters["state_writes"] += 1
            return True
        except OSError as ex:                                     # e.g. ENOSPC on a full shared filesystem
            self.counters["state_write_errors"] += 1
            self.alert_once("STATE_WRITE_FAILED", f"{type(ex).__name__}: {ex}", rearm_s=10)
            return False

    def _budget_p(self, pol=None):
        p = pol or self.policy
        return max(1.0, min(float(p["max_offline_s"]) / 4.0, 60.0))

    # ------------------------------------------------------------------ registry
    def registry(self, mh):
        t0 = time.perf_counter()
        try:
            r = self.reader.verify(self.gw, mh)
        except Exception as ex:  # noqa: BLE001
            code = getattr(ex, "code", None)
            info = {"rpc_ms": round((time.perf_counter() - t0) * 1e3, 2), "detail": str(ex)[:160]}
            if code and code not in ("UNREACHABLE",):
                return None, f"READ_REJECTED_{code}", info
            return None, "REGISTRY_UNREACHABLE", info
        finally:
            self.counters["registry_reads"] += 1
            self.counters["registry_read_s"] += time.perf_counter() - t0
        info = {"rpc_ms": round((time.perf_counter() - t0) * 1e3, 2), "block": r.get("block")}
        code = CODES.get(r["code"], str(r["code"]))
        age = r["now_eff"] - r["block_ts"]
        info["block_age_s"] = round(age, 2)
        info["time_fresh"] = bool(r.get("time_fresh"))
        if code == "OK" and (age > self.policy["max_block_age_s"] or not r.get("time_fresh")):
            code = "STALE" if r.get("time_fresh") else "STALE_COLD"
        if code == "REVOKED":
            self._terminal_revoke(mh)
        return r, code, info

    def _terminal_revoke(self, mh):
        d = self._rel_state()
        rv = set(d.get("revoked", []))
        if mh.hex() not in rv:
            rv.add(mh.hex())
            d["revoked"] = sorted(rv)
            self._save_rel(d)

    def _is_revoked(self, mh):
        return mh.hex() in self._rel_state().get("revoked", []) or self.reader.is_revoked_ext(mh)

    def _fresh(self, mh):
        self.offline_used, self._off_t = 0.0, None
        d = self._rel_state()
        if d.get("offline_mh") != mh.hex() or d.get("offline_used_s", 0) != 0:
            d.update(offline_mh=mh.hex(), offline_used_s=0.0)
            if self._save_rel(d):
                self.offline_persisted = 0.0

    # ------------------------------------------------------------------ load
    def verify_candidate(self, bundle_dir, cold):
        import formats_v6 as F
        try:
            m, mh = F.read_manifest_v6(bundle_dir)
        except F.BundleError as ex:
            return None, None, ex.code, None, None
        except Exception as ex:  # noqa: BLE001
            return None, None, f"MANIFEST_INVALID ({type(ex).__name__})", None, None
        if self._is_revoked(mh):
            return None, None, "REVOKED_TERMINAL", None, mh
        if self.ex_sha is not None and m["extractor"].get("sha256") != self.ex_sha:
            return None, None, "EXTRACTOR_MISMATCH", None, mh
        r, code, info = self.registry(mh)
        if code != "OK":
            d = self._rel_state()
            pol = self.policy_of(m)
            charged = float(d.get("offline_used_s", 1e18)) + self._budget_p(pol)
            if (cold and pol["on_failure"] == "bounded" and d.get("offline_mh") == mh.hex()
                    and charged < pol["max_offline_s"] and code != "REVOKED"):
                code = "COLD_START_DEGRADED"
            else:
                return None, None, ("COLD_START_REFUSED_" + code) if cold else code, {**(info or {}), "r": r}, mh
        try:
            v, det = F.verify_bundle_v6(bundle_dir, self.runtime_id, self.model_code)
        except F.BundleError as ex:
            return None, None, ex.code, r, mh
        if v.mh != mh:
            return None, None, "MANIFEST_CHANGED", r, mh
        extra = F.extra_files(bundle_dir, v.m)
        if extra:
            self.event("load", "BUNDLE_EXTRA_FILE", False, "ignored (never read)", ",".join(extra[:5]))
        return v, det, code, r, mh

    def policy_of(self, m):
        import formats_v6 as F
        return F.effective_policy(m["policy"], self.local)[0]

    def load(self, bundle_dir):
        with self.lock:
            t0 = time.perf_counter()
            cold = not self.verified_load
            v, det, code, r, mh = self.verify_candidate(bundle_dir, cold)
            ms = (time.perf_counter() - t0) * 1e3
            if v is None:
                act = "keep_running" if self.state in ("RUNNING", "DEGRADED") else "refuse"
                return self.event("load", code, False, act, str(bundle_dir), load_ms=ms)
            self._install(v, det)
            self.verified_load = True
            if code == "COLD_START_DEGRADED":
                self.state = "DEGRADED"
                d = self._rel_state()
                self.offline_used = float(d.get("offline_used_s", 0.0)) + self._budget_p()
                self._off_t = time.monotonic()
                d.update(offline_mh=v.mh.hex(), offline_used_s=self.offline_used)
                if self._save_rel(d):
                    self.offline_persisted = self.offline_used
                self.alert_once("COLD_START_DEGRADED", "cold start: serving the last verified release, degraded",
                                budget_used_s=round(self.offline_used, 2))
            else:
                self._fresh(v.mh)
            d = self._rel_state()
            d.update(bundle=str(bundle_dir), manifest=v.mh.hex())
            self._save_rel(d)
            ev = self.event("load", code, True, "run", str(bundle_dir), load_ms=ms, manifest=v.mh.hex(),
                            policy=self.policy, runtime_id=self.runtime_id)
            self.start_monitor()
            return ev

    def _install(self, v, det):
        import consistency_v5 as CV
        import formats_v6 as F
        pol, ignored = F.effective_policy(v.m["policy"], self.local)
        if ignored:
            self.event("config", "CONFIG_POLICY_IGNORED", False, "use the manifest policy", str(ignored))
        names = [r["name"] for r in det.feature_schema["raw_features"]]
        cons = CV.ConsistencyCheck(v.relations, names)
        with self.lock:
            self.v, self.det = v, det
            self.expected = v.expected(det)
            self.expected["globals"] = F.globals_fingerprint(v.mods)
            self.globals_fp0 = self.expected["globals"]
            self.globals_ref = {(m.__name__, k): (val, repr(val) if isinstance(val, (int, float, str, bool, bytes))
                                                  else None)
                                for m in v.mods for k, val in vars(m).items() if not k.startswith("__")}
            self.domain = F.DomainCheck(v.domain, det.feature_schema)
            self.consistency = cons
            self.policy = pol
            self.reader.c = max(getattr(self.reader, "c", 0), pol["confirmations"])
            self.state, self.reason = "RUNNING", None
            self._alerted.clear()
            self.stat_ref = self._stats()
            self.normal_label = int(getattr(det, "normal_index", 0) or 0)

    def refuse(self, reason):
        if self.state != "REFUSED" or self.reason != reason:
            self.state, self.reason = "REFUSED", reason
            return True
        return False

    # ------------------------------------------------------------------ local checks (in-memory)
    def _watched_files(self):
        import formats_v6 as F
        out = [Path(self.v.dir) / f for f in ("manifest.json", *F.bundle_files(self.v.m))]
        out += [self.sd / f for f in STATE_FILES]
        return out

    def _stats(self):
        st = {}
        for p in self._watched_files():
            try:
                s = os.stat(p)
                st[str(p)] = (s.st_mtime_ns, s.st_size, s.st_ino)
            except OSError:
                st[str(p)] = None
        return st

    def local_check(self):
        import formats_v6 as F
        self.n_local += 1
        t0 = time.perf_counter()
        rep = F.integrity_report(self.det, self.v)
        rep["globals"] = F.globals_fingerprint(self.v.mods)
        code = F.compare(rep, self.expected)
        if code is None and rep["globals"] != self.globals_fp0:
            code = "GLOBALS_CHANGED"
        if code is None and self.n_local % 4 == 0 and not self.v.blobs_ok():
            code = "VERIFIED_BYTES_CORRUPTED"
        self.counters["selfcheck_hash_s"] += time.perf_counter() - t0
        if code is not None:
            return "REFERENCE_" + code
        cur = self._stats()
        for p, s in cur.items():
            if s != self.stat_ref.get(p):
                if Path(p).name in STATE_FILES:
                    if s is None:
                        return "STATE_DELETED"
                    continue
                if s is None:
                    return "FILE_ON_DISK_CHANGED"
                try:
                    F.check_files_v5(self.v.dir, self.v.m)
                except F.BundleError:
                    return "FILE_ON_DISK_CHANGED"
        self.stat_ref = {**self.stat_ref, **{p: s for p, s in cur.items()}}
        if len(self.records) > self.records_seen:
            new = self.records[self.records_seen:]
            self.records_seen = len(self.records)
            return f"IMPORT_GUARD_{new[-1][0]}"
        return None

    def do_local(self):
        if self.v is None:
            return None
        t0 = time.perf_counter()
        code = self.local_check()
        ms = (time.perf_counter() - t0) * 1e3
        self.counters["local_checks"] += 1
        self.counters["local_check_s"] += ms / 1e3
        self._check_offline()
        self._flush_alarms()
        if code is None:
            return {"code": "OK", "check_ms": ms}
        if not code.startswith("REFERENCE_"):
            self.alert_once(code, "files / state / imports changed outside the supervisor's control", rearm_s=30)
            return {"code": code, "check_ms": ms}
        t_det = time.perf_counter()
        self.event("local", code, False, "rebuild reference", check_ms=ms, t_detect_wall=time.time())
        now = time.monotonic()
        self.rebuilds = [t for t in self.rebuilds if now - t <= self.policy["rebuild_window_s"]] + [now]
        with self.lock:
            if len(self.rebuilds) > self.policy["rebuild_limit"]:
                if self.refuse("quarantine"):
                    self.event("local", "QUARANTINE", False, "refuse",
                               f"{len(self.rebuilds)} rebuilds within {self.policy['rebuild_window_s']} s")
                return {"code": code}
            ok = self._rebuild()
            self.event("local", "REBUILT" if ok else "REBUILD_FAILED", ok, "run" if ok else "refuse",
                       rebuild_ms=(time.perf_counter() - t_det) * 1e3, t_wall=time.time())
            if not ok:
                self.refuse("integrity")
        return {"code": code}

    def _rebuild(self):
        import formats_v6 as F
        try:
            import ast
            for (mn, k), (val, lit) in self.globals_ref.items():
                mod = next(m for m in self.v.mods if m.__name__ == mn)
                cur = vars(mod).get(k)
                if lit is not None:
                    if repr(cur) != lit or cur is val:
                        setattr(mod, k, type(val)(ast.literal_eval(lit)))
                elif cur is not val:
                    setattr(mod, k, val)
            blobs = self.v.blobs if self.v.blobs_ok() else None
            v, det = F.verify_bundle_v6(self.v.dir, self.runtime_id, self.model_code, blobs_in=blobs)
            if v.mh != self.v.mh:
                return False
            exp = v.expected(det)
            exp["globals"] = F.globals_fingerprint(v.mods)
            if exp["globals"] != self.globals_fp0:
                return False
            self.v, self.det, self.expected = v, det, exp
            rep = F.integrity_report(det, v)
            return F.compare(rep, exp) is None
        except Exception:  # noqa: BLE001
            return False

    # ------------------------------------------------------------------ availability policy + persisted budget
    def _check_offline(self):
        with self.lock:
            p = self.policy
            if p["on_failure"] != "bounded" or self.v is None:
                return
            if self.state == "DEGRADED":
                now = time.monotonic()
                if self._off_t is not None:
                    self.offline_used += now - self._off_t
                self._off_t = now
                if self.offline_used - self.offline_persisted >= self._budget_p():
                    d = self._rel_state()
                    d.update(offline_mh=self.v.mh.hex(), offline_used_s=round(self.offline_used, 3))
                    if self._save_rel(d):
                        self.offline_persisted = self.offline_used
                if self.offline_used > p["max_offline_s"]:
                    d = self._rel_state()
                    d.update(offline_mh=self.v.mh.hex(), offline_used_s=round(self.offline_used, 3))
                    self._save_rel(d)
                    if self.refuse("offline_bound"):
                        self.event("registry", "OFFLINE_BOUND_EXCEEDED", False, "refuse",
                                   f"offline budget {p['max_offline_s']} s used up",
                                   budget_used_s=round(self.offline_used, 2))
            else:
                self._off_t = None

    def do_registry(self):
        v = self.v
        if v is None:
            if self.cfg.get("bundle"):
                self.load(self.cfg["bundle"])
            return None
        r, code, info = self.registry(v.mh)
        with self.lock:
            if self.v is not v:
                return None
            p = self.policy
            if code == "OK":
                self._fresh(v.mh)
                if self.state == "REFUSED" and self.reason in ("registry", "offline_bound"):
                    self.state, self.reason = "RUNNING", None
                    self._alerted.clear()
                    return self.event("registry", "RESUMED", True, "run", **info)
                if self.state == "DEGRADED":
                    self.state = "RUNNING"
                    self.event("registry", "CONFIRMED", True, "run", **info)
                return {"code": code, **info}
            if code in ("NOT_ACTIVE", "MISMATCH", "NO_ACTIVE", "REVOKED") and r is not None:
                sw = self._auto_reload(r)
                if sw is not None:
                    return sw
            if code == "REVOKED" or self._is_revoked(v.mh):
                if self.refuse("revoked"):
                    return self.event("registry", "REVOKED", False, "refuse", "release revoked by k approvers", **info)
                return {"code": code, **info}
            if self.state == "REFUSED" and self.reason in ("quarantine", "integrity", "revoked"):
                return {"code": code, **info}
            if p["on_failure"] == "fail_closed":
                if self.refuse("registry"):
                    return self.event("registry", code, False, "refuse", **info)
                return {"code": code, **info}
            if self.state == "RUNNING":
                self.state = "DEGRADED"
                self._off_t = time.monotonic()
                return self.event("registry", code, False, "keep_last_verified (degraded flag)", **info)
            self._check_offline()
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
            v, det, code, rr, _ = self.verify_candidate(d, cold=False)
            if v is None:
                return None
            self._install(v, det)
            self._fresh(v.mh)
            return self.event("registry", "SWITCHED", True, "run", d.name,
                              switch_ms=(time.perf_counter() - t0) * 1e3, manifest=v.mh.hex())
        return None

    # ------------------------------------------------------------------ external messages (any channel)
    def external(self, msg, via):
        if not isinstance(msg, dict) or msg.get("type") not in ("revocation", "tuf-revocations", "reanchor"):
            self.counters["external_rejected"] += 1
            return {"accepted": False, "detail": "message type not accepted"}
        try:
            kind, what = self.reader.accept_external({**msg, "via": via})
        except Exception as ex:  # noqa: BLE001
            self.counters["external_rejected"] += 1
            return {"accepted": False, "detail": f"{getattr(ex, 'code', type(ex).__name__)}: {str(ex)[:120]}"}
        self.counters["external_accepted"] += 1
        self.event("external", f"EXTERNAL_{str(kind).upper()}", True, "stored", str(what)[:80], via=via)
        if self.v is not None and self._is_revoked(self.v.mh):
            with self.lock:
                if self.refuse("revoked"):
                    self.event("registry", "REVOKED", False, "refuse", f"revocation received via {via}")
                    self._terminal_revoke(self.v.mh)
        mid = C.msg_id(msg)
        if mid not in self.gossip_seen and msg.get("type") != "reanchor":
            if len(self.gossip_seen) > 10000:
                self.gossip_seen.clear()
            self.gossip_seen.add(mid)
            C.gossip_send(msg, self.cfg.get("gossip_peers", []))
        return {"accepted": True, "kind": kind}

    # ------------------------------------------------------------------ threads + watchdog
    def _thread(self, name, fn):
        th = threading.Thread(target=fn, name=name, daemon=True)
        th.start()
        self.threads[name] = (th, fn)

    def _loop(self, fn, interval_key, jitter):
        def run():
            while not self.stop.is_set():
                t0 = time.monotonic()
                try:
                    fn()
                except Exception as ex:  # noqa: BLE001
                    self.event("monitor", "MONITOR_ERROR", False, "continue", f"{type(ex).__name__}: {ex}")
                dl = self.policy[interval_key]
                w = dl * (0.5 + secrets.randbelow(1000) / 1000.0) if jitter else max(0.0, dl - (time.monotonic() - t0))
                self.stop.wait(w)
        return run

    def start_monitor(self):
        if getattr(self, "_monitors", False):
            return
        self._monitors = True
        self._thread("local", self._loop(self.do_local, "local_interval_s", True))
        self._thread("registry", self._loop(self.do_registry, "registry_interval_s", False))

    def watchdog(self):
        while not self.stop.is_set():
            self.stop.wait(1.0)
            for name, (th, fn) in list(self.threads.items()):
                if not th.is_alive():
                    self.counters["thread_restarts"] += 1
                    self.event("alert", "THREAD_DIED", False, "restart", name)
                    self._thread(name, fn)

    def heartbeat_loop(self):
        while not self.stop.is_set():
            self.stop.wait(self.policy["heartbeat_s"])
            self.alerts.send({"kind": "hb", "code": "HB", "ok": self.state == "RUNNING", "state": self.state,
                              "reason": self.reason, "t_wall": time.time(),
                              "manifest": self.v.mh.hex() if self.v else None,
                              "served": self.counters["served"], "unavailable": self.counters["unavailable"],
                              "alarms": self.counters["alarms"]})

    @staticmethod
    def _too_deep(data):
        return data.count(b"[") + data.count(b"{") > MAX_BRACKETS

    def gossip_loop(self):
        port = self.cfg.get("gossip_port")
        if not port:
            while not self.stop.is_set():
                self.stop.wait(3600)
            return
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((self.cfg.get("gossip_host", "0.0.0.0"), int(port)))
        while not self.stop.is_set():
            try:
                data, src = s.recvfrom(65535)
            except OSError:
                continue
            try:
                if len(data) > MAX_DGRAM or self._too_deep(data):
                    self.counters["gossip_dropped"] += 1
                    continue
                b = self.bucket_src.get(src[0])
                if b is None:
                    if len(self.bucket_src) > 1024:
                        self.bucket_src.clear()
                    b = self.bucket_src[src[0]] = TokenBucket(self.cfg.get("gossip_rate_src", 10), 20)
                if not (b.take() and self.bucket_all.take()):
                    self.counters["gossip_rate_limited"] += 1
                    continue
                msg = json.loads(data)
                if not isinstance(msg, dict):
                    self.counters["gossip_dropped"] += 1
                    continue
                if C.msg_id(msg) in self.gossip_seen:
                    continue
                self.external(msg, "gossip")
            except Exception:  # noqa: BLE001 - one bad datagram must never kill the listener
                self.counters["gossip_dropped"] += 1

    # ------------------------------------------------------------------ inference
    def infer(self, X, extractor):
        with self.lock:
            st, det, dom, cons, pol = self.state, self.det, self.domain, self.consistency, self.policy
        if st not in ("RUNNING", "DEGRADED"):
            self.counters["unavailable"] += len(X)
            raise Unavailable(self.reason or "no verified detector")
        if self.ex_sha is not None and extractor != self.ex_sha:
            self.counters["unavailable"] += len(X)
            self.alert_once("EXTRACTOR_MISMATCH", "batch from an extractor configuration the release does not bind",
                            rearm_s=30)
            raise Unavailable("extractor_mismatch")
        nonfinite = outside = bad = None
        if pol.get("enforce_input_domain", True):
            nonfinite, outside = dom(X)
            if nonfinite.any() or outside.any():
                self.counters["rows_nonfinite"] += int(nonfinite.sum())
                self.counters["rows_out_of_domain"] += int(outside.sum())
                self.alert_once("INPUT_OUT_OF_DOMAIN", f"{int(nonfinite.sum())} non-finite / {int(outside.sum())} "
                                                       f"outside the training range", rearm_s=30)
        if pol.get("enforce_consistency", True):
            bad, _ = cons(X)
            if bad.any():
                self.counters["rows_inconsistent"] += int(bad.sum())
                self.alert_once("INPUT_INCONSISTENT", f"{int(bad.sum())} rows violate training relations", rearm_s=30)
        d = det.decide(X)[0]
        n_al = int(np.sum(np.asarray(d) != self.normal_label))
        self.counters["served"] += len(X)
        self.counters["alarms"] += n_al
        self.alarm_acc["rows"] += len(X)
        self.alarm_acc["alarms"] += n_al
        if st == "DEGRADED":
            self.counters["degraded_served"] += len(X)
        if n_al:
            self._flush_alarms()
        return d, st == "DEGRADED", nonfinite, outside, bad

    def _flush_alarms(self):
        a = self.alarm_acc
        if a["alarms"] and time.monotonic() - a["t"] >= float(self.cfg.get("alarm_report_s", 1.0)):
            self.counters["alarm_events"] += 1
            self.event("alarm", "ALARMS", True, "report", rows=a["rows"], alarms=a["alarms"],
                       manifest=self.v.mh.hex() if self.v else None, degraded=self.state == "DEGRADED")
            self.alarm_acc = {"rows": 0, "alarms": 0, "t": time.monotonic()}

    def status(self):
        rd = self.reader
        bw = rd.bandwidth() if hasattr(rd, "bandwidth") else {}
        return {"state": self.state, "reason": self.reason, "manifest": self.v.mh.hex() if self.v else None,
                "policy": self.policy, "counters": dict(self.counters), "pid": os.getpid(), "boot_id": self.boot_id,
                "build": self.build, "runtime_id": self.runtime_id,
                "offline_used_s": round(self.offline_used, 3), "offline_persisted_s": round(self.offline_persisted, 3),
                "reader": {"reads": rd.reads, "bandwidth": bw, "now_eff": rd.now(), "cold": getattr(rd, "cold", None),
                           "events": rd.events[-6:]},
                "threads": {n: t.is_alive() for n, (t, _) in self.threads.items()},
                "boot": self.boot, "records": [list(x) for x in self.records[-10:]],
                "state_writes": {"reader": getattr(self.st_reader, "writes", None),
                                 "release": getattr(self.st_release, "writes", None)},
                "alerts_sent": self.alerts.sent, "rebuilds_in_window": len(self.rebuilds)}

    # ------------------------------------------------------------------ plant channel
    def serve_plant(self):
        addr = self.cfg["plant_address"]
        if isinstance(addr, str):
            try:
                os.unlink(addr)
            except OSError:
                pass
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(addr)
            os.chmod(addr, 0o666)            # authentication is the plant key; the directory mode limits who connects
        else:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(tuple(addr))
        srv.listen(16)
        self.event("boot", "PLANT_CHANNEL_READY", True, "listen", str(addr))
        while not self.stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            if self.plant_conns >= int(self.cfg.get("max_plant_conns", 8)):
                self.counters["plant_conn_refused"] += 1
                c.close()
                continue
            threading.Thread(target=self._conn, args=(c,), daemon=True).start()

    def _conn(self, c):
        self.plant_conns += 1
        try:
            self._conn_inner(c)
        finally:
            self.plant_conns -= 1

    def _conn_inner(self, c):
        try:
            c.settimeout(30.0)
            s = C.server_handshake(c, self.plant_key, {"gateway": self.cfg["gateway_id"], "boot_id": self.boot_id,
                                                       "build": self.build})
            c.settimeout(None)
        except Exception as ex:  # noqa: BLE001
            self.alert_once("PLANT_AUTH_FAILED", f"{type(ex).__name__}: {ex}", rearm_s=10)
            c.close()
            return
        while True:
            try:
                h, arrs = s.recv()
            except EOFError:
                break
            except Exception as ex:  # noqa: BLE001
                self.alert_once("PLANT_FRAME_REJECTED", f"{type(ex).__name__}: {ex}", rearm_s=10)
                break
            cmd = h.get("cmd")
            try:
                if cmd == "infer":
                    try:
                        d, deg, nf, oo, bad = self.infer(arrs[0], h.get("extractor"))
                        a = [np.asarray(d, np.int64)]
                        for f in (nf, oo, bad):
                            a.append(np.asarray(f if f is not None else np.zeros(len(d), bool), np.bool_))
                        s.send({"st": "ok", "degraded": deg, "t": time.time()}, a)
                    except Unavailable as ex:
                        s.send({"st": "unavailable", "reason": str(ex), "t": time.time()})
                elif cmd == "status":
                    s.send({"st": "ok", "status": self.status()})
                elif cmd == "push":
                    s.send({"st": "ok", **self.external(h["msg"], "push")})
                elif cmd == "load":
                    inbox = self.cfg.get("inbox")
                    bp = Path(str(h.get("bundle", "")))
                    if inbox and Path(inbox).resolve() not in bp.resolve().parents and \
                            str(bp) != str(self.cfg.get("bundle")):
                        s.send({"st": "error", "detail": "load: bundles only from the provisioned inbox"})
                    else:
                        s.send({"st": "ok", "ev": self.load(str(bp))})
                else:
                    s.send({"st": "error", "detail": f"command {cmd!r} not available to the plant"})
            except Exception as ex:  # noqa: BLE001
                try:
                    s.send({"st": "error", "detail": f"{type(ex).__name__}: {ex} {traceback.format_exc()[-200:]}"})
                except Exception:  # noqa: BLE001
                    break
        c.close()


def supervisor_main(cfg, key, lock_doc, records, boot_info):
    import torch
    torch.set_num_threads(int(cfg.get("threads", 2)))
    try:
        torch.set_num_interop_threads(int(cfg.get("interop_threads", 1)))
    except RuntimeError:
        pass
    sup = SupervisorV6(cfg, key, lock_doc, records, boot_info)
    sup._thread("heartbeat", sup.heartbeat_loop)
    sup._thread("gossip", sup.gossip_loop)
    if cfg.get("bundle"):
        sup.load(cfg["bundle"])
    sup.start_monitor()
    sup._thread("plant", sup.serve_plant)
    threading.Thread(target=sup.watchdog, name="watchdog", daemon=True).start()
    while True:
        time.sleep(3600)
