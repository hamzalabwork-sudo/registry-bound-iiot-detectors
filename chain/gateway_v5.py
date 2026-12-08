"""Gateway supervisor v5 (round-4 R3 M4/M6, R9 M3/M4, R10 M5, R5 M4/M5): an independent service, not a child of the
plant.

  * started by the service manager through launch_v5.py (verify-on-load import hook) and boot_v5.py; it loads its
    provisioned bundle by itself and starts BOTH monitors (registry, local checks) unconditionally after the first
    verified load; the plant connects over the authenticated channel (channel_v5) and can only infer / status /
    push external messages / ask for a (verified) load - never start, stop or exit;
  * every event and a periodic heartbeat are signed (Ed25519 alert key in the supervisor's private key directory)
    and sent to EXTERNAL sinks; the plant also receives a degraded flag with every decision;
  * availability policies (manifest policy, local settings may only be stricter):
      fail_closed  any non-OK registry answer -> "detector unavailable" until a fresh OK;
      degraded     keep deciding with the last verified release, flag degraded, forever (alerts);
      bounded      keep deciding with the last verified release, flag degraded, for at most max_offline_s since the
                   last fresh confirmation, then "detector unavailable"; a cold start from MAC-protected state is
                   allowed within max_offline_s (RECOMMENDED; needs the state directory to be unwritable by the
                   attacker, i.e. the isolated configuration);
    a k-signed revocation (from the registry or ANY channel) makes the release unavailable under every policy;
  * local checks hash IN-MEMORY objects (weights as served, tau bits, preprocessing, code fingerprints, model-library
    globals, verified bundle bytes) outside the inference lock; files on disk are re-hashed only when their stat
    (mtime_ns, size, inode) changes; state files are written with fsync + atomic replace, rate limited;
  * more than rebuild_limit memory-integrity rebuilds within rebuild_window_s -> QUARANTINE (unavailable + alert);
  * input-domain AND cross-feature consistency flags per row; the extractor configuration is bound by the manifest;
  * no test hooks in this build (no fault / pattern commands).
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

import channel_v5 as C

CODES = {0: "OK", 1: "NO_ACTIVE", 2: "MISMATCH", 3: "EXPIRED", 4: "REVOKED", 5: "NOT_ACTIVE", 8: "SUSPECT",
         9: "BELOW_FLOOR"}
BUILD = "production"
STATE_FILES = ("reader_state.json", "release_state.json")


class Unavailable(RuntimeError):
    pass


def _make_reader(spec, state, state_dir):
    if spec["kind"] == "proof":
        import lightclient_v5 as LC
        anchor = json.loads(Path(spec["anchor"]).read_text())
        return LC.ProofReaderV5(anchor, spec["url"], mode=spec.get("mode", "clique"),
                                confirmations=spec.get("confirmations", 2), state=state,
                                timeout=spec.get("timeout", 10.0), max_catchup=spec.get("max_catchup", 5000),
                                proxy=spec.get("proxy"), future_tolerance_s=spec.get("future_tolerance_s", 15.0))
    if spec["kind"] == "tuf":
        import tuf_v5 as T
        anchor = json.loads(Path(spec["anchor"]).read_text())
        return T.TufReaderV5(anchor, spec["url"], Path(state_dir) / "tuf_metadata", state=state,
                             ca_file=spec.get("ca_file"), proxy=spec.get("proxy"))
    raise ValueError(spec["kind"])


class SupervisorV5:
    def __init__(self, cfg, key, lock_doc, records, boot_info):
        import formats_v5 as F
        from lightclient_v5 import MacStateV5
        from manifest import gateway_key
        self.cfg, self.lock_doc, self.records, self.boot = cfg, lock_doc, records, boot_info
        self.sd = Path(cfg["state_dir"])
        self.key = key
        self.gw = gateway_key(cfg["gateway_id"])
        self.boot_id = secrets.token_hex(8)
        raw = Path(cfg["alert_key_file"]).read_bytes()
        self.alerts = C.AlertSender(C.ed25519_load(raw), cfg.get("sinks", []), cfg["gateway_id"], self.boot_id, BUILD)
        self.plant_key = Path(cfg["plant_key_file"]).read_bytes()
        self.st_reader = MacStateV5(self.sd / "reader_state.json", key, "reader", cfg.get("persist_min_s", 30.0))
        self.st_release = MacStateV5(self.sd / "release_state.json", key, "release", 0.0)
        self.reader = _make_reader(cfg["reader"], self.st_reader, self.sd)
        self.local = cfg.get("local_policy", {})
        self.policy, _ = F.effective_policy({}, self.local)
        self.v = self.det = self.expected = self.domain = self.consistency = None
        self.state, self.reason = "EMPTY", None
        self.verified_load = False
        self.last_fresh = None              # monotonic time of the last fresh OK / SUSPECT confirmation
        self.last_fresh_wall = None
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.rebuilds = []
        self.n_local = 0
        self.stat_ref = {}
        self.records_seen = 0
        self.gossip_seen = set()
        self.counters = {"served": 0, "unavailable": 0, "degraded_served": 0, "rows_nonfinite": 0,
                         "rows_out_of_domain": 0, "rows_inconsistent": 0, "registry_reads": 0, "registry_read_s": 0.0,
                         "local_checks": 0, "local_check_s": 0.0, "selfcheck_hash_s": 0.0, "state_writes": 0,
                         "external_accepted": 0, "external_rejected": 0}
        self._alerted = {}
        self.ex_sha = F.extractor_sha256(cfg["extractor"]) if cfg.get("extractor") else None
        for name, st in (("reader", self.st_reader), ("release", self.st_release)):
            if st.status == "forged":
                self.event("boot", "STATE_FORGED", False, "ignore state (alert)", f"{name} state fails its MAC")
            elif st.status == "missing":
                self.event("boot", "STATE_MISSING", False, "alert", f"{name} state missing after provisioning")
        self.event("boot", "BOOT", True, "start", build=BUILD, boot=boot_info)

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
        if code in ("OK", "SUSPECT") and age > self.policy["max_block_age_s"]:
            code = "STALE"
        if code == "REVOKED":
            self._terminal_revoke(mh, r)
        return r, code, info

    def _rel_state(self):
        return dict(self.st_release.data) if self.st_release.status == "ok" else {}

    def _terminal_revoke(self, mh, r):
        d = self._rel_state()
        rv = set(d.get("revoked", []))
        if mh.hex() not in rv:
            rv.add(mh.hex())
            d["revoked"] = sorted(rv)
            self.st_release.save(d)
            self.counters["state_writes"] += 1

    def _is_revoked(self, mh):
        return mh.hex() in self._rel_state().get("revoked", []) or self.reader.is_revoked_ext(mh)

    def _fresh(self, mh):
        self.last_fresh, self.last_fresh_wall = time.monotonic(), self.reader.now()
        d = self._rel_state()
        # v5.1: persist at least every max_offline_s / 2 (v5 wrote at most every 60 s, longer than a 30-s bound, so a
        # bounded cold start computed its remaining offline budget from a stale time and refused early)
        every = min(60.0, float(self.policy.get("max_offline_s", 120.0)) / 2.0)
        if d.get("last_fresh_mh") != mh.hex() or self.last_fresh_wall - d.get("last_fresh_wall", 0) > every:
            d.update(last_fresh_mh=mh.hex(), last_fresh_wall=self.last_fresh_wall)
            self.st_release.save(d)
            self.counters["state_writes"] += 1

    # ------------------------------------------------------------------ load
    def verify_candidate(self, bundle_dir, cold):
        import formats_v5 as F
        try:
            m, mh = F.read_manifest_v5(bundle_dir)
        except F.BundleError as ex:
            return None, None, ex.code, None, None
        except Exception as ex:  # noqa: BLE001
            return None, None, f"MANIFEST_INVALID ({type(ex).__name__})", None, None
        if self._is_revoked(mh):
            return None, None, "REVOKED_TERMINAL", None, mh
        if self.ex_sha is not None and m["extractor"].get("sha256") != self.ex_sha:
            return None, None, "EXTRACTOR_MISMATCH", None, mh
        r, code, info = self.registry(mh)
        if code not in ("OK", "SUSPECT"):
            d = self._rel_state()
            if (cold and self.policy_of(m)["on_failure"] == "bounded" and d.get("last_fresh_mh") == mh.hex()
                    and self.reader.now() - d.get("last_fresh_wall", -1e18) <= self.policy_of(m)["max_offline_s"]
                    and code not in ("REVOKED",)):
                code = "COLD_START_DEGRADED"
            else:
                return None, None, ("COLD_START_REFUSED_" + code) if cold else code, {**(info or {}), "r": r}, mh
        try:
            v, det = F.verify_bundle_v5(bundle_dir, self.lock_doc["runtime_doc_sha256"], self.lock_doc["model_code"])
        except F.BundleError as ex:
            return None, None, ex.code, r, mh
        if v.mh != mh:
            return None, None, "MANIFEST_CHANGED", r, mh
        extra = F.extra_files(bundle_dir, v.m)
        if extra:
            self.event("load", "BUNDLE_EXTRA_FILE", False, "ignored (never read)", ",".join(extra[:5]))
        return v, det, code, r, mh

    def policy_of(self, m):
        import formats_v5 as F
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
                self.last_fresh = time.monotonic() - max(0.0, self.reader.now() - self._rel_state()["last_fresh_wall"])
                self.alert_once("COLD_START_DEGRADED", "cold start from MAC-protected state within max_offline_s")
            else:
                self._fresh(v.mh)
            d = self._rel_state()
            d.update(bundle=str(bundle_dir), manifest=v.mh.hex())
            self.st_release.save(d)
            ev = self.event("load", code, True, "run", str(bundle_dir), load_ms=ms, manifest=v.mh.hex(),
                            policy=self.policy)
            self.start_monitor()
            return ev

    def _install(self, v, det):
        import consistency_v5 as CV
        import formats_v5 as F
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
            # originals: objects (for functions / classes) and literal values (primitives may be mutated in place)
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

    def refuse(self, reason):
        if self.state != "REFUSED" or self.reason != reason:
            self.state, self.reason = "REFUSED", reason
            return True
        return False

    # ------------------------------------------------------------------ local checks (in-memory)
    def _watched_files(self):
        out = [Path(self.v.dir) / f for f in ("manifest.json", *__import__("formats_v5").bundle_files(self.v.m))]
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
        import formats_v5 as F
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
                    continue                                    # our own writes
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
        code = self.local_check()                 # in-memory hashing: NOT under the inference lock
        ms = (time.perf_counter() - t0) * 1e3
        self.counters["local_checks"] += 1
        self.counters["local_check_s"] += ms / 1e3
        self._check_offline()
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
        import formats_v5 as F
        try:
            import ast
            for (mn, k), (val, lit) in self.globals_ref.items():    # restore module globals of the model library
                mod = next(m for m in self.v.mods if m.__name__ == mn)
                cur = vars(mod).get(k)
                if lit is not None:
                    if repr(cur) != lit or cur is val:
                        setattr(mod, k, type(val)(ast.literal_eval(lit)))   # a NEW object with the original value
                elif cur is not val:
                    setattr(mod, k, val)
            blobs = self.v.blobs if self.v.blobs_ok() else None
            v, det = F.verify_bundle_v5(self.v.dir, self.lock_doc["runtime_doc_sha256"], self.lock_doc["model_code"],
                                        blobs_in=blobs)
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

    # ------------------------------------------------------------------ availability policy
    def _check_offline(self):
        with self.lock:
            p = self.policy
            if self.state == "DEGRADED" and p["on_failure"] == "bounded" and self.last_fresh is not None and \
                    time.monotonic() - self.last_fresh > p["max_offline_s"]:
                if self.refuse("offline_bound"):
                    self.event("registry", "OFFLINE_BOUND_EXCEEDED", False, "refuse",
                               f"no fresh confirmation for {p['max_offline_s']} s")

    def do_registry(self):
        v = self.v
        if v is None:                       # the provisioned bundle was refused at boot: retry (never serve unverified)
            if self.cfg.get("bundle"):
                self.load(self.cfg["bundle"])
            return None
        r, code, info = self.registry(v.mh)
        with self.lock:
            if self.v is not v:
                return None
            p = self.policy
            if code in ("OK", "SUSPECT"):
                self._fresh(v.mh)
                if self.state == "REFUSED" and self.reason in ("registry", "offline_bound"):
                    self.state, self.reason = "RUNNING", None
                    self._alerted.clear()
                    return self.event("registry", "RESUMED", True, "run", **info)
                if self.state == "DEGRADED":
                    self.state = "RUNNING"
                    self.event("registry", "CONFIRMED", True, "run", **info)
                if code == "SUSPECT":
                    self.alert_once("SUSPECT", "release flagged SUSPECT (keeps running in every policy)")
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
        try:
            kind, what = self.reader.accept_external({**msg, "via": via})
        except Exception as ex:  # noqa: BLE001
            self.counters["external_rejected"] += 1
            return {"accepted": False, "detail": f"{getattr(ex, 'code', type(ex).__name__)}: {str(ex)[:120]}"}
        self.counters["external_accepted"] += 1
        self.event("external", f"EXTERNAL_{kind.upper()}", True, "stored as terminal", str(what)[:80], via=via)
        if self.v is not None and self._is_revoked(self.v.mh):
            with self.lock:
                if self.refuse("revoked"):
                    self.event("registry", "REVOKED", False, "refuse", f"revocation received via {via}")
                    self._terminal_revoke(self.v.mh, {})
        mid = C.msg_id(msg)
        if mid not in self.gossip_seen:
            self.gossip_seen.add(mid)
            C.gossip_send(msg, self.cfg.get("gossip_peers", []))
        return {"accepted": True, "kind": kind}

    # ------------------------------------------------------------------ monitors (start once, never stopped by the plant)
    def start_monitor(self):
        if getattr(self, "_monitors", False):
            return
        self._monitors = True

        def loop(fn, interval_key, jitter):
            while not self.stop.is_set():
                t0 = time.monotonic()
                try:
                    fn()
                except Exception as ex:  # noqa: BLE001
                    self.event("monitor", "MONITOR_ERROR", False, "continue", f"{type(ex).__name__}: {ex}")
                dl = self.policy[interval_key]
                w = dl * (0.5 + secrets.randbelow(1000) / 1000.0) if jitter else max(0.0, dl - (time.monotonic() - t0))
                self.stop.wait(w)

        threading.Thread(target=loop, args=(self.do_local, "local_interval_s", True), daemon=True).start()
        threading.Thread(target=loop, args=(self.do_registry, "registry_interval_s", False), daemon=True).start()
        if self.cfg.get("revocation_feed"):
            threading.Thread(target=loop, args=(self.poll_feed, "registry_interval_s", False), daemon=True).start()

    def poll_feed(self):
        import http.client
        import ssl
        import urllib.parse
        u = urllib.parse.urlsplit(self.cfg["revocation_feed"])
        ctx = ssl.create_default_context(cafile=self.cfg.get("feed_ca"))
        ctx.check_hostname = False
        c = http.client.HTTPSConnection(u.hostname, u.port, timeout=10, context=ctx)
        try:
            c.request("GET", u.path)
            msgs = json.loads(c.getresponse().read() or b"[]")
        except (OSError, ValueError):
            return
        finally:
            c.close()
        for m in msgs:
            if C.msg_id(m) not in self.gossip_seen:
                self.external(m, "feed")

    def heartbeat_loop(self):
        while not self.stop.is_set():
            self.stop.wait(self.policy["heartbeat_s"])
            self.alerts.send({"kind": "hb", "code": "HB", "ok": self.state == "RUNNING", "state": self.state,
                              "reason": self.reason, "t_wall": time.time(),
                              "manifest": self.v.mh.hex() if self.v else None,
                              "served": self.counters["served"], "unavailable": self.counters["unavailable"]})

    def gossip_loop(self):
        port = self.cfg.get("gossip_port")
        if not port:
            return
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", int(port)))
        while not self.stop.is_set():
            try:
                data, _ = s.recvfrom(65535)
                msg = json.loads(data)
            except (OSError, ValueError):
                continue
            mid = C.msg_id(msg)
            if mid in self.gossip_seen:
                continue
            self.external(msg, "gossip")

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
        self.counters["served"] += len(X)
        if st == "DEGRADED":
            self.counters["degraded_served"] += len(X)
        return d, st == "DEGRADED", nonfinite, outside, bad

    def status(self):
        rd = self.reader
        bw = rd.bandwidth() if hasattr(rd, "bandwidth") else {}
        return {"state": self.state, "reason": self.reason, "manifest": self.v.mh.hex() if self.v else None,
                "policy": self.policy, "counters": dict(self.counters), "pid": os.getpid(), "boot_id": self.boot_id,
                "build": BUILD, "reader": {"reads": rd.reads, "bandwidth": bw, "now_eff": rd.now(),
                                           "floor_version": rd.floor_version, "events": rd.events[-6:]},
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
            os.chmod(addr, 0o666)            # the plant's uid connects; authentication is the plant key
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
            threading.Thread(target=self._conn, args=(c,), daemon=True).start()

    def _conn(self, c):
        try:
            c.settimeout(None)
            s = C.server_handshake(c, self.plant_key, {"gateway": self.cfg["gateway_id"], "boot_id": self.boot_id,
                                                       "build": BUILD})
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
                    s.send({"st": "ok", "ev": self.load(h["bundle"])})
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
    sup = SupervisorV5(cfg, key, lock_doc, records, boot_info)
    threading.Thread(target=sup.heartbeat_loop, daemon=True).start()
    threading.Thread(target=sup.gossip_loop, daemon=True).start()
    if cfg.get("bundle"):
        sup.load(cfg["bundle"])
    sup.start_monitor()                       # idempotent; also retries a refused boot load
    sup.serve_plant()
