"""Gateway supervisor v8 = gateway_v7.SupervisorV7 with the round-7 TARGETED fixes only.

  A2  (R2 M1) FRESHNESS AT REQUEST TIME: every infer() compares the time since the last FRESH confirmation with the
      policy's A_max (max_block_age_s), independent of whether a registry read is in flight:
          age = (now_eff - block_ts at that confirmation)  [signed-time floor]  +  monotonic time elapsed since it.
      age > A_max -> fail_closed: the batch is refused (REFUSED "registry"; resumes on the next fresh confirmation);
      bounded: the decision is served DEGRADED (flagged) and the offline budget B_off is consumed FROM THE MOMENT
      freshness expired (checked on every request; refused when used up); degraded: served flagged. A cold start
      without a fresh confirmation counts as stale. Signed event REQUEST_TIME_STALE.
  A1  (R2 M1, R6 M3) STUCK-READER WATCHDOG: a registry read in flight for longer than reader stuck_s (default
      read_deadline_s + 15 s) makes the watchdog retire that reader instance (its persistence is disabled; pushed
      revocations it holds are carried over), build a new reader from the same MAC'd state, start a new registry
      thread and send a signed alert READER_STUCK_RESTARTED. The old thread's late answer is discarded. Readers are
      lightclient_v8 / tuf_v8 (overall read deadline, response cap, head bound, lock-free pushed revocations).
      A pushed revocation of the served manifest is also checked at request time (a lock-free dict lookup).
  A5  (R9 M2) PER-BATCH HASH (option, configuration "batch_hash": true): a SHA-256 of the alarm-critical state
      (threshold bits, every preprocessing scalar, every tensor of the model state dict incl. buffers) is computed
      before AND after every batch and compared with the reference taken when the verified release was installed /
      rebuilt; a mismatch refuses the batch (no decision served), sends a signed alert and runs the fault path at
      once. Cost counters: batch_hash_s / batch_hash_n.
"""
import hashlib
import math
import struct
import threading
import time
from pathlib import Path

import numpy as np

import gateway_v6 as G6
import gateway_v7 as G7
from gateway_v6 import CODES, STATE_FILES, TokenBucket, Unavailable  # noqa: F401
from gateway_v7 import params_finite  # noqa: F401


def _make_reader(spec, state, state_dir, group_mode, persist_min_s):
    import json
    if spec["kind"] == "proof":
        import lightclient_v8 as LC
        anchor = json.loads(Path(spec["anchor"]).read_text())
        return LC.ProofReaderV8(anchor, spec["url"], mode=spec.get("mode", "clique"),
                                confirmations=spec.get("confirmations", 2), state=state,
                                timeout=spec.get("timeout", 10.0), proxy=spec.get("proxy"),
                                future_tolerance_s=spec.get("future_tolerance_s", 15.0), group_mode=group_mode,
                                persist_min_s=persist_min_s, follow=spec.get("follow", "auto"),
                                tip_threshold=spec.get("tip_threshold", 16),
                                max_anchor_age_s=spec.get("max_anchor_age_s"),
                                read_deadline_s=spec.get("read_deadline_s", LC.DEFAULT_READ_DEADLINE_S),
                                max_response_bytes=spec.get("max_response_bytes", LC.DEFAULT_MAX_RESPONSE),
                                max_blocks_per_s=spec.get("max_blocks_per_s", LC.DEFAULT_MAX_BLOCKS_PER_S),
                                head_slack=spec.get("head_slack", LC.DEFAULT_HEAD_SLACK))
    if spec["kind"] == "tuf":
        import tuf_v8 as T
        anchor = json.loads(Path(spec["anchor"]).read_text())
        return T.TufReaderV8(anchor, spec["url"], Path(state_dir) / "tuf_metadata", state=state,
                             group_mode=group_mode, persist_min_s=persist_min_s, ca_file=spec.get("ca_file"),
                             proxy=spec.get("proxy"), timeout=spec.get("timeout", 10.0),
                             max_anchor_age_s=spec.get("max_anchor_age_s"),
                             read_deadline_s=spec.get("read_deadline_s", T.DEFAULT_READ_DEADLINE_S),
                             max_response_bytes=spec.get("max_response_bytes", T.DEFAULT_MAX_RESPONSE))
    raise ValueError(spec["kind"])


def critical_digest(det):
    """SHA-256 of the alarm-critical state of a detector: threshold bits, preprocessing scalars, every tensor of the
    model state dict (parameters and buffers), read in place (no copy of tensor data)."""
    h = hashlib.sha256()
    th = det.threshold
    h.update(b"none" if th is None else struct.pack("<d", float(th)))
    for p in det.prep.p:
        for k in ("median_t", "mean_t", "std_t"):
            if k in p:
                h.update(struct.pack("<d", float(p[k])))
        for lv in p.get("levels", ()):
            h.update(struct.pack("<d", float(lv)))
    for name, t in det.model.state_dict().items():
        h.update(name.encode())
        a = t.detach().cpu().numpy()
        h.update(memoryview(np.ascontiguousarray(a)).cast("B"))
    return h.digest()


class _Discard(Exception):
    pass


class SupervisorV8(G7.SupervisorV7):
    def __init__(self, cfg, key, lock_doc, records, boot_info):
        self._fresh_mono = self._fresh_age0 = None
        self._last_ok = None
        self._read_t0 = None
        self._reader_gen = 0
        self._tl = threading.local()
        self._crit_ref = None
        self.batch_hash = bool(cfg.get("batch_hash", False))
        old = G7._make_reader
        G7._make_reader = _make_reader
        try:
            super().__init__(cfg, key, lock_doc, records, boot_info)
        finally:
            G7._make_reader = old
        spec = cfg.get("reader") or {}
        self.reader_stuck_s = float(spec.get("stuck_s", float(spec.get("read_deadline_s", 30.0)) + 15.0))
        for k in ("request_time_stale", "reader_restarts", "batch_hash_n", "batch_hash_s", "batch_hash_pre_mismatch",
                  "batch_hash_post_mismatch", "request_time_revoked"):
            self.counters[k] = 0

    # ------------------------------------------------------------------ registry reads (watchdog bookkeeping)
    def registry(self, mh):
        rd = self.reader
        t0 = time.perf_counter()
        self._read_t0 = time.monotonic()
        try:
            try:
                r = rd.verify(self.gw, mh)
            except Exception as ex:  # noqa: BLE001
                if getattr(rd, "retired", False) and getattr(self._tl, "registry_thread", False):
                    raise _Discard() from None
                code = getattr(ex, "code", None)
                info = {"rpc_ms": round((time.perf_counter() - t0) * 1e3, 2), "detail": str(ex)[:160]}
                if code and code not in ("UNREACHABLE",):
                    return None, f"READ_REJECTED_{code}", info
                return None, "REGISTRY_UNREACHABLE", info
            finally:
                self.counters["registry_reads"] += 1
                self.counters["registry_read_s"] += time.perf_counter() - t0
            if getattr(rd, "retired", False) and getattr(self._tl, "registry_thread", False):
                raise _Discard()
        finally:
            if self.reader is rd:
                self._read_t0 = None
        info = {"rpc_ms": round((time.perf_counter() - t0) * 1e3, 2), "block": r.get("block")}
        code = CODES.get(r["code"], str(r["code"]))
        age = r["now_eff"] - r["block_ts"]
        info["block_age_s"] = round(age, 2)
        info["time_fresh"] = bool(r.get("time_fresh"))
        if code == "OK" and (age > self.policy["max_block_age_s"] or not r.get("time_fresh")):
            code = "STALE" if r.get("time_fresh") else "STALE_COLD"
        if code == "OK":
            self._last_ok = (time.monotonic(), max(0.0, float(age)))
        if code == "REVOKED":
            self._terminal_revoke(mh)
        return r, code, info

    def do_registry(self):
        self._tl.registry_thread = True
        try:
            return super().do_registry()
        except _Discard:
            return None
        finally:
            self._tl.registry_thread = False

    def _fresh(self, mh):
        super()._fresh(mh)
        if self._last_ok is not None:
            self._fresh_mono, self._fresh_age0 = self._last_ok

    def _registry_loop(self, gen):
        def run():
            while not self.stop.is_set() and gen == self._reader_gen:
                t0 = time.monotonic()
                try:
                    self.do_registry()
                except Exception as ex:  # noqa: BLE001
                    self.event("monitor", "MONITOR_ERROR", False, "continue", f"{type(ex).__name__}: {ex}")
                self.stop.wait(max(0.0, self.policy["registry_interval_s"] - (time.monotonic() - t0)))
        return run

    def start_monitor(self):
        if getattr(self, "_monitors", False):
            return
        self._monitors = True
        self._thread("local", self._loop(self.do_local, "local_interval_s", True))
        self._thread("registry", self._registry_loop(self._reader_gen))

    # ------------------------------------------------------------------ A1 stuck-reader watchdog
    def _restart_reader(self, held_s):
        old = self.reader
        old.retired = True
        for closer in (getattr(getattr(old, "rpc", None), "close", None),
                       getattr(getattr(old, "fetcher", None), "close", None)):
            try:
                if closer:
                    closer()
            except Exception:  # noqa: BLE001
                pass
        new = _make_reader(self.cfg["reader"], self.st_reader, self.sd, bool(self.cfg.get("group_mode", False)),
                           float(self.cfg.get("persist_min_s", 30.0)))
        lk = getattr(old, "_ext_lock", None)
        if lk is not None:
            with lk:
                carried = dict(old.revoked_ext)
        else:
            carried = dict(old.revoked_ext)
        with new._ext_lock:
            for m, v in carried.items():
                new.revoked_ext.setdefault(m, v)
            new._ext_dirty = True
        new.c = max(getattr(new, "c", 0), getattr(old, "c", 0))
        self.reader = new
        self._reader_gen += 1
        self._read_t0 = None
        self.counters["reader_restarts"] += 1
        self.event("alert", "READER_STUCK_RESTARTED", False, "restart reader",
                   f"registry read in flight {held_s:.1f} s > {self.reader_stuck_s:.1f} s; new reader instance, "
                   f"{len(carried)} pushed revocation(s) carried over")
        self._thread("registry", self._registry_loop(self._reader_gen))

    def watchdog(self):
        while not self.stop.is_set():
            self.stop.wait(1.0)
            for name, (th, fn) in list(self.threads.items()):
                if not th.is_alive():
                    self.counters["thread_restarts"] += 1
                    self.event("alert", "THREAD_DIED", False, "restart", name)
                    self._thread(name, fn)
            t0 = self._read_t0
            if t0 is not None and time.monotonic() - t0 > self.reader_stuck_s:
                try:
                    self._restart_reader(time.monotonic() - t0)
                except Exception as ex:  # noqa: BLE001
                    self.event("alert", "READER_RESTART_FAILED", False, "alert", f"{type(ex).__name__}: {ex}")

    # ------------------------------------------------------------------ A5 per-batch hash: reference
    def _install(self, v, det):
        super()._install(v, det)
        if self.batch_hash:
            with self.lock:
                self._crit_ref = critical_digest(self.det)

    def _rebuild(self):
        ok = super()._rebuild()
        if ok and self.batch_hash:
            self._crit_ref = critical_digest(self.det)
        return ok

    # ------------------------------------------------------------------ A2 request-time freshness
    def _stale_at_request(self, age, pol):
        with self.lock:
            of = pol["on_failure"]
            if self.state not in ("RUNNING", "DEGRADED"):
                raise Unavailable(self.reason or "no verified detector")
            if of == "fail_closed":
                if self.refuse("registry"):
                    self.counters["request_time_stale"] += 1
                    self.event("registry", "REQUEST_TIME_STALE", False, "refuse",
                               f"no fresh confirmation: age {age:.2f} s > A_max {pol['max_block_age_s']} s")
                raise Unavailable("registry")
            if self.state == "RUNNING":
                now = time.monotonic()
                fm, fa0 = self._fresh_mono, self._fresh_age0
                expiry = (fm + max(0.0, float(pol["max_block_age_s"]) - fa0)) if fm is not None else now
                self.state = "DEGRADED"
                self._off_t = min(now, expiry)
                self.counters["request_time_stale"] += 1
                self.event("registry", "REQUEST_TIME_STALE", False, "keep_last_verified (degraded flag)",
                           f"no fresh confirmation: age {age:.2f} s > A_max {pol['max_block_age_s']} s")
            if of == "bounded":
                self._check_offline()
            if self.state not in ("RUNNING", "DEGRADED"):
                raise Unavailable(self.reason or "offline_bound")
            return self.state

    def infer(self, X, extractor):
        with self.lock:
            st, det, dom, cons, pol = self.state, self.det, self.domain, self.consistency, self.policy
            fm, fa0, ref, v = self._fresh_mono, self._fresh_age0, self._crit_ref, self.v
        if st not in ("RUNNING", "DEGRADED"):
            self.counters["unavailable"] += len(X)
            raise Unavailable(self.reason or "no verified detector")
        if v is not None and self.reader.is_revoked_ext(v.mh):              # pushed revocation (lock-free lookup)
            self.counters["unavailable"] += len(X)
            self.counters["request_time_revoked"] += 1
            with self.lock:
                if self.refuse("revoked"):
                    self.event("registry", "REVOKED", False, "refuse", "revocation seen at request time")
                    self._terminal_revoke(v.mh)
            raise Unavailable("revoked")
        age = math.inf if fm is None else fa0 + (time.monotonic() - fm)
        if age > float(pol["max_block_age_s"]) or (st == "DEGRADED" and pol["on_failure"] == "bounded"):
            try:
                st = self._stale_at_request(age, pol) if age > float(pol["max_block_age_s"]) else st
                if st == "DEGRADED" and pol["on_failure"] == "bounded":
                    with self.lock:
                        self._check_offline()
                        if self.state not in ("RUNNING", "DEGRADED"):
                            raise Unavailable(self.reason or "offline_bound")
                        st = self.state
            except Unavailable:
                self.counters["unavailable"] += len(X)
                raise
        if self.ex_sha is not None and extractor != self.ex_sha:
            self.counters["unavailable"] += len(X)
            self.alert_once("EXTRACTOR_MISMATCH", "batch from an extractor configuration the release does not bind",
                            rearm_s=30)
            raise Unavailable("extractor_mismatch")
        if not params_finite(det):
            self._serving_fault(len(X), "NONFINITE_PARAMETER", "non-finite threshold / preprocessing parameter")
        if self.batch_hash:
            t = time.perf_counter()
            pre = critical_digest(det)
            self.counters["batch_hash_s"] += time.perf_counter() - t
            self.counters["batch_hash_n"] += 1
            if ref is None or pre != ref:
                self.counters["batch_hash_pre_mismatch"] += 1
                self._serving_fault(len(X), "BATCH_HASH_PRE", "alarm-critical state differs from the verified "
                                                              "reference before the batch")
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
        d, s = det.decide(X)
        if not np.all(np.isfinite(np.asarray(s, dtype=np.float64))):
            self.counters["nonfinite_scores"] += 1
            self._serving_fault(len(X), "NONFINITE_SCORES", "non-finite detector scores")
        if self.batch_hash:
            t = time.perf_counter()
            post = critical_digest(det)
            self.counters["batch_hash_s"] += time.perf_counter() - t
            if post != ref:
                self.counters["batch_hash_post_mismatch"] += 1
                self._serving_fault(len(X), "BATCH_HASH_POST", "alarm-critical state changed during the batch")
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

    def status(self):
        s = super().status()
        fm = self._fresh_mono
        s["freshness"] = {"age_s": None if fm is None else round(self._fresh_age0 + time.monotonic() - fm, 3),
                          "read_in_flight_s": None if self._read_t0 is None else
                          round(time.monotonic() - self._read_t0, 3),
                          "reader_gen": self._reader_gen, "batch_hash": self.batch_hash}
        return s


def supervisor_main(cfg, key, lock_doc, records, boot_info):
    import torch
    torch.set_num_threads(int(cfg.get("threads", 2)))
    try:
        torch.set_num_interop_threads(int(cfg.get("interop_threads", 1)))
    except RuntimeError:
        pass
    sup = SupervisorV8(cfg, key, lock_doc, records, boot_info)
    sup._thread("heartbeat", sup.heartbeat_loop)
    sup._thread("gossip", sup.gossip_loop)
    if cfg.get("bundle"):
        sup.load(cfg["bundle"])
    sup.start_monitor()
    sup._thread("plant", sup.serve_plant)
    threading.Thread(target=sup.watchdog, name="watchdog", daemon=True).start()
    while True:
        time.sleep(3600)
