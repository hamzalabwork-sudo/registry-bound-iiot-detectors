"""Gateway supervisor v7 = gateway_v6.SupervisorV6 with the round-6 TARGETED fixes only.

  A1  (R9 M1) the in-memory self-check fails CLOSED: any exception while computing or comparing the integrity report
      (e.g. a preprocessing parameter turned NaN by an exponent-bit flip, which made p4common.fstr raise and v6 log
      MONITOR_ERROR "continue") and any non-finite threshold / preprocessing parameter is a DETECTED FAULT: a signed
      event goes to the sink and the policy's fault path runs (rebuild from the verified bytes, quarantine after
      rebuild_limit, refuse if the rebuild fails). An exception escaping the whole local check refuses ("integrity").
      SERVING GUARD: before every batch the threshold and preprocessing scalars must be finite, and after the batch
      every score must be finite; otherwise the batch is refused (unavailable), a signed alert is sent and the fault
      path runs at once.
  A8  (R3 m3) plant `load` without a provisioned inbox is REFUSED (fail closed); v6 accepted any path then (G6_11b).
  Readers: lightclient_v7.ProofReaderV7 / tuf_v7.TufReaderV7 (A2-A4, A9-A11); reader spec "max_anchor_age_s" is passed
  through (provisioned anchor age bound).
"""
import math
import time
import traceback
from pathlib import Path

import numpy as np

import channel_v6 as C
import gateway_v6 as G6
from gateway_v6 import CODES, STATE_FILES, TokenBucket, Unavailable  # noqa: F401


def _make_reader(spec, state, state_dir, group_mode, persist_min_s):
    import json
    if spec["kind"] == "proof":
        import lightclient_v7 as LC
        anchor = json.loads(Path(spec["anchor"]).read_text())
        return LC.ProofReaderV7(anchor, spec["url"], mode=spec.get("mode", "clique"),
                                confirmations=spec.get("confirmations", 2), state=state,
                                timeout=spec.get("timeout", 10.0), proxy=spec.get("proxy"),
                                future_tolerance_s=spec.get("future_tolerance_s", 15.0), group_mode=group_mode,
                                persist_min_s=persist_min_s, follow=spec.get("follow", "auto"),
                                tip_threshold=spec.get("tip_threshold", 16),
                                max_anchor_age_s=spec.get("max_anchor_age_s"))
    if spec["kind"] == "tuf":
        import tuf_v7 as T
        anchor = json.loads(Path(spec["anchor"]).read_text())
        return T.TufReaderV7(anchor, spec["url"], Path(state_dir) / "tuf_metadata", state=state,
                             group_mode=group_mode, persist_min_s=persist_min_s, ca_file=spec.get("ca_file"),
                             proxy=spec.get("proxy"), timeout=spec.get("timeout", 10.0),
                             max_anchor_age_s=spec.get("max_anchor_age_s"))
    raise ValueError(spec["kind"])


def params_finite(det):
    """Threshold and every preprocessing scalar finite (cheap: O(features))."""
    try:
        if det.threshold is not None and not math.isfinite(float(det.threshold)):
            return False
        for p in det.prep.p:
            for k in ("median_t", "mean_t", "std_t"):
                if k in p and not math.isfinite(float(p[k])):
                    return False
            for lv in p.get("levels", ()):
                if not math.isfinite(float(lv)):
                    return False
        return True
    except Exception:  # noqa: BLE001 - an unreadable parameter is a fault too
        return False


class SupervisorV7(G6.SupervisorV6):
    def __init__(self, cfg, key, lock_doc, records, boot_info):
        old = G6._make_reader                   # v7 readers (module-level hook used by SupervisorV6.__init__)
        G6._make_reader = _make_reader
        try:
            super().__init__(cfg, key, lock_doc, records, boot_info)
        finally:
            G6._make_reader = old
        for k in ("selfcheck_exceptions", "nonfinite_parameter", "nonfinite_scores", "load_refused_no_inbox"):
            self.counters[k] = 0
        self.last_selfcheck_exception = None

    # ------------------------------------------------------------------ A1 fail-closed self-check
    def local_check(self):
        try:
            code = super().local_check()
        except Exception as ex:  # noqa: BLE001
            self.counters["selfcheck_exceptions"] += 1
            self.last_selfcheck_exception = f"{type(ex).__name__}: {str(ex)[:160]}"
            return "REFERENCE_SELFCHECK_EXCEPTION"
        if code is None and not params_finite(self.det):
            self.counters["nonfinite_parameter"] += 1
            return "REFERENCE_NONFINITE_PARAMETER"
        return code

    def do_local(self):
        try:
            r = super().do_local()
        except Exception as ex:  # noqa: BLE001 - nothing in the fault path may fail open
            with self.lock:
                self.refuse("integrity")
            self.event("local", "SELFCHECK_FAILED_CLOSED", False, "refuse", f"{type(ex).__name__}: {str(ex)[:200]}")
            return {"code": "SELFCHECK_FAILED_CLOSED"}
        if r and str(r.get("code", "")).startswith("REFERENCE_SELFCHECK_EXCEPTION") and self.last_selfcheck_exception:
            self.event("local", "SELFCHECK_EXCEPTION_DETAIL", False, "fault path", self.last_selfcheck_exception)
        return r

    def _rebuild(self):
        ok = super()._rebuild()
        return bool(ok and params_finite(self.det))

    # ------------------------------------------------------------------ A1 serving guard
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
        if not params_finite(det):
            self._serving_fault(len(X), "NONFINITE_PARAMETER", "non-finite threshold / preprocessing parameter")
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

    def _serving_fault(self, n, code, detail):
        self.counters["unavailable"] += n
        self.alert_once(code, detail + ": batch refused, fault path started", rearm_s=5)
        try:
            self.do_local()
        except Exception:  # noqa: BLE001
            with self.lock:
                self.refuse("integrity")
        raise Unavailable(code.lower())

    # ------------------------------------------------------------------ A8 plant load fails closed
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
                    if not inbox:
                        self.counters["load_refused_no_inbox"] += 1
                        self.alert_once("PLANT_LOAD_NO_INBOX", "plant load refused: no inbox provisioned", rearm_s=30)
                        s.send({"st": "error", "detail": "load: no inbox provisioned (plant load disabled)"})
                    elif Path(inbox).resolve() not in bp.resolve().parents and str(bp) != str(self.cfg.get("bundle")):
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
    import threading

    import torch
    torch.set_num_threads(int(cfg.get("threads", 2)))
    try:
        torch.set_num_interop_threads(int(cfg.get("interop_threads", 1)))
    except RuntimeError:
        pass
    sup = SupervisorV7(cfg, key, lock_doc, records, boot_info)
    sup._thread("heartbeat", sup.heartbeat_loop)
    sup._thread("gossip", sup.gossip_loop)
    if cfg.get("bundle"):
        sup.load(cfg["bundle"])
    sup.start_monitor()
    sup._thread("plant", sup.serve_plant)
    threading.Thread(target=sup.watchdog, name="watchdog", daemon=True).start()
    while True:
        time.sleep(3600)
