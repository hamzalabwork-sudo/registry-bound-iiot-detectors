"""Gateway supervisor v9 = gateway_v8.SupervisorV8 with the round-8 TARGETED changes only.

  Readers: lightclient_v9.ProofReaderV9 (A1 forging bound, A2 descent + fork latch + evidence, A3 monotone secure clock,
      A4 pushed-revocation deadline) and tuf_v9.TufReaderV9 (A3, A4).
  A2  FORK EVIDENCE: when the reader latches a fork (conflicting c-confirmed sealed branches), the supervisor sends a
      signed alert FORK_EVIDENCE (height, both hashes, sha256 of the evidence document) to the alert sinks once per
      latch and gossips the evidence document (type "fork-evidence") to its peers; evidence received by push / gossip
      is verified by the reader against its own anchored sealer set (and latches it), then alerted and re-gossiped.
  A5  PLANT SOCKET (R3 M3): socket mode 0660 (configurable, never world-writable) in a socket directory the
      provisioning makes 0750 with the plant group; every accepted Unix connection is checked with SO_PEERCRED
      (allowed: the service uid, cfg plant_uids, cfg plant_gids; others closed at once, signed alert
      PLANT_PEER_REFUSED); per-peer concurrent-connection cap (max_plant_conns_per_peer, default 4) besides the
      total cap (max_plant_conns, 8), counted BEFORE the thread starts; pre-authentication DEADLINE
      plant_auth_timeout_s from the accept (default 2 s; v8: 30 s per receive, so a slow-loris peer kept its slot);
      no gateway id / boot id / build before authentication
      (channel_v9 handshake).
  R9  WEIGHT RANGE CHECK (option "weight_range_check": true): per batch, BEFORE and AFTER the batch (as the per-batch
      hash), every floating tensor of the model state dict must be finite and inside its [min, max] recorded from the
      VERIFIED release at install / rebuild, and the threshold / preprocessing scalars must equal their verified
      values; a violation refuses the batch and runs the fault path (WEIGHT_RANGE / WEIGHT_RANGE_POST). Cheap
      alternative to the per-batch hash; catches out-of-range values only (sign / mantissa / in-range changes pass
      it). Counters range_check_s (wall) / range_check_cpu_s (thread CPU) per range_check_n batches. Dev fixes
      (s28-fault, v9 development): numpy fast path (one copy into a per-thread preallocated buffer + element-wise
      bound compare; torch.aminmax per tensor cost ~0.1-0.2 ms), post-batch check, reference computed before the
      detector is published and swapped with it under the supervisor lock.
  R5  TIMING BREAKDOWN: counters t_pre_s (request checks before the model call, incl. hash / range check), t_decide_s
      (model call), t_post_s (checks after it) and infer_n, so that channel / checks / inference can be separated.
"""
import hashlib
import math
import os
import socket
import struct
import threading
import time
import traceback
from pathlib import Path

import numpy as np

import channel_v9 as C9
import gateway_v6 as G6
import gateway_v7 as G7
import gateway_v8 as G8
from gateway_v6 import CODES, STATE_FILES, TokenBucket, Unavailable  # noqa: F401
from gateway_v7 import params_finite  # noqa: F401
from gateway_v8 import critical_digest  # noqa: F401


def _make_reader(spec, state, state_dir, group_mode, persist_min_s):
    import json
    if spec["kind"] == "proof":
        import lightclient_v9 as LC
        anchor = json.loads(Path(spec["anchor"]).read_text())
        return LC.ProofReaderV9(anchor, spec["url"], mode=spec.get("mode", "clique"),
                                confirmations=spec.get("confirmations", 2), state=state,
                                timeout=spec.get("timeout", 10.0), proxy=spec.get("proxy"),
                                future_tolerance_s=spec.get("future_tolerance_s", 15.0), group_mode=group_mode,
                                persist_min_s=persist_min_s, follow=spec.get("follow", "auto"),
                                tip_threshold=spec.get("tip_threshold", 16),
                                max_anchor_age_s=spec.get("max_anchor_age_s"),
                                read_deadline_s=spec.get("read_deadline_s", LC.DEFAULT_READ_DEADLINE_S),
                                max_response_bytes=spec.get("max_response_bytes", LC.DEFAULT_MAX_RESPONSE),
                                max_blocks_per_s=spec.get("max_blocks_per_s", LC.DEFAULT_MAX_BLOCKS_PER_S),
                                head_slack=spec.get("head_slack", LC.DEFAULT_HEAD_SLACK),
                                descent_link_max=spec.get("descent_link_max", LC.DEFAULT_DESCENT_LINK_MAX))
    if spec["kind"] == "tuf":
        import tuf_v9 as T
        anchor = json.loads(Path(spec["anchor"]).read_text())
        return T.TufReaderV9(anchor, spec["url"], Path(state_dir) / "tuf_metadata", state=state,
                             group_mode=group_mode, persist_min_s=persist_min_s, ca_file=spec.get("ca_file"),
                             proxy=spec.get("proxy"), timeout=spec.get("timeout", 10.0),
                             max_anchor_age_s=spec.get("max_anchor_age_s"),
                             read_deadline_s=spec.get("read_deadline_s", T.DEFAULT_READ_DEADLINE_S),
                             max_response_bytes=spec.get("max_response_bytes", T.DEFAULT_MAX_RESPONSE))
    raise ValueError(spec["kind"])


# ============================================================================ R9 weight range check
def _range_scalars(det):
    """Threshold and preprocessing scalars as ONE bytes object of little-endian doubles (bit-exact comparison; one
    struct.pack call instead of one per scalar)."""
    th = det.threshold
    vals = [0.0 if th is None else float(th)]
    for p in det.prep.p:
        for k in ("median_t", "mean_t", "std_t"):
            if k in p:
                vals.append(float(p[k]))
        vals.extend(float(lv) for lv in p.get("levels", ()))
    return (th is None, struct.pack(f"<{len(vals)}d", *vals))


def range_reference(det):
    """-> reference for range_ok from the VERIFIED, just-installed detector: (scalars, [(name, tensor, min, max)],
    fast, slow) where fast = (zero-copy float32 numpy views of the contiguous float32 tensors, per-element lower /
    upper bound vectors (the tensor's min / max repeated), per-thread buffers) or None, and slow = the (name, tensor,
    min, max) entries not covered by fast (checked with torch.aminmax).
    The views share memory with the model's parameters / buffers (an in-place change of a weight is seen); a parameter
    OBJECT replaced after the reference was taken is not (stated limit, as for any reference bound at install)."""
    import torch
    sc = _range_scalars(det)
    tens = []
    with torch.no_grad():
        for name, t in det.model.state_dict().items():
            if t.is_floating_point() and t.numel():
                lo, hi = torch.aminmax(t.detach())
                tens.append((name, t, float(lo), float(hi)))
    fast, slow = None, list(tens)
    try:
        arrs, los, his, sl = [], [], [], []
        for x in tens:
            _name, t, lo, hi = x
            if t.dtype == torch.float32 and t.device.type == "cpu" and t.is_contiguous():
                a = t.detach().numpy().reshape(-1)
                if np.shares_memory(a, t.detach().numpy()):
                    arrs.append(a)
                    los.append(np.full(a.size, lo, np.float32))
                    his.append(np.full(a.size, hi, np.float32))
                    continue
            sl.append(x)
        if arrs:
            fast, slow = (arrs, np.concatenate(los), np.concatenate(his), threading.local()), sl
    except Exception:  # noqa: BLE001 - the slow path checks every tensor
        fast, slow = None, list(tens)
    return sc, tens, fast, slow


def range_ok(det, ref):
    """True iff every recorded tensor is finite and inside its verified [min, max] and the scalars are unchanged.
    Fast path: one copy of all float32 entries into a per-THREAD preallocated buffer (thread-safe; no allocation per
    call), compared element-wise with the per-tensor bounds (NaN fails both comparisons; +-inf lies outside every
    finite bound)."""
    sc, _tens, fast, slow = ref
    if _range_scalars(det) != sc:
        return False
    if fast is not None:
        arrs, lo_v, hi_v, tls = fast
        bufs = getattr(tls, "bufs", None)
        if bufs is None:
            bufs = tls.bufs = (np.empty(lo_v.size, np.float32), np.empty(lo_v.size, bool), np.empty(lo_v.size, bool))
        buf, t1, t2 = bufs
        np.concatenate(arrs, out=buf)
        np.greater_equal(buf, lo_v, out=t1)
        np.less_equal(buf, hi_v, out=t2)
        np.logical_and(t1, t2, out=t1)
        if not bool(t1.all()):
            return False
    if slow:
        import torch
        with torch.no_grad():
            for _name, t, lo, hi in slow:
                a, b = torch.aminmax(t)
                a, b = float(a), float(b)
                if not (a >= lo and b <= hi):             # NaN fails both comparisons
                    return False
    return True


class SupervisorV9(G8.SupervisorV8):
    def __init__(self, cfg, key, lock_doc, records, boot_info):
        self.range_check = bool(cfg.get("weight_range_check", False))
        self._range_ref = None
        self._fork_alerted = None
        self._plant_lock = threading.Lock()
        self._peer_conns = {}
        old7, old8 = G7._make_reader, G8._make_reader
        G7._make_reader = G8._make_reader = _make_reader
        try:
            super().__init__(cfg, key, lock_doc, records, boot_info)
        finally:
            G7._make_reader, G8._make_reader = old7, old8
        for k in ("range_check_n", "range_check_s", "range_check_cpu_s", "range_check_mismatch",
                  "range_check_post_mismatch", "fork_evidence_alerts",
                  "fork_evidence_gossiped", "plant_peer_refused", "plant_peer_cap", "infer_n", "t_pre_s",
                  "t_decide_s", "t_post_s"):
            self.counters[k] = 0

    # ------------------------------------------------------------------ reader restart with the v9 readers
    def _restart_reader(self, held_s):
        old8 = G8._make_reader
        G8._make_reader = _make_reader
        try:
            return super()._restart_reader(held_s)
        finally:
            G8._make_reader = old8

    # ------------------------------------------------------------------ A2 fork evidence: alert + gossip
    def _fork_evidence(self, rd):
        ev = getattr(rd, "evidence_out", lambda: None)()
        if not ev:
            return
        doc_sha = hashlib.sha256(C9.canon(ev)).hexdigest()
        if self._fork_alerted == doc_sha:
            return
        self._fork_alerted = doc_sha
        self.counters["fork_evidence_alerts"] += 1
        ours = ev.get("ours_hash") or "-"
        theirs = "-"
        try:
            from eth_utils import keccak
            theirs = "0x" + keccak(bytes.fromhex(ev["theirs"][0])).hex()
        except Exception:  # noqa: BLE001
            pass
        self.event("alert", "FORK_EVIDENCE", False, "latched until a k-signed re-anchor",
                   f"height {ev.get('height')}: ours {ours[:18]} theirs {theirs[:18]} evidence sha256 {doc_sha[:16]}",
                   evidence_sha256=doc_sha)
        if ev.get("ours") and ev.get("theirs"):
            mid = C9.msg_id(ev)
            if mid not in self.gossip_seen:
                self.gossip_seen.add(mid)
                C9.gossip_send(ev, self.cfg.get("gossip_peers", []))
                self.counters["fork_evidence_gossiped"] += 1

    def registry(self, mh):
        rd = self.reader
        try:
            return super().registry(mh)
        finally:
            if getattr(rd, "fork_latch", None) is not None:
                try:
                    self._fork_evidence(rd)
                except Exception:  # noqa: BLE001
                    pass

    def external(self, msg, via):
        if isinstance(msg, dict) and msg.get("type") == "fork-evidence":
            try:
                kind, what = self.reader.accept_external({**msg, "via": via})
            except Exception as ex:  # noqa: BLE001
                self.counters["external_rejected"] += 1
                return {"accepted": False, "detail": f"{getattr(ex, 'code', type(ex).__name__)}: {str(ex)[:120]}"}
            self.counters["external_accepted"] += 1
            self.event("external", "EXTERNAL_FORK_EVIDENCE", True, "stored, reader latched", str(what)[:80], via=via)
            self._fork_evidence(self.reader)
            return {"accepted": True, "kind": kind}
        return super().external(msg, via)

    # ------------------------------------------------------------------ R9 range reference
    def _install(self, v, det):
        if not self.range_check:
            return super()._install(v, det)
        rref = range_reference(det)                  # from the just-verified detector, before it is published
        with self.lock:                              # RLock: detector and its range reference change atomically
            super()._install(v, det)
            self._range_ref = rref if self.det is det else range_reference(self.det)

    def _rebuild(self):
        ok = super()._rebuild()
        if ok and self.range_check:
            self._range_ref = range_reference(self.det)
        return ok

    # ------------------------------------------------------------------ request path (v8 + range check + timings)
    def infer(self, X, extractor):
        t_in = time.perf_counter()
        with self.lock:
            st, det, dom, cons, pol = self.state, self.det, self.domain, self.consistency, self.policy
            fm, fa0, ref, v, rref = self._fresh_mono, self._fresh_age0, self._crit_ref, self.v, self._range_ref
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
        if self.range_check:
            t, tc = time.perf_counter(), time.thread_time()
            ok = rref is not None and range_ok(det, rref)
            self.counters["range_check_s"] += time.perf_counter() - t
            self.counters["range_check_cpu_s"] += time.thread_time() - tc
            self.counters["range_check_n"] += 1
            if not ok:
                self.counters["range_check_mismatch"] += 1
                self._serving_fault(len(X), "WEIGHT_RANGE", "a weight is non-finite or outside the verified range")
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
        t_d0 = time.perf_counter()
        d, s = det.decide(X)
        t_d1 = time.perf_counter()
        if not np.all(np.isfinite(np.asarray(s, dtype=np.float64))):
            self.counters["nonfinite_scores"] += 1
            self._serving_fault(len(X), "NONFINITE_SCORES", "non-finite detector scores")
        if self.range_check:                    # after the batch too (as the per-batch hash): a change during the
            t, tc = time.perf_counter(), time.thread_time()          # batch refuses the batch
            ok = range_ok(det, rref)
            self.counters["range_check_s"] += time.perf_counter() - t
            self.counters["range_check_cpu_s"] += time.thread_time() - tc
            if not ok:
                self.counters["range_check_post_mismatch"] += 1
                self._serving_fault(len(X), "WEIGHT_RANGE_POST", "a weight left the verified range during the batch")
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
        t_out = time.perf_counter()
        self.counters["infer_n"] += 1
        self.counters["t_pre_s"] += t_d0 - t_in
        self.counters["t_decide_s"] += t_d1 - t_d0
        self.counters["t_post_s"] += t_out - t_d1
        return d, st == "DEGRADED", nonfinite, outside, bad

    # ------------------------------------------------------------------ A5 plant socket
    def serve_plant(self):
        cfg = self.cfg
        addr = cfg["plant_address"]
        unix = isinstance(addr, str)
        if unix:
            try:
                os.unlink(addr)
            except OSError:
                pass
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(addr)
            mode = int(cfg.get("plant_socket_mode", 0o660)) & 0o770          # never accessible to "others"
            os.chmod(addr, mode)
            if cfg.get("plant_gid") is not None:
                try:
                    os.chown(addr, -1, int(cfg["plant_gid"]))
                except OSError as ex:
                    self.alert_once("PLANT_SOCKET_GROUP", f"chown to the plant group failed: {ex}", rearm_s=3600)
        else:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(tuple(addr))
        srv.listen(16)
        allowed_uids = set(int(u) for u in (cfg.get("plant_uids") or []))
        if hasattr(os, "getuid"):
            allowed_uids.add(os.getuid())
        allowed_gids = set(int(g) for g in (cfg.get("plant_gids") or []))
        per_peer = int(cfg.get("max_plant_conns_per_peer", 4))
        total = int(cfg.get("max_plant_conns", 8))
        peercred = unix and hasattr(socket, "SO_PEERCRED")
        self.event("boot", "PLANT_CHANNEL_READY", True, "listen",
                   f"{addr} mode {oct(mode) if unix else '-'} peercred {peercred} uids {sorted(allowed_uids)} "
                   f"gids {sorted(allowed_gids)}")
        while not self.stop.is_set():
            try:
                c, raddr = srv.accept()
            except OSError:
                continue
            if peercred:
                try:
                    _pid, uid, gid = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                                                      struct.calcsize("3i")))
                except OSError:
                    uid = gid = -1
                if uid not in allowed_uids and gid not in allowed_gids:
                    self.counters["plant_peer_refused"] += 1
                    self.alert_once("PLANT_PEER_REFUSED", f"connection from uid {uid} gid {gid} closed (not a plant "
                                                          "account)", rearm_s=30)
                    c.close()
                    continue
                peer = ("uid", uid)
            else:
                peer = ("addr", raddr[0] if isinstance(raddr, tuple) and raddr else str(raddr))
            with self._plant_lock:
                if self.plant_conns >= total or self._peer_conns.get(peer, 0) >= per_peer:
                    self.counters["plant_conn_refused"] += 1
                    if self.plant_conns < total:
                        self.counters["plant_peer_cap"] += 1
                    c.close()
                    continue
                self.plant_conns += 1                       # counted before the thread starts (R3 minor 7)
                self._peer_conns[peer] = self._peer_conns.get(peer, 0) + 1
            threading.Thread(target=self._conn_v9, args=(c, peer), daemon=True).start()

    def _conn_v9(self, c, peer):
        try:
            self._conn_inner(c)
        finally:
            with self._plant_lock:
                self.plant_conns -= 1
                n = self._peer_conns.get(peer, 1) - 1
                if n <= 0:
                    self._peer_conns.pop(peer, None)
                else:
                    self._peer_conns[peer] = n

    def _conn_inner(self, c):
        # pre-authentication DEADLINE (development fix, s28-plant worker): settimeout() bounds each receive only, so a
        # peer sending one byte per < timeout kept a slot for ever (slow-loris); a timer shuts the socket down when the
        # handshake has not completed plant_auth_timeout_s after the accept.
        to = float(self.cfg.get("plant_auth_timeout_s", 2.0))
        hs = {"done": False}
        hs_lock = threading.Lock()

        def _deadline():
            with hs_lock:
                if hs["done"]:
                    return
                hs["done"] = None                   # expired
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        tm = threading.Timer(to, _deadline)
        tm.daemon = True
        tm.start()
        try:
            c.settimeout(to)
            s = C9.server_handshake(c, self.plant_key, {"gateway": self.cfg["gateway_id"], "boot_id": self.boot_id,
                                                        "build": self.build})
            with hs_lock:
                if hs["done"] is None:
                    raise TimeoutError("pre-authentication deadline")
                hs["done"] = True
            c.settimeout(None)
        except Exception as ex:  # noqa: BLE001
            self.alert_once("PLANT_AUTH_FAILED", f"{type(ex).__name__}: {ex}", rearm_s=10)
            c.close()
            return
        finally:
            tm.cancel()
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

    def status(self):
        s = super().status()
        rd = self.reader
        s["v9"] = {"weight_range_check": self.range_check, "fork_latched": getattr(rd, "fork_latch", None) is not None,
                   "c_eff": getattr(rd, "c", None), "plant_conns": self.plant_conns}
        return s


def supervisor_main(cfg, key, lock_doc, records, boot_info):
    import torch
    torch.set_num_threads(int(cfg.get("threads", 2)))
    try:
        torch.set_num_interop_threads(int(cfg.get("interop_threads", 1)))
    except RuntimeError:
        pass
    sup = SupervisorV9(cfg, key, lock_doc, records, boot_info)
    sup._thread("heartbeat", sup.heartbeat_loop)
    sup._thread("gossip", sup.gossip_loop)
    if cfg.get("bundle"):
        sup.load(cfg["bundle"])
    sup.start_monitor()
    sup._thread("plant", sup.serve_plant)
    threading.Thread(target=sup.watchdog, name="watchdog", daemon=True).start()
    while True:
        time.sleep(3600)
