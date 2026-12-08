"""Out-of-process attestation monitor: three OS processes, each with its own memory.

  plant / harness process     sends feature rows, receives decisions; receives operator alerts and supervisor
                              heartbeats on a queue (sink) and raises MONITOR_SILENT if the heartbeats stop
  supervisor process          GatewaySupervisor (= GatewayLoaderV2 logic): registry reads + freshness, re-hash of the
                              bundle files and code on disk, its OWN verified reference detector, the policy
                              (degraded / fail_closed, staged activation, auto-reload); forwards rows to the worker
                              and returns the worker's decisions; audits a random share of real rows by re-computing
                              them with the reference detector; challenges the worker every local interval
  worker process              the serving runtime (where an in-process attacker A2 lives, e.g. a compromised plug-in):
                              loads the bundle through the same verified path, answers inference and attestation
                              requests (integrity_report over its live objects, with the challenge nonce)

What an attacker who runs code INSIDE THE WORKER can still do (and what it cannot):
  can    change anything in the worker (weights, tau, hooks, graph, code, predict) - the supervisor sees it only
         through (i) the attestation report, which the worker computes and can therefore forge (shadow-copy liar),
         and (ii) the audit of real decisions, which it cannot forge for audited rows because the supervisor
         re-computes them from its own verified copy; so a tamper that never changes a decision on audited traffic,
         or that is active only when no audited row arrives, stays invisible (audit share p, see harness);
  can    kill or suspend the supervisor if both run under the same OS user (Windows: TerminateProcess; Linux: kill or
         ptrace) - this is loud: the plant loses its decision path and the sink raises MONITOR_SILENT within the
         heartbeat timeout; preventing it needs a different OS user / service account (not exercised here);
  cannot read or write the supervisor's memory without OS privileges over that process, stop its timer, change its
         interval, swap its registry reader, or fake the registry answer the supervisor reads (it has no channel to
         it); it cannot influence which rows are audited.
The supervisor itself (and torch/numpy in it) is trusted computing base, like the loader code in v1.
"""
import multiprocessing as mp
import os
import secrets
import threading
import time
import traceback

import numpy as np

CTX = mp.get_context("spawn")


# ============================================================================ worker process
class WorkerRuntime:
    def __init__(self, bundle_dir, blobs=None):
        import torch
        torch.set_num_threads(int(os.environ.get("P4_TORCH_THREADS", "2")))
        import formats_v2 as F
        self.F = F
        self.v, self.det = F.verify_bundle(bundle_dir, blobs)
        self.attest_det = None          # None = report on self.det (honest); a shadow-copy liar sets a clean copy
        self.on_attest = []             # attacker callbacks (timing-aware tamper-and-restore)
        self.state = {}

    def attest(self, nonce):
        det = self.attest_det or self.det
        rep = self.F.integrity_report(det, self.v)
        rep["nonce"] = nonce
        return rep


def worker_main(conn, bundle_dir, blobs=None):
    try:
        rt = WorkerRuntime(bundle_dir, blobs)
        conn.send(("ready", {"pid": os.getpid(), "manifest": rt.v.mh.hex()}))
    except Exception as ex:  # noqa: BLE001
        conn.send(("error", f"{type(ex).__name__}: {getattr(ex, 'code', '')} {str(ex)[:120]}"))
        return
    import attacks_v2
    while True:
        try:
            cmd, arg = conn.recv()
        except (EOFError, OSError):
            return
        try:
            if cmd == "infer":
                d, s = rt.det.decide(arg)
                conn.send(("ok", (d, s)))
            elif cmd == "attest":
                rep = rt.attest(arg)
                conn.send(("ok", rep))
                for cb in list(rt.on_attest):
                    cb()
            elif cmd == "attack":
                name, kw = arg
                out = attacks_v2.apply_worker(rt, name, **kw)
                conn.send(("ok", {k: v for k, v in (out or {}).items()
                                  if isinstance(v, (int, float, str, bool, list, dict, type(None)))}))
            elif cmd == "exit":
                conn.send(("ok", None))
                return
            else:
                conn.send(("error", f"unknown {cmd}"))
        except Exception as ex:  # noqa: BLE001
            conn.send(("error", f"{type(ex).__name__}: {str(ex)[:160]}"))


class WorkerHandle:
    def __init__(self, bundle_dir, timeout=120, blobs=None):
        self.conn, child = CTX.Pipe()
        self.proc = CTX.Process(target=worker_main, args=(child, str(bundle_dir), blobs), daemon=True)
        self.proc.start()
        self.lock = threading.Lock()
        if not self.conn.poll(timeout):
            self.kill()
            raise RuntimeError("worker did not start")
        st, info = self.conn.recv()
        if st != "ready":
            self.kill()
            raise RuntimeError(f"worker refused the bundle: {info}")
        self.info = info

    def call(self, cmd, arg=None, timeout=30):
        with self.lock:
            self.conn.send((cmd, arg))
            if not self.conn.poll(timeout):
                raise TimeoutError(cmd)
            st, out = self.conn.recv()
        if st != "ok":
            raise RuntimeError(out)
        return out

    def alive(self):
        return self.proc.is_alive()

    def kill(self):
        try:
            if self.proc.is_alive():
                self.proc.terminate()
                self.proc.join(5)
        except Exception:  # noqa: BLE001
            pass


# ============================================================================ supervisor process
def _make_supervisor_class():
    from loader_v2 import GatewayLoaderV2, Refused

    class GatewaySupervisor(GatewayLoaderV2):
        """GatewayLoaderV2 whose 'local' check challenges a separate worker process and whose infer() forwards to it."""

        def __init__(self, *a, q=None, **kw):
            super().__init__(*a, **kw)
            self.q, self.worker, self.rng = q, None, np.random.default_rng(secrets.randbits(64))
            self.audited = self.audit_mismatches = self.served_by_reference = 0

        def _event(self, kind, code, ok, action="", detail="", **kw):
            ev = super()._event(kind, code, ok, action, detail, **kw)
            if self.q is not None:
                try:
                    self.q.put_nowait({**ev, "type": "EV"})
                except Exception:  # noqa: BLE001
                    pass
            return ev

        def _install(self, v, det):
            new = WorkerHandle(v.dir)               # make-before-break: the new worker is up before the switch
            rep = new.call("attest", "install")
            exp = v.expected(det)
            import formats_v2 as F
            code = F.compare(rep, exp)
            if code is not None:
                new.kill()
                raise RuntimeError(f"new worker does not attest: {code}")
            old = self.worker
            super()._install(v, det)
            self.worker = new
            if old is not None:
                old.kill()

        def local_check(self):
            import formats_v2 as F
            if self.worker is None or not self.worker.alive():
                return "WORKER_DEAD"
            nonce = secrets.token_hex(8)
            try:
                rep = self.worker.call("attest", nonce, timeout=10)
            except Exception:  # noqa: BLE001
                return "ATTEST_TIMEOUT"
            if rep.get("nonce") != nonce:
                return "ATTEST_REPLAY"
            code = F.compare(rep, self.expected)
            if code is None and self.policy.recheck_files:
                try:
                    F.check_files(self.v.dir, self.v.m)
                except F.BundleError as ex:
                    code = "CODE_ON_DISK_CHANGED" if ex.code == "CODE_HASH_MISMATCH" else "FILE_ON_DISK_CHANGED"
            return code

        def restore(self):
            """Restart the worker from the verified bundle (files were re-checked in local_check)."""
            old = self.worker
            try:
                self.worker = None             # infer_forward serves from the verified reference meanwhile
                if old is not None:
                    old.kill()
                self.worker = WorkerHandle(self.v.dir, blobs=self.v.blobs)   # from the verified bytes in memory
                import formats_v2 as F
                return F.compare(self.worker.call("attest", "restore"), self.expected) is None
            except Exception:  # noqa: BLE001
                return False

        def refuse(self, reason):
            super().refuse(reason)

        def _restore_locked(self):
            with self._lock:
                t1 = time.perf_counter()
                ok = self.restore()
                self._event("audit", "RESTORED" if ok else "RESTORE_FAILED", ok, "run" if ok else "refuse",
                            restore_ms=(time.perf_counter() - t1) * 1e3)
                if not ok:
                    self.refuse("integrity")

        def infer_forward(self, x):
            if self.state in ("REFUSED", "EMPTY"):
                raise Refused(self.reason or "no verified detector")
            w = self.worker
            if w is None:                      # worker being restarted: the supervisor's verified reference decides
                self.served_by_reference += len(x)
                return self.det.decide(np.asarray(x))[0]
            try:
                d, s = w.call("infer", x)
            except Exception:  # noqa: BLE001
                with self._lock:
                    self._event("infer", "WORKER_UNRESPONSIVE", False, "restart" if self.policy.on_failure ==
                                "degraded" else "refuse")
                    if self.policy.on_failure == "degraded" and self.restore():
                        d, s = self.worker.call("infer", x)
                    else:
                        self.refuse("integrity")
                        raise Refused("worker unresponsive") from None
            p = self.policy.audit_fraction
            if p > 0:
                mask = self.rng.random(len(x)) < p
                if mask.any():
                    dr, sr = self.det.decide(np.asarray(x)[mask])
                    self.audited += int(mask.sum())
                    bad = np.abs(s[mask] - sr) > 1e-3
                    if self.det.rule == "binary_margin_gt":
                        bad |= (d[mask] != dr) & (np.abs(sr - self.det.threshold) > 1e-4)
                    else:
                        bad |= d[mask] != dr
                    if bad.any():
                        self.audit_mismatches += int(bad.sum())
                        act = "restart_worker" if self.policy.on_failure == "degraded" else "refuse"
                        self._event("audit", "DECISION_MISMATCH", False, act,
                                    f"{int(bad.sum())} of {int(mask.sum())} audited rows differ")
                        if self.policy.on_failure != "degraded":
                            self.refuse("integrity")
                            raise Refused("decision audit mismatch")
                        d, _ = self.det.decide(np.asarray(x))         # this batch: the reference's decisions
                        threading.Thread(target=self._restore_locked, daemon=True).start()
            return d

    return GatewaySupervisor


def _faults(tag):
    if os.environ.get("P4_FAULT_DIR"):
        import faulthandler
        f = open(os.path.join(os.environ["P4_FAULT_DIR"], f"{tag}_{os.getpid()}.txt"), "w")
        faulthandler.dump_traceback_later(float(os.environ.get("P4_FAULT_S", "60")), repeat=True, file=f)


def supervisor_main(conn, q, cfg):
    _faults("supervisor")
    try:
        import torch
        torch.set_num_threads(int(os.environ.get("P4_TORCH_THREADS", "2")))
        from chain_v2 import reader_from_spec
        from loader_v2 import PolicyV2, Refused
        Sup = _make_supervisor_class()
        reader = reader_from_spec(cfg["reader"])
        sup = Sup(cfg["gateway_id"], reader, PolicyV2(**cfg["policy"]), sink=None, q=q, name="sup")
        stop = threading.Event()

        def heartbeat():
            while not stop.wait(sup.policy.heartbeat_s):
                try:
                    q.put_nowait({"type": "HB", "t_perf": time.perf_counter(), "state": sup.state, "pid": os.getpid()})
                except Exception:  # noqa: BLE001
                    pass
        threading.Thread(target=heartbeat, daemon=True).start()
        conn.send(("ready", {"pid": os.getpid()}))
    except Exception as ex:  # noqa: BLE001
        conn.send(("error", f"{type(ex).__name__}: {str(ex)[:200]}"))
        return
    while True:
        try:
            cmd, arg = conn.recv()
        except (EOFError, OSError):
            break
        try:
            if cmd == "infer":
                try:
                    conn.send(("ok", sup.infer_forward(arg)))
                except Refused as ex:
                    conn.send(("refused", str(ex)))
            elif cmd == "load":
                ev = sup.load(arg)
                conn.send(("ok", {k: v for k, v in ev.items()}))
            elif cmd == "start":
                sup.start_monitor()
                conn.send(("ok", None))
            elif cmd == "stop_monitor":
                sup.stop_monitor()
                conn.send(("ok", None))
            elif cmd == "attack":
                if sup.worker is None:
                    raise RuntimeError("no worker")
                conn.send(("ok", sup.worker.call("attack", arg)))
            elif cmd == "check":
                kind = arg or "local"
                ev = sup.do_local("forced") if kind == "local" else sup.do_registry("forced")
                conn.send(("ok", ev))
            elif cmd == "status":
                conn.send(("ok", {"state": sup.state, "reason": sup.reason, "audited": sup.audited,
                                  "audit_mismatches": sup.audit_mismatches,
                                  "worker_pid": sup.worker.proc.pid if sup.worker else None,
                                  "manifest": sup.v.mh.hex() if sup.v else None}))
            elif cmd == "policy":
                for k, v in arg.items():
                    setattr(sup.policy, k, v)
                conn.send(("ok", None))
            elif cmd == "exit":
                sup.stop_monitor()
                stop.set()
                if sup.worker:
                    sup.worker.kill()
                conn.send(("ok", None))
                break
            else:
                conn.send(("error", f"unknown {cmd}"))
        except Exception as ex:  # noqa: BLE001
            conn.send(("error", f"{type(ex).__name__}: {str(ex)[:200]} {traceback.format_exc()[-300:]}"))


# ============================================================================ plant-side handle (harness process)
class GatewayHandle:
    """What the plant sees. Alerts arrive on a queue; MONITOR_SILENT if no heartbeat for hb_timeout_s."""

    def __init__(self, gateway_id, reader_spec, policy, hb_timeout_s=None, timeout=180):
        self.events, self.hb_last, self._lock, self._call_lock = [], None, threading.Lock(), threading.Lock()
        self.q = CTX.Queue()
        self.conn, child = CTX.Pipe()
        pol = policy if isinstance(policy, dict) else policy.__dict__
        self.policy = dict(pol)
        self.hb_timeout_s = hb_timeout_s or 4 * self.policy.get("heartbeat_s", 0.5)
        self.proc = CTX.Process(target=supervisor_main, args=(child, self.q, {
            "gateway_id": gateway_id, "reader": reader_spec, "policy": self.policy}), daemon=False)
        self.proc.start()
        if not self.conn.poll(timeout):
            raise RuntimeError("supervisor did not start")
        st, info = self.conn.recv()
        if st != "ready":
            raise RuntimeError(info)
        self.pid = info["pid"]
        import atexit
        atexit.register(self.close)
        self._stop = threading.Event()
        self._silent_raised = False
        threading.Thread(target=self._drain, daemon=True).start()

    def _drain(self):
        while not self._stop.is_set():
            try:
                ev = self.q.get(timeout=0.05)
            except Exception:  # noqa: BLE001
                ev = None
            now = time.perf_counter()
            if ev is not None:
                ev["t_recv"] = now
                if ev.get("type") == "HB":
                    self.hb_last = now
                    self._silent_raised = False
                else:
                    with self._lock:
                        self.events.append(ev)
            if self.hb_last is not None and now - self.hb_last > self.hb_timeout_s and not self._silent_raised:
                self._silent_raised = True
                with self._lock:
                    self.events.append({"type": "SINK", "kind": "watchdog", "code": "MONITOR_SILENT", "ok": False,
                                        "action": "operator alert", "t_perf": now, "t_recv": now,
                                        "detail": f"no supervisor heartbeat for {self.hb_timeout_s:.1f} s"})

    def _call(self, cmd, arg=None, timeout=300):
        with self._call_lock:
            self.conn.send((cmd, arg))
            if not self.conn.poll(timeout):
                raise TimeoutError(cmd)
            st, out = self.conn.recv()
        if st == "refused":
            from loader_v2 import Refused
            raise Refused(out)
        if st != "ok":
            raise RuntimeError(out)
        return out

    def load(self, bundle_dir):
        return self._call("load", str(bundle_dir))

    def start(self):
        return self._call("start")

    def infer(self, x):
        return self._call("infer", np.asarray(x))

    def attack(self, name, **kw):
        return self._call("attack", (name, kw))

    def check(self, kind="local"):
        return self._call("check", kind)

    def status(self):
        return self._call("status")

    def set_policy(self, **kw):
        self.policy.update(kw)
        return self._call("policy", kw)

    def alive(self):
        return self.proc.is_alive()

    def first_alarm_after(self, t_perf):
        with self._lock:
            for ev in self.events:
                if ev["t_perf"] >= t_perf and not ev.get("ok", True):
                    return ev
        return None

    def close(self):
        self._stop.set()
        try:
            if self.proc.is_alive():
                self._call("exit", timeout=20)
        except Exception:  # noqa: BLE001
            pass
        try:
            self.proc.terminate()
            self.proc.join(5)
        except Exception:  # noqa: BLE001
            pass
