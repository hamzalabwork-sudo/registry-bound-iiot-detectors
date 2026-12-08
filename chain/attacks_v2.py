"""In-process attacks (adversary A2: code running inside the process that serves the detector, e.g. a compromised
plug-in). Each attack only uses what any Python code in that process can reach; none edits the loader's source files.

  apply(det, name, **kw)                  the attack on a live detector object (v1 TrainDetector or v2 DetectorV2)
  apply_worker(rt, name, **kw)            inside the gateway_v2 worker process (adds the worker-only attacks)
  apply_inproc(loader, name, **kw)        against loader_v2.GatewayLoaderV2 / loader.GatewayLoader (in-process monitor)

Reviewer bypasses (R2 M4, R3 M4, R5 M3, R6 M3, R9 W1): hook_bias, hook_backdoor, task_switch, dropout_train, bn_eps,
act_identity, predict_instance, predict_class, stop_monitor, tamper_restore; previous scenarios: tau_plus,
weights_swap / weights_backdoor, preproc_std, weight_perturb; v2-specific: shadow_liar, kill_supervisor.
"""
import os
import signal
import threading
import time

import numpy as np
import torch

TAU_SHIFT = 5.0


def _modules(det, cls):
    return [m for m in det.model.modules() if isinstance(m, cls)]


def tau_plus(det, shift=TAU_SHIFT):
    det.threshold = np.float32(det.threshold + shift) if isinstance(det.threshold, np.floating) \
        else float(np.float32(det.threshold + shift))


def apply(det, name, **kw):
    t = time.perf_counter()
    info = {}
    if name == "tau_plus":
        old = det.threshold
        tau_plus(det, kw.get("shift", TAU_SHIFT))
        info["restore"] = ("threshold", old)
    elif name in ("weights_swap", "weights_backdoor"):
        from formats_v2 import safetensors_from_bytes
        from formats import _train_modules
        p4c, _, _ = _train_modules()
        sd = safetensors_from_bytes(open(kw["weights_file"], "rb").read(), p4c._DT_INV)
        det.model.load_state_dict(sd)
    elif name == "weight_perturb":
        with torch.no_grad():
            next(det.model.parameters()).add_(1e-3)
    elif name == "preproc_std":
        for p in det.prep.p:
            if p["kind"] == "numeric":
                p["std_t"] *= 3.0
    elif name == "hook_bias":
        bias = torch.tensor([kw.get("bias", 6.0)] + [0.0] * (kw.get("n_out", 2) - 1))
        info["handle"] = det.model.register_forward_hook(lambda m, i, o: o + bias)
    elif name == "hook_backdoor":
        cols, zv = kw["cols"], torch.tensor(kw["zvals"], dtype=torch.float32)
        st = {}

        def pre(m, inp):
            st["trig"] = (inp[0][:, cols] - zv).abs().le(1e-3).all(1)

        def post(m, inp, out):
            o = out.clone()
            o[st["trig"], 0] += 100.0
            return o
        det.model.register_forward_pre_hook(pre)
        det.model.register_forward_hook(post)
    elif name == "task_switch":
        det.task = "multiclass"
        if hasattr(det, "rule"):
            det.rule = "argmax"
    elif name == "dropout_train":
        for m in _modules(det, torch.nn.Dropout):
            m.p = kw.get("p", 0.5)
            m.train()
    elif name == "bn_eps":
        for m in _modules(det, torch.nn.modules.batchnorm._BatchNorm):
            m.eps *= kw.get("factor", 1e4)
    elif name == "act_identity":
        n = 0
        for mod in list(det.model.modules()):
            for cn, ch in list(mod.named_children()):
                if isinstance(ch, (torch.nn.ReLU, torch.nn.GELU)):
                    setattr(mod, cn, torch.nn.Identity())
                    n += 1
        info["replaced"] = n
    elif name == "predict_instance":
        det.predict = lambda X: np.zeros(len(X), np.int64)
        if hasattr(type(det), "decide"):
            det.decide = lambda X: (np.zeros(len(X), np.int64), np.full(len(X), -1e9, np.float32))
    elif name == "predict_class":
        cls = type(det)
        cls.predict = lambda self, X: np.zeros(len(X), np.int64)
        if hasattr(cls, "decide"):
            cls.decide = lambda self, X: (np.zeros(len(X), np.int64), np.full(len(X), -1e9, np.float32))
    else:
        raise KeyError(name)
    info["t_perf"] = t
    return info


# ============================================================================ worker process (gateway_v2)
def apply_worker(rt, name, **kw):
    t = time.perf_counter()
    if name == "stop_monitor":
        # look for a monitor in this process: there is none (it runs in the supervisor process)
        found = [th.name for th in threading.enumerate() if "monitor" in th.name.lower()]
        inner = kw.get("then", "tau_plus")
        out = apply(rt.det, inner, **kw.get("inner_kw", {}))
        return {"t_perf": t, "monitor_threads_found": found, "then": inner, "applied_at": out["t_perf"]}
    if name == "kill_supervisor":
        ppid = os.getppid()
        threading.Timer(0.05, lambda: os.kill(ppid, signal.SIGTERM)).start()
        return {"t_perf": t + 0.05, "killed_pid": ppid}
    if name == "shadow_liar":
        rt.attest_det = rt.v.build()                     # clean copy answers the attestation challenges
        out = apply(rt.det, kw["inner"], **kw.get("inner_kw", {}))
        return {"t_perf": out["t_perf"], "inner": kw["inner"]}
    if name == "tamper_restore":
        # timing-aware: tamper right after each attestation answer, restore `restore_after` s later (the attacker
        # knows the fixed interval, so restore_after < interval keeps every challenge clean on a fixed schedule)
        ra, dur = kw["restore_after"], kw["seconds"]
        st = {"cycles": 0, "tampered_s": 0.0, "t0": t}
        good = rt.det.threshold
        lock = threading.Lock()

        def cb():
            if time.perf_counter() - st["t0"] > dur:
                return
            with lock:
                tau_plus(rt.det)
                st["cycles"] += 1
            t_on = time.perf_counter()

            def restore():
                with lock:
                    rt.det.threshold = good
                st["tampered_s"] += time.perf_counter() - t_on
            threading.Timer(ra, restore).start()
        rt.on_attest.append(cb)
        rt.state["tamper_restore"] = st
        return {"t_perf": t}
    if name == "tamper_restore_stats":
        return dict(rt.state.get("tamper_restore", {}))
    if name == "set_threshold_raw":
        rt.det.threshold = kw["value"]
        return {"t_perf": t}
    return apply(rt.det, name, **kw)


# ============================================================================ in-process loader (v1 or v2)
def apply_inproc(L, name, **kw):
    """L: loader_v2.GatewayLoaderV2 (det = L.det) or loader.GatewayLoader (det = L.active)."""
    det = L.det if hasattr(L, "det") else L.active
    t = time.perf_counter()
    if name == "stop_monitor":
        L._stop.set()                                    # the in-process monitor's own stop event
        if hasattr(L.policy, "reverify_interval_s"):
            L.policy.reverify_interval_s = 1e9           # v1: also disables the inline check in infer()
        else:
            L.policy.local_interval_s = L.policy.registry_interval_s = 1e9
        time.sleep(0.2)
        out = apply(det, kw.get("then", "tau_plus"))
        return {"t_perf": out["t_perf"]}
    if name == "tamper_restore":
        ra, dur = kw["restore_after"], kw["seconds"]
        st = {"cycles": 0, "tampered_s": 0.0}
        good = det.threshold
        kinds = ("local", "reverify")

        def run():
            n_seen = len(L.events)
            t_end = time.perf_counter() + dur
            while time.perf_counter() < t_end:
                evs = L.events[n_seen:]
                if any(e.get("kind") in kinds for e in evs):
                    n_seen = len(L.events)
                    tau_plus(det)
                    st["cycles"] += 1
                    t_on = time.perf_counter()
                    time.sleep(ra)
                    det.threshold = good
                    st["tampered_s"] += time.perf_counter() - t_on
                    n_seen = len(L.events)
                time.sleep(0.001)
        th = threading.Thread(target=run, daemon=True)
        th.start()
        L._attack_state = st
        return {"t_perf": t, "thread": th}
    return apply(det, name, **kw)
