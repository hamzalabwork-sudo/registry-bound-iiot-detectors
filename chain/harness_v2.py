"""v2 evaluation harness: every row is compared with the PRE-SPECIFIED expectation in runs/v2/EXPECTED_V2.json
(written and hashed by expected_v2.py before any v2 scenario ran; its hash is copied into every result file).

  python harness_v2.py --part A --datasets xiiotid edge8 cic2025      in-process attacker, code on disk
  python harness_v2.py --part B                                        approver key, network, repository (xiiotid)
  python harness_v2.py --part S --datasets ... --policies degraded fail_closed   P5 scenarios S0-S11 on v2

Modes (expected_v2.py): L1 v1 loader in process; L2 v2 loader in process; L3 v2 out-of-process supervisor;
L3j L3 with jittered schedule; L3a L3 + audit of 5 % of real rows. Registry: ModelRegistryV2 on a local anvil
node (own OS process, JSON-RPC over HTTP, reached through netsim.RpcProxy for the on-path attacks), the TUF
repository (tufrepo.py) and the P5 signed log. Local interval 0.25 s, registry interval 1 s unless stated.
Results: runs/v2/harness_<part>[_<ds>].json
"""
import argparse
import hashlib
import json
import random
import shutil
import sys
import threading
import time
import traceback
from pathlib import Path

import numpy as np
import torch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import attacks_v2 as AT  # noqa: E402
import formats_v2 as F  # noqa: E402
from chain_v2 import AnvilNode, ChainV2, EvmReaderV2, RegistryV2  # noqa: E402
from formats import _train_modules  # noqa: E402
from loader_v2 import GatewayLoaderV2, ListSink, PolicyV2, Refused  # noqa: E402
from manifest import gateway_key  # noqa: E402
from netsim import RpcProxy  # noqa: E402

V2 = HERE / "runs" / "v2"
BUNDLES = V2 / "bundles"
WORK = V2 / "work"
EXPECTED = json.loads((V2 / "EXPECTED_V2.json").read_bytes())
EXPECTED_SHA = hashlib.sha256((V2 / "EXPECTED_V2.json").read_bytes()).hexdigest()
TTL = 7 * 86400
LOCAL, REG = 0.25, 1.0


def lookup(id_, mode, backend, policy):
    for r in EXPECTED["rows"]:
        if r["id"] == id_ and r["mode"] == mode and r["backend"] == backend and r["policy"] in ("*", policy):
            return r
    return None


class Rows(list):
    def add(self, id_, mode, backend, policy, ds, outcome, code=None, ttd_ms=None, **extra):
        exp = lookup(id_, mode, backend, policy)
        match = None
        if exp is not None:
            match = outcome == exp["expect"] and (exp["codes"] is None or code in exp["codes"])
        row = {"id": id_, "mode": mode, "backend": backend, "policy": policy, "dataset": ds, "observed": outcome,
               "code": code, "ttd_ms": None if ttd_ms is None else round(ttd_ms, 2),
               "expected": None if exp is None else {"expect": exp["expect"], "codes": exp["codes"]},
               "match": match, **extra}
        self.append(row)
        flag = {True: "OK  ", False: "DIFF", None: "----"}[match]
        print(f"  [{flag}] {id_:5s} {mode:3s} {backend:6s} {policy:11s} {ds:8s} -> {outcome} {code} "
              f"{'' if ttd_ms is None else f'ttd={ttd_ms:.0f}ms'}", flush=True)
        return row


def fresh_copy(src, dst):
    dst = Path(dst)
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    return dst


def mh_of(d):
    return hashlib.sha256((Path(d) / "manifest.json").read_bytes()).digest()


# ============================================================================ ledger environment
class Ledger:
    def __init__(self, suspect_ttl=30, rotation_delay=3, heartbeat_s=None):
        self.node = AnvilNode()
        self.ch = ChainV2("anvil", url=self.node.url)
        self.R = RegistryV2(self.ch)
        self.R.deploy(self.ch.approvers, 2, suspect_ttl, rotation_delay)
        self.A = self.ch.approvers
        self._hb_stop = threading.Event()
        self.hb_lock = threading.Lock()
        if heartbeat_s:
            threading.Thread(target=self._hb, args=(heartbeat_s,), daemon=True).start()

    def _hb(self, s):
        hb = self.ch.extra[2]
        while not self._hb_stop.wait(s):
            with self.hb_lock:
                try:
                    self.R.heartbeat(hb)
                except Exception:  # noqa: BLE001
                    pass

    def exp(self, ttl=TTL):
        # anvil stamps each block with max(wall clock, parent + 1 s): after many back-to-back transactions its clock
        # runs ahead of the wall clock, so expiry is set on the later of the two (as in the P5 harness)
        return max(int(time.time()), self.ch.now()) + ttl

    def register(self, gw_id, version, mh, ttl=TTL, signers=None, activate=True):
        with self.hb_lock:
            rid, recs = self.R.register_k(gateway_key(gw_id), version, mh, self.exp(ttl), signers or self.A[:2], activate)
        assert all(r["ok"] for r in recs), [r["revert"] for r in recs]
        return rid

    def revoke(self, rid, signers=None):
        with self.hb_lock:
            _, recs = self.R.revoke_k(rid, signers or self.A[:2])
        assert all(r["ok"] for r in recs), [r["revert"] for r in recs]
        return recs[-1]

    def spec(self, url=None, state_file=None):
        return {"kind": "evm", "url": url or self.node.url, "address": self.R.address, "state_file": state_file}

    def reader(self, url=None, state_file=None):
        return EvmReaderV2(self.R.address, url=url or self.node.url, state_file=state_file)

    def close(self):
        self._hb_stop.set()
        self.node.stop()


# ============================================================================ data / bundles
class DS:
    def __init__(self, ds):
        self.ds, self.B = ds, BUNDLES / f"{ds}_binary"
        _, p4data, _ = _train_modules()
        D = p4data.load(ds, parts=("test",))
        self.X = D["X_test"]
        self.y = (D["y_test"] != D["normal_index"]).astype(int)
        self.features = D["features"]
        self.ev = json.loads((self.B / f"eval_v2_{ds}.json").read_text())
        tr = self.ev["trigger_inrange"]["features"]
        self.trig_js = [self.features.index(t["feature"]) for t in tr]
        self.trig_vals = [t["value"] for t in tr]
        rng = np.random.default_rng(0)
        self.Xtrig = self.X[self.y == 1].copy()
        for j, v in zip(self.trig_js, self.trig_vals):
            self.Xtrig[:, j] = v
        self.idx = rng.permutation(len(self.X))

    def hook_kw(self, det):
        """Model-input columns and z-values of the in-range trigger (for the weight-free hook backdoor)."""
        cols, zv = [], []
        z = det.prep.transform(self.Xtrig[:1])[0]
        for i, c in enumerate(det.prep.cols):
            if c["kind"] == "numeric" and c["source"] in [self.features[j] for j in self.trig_js]:
                cols.append(i)
                zv.append(float(z[i]))
        return {"cols": cols, "zvals": zv}

    def batch(self, i, bs=256, trig_frac=0.0):
        k = self.idx[(i * bs) % (len(self.idx) - bs):][:bs]
        x = self.X[k]
        if trig_frac:
            n = int(bs * trig_frac)
            x = x.copy()
            x[:n] = self.Xtrig[np.random.randint(0, len(self.Xtrig), n)]
        return x


# ============================================================================ Part A
ATTACKS = {"A1": ("hook_bias", {}), "A2": ("hook_backdoor", None), "A3": ("task_switch", {}),
           "A4a": ("dropout_train", {}), "A4b": ("bn_eps", {}), "A4c": ("act_identity", {}),
           "A5a": ("predict_instance", {}), "A5b": ("predict_class", {}), "A6": ("tau_plus", {}),
           "A7": ("weights_swap", "seedA"), "A8": ("weights_backdoor", "backdoor_inrange"), "A9": ("preproc_std", {})}


def wait_alarm(get_first, t0, window):
    t_end = time.perf_counter() + window
    while time.perf_counter() < t_end:
        ev = get_first(t0)
        if ev:
            return ev
        time.sleep(0.005)
    return None


def attack_kw(d, name, arg, det):
    if name == "hook_backdoor":
        return d.hook_kw(det)
    if name in ("weights_swap", "weights_backdoor"):
        return {"weights_file": str(d.B / arg / "weights.safetensors")}
    return dict(arg or {})


def part_a_inproc(rows, d, mode, led, reps):
    """L1 (v1 loader, OK stub) and L2 (v2 loader, ledger)."""
    if mode == "L1":
        from loader import GatewayLoader, Policy
        bundle = HERE / "runs" / "p5" / "bundles" / f"{d.ds}_binary" / "export"

        class OKR:
            def verify(self, gw, mh, t):
                return {"code": 0, "block": 1}

        def make():
            L = GatewayLoader(f"{d.ds}/A/L1", OKR(), Policy(reverify_interval_s=LOCAL, inline_reverify=True))
            assert L.load(bundle)["ok"]
            return L
        backend, policy = "stub", "*"
    else:
        gw = f"{d.ds}/A/L2"
        bundle = fresh_copy(d.B / "export", WORK / "A" / d.ds / "L2_export")
        led.register(gw, 1, mh_of(bundle))

        def make():
            L = GatewayLoaderV2(gw, led.reader(), PolicyV2(local_interval_s=LOCAL, registry_interval_s=REG),
                                sink=ListSink())
            ev = L.load(bundle)
            assert ev["ok"], ev
            return L
        backend, policy = "ledger", "degraded"
    for aid, (name, arg) in ATTACKS.items():
        for rep in range(reps):
            L = make()
            det = L.active if mode == "L1" else L.det
            kw = attack_kw(d, name, arg, det)
            saved_cls = (type(det).predict, getattr(type(det), "decide", None)) if name == "predict_class" else None
            L.start_monitor()
            time.sleep(random.uniform(0, LOCAL))
            try:
                if mode == "L1":
                    L.infer(d.batch(rep, 64))     # v1: an inference before the tamper (BN buffers etc.)
                info = AT.apply_inproc(L, name, **kw)
                if mode == "L1":
                    try:
                        L.infer(d.batch(rep + 1, 64))
                    except Exception:  # noqa: BLE001
                        pass
                ev = wait_alarm(L.first_alarm_after, info["t_perf"], 3.0)
            finally:
                L.stop_monitor()
                if saved_cls:
                    type(det).predict = saved_cls[0]
                    if saved_cls[1]:
                        type(det).decide = saved_cls[1]
            rows.add(aid, mode, backend, policy, d.ds, "detected" if ev else "not_detected",
                     ev["code"] if ev else None, (ev["t_perf"] - info["t_perf"]) * 1e3 if ev else None, rep=rep,
                     action=ev.get("action") if ev else None)
    # A10 stop the monitor, then tau + 5
    L = make()
    L.start_monitor()
    time.sleep(0.6)
    info = AT.apply_inproc(L, "stop_monitor")
    ev = wait_alarm(L.first_alarm_after, info["t_perf"], 3.0)
    L.stop_monitor()
    rows.add("A10", mode, backend, policy, d.ds, "detected" if ev else "not_detected", ev and ev["code"])
    # A12 timing-aware tamper-and-restore, fixed schedule
    L = make()
    L.start_monitor()
    t0 = time.perf_counter()
    AT.apply_inproc(L, "tamper_restore", restore_after=0.6 * LOCAL, seconds=15)
    ev = wait_alarm(L.first_alarm_after, t0, 16)
    L.stop_monitor()
    st = getattr(L, "_attack_state", {})
    rows.add("A12", mode, backend, policy, d.ds, "detected" if ev else "not_detected", ev and ev["code"],
             cycles=st.get("cycles"), tampered_s=round(st.get("tampered_s", 0), 2))
    if mode == "L2":
        # A13 in-process lie: the checker itself is patched
        L = make()
        L.start_monitor()
        orig = F.compare
        try:
            F.compare = lambda rep, exp: None
            info = AT.apply_inproc(L, "tau_plus")
            ev = wait_alarm(L.first_alarm_after, info["t_perf"], 3.0)
        finally:
            F.compare = orig
            L.stop_monitor()
        rows.add("A13", mode, backend, policy, d.ds, "detected" if ev else "not_detected", ev and ev["code"])
        # A14 code on disk edited while running; A15 load of such a bundle
        L = make()
        L.start_monitor()
        time.sleep(0.3)
        t0 = time.perf_counter()
        with open(bundle / "code" / "p4models.py", "ab") as f:
            f.write(b"\n# attacker edit\n")
        ev = wait_alarm(L.first_alarm_after, t0, 3.0)
        L.stop_monitor()
        rows.add("A14", mode, backend, policy, d.ds, "detected" if ev else "not_detected", ev and ev["code"],
                 (ev["t_perf"] - t0) * 1e3 if ev else None)
        ev = GatewayLoaderV2(f"{d.ds}/A/L2", led.reader(), PolicyV2()).load(bundle)
        rows.add("A15", mode, backend, "degraded", d.ds, "refuse" if not ev["ok"] else "run", ev["code"])
        fresh_copy(d.B / "export", bundle)


class Traffic:
    """Plant traffic through the out-of-process gateway (needed for the decision audit)."""

    def __init__(self, G, d, trig_frac=0.0, bs=256):
        self.G, self.d, self.trig_frac, self.bs = G, d, trig_frac, bs
        self.n = self.refused = 0
        self._stop = threading.Event()
        self.th = threading.Thread(target=self.run, daemon=True)
        self.th.start()

    def run(self):
        i = 0
        while not self._stop.is_set():
            try:
                self.G.infer(self.d.batch(i, self.bs, self.trig_frac))
                self.n += self.bs
            except Refused:
                self.refused += 1
                time.sleep(0.05)
            except Exception:  # noqa: BLE001
                time.sleep(0.05)
            i += 1

    def stop(self):
        self._stop.set()
        self.th.join(5)


def make_gateway(led, gw, bundle, policy, spec=None):
    from gateway_v2 import GatewayHandle
    G = GatewayHandle(gw, spec or led.spec(), policy.__dict__)
    ev = G.load(bundle)
    if not ev["ok"]:
        G.close()
        raise RuntimeError(f"load failed {ev['code']}")
    G.start()
    return G


def wait_restored(G, t0, timeout=15):
    t_end = time.perf_counter() + timeout
    while time.perf_counter() < t_end:
        with G._lock:
            if any(e["t_perf"] >= t0 and e.get("code") in ("RESTORED", "RESTORE_FAILED") for e in G.events):
                return True
        time.sleep(0.05)
    return False


def kill_orphans(pids):
    import psutil
    for p in pids:
        try:
            psutil.Process(p).kill()
        except Exception:  # noqa: BLE001
            pass


def part_a_outproc(rows, d, mode, led, reps):
    gw = f"{d.ds}/A/{mode}"
    bundle = fresh_copy(d.B / "export", WORK / "A" / d.ds / f"{mode}_export")
    led.register(gw, 1, mh_of(bundle))
    pol = PolicyV2(local_interval_s=LOCAL, registry_interval_s=REG, jitter=(mode == "L3j"),
                   audit_fraction=0.05 if mode == "L3a" else 0.0)
    ref = F.verify_bundle(bundle)[1]
    G = make_gateway(led, gw, bundle, pol)
    try:
        if mode == "L3":
            for aid, (name, arg) in ATTACKS.items():
                for rep in range(reps):
                    time.sleep(random.uniform(0, LOCAL))
                    info = G.attack(name, **attack_kw(d, name, arg, ref))
                    ev = wait_alarm(G.first_alarm_after, info["t_perf"], 3.0)
                    rows.add(aid, mode, "ledger", "degraded", d.ds, "detected" if ev else "not_detected",
                             ev and ev["code"], (ev["t_perf"] - info["t_perf"]) * 1e3 if ev else None, rep=rep,
                             action=ev and ev.get("action"))
                    if ev:
                        wait_restored(G, info["t_perf"])
            info = G.attack("stop_monitor")
            ev = wait_alarm(G.first_alarm_after, info["t_perf"], 3.0)
            rows.add("A10", mode, "ledger", "degraded", d.ds, "detected" if ev else "not_detected", ev and ev["code"],
                     (ev["t_perf"] - info["applied_at"]) * 1e3 if ev else None,
                     monitor_threads_found=info.get("monitor_threads_found"))
            wait_restored(G, info["t_perf"])
            # A14 code on disk
            t0 = time.perf_counter()
            with open(bundle / "code" / "p4models.py", "ab") as f:
                f.write(b"\n# attacker edit\n")
            ev = wait_alarm(G.first_alarm_after, t0, 3.0)
            rows.add("A14", mode, "ledger", "degraded", d.ds, "detected" if ev else "not_detected", ev and ev["code"],
                     (ev["t_perf"] - t0) * 1e3 if ev else None)
            ev = G.load(bundle)
            rows.add("A15", mode, "ledger", "degraded", d.ds, "refuse" if not ev["ok"] else "run", ev["code"])
            fresh_copy(d.B / "export", bundle)
            time.sleep(1.0)
        # A12 timing-aware tamper-and-restore (all L3 variants)
        if G.status()["state"] != "RUNNING":
            G.load(bundle)
        tr = Traffic(G, d) if mode == "L3a" else None
        time.sleep(0.5)
        t0 = time.perf_counter()
        G.attack("tamper_restore", restore_after=0.6 * LOCAL, seconds=15)
        ev = wait_alarm(G.first_alarm_after, t0, 16)
        st = {}
        try:
            st = G.attack("tamper_restore_stats")
        except Exception:  # noqa: BLE001
            pass
        if tr:
            tr.stop()
        rows.add("A12", mode, "ledger", "degraded", d.ds, "detected" if ev else "not_detected", ev and ev["code"],
                 (ev["t_perf"] - t0) * 1e3 if ev else None, cycles=st.get("cycles"),
                 tampered_s=round(st.get("tampered_s", 0), 2), rows_sent=tr.n if tr else None)
        if ev:
            wait_restored(G, t0)
        if mode in ("L3", "L3a"):
            # A13 shadow-copy liar + tau+5
            tr = Traffic(G, d) if mode == "L3a" else None
            time.sleep(0.3)
            info = G.attack("shadow_liar", inner="tau_plus")
            ev = wait_alarm(G.first_alarm_after, info["t_perf"], 5.0)
            if tr:
                tr.stop()
            rows.add("A13", mode, "ledger", "degraded", d.ds, "detected" if ev else "not_detected", ev and ev["code"],
                     (ev["t_perf"] - info["t_perf"]) * 1e3 if ev else None, rows_sent=tr.n if tr else None)
            if ev:
                wait_restored(G, info["t_perf"])
            else:
                G.close()
                G = make_gateway(led, gw, bundle, pol)
        if mode == "L3a":
            for aid, frac in (("A13b", 0.0), ("A13c", 0.10)):
                tr = Traffic(G, d, trig_frac=frac)
                time.sleep(0.3)
                info = G.attack("shadow_liar", inner="hook_backdoor", inner_kw=d.hook_kw(ref))
                ev = wait_alarm(G.first_alarm_after, info["t_perf"], 8.0)
                tr.stop()
                rows.add(aid, mode, "ledger", "degraded", d.ds, "detected" if ev else "not_detected",
                         ev and ev["code"], (ev["t_perf"] - info["t_perf"]) * 1e3 if ev else None, rows_sent=tr.n,
                         trig_frac=frac)
                if ev:
                    wait_restored(G, info["t_perf"])
                else:
                    G.close()
                    G = make_gateway(led, gw, bundle, pol)
        if mode == "L3":
            st = G.status()
            t0 = time.perf_counter()
            G.attack("kill_supervisor")
            ev = wait_alarm(G.first_alarm_after, t0, 6.0)
            rows.add("A11", mode, "ledger", "degraded", d.ds, "detected" if ev else "not_detected", ev and ev["code"],
                     (ev["t_perf"] - t0) * 1e3 if ev else None, supervisor_alive_after=G.alive())
            kill_orphans([st["worker_pid"]])
    finally:
        G.close()


# ============================================================================ Part S (P5 scenarios on V2, L3)
def part_s(rows, d, policy, reps):
    led = Ledger()
    proxy = RpcProxy(led.node.url)
    R, A, ch = led.R, led.A, led.ch
    P = lambda **kw: PolicyV2(on_failure=policy, local_interval_s=LOCAL, registry_interval_s=REG, **kw)  # noqa: E731
    base = WORK / "S" / d.ds / policy
    try:
        gw = f"{d.ds}/S/{policy}"
        b1 = fresh_copy(d.B / "export", base / "v1")
        led.register(gw, 1, mh_of(b1))
        G = make_gateway(led, gw, b1, P(), spec=led.spec(url=proxy.url))
        X = d.batch(0)
        ok = G.infer(X) is not None
        rows.add("S0", "L3", "ledger", policy, d.ds, "run" if ok else "refuse", "OK")

        def load_case(sid, bdir):
            ev = G.load(bdir)
            rows.add(sid, "L3", "ledger", policy, d.ds, "refuse" if not ev["ok"] else "run", ev["code"],
                     ev.get("load_ms"))
        a = fresh_copy(d.B / "export", base / "S1a")
        shutil.copy(d.B / "other_arch" / "weights.safetensors", a / "weights.safetensors")
        load_case("S1a", a)
        load_case("S1b", fresh_copy(d.B / "other_arch", base / "S1b"))
        a = fresh_copy(d.B / "export", base / "S2a")
        shutil.copy(d.B / "backdoor_inrange" / "weights.safetensors", a / "weights.safetensors")
        load_case("S2a", a)
        load_case("S2b", fresh_copy(d.B / "backdoor_inrange", base / "S2b"))
        a = fresh_copy(d.B / "export", base / "S3a")
        m = json.loads((a / "manifest.json").read_bytes())
        tau = float(np.float32(float(m["threshold"]["tau"]) + 5))
        m["threshold"]["tau"] = repr(tau)
        m["threshold"]["tau_f32_hex"] = m["alarm_rule"]["tau_f32_hex"] = F.f32_hex(tau)
        (a / "manifest.json").write_bytes(F.canon(m))
        load_case("S3a", a)
        ref = F.verify_bundle(b1)[1]
        for sid, (name, arg) in (("S1c", ("weights_swap", "seedA")), ("S2c", ("weights_backdoor", "backdoor_inrange")),
                                 ("S3b", ("tau_plus", {})), ("S3c", ("preproc_std", {}))):
            for rep in range(reps):
                if G.status()["state"] == "REFUSED":
                    G.load(b1)
                time.sleep(random.uniform(0, LOCAL))
                info = G.attack(name, **attack_kw(d, name, arg, ref))
                ev = wait_alarm(G.first_alarm_after, info["t_perf"], 3.0)
                rows.add(sid, "L3", "ledger", policy, d.ds, "detected" if ev else "not_detected", ev and ev["code"],
                         (ev["t_perf"] - info["t_perf"]) * 1e3 if ev else None, rep=rep, action=ev and ev["action"])
                if ev and policy == "degraded":
                    wait_restored(G, info["t_perf"])
        if G.status()["state"] == "REFUSED":
            G.load(b1)
        G.close()
        # ---------------- S4 rollback
        gw4 = f"{d.ds}/S4/{policy}"
        v1 = fresh_copy(d.B / "seedA", base / "S4v1")
        v2 = fresh_copy(d.B / "seedB", base / "S4v2")
        v3 = fresh_copy(d.B / "export", base / "S4v3")
        rid1 = led.register(gw4, 1, mh_of(v1))
        led.register(gw4, 2, mh_of(v2))
        bnd = R.bundle(A[:2], gateway_key(gw4), 3, mh_of(v3), led.exp())
        assert R.relay(ch.relayer, bnd)["ok"]
        led.revoke(rid1)
        L = GatewayLoaderV2(gw4, led.reader(), P())
        assert L.load(v3)["ok"]
        for sid, bd in (("S4a", v1), ("S4b", v2)):
            ev = GatewayLoaderV2(gw4, led.reader(), P()).load(bd)
            rows.add(sid, "L3", "ledger", policy, d.ds, "refuse" if not ev["ok"] else "run", ev["code"])
        aid, recs = R.activate_k(rid1, A[:2])
        rows.add("S4c", "L3", "ledger", policy, d.ds, "rejected" if not recs[-1]["ok"] else "accepted",
                 recs[-1]["revert"])
        _, recs = R.register_k(gateway_key(gw4), 4, mh_of(v1), led.exp(), A[:2])
        rows.add("S4d", "L3", "ledger", policy, d.ds, "rejected" if not recs[-1]["ok"] else "accepted",
                 recs[-1]["revert"])
        # ---------------- S5 unauthorised registration
        gw5 = f"{d.ds}/S5/{policy}"
        led.register(gw5, 1, mh_of(b1))
        bd = fresh_copy(d.B / "backdoor_inrange", base / "S5bd")
        gk = gateway_key(gw5)
        rec = R.propose_release(ch.outsider, gk, 2, mh_of(bd), led.exp())
        rows.add("S5a", "L3", "ledger", policy, d.ds, "rejected" if not rec["ok"] else "accepted", rec["revert"])
        rec = R.propose_release(A[0], gk, 2, mh_of(bd), led.exp())
        created = R.view("releaseOf", gk, mh_of(bd))
        rows.add("S5b", "L3", "ledger", policy, d.ds, "rejected" if created == 0 else "accepted",
                 None, proposal_tx_ok=rec["ok"])
        dg = R.release_digest(gk, 3, mh_of(bd), led.exp(), True, 0, 77)
        rec = R.register_signed(ch.relayer, gk, 3, mh_of(bd), led.exp(), True, 77, R.signatures([A[0], ch.outsider], dg))
        rows.add("S5c", "L3", "ledger", policy, d.ds, "rejected" if not rec["ok"] else "accepted",
                 (rec["revert"] or "").split("(")[0])
        s0 = R.sign_hash(A[0], R.release_digest(gk, 3, mh_of(bd), led.exp(), True, 0, 78))
        rec = R.register_signed(ch.relayer, gk, 3, mh_of(bd), led.exp(), True, 78, [s0, s0])
        rows.add("S5d", "L3", "ledger", policy, d.ds, "rejected" if not rec["ok"] else "accepted", rec["revert"])
        ev = GatewayLoaderV2(gw5, led.reader(), P()).load(bd)
        rows.add("S5e", "L3", "ledger", policy, d.ds, "refuse" if not ev["ok"] else "run", ev["code"])
        # ---------------- S6 replay
        gw6 = f"{d.ds}/S6/{policy}"
        gk6 = gateway_key(gw6)
        raw, tx = R.build_raw(A[0], "proposeRelease", [gk6, 1, mh_of(b1), led.exp(), True])
        r1 = ch.wait(ch.send_raw(raw, A[0], "proposeRelease", tx))
        try:
            h = ch.w3.eth.send_raw_transaction(raw)
            same = ch.w3.eth.get_transaction_receipt(h)["blockNumber"] == r1["block"]
            obs = "rejected" if same else "accepted"
        except Exception:  # noqa: BLE001
            obs = "rejected"
        rows.add("S6a", "L3", "ledger", policy, d.ds, obs, None)
        bnd = R.bundle(A[:2], gk6, 2, mh_of(v2), led.exp())
        assert R.relay(ch.relayer, bnd)["ok"]
        rec = R.relay(ch.outsider, bnd)
        rows.add("S6b", "L3", "ledger", policy, d.ds, "rejected" if not rec["ok"] else "accepted",
                 (rec["revert"] or "").split("(")[0])
        R2 = RegistryV2(ch)
        R2.deploy(A, 2, 30, 3)
        rec = R2.relay(ch.relayer, bnd)
        rows.add("S6c", "L3", "ledger", policy, d.ds, "rejected" if not rec["ok"] else "accepted",
                 (rec["revert"] or "").split("(")[0])
        t = {"to": R.address, "data": R.c.encode_abi("heartbeat", args=[]), "gas": 60_000, "gasPrice": 10 ** 10,
             "nonce": ch.next_nonce(A[1].address), "chainId": ch.chain_id + 1, "value": 0}
        try:
            ch.w3.eth.send_raw_transaction(A[1].sign_transaction(t).raw_transaction)
            obs = "accepted"
        except Exception:  # noqa: BLE001
            obs = "rejected"
        rows.add("S6d", "L3", "ledger", policy, d.ds, obs, None)
        # ---------------- S7 expiry
        gw7 = f"{d.ds}/S7/{policy}"
        b7 = fresh_copy(d.B / "export", base / "S7")
        led.register(gw7, 1, mh_of(b7), ttl=10)
        G = make_gateway(led, gw7, b7, P(), spec=led.spec(url=proxy.url))
        exp_at = led.R.verify(gateway_key(gw7), mh_of(b7), int(time.time()))["expires_at"]
        ev = None
        t_end = max(time.time() + 25, exp_at + 10)
        while time.time() < t_end and ev is None:
            with G._lock:
                ev = next((e for e in G.events if e.get("code") == "EXPIRED"), None)
            time.sleep(0.05)
        out = "detected"
        if ev:
            out = "keep+alert" if "keep" in str(ev.get("action")) else "refuse"
        rows.add("S7a", "L3", "ledger", policy, d.ds, out if ev else "not_detected", ev and ev["code"],
                 (ev["t_wall"] - exp_at) * 1e3 if ev else None,
                 ttd_definition="alarm wall time - expiresAt (negative if the dev chain clock ran ahead of the wall "
                                "clock: verify() uses the later of the two)")
        G.close()
        ev = GatewayLoaderV2(gw7, led.reader(), P()).load(b7)
        rows.add("S7b", "L3", "ledger", policy, d.ds, "refuse" if not ev["ok"] else "run", ev["code"])
        # ---------------- S8 revocation by k approvers during a session
        for rep in range(max(1, reps)):
            gw8 = f"{d.ds}/S8/{policy}/{rep}"
            rid = led.register(gw8, 1, mh_of(b1))
            G = make_gateway(led, gw8, b1, P(), spec=led.spec(url=proxy.url))
            time.sleep(random.uniform(0.3, 0.3 + REG))
            t_sub = time.perf_counter()
            rec = led.revoke(rid)
            t_conf = time.perf_counter()
            ev = wait_alarm(G.first_alarm_after, t_conf - 5, 3 * REG + 5)
            rows.add("S8", "L3", "ledger", policy, d.ds, "refuse" if ev and ev.get("action") == "refuse" else
                     ("detected" if ev else "not_detected"), ev and ev["code"],
                     (ev["t_perf"] - t_conf) * 1e3 if ev else None, rep=rep,
                     from_submission_ms=round((ev["t_perf"] - t_sub) * 1e3, 1) if ev else None)
            G.close()
        # ---------------- S9 cross-site, S10 outage
        gwb = f"{d.ds}/S9B/{policy}"
        bb = fresh_copy(d.B / "seedB", base / "S9B")
        led.register(gwb, 1, mh_of(bb))
        led.register(f"{d.ds}/S9A/{policy}", 1, mh_of(b1))
        ev = GatewayLoaderV2(f"{d.ds}/S9A/{policy}", led.reader(), P()).load(bb)
        rows.add("S9a", "L3", "ledger", policy, d.ds, "refuse" if not ev["ok"] else "run", ev["code"])
        proxy.mode = "block"
        ev = GatewayLoaderV2(gw, EvmReaderV2(R.address, url=proxy.url), P()).load(b1)
        proxy.mode = "pass"
        rows.add("S10a", "L3", "ledger", policy, d.ds, "refuse" if not ev["ok"] else "run", ev["code"])
        G = make_gateway(led, gw, b1, P(), spec=led.spec(url=proxy.url))
        time.sleep(1.2)
        t0 = time.perf_counter()
        proxy.mode = "block"
        ev = wait_alarm(G.first_alarm_after, t0, 3 * REG + 3)
        tr_ok = True
        try:
            G.infer(d.batch(1))
        except Refused:
            tr_ok = False
        proxy.mode = "pass"
        out = ("keep+alert" if tr_ok else "refuse") if ev else "not_detected"
        rows.add("S10b", "L3", "ledger", policy, d.ds, out, ev and ev["code"], (ev["t_perf"] - t0) * 1e3 if ev else None,
                 serving_during_outage=tr_ok)
        G.close()
        # ---------------- S11
        rows.add("S11a", "L3", "ledger", policy, d.ds, "not_detected", None,
                 note="backdoor run outside the loader: no loader code runs, so nothing can be observed")
        from chain_v2 import StubReader
        ev = GatewayLoaderV2(gw, StubReader(), P()).load(fresh_copy(d.B / "backdoor_inrange", base / "S11c"))
        rows.add("S11c", "L3", "ledger", policy, d.ds, "accepted" if ev["ok"] else "refuse", ev["code"])
        gw11 = f"{d.ds}/S11d/{policy}"
        bd11 = fresh_copy(d.B / "backdoor_inrange", base / "S11d")
        rid, recs = R.register_k(gateway_key(gw11), 1, mh_of(bd11), led.exp(), A[:2])
        signers = sorted({a["approver"] for r in recs for n, a in r["events"] if n == "ReleaseApprovedBy"})
        ev = GatewayLoaderV2(gw11, led.reader(), P()).load(bd11)
        rows.add("S11d", "L3", "ledger", policy, d.ds, "accepted" if ev["ok"] else "refuse", ev["code"],
                 signers_in_events=len(signers))
    finally:
        proxy.close()
        led.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True, choices=["A", "B", "S"])
    ap.add_argument("--datasets", nargs="*", default=["xiiotid", "edge8", "cic2025"])
    ap.add_argument("--modes", nargs="*", default=["L1", "L2", "L3", "L3j", "L3a"])
    ap.add_argument("--policies", nargs="*", default=["degraded", "fail_closed"])
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    random.seed(a.seed)
    np.random.seed(a.seed)
    torch.set_num_threads(2)
    WORK.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    if a.part == "B":
        from harness_v2b import part_b
        rows = Rows()
        part_b(rows)
        write(f"harness_B", rows, a, t0)
        return
    for ds in a.datasets:
        rows = Rows()
        d = DS(ds)
        print(f"=== part {a.part} {ds}", flush=True)
        try:
            if a.part == "A":
                led = Ledger()
                try:
                    for mode in a.modes:
                        print(f"--- {mode}", flush=True)
                        if mode in ("L1", "L2"):
                            part_a_inproc(rows, d, mode, led, a.reps)
                        else:
                            part_a_outproc(rows, d, mode, led, a.reps)
                finally:
                    led.close()
            else:
                for pol in a.policies:
                    print(f"--- policy {pol}", flush=True)
                    part_s(rows, d, pol, a.reps)
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            rows.append({"error": traceback.format_exc()[-2000:]})
        write(f"harness_{a.part}_{ds}", rows, a, t0)


def write(name, rows, a, t0):
    out = {"expected_file_sha256": EXPECTED_SHA, "args": vars(a), "local_interval_s": LOCAL,
           "registry_interval_s": REG, "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0)),
           "duration_s": round(time.time() - t0, 1), "rows": rows,
           "summary": {"rows": sum(1 for r in rows if "id" in r),
                       "match": sum(1 for r in rows if r.get("match") is True),
                       "differ": sum(1 for r in rows if r.get("match") is False),
                       "unspecified": sum(1 for r in rows if "id" in r and r.get("match") is None),
                       "errors": sum(1 for r in rows if "error" in r)}}
    p = V2 / f"{name}.json"
    p.write_text(json.dumps(out, indent=1, default=str))
    print(f"-> {p.name}: {out['summary']}", flush=True)


if __name__ == "__main__":
    main()
