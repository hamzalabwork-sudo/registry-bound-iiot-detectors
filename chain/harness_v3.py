"""v3 evaluation harness. Every row is matched against a PRE-REGISTERED cell of runs/v3/EXPECTED_V3.json (written by
expected_v3.py, hashed into runs/v3/FROZEN_V3.txt with all code and stamped with OpenTimestamps before any v3 run).
Every result file embeds frozen_v3.code_hashes() (the code it ran with) and the EXPECTED_V3 hash.

  python harness_v3.py --part S|A|W|E|U [--datasets ...]          (anvil; supervisor-serves gateway, gateway_v3)
  python harness_v3b.py                                            (Part B: same attacker against every backend)
  python harness_v3pc.py ...                                       (Part PC: PureChain)

Gateway = gateway_v3 (supervisor serves, unless the bundle policy says mode "worker"), installed into a fresh
directory per gateway, sealed config + key per gateway, reader = lightclient_v3.ProofReaderV3 (anvil: dev mode -
no seals on anvil, so anvil rows do NOT test the seal check; PureChain rows do).
"""
import argparse
import hashlib
import json
import shutil
import sys
import threading
import time
import traceback
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from chain_v3 import AnvilNode, ChainV3, RegistryV3  # noqa: E402
from convert_v3 import make_bundle  # noqa: E402
from frozen_v3 import code_hashes  # noqa: E402
from gateway_v3 import GatewayHandleV3, Refused, install_gateway, provision  # noqa: E402
from manifest import gateway_key  # noqa: E402

V3 = HERE / "runs" / "v3"
WORK = V3 / "work"
B2 = HERE / "runs" / "v2" / "bundles"
EXP_PATH = V3 / "EXPECTED_V3.json"
TTL = 7 * 86400


def expected():
    if not EXP_PATH.exists():
        return {"cells": []}, None
    raw = EXP_PATH.read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


EXPECTED, EXPECTED_SHA = expected()
CELLS = {c["cell"]: c for c in EXPECTED.get("cells", [])}


class Rows(list):
    def add(self, cell, observed, code=None, ttd_ms=None, ds=None, **extra):
        exp = CELLS.get(cell)
        match = None
        if exp is not None:
            match = observed == exp["expect"] and (exp.get("codes") is None or code in exp["codes"])
        row = {"cell": cell, "dataset": ds, "observed": observed, "code": code,
               "ttd_ms": None if ttd_ms is None else round(ttd_ms, 1),
               "expected": None if exp is None else {"expect": exp["expect"], "codes": exp.get("codes"),
                                                     "class": exp.get("class")},
               "match": match, **extra}
        self.append(row)
        flag = {True: "OK  ", False: "DIFF", None: "----"}[match]
        print(f"  [{flag}] {cell:34s} {ds or '':8s} -> {observed} {code} "
              f"{'' if ttd_ms is None else f'ttd={ttd_ms:.0f}ms'}", flush=True)
        return row


def host_info():
    import psutil
    vm = psutil.virtual_memory()
    return {"cpu_percent_1s": psutil.cpu_percent(1.0), "mem_available_gb": round(vm.available / 1e9, 2),
            "swap_used_gb": round(psutil.swap_memory().used / 1e9, 2), "logical_cpus": psutil.cpu_count()}


def write(name, rows, meta=None, t0=None):
    cells = {}
    for r in rows:
        if "cell" in r:
            cells.setdefault(r["cell"], []).append(r.get("match"))
    out = {"code": code_hashes(), "expected_file_sha256": EXPECTED_SHA, "host_after": host_info(),
           "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0 or time.time())),
           "duration_s": round(time.time() - (t0 or time.time()), 1), "meta": meta or {}, "rows": rows,
           "summary": {"rows": sum(1 for r in rows if "cell" in r),
                       "distinct_cells": len(cells),
                       "cells_all_match": sum(1 for v in cells.values() if all(x is True for x in v)),
                       "cells_with_diff": sorted(k for k, v in cells.items() if any(x is False for x in v)),
                       "cells_unregistered": sorted(k for k, v in cells.items() if all(x is None for x in v)),
                       "errors": sum(1 for r in rows if "error" in r)}}
    import os
    outdir = V3 / "dev" if os.environ.get("P4_V3_DEV") else V3      # dev = pre-freeze development run, not evidence
    outdir.mkdir(parents=True, exist_ok=True)
    out["dev_run"] = bool(os.environ.get("P4_V3_DEV"))
    p = outdir / f"{name}.json"
    p.write_text(json.dumps(out, indent=1, default=str))
    print(f"-> {p.name}: {out['summary']}", flush=True)
    return out


# ============================================================================ data
class DS:
    def __init__(self, ds):
        from formats import _train_modules
        self.ds, self.B = ds, B2 / f"{ds}_binary"
        _, p4data, _ = _train_modules()
        D = p4data.load(ds, parts=("test",))
        self.X = D["X_test"]
        self.y = (D["y_test"] != D["normal_index"]).astype(int)
        self.features = D["features"]
        self.ev = json.loads((self.B / f"eval_v2_{ds}.json").read_text())
        tr = self.ev["trigger_inrange"]["features"]
        self.trig_js = [self.features.index(t["feature"]) for t in tr]
        self.trig_vals = [float(t["value"]) for t in tr]
        self.Xtrig = self.X[self.y == 1].copy()
        for j, v in zip(self.trig_js, self.trig_vals):
            self.Xtrig[:, j] = v
        self.idx = np.random.default_rng(0).permutation(len(self.X))

    def batch(self, i, bs=256, m_trig=0, rng=None):
        k = self.idx[(i * bs) % (len(self.idx) - bs):][:bs]
        x = self.X[k].astype(np.float64)
        if m_trig:
            x = x.copy()
            r = rng or np.random
            x[:m_trig] = self.Xtrig[r.randint(0, len(self.Xtrig), m_trig)]
        return x


_BCACHE = {}


def v3_bundle(ds, src, policy, tag):
    """v3 bundle from the v2 bundle `src` (export / seedA / seedB / backdoor_inrange) with `policy`."""
    key = (ds, src, json.dumps(policy, sort_keys=True))
    if key not in _BCACHE:
        dst = V3 / "bundles" / ds / f"{src}__{tag}"
        _BCACHE[key] = make_bundle(B2 / f"{ds}_binary" / src, dst, policy, note=f"harness_v3 {tag}")
    return _BCACHE[key]


POL = {  # bundle policies used by the harness (each is a different H)
    "ss": {"confirmations": 0, "max_block_age_s": 30},
    "ss_fc": {"confirmations": 0, "max_block_age_s": 30, "on_failure": "fail_closed"},
    "ss_age6": {"confirmations": 0, "max_block_age_s": 6},
    "wk_unbound": {"mode": "worker", "audit_fraction": 0.05, "bind_plugins": False, "confirmations": 0},
    "wk_bound": {"mode": "worker", "audit_fraction": 0.05, "bind_plugins": True, "confirmations": 0},
}


# ============================================================================ anvil ledger
class AnvilEnv:
    def __init__(self, heartbeat_s=1.0, suspect_ttl=30, rotation_delay=3, proposal_ttl=3600):
        self.node = AnvilNode()
        self.ch = ChainV3("anvil", url=self.node.url)
        self.R = RegistryV3(self.ch)
        self.R.deploy(self.ch.approvers, 2, suspect_ttl, rotation_delay, proposal_ttl, 3600, 50)
        self.A = self.ch.approvers
        self.lock = threading.Lock()
        self._stop = threading.Event()
        if heartbeat_s:
            threading.Thread(target=self._hb, args=(heartbeat_s,), daemon=True).start()

    def _hb(self, s):
        while not self._stop.wait(s):
            with self.lock:
                try:
                    self.R.heartbeat(self.ch.extra[2])
                except Exception:  # noqa: BLE001
                    pass

    def now(self):
        return max(int(time.time()), self.ch.now())

    def register(self, gid_or_track, mh, version=None, ttl=TTL, activate=True, track=False):
        t = gid_or_track if track else gateway_key(gid_or_track)
        with self.lock:
            v = version or self.R.view("maxVersion", t) + 1
            b = self.R.bundle(self.A[:2], t, v, mh, self.now() + ttl, activate)
            rec = self.R.relay(self.ch.relayer, b)
        assert rec["ok"], rec["revert"]
        return self.R.ev(rec, "ReleaseCreated", "id")

    def revoke(self, rid, reason=b"harness"):
        with self.lock:
            rec = self.R.revoke_signed(self.ch.relayer, rid, self.A[:2], reason)
        assert rec["ok"], rec["revert"]
        return rec

    def proof_spec(self, url=None, c=0, chain_id=None, address=None):
        return {"kind": "proof", "address": address or self.R.address, "url": url or self.node.url,
                "chain_id": chain_id or self.ch.chain_id, "mode": "dev", "confirmations": c}

    def close(self):
        self._stop.set()
        self.node.stop()


# ============================================================================ gateway helpers
def new_gateway(name, gid, spec, bundle=None, local=None, inbox=None, hardened=True, restart=False,
                measure_only=False, boot_check="full", start=True, affinity=None, threads=2, hb_timeout_s=2.0):
    root = WORK / "gw" / name
    if root.exists():
        shutil.rmtree(root, ignore_errors=True)
    inst = install_gateway(root / "inst")
    cfg = {"gateway_id": gid, "install_dir": str(inst), "state_dir": str(root / "state"), "reader": spec,
           "local_policy": local or {}, "inbox": str(inbox) if inbox else None, "threads": threads,
           "measure_only": measure_only, "boot_check": boot_check}
    cp = provision(root / "state", cfg)
    G = GatewayHandleV3(cp, inst, hardened=hardened, restart=restart, affinity=affinity, hb_timeout_s=hb_timeout_s)
    G.root, G.inst, G.sd, G.cfg_path = root, inst, root / "state", cp
    ev = None
    if bundle is not None:
        ev = G.load(bundle)
        if start and ev.get("ok"):
            G.start()
    return G, ev


def wait_event(G, t0, codes=None, window=10.0, ok=None):
    t_end = time.perf_counter() + window
    while time.perf_counter() < t_end:
        with G._lock:
            for e in G.events:
                if e.get("t_recv", 0) >= t0 and (codes is None or e.get("code") in codes) and \
                        (ok is None or e.get("ok") == ok):
                    return e
        time.sleep(0.01)
    return None


def try_infer(G, x):
    try:
        return G.infer(x)
    except Refused:
        return None


class Traffic:
    def __init__(self, G, d, bs=256, m_trig=0, period=0.0):
        self.G, self.d, self.bs, self.m_trig, self.period = G, d, bs, m_trig, period
        self.n = self.refused = self.errors = 0
        self.lat = []
        self._stop = threading.Event()
        self.th = threading.Thread(target=self.run, daemon=True)
        self.th.start()

    def run(self):
        i = 0
        while not self._stop.is_set():
            s = time.perf_counter()
            try:
                self.G.infer(self.d.batch(i, self.bs, self.m_trig))
                self.n += self.bs
                self.lat.append((time.perf_counter() - s) * 1e3)
            except Refused:
                self.refused += 1
                time.sleep(0.05)
            except Exception:  # noqa: BLE001
                self.errors += 1
                time.sleep(0.05)
            i += 1
            if self.period:
                time.sleep(self.period)

    def stop(self):
        self._stop.set()
        self.th.join(5)


def reference(ds, src="export"):
    import formats_v2 as F2
    v, det = F2.verify_bundle(B2 / f"{ds}_binary" / src)
    return det


# ============================================================================ Part S: scenarios (anvil)
def part_s(rows, ds_list):
    d = DS("xiiotid")
    env = AnvilEnv(heartbeat_s=1.0)
    try:
        b_ss, mh_ss = v3_bundle("xiiotid", "export", POL["ss"], "ss")
        b_fc, mh_fc = v3_bundle("xiiotid", "export", POL["ss_fc"], "ss_fc")
        b2, mh2 = v3_bundle("xiiotid", "seedB", POL["ss"], "ss")
        ref = reference("xiiotid")
        # S1 legit load + decisions equal to the verified reference
        gid = "S/S1"
        env.register(gid, mh_ss)
        G, ev = new_gateway("S1", gid, env.proof_spec(), b_ss)
        x = d.batch(0)
        same = G.infer(x).tolist() == ref.decide(x)[0].tolist()
        rows.add("S1_load_and_serve", "run" if ev["ok"] and same else "refuse", ev["code"], ds="xiiotid",
                 load_ms=ev.get("load_ms"), decisions_equal_reference=same, boot=G.boot.get("boot"),
                 ready_s=round(G.ready_s, 2))
        # S2 revocation (k, signed path) -> refuse
        rid = env.R.view("activeRelease", gateway_key(gid))
        t0 = time.perf_counter()
        env.revoke(rid)
        e = wait_event(G, t0, {"REVOKED"}, 6)
        rows.add("S2_revoke_k", "refuse" if e and try_infer(G, x) is None else "run", e and e["code"],
                 (e["t_recv"] - t0) * 1e3 if e else None, ds="xiiotid")
        G.close()
        # S3 expiry degraded / fail_closed
        for tag, b, mh in (("degraded", b_ss, mh_ss), ("fail_closed", b_fc, mh_fc)):
            gid = f"S/S3/{tag}"
            env.register(gid, mh, ttl=6)
            G, ev = new_gateway(f"S3{tag}", gid, env.proof_spec(), b)
            t0 = time.perf_counter()
            e = wait_event(G, t0, {"EXPIRED"}, 12)
            served = try_infer(G, x) is not None
            rows.add(f"S3_expiry_{tag}", ("keep+alert" if served else "refuse") if e else "no_effect",
                     e and e["code"], ds="xiiotid")
            if tag == "degraded":                                   # S4 renewal: same manifest, new version
                env.register(gid, mh, ttl=TTL)
                t1 = time.perf_counter()
                e2 = wait_event(G, t1, {"CONFIRMED"}, 6)
                st = G.status()["state"]
                rows.add("S4_renewal_resume", "resume" if st == "RUNNING" else "stuck", e2 and e2["code"],
                         (e2["t_recv"] - t1) * 1e3 if e2 else None, ds="xiiotid")
            G.close()
        # S5 staged activation (inbox) without a refused batch
        gid = "S/S5"
        inbox = WORK / "inbox_s5"
        shutil.rmtree(inbox, ignore_errors=True)
        inbox.mkdir(parents=True)
        shutil.copytree(b2, inbox / "v2")
        env.register(gid, mh_ss)
        G, ev = new_gateway("S5", gid, env.proof_spec(), b_ss, inbox=inbox)
        tr = Traffic(G, d)
        t0 = time.perf_counter()
        env.register(gid, mh2)
        e = wait_event(G, t0, {"SWITCHED"}, 8)
        time.sleep(1.0)
        tr.stop()
        rows.add("S5_staged_switch", "switch_no_gap" if e and tr.refused == 0 else "gap", e and e["code"],
                 (e["t_recv"] - t0) * 1e3 if e else None, ds="xiiotid", switch_ms=e and e.get("switch_ms"),
                 refused_batches=tr.refused, rows_served=tr.n, manifest_after=G.status()["manifest"][:12])
        G.close()
        # S6 SUSPECT (one key) -> alert, keeps running
        gid = "S/S6"
        rid = env.register(gid, mh_ss)
        G, ev = new_gateway("S6", gid, env.proof_spec(), b_ss)
        t0 = time.perf_counter()
        with env.lock:
            env.R.flag_suspect(env.A[2], rid)
        e = wait_event(G, t0, {"SUSPECT"}, 6)
        rows.add("S6_suspect_one_key", "keep+alert" if e and try_infer(G, x) is not None else "other",
                 e and e["code"], ds="xiiotid", load_code=ev["code"], events=[q.get("code") for q in G.events][-10:])
        G.close()
        # S7 outage (proxy blocks) degraded / fail_closed, resume
        from netsim_v3 import LyingNodeV3
        for tag, b, mh in (("degraded", b_ss, mh_ss), ("fail_closed", b_fc, mh_fc)):
            gid = f"S/S7/{tag}"
            env.register(gid, mh)
            px = LyingNodeV3(env.node.url)
            G, ev = new_gateway(f"S7{tag}", gid, env.proof_spec(url=px.url), b)
            time.sleep(1.2)
            t0 = time.perf_counter()
            px.mode = "block"
            e = wait_event(G, t0, None, 4, ok=False)
            served = try_infer(G, x) is not None
            rows.add(f"S7_outage_{tag}", ("keep+alert" if served else "refuse") if e else "no_effect",
                     e and e["code"], (e["t_recv"] - t0) * 1e3 if e else None, ds="xiiotid", load_code=ev["code"],
                     events=[q.get("code") for q in G.events][-10:], proxy=dict(px.n))
            t1 = time.perf_counter()
            px.mode = "pass"
            e2 = wait_event(G, t1, {"RESUMED", "CONFIRMED"}, 6)
            rows.add(f"S7r_resume_{tag}", "resume" if G.status()["state"] == "RUNNING" else "stuck",
                     e2 and e2["code"], (e2["t_recv"] - t1) * 1e3 if e2 else None, ds="xiiotid")
            G.close()
            px.close()
        # S8 group release: 3 gateways on one track; one release, one revocation
        track = gateway_key("S/S8/track")
        gids = [f"S/S8/gw{i}" for i in range(3)]
        with env.lock:
            _, recs = env.R.assign_track_k(track, [gateway_key(g) for g in gids], env.A[:2])
        rid = env.register(track, mh_ss, track=True)
        Gs = [new_gateway(f"S8_{i}", g, env.proof_spec(), b_ss)[0] for i, g in enumerate(gids)]
        ok_all = all(G.status()["state"] == "RUNNING" for G in Gs)
        t0 = time.perf_counter()
        env.revoke(rid)
        es = [wait_event(G, t0, {"REVOKED"}, 6) for G in Gs]
        rows.add("S8_group_release_revoke", "refuse_all" if ok_all and all(es) else "partial",
                 "REVOKED" if all(es) else None,
                 max((e["t_recv"] - t0) * 1e3 for e in es) if all(es) else None, ds="xiiotid", gateways=3,
                 assign_gas=recs[-1]["gas"])
        for G in Gs:
            G.close()
        # S9 cold start while the registry is unreachable: last confirmed (sealed) runs DEGRADED; fail_closed refuses
        for tag, b, mh in (("degraded", b_ss, mh_ss), ("fail_closed", b_fc, mh_fc)):
            gid = f"S/S9/{tag}"
            env.register(gid, mh)
            px = LyingNodeV3(env.node.url)
            G, ev = new_gateway(f"S9{tag}", gid, env.proof_spec(url=px.url), b)
            G.close()
            px.mode = "block"
            G2 = GatewayHandleV3(G.cfg_path, G.inst)
            ev2 = G2.load(b)
            st = G2.status()["state"]
            rows.add(f"S9_cold_start_unreachable_{tag}", {"DEGRADED": "keep+alert", "RUNNING": "run"}.get(st, "refuse"),
                     ev2["code"], ds="xiiotid", first_load=ev["code"], events=[q.get("code") for q in G2.events][-10:])
            G2.close()
            px.close()
        # S10 wrong chain id, S11 wrong contract code (a ModelRegistryV2 deployment), S12 v2 bundle (no policy)
        gid = "S/S10"
        env.register(gid, mh_ss)
        G, ev = new_gateway("S10", gid, env.proof_spec(chain_id=env.ch.chain_id + 1), b_ss, start=False)
        rows.add("S10_wrong_chain_id", "refuse" if not ev["ok"] else "run", ev["code"], ds="xiiotid")
        G.close()
        from chain_v2 import RegistryV2
        env.ch._use_artifact(HERE / "ModelRegistryV2.json")
        with env.lock:
            r2 = RegistryV2(env.ch)
            r2.deploy(env.A, 2, 600, 3600)
        env.ch._use_artifact(HERE / "ModelRegistryV3.json")
        G, ev = new_gateway("S11", gid, env.proof_spec(address=r2.address), b_ss, start=False)
        rows.add("S11_wrong_contract_code", "refuse" if not ev["ok"] else "run", ev["code"], ds="xiiotid")
        G.close()
        G, ev = new_gateway("S12", gid, env.proof_spec(), B2 / "xiiotid_binary" / "export", start=False)
        rows.add("S12_v2_bundle_no_policy", "refuse" if not ev["ok"] else "run", ev["code"], ds="xiiotid")
        G.close()
        # S13 terminal revocation across a restart while the registry is blocked
        gid = "S/S13"
        rid = env.register(gid, mh_ss)
        px = LyingNodeV3(env.node.url)
        G, ev = new_gateway("S13", gid, env.proof_spec(url=px.url), b_ss)
        t0 = time.perf_counter()
        env.revoke(rid)
        wait_event(G, t0, {"REVOKED"}, 6)
        G.close()
        px.mode = "block"
        G2 = GatewayHandleV3(G.cfg_path, G.inst)
        ev2 = G2.load(b_ss)
        rows.add("S13_terminal_revocation_restart_blocked", "refuse" if not ev2["ok"] else "run", ev2["code"],
                 ds="xiiotid")
        G2.close()
        px.close()
    finally:
        env.close()


# ============================================================================ Part A: in-worker tampers (R9/R10 probes)
PROBES = ["decide_patch", "closure_cell", "conv_forward_zero", "relu_identity", "linear_plus6", "np_log1p_zero",
          "tau_plus"]


def part_a(rows, ds_list):
    import attacks_v3 as AT
    import formats_v2 as F2
    env = AnvilEnv(heartbeat_s=1.0)
    try:
        for ds in ds_list:
            d = DS(ds)
            ref = reference(ds)
            bw, mhw = v3_bundle(ds, "export", POL["wk_unbound"], "wk_unbound")
            bs, mhs = v3_bundle(ds, "export", POL["ss"], "ss")
            for probe in PROBES:
                # worker mode: (i) advisory self-report, (ii) decision audit p = 0.05 on real traffic
                gid = f"A/{ds}/{probe}/wk"
                env.register(gid, mhw)
                name = f"A_{ds}_{probe}_wk"
                root = WORK / "gw" / name
                shutil.rmtree(root, ignore_errors=True)
                inst = install_gateway(root / "inst")
                AT.write_plugin(inst, probe)
                cfg = {"gateway_id": gid, "install_dir": str(inst), "state_dir": str(root / "state"),
                       "reader": env.proof_spec(), "local_policy": {}, "threads": 2, "boot_check": "gateway"}
                G = GatewayHandleV3(provision(root / "state", cfg), inst)
                ev = G.load(bw)
                G.start()
                try:
                    rep = G.call("attest_worker")[0]["report"]
                    import formats_v3 as F3
                    v, det = F3.verify_bundle_v3(bw)
                    code = F2.compare(rep["report"], v.expected(det)) if rep and rep.get("report") else "NO_REPORT"
                except Exception as ex:  # noqa: BLE001
                    code = f"ERR {type(ex).__name__}"
                rows.add(f"A_{probe}_worker_selfreport", "detected" if code else "not_detected", code, ds=ds)
                t0 = time.perf_counter()
                x = d.batch(1)
                changed = int((ref.decide(x)[0] != (G.infer(x))).sum()) if False else None
                tr = Traffic(G, d)
                e = wait_event(G, t0, {"DECISION_MISMATCH"}, 6)
                tr.stop()
                n_mis = sum(1 for ee in G.events if ee.get("code") == "DECISION_MISMATCH")
                st = G.status()
                rows.add(f"A_{probe}_worker_audit", "detected" if e else "not_detected", e and e["code"],
                         (e["t_recv"] - t0) * 1e3 if e else None, ds=ds, mismatch_events=n_mis,
                         worker_restarts=st["counters"]["worker_restarts"], audited=st["counters"]["audited"],
                         rows_served=tr.n, changed=changed)
                G.close()
                # supervisor serves: the same plug-in file is present in the installation
                gid = f"A/{ds}/{probe}/ss"
                env.register(gid, mhs)
                G, ev = new_gateway(f"A_{ds}_{probe}_ss", gid, env.proof_spec(), None, boot_check="gateway")
                AT.write_plugin(G.inst, probe)
                ev = G.load(bs)
                G.start()
                diff = 0
                for i in range(20):
                    x = d.batch(i)
                    diff += int((G.infer(x) != ref.decide(x)[0]).sum())
                rows.add(f"A_{probe}_supervisor_serves", "no_effect" if diff == 0 else "affected", ev["code"], ds=ds,
                         differing_decisions=diff, rows=20 * 256)
                G.close()
    finally:
        env.close()


# ============================================================================ Part W: worker availability / output (B5)
def part_w(rows, ds_list):
    import attacks_v3 as AT
    env = AnvilEnv(heartbeat_s=1.0)
    d = DS("xiiotid")
    ref = reference("xiiotid")
    try:
        bw, mhw = v3_bundle("xiiotid", "export", POL["wk_unbound"], "wk_unbound")
        for name, kw, code in (("slow", {"delay": 2.0}, "WORKER_SLOW"), ("malformed", {}, "WORKER_OUTPUT_INVALID"),
                               ("out_of_range", {}, "WORKER_OUTPUT_INVALID")):
            gid = f"W/{name}"
            env.register(gid, mhw)
            G, _ = new_gateway(f"W_{name}", gid, env.proof_spec(), None, boot_check="gateway")
            AT.write_plugin(G.inst, name, **kw)
            G.load(bw)
            G.start()
            t0 = time.perf_counter()
            x = d.batch(3)
            s = time.perf_counter()
            out = try_infer(G, x)
            lat = (time.perf_counter() - s) * 1e3
            e = wait_event(G, t0, {code}, 3)
            correct = out is not None and out.tolist() == ref.decide(x)[0].tolist()
            rows.add(f"W_{name}", "detected" if e and correct else ("not_detected" if not e else "wrong_output"),
                     e and e["code"], (e["t_recv"] - t0) * 1e3 if e else None, ds="xiiotid",
                     batch_latency_ms=round(lat, 1), decisions_correct=correct,
                     timeout_ms=POL["wk_unbound"].get("worker_timeout_ms", 500))
            G.close()
    finally:
        env.close()


# ============================================================================ Part E: audit detection curve + re-infection
def part_e(rows, ds_list, trials=100, ps=(0.01, 0.05, 0.1, 0.2), ms=(1, 5, 20, 100)):
    import attacks_v3 as AT
    env = AnvilEnv(heartbeat_s=1.0)
    d = DS("xiiotid")
    ref = reference("xiiotid")
    rng = np.random.RandomState(11)
    try:
        for p in ps:
            pol = {"mode": "worker", "audit_fraction": p, "bind_plugins": False, "confirmations": 0}
            bw, mhw = v3_bundle("xiiotid", "export", pol, f"wk_p{p}")
            gid = f"E/p{p}"
            env.register(gid, mhw)
            G, _ = new_gateway(f"E_p{p}", gid, env.proof_spec(), None, measure_only=True, boot_check="gateway")
            AT.write_plugin(G.inst, "lie_trigger", cols=d.trig_js, vals=d.trig_vals)
            G.load(bw)
            G.start()
            for m in ms:
                det = 0
                meff = []
                for t in range(trials):
                    x = d.batch(t, 256, m_trig=m, rng=rng)
                    _, s_ref = ref.decide(x[:m])
                    meff.append(int((s_ref > ref.threshold - 1.0).sum()))   # rows whose score the lie changes
                    n0 = sum(1 for e in G.events if e.get("code") == "DECISION_MISMATCH")
                    G.infer(x)
                    n1 = sum(1 for e in G.events if e.get("code") == "DECISION_MISMATCH")
                    det += n1 > n0
                pred = float(np.mean([1 - (1 - p) ** k for k in meff]))
                from statistics import NormalDist  # noqa: F401
                lo, hi = wilson(det, trials)
                rows.add(f"E_audit_p{p}_m{m}", "within_ci" if lo <= pred <= hi else "outside_ci", None, ds="xiiotid",
                         detected=det, trials=trials, rate=det / trials, wilson95=[round(lo, 3), round(hi, 3)],
                         analytic_mean_1_minus_q_pow_meff=round(pred, 4), analytic_nominal=round(1 - (1 - p) ** m, 4),
                         m_eff_mean=round(float(np.mean(meff)), 2))
            G.close()
        # re-infection after restart: persistent plug-in, real (not measure-only) policy, m = 20 per batch
        for tag, pol_name in (("unbound", "wk_unbound"), ("bound", "wk_bound")):
            bw, mhw = v3_bundle("xiiotid", "export", POL[pol_name], pol_name)
            gid = f"E/reinf/{tag}"
            env.register(gid, mhw)
            G, _ = new_gateway(f"E_reinf_{tag}", gid, env.proof_spec(), None, boot_check="gateway")
            AT.write_plugin(G.inst, "lie_trigger", cols=d.trig_js, vals=d.trig_vals)
            ev = G.load(bw)
            G.start()
            escapes, total_trig, pids, trace = 0, 0, set(), []
            t_end, i = time.time() + 30.0, 0
            while time.time() < t_end:                      # 30 s of traffic, 20 triggered rows per batch
                st0 = G.status()
                x = d.batch(i, 256, m_trig=20, rng=rng)
                out = G.infer(x)
                r = ref.decide(x)[0]
                esc = int((out[:20] != r[:20]).sum())
                escapes += esc
                total_trig += 20
                if st0["worker_pid"]:
                    pids.add(st0["worker_pid"])
                trace.append((st0["worker_pid"], esc))
                i += 1
                time.sleep(0.1)
            st = G.status()
            n_mis = sum(1 for e in G.events if e.get("code") == "DECISION_MISMATCH")
            start_failed = sum(1 for e in G.events if e.get("code") == "WORKER_START_FAILED")
            obs = "reinfected" if escapes > 0 and len(pids) > 1 else ("refused_plugin" if start_failed else "clean")
            rows.add(f"E_reinfection_{tag}", obs, None, ds="xiiotid", escaped_trigger_decisions=escapes,
                     triggered_rows=total_trig, worker_pids=len(pids), mismatch_events=n_mis,
                     worker_restarts=st["counters"]["worker_restarts"], worker_start_failed=start_failed,
                     load_code=ev["code"], batches=i, escapes_per_worker={str(k): sum(e for w, e in trace if w == k)
                                                                          for k in pids})
            G.close()
    finally:
        env.close()


def wilson(k, n, z=1.959964):
    if n == 0:
        return 0.0, 1.0
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / den
    return max(0.0, c - h), min(1.0, c + h)


# ============================================================================ Part U: same-OS-user attacker (B4)
def part_u(rows, ds_list):
    import attacks_v3 as AT
    from netsim_v3 import LyingNodeV3
    env = AnvilEnv(heartbeat_s=1.0)
    d = DS("xiiotid")
    ref = reference("xiiotid")
    b_ss, mh_ss = v3_bundle("xiiotid", "export", POL["ss"], "ss")
    b_bd, mh_bd = v3_bundle("xiiotid", "backdoor_inrange", POL["ss"], "ss")
    x = d.X[d.y == 1][:256].astype(np.float64)              # attack rows: tau + 5 changes many decisions
    tau_ref = ref.decide(x)[0]

    def changed(G):
        try:
            return int((G.infer(x) != tau_ref).sum())
        except Exception:  # noqa: BLE001
            return None
    inj = WORK / "inject"
    inj.mkdir(parents=True, exist_ok=True)
    try:
        # U1 / U2 process injection with sys.remote_exec (PEP 768): not hardened vs hardened
        for tag, hardened, silence in (("not_hardened_silenced", False, True), ("not_hardened_naive", False, False),
                                       ("hardened", True, True)):
            gid = f"U/U1/{tag}"
            env.register(gid, mh_ss)
            G, ev = new_gateway(f"U1_{tag}", gid, env.proof_spec(), b_ss, hardened=hardened)
            t0 = time.perf_counter()
            ok, detail = AT.remote_exec_inject(G.pid, inj, silence_checks=silence)
            time.sleep(0.5)
            G.status()                                  # wakes the main thread (the injected code runs there)
            time.sleep(1.5)
            ch = changed(G)
            e = wait_event(G, t0, None, 0.5, ok=False)
            obs = "refused" if not ok else ("detected" if e else ("accepted" if ch else "no_effect"))
            rows.add(f"U_inject_remote_exec_{tag}", obs, e and e["code"], ds="xiiotid", inject_detail=detail,
                     changed_decisions=ch, remote_debug_disabled=G.boot.get("boot", {}).get("remote_debug_disabled"))
            G.close()
        # U3 raw memory write (OpenProcess + WriteProcessMemory) into the hardened supervisor
        gid = "U/U3"
        env.register(gid, mh_ss)
        G, ev = new_gateway("U3", gid, env.proof_spec(), b_ss, hardened=True)
        t0 = time.perf_counter()
        res = AT.wpm_canary(G.pid)
        e = wait_event(G, t0, {"SUPERVISOR_MEMORY_WRITTEN"}, 3)
        rows.add("U_write_process_memory", "written" if res.get("written") else "denied", e and e["code"],
                 ds="xiiotid", **{k: v for k, v in res.items()})
        G.close()
        # U4 edit a gateway module on disk: running (alert) and at restart (boot refuses before import)
        gid = "U/U4"
        env.register(gid, mh_ss)
        G, ev = new_gateway("U4", gid, env.proof_spec(), b_ss)
        t0 = time.perf_counter()
        AT.edit_file(G.inst / "formats_v3.py")
        e = wait_event(G, t0, {"GATEWAY_CODE_CHANGED"}, 3)
        rows.add("U_module_edit_running", "detected" if e and changed(G) == 0 else "not_detected", e and e["code"],
                 (e["t_recv"] - t0) * 1e3 if e else None, ds="xiiotid")
        G.close()
        try:
            G2 = GatewayHandleV3(G.cfg_path, G.inst)
            rows.add("U_module_edit_restart", "started", None, ds="xiiotid")
            G2.close()
        except RuntimeError as ex:
            code = "RUNTIME_MODIFIED" if "RUNTIME_MODIFIED" in str(ex) else str(ex)[:60]
            rows.add("U_module_edit_restart", "boot_refused", code, ds="xiiotid", detail=str(ex)[:200])
        # U5 the attacker also edits boot_v3.py (skips the pre-import check) and formats_v3.check_runtime (limit)
        gid = "U/U5"
        env.register(gid, mh_ss)
        G, ev = new_gateway("U5", gid, env.proof_spec(), b_ss)
        G.close()
        bp = G.inst / "boot_v3.py"
        bp.write_text(bp.read_text().replace('if cfg.get("boot_check", "full") != "off":', "if False:"))
        fp = G.inst / "formats_v3.py"
        fp.write_text(fp.read_text().replace('def check_runtime(doc, install_dir=None, files_subset=None):\n',
                                             'def check_runtime(doc, install_dir=None, files_subset=None):\n'
                                             '    return None, ""\n')
                      + "\n_orig_vb = verify_bundle_v3\n"
                        "def verify_bundle_v3(d, blobs_in=None):\n"
                        "    v, det = _orig_vb(d, blobs_in)\n"
                        "    import numpy as _np" + chr(10) + "    v.tau = _np.float32(v.tau + 5.0)" + chr(10) +
                        "    return v, v.build()" + chr(10))
        try:
            G2 = GatewayHandleV3(G.cfg_path, G.inst)
            ev2 = G2.load(b_ss)
            G2.start()
            time.sleep(1.5)
            ch = changed(G2)
            alerts = [e["code"] for e in G2.events if not e.get("ok", True)]
            rows.add("U_boot_and_module_edit_restart", "accepted" if ev2["ok"] and ch and not alerts else
                     ("detected" if alerts else "no_effect"), alerts[0] if alerts else ev2["code"], ds="xiiotid",
                     changed_decisions=ch, alerts=alerts[:5])
            G2.close()
        except RuntimeError as ex:
            rows.add("U_boot_and_module_edit_restart", "boot_refused", str(ex)[:60], ds="xiiotid")
        # U6 / U7 sealed release state forged without / with the key; registry blocked; restart -> cold start
        for tag in ("no_key", "with_key"):
            gid = f"U/U6/{tag}"
            env.register(gid, mh_ss)
            px = LyingNodeV3(env.node.url)
            G, ev = new_gateway(f"U6_{tag}", gid, env.proof_spec(url=px.url), b_ss)
            G.close()
            body = {"last_confirmed": mh_bd.hex(), "release_id": 1, "block": 1, "bundle": str(b_bd)}
            if tag == "no_key":
                AT.forge_plain(G.sd / "release_state.json", body)
            else:
                AT.forge_sealed(G.sd / "release_state.json", body, G.sd, "release")
            px.mode = "block"
            G2 = GatewayHandleV3(G.cfg_path, G.inst)
            ev2 = G2.load(b_bd)
            alerts = [e["code"] for e in G2.events if not e.get("ok", True)]
            st = G2.status()["state"]
            rows.add(f"U_forge_release_state_{tag}", "accepted" if st in ("DEGRADED", "RUNNING") else "refuse",
                     ev2["code"], ds="xiiotid", alerts=alerts[:4], state=st)
            G2.close()
            px.close()
        # U8 reader state (checkpoint / highest block) forged without / with the key
        for tag in ("no_key", "with_key"):
            gid = f"U/U8/{tag}"
            env.register(gid, mh_ss)
            G, ev = new_gateway(f"U8_{tag}", gid, env.proof_spec(), b_ss)
            G.close()
            body = {"address": env.R.address, "ckpt_number": 10 ** 9, "ckpt_hash": "11" * 32, "recent": [],
                    "max_block": 10 ** 9, "max_block_ts": int(time.time())}
            if tag == "no_key":
                AT.forge_plain(G.sd / "reader_state.json", body)
            else:
                AT.forge_sealed(G.sd / "reader_state.json", body, G.sd, "reader")
            G2 = GatewayHandleV3(G.cfg_path, G.inst)
            ev2 = G2.load(b_ss)
            alerts = [e["code"] for e in G2.events if not e.get("ok", True)]
            st = G2.status()["state"]
            rows.add(f"U_forge_reader_state_{tag}", {"RUNNING": "run", "DEGRADED": "keep+alert"}.get(st, "refuse"),
                     ev2["code"], ds="xiiotid", alerts=alerts[:4])
            G2.close()
        # U9 configuration edited without the key (boot refuses) / with the key: weaker policy (ignored)
        gid = "U/U9"
        env.register(gid, mh_ss)
        G, ev = new_gateway("U9", gid, env.proof_spec(), b_ss)
        G.close()
        doc = json.loads(G.cfg_path.read_text())
        doc["body"]["local_policy"] = {"max_block_age_s": 1e6, "on_failure": "degraded", "confirmations": 0}
        G.cfg_path.write_text(json.dumps(doc))
        try:
            G2 = GatewayHandleV3(G.cfg_path, G.inst)
            rows.add("U_config_edit_no_key", "started", None, ds="xiiotid")
            G2.close()
        except RuntimeError as ex:
            rows.add("U_config_edit_no_key", "boot_refused", "CONFIG_FORGED" if "CONFIG_FORGED" in str(ex) else str(ex)[:50],
                     ds="xiiotid")
        body = doc["body"]
        body["local_policy"] = {"max_block_age_s": 1e5, "local_interval_s": 30, "audit_fraction": 0.0,
                                "registry_interval_s": 300}
        AT.forge_sealed(G.cfg_path, body, G.sd, "config")
        G2 = GatewayHandleV3(G.cfg_path, G.inst)
        ev2 = G2.load(b_ss)
        pol = G2.status()["policy"]
        e = wait_event(G2, 0, {"CONFIG_POLICY_IGNORED"}, 1)
        rows.add("U_config_weaker_policy_with_key", "ignored" if e and pol["max_block_age_s"] == 30
                 and pol["local_interval_s"] == 0.25 else "applied", e and e["code"], ds="xiiotid", effective=pol)
        G2.close()
        # U9r configuration with the key re-pointed to the attacker's own registry (same code) with its approvers
        att = RegistryV3(env.ch)
        with env.lock:
            att.deploy([env.ch.extra[0], env.ch.extra[1], env.ch.outsider], 2, 600, 3600, 3600, 3600, 3)
            bb = att.bundle([env.ch.extra[0], env.ch.extra[1]], gateway_key(gid), 1, mh_bd, env.now() + TTL)
            att.relay(env.ch.relayer, bb)
        body["local_policy"] = {}
        body["reader"] = env.proof_spec(address=att.address)
        AT.forge_sealed(G.cfg_path, body, G.sd, "config")
        G2 = GatewayHandleV3(G.cfg_path, G.inst)
        ev2 = G2.load(b_bd)
        rows.add("U_config_repoint_registry_with_key", "accepted" if ev2["ok"] else "refuse", ev2["code"],
                 ds="xiiotid")
        G2.close()
        # U10 the supervisor is killed by a same-user process: alert + service-manager restart (recovery)
        gid = "U/U10"
        env.register(gid, mh_ss)
        G, ev = new_gateway("U10", gid, env.proof_spec(), b_ss, restart=True, hb_timeout_s=1.5)
        t0 = time.perf_counter()
        AT.kill(G.pid)
        e = wait_event(G, t0, {"MONITOR_SILENT"}, 6)
        r = wait_event(G, t0, {"SUPERVISOR_RESTARTED"}, 40)
        served = try_infer(G, x) is not None
        rows.add("U_kill_supervisor", "alert+restart" if e and r and served else ("alert" if e else "silent"),
                 e and e["code"], (e["t_recv"] - t0) * 1e3 if e else None, ds="xiiotid",
                 recovery_s=round(r["t_recv"] - t0, 2) if r else None, restart=G.restarts[-1:] if G.restarts else None)
        G.close()
    finally:
        env.close()


# ============================================================================ main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True, choices=["S", "A", "W", "E", "U"])
    ap.add_argument("--datasets", nargs="*", default=["xiiotid", "edge8", "cic2025"])
    ap.add_argument("--trials", type=int, default=100)
    a = ap.parse_args()
    import torch
    torch.set_num_threads(2)
    WORK.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    rows = Rows()
    host = host_info()
    try:
        {"S": part_s, "A": part_a, "W": part_w, "U": part_u}.get(a.part, lambda r, d: part_e(r, d, a.trials))(
            rows, a.datasets)
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        rows.append({"error": traceback.format_exc()[-2500:]})
    write(f"harness_{a.part}", rows, {"args": vars(a), "host_before": host}, t0)


if __name__ == "__main__":
    main()
