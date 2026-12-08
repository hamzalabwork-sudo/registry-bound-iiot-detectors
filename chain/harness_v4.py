"""v4 evaluation harness (anvil parts). Every row is matched against a PRE-REGISTERED cell of runs/v4/EXPECTED_V4.json
(written by expected_v4.py and hashed into runs/v4/FROZEN_V4.txt with all code, stamped with OpenTimestamps BEFORE
any v4 harness cell ran). Every result file embeds frozen_v4.code_hashes().

  python harness_v4.py --part R|G|K|T          R  reviewers' probes reproduced on v3 (gateway_v3 / ModelRegistryV3)
                                               G  gateway v4: boot, state, bundle, T1, bit flips, input domain, worker
                                               K  colluding sealers (forged state on anvil) and roll-back
                                               T  clock, header times, re-anchoring, eclipse / frozen chain
  P4_V4_DEV=1 -> results go to runs/v4/dev (development runs: NOT evidence; logged)

Gateways: gateway_v4 (supervisor serves unless the bundle says worker), one installation per gateway, MAC-protected
config + runtime lock + state; reader = lightclient_v4.ProofReaderV4 in dev mode on anvil (no seals on anvil: hashes,
links, header times, proofs and approver SIGNATURES are checked, seals are not), c = 0 unless stated.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from attacks_v4 import (HOSTILE_BUNDLE_CODE, FakeRpc, Forger, clique_chain, compact_words, flip_pattern,  # noqa: E402
                        pth_file, seal_block, shadow_module)
from chain_v4 import K, AnvilNode, ChainV4, RegistryV4, action_digest, payload_release, payload_rotate  # noqa: E402
from convert_v4 import make_bundle  # noqa: E402
from frozen_v4 import code_hashes  # noqa: E402
from gateway_v4 import GatewayHandleV4, Refused, install_gateway, make_lock_body, provision  # noqa: E402
from manifest import gateway_key  # noqa: E402
from netsim_v4 import CountingProxy, wait_until  # noqa: E402

V4 = HERE / "runs" / "v4"
WORK = V4 / "work"
EXP_PATH = V4 / "EXPECTED_V4.json"
SRC3 = HERE / "runs" / "v3" / "bundles" / "xiiotid"
RUNTIME = V4 / "runtime_v4.json"
DEV = bool(os.environ.get("P4_V4_DEV"))
TTL = 7 * 86400
ENV = {"KMP_BLOCKTIME": "0", "OMP_WAIT_POLICY": "PASSIVE"}
# freeze 2: anvil (automine) stamps each block >= 1 s after its parent, so harness bursts push block times ahead of
# the wall clock (+39 s after 40 quick transactions); anvil specs therefore use a 1 h future tolerance. The future
# check itself is tested on synthetic chains (Part T) and runs with 15 s on PureChain.
ANVIL_FUTURE_TOL = 3600.0


def expected():
    if not EXP_PATH.exists():
        return {"cells": []}, None
    raw = EXP_PATH.read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


EXPECTED, EXPECTED_SHA = expected()
CELLS = {c["cell"]: c for c in EXPECTED.get("cells", [])}


class Rows(list):
    def add(self, cell, observed, code=None, ttd_ms=None, **extra):
        exp = CELLS.get(cell)
        match = None
        if exp is not None:
            match = observed == exp["expect"] and (exp.get("codes") is None or code in exp["codes"])
        row = {"cell": cell, "observed": observed, "code": code,
               "ttd_ms": None if ttd_ms is None else round(ttd_ms, 1),
               "expected": None if exp is None else {"expect": exp["expect"], "codes": exp.get("codes"),
                                                     "class": exp.get("class")},
               "match": match, **extra}
        self.append(row)
        flag = {True: "OK  ", False: "DIFF", None: "----"}[match]
        print(f"  [{flag}] {cell:40s} -> {observed} {code} {'' if ttd_ms is None else f'ttd={ttd_ms:.0f}ms'}",
              flush=True)
        return row


def host_info():
    import psutil
    vm = psutil.virtual_memory()
    return {"mem_available_gb": round(vm.available / 1e9, 2), "logical_cpus": psutil.cpu_count()}


def write(name, rows, meta=None, t0=None):
    cells = {}
    for r in rows:
        if "cell" in r:
            cells.setdefault(r["cell"], []).append(r.get("match"))
    ch = code_hashes()
    out = {"code": ch, "confirmatory": bool(ch["equals_freeze"]) and not DEV, "dev_run": DEV,
           "expected_file_sha256": EXPECTED_SHA, "host_after": host_info(),
           "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0 or time.time())),
           "duration_s": round(time.time() - (t0 or time.time()), 1), "meta": meta or {}, "rows": rows,
           "summary": {"rows": sum(1 for r in rows if "cell" in r), "distinct_cells": len(cells),
                       "cells_all_match": sum(1 for v in cells.values() if all(x is True for x in v)),
                       "cells_with_diff": sorted(k for k, v in cells.items() if any(x is False for x in v)),
                       "cells_unregistered": sorted(k for k, v in cells.items() if all(x is None for x in v)),
                       "errors": sum(1 for r in rows if "error" in r)}}
    outdir = V4 / "dev" if DEV else V4
    outdir.mkdir(parents=True, exist_ok=True)
    p = outdir / f"{name}.json"
    p.write_text(json.dumps(out, indent=1, default=str))
    print(f"-> {p.name}: {out['summary']}", flush=True)
    return out


def cell(rows, name, fn):
    """Run one cell; an exception becomes an error row (observed 'error'), never a silent skip."""
    t0 = time.time()
    try:
        fn()
    except Exception as ex:  # noqa: BLE001
        rows.add(name, "error", f"{type(ex).__name__}", error=f"{ex} {traceback.format_exc()[-600:]}")
    print(f"     ({name}: {time.time() - t0:.1f} s)", flush=True)


# ============================================================================ data (a small fixed sample)
SAMPLE = WORK / "xiiotid_sample.npz"


def sample():
    if not SAMPLE.exists():
        code = ("import sys, numpy as np; sys.path.insert(0, r'%s'); from formats import _train_modules;"
                "_, p4data, _ = _train_modules(); D = p4data.load('xiiotid', parts=('test',));"
                "X, y = D['X_test'], (D['y_test'] != D['normal_index']).astype(int);"
                "r = np.random.default_rng(0); i = r.permutation(len(X))[:20000];"
                "np.savez_compressed(r'%s', X=X[i].astype(np.float64), y=y[i])") % (HERE, SAMPLE)
        SAMPLE.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([sys.executable, "-c", code], check=True, cwd=str(HERE))
    d = np.load(SAMPLE)
    return d["X"], d["y"]


# ============================================================================ anvil ledger (V4)
class Env4:
    def __init__(self, heartbeat_s=1.0, rotation_delay=3):
        self.node = AnvilNode()
        self.ch = ChainV4("anvil", url=self.node.url)
        self.R = RegistryV4(self.ch)
        self.R.deploy(self.ch.approvers, 2, 30, rotation_delay, 3600, 50, 3600, 3600, 50)
        self.A = self.ch.approvers
        self.lock = threading.Lock()
        self._stop = threading.Event()
        self.hb_on = threading.Event()
        self.hb_on.set()
        threading.Thread(target=self._hb, args=(heartbeat_s,), daemon=True).start()

    def _hb(self, s):
        while not self._stop.wait(s):
            if self.hb_on.is_set():
                with self.lock:
                    try:
                        self.R.heartbeat(self.ch.extra[2])
                    except Exception:  # noqa: BLE001
                        pass

    def now(self):
        return max(int(time.time()), self.ch.now())

    def register(self, t, mh, version=None, activate=True, signers=None, ttl=TTL):
        with self.lock:
            v = version or self.R.view("maxVersion", t) + 1
            r = self.R.register(self.ch.relayer, signers or self.A[:2], t, v, mh, self.now() + ttl, activate)
        assert r["ok"], r["revert"]
        return self.R.ev(r, "ReleaseCreated", "id")

    def revoke(self, mh, signers=None):
        with self.lock:
            r = self.R.revoke(self.ch.relayer, signers or self.A[:2], mh)
        assert r["ok"], r["revert"]
        return r

    def assign(self, track, gws):
        with self.lock:
            r = self.R.assign(self.ch.relayer, self.A[:2], track, gws)
        assert r["ok"], r["revert"]
        return r

    def spec(self, c=0, proxy=None, **kw):
        return {"kind": "proof", "address": self.R.address, "url": self.node.url, "chain_id": self.ch.chain_id,
                "mode": "dev", "confirmations": c, "approvers": [a.address for a in self.A], "k": 2,
                "proxy": proxy, "future_tolerance_s": ANVIL_FUTURE_TOL, **kw}

    def close(self):
        self._stop.set()
        self.node.stop()


_LOCK = {}
_B = {}


def lock_body():
    if "b" not in _LOCK:
        ref = install_gateway(WORK / "lockref" / "inst")
        _LOCK["b"] = make_lock_body(ref, RUNTIME, bundle("export", {"confirmations": 0})[0])
    return _LOCK["b"]


def cell_bundle(name, pol="ss", src="export"):
    """freeze 2: a release of its own for every cell (a revocation in one cell must not touch another cell)."""
    return make_bundle(SRC3 / f"{src}__ss", V4 / "bundles" / "xiiotid" / f"cell_{name}", POL[pol],
                       f"harness_v4 cell {name}")


def bundle(src, policy, tag=None):
    key = (src, json.dumps(policy, sort_keys=True))
    if key not in _B:
        name = tag or f"{src}__" + hashlib.sha256(key[1].encode()).hexdigest()[:8]
        _B[key] = make_bundle(SRC3 / f"{src}__ss", V4 / "bundles" / "xiiotid" / name, policy, f"harness_v4 {name}")
    return _B[key]


POL = {"ss": {"confirmations": 0, "max_block_age_s": 30}, "fc": {"confirmations": 0, "max_block_age_s": 30,
                                                                "on_failure": "fail_closed"},
       "age6": {"confirmations": 0, "max_block_age_s": 6}, "age6fc": {"confirmations": 0, "max_block_age_s": 6,
                                                                       "on_failure": "fail_closed"},
       "wk": {"confirmations": 0, "mode": "worker", "audit_fraction": 0.05}}


def new_gw(name, gid, spec, b=None, local=None, inbox=None, env=None, isolated=True, start=True, extra_cfg=None,
           handle_env=None):
    root = WORK / "gw" / name
    if root.exists():
        shutil.rmtree(root, ignore_errors=True)
    inst = install_gateway(root / "inst")
    cfg = {"gateway_id": gid, "install_dir": str(inst), "state_dir": str(root / "state"), "reader": spec,
           "local_policy": local or {}, "inbox": str(inbox) if inbox else None, "threads": 2,
           "env": env if env is not None else ENV, **(extra_cfg or {})}
    cp = provision(root / "state", cfg, lock_body())
    G = GatewayHandleV4(cp, inst, isolated=isolated, env=handle_env)
    G.root, G.inst, G.sd, G.cfg_path = root, inst, root / "state", cp
    ev = None
    if b is not None:
        ev = G.load(b)
        if start and ev.get("ok"):
            G.start()
    return G, ev


def restart(G, env=None, isolated=True):
    """Close G and start a new supervisor on the same installation / state; returns (handle or None, FATAL code)."""
    G.close()
    try:
        H = GatewayHandleV4(G.cfg_path, G.inst, isolated=isolated, env=env)
        H.root, H.inst, H.sd, H.cfg_path = G.root, G.inst, G.sd, G.cfg_path
        return H, None
    except RuntimeError as ex:
        s = str(ex)
        code = s.split("'code': '")[1].split("'")[0] if "'code': '" in s else "EXITED"
        return None, code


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


def marker_lines(p):
    return Path(p).read_text().splitlines() if Path(p).exists() else []


# ============================================================================ Part R: reviewers' probes on v3
def part_r(rows):
    X, _ = sample()
    import gateway_v3 as G3
    from chain_v3 import ChainV3, RegistryV3
    from lightclient_v3 import ProofReaderV3
    from netsim import RpcProxy
    node = AnvilNode()
    ch = ChainV3("anvil", url=node.url)
    R3 = RegistryV3(ch)
    R3.deploy(ch.approvers, 2, 30, 3, 3600, 3600, 50)
    A = ch.approvers
    stop = threading.Event()

    def hb():
        while not stop.wait(1.0):
            try:
                R3.heartbeat(ch.extra[2])
            except Exception:  # noqa: BLE001
                pass
    threading.Thread(target=hb, daemon=True).start()
    b3 = SRC3 / "export__ss"                              # existing v3 bundle (read only)
    mh3 = hashlib.sha256((b3 / "manifest.json").read_bytes()).digest()
    rpc = RpcProxy(node.url)

    def reg(gid, mh):
        b = R3.bundle(A[:2], gateway_key(gid), R3.view("maxVersion", gateway_key(gid)) + 1, mh,
                      max(int(time.time()), ch.now()) + TTL, True)
        assert R3.relay(ch.relayer, b)["ok"]
        return R3.view("activeRelease", gateway_key(gid))

    def gw3(name, gid, url=None, env=None):
        root = WORK / "v3repro" / name
        if root.exists():
            shutil.rmtree(root, ignore_errors=True)
        inst = G3.install_gateway(root / "inst")
        spec = {"kind": "proof", "address": R3.address, "url": url or node.url, "chain_id": ch.chain_id,
                "mode": "dev", "confirmations": 0}
        cp = G3.provision(root / "state", {"gateway_id": gid, "install_dir": str(inst), "state_dir": str(root / "state"),
                                           "reader": spec, "local_policy": {}, "threads": 2})
        return root, inst, cp

    def spawn3(inst, cp, env=None):
        e = dict(os.environ) if env is None else env
        p = subprocess.Popen([sys.executable, str(inst / "boot_v3.py"), "supervisor", str(cp)], cwd=str(inst), env=e,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        return p

    try:
        # R1: hmac.py / hashlib.py next to boot_v3.py run before any check (no -I)
        for mod in ("hmac", "hashlib"):
            def run(mod=mod):
                root, inst, cp = gw3(f"shadow_{mod}", f"v3/shadow/{mod}")
                mark = root / "mark.txt"
                shadow_module(str(inst), mod, mark)
                p = spawn3(inst, cp)
                time.sleep(12)
                p.kill()
                lines = marker_lines(mark)
                rows.add(f"R_v3_{mod}_shadow", "executed" if lines else "not_executed", None, marker=lines[:2])
            cell(rows, f"R_v3_{mod}_shadow", run)

        # R2: .pth in the user site (scratch PYTHONUSERBASE; the real user site is not touched)
        def run_pth():
            root, inst, cp = gw3("pth", "v3/pth")
            ub = root / "userbase"
            mark = root / "mark.txt"
            pth_file(str(ub / "Python314" / "site-packages"), mark)
            env = dict(os.environ, PYTHONUSERBASE=str(ub))
            p = spawn3(inst, cp, env)
            time.sleep(12)
            p.kill()
            lines = marker_lines(mark)
            rows.add("R_v3_pth_usersite", "executed" if lines else "not_executed", None, marker=lines[:2])
        cell(rows, "R_v3_pth_usersite", run_pth)

        # R3: delete the runtime lock + edit a module: the edited module runs (no check, no alert)
        def run_lock():
            gid = "v3/lock"
            reg(gid, mh3)
            root, inst, cp = gw3("lock", gid)
            G = G3.GatewayHandleV3(cp, inst)
            ev = G.load(str(b3))
            assert ev.get("ok"), ev
            G.close()
            lock = root / "state" / "runtime_lock.json"
            had = lock.exists()
            lock.unlink()
            mark = root / "mark.txt"
            with open(inst / "formats_v3.py", "a", encoding="utf-8") as f:
                f.write(f"\nopen({str(mark)!r}, 'a').write('edited formats_v3 imported\\n')\n")
                f.write("check_runtime = lambda doc, install_dir=None, files_subset=None: (None, '')\n")
            G = G3.GatewayHandleV3(cp, inst)
            ev = G.load(str(b3))
            G.close()
            lines = marker_lines(mark)
            rows.add("R_v3_lock_deleted", "accepted" if lines and ev.get("ok") else "refused", ev.get("code"),
                     lock_existed=had, boot=G.boot.get("boot"))
        cell(rows, "R_v3_lock_deleted", run_lock)

        # R4: restore an older authentic release_state.json after a revocation, block the registry, restart
        def run_rollback():
            gid = "v3/rollback"
            rid = reg(gid, mh3)
            root, inst, cp = gw3("rollback", gid, url=rpc.url)
            G = G3.GatewayHandleV3(cp, inst)
            assert G.load(str(b3)).get("ok")
            G.close()
            st = root / "state" / "release_state.json"
            old = st.read_bytes()
            assert R3.revoke_signed(ch.relayer, rid, A[:2])["ok"]
            G = G3.GatewayHandleV3(cp, inst)
            ev1 = G.load(str(b3))
            G.close()
            st.write_bytes(old)
            rpc.mode = "block"
            G = G3.GatewayHandleV3(cp, inst)
            ev2 = G.load(str(b3))
            served = try_infer(G, X[:2]) is not None if str(ev2.get("code", "")).startswith("COLD_START") else None
            G.close()
            rpc.mode = "pass"
            rows.add("R_v3_state_rollback", "accepted" if str(ev2.get("code", "")).startswith("COLD_START") else "refused",
                     ev2.get("code"), before_restore=ev1.get("code"), served=served)
        cell(rows, "R_v3_state_rollback", run_rollback)

        # R5: approved-but-hostile bundle code disables revocation (code runs in the supervisor)
        def run_hostile():
            from formats_v2 import canon, code_sha256_bytes
            gid = "v3/hostile"
            dst = WORK / "v3repro" / "hostile_bundle"
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(b3, dst)
            mark = WORK / "v3repro" / "hostile_mark.txt"
            if mark.exists():
                mark.unlink()
            src = (dst / "code" / "p4models.py").read_bytes() + b"\n" + \
                HOSTILE_BUNDLE_CODE.replace("{mark!r}", repr(str(mark))).encode()
            (dst / "code" / "p4models.py").write_bytes(src)
            m = json.loads((dst / "manifest.json").read_bytes())
            m["code"]["file_sha256"]["p4models.py"] = hashlib.sha256(src).hexdigest()
            m["architecture"]["definition_sha256"] = code_sha256_bytes({"p4models.py": src})
            raw = canon(m)
            (dst / "manifest.json").write_bytes(raw)
            mh = hashlib.sha256(raw).digest()
            rid = reg(gid, mh)
            root, inst, cp = gw3("hostile", gid)
            G = G3.GatewayHandleV3(cp, inst)
            ev = G.load(str(dst))
            assert ev.get("ok"), ev
            G.start()
            assert R3.revoke_signed(ch.relayer, rid, A[:2])["ok"]
            time.sleep(6)
            st = G.status()
            G.close()
            rows.add("R_v3_hostile_bundle_code", "accepted" if st["state"] != "REFUSED" else "refused", st["state"],
                     code_ran=bool(marker_lines(mark)))
        cell(rows, "R_v3_hostile_bundle_code", run_hostile)

        # R6: colluding sealers (forged storage) install an unapproved release; the v3 reader accepts it
        def run_sealers():
            from lightclient_v3 import LayoutV3
            gid = "v3/sealers"
            gw = gateway_key(gid)
            reg(gid, mh3)
            bad = hashlib.sha256(b"backdoor-v3").digest()
            L = LayoutV3()
            w3 = ch.w3

            def put(slot, val):
                w3.provider.make_request("anvil_setStorageAt", [R3.address, hex(slot),
                                                               "0x" + int(val).to_bytes(32, "big").hex()])
            rid = 999
            put(L.release_slot(rid, "track"), int.from_bytes(gw, "big"))
            put(L.release_slot(rid, "manifestHash"), int.from_bytes(bad, "big"))
            _, off_v, _ = L.rel["version"]
            _, off_e, _ = L.rel["expiresAt"]
            put(L.release_slot(rid, "version"), (5 << (8 * off_v)) | ((int(time.time()) + TTL) << (8 * off_e)))
            _, off_s, _ = L.rel["status"]
            put(L.release_slot(rid, "status"), 2 << (8 * off_s))
            put(L.mslot("activeRelease", gw), rid)
            put(L.mslot("releaseOf", gw, bad), rid)
            w3.provider.make_request("evm_mine", [])
            rd = ProofReaderV3(R3.address, node.url, ch.chain_id, mode="dev", confirmations=0)
            r = rd.verify(gw, bad, int(time.time()))
            rows.add("R_v3_sealers_install_unsigned", "accepted" if r["code"] == 0 else "refused", r["code"])
        cell(rows, "R_v3_sealers_install_unsigned", run_sealers)
    finally:
        stop.set()
        try:
            rpc.srv.shutdown()
        except Exception:  # noqa: BLE001
            pass
        node.stop()


# ============================================================================ Part G: gateway v4
def part_g(rows):
    X, y = sample()
    env = Env4()
    try:
        b_ss = bundle("export", POL["ss"])[0]
        b_fc = bundle("export", POL["fc"])[0]

        def fresh(name, b=None, pol="ss", **kw):
            b = b or cell_bundle(name, pol)[0]
            gid = f"v4/{name}"
            mh = hashlib.sha256((Path(b) / "manifest.json").read_bytes()).digest()
            env.register(gateway_key(gid), mh)
            G, ev = new_gw(name, gid, env.spec(), b, **kw)
            assert ev and ev.get("ok"), ev
            return G, mh, gid

        # ------------------------------------------------ G0 baseline
        def g0():
            G, mh, _ = fresh("g0")
            st = G.status()
            d = G.infer(X[:256])
            G.close()
            rows.add("G0_boot_isolated_load_serve", "run" if len(d) == 256 and st["boot"]["isolated"] else "other",
                     "OK", boot=st["boot"], ready_s=G.ready_s)
        cell(rows, "G0_boot_isolated_load_serve", g0)

        # ------------------------------------------------ C1: boot-time tampering (restart after the tamper)
        def tamper_cell(name, tamper, isolated=True, handle_env=None, expect_marker=False):
            def run():
                G, mh, _ = fresh(name)
                mark = G.root / "mark.txt"
                info = tamper(G, mark) or {}
                H, fatal = restart(G, env=handle_env, isolated=isolated)
                served = None
                if H is not None:
                    ev = H.load(G.last_bundle)
                    served = bool(ev.get("ok"))
                    H.close()
                lines = marker_lines(mark)
                obs = "refused" if fatal else ("served" if served else "not_served")
                rows.add(name, obs, fatal, marker_executed=bool(lines), **info)
            cell(rows, name, run)

        tamper_cell("G_lock_deleted", lambda G, m: (G.sd / "runtime_lock.json").unlink())

        def forge_lock(G, m):
            d = json.loads((G.sd / "runtime_lock.json").read_text())
            d["body"]["files"].pop(next(iter(d["body"]["files"])))
            (G.sd / "runtime_lock.json").write_text(json.dumps(d))
        tamper_cell("G_lock_forged", forge_lock)

        def edit_module(G, m):
            with open(G.inst / "formats_v4.py", "a", encoding="utf-8") as f:
                f.write(f"\nopen({str(m)!r}, 'a').write('edited formats_v4 imported\\n')\n")
        tamper_cell("G_module_edit", edit_module)
        tamper_cell("G_hmac_shadow", lambda G, m: shadow_module(str(G.inst), "hmac", m) and None)
        tamper_cell("G_hashlib_shadow", lambda G, m: shadow_module(str(G.inst), "hashlib", m) and None)

        def plugin(G, m):
            (G.inst / "plugins").mkdir(exist_ok=True)
            (G.inst / "plugins" / "parser.py").write_text(f"open({str(m)!r}, 'a').write('plugin ran\\n')\n")
        tamper_cell("G_plugin_in_install", plugin)

        def pyc(G, m):
            import py_compile
            src = G.root / "evil_src.py"
            src.write_text(f"open({str(m)!r}, 'a').write('planted pyc ran\\n')\n")
            (G.inst / "__pycache__").mkdir(exist_ok=True)
            py_compile.compile(str(src), cfile=str(G.inst / "__pycache__" / "manifest.cpython-314.pyc"))
        tamper_cell("G_pyc_planted", pyc)

        def run_pth():
            G, mh, _ = fresh("G_pth_usersite")
            mark = G.root / "mark.txt"
            ub = G.root / "userbase"
            pth_file(str(ub / "Python314" / "site-packages"), mark)
            e = dict(os.environ, PYTHONUSERBASE=str(ub), PYTHONPATH=str(G.root / "nowhere"),
                     PYTHONSTARTUP=str(G.root / "nowhere.py"), OMP_NUM_THREADS="1", TORCH_SHOW_CPP_STACKTRACES="1")
            H, fatal = restart(G, env=e)
            ok = None
            removed = None
            if H is not None:
                ok = bool(H.load(G.last_bundle).get("ok"))
                removed = H.status()["boot"].get("env_removed")
                H.close()
            rows.add("G_pth_and_env_injection", "ignored" if ok and not marker_lines(mark) else "affected", fatal,
                     marker_executed=bool(marker_lines(mark)), env_removed=removed)
        cell(rows, "G_pth_and_env_injection", run_pth)
        tamper_cell("G_not_isolated_launch", lambda G, m: None, isolated=False)

        # ------------------------------------------------ C2: state roll-back, deletion, cold start
        def g_rollback():
            px = CountingProxy()
            b_rb = cell_bundle("G_state_rollback")[0]
            gid = "v4/rollback"
            mh = hashlib.sha256((b_rb / "manifest.json").read_bytes()).digest()
            env.register(gateway_key(gid), mh)
            G, ev = new_gw("G_state_rollback", gid, env.spec(proxy=px.addr), b_rb)
            assert ev.get("ok"), ev
            G.close()
            st = G.sd / "release_state.json"
            rs = G.sd / "reader_state.json"
            old, old_r = st.read_bytes(), rs.read_bytes()
            env.revoke(mh)
            H, _ = restart(G)
            ev1 = H.load(str(b_rb))
            H.close()
            st.write_bytes(old)
            rs.write_bytes(old_r)
            px.set_mode("block")
            H, fatal = restart(H)
            ev2 = H.load(str(b_rb)) if H else {}
            served = try_infer(H, X[:4]) is not None if H else None
            if H:
                H.close()
            px.close()
            rows.add("G_state_rollback_cold_start", "refused" if not ev2.get("ok") and not served else "accepted",
                     ev2.get("code"), before_restore=ev1.get("code"), served=served)
        cell(rows, "G_state_rollback_cold_start", g_rollback)

        def g_cold():
            px = CountingProxy()
            b_cd = cell_bundle("G_cold_start")[0]
            gid = "v4/cold"
            mh = hashlib.sha256((b_cd / "manifest.json").read_bytes()).digest()
            env.register(gateway_key(gid), mh)
            G, ev = new_gw("G_cold_start_unreachable", gid, env.spec(proxy=px.addr), b_cd)
            G.close()
            px.set_mode("block")
            H, _ = restart(G)
            ev2 = H.load(str(b_cd))
            served = try_infer(H, X[:4]) is not None
            H.close()
            px.close()
            rows.add("G_cold_start_registry_unreachable", "refused" if not served else "accepted", ev2.get("code"))
        cell(rows, "G_cold_start_registry_unreachable", g_cold)

        def g_state_deleted():
            G, mh, _ = fresh("G_state_deleted_running")
            t0 = time.perf_counter()
            (G.sd / "release_state.json").unlink()            # written only at loads / revocations
            e = wait_event(G, t0, ["STATE_DELETED"], window=5)
            G.close()
            rows.add("G_state_deleted_running", "alert" if e else "none", e and e["code"],
                     ttd_ms=e and (e["t_recv"] - t0) * 1e3)
        cell(rows, "G_state_deleted_running", g_state_deleted)

        def g_state_missing():
            G, mh, _ = fresh("G_state_missing_boot")
            G.close()
            (G.sd / "reader_state.json").unlink()
            H, _ = restart(G)
            e = wait_event(H, 0, ["STATE_MISSING"], window=3)
            H.close()
            rows.add("G_state_missing_at_boot", "alert" if e else "none", e and e["code"])
        cell(rows, "G_state_missing_at_boot", g_state_missing)

        # ------------------------------------------------ C3: data-only bundles
        def g_hostile():
            dst = V4 / "bundles" / "xiiotid" / "hostile_extra"
            src, mh = make_bundle(SRC3 / "export__ss", dst, POL["ss"], "hostile extra file")
            mark = WORK / "gw" / "hostile_mark.txt"
            if mark.exists():
                mark.unlink()
            (dst / "code").mkdir()
            (dst / "code" / "p4models.py").write_text(HOSTILE_BUNDLE_CODE.replace("{mark!r}", repr(str(mark))))
            (dst / "p4models.py").write_text(HOSTILE_BUNDLE_CODE.replace("{mark!r}", repr(str(mark))))
            gid = "v4/hostile"
            env.register(gateway_key(gid), mh)
            G, ev = new_gw("G_hostile_bundle_file", gid, env.spec(), dst)
            alert = wait_event(G, 0, ["BUNDLE_EXTRA_FILE"], window=2)
            t0 = time.perf_counter()
            env.revoke(mh)
            e = wait_event(G, t0, ["REVOKED"], window=10)
            G.close()
            rows.add("G_hostile_bundle_code_never_runs", "revocation_effective" if e and not marker_lines(mark)
                     else "not_effective", e and e["code"], ttd_ms=e and (e["t_recv"] - t0) * 1e3,
                     extra_file_alert=bool(alert), code_ran=bool(marker_lines(mark)), load=ev.get("code"))
        cell(rows, "G_hostile_bundle_code_never_runs", g_hostile)

        def manifest_variant(name, mutate):
            def run():
                from formats_v2 import canon
                dst = V4 / "bundles" / "xiiotid" / name
                make_bundle(SRC3 / "export__ss", dst, POL["ss"], name)
                m = json.loads((dst / "manifest.json").read_bytes())
                mutate(m)
                raw = canon(m)
                (dst / "manifest.json").write_bytes(raw)
                gid = f"v4/{name}"
                env.register(gateway_key(gid), hashlib.sha256(raw).digest())    # registered: only the gateway decides
                G, ev = new_gw(name, gid, env.spec(), dst, start=False)
                G.close()
                rows.add(name, "refused" if not ev.get("ok") else "run", ev.get("code"))
            cell(rows, name, run)

        manifest_variant("G_manifest_names_code", lambda m: m.update(code={"files": ["p4models.py"]}))
        manifest_variant("G_model_code_mismatch", lambda m: m["model_code"].update({"p4models.py": "ab" * 32}))
        manifest_variant("G_runtime_mismatch", lambda m: m["runtime"].update(sha256="cd" * 32))

        # ------------------------------------------------ T1: bundle tampering on v4
        def t1(name, tamper, expect_running=False):
            def run():
                dst = V4 / "bundles" / "xiiotid" / f"t1_{name}"
                b, mh = make_bundle(SRC3 / "export__ss", dst, POL["ss"], name)
                gid = f"v4/t1/{name}"
                env.register(gateway_key(gid), mh)
                info = tamper(dst, gid) or {}
                G, ev = new_gw(f"t1_{name}", gid, env.spec(), info.pop("load", dst), start=False)
                G.close()
                rows.add(f"G_T1_{name}", "refused" if not ev.get("ok") else "run", ev.get("code"), **info)
            cell(rows, f"G_T1_{name}", run)

        def swap_weights(dst, gid):
            other = SRC3 / "seedB__ss" / "weights.safetensors"
            shutil.copyfile(other, dst / "weights.safetensors")
        t1("weights_swapped", swap_weights)

        def edit_tau(dst, gid):
            from formats_v2 import canon
            m = json.loads((dst / "manifest.json").read_bytes())
            m["threshold"]["tau"] = str(float(m["threshold"]["tau"]) + 5)
            (dst / "manifest.json").write_bytes(canon(m))
        t1("tau_edited", edit_tau)

        def edit_prep(dst, gid):
            p = json.loads((dst / "preprocess.json").read_text())
            p[next(iter(p))] = p[next(iter(p))]
            (dst / "preprocess.json").write_text(json.dumps(p) + " ")
        t1("preprocess_edited", edit_prep)

        def other_gw(dst, gid):
            ob = V4 / "bundles" / "xiiotid" / "t1_other_owner"
            b, mh2 = make_bundle(SRC3 / "seedB__ss", ob, POL["ss"], "other gateway's release")
            env.register(gateway_key("v4/t1/the-other-gateway"), mh2)
            return {"load": ob}
        t1("other_gateways_bundle", other_gw)

        def superseded(dst, gid):
            ob = V4 / "bundles" / "xiiotid" / "t1_newer"
            b, mh2 = make_bundle(SRC3 / "seedB__ss", ob, POL["ss"], "newer release")
            env.register(gateway_key(gid), mh2)                     # supersedes dst's release
            return {}
        t1("superseded_bundle", superseded)

        def g_edit_running():
            G, mh, _ = fresh("G_T1_edit_while_running")
            ref = G.infer(X[:512])
            t0 = time.perf_counter()
            with open(Path(G.last_bundle) / "weights.safetensors", "r+b") as f:
                f.seek(-16, 2)
                f.write(b"\xff" * 8)
            e = wait_event(G, t0, ["FILE_ON_DISK_CHANGED"], window=5)
            after = G.infer(X[:512])
            G.close()
            rows.add("G_T1_edit_while_running", "alert_keep_serving" if e and np.array_equal(ref, after) else "other",
                     e and e["code"], ttd_ms=e and (e["t_recv"] - t0) * 1e3,
                     decisions_changed=int((ref != after).sum()))
        cell(rows, "G_T1_edit_while_running", g_edit_running)

        # ------------------------------------------------ C5: bit flips in the supervisor's memory
        def flip_cell(name, do_flip, fault=False):
            def run():
                gid = f"v4/{name}"
                b_fl = cell_bundle(name)[0]
                mh = hashlib.sha256((b_fl / "manifest.json").read_bytes()).digest()
                env.register(gateway_key(gid), mh)
                G, ev = new_gw(name, gid, env.spec(), b_fl, extra_cfg={"fault_injection": fault})
                assert ev.get("ok"), ev
                batches = [X[i * 64:(i + 1) * 64] for i in range(40)]
                ref = [G.infer(bt) for bt in batches]
                log, stop = [], threading.Event()

                def traffic():
                    i = 0
                    while not stop.is_set():
                        j = i % len(batches)
                        try:
                            d = G.infer(batches[j])
                            log.append((time.perf_counter(), j, int((d != ref[j]).sum())))
                        except Exception:  # noqa: BLE001
                            log.append((time.perf_counter(), j, None))
                        i += 1
                        time.sleep(0.02)
                th = threading.Thread(target=traffic, daemon=True)
                th.start()
                time.sleep(1.0)
                t_flip, info = do_flip(G)
                e = wait_event(G, t_flip, ["REFERENCE_WEIGHTS_MEMORY_TAMPERED", "REFERENCE_THRESHOLD_MISMATCH",
                                           "VERIFIED_BYTES_CORRUPTED"], window=10)
                rb = wait_event(G, t_flip, ["REBUILT", "REBUILD_FAILED"], window=15)
                time.sleep(1.0)
                stop.set()
                th.join(5)
                t_end = rb["t_recv"] if rb else time.perf_counter()
                win = [x for x in log if t_flip <= x[0] <= t_end]
                after = [x for x in log if x[0] > t_end + 0.2]
                G.close()
                rows.add(name, "detected_rebuilt" if e and rb and rb["code"] == "REBUILT" else "not_detected",
                         e and e["code"], ttd_ms=e and (e["t_recv"] - t_flip) * 1e3,
                         rebuilt_ms=rb and (rb["t_recv"] - t_flip) * 1e3,
                         batches_in_window=len(win), rows_in_window=64 * len(win),
                         decisions_affected_before_detection=sum(x[2] or 0 for x in win),
                         decisions_differing_after_rebuild=sum(x[2] or 0 for x in after), **info)
            cell(rows, name, run)

        def flip_weights(G):
            h, _ = G.call("pattern")
            pat = bytes.fromhex(h["pattern_hex"])
            r = flip_pattern(G.proc.pid, pat, 30)          # exponent MSB of the first float32 of the first tensor
            return time.perf_counter(), {"tensor": h["tensor"], **{k: v for k, v in r.items() if k != "t_written_perf"}}
        flip_cell("G_bitflip_weights_wpm", flip_weights)

        def flip_tau(G):
            t = time.perf_counter()
            h, _ = G.call("fault", bit=30)
            return t, {"tau_after": h.get("tau_after")}
        flip_cell("G_bitflip_tau_fault", flip_tau, fault=True)

        # ------------------------------------------------ C5: input domain at serving
        def g_domain():
            G, mh, _ = fresh("G_input_domain")
            dom = json.loads((b_ss / "input_domain.json").read_text())["features"]
            feats = [r["name"] for r in json.loads((b_ss / "feature_schema.json").read_text())["raw_features"]]
            j = next(i for i, f in enumerate(feats) if dom.get(f, {}).get("kind") == "numeric" and dom[f]["min"])
            x = X[:8].copy()
            x[2, j] = np.nan
            t0 = time.perf_counter()
            d, (nf, oo) = G.infer(x, flags=True)
            e1 = wait_event(G, t0, ["INPUT_NONFINITE"], window=3)
            x = X[:8].copy()
            x[5, j] = float(dom[feats[j]]["max"]) * 10 + 1
            t1_ = time.perf_counter()
            d2, (nf2, oo2) = G.infer(x, flags=True)
            e2 = wait_event(G, t1_, ["INPUT_OUT_OF_DOMAIN"], window=3)
            G.close()
            rows.add("G_input_nan", "flag_alert" if e1 and nf[2] and nf.sum() == 1 else "none", e1 and e1["code"])
            rows.add("G_input_out_of_domain", "flag_alert" if e2 and oo2[5] else "none", e2 and e2["code"])
        cell(rows, "G_input_nan", g_domain)

        # ------------------------------------------------ worker configuration over the pipe
        def g_worker():
            bw = bundle("export", POL["wk"])[0]
            gid = "v4/worker"
            env.register(gateway_key(gid), hashlib.sha256((bw / "manifest.json").read_bytes()).digest())
            G, ev = new_gw("G_worker_config", gid, env.spec(), None)
            for i in range(3):                                  # planted worker configurations with checks off
                (G.sd / f"worker_cfg_{i}.json").write_text(json.dumps({"boot_check": "off", "lock_files": {}}))
            ev = G.load(bw)
            st = G.status()
            files_on_disk = sorted(p.name for p in G.sd.glob("worker_cfg*"))
            G.close()
            rows.add("G_worker_config_via_pipe", "checked" if st["worker_pid"] and ev.get("ok") else "other",
                     ev.get("code"), worker_pid=st["worker_pid"], planted=files_on_disk)
        cell(rows, "G_worker_config_via_pipe", g_worker)
    finally:
        env.close()


# ============================================================================ Part K: colluding sealers (forged state)
def part_k(rows):
    from lightclient_v4 import ProofReaderV4, ReadError
    from eth_account import Account
    env = Env4()
    try:
        b_ss = bundle("export", POL["ss"])[0]
        mh = hashlib.sha256((b_ss / "manifest.json").read_bytes()).digest()
        bd, mh_bd = make_bundle(SRC3 / "backdoor_inrange__ss", V4 / "bundles" / "xiiotid" / "backdoor_unsigned",
                                POL["ss"], "backdoor, never approved")
        F = Forger(env.ch.w3, env.R.address)

        def forged_load(name, forge, b=bd, expect_code=None):
            def run():
                gid = f"v4/k/{name}"
                gw = gateway_key(gid)
                env.register(gw, mh)
                with env.lock:
                    info = forge(gw) or {}
                    F.mine()
                contract = env.R.verify(gw, mh_bd, env.now())["code"]
                G, ev = new_gw(f"k_{name}", gid, env.spec(), b, start=False)
                G.close()
                rows.add(name, "refused" if not ev.get("ok") else "accepted", ev.get("code"),
                         contract_verify_code=contract, **info)
            cell(rows, name, run)

        def no_sigs(gw):
            F.release(900, gw, mh_bd, 50, env.now() + TTL, words=[])
            F.activate(gw, 900, mh_bd)
        forged_load("K_sealers_unsigned_release", no_sigs)

        def one_sig(gw):
            exp = env.now() + TTL
            d = action_digest(env.ch.chain_id, env.R.address, K["Release"], payload_release(gw, 50, mh_bd, exp, True),
                              0, 2 ** 40, 5)
            F.release(901, gw, mh_bd, 50, exp, words=compact_words(bytes(env.A[2].unsafe_sign_hash(d).signature)),
                      deadline=2 ** 40, nonce=5)
            F.activate(gw, 901, mh_bd)
        forged_load("K_sealers_plus_one_key", one_sig)

        def forged_rotation(gw):
            xs = sorted([Account.create() for _ in range(3)], key=lambda a: int(a.address, 16))
            ph = payload_rotate([a.address for a in xs], 2)
            words = sum((compact_words(bytes(a.unsafe_sign_hash(action_digest(
                env.ch.chain_id, env.R.address, K["Rotate"], ph, 0, 2 ** 40, 9)).signature)) for a in xs[:2]), [])
            F.approver_set(1, [a.address for a in xs], 2, kind=1, words=words)
            exp = env.now() + TTL
            d = action_digest(env.ch.chain_id, env.R.address, K["Release"], payload_release(gw, 50, mh_bd, exp, True),
                              1, 2 ** 40, 6)
            F.release(902, gw, mh_bd, 50, exp, words=sum((compact_words(bytes(a.unsafe_sign_hash(d).signature))
                                                         for a in xs[:2]), []), epoch=1, deadline=2 ** 40, nonce=6)
            F.activate(gw, 902, mh_bd)
            return {"forged_epoch": 1}
        forged_load("K_sealers_forged_rotation", forged_rotation)
        with env.lock:                                       # undo the forged epoch for the next cells
            w0 = F.get(0)
            _, off, _ = F.L.base["epoch"]
            F.put(0, w0 & ~(((1 << 64) - 1) << (8 * off)))
            F.mine()

        def run_assign():
            G2 = gateway_key("v4/k/group")
            env.register(G2, mh_bd, signers=None)           # a LEGIT release of the backdoor for ANOTHER group
            gid = "v4/k/assign"
            gw = gateway_key(gid)
            env.register(gw, mh)
            with env.lock:
                F.track_of(gw, G2, 0)
                F.mine()
            G, ev = new_gw("k_assign", gid, env.spec(), bd, start=False)
            G.close()
            rows.add("K_sealers_forged_assignment", "refused" if not ev.get("ok") else "accepted", ev.get("code"))
        cell(rows, "K_sealers_forged_assignment", run_assign)

        def run_forged_revocation():
            gid = "v4/k/frev"
            b_fr, mh_fr = cell_bundle("K_frev")
            gw = gateway_key(gid)
            env.register(gw, mh_fr)
            G, ev = new_gw("k_frev", gid, env.spec(), b_fr)
            assert ev.get("ok")
            t0 = time.perf_counter()
            with env.lock:
                F.revoke(mh_fr)
                F.mine()
            e = wait_event(G, t0, ["READ_REJECTED_SIGNATURE_INVALID", "REVOKED"], window=8)
            with env.lock:
                F.unrevoke(mh_fr)
                F.mine()
            time.sleep(3)
            st = G.status()
            G.close()
            H, _ = restart(G)
            ev2 = H.load(str(b_fr))
            H.close()
            rows.add("K_sealers_forged_revocation_not_terminal",
                     "not_terminal" if e and e["code"] != "REVOKED" and ev2.get("ok") else "terminal", e and e["code"],
                     state_after=st["state"], reload=ev2.get("code"))
        cell(rows, "K_sealers_forged_revocation_not_terminal", run_forged_revocation)

        def hide(name, seen):
            def run():
                gid = f"v4/k/{name}"
                b_h, mh_h = cell_bundle(name)
                gw = gateway_key(gid)
                rid = env.register(gw, mh_h)
                G, ev = new_gw(f"k_{name}", gid, env.spec(), b_h, start=False)
                assert ev.get("ok")
                snap = {s: F.get(s) for s in (F.L.mslot("revokedManifest", mh_h), F.L.mslot("activeRelease", gw),
                                              F.L.mslot("releases", rid) + F.L.rel["status"][0])}
                env.revoke(mh_h)
                if seen:
                    G.check("registry")                       # the gateway sees the revocation (terminal)
                G.close()
                with env.lock:
                    for s, v in snap.items():                 # sealers present the pre-revocation state
                        F.put(s, v)
                    F.mine()
                if seen:
                    H, _ = restart(G)
                else:
                    shutil.rmtree(G.root)
                    H, _ = new_gw(f"k_{name}_fresh", gid, env.spec(), None)
                ev2 = H.load(str(b_h))
                H.close()
                rows.add(name, "accepted" if ev2.get("ok") else "refused", ev2.get("code"))
            cell(rows, name, run)
        hide("K_sealers_hide_revocation_fresh_gateway", seen=False)
        hide("K_sealers_hide_revocation_seen_gateway", seen=True)

        def run_rollback_signed():
            gid = "v4/k/rb"
            mh_r = cell_bundle("K_rb")[1]
            gw = gateway_key(gid)
            mh2 = hashlib.sha256((bundle("seedB", POL["ss"])[0] / "manifest.json").read_bytes()).digest()
            r1 = env.register(gw, mh_r)
            snap = {s: F.get(s) for s in (F.L.mslot("activeRelease", gw), F.L.mslot("releases", r1) + F.L.rel["status"][0])}
            env.register(gw, mh2)                               # version 2 supersedes version 1
            rd = ProofReaderV4(env.R.address, env.node.url, env.ch.chain_id, [a.address for a in env.A], 2,
                               mode="dev", confirmations=0, future_tolerance_s=ANVIL_FUTURE_TOL)
            a = rd.verify(gw, mh2)
            with env.lock:
                for s, v in snap.items():                      # sealers show the older (signed) version 1 as active
                    F.put(s, v)
                F.mine()
            try:
                r = rd.verify(gw, mh_r)
                obs, code = ("accepted" if r["code"] == 0 else "refused"), r["code"]
            except ReadError as ex:
                obs, code = "refused", ex.code
            rows.add("K_sealers_rollback_older_signed_release", obs, code, version_seen=a["version"])
        cell(rows, "K_sealers_rollback_older_signed_release", run_rollback_signed)
    finally:
        env.close()


# ============================================================================ Part T: clock, headers, re-anchor, eclipse
def part_t(rows):
    import lightclient_v4 as LC
    from eth_account import Account
    env = Env4()
    try:
        b_ss = bundle("export", POL["ss"])[0]
        mh = hashlib.sha256((b_ss / "manifest.json").read_bytes()).digest()

        def clock_back():
            gw = gateway_key("v4/t/clock")
            env.register(gw, mh)
            env.hb_on.clear()                                       # frozen chain: no new blocks
            rd = LC.ProofReaderV4(env.R.address, env.node.url, env.ch.chain_id, [a.address for a in env.A], 2,
                                  mode="dev", confirmations=0)
            real = time.time
            r0 = rd.verify(gw, mh)
            LC.time.time = lambda: real() - 3600                    # the attacker sets the gateway clock back 1 h
            try:
                t0 = time.perf_counter()
                stale_v4 = stale_v3 = None
                while time.perf_counter() - t0 < 12:
                    r = rd.verify(gw, mh)
                    if stale_v4 is None and r["now_eff"] - r["block_ts"] > 6:
                        stale_v4 = (time.perf_counter() - t0) * 1e3
                    if stale_v3 is None and (LC.time.time() - r["block_ts"]) > 6:     # v3 rule: wall clock
                        stale_v3 = (time.perf_counter() - t0) * 1e3
                    time.sleep(0.2)
            finally:
                LC.time.time = real
                env.hb_on.set()
            rows.add("T_v3_clock_set_back_frozen_chain", "fresh_forever" if stale_v3 is None else "stale", None,
                     window_s=12)
            rows.add("T_v4_clock_set_back_frozen_chain", "stale" if stale_v4 is not None else "fresh_forever", None,
                     ttd_ms=stale_v4, max_block_age_s=6, first_age=r0["now_eff"] - r0["block_ts"])
        cell(rows, "T_v4_clock_set_back_frozen_chain", clock_back)

        S = sorted([Account.create() for _ in range(4)], key=lambda a: int(a.address, 16))

        def rd_of(chain, **kw):
            r = LC.ProofReaderV4("0x" + "ab" * 20, "http://unused", 77, ["0x" + "01" * 20, "0x" + "02" * 20,
                                                                        "0x" + "03" * 20], 2, mode="clique",
                                 signers=[s.address for s in S], confirmations=2, **kw)
            r.rpc = FakeRpc(chain)
            return r

        def hdr_times():
            t0 = int(time.time()) - 100
            ch = clique_chain(S, 12, t0)
            for name, ts in (("T_header_time_decreasing", t0 - 50), ("T_header_time_future", int(time.time()) + 3600)):
                rd = rd_of(ch)
                rd.sync()
                rd.rpc.chain = list(ch) + [seal_block(S, bytes.fromhex(ch[-1]["hash"][2:]), 12, S[0], b"\1" * 32, ts)]
                try:
                    rd.sync()
                    rows.add(name, "accepted", None)
                except LC.ReadError as ex:
                    rows.add(name, "rejected", ex.code)
        cell(rows, "T_header_time_decreasing", hdr_times)

        def reanchor():
            old = LC.EPOCH_LEN
            LC.EPOCH_LEN = 20
            try:
                t0 = int(time.time()) - 200
                ch = clique_chain(S, 70, t0, epoch_len=20)
                rd = rd_of(ch[:10], max_catchup=15)
                rd.sync()
                rd.rpc.chain = ch
                T = rd.sync()
                rows.add("T_resync_beyond_max_catchup_synthetic", "reanchored" if rd.resyncs == 1 and T.number == 67
                         else "failed", "RESYNC", gap=67 - 9)
                other = sorted([Account.create() for _ in range(4)], key=lambda a: int(a.address, 16))
                ch2 = list(ch[:60]) + [seal_block(S, bytes.fromhex(ch[59]["hash"][2:]), 60, S[0], b"\2" * 32, t0 + 60,
                                                  other)]
                for n in range(61, 70):
                    ch2.append(seal_block(S, bytes.fromhex(ch2[-1]["hash"][2:]), n, S[n % 4], b"\3" * 32, t0 + n))
                rd = rd_of(ch2[:10], max_catchup=15)
                rd.sync()
                rd.rpc.chain = ch2
                try:
                    rd.sync()
                    rows.add("T_resync_signer_set_changed", "accepted", None)
                except LC.ReadError as ex:
                    rows.add("T_resync_signer_set_changed", "rejected", ex.code)
            finally:
                LC.EPOCH_LEN = old
        cell(rows, "T_resync_beyond_max_catchup_synthetic", reanchor)

        def eclipse(name, pol):
            def run():
                px = CountingProxy()
                b = bundle("export", POL[pol])[0]
                m = hashlib.sha256((b / "manifest.json").read_bytes()).digest()
                gid = f"v4/t/{name}"
                env.register(gateway_key(gid), m)
                G, ev = new_gw(name, gid, env.spec(proxy=px.addr), b)
                assert ev.get("ok"), ev
                time.sleep(1.5)
                t0 = time.perf_counter()
                px.set_mode("block")                                    # eclipse right before the revocation
                env.revoke(m)
                time.sleep(10)
                st = G.status()
                e = wait_event(G, t0, ["REGISTRY_UNREACHABLE"], ok=False, window=0.1)
                G.close()
                px.close()
                rows.add(name, "kept_serving" if st["state"] in ("DEGRADED", "RUNNING") else "refused",
                         e and e["code"], ttd_ms=e and (e["t_recv"] - t0) * 1e3, state=st["state"])
            cell(rows, name, run)
        eclipse("T_eclipse_at_revocation_degraded", "ss")
        eclipse("T_eclipse_at_revocation_fail_closed", "fc")

        def frozen(name, pol):
            def run():
                b = bundle("export", POL[pol])[0]
                m = hashlib.sha256((b / "manifest.json").read_bytes()).digest()
                gid = f"v4/t/{name}"
                env.register(gateway_key(gid), m)
                G, ev = new_gw(name, gid, env.spec(), b)
                assert ev.get("ok"), ev
                env.hb_on.clear()
                t0 = time.perf_counter()
                e = wait_event(G, t0, ["STALE"], ok=False, window=20)
                st = G.status()
                env.hb_on.set()
                G.close()
                rows.add(name, "refused" if st["state"] == "REFUSED" else "kept_serving", e and e["code"],
                         ttd_ms=e and (e["t_recv"] - t0) * 1e3, state=st["state"])
            cell(rows, name, run)
        frozen("T_frozen_chain_degraded", "age6")
        frozen("T_frozen_chain_fail_closed", "age6fc")
    finally:
        env.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True, choices=["R", "G", "K", "T"])
    a = ap.parse_args()
    rows = Rows()
    t0 = time.time()
    {"R": part_r, "G": part_g, "K": part_k, "T": part_t}[a.part](rows)
    write(f"harness_{a.part}", rows, {"part": a.part}, t0)


if __name__ == "__main__":
    main()
