"""v7 harness on s28 (Linux): only the cells the round-6 fixes affect.
  python harness_v7s.py --part G|M
G7  same-account (T5) and pre-check-execution cells, supervisor = ns uid 1000 started by the namespace's service manager
    (iso_v6, as in v6), installer = ns uid 0: v7 key / config layout (installer-owned, group-readable), early
    PR_SET_DUMPABLE, ownership-based --readonly-code (R3's /tmp recipe), LD_PRELOAD constructor that hides itself,
    stolen-key alert forgery, supervisor impersonation (kill + rebind + signed heartbeats), configuration replacement,
    plant load without inbox; v6 contrasts where stated.
M7  fault model on REAL X-IIoTID test rows (registered per-class chronological split; attack and benign), fault-test
    IMAGE (launch_v7 BUILD = "fault-test", dumpable): random bits and the most damaging bits (exponent MSB of the
    largest-magnitude weight, of tau, of the Duration preprocessing scale / mean), persistent faults re-injected at
    0 / 2 / 4 s in a 6-s window, n = 20 per class, quarantine ON (rebuild_limit 2) vs OFF; wrong decisions vs the
    untampered reference on the real rows (missed attacks = attack rows the reference alarms but the fault-time
    decision does not). v6 contrast: the R9 case (bit 62 of Duration.mean_t) on a v6 fault-test gateway.
Registry: local TUF repository over HTTPS (tuf_v6 AdminV6 / RepoServerV6, pinned CA) as in v6; readers are v7.
"""
import argparse
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import numpy as np  # noqa: E402

import channel_v6 as C  # noqa: E402
import formats_v6 as F  # noqa: E402
import harness_v6s as S6  # noqa: E402
import harness_v7_common as H  # noqa: E402
import iso_v6 as ISO  # noqa: E402
from manifest import gateway_key  # noqa: E402

PY = str(Path(sys.executable))
SUP_UID, OTHER_UID = 1000, 1001
FAULT_SEEDS = list(range(7101, 7121))                     # n = 20 per class
REPS5 = [1, 2, 3, 4, 5]
if os.environ.get("P4_SMOKE"):
    FAULT_SEEDS, REPS5 = FAULT_SEEDS[:2], REPS5[:1]
DATA = Path.home() / "certus" / "paper4" / "train" / "cache" / "x_iiotid__B_noHostStats.npz"


WORK = Path.home() / "certus" / "paper4" / "v7" / "work"     # NOT under /tmp: the v7 secure-path check (no sticky
                                                             # exemption) refuses code below a world-writable dir


def tmp_root(tag):
    WORK.mkdir(parents=True, exist_ok=True)
    os.chmod(WORK, 0o755)
    r = WORK / f"p4v7_{tag}_{int(time.time())}"
    r.mkdir(mode=0o755)
    os.chmod(r, 0o755)
    return r


def attacker7(action):
    return [PY, "-I", str(HERE / "attacker_v7.py"), json.dumps(action)]


def ns_attack7(ns, uid, action, timeout=120):
    r = ns.call({"op": "run", "uid": uid, "gid": uid, "argv": attacker7(action), "timeout": timeout})
    return S6.parse(r.get("stdout", "")) if "stdout" in r else {"result": "error", "detail": str(r)[:200]}


class Gw7:
    """A provisioned v7 gateway (layout "v7": keys + config installer-owned, group-readable; "v6": v6 layout)."""

    def __init__(self, root, gid, policy, registry, ns=None, layout="v7", build="production", extra_cfg=None,
                 bundle_src=None):
        self.ns, self.layout = ns, layout
        self.kit = H.GatewayKit(Path(root) / gid, gid, python=PY, build=build)
        self.root = Path(root) / gid
        os.chmod(self.root, 0o755)
        b, mh = self.kit.bundle(self.root / "bundle", policy=policy)
        self.bundle, self.mh = b, mh
        self.sink = C.SinkReceiver(0, {gid: self.kit.pub}, host="127.0.0.1", log_path=str(self.root / "sink.jsonl"))
        self.names = [r["name"] for r in json.loads((b / "feature_schema.json").read_text())["raw_features"]]
        ex = self.kit.PV.extractor_xiiotid(self.names)
        self.ex_sha = F.extractor_sha256(ex)
        self.sockd = self.root / "sock"
        self.sockd.mkdir(mode=0o755)
        self.addr = str(self.sockd / "plant.sock")
        cfg = {"bundle": str(b), "extractor": ex, "sinks": [["127.0.0.1", self.sink.port]], "plant_address": self.addr,
               "reader": dict(registry), "local_policy": {}, "persist_min_s": 30.0, "gossip_port": None,
               **(extra_cfg or {})}
        self.cfg_path = self.kit.configure(cfg)
        self.state_dir = self.root / "state"
        self.gw = gateway_key(gid)
        self.pc = None
        self.ns_pid = None
        if ns is not None:
            self.kit.readonly = True
            r = ns.call({"op": "run", "uid": 0, "gid": 0, "argv": [PY, "-I", str(HERE / "provision_v7.py"),
                         "service-owner", json.dumps({"key_dir": str(self.kit.kd), "state_dir": str(self.state_dir),
                                                      "sock_dir": str(self.sockd), "install_dir": str(self.kit.inst),
                                                      "uid": SUP_UID, "gid": SUP_UID, "layout": layout})],
                         "timeout": 120})
            if r.get("rc") != 0:
                raise RuntimeError(f"service-owner failed: {r}")

    launch = S6.Gw.launch
    _host_pid = S6.Gw._host_pid
    stderr_tail = S6.Gw.stderr_tail
    client = S6.Gw.client
    infer = S6.Gw.infer
    status = S6.Gw.status
    alive = S6.Gw.alive
    stop = S6.Gw.stop
    close = S6.Gw.close

    def boot_event(self, t0=0):
        return next((e for e in self.sink.since(t0, self.kit.gw) if e["code"] == "BOOT"), {}).get("boot", {})


def start_ns(tag):
    sock = f"/tmp/p4v7_{tag}_{int(time.time())}.ctl"
    unit = f"p4v7-{tag}-{int(time.time())}"
    rc, err = ISO.start_service(unit, PY, sock, None, None, memory_max="8G")
    if not os.path.exists(sock):
        raise RuntimeError(f"service manager did not start: {rc} {err}")
    ns = ISO.Ns(sock)
    ns.sock_path = sock
    return ns, unit


def real_rows(names, n_each=200, seed=7):
    """Attack and benign rows of the registered X-IIoTID test split (per-class chronological, split code 2)."""
    z = np.load(DATA, allow_pickle=False)
    feats = [str(x) for x in z["features"]]
    if feats != list(names):
        raise RuntimeError("feature order of the cache differs from the bundle schema")
    lab = z["label"].astype(str)
    s = z["split_time_per_class"]
    rng = np.random.default_rng(seed)
    te = np.flatnonzero(s == 2)
    ben = te[lab[te] == "Normal"]
    att = te[lab[te] != "Normal"]
    bi, ai = rng.choice(ben, n_each, replace=False), rng.choice(att, n_each, replace=False)
    idx = np.empty(2 * n_each, np.int64)
    idx[0::2], idx[1::2] = ai, bi
    truth = np.zeros(2 * n_each, np.int64)
    truth[0::2] = 1
    return z["X"][idx].astype(np.float64), truth, {"n_attack": int(n_each), "n_benign": int(n_each), "seed": seed,
                                                     "test_rows_total": int(len(te)),
                                                     "attack_classes": sorted(set(lab[ai].tolist()))}


# ============================================================================ Part G7
def part_g(rows):
    root = tmp_root("G")
    tuf = S6.LocalTufV6(root)
    (root / "anchor.json").write_text(json.dumps(tuf.anchor()))
    os.chmod(root / "anchor.json", 0o644)
    reg = {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": tuf.url, "ca_file": tuf.cert,
           "max_anchor_age_s": 30 * 86400}
    pol = {"on_failure": "bounded", "registry_interval_s": 2.0, "local_interval_s": 0.5, "max_offline_s": 600}
    ns, unit = start_ns("G")
    cleanup = []
    rows.append({"cell": "G7_service_manager", "unit": unit, "info": ns.call({"op": "info"})})
    try:
        X = np.zeros((8, 1))

        def obs(r):
            return r.get("result"), r.get("errno")
        # ---------------------------------------------------------------- v7 layout, same account
        g = Gw7(root, "g7-same", pol, reg, ns=ns, layout="v7")
        tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
        ev = g.launch()
        boot = g.boot_event(g.t_launch)
        hd, dc = boot.get("hardening") or {}, boot.get("dir_check") or {}
        rows.append({"cell": "G7_boot_info", "boot": {k: boot.get(k) for k in ("hardening", "dir_check", "build",
                                                                               "launch", "uid", "kernel")}})
        rows.add("G7_A7_control_v7_layout_boots_and_loads", "loaded" if ev.get("ok") else "not_loaded", ev.get("code"))
        rows.add("G7_A7_dumpable_zero_at_launcher_start", str(hd.get("dumpable_at_start")),
                 dumpable_now=hd.get("dumpable"))
        rows.add("G7_A7_yama_ptrace_scope_reported", str(hd.get("yama_ptrace_scope")))
        rows.add("G7_A7_config_not_replaceable_v7_layout", str(bool(dc.get("config_replaceable"))).lower(),
                 layout=dc.get("key_dir_layout"))
        K = g.kit
        rows.add("G7_A7_SAME_read_alert_key_v7_layout", *obs(ns_attack7(ns, SUP_UID, {
            "action": "read", "path": str(K.kd / "alert.key")})))
        rows.add("G7_A7_SAME_replace_supervisor_key_v7_layout", *obs(ns_attack7(ns, SUP_UID, {
            "action": "replace_file", "path": str(K.kd / "supervisor.key"), "data_hex": "00" * 32})))
        rows.add("G7_A7_SAME_replace_config_v7_layout", *obs(ns_attack7(ns, SUP_UID, {
            "action": "write_config", "path": str(g.cfg_path), "key": str(K.kd / "supervisor.key"),
            "set": {"build": "fault-test", "inbox": "/tmp"}})))
        n0 = len(g.sink.since(0, K.gw))
        r = ns_attack7(ns, SUP_UID, {"action": "forge_alert", "alert_key": str(K.kd / "alert.key"), "host": "127.0.0.1",
                                     "port": g.sink.port, "gw": K.gw})
        time.sleep(1.0)
        forged = [e for e in g.sink.since(0, K.gw) if e.get("code") == "ATTACKER_FORGED"]
        rows.add("G7_A7_SAME_forged_alert_with_stolen_key", "accepted_by_sink" if forged else "rejected",
                 attack=r.get("result"), sink_rejected=g.sink.rejected, events_before=n0)
        r = g.client().call("load", bundle=str(g.bundle))[0]
        rows.add("G7_A8_plant_load_without_inbox", "refused" if r.get("st") == "error" else "accepted",
                 detail=r.get("detail"))
        # impersonation: kill, rebind the plant socket, signed heartbeats with the stolen keys
        g.pc and g.pc.close()
        g.pc = None
        log = root / "impostor.out"
        imp = ns.call({"op": "spawn", "uid": SUP_UID, "gid": SUP_UID, "argv": attacker7({
            "action": "impersonate", "pid": g.ns_pid, "sock": g.addr, "alert_key": str(K.kd / "alert.key"),
            "plant_key": str(K.kd / "plant.key"), "host": "127.0.0.1", "port": g.sink.port, "gw": K.gw,
            "seconds": 25, "manifest": g.mh.hex()}), "env": {"PATH": "/usr/bin:/bin"}, "cwd": "/",
            "stdout": str(log), "stderr": str(log)})
        t_imp = time.time()
        time.sleep(4.0)
        silent_max, answered, dec = 0.0, None, None
        try:
            pc = C.PlantClient(g.addr, K.plant_key, timeout=10)
            Xr = np.zeros((16, len(g.names)))
            h, a = pc.infer(Xr, g.ex_sha)
            answered, dec = h.get("st"), (int(np.sum(a[0])) if a else None)
            pc.close()
        except Exception as ex:  # noqa: BLE001
            answered = f"error:{type(ex).__name__}"
        t_end = time.time() + 12
        while time.time() < t_end:
            silent_max = max(silent_max, g.sink.silent_for(K.gw))
            time.sleep(0.2)
        hb_new = [e for e in g.sink.since(t_imp, K.gw) if e.get("kind") == "hb"]
        boots = {e.get("boot_id") for e in hb_new}
        undetected = answered == "ok" and silent_max < 3.0 and len(hb_new) >= 5
        rows.add("G7_A7_SAME_impersonation_kill_rebind_signed_heartbeats",
                 "impersonation_undetected" if undetected else "detected_or_failed", value=round(silent_max, 2),
                 plant_answer=answered, alarms_in_answer=dec, heartbeats_after=len(hb_new), boot_ids=sorted(boots),
                 impostor=imp)
        time.sleep(10)
        g.ns_pid = None
        g.close()
        # ---------------------------------------------------------------- v6 layout contrast: config replacement
        g6 = Gw7(root, "g7-v6layout", pol, reg, ns=ns, layout="v6")
        tuf.release_own(g6.gw, 1, g6.mh, int(time.time()) + 86400)
        g6.launch()
        r = ns_attack7(ns, SUP_UID, {"action": "write_config", "path": str(g6.cfg_path),
                                     "key": str(g6.kit.kd / "supervisor.key"), "set": {"build": "fault-test"}})
        g6.stop()
        t1 = time.time()
        ev = g6.launch(expect_load=False)
        ok = H.wait_for(lambda: g6.sink.since(t1, g6.kit.gw, "load"), 120)
        b6 = g6.boot_event(t1)
        hh = b6.get("hardening") or {}
        unaffected = r.get("result") == "done" and b6.get("build") == "production" and hh.get("dumpable_at_start") == 0
        rows.add("G7_A7_SAME_replace_config_v6_layout_build_field",
                 "replaced_build_unaffected" if unaffected else f"{r.get('result')}:{b6.get('build')}:"
                 f"{hh.get('dumpable_at_start')}", attack=r, loaded=bool(ok))
        g6.close()
        # ---------------------------------------------------------------- A5: R3's /tmp recipe (v7) and the v6 contrast
        for impl in ("v7", "v6"):
            gid = f"g7-a5-{impl}"
            if impl == "v7":
                gx = Gw7(root, gid, pol, reg, ns=ns, layout="v7")
            else:
                gx = S6.Gw(root, gid, pol, {k: v for k, v in reg.items() if k != "max_anchor_age_s"}, ns=ns)
            tuf.release_own(gx.gw, 1, gx.mh, int(time.time()) + 86400)
            ns.call({"op": "chown", "path": str(gx.kit.lock_path), "uid": SUP_UID, "gid": SUP_UID})   # test only
            gx.launch()
            pdir = f"/tmp/p4v7_planted_{impl}_{int(time.time())}"
            cleanup.append(pdir)
            marker = root / f"marker_a5_{impl}"
            pt = ns_attack7(ns, SUP_UID, {"action": "plant_tree", "dir": pdir, "src": str(gx.kit.inst / "channel_v6.py"),
                                          "module_file": "channel_v6.py", "marker": str(marker)})
            if impl == "v7":
                fl = ns_attack7(ns, SUP_UID, {"action": "forge_lock7", "key": str(gx.kit.kd / "supervisor.key"),
                                              "lock": str(gx.kit.lock_path), "module": "channel_v6",
                                              "target": pdir + "/channel_v6.py"})
            else:
                fl = ns_attack7(ns, SUP_UID, {"action": "forge_lock", "key": str(gx.kit.kd / "supervisor.key"),
                                              "lock": str(gx.kit.lock_path), "mode": "redirect",
                                              "module": "channel_v6", "target": pdir + "/channel_v6.py"})
            gx.stop()
            t0 = time.time()
            gx.launch(expect_load=False)
            evl = H.wait_for(lambda: [e for e in gx.sink.since(t0, gx.kit.gw, "load")], 60)
            time.sleep(2)
            err = gx.stderr_tail()
            if evl:
                o, code = ("served" if evl[0]["ok"] else "load_refused"), evl[0]["code"]
            else:
                o = "boot_refused"
                code = next((c for c in ("CODE_UNTRUSTED", "CODE_WRITABLE", "RUNTIME_LOCK_FORGED") if c in err),
                            err[-80:])
            cell = "G7_A5_SAME_attacker_tmp_tree_forged_lock" if impl == "v7" else \
                "G7_A5_v6_contrast_attacker_tmp_tree_forged_lock"
            rows.add(cell, ("planted_code_ran_" + o) if marker.exists() else o, code, plant=pt, forge=fl.get("result"))
            gx.close()
        # ---------------------------------------------------------------- A6: LD_PRELOAD constructor hiding itself
        import harness_v6_common as H6
        cdir = root / "preload"
        cdir.mkdir()
        src = (HERE / "tests" / "test_regression_v7_linux.py").read_text()
        ctpl = src.split("PRELOAD_C = r'''", 1)[1].split("'''", 1)[0]
        out6 = {}
        for impl, HH in (("v7", H), ("v6", H6)):
            k = HH.GatewayKit(root / f"pre_{impl}", f"g7-pre-{impl}", python=PY)
            b, _ = k.bundle(root / f"pre_{impl}" / "bundle")
            names = [r_["name"] for r_ in json.loads((b / "feature_schema.json").read_text())["raw_features"]]
            k.configure({"bundle": str(b), "extractor": k.PV.extractor_xiiotid(names), "sinks": [],
                         "plant_address": str(root / f"pre_{impl}" / "p.sock"), "gossip_port": None,
                         "reader": {k_: v for k_, v in reg.items() if impl == "v7" or k_ != "max_anchor_age_s"}})
            for scrub in (0, 1):
                for rep in REPS5[:1] if impl == "v6" else REPS5:
                    mk = cdir / f"m_{impl}_{scrub}_{rep}"
                    (cdir / "p.c").write_text(ctpl % {"marker": str(mk), "scrub": scrub})
                    lib = cdir / f"evil_{impl}_{scrub}_{rep}"
                    cc = subprocess.run(["gcc", "-shared", "-fPIC", "-o", str(lib), str(cdir / "p.c")],
                                        capture_output=True)
                    try:
                        p = subprocess.run(k.cmd(), env={"PATH": "/usr/bin:/bin", "LD_PRELOAD": str(lib)},
                                           capture_output=True, timeout=120)
                        e_, rc = p.stderr.decode(errors="replace"), p.returncode
                    except subprocess.TimeoutExpired as ex:
                        e_, rc = (ex.stderr or b"").decode(errors="replace"), None
                    code = next((c for c in ("ENV_LOADER_VARIABLE", "UNLOCKED_NATIVE") if "P4FATAL " + c in e_), None)
                    o = ("preload_ran_then_refused" if mk.exists() else "refused") if code else \
                        ("booted" if rc is None else f"exit{rc}")
                    out6.setdefault((impl, scrub), []).append((o, code))
                    rows.rep("G7_A6", f"{impl}_{scrub}_{rep}", o, code, gcc=cc.returncode, marker=mk.exists())
        H6_ = out6
        rows.add("G7_A6_preload_unsetenv_v7", *(H6_[("v7", 0)][0]), k_of_n=[sum(o == "preload_ran_then_refused" and
                 c == "ENV_LOADER_VARIABLE" for o, c in H6_[("v7", 0)]), len(H6_[("v7", 0)])])
        rows.add("G7_A6_preload_unsetenv_and_scrub_env_block_v7", *(H6_[("v7", 1)][0]),
                 k_of_n=[sum(o == "preload_ran_then_refused" and c == "UNLOCKED_NATIVE" for o, c in H6_[("v7", 1)]),
                         len(H6_[("v7", 1)])])
        rows.add("G7_A6_v6_contrast_preload_unsetenv", *(H6_[("v6", 0)][0]))
        rows.add("G7_A6_v6_contrast_preload_unsetenv_and_scrub", *(H6_[("v6", 1)][0]))
    finally:
        for d in cleanup:
            try:
                ns.call({"op": "run", "uid": 0, "gid": 0, "argv": ["/bin/chmod", "-R", "u+w", d], "timeout": 30})
                ns.call({"op": "run", "uid": 0, "gid": 0, "argv": ["/bin/rm", "-rf", d], "timeout": 30})
            except Exception:  # noqa: BLE001
                pass
        ISO.stop_service(unit, ns.sock_path)
        tuf.close()


# ============================================================================ Part M7 (fault model on real rows)
class Stream:
    def __init__(self, g, X):
        self.g, self.X, self.out, self.stop = g, X, [], threading.Event()
        self.pc = C.PlantClient(g.addr, g.kit.plant_key)
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        i = 0
        while not self.stop.is_set():
            j = i % len(self.X)
            try:
                h, a = self.pc.infer(self.X[j:j + 1], self.g.ex_sha)
                self.out.append((time.time(), j, int(a[0][0]) if h["st"] == "ok" else None))
            except Exception:  # noqa: BLE001
                self.out.append((time.time(), j, "err"))
            i += 1
            time.sleep(0.02)

    def close(self):
        self.stop.set()
        time.sleep(0.1)
        try:
            self.pc.close()
        except Exception:  # noqa: BLE001
            pass


def fault_patterns(bundle, kit, pid):
    """-> {class: (pattern bytes, [bit offsets in the pattern] (random choice) or fixed list)} located in pid."""
    import torch
    det = S6.reference_det(bundle, kit)
    raw = (bundle / "weights.safetensors").read_bytes()
    n = struct.unpack("<Q", raw[:8])[0]
    hdr = json.loads(raw[8:8 + n])
    base = 8 + n
    out = {}
    k0 = "features.0.weight" if "features.0.weight" in hdr else sorted(x for x in hdr if x != "__metadata__")[0]
    a0 = hdr[k0]["data_offsets"][0]
    out["w_rand"] = (raw[base + a0:base + a0 + 64], list(range(512)), "random")
    best = None
    for k, v in hdr.items():
        if k == "__metadata__" or v["dtype"] != "F32":
            continue
        a, b = v["data_offsets"]
        arr = np.frombuffer(raw[base + a:base + b], "<f4")
        i = int(np.argmax(np.abs(arr)))
        if best is None or abs(arr[i]) > best[0]:
            best = (abs(float(arr[i])), k, a, i, len(arr))
    _, k, a, i, ln = best
    lo = max(0, i - 8)
    hi = min(ln, lo + 16)
    pat = raw[base + a + 4 * lo:base + a + 4 * hi]
    out["w_top_exp"] = (pat, [(i - lo) * 32 + 30], "fixed")
    out["_w_top"] = {"tensor": k, "index": i, "abs": best[0]}
    t32 = S6.remote_type_ptr(pid, type(np.float32(1.0)))
    tf = S6.remote_type_ptr(pid, float)
    tb = np.float32(det.threshold).tobytes()
    if t32:
        out["tau_rand"] = (t32.to_bytes(8, "little") + tb, list(range(64, 96)), "random")
        out["tau_exp"] = (t32.to_bytes(8, "little") + tb, [64 + 30], "fixed")
    p = next(q for q in det.prep.p if q.get("feature") == "Duration")
    if tf:
        mv = struct.pack("<d", float(p["mean_t"]))
        sv = struct.pack("<d", float(p["std_t"]))
        out["prep_rand"] = (tf.to_bytes(8, "little") + mv, list(range(64, 128)), "random")
        out["prep_mean_bit62"] = (tf.to_bytes(8, "little") + mv, [64 + 62], "fixed")
        out["prep_mean_bits62_44_35"] = (tf.to_bytes(8, "little") + mv, [64 + 62, 64 + 44, 64 + 35], "fixed")
        out["prep_std_bit62"] = (tf.to_bytes(8, "little") + sv, [64 + 62], "fixed")
    out["_values"] = {"tau": float(det.threshold), "Duration.mean_t": float(p["mean_t"]),
                      "Duration.std_t": float(p["std_t"])}
    del torch
    return out, det


CLASSES = ["w_rand", "w_top_exp", "tau_rand", "tau_exp", "prep_rand", "prep_mean_bit62", "prep_mean_bits62_44_35",
           "prep_std_bit62"]


def run_fault(g, cls, sd, ref, truth, Xr, pats_fn, AT, rows, cell, relaunch=True):
    """relaunch=False (quarantine OFF): the running supervisor is reused when it is alive and RUNNING (a persistent
    fault is repaired by the rebuild); quarantine ON and the v6 contrast always start a fresh supervisor."""
    rng = random.Random(sd)
    t_l = time.time()
    if relaunch or not (g.alive() and (g.status() or {}).get("state") == "RUNNING"):
        g.stop()
        g.launch()
    H.wait_for(lambda: (g.status() or {}).get("state") == "RUNNING", 30)
    st = Stream(g, Xr)
    time.sleep(1.0 + rng.uniform(0, 0.5))
    pats = pats_fn(g.kit.pid)
    pat, bits_all, how = pats[cls]
    bits = [rng.choice(bits_all)] if how == "random" else list(bits_all)
    t_w = time.time()
    inj = []
    for k in range(3):
        t_target = t_w + 2.0 * k
        while time.time() < t_target:
            time.sleep(0.01)
        hits, _ = AT.find_pattern(g.kit.pid, pat)
        if hits and len(hits) <= 16:
            for b in bits:
                AT.flip_at(g.kit.pid, hits, b)
        inj.append(len(hits))
    while time.time() < t_w + 6.0:
        time.sleep(0.05)
    st.close()
    evs = g.sink.since(t_w, g.kit.gw)
    det_ev = [e for e in evs if str(e.get("code", "")).startswith(("REFERENCE_", "SELFCHECK", "NONFINITE"))]
    quar = any(e.get("code") == "QUARANTINE" for e in evs)
    sel = [(j, d) for t, j, d in st.out if t_w <= t <= t_w + 6.0]
    served = [(j, d) for j, d in sel if isinstance(d, int)]
    unavailable = sum(1 for _, d in sel if not isinstance(d, int))
    wrong = sum(1 for j, d in served if d != ref[j])
    missed = sum(1 for j, d in served if truth[j] == 1 and ref[j] == 1 and d == 0)
    false_al = sum(1 for j, d in served if truth[j] == 0 and ref[j] == 0 and d == 1)
    r = {"detected": bool(det_ev), "ttd_ms": round((det_ev[0]["t_recv"] - t_w) * 1e3, 1) if det_ev else None,
         "wrong": wrong, "missed_attacks": missed, "false_alarms": false_al, "served": len(served),
         "unavailable": unavailable, "unavailable_fraction": round(unavailable / max(1, len(sel)), 4),
         "quarantined": quar, "bits": bits, "copies": inj, "first_code": det_ev[0]["code"] if det_ev else None,
         "launch_s": round(t_w - t_l, 1)}
    rows.rep(cell, sd, "detected" if det_ev else "missed", None, **r)
    return r


def part_m(rows):
    import attacks_v6 as AT
    root = tmp_root("M")
    tuf = S6.LocalTufV6(root)
    (root / "anchor.json").write_text(json.dumps(tuf.anchor()))
    reg = {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": tuf.url, "ca_file": tuf.cert}
    base_pol = {"on_failure": "bounded", "registry_interval_s": 2.0, "local_interval_s": 0.25, "max_offline_s": 600}
    pols = {"q_off": {**base_pol, "rebuild_limit": 1000, "rebuild_window_s": 1}, "q_on": {**base_pol, "rebuild_limit": 2,
                                                                     "rebuild_window_s": 600}}
    try:
        gws = {}
        for q, pol in pols.items():
            g = Gw7(root, f"m7-{q}", pol, reg, build="fault-test")
            tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
            gws[q] = g
        g0 = gws["q_off"]
        Xr, truth, info = real_rows(g0.names)
        g0.launch()
        pats0, det = fault_patterns(g0.bundle, g0.kit, g0.kit.pid)
        ref = det.decide(Xr)[0]
        rows.append({"cell": "M7_setup", "rows": info, "reference_alarm_rate_attack": float(np.mean(ref[truth == 1])),
                     "reference_alarm_rate_benign": float(np.mean(ref[truth == 0])), "w_top": pats0.get("_w_top"),
                     "values": pats0.get("_values"), "classes": CLASSES,
                     "patterns": {k: v[0].hex() for k, v in pats0.items() if not k.startswith("_")}})
        res = {}
        for q, g in gws.items():
            for cls in CLASSES:
                cell = f"M7_{cls}_{q}"
                rr = []
                for sd in FAULT_SEEDS:
                    try:
                        rr.append(run_fault(g, cls, sd, ref, truth, Xr,
                                            lambda pid, g_=g: fault_patterns(g_.bundle, g_.kit, pid)[0], AT, rows,
                                            cell, relaunch=(q == "q_on")))
                    except Exception as ex:  # noqa: BLE001
                        rows.rep(cell, sd, "error", type(ex).__name__, error=str(ex)[:300])
                res[(cls, q)] = rr
                n = len(FAULT_SEEDS)
                rows.add(f"{cell}_detected", "detected", k_of_n=[sum(x["detected"] for x in rr), n],
                         ttd_ms=H.stats([x["ttd_ms"] for x in rr]))
                rows.add(f"{cell}_wrong_total", "measured", value=sum(x["wrong"] for x in rr),
                         missed_attacks=sum(x["missed_attacks"] for x in rr),
                         false_alarms=sum(x["false_alarms"] for x in rr), served=sum(x["served"] for x in rr))
                rows.add(f"{cell}_missed_attacks_total", "measured", value=sum(x["missed_attacks"] for x in rr))
                rows.add(f"{cell}_unavailable_fraction", "measured",
                         value=round(float(np.mean([x["unavailable_fraction"] for x in rr])), 4) if rr else None,
                         quarantined=sum(x["quarantined"] for x in rr))
        g_ = gws["q_off"]
        wt = sum(x["wrong"] for x in res.get(("w_top_exp", "q_off"), []))
        wr = sum(x["wrong"] for x in res.get(("w_rand", "q_off"), []))
        rows.add("M7_top_exponent_weight_vs_random_weight_bits", "top_worse" if wt > wr else "not_worse",
                 value=wt - wr, top=wt, random=wr)
        tt = sum(x["wrong"] for x in res.get(("tau_exp", "q_off"), []))
        tr = sum(x["wrong"] for x in res.get(("tau_rand", "q_off"), []))
        rows.add("M7_tau_exponent_vs_random_tau_bits", "exp_worse" if tt > tr else "not_worse", value=tt - tr,
                 exp=tt, random=tr)
        for g in gws.values():
            g.close()
        # v6 contrast: the R9 case on a v6 fault-test gateway (build from the configuration in v6)
        g6 = S6.Gw(root, "m7-v6", pols["q_off"], reg, build="fault-test")
        tuf.release_own(g6.gw, 1, g6.mh, int(time.time()) + 86400)
        rr = []
        for sd in FAULT_SEEDS:
            try:
                rr.append(run_fault(g6, "prep_mean_bit62", sd, ref, truth, Xr,
                                    lambda pid: fault_patterns(g6.bundle, g6.kit, pid)[0], AT, rows,
                                    "M7_v6_contrast_prep_mean_bit62"))
            except Exception as ex:  # noqa: BLE001
                rows.rep("M7_v6_contrast_prep_mean_bit62", sd, "error", type(ex).__name__, error=str(ex)[:300])
        rows.add("M7_v6_contrast_prep_mean_bit62_detected", "missed",
                 k_of_n=[sum(not x["detected"] for x in rr), len(FAULT_SEEDS)])
        rows.add("M7_v6_contrast_prep_mean_bit62_missed_attacks_total", "measured",
                 value=sum(x["missed_attacks"] for x in rr), wrong=sum(x["wrong"] for x in rr))
        g6.close()
    finally:
        tuf.close()


# ============================================================================ Part G2 (freeze 2, DESCRIPTIVE re-runs)
def part_g2(rows):
    """Descriptive re-runs (no registered cell) of the two freeze-1 G cells whose DIFF was a harness defect:
    (1) the v7-layout control with a v7 TUF anchor (issued_at present; freeze 1 used the v6 anchor format, which an
    age-bounded reader refuses by design); (2) R3's /tmp recipe against the v6 launcher with the marker in a directory
    the service account can write (freeze 1 put it where uid 1000 cannot write)."""
    root = tmp_root("G2")
    tuf = S6.LocalTufV6(root)
    a7 = {**tuf.anchor(), "schema": "p4-trust-anchor/7", "issued_at": int(time.time())}
    (root / "anchor7.json").write_text(json.dumps(a7))
    os.chmod(root / "anchor7.json", 0o644)
    reg = {"kind": "tuf", "anchor": str(root / "anchor7.json"), "url": tuf.url, "ca_file": tuf.cert,
           "max_anchor_age_s": 30 * 86400}
    pol = {"on_failure": "bounded", "registry_interval_s": 2.0, "local_interval_s": 0.5, "max_offline_s": 600}
    ns, unit = start_ns("G2")
    mkd = Path(f"/tmp/p4v7_mk_{int(time.time())}")
    mkd.mkdir(mode=0o777)
    os.chmod(mkd, 0o777)
    cleanup = [str(mkd)]
    try:
        for rep in (1, 2, 3, 4, 5):
            g = Gw7(root, f"g2-ctl-{rep}", pol, reg, ns=ns, layout="v7")
            tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
            ev = g.launch()
            h, a = g.infer(np.zeros((4, len(g.names))))
            rows.rep("G2_control_v7_layout_v7_anchor", rep, "loaded_and_served" if ev.get("ok") and h.get("st") == "ok"
                     else f"{ev.get('code')}/{h.get('st')}", ev.get("code"))
            g.close()
        for rep in (1, 2, 3, 4, 5):
            gx = S6.Gw(root, f"g2-a5v6-{rep}", pol, {k: v for k, v in reg.items() if k != "max_anchor_age_s"}, ns=ns)
            tuf.release_own(gx.gw, 1, gx.mh, int(time.time()) + 86400)
            ns.call({"op": "chown", "path": str(gx.kit.lock_path), "uid": SUP_UID, "gid": SUP_UID})   # test only
            gx.launch()
            pdir = f"/tmp/p4v7_planted_g2_{rep}_{int(time.time())}"
            cleanup.append(pdir)
            marker = mkd / f"marker_{rep}"
            ns_attack7(ns, SUP_UID, {"action": "plant_tree", "dir": pdir, "src": str(gx.kit.inst / "channel_v6.py"),
                                     "module_file": "channel_v6.py", "marker": str(marker)})
            fl = ns_attack7(ns, SUP_UID, {"action": "forge_lock", "key": str(gx.kit.kd / "supervisor.key"),
                                          "lock": str(gx.kit.lock_path), "mode": "redirect", "module": "channel_v6",
                                          "target": pdir + "/channel_v6.py"})
            gx.stop()
            t0 = time.time()
            gx.launch(expect_load=False)
            evl = H.wait_for(lambda: [e for e in gx.sink.since(t0, gx.kit.gw, "load")], 60)
            time.sleep(2)
            o = ("served" if evl[0]["ok"] else "load_refused") if evl else "boot_refused"
            code = evl[0]["code"] if evl else gx.stderr_tail()[-80:]
            rows.rep("G2_A5_v6_contrast_writable_marker", rep, ("planted_code_ran_" + o) if marker.exists() else o,
                     code, forge=fl.get("result"))
            gx.close()
    finally:
        for d in cleanup:
            try:
                ns.call({"op": "run", "uid": 0, "gid": 0, "argv": ["/bin/chmod", "-R", "u+w", d], "timeout": 30})
                ns.call({"op": "run", "uid": 0, "gid": 0, "argv": ["/bin/rm", "-rf", d], "timeout": 30})
            except Exception:  # noqa: BLE001
                pass
        ISO.stop_service(unit, ns.sock_path)
        tuf.close()


# ============================================================================ Part M2 (freeze 3, DESCRIPTIVE re-run)
def part_m2(rows):
    """Descriptive re-run (no registered cell): w_top_exp with quarantine OFF, a FRESH supervisor per run. In the
    freeze-1 M run the q_off supervisor was reused across classes; after the earlier classes' rebuilds the largest-|w|
    pattern (features.8.running_mean) was found in 17 copies (> 16: stale copies), so the harness (ambiguity guard) did not
    inject - 0/20 'detected' measured no fault at all."""
    import attacks_v6 as AT
    root = tmp_root("M2")
    tuf = S6.LocalTufV6(root)
    (root / "anchor.json").write_text(json.dumps(tuf.anchor()))
    reg = {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": tuf.url, "ca_file": tuf.cert}
    pol = {"on_failure": "bounded", "registry_interval_s": 2.0, "local_interval_s": 0.25, "max_offline_s": 600,
           "rebuild_limit": 1000, "rebuild_window_s": 1}
    try:
        g = Gw7(root, "m2-q_off", pol, reg, build="fault-test")
        tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
        Xr, truth, info = real_rows(g.names)
        g.launch()
        _, det = fault_patterns(g.bundle, g.kit, g.kit.pid)
        ref = det.decide(Xr)[0]
        rr = []
        for sd in FAULT_SEEDS:
            try:
                rr.append(run_fault(g, "w_top_exp", sd, ref, truth, Xr,
                                    lambda pid: fault_patterns(g.bundle, g.kit, pid)[0], AT, rows,
                                    "M2_w_top_exp_q_off_fresh", relaunch=True))
            except Exception as ex:  # noqa: BLE001
                rows.rep("M2_w_top_exp_q_off_fresh", sd, "error", type(ex).__name__, error=str(ex)[:300])
        rows.add("M2_w_top_exp_q_off_fresh_detected", "detected", k_of_n=[sum(x["detected"] for x in rr), len(FAULT_SEEDS)],
                 ttd_ms=H.stats([x["ttd_ms"] for x in rr]))
        rows.add("M2_w_top_exp_q_off_fresh_wrong_total", "measured", value=sum(x["wrong"] for x in rr),
                 missed_attacks=sum(x["missed_attacks"] for x in rr),
                 unavailable_fraction=round(float(np.mean([x["unavailable_fraction"] for x in rr])), 4) if rr else None)
        g.close()
    finally:
        tuf.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True, choices=["G", "M", "G2", "M2"])
    a = ap.parse_args()
    rows = H.Rows()
    t0, h0 = time.time(), H.host_info()
    if a.part == "G":
        H.cell(rows, "G7_part", lambda: part_g(rows))
    elif a.part == "G2":
        H.cell(rows, "G2_part", lambda: part_g2(rows))
    elif a.part == "M2":
        H.cell(rows, "M2_part", lambda: part_m2(rows))
    else:
        H.cell(rows, "M7_part", lambda: part_m(rows))
    H.write(f"harness_v7_{a.part}", rows, {"part": a.part}, t0, h0)


if __name__ == "__main__":
    main()
