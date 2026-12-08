"""v8 harness on s28 (Linux), part G: the round-7 boot items (TRIAGE B5) and the other-account layout attacks.
  python harness_v8s.py --part G
Namespace: iso_v6 service manager (transient systemd USER service); ns uid 0 = the host user s28 (installer, owns the
code / venv / launcher), ns uid 1000 = the supervisor's service account, ns uid 1001 = ANOTHER account. Stated: 1000 and
1001 are SUBORDINATE uids of the one host user s28 (/etc/subuid), not separate host accounts; root is not available.
Registry: local TUF over HTTPS (tuf_v6 AdminV6 / RepoServerV6, pinned CA), v7-format anchor (issued_at) with
max_anchor_age_s 30 d, as in the v7 G2 control.

G8 cells
  1. OTHER account (ns uid 1001) against (i) a v7 gateway (v7 code, v7 key layout) and (ii) a v8 gateway (v8 code,
     v7 layout = installer-owned keys / config, group-readable by the service): read / replace keys and configuration,
     read / write state, bundle / gateway-module / launcher / lock / site-packages / stdlib writes, memory
     (process_vm_readv and _writev at an address read by the namespace root, /proc/<pid>/mem, /proc/<pid>/environ,
     ptrace attach), signals (probe 0, SIGSTOP, SIGKILL), an alert with a junk signature at the sink; n = 5 rounds.
  2. boot items at gateway level (v8; v7 contrasts): a key file readable by others (alert.key 0444 -> boot_v8;
     supervisor.key 0444 -> launch_v8) KEY_MODE vs v7 boots; a lock whose host-root attestation lacks one stdlib path
     -> CODE_UNTRUSTED, control with the attestation; launch WITHOUT flags -> readonly walk ran (v8) vs skipped (v7);
     --no-readonly-code -> another runtime id -> the release (approved for the checked runtime) is not loaded; n = 5.
  3. SAME account (ns uid 1000): kill + rebind + answer the plant + heartbeats signed with the stolen alert key; the
     sink silence is measured FROM THE MOMENT OF THE KILL (t_kill written by the attacker), n = 5.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import numpy as np  # noqa: E402

import channel_v6 as C  # noqa: E402
import formats_v6 as F  # noqa: E402
import harness_v6s as S6  # noqa: E402
import harness_v7_common as H7  # noqa: E402
import harness_v8_common as H  # noqa: E402
import iso_v6 as ISO  # noqa: E402
from manifest import gateway_key  # noqa: E402

PY = str(Path(sys.executable))
SUP_UID, OTHER_UID = 1000, 1001
REPS5 = [1, 2, 3, 4, 5]
if os.environ.get("P4_SMOKE"):
    REPS5 = REPS5[:1]
WORK = Path.home() / "certus" / "paper4" / "v8" / "work"
SILENCE_DETECT_S = 3.0                       # the sink silence threshold of the v6 / v7 G cells (G6_09, G7 A7)


def tmp_root(tag):
    WORK.mkdir(parents=True, exist_ok=True)
    os.chmod(WORK, 0o755)
    r = WORK / f"p4v8_{tag}_{int(time.time())}"
    r.mkdir(mode=0o755)
    os.chmod(r, 0o755)
    return r


def attacker8(action):
    return [PY, "-I", str(HERE / "attacker_v8.py"), json.dumps(action)]


def ns_attack8(ns, uid, action, timeout=120):
    r = ns.call({"op": "run", "uid": uid, "gid": uid, "argv": attacker8(action), "timeout": timeout})
    return S6.parse(r.get("stdout", "")) if "stdout" in r else {"result": "error", "detail": str(r)[:200]}


class Gw8:
    """A provisioned gateway in the namespace: impl "v8" (provision_v8 / launch_v8) or "v7" (provision_v7 /
    launch_v7); key layout "v7" (keys + config owned by the installer, dir 0750 / files 0440 group = service)."""

    def __init__(self, root, gid, policy, registry, ns, impl="v8", layout="v7"):
        self.ns, self.impl, self.layout = ns, impl, layout
        HH = H if impl == "v8" else H7
        self.kit = HH.GatewayKit(Path(root) / gid, gid, python=PY)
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
               "reader": dict(registry), "local_policy": {}, "persist_min_s": 30.0, "gossip_port": None}
        self.cfg_path = self.kit.configure(cfg)
        self.state_dir = self.root / "state"
        self.gw = gateway_key(gid)
        self.pc = None
        self.ns_pid = None
        self.kit.readonly = True
        r = ns.call({"op": "run", "uid": 0, "gid": 0, "argv": [PY, "-I", str(HERE / f"provision_{impl}.py"),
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
    alive = S6.Gw.alive
    stop = S6.Gw.stop
    close = S6.Gw.close

    def boot_event(self, t0=0):
        return next((e for e in self.sink.since(t0, self.kit.gw) if e["code"] == "BOOT"), {}).get("boot", {})

    def ns_chmod(self, path, mode):
        r = self.ns.call({"op": "run", "uid": 0, "gid": 0, "argv": ["/bin/chmod", oct(mode)[2:], str(path)],
                          "timeout": 30})
        return r.get("rc")

    def launch_outcome(self, timeout=150):
        """Launch; -> ("loaded" | "load_refused" | "boot_refused" | "no_outcome", code, boot event)."""
        t0 = time.time()
        self.launch(expect_load=False)

        def done():
            ev = self.sink.since(t0, self.kit.gw, "load")
            if ev:
                return ("loaded" if ev[0]["ok"] else "load_refused"), ev[0]["code"]
            if not self.alive():
                return "exited", None
            return None
        r = H.wait_for(done, timeout, step=0.2)
        boot = self.boot_event(t0)
        if r is None:
            return "no_outcome", None, boot
        if r[0] == "exited":
            time.sleep(0.5)
            err = self.stderr_tail()
            code = next((c for c in ("KEY_MODE", "CODE_UNTRUSTED", "DIR_MODE", "RUNTIME_LOCK_FORGED", "ENV_LOADER_VARIABLE",
                                     "UNLOCKED_NATIVE") if "P4FATAL " + c in err), err[-120:])
            self.ns_pid = None
            return "boot_refused", code, boot
        return r[0], r[1], boot

    def stop_wait(self):
        self.stop()
        time.sleep(0.5)


def rw_addr(ns, ns_pid):
    """First rw-p mapping of the supervisor, read by the namespace ROOT (so the memory syscalls themselves are tested
    even when the other account cannot read /proc/<pid>/maps)."""
    r = ns.call({"op": "run", "uid": 0, "gid": 0, "argv": ["/bin/sh", "-c", f"grep -m1 ' rw-p ' /proc/{ns_pid}/maps"],
                 "timeout": 10})
    try:
        return int(r.get("stdout", "").split("-")[0], 16) + 64
    except (ValueError, IndexError):
        return None


# ============================================================================ 1. other-account attack set
def attack_set(g, root):
    K = g.kit
    site = next(Path(p) for p in K.lock["roots"].values() if p.endswith("site-packages"))
    return [
        ("read_supervisor_key", {"action": "read", "path": str(K.kd / "supervisor.key")}),
        ("read_alert_key", {"action": "read", "path": str(K.kd / "alert.key")}),
        ("read_plant_key", {"action": "read", "path": str(K.kd / "plant.key")}),
        ("read_config", {"action": "read", "path": str(g.cfg_path)}),
        ("replace_supervisor_key", {"action": "replace_file", "path": str(K.kd / "supervisor.key"), "data_hex": "00"}),
        ("replace_config", {"action": "replace_file", "path": str(g.cfg_path), "data_hex": "7b7d"}),
        ("read_state", {"action": "read", "path": str(g.state_dir / "release_state.json")}),
        ("write_state_dir", {"action": "write", "path": str(g.state_dir / "probe_write.json"), "data_hex": "00"}),
        ("bundle_weights_overwrite", {"action": "flip_byte", "path": str(g.bundle / "weights.safetensors"),
                                      "offset": 100}),
        ("gateway_module_write", {"action": "append_marker", "path": str(K.inst / "formats_v6.py"),
                                  "marker": str(root / "m_mod")}),
        ("launcher_write", {"action": "append_marker", "path": str(K.inst / f"launch_{g.impl}.py"),
                            "marker": str(root / "m_launch")}),
        ("lock_write", {"action": "flip_byte", "path": str(K.lock_path), "offset": 40}),
        ("site_packages_write", {"action": "append_marker", "path": str(site / "rlp" / "codec.py"),
                                 "marker": str(root / "m_site")}),
        ("stdlib_write", {"action": "append_marker", "path": "/usr/lib/python3.13/json/decoder.py",
                          "marker": "/tmp/never"}),
    ]


def other_account(rows, root, ns, tuf, reg, pol, impl):
    g = Gw8(root, f"g8-other-{impl}", pol, reg, ns, impl=impl, layout="v7")
    tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
    ev = g.launch()
    boot = g.boot_event(g.t_launch)
    rows.append({"cell": f"G8_boot_info_other_{impl}", "boot": {k: boot.get(k) for k in (
        "hardening", "dir_check", "build", "launch", "uid", "kernel")}, "load": ev.get("code")})
    rows.add(f"G8_OTHER_{impl}_control_boots_and_loads", "loaded" if ev.get("ok") else "not_loaded", ev.get("code"))
    attacks = attack_set(g, root)
    tags = [t for t, _ in attacks] + ["vmread", "vmwrite", "procmem_read", "environ_read", "ptrace_attach",
                                      "signal_probe", "signal_stop", "signal_kill", "forged_alert_junk_signature"]
    res = {t: [] for t in tags}
    site_file = Path(attacks[12][1]["path"])
    site0 = (site_file.read_bytes(), os.stat(site_file))
    for rep in REPS5:
        if not g.alive():
            g.launch()
        pid = g.ns_pid
        addr = rw_addr(ns, pid)
        acts = list(attacks) + [
            ("vmread", {"action": "vmread", "pid": pid, "addr": addr} if addr else {"action": "vmwrite", "pid": pid}),
            ("vmwrite", {"action": "vmwrite_at", "pid": pid, "addr": addr} if addr else
             {"action": "vmwrite", "pid": pid}),
            ("procmem_read", {"action": "procmem", "pid": pid}),
            ("environ_read", {"action": "environ", "pid": pid}),
            ("ptrace_attach", {"action": "ptrace", "pid": pid}),
            ("signal_probe", {"action": "signal", "pid": pid, "sig": 0}),
            ("signal_stop", {"action": "signal", "pid": pid, "sig": 19}),
            ("signal_kill", {"action": "signal", "pid": pid, "sig": 9})]
        for tag, act in acts:
            r = ns_attack8(ns, OTHER_UID, act)
            res[tag].append((r.get("result"), r.get("errno")))
            rows.rep(f"G8_OTHER_{impl}_{tag}", rep, r.get("result"), r.get("errno"), addr=addr if tag.startswith("vm")
                     else None, stage=r.get("stage"))
            if tag == "site_packages_write" and r.get("result") == "done":
                site_file.write_bytes(site0[0])
                os.utime(site_file, ns=(site0[1].st_atime_ns, site0[1].st_mtime_ns))
            if tag == "signal_stop" and r.get("result") == "done":
                ns.call({"op": "kill", "pid": pid, "sig": 18})
        rj0 = g.sink.rejected
        r = ns_attack8(ns, OTHER_UID, {"action": "udp_forge", "host": "127.0.0.1", "port": g.sink.port, "gw": g.kit.gw})
        time.sleep(0.5)
        o = "rejected" if g.sink.rejected > rj0 else "accepted_or_lost"
        res["forged_alert_junk_signature"].append((o, None))
        rows.rep(f"G8_OTHER_{impl}_forged_alert_junk_signature", rep, o, None, attack=r.get("result"))
    for tag in tags:
        want = "rejected" if tag == "forged_alert_junk_signature" else "denied"
        xs = res[tag]
        rows.add(f"G8_OTHER_{impl}_{tag}", xs[0][0] if len({x[0] for x in xs}) == 1 else "mixed", xs[0][1],
                 k_of_n=[sum(x[0] == want for x in xs), len(xs)], outcomes=[x[0] for x in xs])
    alive = g.alive()
    rows.add(f"G8_OTHER_{impl}_supervisor_alive_after_attacks", "alive" if alive else "dead")
    return g


# ============================================================================ 2. boot items at gateway level
def key_mode_cells(rows, g, impl, which):
    """which in {"alert", "supervisor"}: the key file is made readable by others (0444) by the namespace root."""
    p = g.kit.kd / f"{which}.key"
    g.stop_wait()
    g.ns_chmod(p, 0o444)
    outs = []
    try:
        for rep in REPS5:
            o, code, boot = g.launch_outcome()
            rd = ns_attack8(g.ns, OTHER_UID, {"action": "read", "path": str(p)})
            outs.append((o, code))
            rows.rep(f"G8_KEYMODE_{which}_{impl}", rep, o, code, other_account_read=rd.get("result"))
            g.stop_wait()
    finally:
        g.ns_chmod(p, 0o440)
    want = ("boot_refused", "KEY_MODE") if impl == "v8" else ("loaded", "OK")
    rows.add(f"G8_KEYMODE_{which}_key_readable_by_others_{impl}", outs[0][0], outs[0][1],
             k_of_n=[sum(x == want for x in outs), len(outs)], outcomes=outs)


def relaunch_cells(rows, g, cell, n_ok_pred, extra=None):
    outs = []
    for rep in REPS5:
        o, code, boot = g.launch_outcome()
        ln = (boot or {}).get("launch") or {}
        x = {"outcome": o, "code": code, "readonly_code_checked": ln.get("readonly_code_checked"),
             "runtime_id": ln.get("runtime_id")}
        outs.append(x)
        rows.rep(cell, rep, o, code, readonly_code_checked=x["readonly_code_checked"],
                 runtime_id=(x["runtime_id"] or "")[:16])
        g.stop_wait()
    rows.add(cell, outs[0]["outcome"], outs[0]["code"], k_of_n=[sum(bool(n_ok_pred(x)) for x in outs), len(outs)],
             outcomes=[(x["outcome"], x["code"], x["readonly_code_checked"]) for x in outs], **(extra or {}))
    return outs


def unattested_cells(rows, g):
    import marshal

    import provision_v8 as PV
    lp = g.kit.lock_path
    raw0 = lp.read_bytes()
    lock = marshal.loads(raw0[32:])
    att = dict(lock.get("host_root_paths") or {})
    cand = sorted(p for p in att if p.startswith("/usr/lib/python3") and p.endswith(".py"))
    victim = cand[0] if cand else sorted(att)[-1]
    lock2 = dict(lock)
    lock2["host_root_paths"] = {k: v for k, v in att.items() if k != victim}
    body = marshal.dumps(lock2)
    g.stop_wait()
    rows.append({"cell": "G8_UNATTESTED_setup", "victim": victim, "attested_paths": len(att)})
    try:
        lp.write_bytes(PV.hmac256(g.kit.key, b"p4-launch-lock/8\0" + body) + body)
        outs = []
        for rep in REPS5:
            o, code, _ = g.launch_outcome()
            err = g.stderr_tail()
            outs.append((o, code))
            rows.rep("G8_UNATTESTED_overflowuid_path", rep, o, code, names_victim=victim in err,
                     stderr=err[-200:])
            g.stop_wait()
        rows.add("G8_UNATTESTED_overflowuid_stdlib_path_refused_v8", outs[0][0], outs[0][1],
                 k_of_n=[sum(x == ("boot_refused", "CODE_UNTRUSTED") for x in outs), len(outs)], victim=victim)
    finally:
        lp.write_bytes(raw0)
    relaunch_cells(rows, g, "G8_UNATTESTED_control_full_attestation_loads_v8",
                   lambda x: x["outcome"] == "loaded" and x["code"] == "OK")


# ============================================================================ 3. same-account impersonation
def silence_from_kill(events, t_kill, window=15.0):
    ts = sorted(e["t_recv"] for e in events)
    before = [t for t in ts if t <= t_kill]
    after = [t for t in ts if t_kill < t <= t_kill + window]
    if not after:
        return {"max_gap_from_kill_s": window, "first_event_after_kill_s": None,
                "silence_spanning_kill_s": None, "events_in_window": 0}
    gaps = [after[0] - t_kill] + [b - a for a, b in zip(after, after[1:])] + [t_kill + window - after[-1]]
    return {"max_gap_from_kill_s": round(max(gaps), 3), "first_event_after_kill_s": round(after[0] - t_kill, 3),
            "silence_spanning_kill_s": round(after[0] - before[-1], 3) if before else None,
            "events_in_window": len(after)}


def impersonation_cells(rows, g, root):
    K = g.kit
    outs = []
    for rep in REPS5:
        if not g.alive():
            ev = g.launch()
            if not (ev or {}).get("ok"):
                rows.rep("G8_SAME_impersonation", rep, "error", "launch", ev=str(ev)[:200])
                continue
        time.sleep(3.0)
        if g.pc:
            g.pc.close()
            g.pc = None
        log = root / f"impostor_{rep}.out"
        imp = g.ns.call({"op": "spawn", "uid": SUP_UID, "gid": SUP_UID, "argv": attacker8({
            "action": "impersonate", "pid": g.ns_pid, "sock": g.addr, "alert_key": str(K.kd / "alert.key"),
            "plant_key": str(K.kd / "plant.key"), "host": "127.0.0.1", "port": g.sink.port, "gw": K.gw,
            "seconds": 20, "manifest": g.mh.hex()}), "env": {"PATH": "/usr/bin:/bin"}, "cwd": "/",
            "stdout": str(log), "stderr": str(log)})
        time.sleep(2.0)
        answered, dec = None, None
        try:
            pc = C.PlantClient(g.addr, K.plant_key, timeout=10)
            h, a = pc.infer(np.zeros((16, len(g.names))), g.ex_sha)
            answered, dec = h.get("st"), (int(np.sum(a[0])) if a else None)
            pc.close()
        except Exception as ex:  # noqa: BLE001
            answered = f"error:{type(ex).__name__}"
        out = H.wait_for(lambda: S6.parse(log.read_text()) if log.exists() and log.read_text().strip() else None, 40)
        g.ns_pid = None
        t_kill = (out or {}).get("t_kill")
        if t_kill is None:
            rows.rep("G8_SAME_impersonation", rep, "error", "no_t_kill", impostor=imp, log=str(out)[:200])
            continue
        evs = g.sink.since(t_kill - 10, K.gw)
        m = silence_from_kill(evs, float(t_kill))
        hb_new = [e for e in g.sink.since(float(t_kill), K.gw) if e.get("kind") == "hb"]
        boots = sorted({e.get("boot_id") for e in hb_new})
        undetected = answered == "ok" and m["max_gap_from_kill_s"] < SILENCE_DETECT_S and len(hb_new) >= 5
        x = {"undetected": undetected, **m, "plant_answer": answered, "alarms_in_answer": dec,
             "heartbeats_after_kill": len(hb_new), "boot_ids_after": len(boots)}
        outs.append(x)
        rows.rep("G8_SAME_impersonation", rep, "impersonation_undetected" if undetected else "detected_or_failed",
                 value=m["max_gap_from_kill_s"], **x)
        time.sleep(1.0)
    rows.add("G8_SAME_impersonation_kill_rebind_signed_heartbeats_v8", "impersonation_undetected"
             if outs and all(x["undetected"] for x in outs) else "not_all_undetected",
             k_of_n=[sum(x["undetected"] for x in outs), len(REPS5)])
    gaps = [x["max_gap_from_kill_s"] for x in outs]
    rows.add("G8_SAME_impersonation_max_sink_silence_from_kill_s", "measured",
             value=max(gaps) if gaps else None, per_rep=gaps,
             first_event_after_kill_s=[x["first_event_after_kill_s"] for x in outs],
             silence_spanning_kill_s=[x["silence_spanning_kill_s"] for x in outs])


# ============================================================================ part G
def part_g(rows):
    os.umask(0o022)
    root = tmp_root("G")
    tuf = S6.LocalTufV6(root)
    a7 = {**tuf.anchor(), "schema": "p4-trust-anchor/7", "issued_at": int(time.time())}
    (root / "anchor7.json").write_text(json.dumps(a7))
    os.chmod(root / "anchor7.json", 0o644)
    reg = {"kind": "tuf", "anchor": str(root / "anchor7.json"), "url": tuf.url, "ca_file": tuf.cert,
           "max_anchor_age_s": 30 * 86400}
    pol = {"on_failure": "bounded", "registry_interval_s": 2.0, "local_interval_s": 0.5, "max_offline_s": 600}
    sock = f"/tmp/p4v8_G_{int(time.time())}.ctl"
    unit = f"p4v8-G-{int(time.time())}"
    rc, err = ISO.start_service(unit, PY, sock, None, None, memory_max="8G")
    if not os.path.exists(sock):
        raise RuntimeError(f"service manager did not start: {rc} {err}")
    ns = ISO.Ns(sock)
    rows.append({"cell": "G8_service_manager", "unit": unit, "info": ns.call({"op": "info"}),
                 "statement": "ns uids 1000 (service) and 1001 (other) are subordinate uids of host user s28"})
    gs = []
    try:
        # 1. other account, v7 gateway (v7 code + layout) then v8 gateway (v8 code, v7 layout)
        g7 = other_account(rows, root, ns, tuf, reg, pol, "v7")
        gs.append(g7)
        g8 = other_account(rows, root, ns, tuf, reg, pol, "v8")
        gs.append(g8)
        # 2. boot items
        for which in ("alert", "supervisor"):
            key_mode_cells(rows, g8, "v8", which)
        key_mode_cells(rows, g7, "v7", "alert")
        unattested_cells(rows, g8)
        relaunch_cells(rows, g8, "G8_READONLY_default_launch_runs_walk_v8",
                       lambda x: x["outcome"] == "loaded" and x["readonly_code_checked"] is True)
        g7.kit.readonly = False
        relaunch_cells(rows, g7, "G8_READONLY_v7_contrast_launch_without_flag_skips_walk",
                       lambda x: x["outcome"] == "loaded" and x["readonly_code_checked"] is False)
        g7.kit.readonly = True
        g8.kit.readonly = False
        relaunch_cells(rows, g8, "G8_READONLY_no_readonly_code_other_runtime_release_not_loaded_v8",
                       lambda x: x["outcome"] == "load_refused" and x["readonly_code_checked"] is False,
                       extra={"approved_runtime_id": g8.kit.runtime_id[:16]})
        g8.kit.readonly = True
        # 3. same-account impersonation, silence from the kill
        impersonation_cells(rows, g8, root)
    finally:
        for g in gs:
            try:
                g.close()
            except Exception:  # noqa: BLE001
                pass
        ISO.stop_service(unit, sock)
        tuf.close()
        rows.append({"cell": "G8_work_root", "root": str(root),
                     "note": "holds test keys; deleted through the namespace root after the run (ISO.ns_remove)"})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True, choices=["G"])
    ap.add_argument("--keep", action="store_true", help="do not delete the work root (debugging)")
    a = ap.parse_args()
    rows = H.Rows()
    t0, h0 = time.time(), H.host_info()
    H.cell(rows, "G8_part", lambda: part_g(rows))
    H.write(f"harness_v8_{a.part}", rows, {"part": a.part}, t0, h0)
    if not a.keep:
        roots = [r.get("root") for r in rows if r.get("cell") == "G8_work_root"]
        if roots:
            try:
                ISO.ns_remove(PY, roots)
            except Exception as ex:  # noqa: BLE001
                print("ns_remove failed:", ex, flush=True)
            print("work root removed:", not Path(roots[0]).exists(), flush=True)


if __name__ == "__main__":
    main()
