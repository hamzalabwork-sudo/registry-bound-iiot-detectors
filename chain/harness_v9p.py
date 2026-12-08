"""v9 harness on s28 (Linux), parts P (TRIAGE A5 / R3 M3: the plant socket) and C (TRIAGE B12 / R5 M1: cost behind the
same channel). Oracles: runs/v9/EXPECTED_V9.json (expected_v9_P.py, expected_v9_C.py).
  python harness_v9p.py --part P|C [--dev]        (--dev: result under runs/v9/dev/, never a registered file)

P9  Namespace (iso_v6; transient systemd USER service): ns uid 0 = host user s28 (installer / namespace root), ns uid
    1000 = the supervisor's service account, ns uid 1001 = ANOTHER account, ns uid 1002 / gid 1002 = the PLANT account
    and plant group (all three are SUBORDINATE uids of the one host user s28, not separate host accounts). The genuine
    plant (plantpeer_v9.py "plant") runs as 1002 with its own copy of the plant key; v8 part G had no plant account (its
    plant client was the harness = ns uid 0). Registry: local TUF over HTTPS, v7-format anchor (as v8 G).
    Gateways (layout "v7": keys / config owned by the installer, group service, 0440 / 0750):
      v8   : v8 code, provision_v8.service_owner (socket directory 0755), socket 0666 (gateway_v6.serve_plant), 8
             connections, 30-s pre-auth timeout per receive, identity (gateway / boot id / build) in the pre-auth HELLO.
      v9   : v9 code, provision_v9.service_owner with plant_gid 1002 (socket directory 0750, group 1002), configuration
             plant_uids [1002] / plant_gids [1002] / plant_gid 1002; supervisor started by the namespace root through
             setpriv --reuid 1000 --regid 1000 --groups 1002 (= SupplementaryGroups=plant, needed for the socket chown).
             Defaults left as shipped: socket 0660, total cap 8, per-peer cap 4, plant_auth_timeout_s 2.
      v9mis: as v9, then DELIBERATELY MIS-PROVISIONED after the launch by the namespace root: socket directory 0755 and
             socket 0666 (any local account passes DAC) -> the SO_PEERCRED allow-list is the only layer left.
    Attacks (another account): connect; read the pre-auth frame; HOLD 8 unauthenticated connections (once, or re-opened
    at once when the server closes one = repeated holds; or slow-loris: one byte every 10 s); flood (connect + close).
    Plant (1002): connect + authenticate + infer one REAL X-IIoTID test row, retrying every 0.2 s -> time to served.
C9  Cost on v9 code, five modes behind ONE load generator process (harness_v9p.py --load-worker; torch threads 2 /
    interop 1 and the supervisor configuration's OMP / MKL environment in every process):
      bare_inproc  : det.decide(row) in the load process (v8's "bare")
      bare_channel : bare_server_v9.py (same verified release, same verify path, same threads / env) over the v9
                     plant channel (PlantClient v9: nonce-only HELLO, MAC'd AUTH, MAC'd frames)
      secure_off   : v9 supervisor (PRODUCTION image), per-batch hash OFF, range check OFF
      secure_hash  : per-batch hash ON
      secure_range : "weight_range_check": true (hash OFF)
    Supervisors: same account as the harness (no namespace), --no-readonly-code with the matching runtime id (v8 C
    convention). All five servers stay up for the whole part (identical background in every block). INTERLEAVED: per
    round, the (mode, rate) blocks in a seeded random order (random.Random(SEED_ORDER + round)); rounds 5; block = 2 s
    warm-up + 15 s; rates 10 / 50 (registered) and 200 (descriptive); open-loop Poisson arrivals, one row per request,
    one connection per block (handshake outside the timed window), latency = completion - scheduled arrival; arrivals
    and rows of a round are identical across modes (seed from round and rate only). 2,000 real X-IIoTID test rows
    (seed 9, as v8). Per block: load average + other users' CPU (ps) before / after, uptime string, the server's CPU
    seconds and RSS, the RSS of every process, the supervisor's own counters (t_pre_s / t_decide_s / t_post_s / infer_n,
    batch_hash_s, range_check_s) as deltas over the block. Cell values: median over the 5 rounds of the PAIRED per-round
    p50 differences (both blocks of a pair ran in the same round).
"""
import argparse
import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
PY = str(Path(sys.executable))
SUP_UID, OTHER_UID, PLANT_UID = 1000, 1001, 1002
SMOKE = bool(os.environ.get("P4_SMOKE"))
REPS5 = [1, 2, 3, 4, 5] if not SMOKE else [1]
WORK_P = Path.home() / "certus" / "paper4" / "v9" / "work_p"
WORK_C = Path.home() / "certus" / "paper4" / "v9" / "work_c"
HOLD_V8_S, HOLD_V8_PLANT_DEADLINE = 42.0, 38.0         # one hold of 8 slots (v8 pre-auth timeout 30 s)
REHOLD_V8_S, REHOLD_V8_PLANT_DEADLINE = 72.0, 65.0     # repeated holds: > 2 pre-auth timeouts
SLOW_V8_S, SLOW_V8_PLANT_DEADLINE, SLOW_TRICKLE_S = 48.0, 44.0, 10.0
HOLD_V9_S, HOLD_V9_PLANT_DEADLINE = 15.0, 10.0
SERVED_FAST_S = 2.0                                    # "served" in a v9 cell = first infer answered within 2 s
LOCKED_MIN_S = 20.0                                    # "locked out" in a v8 hold cell = not served for >= 20 s
CONTROL_ATTACKS = ["read_supervisor_key", "read_alert_key", "read_plant_key", "read_config", "procmem_read",
                   "ptrace_attach", "signal_kill"]
# ---- part C
C_MODES = ["bare_inproc", "bare_channel", "secure_off", "secure_hash", "secure_range"]
C_RATES_REG, C_RATES = [10, 50], [10, 50, 200]
C_ROUNDS, C_BLOCK_S, C_WARM_S = 5, 15.0, 2.0
C_SEED_ORDER, C_SEED_ARRIVALS = 99100, 99000
if SMOKE:
    C_ROUNDS, C_BLOCK_S, C_WARM_S = 1, 3.0, 1.0
DEV_SEED_SHIFT = 0                                     # --dev: arrival / order seeds shifted (development seeds)
DEV = False


def _imports():
    global np, C6, C9, F, H, H8, ISO, S6, gateway_key
    import numpy as np  # noqa: F811
    import channel_v6 as C6  # noqa: F811
    import channel_v9 as C9  # noqa: F811
    import formats_v6 as F  # noqa: F811
    import harness_v6s as S6  # noqa: F811
    import harness_v8_common as H8  # noqa: F811
    import harness_v9_common as H  # noqa: F811
    import iso_v6 as ISO  # noqa: F811
    from manifest import gateway_key  # noqa: F811


def tmp_root(work, tag):
    for p in (work.parent.parent, work.parent, work):      # ~/certus/paper4/v9/<work>: traversable by the ns uids
        p.mkdir(parents=True, exist_ok=True)
    os.chmod(work.parent, 0o755)
    os.chmod(work, 0o755)
    r = work / f"p4v9_{tag}_{int(time.time() * 1000)}"
    r.mkdir(mode=0o755)
    os.chmod(r, 0o755)
    return r


def real_rows_any(names, n_each, seed):
    from harness_v8m import real_rows
    return real_rows(names, n_each=n_each, seed=seed)


# ============================================================================ namespace peers
def peer_cmd(action):
    return [PY, "-I", str(HERE / "plantpeer_v9.py"), json.dumps(action)]


def _last_json(text, prefix=None):
    for ln in reversed(text.strip().splitlines()):
        if prefix is not None:
            if ln.startswith(prefix):
                try:
                    return json.loads(ln[len(prefix):])
                except ValueError:
                    return None
            continue
        if ln.startswith("{"):
            try:
                return json.loads(ln)
            except ValueError:
                continue
    return None


def peer_run(ns, uid, action, timeout=120):
    r = ns.call({"op": "run", "uid": uid, "gid": uid, "argv": peer_cmd(action), "timeout": timeout})
    if "stdout" not in r:
        return {"result": "error", "detail": str(r)[:300]}
    return _last_json(r["stdout"]) or {"result": "error", "stdout": r["stdout"][-300:], "stderr": r.get("stderr",
                                                                                                         "")[-500:]}


def peer_spawn(ns, uid, action, outp):
    r = ns.call({"op": "spawn", "uid": uid, "gid": uid, "argv": peer_cmd(action), "env": {"PATH": "/usr/bin:/bin"},
                 "cwd": "/", "stdout": str(outp), "stderr": str(outp)})
    return r.get("pid")


def wait_file_json(outp, prefix, timeout):
    t_end = time.time() + timeout
    while time.time() < t_end:
        try:
            txt = Path(outp).read_text()
        except OSError:
            txt = ""
        j = _last_json(txt, prefix) if prefix else None
        if prefix is None:
            for ln in reversed(txt.strip().splitlines()):
                if ln.startswith("{") and '"action"' in ln:
                    try:
                        j = json.loads(ln)
                    except ValueError:
                        j = None
                    break
        if j is not None:
            return j
        time.sleep(0.1)
    return None


def ns_sh(ns, cmd, timeout=30):
    return ns.call({"op": "run", "uid": 0, "gid": 0, "argv": ["/bin/sh", "-c", cmd], "timeout": timeout})


class PGw:
    """A provisioned gateway inside the namespace. impl "v8" (provision_v8 / launch_v8, as v8 part G) or "v9"
    (provision_v9 with plant_gid; configuration plant_uids / plant_gids / plant_gid; supervisor with the supplementary
    plant group)."""

    def __init__(self, root, gid, policy, registry, ns, impl):
        self.ns, self.impl = ns, impl
        HH = H if impl == "v9" else H8
        self.root = Path(root) / gid
        self.kit = HH.GatewayKit(self.root, gid, python=PY)
        os.chmod(self.root, 0o755)
        b, mh = self.kit.bundle(self.root / "bundle", policy=policy)
        self.bundle, self.mh = b, mh
        self.sink = C6.SinkReceiver(0, {gid: self.kit.pub}, host="127.0.0.1", log_path=str(self.root / "sink.jsonl"))
        self.names = [r["name"] for r in json.loads((b / "feature_schema.json").read_text())["raw_features"]]
        ex = self.kit.PV.extractor_xiiotid(self.names)
        self.ex_sha = F.extractor_sha256(ex)
        self.sockd = self.root / "sock"
        self.sockd.mkdir(mode=0o755)
        self.addr = str(self.sockd / "plant.sock")
        cfg = {"bundle": str(b), "extractor": ex, "sinks": [["127.0.0.1", self.sink.port]], "plant_address": self.addr,
               "reader": dict(registry), "local_policy": {}, "persist_min_s": 30.0, "gossip_port": None}
        if impl == "v9":
            cfg.update(plant_uids=[PLANT_UID], plant_gids=[PLANT_UID], plant_gid=PLANT_UID)
        self.cfg_path = self.kit.configure(cfg)
        self.state_dir = self.root / "state"
        self.gw = gateway_key(gid)
        self.ns_pid, self.boot_id = None, None
        self.kit.readonly = True
        so = {"key_dir": str(self.kit.kd), "state_dir": str(self.state_dir), "sock_dir": str(self.sockd),
              "install_dir": str(self.kit.inst), "uid": SUP_UID, "gid": SUP_UID, "layout": "v7"}
        if impl == "v9":
            so["plant_gid"] = PLANT_UID
        r = ns.call({"op": "run", "uid": 0, "gid": 0, "argv": [PY, "-I", str(HERE / f"provision_{impl}.py"),
                     "service-owner", json.dumps(so)], "timeout": 120})
        if r.get("rc") != 0:
            raise RuntimeError(f"service-owner failed: {r}")
        # the plant account's own copy of the plant key + real test rows (owner 1002, dir 0700, files 0400)
        self.pd = self.root / "plant"
        self.pd.mkdir(mode=0o700)
        (self.pd / "plant.key").write_bytes(self.kit.plant_key)
        Xr, _t, _i = real_rows_any(self.names, n_each=4, seed=21)
        np.savez(self.pd / "rows.npz", X=Xr)
        for f in self.pd.iterdir():
            os.chmod(f, 0o400)
        r = ns.call({"op": "chown", "path": str(self.pd), "uid": PLANT_UID, "gid": PLANT_UID, "recursive": True})
        if not r.get("ok"):
            raise RuntimeError(f"chown plant dir failed: {r}")

    def launch(self, timeout=180):
        self.t_launch = time.time()
        env = {"PATH": "/usr/bin:/bin", "HOME": "/tmp"}
        if self.impl == "v9":
            argv, uid = ["/usr/bin/setpriv", f"--reuid={SUP_UID}", f"--regid={SUP_UID}", f"--groups={PLANT_UID}",
                         "--", *self.kit.cmd()], 0
        else:
            argv, uid = self.kit.cmd(), SUP_UID
        r = self.ns.call({"op": "spawn", "uid": uid, "gid": uid, "argv": argv, "env": env, "cwd": "/",
                          "stderr": str(self.root / f"sup_{int(time.time() * 1000)}.err")})
        self.ns_pid = r["pid"]
        ok = H.wait_for(lambda: self.sink.since(self.t_launch, self.kit.gw, "load"), timeout)
        if not ok:
            raise RuntimeError(f"no load event: {self.stderr_tail()}")
        rd = H.wait_for(lambda: [e for e in self.sink.since(self.t_launch, self.kit.gw)
                                 if e["code"] == "PLANT_CHANNEL_READY"], 30)
        if not rd:
            raise RuntimeError(f"no PLANT_CHANNEL_READY: {self.stderr_tail()}")
        self.ready_ev = rd[0]
        self.boot_id = rd[0].get("boot_id")
        self.build = rd[0].get("build")
        time.sleep(0.3)
        return ok[0]

    def stderr_tail(self):
        errs = sorted(self.root.glob("sup_*.err"))
        return errs[-1].read_bytes().decode(errors="replace")[-1500:] if errs else ""

    def alive(self):
        return bool(self.ns_pid) and self.ns.call({"op": "alive", "pid": self.ns_pid}).get("alive", False)

    def stop(self):
        if self.ns_pid:
            self.ns.call({"op": "kill", "pid": self.ns_pid, "sig": 9})
            self.ns.call({"op": "wait", "pid": self.ns_pid, "timeout": 10})
            self.ns_pid = None

    def close(self):
        self.stop()
        self.sink.close()

    # ---- peers
    def channel(self):
        return "v9" if self.impl == "v9" else "v6"

    def plant_action(self, deadline_s=10.0, series=False, period_s=0.5):
        return {"action": "plant", "addr": self.addr, "key_file": str(self.pd / "plant.key"),
                "rows": str(self.pd / "rows.npz"), "ex_sha": self.ex_sha, "channel": self.channel(),
                "deadline_s": deadline_s, "retry_s": 0.2, "series": series, "period_s": period_s}

    def plant(self, deadline_s=10.0, series=False, period_s=0.5):
        return peer_run(self.ns, PLANT_UID, self.plant_action(deadline_s, series, period_s),
                        timeout=deadline_s + 60)

    def status(self):
        return peer_run(self.ns, PLANT_UID, {"action": "status", "addr": self.addr, "key_file": str(self.pd /
                                                                                                    "plant.key"),
                                             "channel": self.channel()}, timeout=60)

    def layout(self):
        r = ns_sh(self.ns, f"stat -c '%a %u %g %F' {self.sockd} {self.addr}; grep -E '^(Uid|Gid|Groups):' "
                           f"/proc/{self.ns_pid}/status")
        return r.get("stdout", "")

    def misprovision(self):
        r = ns_sh(self.ns, f"chmod 0755 {self.sockd} && chmod 0666 {self.addr} && stat -c '%a %u %g' {self.sockd} "
                           f"{self.addr}")
        return r.get("rc"), r.get("stdout", "")


def hold_and_plant(g, holder_uid, hold, plant_deadline, tag, rep):
    """Spawn the holder (another account), wait until its initial connections are made, then run the genuine plant
    (retry every 0.2 s). -> (holder READY, holder result, plant result, plant start - holder ready)."""
    outp = g.root.parent / f"peer_{tag}_{rep}_{int(time.time() * 1000)}.out"
    peer_spawn(g.ns, holder_uid, {"action": "hold", "addr": g.addr, **hold}, outp)
    ready = wait_file_json(outp, "READY ", 60)
    if ready is None:
        raise RuntimeError(f"holder not ready: {Path(outp).read_text()[-400:] if Path(outp).exists() else '-'}")
    t_plant = time.time()
    pr = g.plant(deadline_s=plant_deadline)
    res = wait_file_json(outp, None, float(hold.get("seconds", 40)) + 30)
    return ready, res, pr, round(t_plant - ready["t_ready"], 3)


def k_of(outs, want):
    return [sum(o == want for o in outs), len(outs)]


def agg(rows, cell, outs, want, **extra):
    """Aggregate row of a repeated categorical cell: observed = the common outcome (or "mixed")."""
    rows.add(cell, outs[0] if len(set(outs)) == 1 else "mixed", k_of_n=k_of(outs, want), outcomes=outs, **extra)


# ============================================================================ part P: v8 contrast
def part_p_v8(rows, g):
    outs = []
    for rep in REPS5:
        r = g.plant(deadline_s=10)
        o = "served" if r.get("served") and (r.get("t_served_s") or 99) <= SERVED_FAST_S else "not_served"
        outs.append(o)
        rows.rep("P9_v8_control_plant_served", rep, o, value=r.get("t_served_s"), plant=r)
    agg(rows, "P9_v8_control_plant_served", outs, "served")
    outs = []
    for rep in REPS5:
        r = peer_run(g.ns, OTHER_UID, {"action": "connect", "addr": g.addr, "n": 8, "read_s": 1.0})
        c = r.get("counts", {})
        o = "connected_hello" if c.get("connected_hello") == 8 else "other"
        outs.append(o)
        rows.rep("P9_v8_other_connect", rep, o, counts=c)
    agg(rows, "P9_v8_other_account_connects_and_gets_hello", outs, "connected_hello")
    outs = []
    for rep in REPS5:
        r = peer_run(g.ns, OTHER_UID, {"action": "hello", "addr": g.addr, "read_s": 2.0})
        h = r.get("header") or {}
        leaked = [k for k, want in (("gateway", g.kit.gw), ("boot_id", g.boot_id), ("build", g.build))
                  if h.get(k) is not None and h.get(k) == want]
        o = "gateway_boot_build" if len(leaked) == 3 else ("partial:" + ",".join(leaked) if leaked else "none")
        outs.append(o)
        rows.rep("P9_v8_hello_leak", rep, o, header=h, truth={"gateway": g.kit.gw, "boot_id": g.boot_id,
                                                             "build": g.build})
    agg(rows, "P9_v8_pre_auth_hello_reveals_gateway_boot_build", outs, "gateway_boot_build")
    # one hold of 8 slots: plant locked out until the 30-s pre-auth timeout
    outs, vals = [], []
    for rep in REPS5:
        ready, res, pr, lag = hold_and_plant(g, OTHER_UID, {"n": 8, "seconds": HOLD_V8_S, "reopen": False},
                                             HOLD_V8_PLANT_DEADLINE, "v8hold", rep)
        ts = pr.get("t_served_s")
        lock_s = ts if ts is not None else HOLD_V8_PLANT_DEADLINE
        o = "locked_out" if (ts is None or ts >= LOCKED_MIN_S) and ready.get("held_initial") == 8 else \
            ("served" if ts is not None else "other")
        outs.append(o)
        vals.append(lock_s)
        rows.rep("P9_v8_hold8", rep, o, value=lock_s, plant_start_after_ready_s=lag, plant=pr,
                 holder_ready=ready, holder=res)
    agg(rows, "P9_v8_other_hold8_plant_locked_out", outs, "locked_out")
    rows.add("P9_v8_other_hold8_lockout_s", "measured", value=float(np.median(vals)) if vals else None, per_rep=vals)
    # repeated holds (re-open at once): plant never served within 65 s
    outs = []
    for rep in REPS5:
        ready, res, pr, lag = hold_and_plant(g, OTHER_UID, {"n": 8, "seconds": REHOLD_V8_S, "reopen": True},
                                             REHOLD_V8_PLANT_DEADLINE, "v8rehold", rep)
        o = "never_served" if not pr.get("served") and pr.get("attempts", 0) > 0 else \
            ("served" if pr.get("served") else "other")
        outs.append(o)
        rows.rep("P9_v8_rehold8", rep, o, value=pr.get("t_served_s"), plant_start_after_ready_s=lag, plant=pr,
                 holder_ready=ready, holder=res)
    agg(rows, "P9_v8_other_repeated_hold_plant_never_served_65s", outs, "never_served")
    # slow-loris: one byte every 10 s keeps every slot past the 30-s per-receive timeout
    outs = []
    for rep in REPS5:
        ready, res, pr, lag = hold_and_plant(g, OTHER_UID, {"n": 8, "seconds": SLOW_V8_S, "reopen": False,
                                                            "trickle_s": SLOW_TRICKLE_S},
                                             SLOW_V8_PLANT_DEADLINE, "v8slow", rep)
        held = (res or {}).get("still_open_at_end")
        o = "held_past_timeout_plant_never_served" if held == 8 and not pr.get("served") else \
            f"held{held}_served{pr.get('served')}"
        outs.append(o)
        rows.rep("P9_v8_slowloris", rep, o, value=held, plant=pr, holder_ready=ready, holder=res)
    agg(rows, "P9_v8_other_slowloris_holds_past_30s_plant_never_served", outs, "held_past_timeout_plant_never_served")


# ============================================================================ part P: v9 protection + controls
def part_p_v9(rows, g, root):
    rows.append({"cell": "P9_v9_boot", "plant_channel_ready": g.ready_ev.get("detail"), "layout": g.layout()})
    lay = g.layout().split("\n")
    ok_layout = len(lay) >= 2 and lay[0].split()[:3] == ["750", str(SUP_UID), str(PLANT_UID)] and \
        lay[1].split()[0] == "660" and lay[1].split()[2] == str(PLANT_UID)
    rows.add("P9_v9_socket_dir_0750_socket_0660_plant_group", "as_provisioned" if ok_layout else "other",
             layout=lay)
    outs, ids = [], []
    for rep in REPS5:
        r = g.plant(deadline_s=10)
        o = "served" if r.get("served") and (r.get("t_served_s") or 99) <= SERVED_FAST_S else "not_served"
        idn = r.get("identity_after_auth") or {}
        io = "identity_after_auth" if idn.get("gateway") == g.kit.gw and idn.get("boot_id") == g.boot_id and \
            idn.get("build") == g.build else "other"
        outs.append(o)
        ids.append(io)
        rows.rep("P9_v9_control_plant_served", rep, o, value=r.get("t_served_s"), identity=io, plant=r)
    agg(rows, "P9_v9_control_plant_served", outs, "served")
    agg(rows, "P9_v9_identity_sent_macd_after_auth", ids, "identity_after_auth")
    outs = []
    for rep in REPS5:
        r = peer_run(g.ns, OTHER_UID, {"action": "connect", "addr": g.addr, "n": 8, "read_s": 1.0})
        c = r.get("counts", {})
        o = "denied" if c.get("denied") == 8 else "other"
        outs.append(o)
        rows.rep("P9_v9_other_connect", rep, o, counts=c, per=(r.get("per") or [])[:1])
    agg(rows, "P9_v9_other_account_connect_denied", outs, "denied")
    outs = []
    for rep in REPS5:
        r = peer_run(g.ns, PLANT_UID, {"action": "hello", "addr": g.addr, "read_s": 2.0})
        h = r.get("header") or {}
        o = "nonce_only" if r.get("first") == "hello" and set(h) <= {"type", "v", "nonce", "arrays"} else \
            ("identity:" + ",".join(sorted(set(h) & {"gateway", "boot_id", "build"})) if h else str(r.get("first")))
        outs.append(o)
        rows.rep("P9_v9_hello", rep, o, header_keys=sorted(h))
    agg(rows, "P9_v9_pre_auth_hello_nonce_only", outs, "nonce_only")
    outs = []
    for rep in REPS5:
        ready, res, pr, lag = hold_and_plant(g, OTHER_UID, {"n": 8, "seconds": HOLD_V9_S, "reopen": True},
                                             HOLD_V9_PLANT_DEADLINE, "v9hold", rep)
        ts = pr.get("t_served_s")
        o = "served" if ts is not None and ts <= SERVED_FAST_S else "not_served"
        outs.append(o)
        rows.rep("P9_v9_hold8", rep, o, value=ts, plant=pr, holder_ready=ready, holder=res)
    agg(rows, "P9_v9_other_repeated_hold_plant_served", outs, "served")
    # the plant account itself holding slots: per-peer cap 4, pre-auth deadline 2 s
    outs, closes, slow_outs, slow_max = [], [], [], []
    for rep in REPS5:
        outp = root / f"peer_v9cap_{rep}_{int(time.time() * 1000)}.out"
        peer_spawn(g.ns, PLANT_UID, {"action": "hold", "addr": g.addr, "n": 8, "seconds": 6.0, "reopen": False}, outp)
        res = wait_file_json(outp, None, 40) or {}
        fi = res.get("initial_firsts") or []
        o = "capped_at_4" if fi.count("hello") == 4 and fi.count("closed_no_frame") == 4 else \
            f"hello{fi.count('hello')}"
        outs.append(o)
        cl = [x for xs in res.get("closed_after_s") or [] for x in xs if x > 0.5]
        closes.append(float(np.median(cl)) if cl else None)
        rows.rep("P9_v9_plantuid_hold8", rep, o, value=closes[-1], holder=res)
        outp = root / f"peer_v9slow_{rep}_{int(time.time() * 1000)}.out"
        peer_spawn(g.ns, PLANT_UID, {"action": "hold", "addr": g.addr, "n": 4, "seconds": 8.0, "reopen": False,
                                     "trickle_s": 0.5}, outp)
        res = wait_file_json(outp, None, 40) or {}
        cl = [x for xs in res.get("closed_after_s") or [] for x in xs]
        so = "closed_at_deadline" if res.get("still_open_at_end") == 0 and len(cl) == 4 and max(cl) <= 3.0 else \
            f"open{res.get('still_open_at_end')}"
        slow_outs.append(so)
        slow_max.append(max(cl) if cl else None)
        rows.rep("P9_v9_slowloris", rep, so, value=slow_max[-1], holder=res)
        time.sleep(0.5)
    agg(rows, "P9_v9_plant_account_hold8_per_peer_cap_4", outs, "capped_at_4")
    cc = [x for x in closes if x is not None]
    rows.add("P9_v9_pre_auth_close_s", "measured", value=float(np.median(cc)) if cc else None, per_rep=closes)
    agg(rows, "P9_v9_slowloris_closed_at_pre_auth_deadline", slow_outs, "closed_at_deadline", max_close_s=slow_max)
    # descriptive (not registered): the plant account re-holding its own slots vs its own genuine client
    try:
        ready, res, pr, lag = hold_and_plant(g, PLANT_UID, {"n": 8, "seconds": 20.0, "reopen": True}, 15.0,
                                             "v9selfhold", 1)
        rows.append({"cell": "P9D_v9_plant_account_rehold_own_client", "plant": pr, "holder": res,
                     "note": "same uid as the genuine plant: bounded per uid (4 of 8 slots), not prevented"})
    except Exception as ex:  # noqa: BLE001
        rows.append({"cell": "P9D_v9_plant_account_rehold_own_client", "error": str(ex)[:300]})
    # controls: the other-account denials of v8 part G still hold on the v9 gateway
    res = {a: [] for a in CONTROL_ATTACKS}
    import harness_v8s as S8
    for rep in REPS5:
        if not g.alive():
            g.launch()
        pid = g.ns_pid
        K = g.kit
        acts = {"read_supervisor_key": {"action": "read", "path": str(K.kd / "supervisor.key")},
                "read_alert_key": {"action": "read", "path": str(K.kd / "alert.key")},
                "read_plant_key": {"action": "read", "path": str(K.kd / "plant.key")},
                "read_config": {"action": "read", "path": str(g.cfg_path)},
                "procmem_read": {"action": "procmem", "pid": pid}, "ptrace_attach": {"action": "ptrace", "pid": pid},
                "signal_kill": {"action": "signal", "pid": pid, "sig": 9}}
        for tag in CONTROL_ATTACKS:
            r = S8.ns_attack8(g.ns, OTHER_UID, acts[tag])
            res[tag].append(r.get("result"))
            rows.rep(f"P9_v9_other_{tag}", rep, r.get("result"), r.get("errno"))
    for tag in CONTROL_ATTACKS:
        agg(rows, f"P9_v9_other_{tag}_denied", res[tag], "denied")
    rows.add("P9_v9_supervisor_alive_after_attacks", "alive" if g.alive() else "dead")


def part_p_v9mis(rows, g, root):
    rc, st = g.misprovision()
    lay = st.split("\n")
    ok = rc == 0 and len(lay) >= 2 and lay[0].split()[0] == "755" and lay[1].split()[0] == "666"
    rows.add("P9_v9mis_setup_dir_0755_socket_0666", "misprovisioned" if ok else "setup_failed", layout=lay)
    t0 = time.time()
    outs, cnt_outs = [], []
    for rep in REPS5:
        s0 = g.status()
        r = peer_run(g.ns, OTHER_UID, {"action": "connect", "addr": g.addr, "n": 8, "read_s": 1.0})
        time.sleep(0.3)
        s1 = g.status()
        c = r.get("counts", {})
        o = "closed_no_frame" if c.get("connected_closed_no_frame") == 8 else "other"
        outs.append(o)
        d = None
        try:
            d = s1["counters"]["plant_peer_refused"] - s0["counters"]["plant_peer_refused"]
        except (KeyError, TypeError):
            pass
        cnt_outs.append("refused_8" if d == 8 else f"refused_{d}")
        rows.rep("P9_v9mis_other_connect", rep, o, value=d, counts=c)
    agg(rows, "P9_v9mis_other_account_closed_at_accept_no_frame", outs, "closed_no_frame")
    agg(rows, "P9_v9mis_peercred_refusals_counted", cnt_outs, "refused_8")
    al = [e for e in g.sink.since(t0, g.kit.gw) if e.get("code") == "PLANT_PEER_REFUSED"]
    rows.add("P9_v9mis_signed_alert_PLANT_PEER_REFUSED", "alerted" if al and f"uid {OTHER_UID}" in
             al[0].get("detail", "") else "no_alert", detail=al[0].get("detail") if al else None, n_alerts=len(al))
    outs = []
    for rep in REPS5:
        ready, res, pr, lag = hold_and_plant(g, OTHER_UID, {"n": 8, "seconds": HOLD_V9_S, "reopen": True},
                                             HOLD_V9_PLANT_DEADLINE, "v9mishold", rep)
        ts = pr.get("t_served_s")
        o = "served" if ts is not None and ts <= SERVED_FAST_S else "not_served"
        outs.append(o)
        rows.rep("P9_v9mis_hold8", rep, o, value=ts, plant=pr, holder_ready=ready, holder=res)
    agg(rows, "P9_v9mis_other_repeated_hold_plant_served", outs, "served")
    outs = []
    for rep in REPS5:
        outp = root / f"peer_v9misflood_{rep}_{int(time.time() * 1000)}.out"
        peer_spawn(g.ns, OTHER_UID, {"action": "flood", "addr": g.addr, "seconds": 10.0}, outp)
        time.sleep(0.5)
        pr = g.plant(deadline_s=8.0, series=True, period_s=0.5)
        fl = wait_file_json(outp, None, 30) or {}
        o = "all_served" if pr.get("attempts", 0) >= 10 and pr.get("served") == pr.get("attempts") else \
            f"served{pr.get('served')}_of{pr.get('attempts')}"
        outs.append(o)
        rows.rep("P9_v9mis_flood", rep, o, plant=pr, flood=fl)
    agg(rows, "P9_v9mis_other_flood_plant_all_served", outs, "all_served")


def part_p(rows):
    os.umask(0o022)
    root = tmp_root(WORK_P, "P")
    tuf = S6.LocalTufV6(root)
    a7 = {**tuf.anchor(), "schema": "p4-trust-anchor/7", "issued_at": int(time.time())}
    (root / "anchor7.json").write_text(json.dumps(a7))
    os.chmod(root / "anchor7.json", 0o644)
    reg = {"kind": "tuf", "anchor": str(root / "anchor7.json"), "url": tuf.url, "ca_file": tuf.cert,
           "max_anchor_age_s": 30 * 86400}
    pol = {"on_failure": "bounded", "registry_interval_s": 2.0, "local_interval_s": 0.5, "max_offline_s": 600}
    sock = f"/tmp/p4v9_P_{int(time.time())}.ctl"
    unit = f"p4v9-P-{int(time.time())}"
    rc, err = ISO.start_service(unit, PY, sock, None, None, memory_max="8G")
    if not os.path.exists(sock):
        raise RuntimeError(f"service manager did not start: {rc} {err}")
    ns = ISO.Ns(sock)
    rows.append({"cell": "P9_service_manager", "unit": unit, "info": ns.call({"op": "info"}),
                 "statement": "ns uids 1000 (service), 1001 (other), 1002 (plant, gid 1002 = plant group) are "
                              "subordinate uids of host user s28"})
    gs = []
    try:
        for impl, gid in (("v8", "p9-v8"), ("v9", "p9-v9"), ("v9", "p9-v9mis")):
            g = PGw(root, gid, pol, reg, ns, impl)
            tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
            gs.append(g)
        g8, g9, g9m = gs
        # development only: P4_P_SECTIONS=v9,v9mis runs a subset (registered runs and smokes: all three)
        secs = os.environ.get("P4_P_SECTIONS", "v8,v9,v9mis").split(",") if DEV else ["v8", "v9", "v9mis"]
        for sec, g, fn in (("v8", g8, lambda: part_p_v8(rows, g8)), ("v9", g9, lambda: part_p_v9(rows, g9, root)),
                           ("v9mis", g9m, lambda: part_p_v9mis(rows, g9m, root))):
            if sec not in secs:
                continue
            try:
                g.launch()
            except Exception as ex:  # noqa: BLE001
                rows.add(f"P9_{sec}_section", "error", type(ex).__name__, error=str(ex)[:900])
                continue
            H.cell(rows, f"P9_{sec}_section", fn)
            g.stop()
    finally:
        for g in gs:
            try:
                g.close()
            except Exception:  # noqa: BLE001
                pass
        ISO.stop_service(unit, sock)
        try:
            os.unlink(sock)
        except OSError:
            pass
        tuf.close()
        rows.append({"cell": "P9_work_root", "root": str(root),
                     "note": "holds test keys; deleted through the namespace root after the run (ISO.ns_remove)"})


# ============================================================================ part C
def open_loop_lat(send, X, rate, dur, warm, seed):
    """Poisson arrivals at `rate` rows/s, one row per request, sequential sender; -> (metrics, latencies ms)."""
    import numpy as np
    rng = np.random.default_rng(seed)
    lat, ok, err = [], 0, 0
    t0 = time.perf_counter()
    t_sched, i, first, last_done = t0, 0, None, t0
    t_end = t0 + warm + dur
    while True:
        t_sched += float(rng.exponential(1.0 / rate))
        if t_sched > t_end:
            break
        now = time.perf_counter()
        if now < t_sched:
            time.sleep(t_sched - now)
        elif now - t_sched > 10.0:
            break
        try:
            good = send(X[i % len(X):i % len(X) + 1])
        except Exception:  # noqa: BLE001
            good = False
        done = time.perf_counter()
        i += 1
        if t_sched >= t0 + warm:
            if first is None:
                first = t_sched
            if good:
                ok += 1
                lat.append((done - t_sched) * 1e3)
            else:
                err += 1
            last_done = done
    span = max(1e-9, last_done - (first if first is not None else t0))
    q = (lambda p: float(np.percentile(lat, p))) if lat else (lambda p: None)
    return {"offered": rate, "ok": ok, "errors": err, "throughput": round(ok / span, 2) if ok else 0.0,
            "p50_ms": q(50), "p95_ms": q(95), "p99_ms": q(99), "span_s": round(span, 2),
            "saturated": bool(ok / span < 0.9 * rate) if ok else True}, lat


def rss_kb(pid):
    try:
        for ln in open(f"/proc/{pid}/status"):
            if ln.startswith("VmRSS:"):
                return int(ln.split()[1])
    except (OSError, TypeError):
        return None
    return None


def load_worker():
    """Separate process: the load generator for every mode (and the in-process detector of bare_inproc)."""
    import resource

    import numpy as np
    import torch
    torch.set_num_threads(2)
    try:
        torch.set_num_interop_threads(1)
    except RuntimeError:
        pass
    import channel_v9 as C9
    import formats_v6 as F
    det, X = None, None
    for ln in sys.stdin:
        cmd = json.loads(ln)
        try:
            if cmd["cmd"] == "init":
                sys.path.append(cmd["code_dir"])          # model library (p4common / p4models) of the installation
                _v, det = F.verify_bundle_v6(Path(cmd["bundle"]), cmd["runtime_id"], cmd["model_code"])
                X = np.load(cmd["rows"])["X"]
                det.decide(X[:8])
                out = {"ok": True, "pid": os.getpid(), "threads": torch.get_num_threads(),
                       "interop": torch.get_num_interop_threads(), "rss_kb": rss_kb(os.getpid())}
            elif cmd["cmd"] == "block":
                pc = None
                if cmd["mode"] == "bare_inproc":
                    def send(x):
                        det.decide(x)
                        return True
                else:
                    pc = C9.PlantClient(cmd["addr"], bytes.fromhex(cmd["key_hex"]), timeout=30)

                    def send(x, pc=pc):
                        h, _ = pc.infer(x, cmd["ex_sha"])
                        return h.get("st") == "ok"
                send(X[:1])
                r0 = resource.getrusage(resource.RUSAGE_SELF)
                w0 = time.perf_counter()
                m, lat = open_loop_lat(send, X, cmd["rate"], cmd["dur"], cmd["warm"], cmd["seed"])
                r1 = resource.getrusage(resource.RUSAGE_SELF)
                m["sender_cpu_frac"] = round(((r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime)) /
                                             (time.perf_counter() - w0), 3)
                if pc is not None:
                    pc.close()
                out = {"ok": True, "m": m, "lat": [round(x, 4) for x in lat], "rss_kb": rss_kb(os.getpid())}
            elif cmd["cmd"] == "exit":
                break
            else:
                out = {"ok": False, "error": "unknown command"}
        except Exception as ex:  # noqa: BLE001
            import traceback
            out = {"ok": False, "error": f"{type(ex).__name__}: {ex} {traceback.format_exc()[-600:]}"}
        print("P4LW " + json.dumps(out), flush=True)


class LoadWorker:
    def __init__(self, env):
        self.p = subprocess.Popen([PY, str(HERE / "harness_v9p.py"), "--load-worker"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=str(HERE))

    def call(self, cmd):
        self.p.stdin.write(json.dumps(cmd) + "\n")
        self.p.stdin.flush()
        while True:
            ln = self.p.stdout.readline()
            if not ln:
                raise RuntimeError(f"load worker died: {self.p.stderr.read()[-800:]}")
            if ln.startswith("P4LW "):
                out = json.loads(ln[5:])
                if not out.get("ok"):
                    raise RuntimeError(f"load worker: {out.get('error')}")
                return out

    def close(self):
        try:
            self.call({"cmd": "exit"})
        except Exception:  # noqa: BLE001
            pass
        try:
            self.p.kill()
        except Exception:  # noqa: BLE001
            pass


class GwC:
    """A provisioned v9 supervisor launched by this harness (same account, no namespace; --no-readonly-code with the
    matching runtime id, as v8 part C)."""

    def __init__(self, root, gid, policy, registry, extra):
        self.ns, self.pc, self.ns_pid = None, None, None
        self.kit = H.GatewayKit(Path(root) / gid, gid, python=PY, build="production")
        self.kit.readonly = False
        self.kit.runtime_id = self.kit.PV._runtime_id_for(self.kit.lock, None, PY, self.kit.inst, False)
        self.root = Path(root) / gid
        os.chmod(self.root, 0o755)
        b, mh = self.kit.bundle(self.root / "bundle", policy=policy)
        self.bundle, self.mh = b, mh
        self.sink = C6.SinkReceiver(0, {gid: self.kit.pub}, host="127.0.0.1", log_path=str(self.root / "sink.jsonl"))
        self.names = [r["name"] for r in json.loads((b / "feature_schema.json").read_text())["raw_features"]]
        ex = self.kit.PV.extractor_xiiotid(self.names)
        self.ex_sha = F.extractor_sha256(ex)
        self.sockd = self.root / "sock"
        self.sockd.mkdir(mode=0o755)
        self.addr = str(self.sockd / "plant.sock")
        cfg = {"bundle": str(b), "extractor": ex, "sinks": [["127.0.0.1", self.sink.port]], "plant_address": self.addr,
               "reader": dict(registry), "local_policy": {}, "persist_min_s": 30.0, "gossip_port": None, **extra}
        self.cfg_path = self.kit.configure(cfg)
        self.gw = gateway_key(gid)

    def launch(self):
        self.t_launch = time.time()
        self.kit.launch(detach=False)
        ok = H.wait_for(lambda: self.sink.since(self.t_launch, self.kit.gw, "load"), 180)
        if not ok:
            raise RuntimeError(f"no load event: {self.kit.stderr_tail()}")
        H.wait_for(lambda: os.path.exists(self.addr), 30)
        time.sleep(0.3)
        return ok[0]

    def status(self):
        try:
            pc = C9.PlantClient(self.addr, self.kit.plant_key, timeout=10)
            st = pc.call("status")[0]["status"]
            pc.close()
            return st
        except Exception:  # noqa: BLE001
            return None

    def close(self):
        self.kit.stop()
        self.sink.close()


def bare_status(addr, key):
    try:
        pc = C9.PlantClient(addr, key, timeout=10)
        st = pc.call("status")[0]["status"]
        pc.close()
        return st
    except Exception:  # noqa: BLE001
        return None


def part_c(rows):
    from harness_v8m import host_load, proc_cpu, real_rows
    root = tmp_root(WORK_C, "C")
    tuf = S6.LocalTufV6(root)
    (root / "anchor.json").write_text(json.dumps(tuf.anchor()))
    reg = {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": tuf.url, "ca_file": tuf.cert}
    pol = {"on_failure": "bounded", "registry_interval_s": 10.0, "local_interval_s": 1.0, "max_offline_s": 3600}
    gws, bare, lw = {}, None, None
    rows.append({"cell": "C9_work_root", "root": str(root), "note": "holds test keys; deleted after the run"})
    try:
        for mode, extra in (("secure_off", {}), ("secure_hash", {"batch_hash": True}),
                            ("secure_range", {"weight_range_check": True})):
            g = GwC(root, f"c9-{mode.replace('_', '-')}", pol, reg, extra)
            tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
            gws[mode] = g
        for g in gws.values():
            g.launch()
            H.wait_for(lambda g=g: (g.status() or {}).get("state") == "RUNNING", 90)
        g0 = gws["secure_off"]
        Xr, _truth, info = real_rows(g0.names, n_each=1000, seed=9)
        rp = root / "rows.npz"
        np.savez(rp, X=Xr)
        mc = json.loads((g0.bundle / "manifest.json").read_text())["model_code"]
        env = {"PATH": "/usr/bin:/bin", "HOME": str(root), **g0.kit.cfg.get("env", {})}
        # bare server: the SAME release (secure_off's bundle) through the supervisor's verify path
        bd = root / "bare"
        bd.mkdir(mode=0o700)
        bkey = os.urandom(32)
        (bd / "plant.key").write_bytes(bkey)
        os.chmod(bd / "plant.key", 0o600)
        baddr = str(bd / "bare.sock")
        barg = {"bundle": str(g0.bundle), "runtime_id": g0.kit.runtime_id, "model_code": mc, "addr": baddr,
                "key_file": str(bd / "plant.key"), "threads": g0.kit.cfg.get("threads", 2),
                "interop_threads": g0.kit.cfg.get("interop_threads", 1), "code_dir": str(g0.kit.inst)}
        bout = open(bd / "bare.out", "w")
        bare = subprocess.Popen([PY, str(HERE / "bare_server_v9.py"), json.dumps(barg)], stdout=bout,
                                stderr=subprocess.STDOUT, env=env, cwd=str(HERE))
        bready = wait_file_json(bd / "bare.out", "P4BARE_READY ", 120)
        if bready is None:
            raise RuntimeError(f"bare server not ready: {(bd / 'bare.out').read_text()[-800:]}")
        lw = LoadWorker(env)
        lwi = lw.call({"cmd": "init", "bundle": str(g0.bundle), "runtime_id": g0.kit.runtime_id, "model_code": mc,
                       "rows": str(rp), "code_dir": str(g0.kit.inst)})
        target = {"bare_channel": (baddr, bkey, bare.pid)}
        for m, g in gws.items():
            target[m] = (g.addr, g.kit.plant_key, g.kit.pid)
        pids = {"load_worker": lwi["pid"], "bare_server": bare.pid, **{m: g.kit.pid for m, g in gws.items()}}
        rows.append({"cell": "C9_setup", "rows": info, "modes": C_MODES, "rates": C_RATES, "rates_registered":
                     C_RATES_REG, "rounds": C_ROUNDS, "block_s": C_BLOCK_S, "warm_s": C_WARM_S, "policy": pol,
                     "env": g0.kit.cfg.get("env"), "threads": 2, "interop_threads": 1, "bare_ready": bready,
                     "load_worker": lwi, "pids": pids, "seed_order": C_SEED_ORDER + DEV_SEED_SHIFT,
                     "seed_arrivals": C_SEED_ARRIVALS + DEV_SEED_SHIFT, "host": H.host_info()})
        blocks = {}
        lat_all = {}
        for rnd in range(1, C_ROUNDS + 1):
            order = [(m, r) for r in C_RATES for m in C_MODES]
            random.Random(C_SEED_ORDER + DEV_SEED_SHIFT + rnd).shuffle(order)
            for pos, (mode, rate) in enumerate(order):
                seed = C_SEED_ARRIVALS + DEV_SEED_SHIFT + 1000 * rnd + rate
                hb = host_load()
                up0 = subprocess.run(["uptime"], capture_output=True, text=True).stdout.strip()
                srv_pid = None if mode == "bare_inproc" else target[mode][2]
                key = None if mode == "bare_inproc" else target[mode][1]
                st0 = None
                if mode in gws:
                    st0 = (gws[mode].status() or {}).get("counters", {})
                elif mode == "bare_channel":
                    st0 = (bare_status(baddr, bkey) or {}).get("counters", {})
                c0 = proc_cpu(srv_pid) if srv_pid else None
                w0 = time.perf_counter()
                out = lw.call({"cmd": "block", "mode": mode, "addr": None if mode == "bare_inproc" else target[mode][0],
                               "key_hex": key.hex() if key else None, "ex_sha": g0.ex_sha, "rate": rate,
                               "dur": C_BLOCK_S, "warm": C_WARM_S, "seed": seed})
                wall = time.perf_counter() - w0
                c1 = proc_cpu(srv_pid) if srv_pid else None
                st1 = None
                if mode in gws:
                    st1 = (gws[mode].status() or {}).get("counters", {})
                elif mode == "bare_channel":
                    st1 = (bare_status(baddr, bkey) or {}).get("counters", {})
                m = out["m"]
                internal = {}
                if st0 is not None and st1 is not None:
                    n = (st1.get("infer_n", 0) or 0) - (st0.get("infer_n", 0) or 0)
                    for k in ("t_pre_s", "t_decide_s", "t_post_s", "batch_hash_s", "range_check_s", "t_handler_s"):
                        if k in st1:
                            internal[k.replace("_s", "_ms_per_req")] = round(
                                ((st1.get(k) or 0) - (st0.get(k) or 0)) / n * 1e3, 4) if n > 0 else None
                    internal["infer_n"] = n
                    if "unavailable" in st1:
                        internal["unavailable"] = st1.get("unavailable", 0) - st0.get("unavailable", 0)
                blk = dict(m, mode=mode, rate=rate, round=rnd, pos=pos, seed=seed, wall_s=round(wall, 2),
                           server_cpu_frac=round((c1 - c0) / wall, 3) if c0 is not None and c1 is not None else None,
                           internal=internal, host_before=hb, host_after=host_load(), uptime_before=up0,
                           rss_kb={k: rss_kb(p) for k, p in pids.items()}, load_worker_rss_kb=out.get("rss_kb"))
                blocks[(mode, rate, rnd)] = blk
                lat_all.setdefault((mode, rate), []).extend(out["lat"])
                rows.rep(f"C9_{mode}_{rate}", rnd, "measured", value=m.get("p50_ms"), **blk)
        od = Path(os.environ["P4_BLIND"]) if H.BLIND else (H.RUNS / "dev" if DEV else H.RUNS)
        od.mkdir(parents=True, exist_ok=True)
        lp = od / (f"harness_v9_C_latencies{'_dev_' + str(int(time.time())) if DEV else ''}.npz")
        np.savez_compressed(lp, **{f"{m}_{r}": np.asarray(v) for (m, r), v in lat_all.items()})
        rows.append({"cell": "C9_latency_file", "path": str(lp.name)})
        # ---- summaries (pooled percentiles + median of block p50s) per mode / rate
        summ = {}
        for (mode, rate), lat in sorted(lat_all.items()):
            bl = [blocks[(mode, rate, k)] for k in range(1, C_ROUNDS + 1) if (mode, rate, k) in blocks]
            p50s = [b["p50_ms"] for b in bl if b.get("p50_ms") is not None]
            ints = {}
            for k in ("t_pre_ms_per_req", "t_decide_ms_per_req", "t_post_ms_per_req", "batch_hash_ms_per_req",
                      "range_check_ms_per_req", "t_handler_ms_per_req"):
                v = [b["internal"].get(k) for b in bl if b["internal"].get(k) is not None]
                if v:
                    ints[k] = float(np.median(v))
            rss = {k: float(np.median([b["rss_kb"][k] for b in bl if b["rss_kb"].get(k)]))
                   for k in pids if any(b["rss_kb"].get(k) for b in bl)}
            la = [b["host_before"]["loadavg"][0] for b in bl]
            summ[(mode, rate)] = s = {
                "mode": mode, "rate": rate, "n_requests": len(lat),
                "pooled_p50_ms": float(np.percentile(lat, 50)) if lat else None,
                "pooled_p95_ms": float(np.percentile(lat, 95)) if lat else None,
                "pooled_p99_ms": float(np.percentile(lat, 99)) if lat else None,
                "median_block_p50_ms": float(np.median(p50s)) if p50s else None,
                "block_p50_ms": p50s, "block_p99_ms": [b["p99_ms"] for b in bl],
                "saturated_blocks": sum(b["saturated"] for b in bl), "errors": sum(b["errors"] for b in bl),
                "server_cpu_frac": [b["server_cpu_frac"] for b in bl], "internal_median": ints,
                "rss_kb_median": rss, "loadavg1_before": la}
            rows.append({"cell": f"C9_summary_{mode}_{rate}", **s})

        def paired(a, b, rate):
            d = [blocks[(a, rate, k)]["p50_ms"] - blocks[(b, rate, k)]["p50_ms"] for k in range(1, C_ROUNDS + 1)
                 if (a, rate, k) in blocks and (b, rate, k) in blocks and blocks[(a, rate, k)]["p50_ms"] is not None
                 and blocks[(b, rate, k)]["p50_ms"] is not None]
            return (round(float(np.median(d)), 4) if d else None), [round(x, 4) for x in d]
        for rate in C_RATES:
            reg_ = rate in C_RATES_REG
            pfx = "C9" if reg_ else "C9D"
            for name, a, b in (("channel_minus_inproc", "bare_channel", "bare_inproc"),
                               ("secure_minus_channel", "secure_off", "bare_channel"),
                               ("secure_minus_inproc", "secure_off", "bare_inproc"),
                               ("hash_minus_off", "secure_hash", "secure_off"),
                               ("range_minus_off", "secure_range", "secure_off")):
                v, per = paired(a, b, rate)
                rows.add(f"{pfx}_{name}_p50_ms_{rate}", "measured", value=v, per_round=per,
                         pooled_a=summ.get((a, rate), {}).get("pooled_p50_ms"),
                         pooled_b=summ.get((b, rate), {}).get("pooled_p50_ms"))
            si = summ.get(("secure_off", rate), {}).get("internal_median", {})
            chk = None if "t_pre_ms_per_req" not in si else round(si["t_pre_ms_per_req"] + si["t_post_ms_per_req"], 4)
            rows.add(f"{pfx}_secure_off_internal_checks_ms_{rate}", "measured", value=chk, internal=si)
            rows.add(f"{pfx}_secure_off_internal_decide_ms_{rate}", "measured", value=si.get("t_decide_ms_per_req"),
                     bare_server_decide=summ.get(("bare_channel", rate), {}).get("internal_median", {})
                     .get("t_decide_ms_per_req"))
        rss = {k: rss_kb(p) for k, p in pids.items()}
        rows.append({"cell": "C9_rss_kb_end", **rss})
        sup = [rss[m] for m in gws if rss.get(m)]
        rows.add("C9_supervisor_rss_minus_bare_server_mb", "measured",
                 value=round((float(np.median(sup)) - rss["bare_server"]) / 1024, 1) if sup and rss.get("bare_server")
                 else None, rss_kb=rss)
    finally:
        if lw is not None:
            lw.close()
        if bare is not None:
            bare.kill()
        for g in gws.values():
            try:
                g.close()
            except Exception:  # noqa: BLE001
                pass
        tuf.close()


def main():
    global DEV_SEED_SHIFT, DEV, C_ROUNDS, C_BLOCK_S
    if len(sys.argv) > 1 and sys.argv[1] == "--load-worker":
        return load_worker()
    _imports()
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True, choices=["P", "C"])
    ap.add_argument("--dev", action="store_true", help="development run: result under runs/v9/dev/, dev seeds")
    ap.add_argument("--keep", action="store_true", help="do not delete the work root (debugging)")
    a = ap.parse_args()
    if a.dev:
        DEV_SEED_SHIFT, DEV = 500, True
        C_ROUNDS = int(os.environ.get("P4_C_ROUNDS", C_ROUNDS))          # development only: shorter C runs
        C_BLOCK_S = float(os.environ.get("P4_C_BLOCK_S", C_BLOCK_S))
    rows = H.Rows()
    t0, h0 = time.time(), H.host_info()
    if a.part == "P":
        H.cell(rows, "P9_part", lambda: part_p(rows))
    else:
        H.cell(rows, "C9_part", lambda: part_c(rows))
    name = f"harness_v9_{a.part}" if not a.dev else f"dev/harness_v9_{a.part}_dev_{int(t0)}"
    H.write(name, rows, {"part": a.part, "dev": a.dev, "smoke": SMOKE}, t0, h0)
    if not a.keep:
        roots = [r.get("root") for r in rows if r.get("cell") in ("P9_work_root", "C9_work_root")]
        if roots:
            if a.part == "P":
                try:
                    ISO.ns_remove(PY, roots)
                except Exception as ex:  # noqa: BLE001
                    print("ns_remove failed:", ex, flush=True)
            else:
                import shutil
                for r in roots:
                    shutil.rmtree(r, ignore_errors=True)
            print("work root removed:", not Path(roots[0]).exists(), flush=True)


if __name__ == "__main__":
    main()
