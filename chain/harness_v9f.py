"""v9 harness on s28 (Linux), part F (R9 M3 / M4 / M5, minor 1): weight RANGE CHECK vs PER-BATCH HASH - cost and
detection - on the SERVED 25-feature X-IIoTID network-only release. Oracles: runs/v9/EXPECTED_V9.json (expected_v9_F.py).
  python harness_v9f.py --part F                 -> runs/v9/harness_v9_F.json
  (internal) python harness_v9f.py --cost-worker '<json>'

Release: runs/v8/detector/export_xiiotid_netonly_v8_stream (tau 0xbeeaf7e9; relations_xiiotid_netonly_v8.json; the
release harness_v8b registered on PureChain and served), bundled with provision_v9.make_bundle_v6 for each gateway.
Live rows: runs/v8/detector/e2e_rows_xiiotid_netonly_v8.npz (100 attack + 100 benign rows of the split-clean TEST
stream, seed 11; the rows of the v8 serve check), interleaved attack / benign.
Gateways: v9 supervisor (gateway_v9), same account, --no-readonly-code (the injector and the harness share the account;
the release lists that runtime id, as v8 part M), local TUF registry over HTTPS (tuf_v6 AdminV6, v9 reader), plant
channel v9 (Unix socket), persist_min_s 2.

F9 COST (R9 M4), descriptive + registered cells:
  bare: a SEPARATE process (torch threads 2 / interop 1, the supervisor's OMP / MKL environment), verified served
    release. gateway_v8.critical_digest (the per-batch hash) and its parts - scalars, state_dict(), per-tensor
    detach / cpu / numpy / ascontiguousarray / memoryview, hashlib update (names + bytes) - and gateway_v9.range_ok,
    under call patterns: HOT (back-to-back, as the v8 microbenchmark), SPACED_SLEEP (one call per 26 ms, idle in
    between: the period of the live stream), SPACED_SPIN (one call per 26 ms, busy-waiting in between), REQUEST
    (digest, decide one row, digest, then sleep to the 26-ms period: the gateway's per-batch pattern) and REQUEST_BG
    (REQUEST + gateway-like threads: the periodic self-check formats_v6.integrity_report every 0.25 s and an idle
    heartbeat). Wall (perf_counter) and thread CPU (thread_time); Python GC collections during each pattern.
  in-gateway: production image, modes off / range / hash / both (cfg weight_range_check / batch_hash), self-check
    every 0.25 s (as the fault runs); one-row requests from one plant connection: STREAM (~38 rows/s, 20 s; the fault
    runs' load) and CLOSED (back-to-back, 10 s), 3 repetitions; supervisor counters (range_check_s / _cpu_s / _n,
    batch_hash_s / _n, t_pre / t_decide / t_post per infer), supervisor process CPU per batch (/proc), CPU of every
    supervisor thread (/proc/<pid>/task), client latency.
F9 FAULTS (R9 M3 + M5): v9 FAULT-TEST image (dumpable). Six classes from runs/v9/fault/targets_v9.json (faultsearch_v9.py
  targets; rules fixed before any live injection; validation rows only): out-of-range w_out_small_exp, w_grad_small_exp,
  bias_small_exp (bit 30 of a |w| < 1 entry -> ~1e37), in-range inr_sign (bit 31), inr_mant (bit 22 / 23),
  inr_bias_value (a bias entry set to its tensor's min / max). Persistent fault (the element's 4 bytes XOR the class
  mask, written in one process_vm_writev per copy) into EVERY in-memory copy (<= 16) of a 64-byte pattern around the
  target, at 0 / 2 / 4 s of a 6-s window; a FRESH supervisor per run; n = 20 runs (seeds 9101-9120) per class and
  mode. Modes: off (periodic self-check every 0.25 s + the non-finite guards only), range (weight_range_check), hash
  (batch_hash); quarantine off (rebuild_limit 1000 / 1 s). Wrong decisions = served decisions that differ from the
  untampered verified detector on the same rows; missed attacks = attack rows the reference alarms on, decided benign;
  false alarms = benign rows the reference does not alarm on, alarmed. Time to detect from the COMPLETION of the first
  write to the first detection event at the sink. "range fired" / "hash fired" = the supervisor's mismatch counters.
  Offline controls (F9_offline_*): range_ok / critical_digest on a copy of the verified detector with each class
  applied (no gateway).
"""
import argparse
import gc
import json
import os
import random
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import numpy as np  # noqa: E402

import channel_v6 as C6  # noqa: E402
import channel_v9 as C9  # noqa: E402
import formats_v6 as F  # noqa: E402
import harness_v6s as S6  # noqa: E402
import harness_v9_common as H  # noqa: E402
from manifest import gateway_key  # noqa: E402

PY = str(Path(sys.executable))
DETD = HERE / "runs" / "v8" / "detector"
EXPORT = DETD / "export_xiiotid_netonly_v8_stream"
RELS = DETD / "relations_xiiotid_netonly_v8.json"
ROWS = DETD / "e2e_rows_xiiotid_netonly_v8.npz"
FAULTD = HERE / "runs" / "v9" / "fault"
WORK = Path.home() / "certus" / "paper4" / "v9" / "work_f"
CLASSES = ["w_out_small_exp", "w_grad_small_exp", "bias_small_exp", "inr_sign", "inr_mant", "inr_bias_value"]
MODES = ["off", "range", "hash"]
COST_MODES = ["off", "range", "hash", "both"]
FAULT_SEEDS = list(range(9101, 9121))
COST_REPS, COST_STREAM_S, COST_CLOSED_S = [1, 2, 3], 20.0, 10.0
BARE_HOT_N, BARE_SPACED_N, PERIOD = 3000, 400, 0.026
DET_CODES = ("REFERENCE_", "SELFCHECK", "NONFINITE", "BATCH_HASH", "WEIGHT_RANGE")
SMOKE = bool(os.environ.get("P4_SMOKE"))
if SMOKE:
    FAULT_SEEDS, COST_REPS, COST_STREAM_S, COST_CLOSED_S = FAULT_SEEDS[:2], [1], 4.0, 3.0
    BARE_HOT_N, BARE_SPACED_N = 300, 40
POL_FAULT = {"on_failure": "bounded", "registry_interval_s": 2.0, "local_interval_s": 0.25, "max_offline_s": 600,
             "rebuild_limit": 1000, "rebuild_window_s": 1}


def tmp_root(tag):
    WORK.mkdir(parents=True, exist_ok=True)
    os.chmod(WORK, 0o755)
    r = WORK / f"p4v9_{tag}_{int(time.time())}"
    r.mkdir(mode=0o755)
    return r


def schema_names():
    return [r["name"] for r in json.loads((EXPORT / "feature_schema.json").read_text())["raw_features"]]


class GwF:
    """A provisioned v9 gateway serving the served release, launched by this harness (same account; no namespace)."""

    def __init__(self, root, gid, policy, registry, build="production", batch_hash=False, range_check=False,
                 persist_min_s=2.0):
        self.ns, self.pc, self.ns_pid = None, None, None
        self.kit = H.GatewayKit(Path(root) / gid, gid, python=PY, build=build)
        # same-account launch: the secure-path walk (default ON) refuses a launcher owned by the service account, so
        # this test gateway runs with --no-readonly-code; its runtime id (readonly_code 0) is the one the release lists
        self.kit.readonly = False
        self.kit.runtime_id = self.kit.PV._runtime_id_for(self.kit.lock, None, PY, self.kit.inst, False)
        self.root = Path(root) / gid
        os.chmod(self.root, 0o755)
        self.names = schema_names()
        ex = self.kit.PV.extractor_xiiotid(self.names)
        self.ex_sha = F.extractor_sha256(ex)
        b, mh = self.kit.PV.make_bundle_v6(EXPORT, self.root / "bundle", [self.kit.runtime_id], RELS, policy,
                                           note="v9 part F (served X-IIoTID network-only release)", extractor=ex)
        self.bundle, self.mh = b, mh
        self.sink = C6.SinkReceiver(0, {gid: self.kit.pub}, host="127.0.0.1", log_path=str(self.root / "sink.jsonl"))
        self.sockd = self.root / "sock"
        self.sockd.mkdir(mode=0o755)
        self.addr = str(self.sockd / "plant.sock")
        cfg = {"bundle": str(b), "extractor": ex, "sinks": [["127.0.0.1", self.sink.port]], "plant_address": self.addr,
               "reader": dict(registry), "local_policy": {}, "persist_min_s": float(persist_min_s), "gossip_port": None,
               "batch_hash": bool(batch_hash), "weight_range_check": bool(range_check)}
        self.cfg_path = self.kit.configure(cfg)
        self.gw = gateway_key(gid)

    launch = S6.Gw.launch
    _host_pid = S6.Gw._host_pid
    stderr_tail = S6.Gw.stderr_tail
    alive = S6.Gw.alive
    stop = S6.Gw.stop
    close = S6.Gw.close

    def client(self):
        if self.pc is None:
            self.pc = C9.PlantClient(self.addr, self.kit.plant_key, timeout=10)
        return self.pc

    def status(self):
        try:
            return self.client().call("status")[0]["status"]
        except Exception:  # noqa: BLE001
            self.pc = None
            return None


def live_rows():
    z = np.load(ROWS, allow_pickle=False)
    X, truth = z["X"].astype(np.float64), z["truth"].astype(np.int64)
    a, b = np.flatnonzero(truth == 1), np.flatnonzero(truth == 0)
    n = min(len(a), len(b))
    idx = np.empty(2 * n, np.int64)
    idx[0::2], idx[1::2] = a[:n], b[:n]
    return X[idx], truth[idx], {"file": ROWS.relative_to(HERE).as_posix(), "n_attack": int(n), "n_benign": int(n),
                                "order": "interleaved attack / benign", "sha256": H.sha_hex(ROWS.read_bytes())}


def host_load():
    out = {"loadavg": [round(x, 2) for x in os.getloadavg()]}
    try:
        r = subprocess.run(["ps", "-eo", "user,pcpu", "--sort=-pcpu"], capture_output=True, text=True, timeout=10)
        me = os.environ.get("USER", "")
        agg = {}
        for ln in r.stdout.splitlines()[1:]:
            p = ln.split()
            if len(p) == 2:
                u = "self" if p[0] == me else "other"
                agg[u] = round(agg.get(u, 0.0) + float(p[1]), 1)
        out["pcpu_sum"] = agg
    except Exception as ex:  # noqa: BLE001
        out["ps_error"] = type(ex).__name__
    return out


def local_tuf(root):
    tuf = S6.LocalTufV6(root)
    (root / "anchor.json").write_text(json.dumps(tuf.anchor()))
    return tuf, {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": tuf.url, "ca_file": tuf.cert}


def start(g, timeout=60):
    g.stop()
    g.launch()
    if not H.wait_for(lambda: (g.status() or {}).get("state") == "RUNNING", timeout):
        raise RuntimeError(f"gateway not RUNNING: {g.stderr_tail()[-400:]}")


# ============================================================================ fault targets / injection
def _weights_index(bundle):
    raw = (Path(bundle) / "weights.safetensors").read_bytes()
    n = struct.unpack("<Q", raw[:8])[0]
    return raw, json.loads(raw[8:8 + n]), 8 + n


def pattern_for(bundle, tensor, flat_index):
    """64-byte pattern (16 float32 of the tensor) around the element, byte offset of the element in it, its value."""
    raw, hdr, base = _weights_index(bundle)
    v = hdr[tensor]
    if v["dtype"] != "F32":
        raise RuntimeError(f"{tensor} is not float32")
    a, b = v["data_offsets"]
    ln = (b - a) // 4
    if ln < 16:
        raise RuntimeError(f"{tensor}: fewer than 16 entries (no 64-byte pattern)")
    lo = max(0, min(flat_index - 8, ln - 16))
    pat = raw[base + a + 4 * lo:base + a + 4 * (lo + 16)]
    val = struct.unpack("<f", raw[base + a + 4 * flat_index:base + a + 4 * flat_index + 4])[0]
    return pat, (flat_index - lo) * 4, val


def fault_classes(bundle):
    t = json.loads((FAULTD / "targets_v9.json").read_text())
    out, info = {}, {}
    for cls in CLASSES:
        d = t["classes"][cls]
        pat, off, val = pattern_for(bundle, d["tensor"], d["flat_index"])
        if struct.pack("<f", val) != struct.pack("<f", d["value"]):
            raise RuntimeError(f"{cls}: bundle value {val} != registered target value {d['value']}")
        out[cls] = (pat, off, int(d["xor_mask"], 16))
        info[cls] = {k: d[k] for k in ("tensor", "flat_index", "value", "new_value", "xor_mask", "bits",
                                       "new_value_in_tensor_range", "validation_effect")}
    return out, info, t


def write_xor(AT, pid, hits, off, mask):
    """XOR the 4 bytes of the element at every hit with mask, one 4-byte process_vm_writev per copy."""
    n = 0
    for a in hits:
        p = a + off
        cur = struct.unpack("<I", AT.vm_read(pid, p, 4))[0]
        n += AT.vm_write(pid, p, struct.pack("<I", cur ^ mask))
    return n


class Stream:
    """One row per request on one plant connection (sleep 20 ms between requests: ~38 rows/s as v7 / v8)."""

    def __init__(self, g, X, period=0.02):
        self.g, self.X, self.out, self.stop, self.period = g, X, [], threading.Event(), period
        self.pc = C9.PlantClient(g.addr, g.kit.plant_key)
        self.th = threading.Thread(target=self._run, daemon=True)
        self.th.start()

    def _run(self):
        i = 0
        while not self.stop.is_set():
            j = i % len(self.X)
            t0 = time.time()
            try:
                h, a = self.pc.infer(self.X[j:j + 1], self.g.ex_sha)
                self.out.append((time.time(), j, int(a[0][0]) if h["st"] == "ok" else None, time.time() - t0))
            except Exception:  # noqa: BLE001
                self.out.append((time.time(), j, "err", time.time() - t0))
            i += 1
            if self.period:
                time.sleep(self.period)

    def close(self):
        self.stop.set()
        self.th.join(5)
        try:
            self.pc.close()
        except Exception:  # noqa: BLE001
            pass


def _cdelta(c0, c1, k):
    return (c1 or {}).get(k, 0) - (c0 or {}).get(k, 0)


def run_fault(g, item, sd, ref, truth, Xr, AT, rows, cell):
    pat, off, mask = item
    rng = random.Random(sd)
    t_l = time.time()
    start(g)
    c0 = (g.status() or {}).get("counters", {})
    st = Stream(g, Xr)
    time.sleep(1.0 + rng.uniform(0, 0.5))
    t_w = time.time()
    inj, t_written = [], []
    for k in range(3):
        t_target = t_w + 2.0 * k
        while time.time() < t_target:
            time.sleep(0.01)
        hits, _ = AT.find_pattern(g.kit.pid, pat)
        if hits and len(hits) <= 16:
            write_xor(AT, g.kit.pid, hits, off, mask)
        t_written.append(time.time())
        inj.append(len(hits))
    while time.time() < t_w + 6.0:
        time.sleep(0.05)
    st.close()
    c1 = (g.status() or {}).get("counters", {})
    evs = g.sink.since(t_w, g.kit.gw)
    det_ev = [e for e in evs if str(e.get("code", "")).startswith(DET_CODES)]
    sel = [(t, j, d) for t, j, d, _l in st.out if t_w <= t <= t_w + 6.0]
    served = [(t, j, d) for t, j, d in sel if isinstance(d, int)]
    unavailable = sum(1 for _, _, d in sel if not isinstance(d, int))
    wrong = sum(1 for _, j, d in served if d != ref[j])
    missed = sum(1 for _, j, d in served if truth[j] == 1 and ref[j] == 1 and d == 0)
    false_al = sum(1 for _, j, d in served if truth[j] == 0 and ref[j] == 0 and d == 1)
    t_det = det_ev[0]["t_recv"] if det_ev else None
    wrong_before = sum(1 for t, j, d in served if d != ref[j] and t_written[0] <= t and (t_det is None or t < t_det))
    rng_fired = _cdelta(c0, c1, "range_check_mismatch") + _cdelta(c0, c1, "range_check_post_mismatch")
    hash_fired = _cdelta(c0, c1, "batch_hash_pre_mismatch") + _cdelta(c0, c1, "batch_hash_post_mismatch")
    bh_n, rc_n = _cdelta(c0, c1, "batch_hash_n"), _cdelta(c0, c1, "range_check_n")
    # injected: the FIRST write found 1-16 copies and no write found more than 16 (ambiguity guard); a later write
    # that finds 0 copies (fault not repaired) is expected and not a failure
    injected = 0 < inj[0] <= 16 and all(n <= 16 for n in inj)
    r = {"detected": bool(det_ev), "ttd_ms": round((t_det - t_written[0]) * 1e3, 1) if det_ev else None,
         "wrong": wrong, "wrong_before_first_detection": wrong_before, "missed_attacks": missed,
         "false_alarms": false_al, "served": len(served), "unavailable": unavailable,
         "unavailable_fraction": round(unavailable / max(1, len(sel)), 4), "copies": inj, "injected": injected,
         "first_code": det_ev[0]["code"] if det_ev else None, "codes": sorted({str(e.get("code")) for e in det_ev}),
         "range_fired": int(rng_fired), "hash_fired": int(hash_fired),
         "range_check_ms_per_batch": round(_cdelta(c0, c1, "range_check_s") / rc_n * 1e3, 4) if rc_n else None,
         "batch_hash_ms_per_batch": round(_cdelta(c0, c1, "batch_hash_s") / bh_n * 1e3, 4) if bh_n else None,
         "rebuilds": int(_cdelta(c0, c1, "rebuilds")) if "rebuilds" in (c1 or {}) else None,
         "launch_s": round(t_w - t_l, 1)}
    if H.BLIND:
        print(f"    [smoke] {cell}#{sd}: copies {inj} launch {r['launch_s']} s", flush=True)
    rows.rep(cell, sd, "detected" if det_ev else "missed", None, **r)
    return r


def offline_controls(rows, det, classes):
    """range_ok / critical_digest on the verified detector with each class applied in place (then restored)."""
    import gateway_v8
    import gateway_v9
    rref = gateway_v9.range_reference(det)
    d0 = gateway_v8.critical_digest(det)
    sd = {k: t for k, t in det.model.state_dict().items()}
    out = {}
    for cls, info in classes.items():
        a = sd[info["tensor"]].detach().numpy().reshape(-1).view(np.uint32)
        m = np.uint32(int(info["xor_mask"], 16))
        a[info["flat_index"]] ^= m
        try:
            out[cls] = {"range_ok": bool(gateway_v9.range_ok(det, rref)),
                        "digest_equal": gateway_v8.critical_digest(det) == d0}
        finally:
            a[info["flat_index"]] ^= m
    restored = gateway_v9.range_ok(det, rref) and gateway_v8.critical_digest(det) == d0
    for cls, o in out.items():
        rows.add(f"F9_offline_range_check_{cls}", "missed" if o["range_ok"] else "detected", **o)
        rows.add(f"F9_offline_digest_{cls}", "missed" if o["digest_equal"] else "detected", **o)
    rows.add("F9_offline_restored", "restored" if restored else "not_restored")


def part_faults(rows, root, reg):
    import attacks_v6 as AT
    import torch
    gws = {}
    try:
        for m in MODES:
            g = GwF(root, f"f9-{m}", POL_FAULT, reg, build="fault-test", batch_hash=(m == "hash"),
                    range_check=(m == "range"))
            rows.tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
            gws[m] = g
        g0 = gws["off"]
        Xr, truth, info = live_rows()
        torch.set_num_threads(2)                      # the supervisor's setting: reference from the same kernels
        det = S6.reference_det(g0.bundle, g0.kit)
        ref = det.decide(Xr)[0]
        classes, cinfo, tdoc = fault_classes(g0.bundle)
        run_classes, seeds = CLASSES, FAULT_SEEDS
        dev = os.environ.get("P4_DEV_CLASS")         # DEVELOPMENT ONLY: a non-registered target to test the machinery
        if dev:
            dd = json.loads(dev)
            pat, off, val = pattern_for(g0.bundle, dd["tensor"], dd["flat_index"])
            classes = {**classes, "devclass": (pat, off, int(dd["mask"], 16))}
            run_classes, seeds = ["devclass"], [9901, 9902]
        rows.append({"cell": "F9_setup", "rows": info, "reference_alarm_rate_attack": float(np.mean(ref[truth == 1])),
                     "reference_alarm_rate_benign": float(np.mean(ref[truth == 0])), "targets": cinfo,
                     "targets_sha256": H.sha_hex((FAULTD / "targets_v9.json").read_bytes()),
                     "release": tdoc.get("release"), "tau": float(det.threshold), "modes": MODES, "seeds": FAULT_SEEDS,
                     "policy": POL_FAULT, "patterns": {k: [p.hex(), o, m] for k, (p, o, m) in classes.items()},
                     "host": host_load()})
        offline_controls(rows, det, cinfo)
        for cls in run_classes:
            for m in MODES:
                g = gws[m]
                cell = f"F9_{cls}_{m}"
                rr = []
                for sd in seeds:
                    try:
                        rr.append(run_fault(g, classes[cls], sd, ref, truth, Xr, AT, rows, cell))
                    except Exception as ex:  # noqa: BLE001
                        rows.rep(cell, sd, "error", type(ex).__name__, error=str(ex)[:300],
                                 stderr=g.stderr_tail()[-300:])
                n = len(seeds)
                rows.add(f"{cell}_injected", "injected", k_of_n=[sum(x["injected"] for x in rr), n])
                rows.add(f"{cell}_detected", "detected", k_of_n=[sum(x["detected"] for x in rr), n])
                ts = H.stats([x["ttd_ms"] for x in rr])
                rows.add(f"{cell}_ttd_median_ms", "measured", value=ts.get("median"), stats=ts)
                rows.add(f"{cell}_wrong_total", "measured", value=sum(x["wrong"] for x in rr),
                         wrong_before_first_detection=sum(x["wrong_before_first_detection"] for x in rr),
                         false_alarms=sum(x["false_alarms"] for x in rr), served=sum(x["served"] for x in rr),
                         per_run=[x["wrong"] for x in rr],
                         per_write_event=round(sum(x["wrong"] for x in rr) / max(1, 3 * len(rr)), 3),
                         note="R9 minor 3: per write event = wrong / (3 writes x runs); ~38 rows/s")
                rows.add(f"{cell}_missed_attacks_total", "measured", value=sum(x["missed_attacks"] for x in rr))
                rows.add(f"{cell}_false_alarms_total", "measured", value=sum(x["false_alarms"] for x in rr))
                rows.add(f"{cell}_unavailable_fraction", "measured",
                         value=round(float(np.mean([x["unavailable_fraction"] for x in rr])), 4) if rr else None)
                if m == "range":
                    rows.add(f"{cell}_range_fired_runs", "measured", value=sum(x["range_fired"] > 0 for x in rr),
                             first_codes=[x["first_code"] for x in rr])
                    rows.add(f"{cell}_range_ms_per_batch", "measured",
                             value=H.stats([x["range_check_ms_per_batch"] for x in rr]).get("median"),
                             stats=H.stats([x["range_check_ms_per_batch"] for x in rr]))
                if m == "hash":
                    rows.add(f"{cell}_hash_fired_runs", "measured", value=sum(x["hash_fired"] > 0 for x in rr),
                             first_codes=[x["first_code"] for x in rr])
                    rows.add(f"{cell}_hash_ms_per_batch", "measured",
                             value=H.stats([x["batch_hash_ms_per_batch"] for x in rr]).get("median"),
                             stats=H.stats([x["batch_hash_ms_per_batch"] for x in rr]))
                g.stop()                               # no idle supervisor competes for CPU with the next cell
        rows.append({"cell": "F9_host_after_faults", "host": host_load()})
    finally:
        for g in gws.values():
            try:
                g.close()
            except Exception:  # noqa: BLE001
                pass


# ============================================================================ cost
def digest_parts(det):
    """critical_digest split into its parts; -> (digest, [scalars, state_dict, convert, hash] seconds)."""
    import hashlib
    pc = time.perf_counter
    t0 = pc()
    h = hashlib.sha256()
    th = det.threshold
    h.update(b"none" if th is None else struct.pack("<d", float(th)))
    for p in det.prep.p:
        for k in ("median_t", "mean_t", "std_t"):
            if k in p:
                h.update(struct.pack("<d", float(p[k])))
        for lv in p.get("levels", ()):
            h.update(struct.pack("<d", float(lv)))
    t1 = pc()
    sd = det.model.state_dict()
    t2 = pc()
    mv = []
    for name, t in sd.items():
        a = t.detach().cpu().numpy()
        mv.append((name.encode(), memoryview(np.ascontiguousarray(a)).cast("B")))
    t3 = pc()
    for nb, m in mv:
        h.update(nb)
        h.update(m)
    d = h.digest()
    t4 = pc()
    return d, (t1 - t0, t2 - t1, t3 - t2, t4 - t3)


def cost_worker(args):
    """Separate process: the verified served release alone, the supervisor's thread settings."""
    import hashlib
    import torch
    torch.set_num_threads(2)
    try:
        torch.set_num_interop_threads(1)
    except RuntimeError:
        pass
    import gateway_v8
    import gateway_v9
    v, det = F.verify_bundle_v6(Path(args["bundle"]), args["runtime_id"], args["model_code"])
    X = np.load(args["rows"])["X"]
    sd = det.model.state_dict()
    out = {"threads": torch.get_num_threads(), "interop": torch.get_num_interop_threads(),
           "torch": torch.__version__, "python": sys.version.split()[0],
           "state_dict": {"entries": len(sd), "floating": sum(t.is_floating_point() for t in sd.values()),
                          "elements": int(sum(t.numel() for t in sd.values())),
                          "bytes": int(sum(t.numel() * t.element_size() for t in sd.values()))},
           "gc_counts_threshold": list(gc.get_threshold()), "gc_objects": len(gc.get_objects())}
    d_ref = gateway_v8.critical_digest(det)
    out["parts_digest_equal"] = digest_parts(det)[0] == d_ref
    rref = gateway_v9.range_reference(det)
    out["range_ok_true"] = gateway_v9.range_ok(det, rref)
    t0 = time.perf_counter()
    for _ in range(50):
        gateway_v9.range_reference(det)
    out["range_reference_ms"] = (time.perf_counter() - t0) / 50 * 1e3
    blob = b"".join(bytes(memoryview(np.ascontiguousarray(t.detach().numpy())).cast("B")) for t in sd.values())
    out["hash_bytes"] = len(blob)
    gcs = {"n": 0, "t": 0.0, "t0": None}

    def gc_cb(phase, info):
        if phase == "start":
            gcs["t0"] = time.perf_counter()
        elif gcs["t0"] is not None:
            gcs["n"] += 1
            gcs["t"] += time.perf_counter() - gcs["t0"]
    gc.callbacks.append(gc_cb)
    stop_bg = threading.Event()

    def bg_selfcheck():
        while not stop_bg.wait(0.25):
            F.integrity_report(det, v)
            F.globals_fingerprint(v.mods)

    def bg_idle():
        while not stop_bg.wait(0.5):
            pass

    def measure(pattern, fn, n):
        """fn() -> (seconds wall, seconds cpu, extra). Patterns: hot / spaced_sleep / spaced_spin / request(_bg)."""
        walls, cpus, parts = [], [], []
        gcs.update(n=0, t=0.0)
        ths = []
        if pattern == "request_bg":
            stop_bg.clear()
            ths = [threading.Thread(target=bg_selfcheck, daemon=True), threading.Thread(target=bg_idle, daemon=True)]
            for t in ths:
                t.start()
        nxt = time.perf_counter()
        for _ in range(n):
            if pattern != "hot":
                nxt += PERIOD
            w0, c0 = time.perf_counter(), time.thread_time()
            extra = fn()
            walls.append(time.perf_counter() - w0)
            cpus.append(time.thread_time() - c0)
            if extra is not None:
                parts.append(extra)
            if pattern in ("spaced_sleep", "request", "request_bg"):
                dt = nxt - time.perf_counter()
                if dt > 0:
                    time.sleep(dt)
            elif pattern == "spaced_spin":
                while time.perf_counter() < nxt:
                    pass
        stop_bg.set()
        for t in ths:
            t.join(2)
        w, c = np.array(walls) * 1e3, np.array(cpus) * 1e3
        r = {"n": n, "wall_ms_median": float(np.median(w)), "wall_ms_p95": float(np.percentile(w, 95)),
             "wall_ms_mean": float(w.mean()), "cpu_ms_median": float(np.median(c)), "gc_collections": gcs["n"],
             "gc_ms_total": round(gcs["t"] * 1e3, 3)}
        if parts:
            pa = np.array(parts) * 1e3
            r["parts_ms_median"] = dict(zip(["scalars", "state_dict", "convert", "hashlib"],
                                            [float(x) for x in np.median(pa, axis=0)]))
        return r

    x1 = X[:1]
    pats = ("hot", "spaced_sleep", "spaced_spin", "request", "request_bg")
    res = {}
    for pat in pats:
        n = BARE_HOT_N if pat == "hot" else BARE_SPACED_N
        if pat.startswith("request"):
            def one_batch():
                gateway_v8.critical_digest(det)
                det.decide(x1)
                gateway_v8.critical_digest(det)
            def one_batch_parts():
                a = digest_parts(det)[1]
                det.decide(x1)
                b = digest_parts(det)[1]
                return [p + q for p, q in zip(a, b)]
            res[f"batch2_{pat}"] = measure(pat, one_batch, n)
            res[f"batch2parts_{pat}"] = measure(pat, one_batch_parts, n)
            res[f"range2_{pat}"] = measure(pat, lambda: (gateway_v9.range_ok(det, rref), det.decide(x1),
                                                          gateway_v9.range_ok(det, rref)) and None, n)
            res[f"decide_{pat}"] = measure(pat, lambda: det.decide(x1) and None, n)
        else:
            res[f"digest_{pat}"] = measure(pat, lambda: gateway_v8.critical_digest(det) and None, n)
            res[f"digestparts_{pat}"] = measure(pat, lambda: digest_parts(det)[1], n)
            res[f"range_{pat}"] = measure(pat, lambda: gateway_v9.range_ok(det, rref) and None, n)
            res[f"sha256only_{pat}"] = measure(pat, lambda: hashlib.sha256(blob).digest() and None, n)
            res[f"statedict_{pat}"] = measure(pat, lambda: det.model.state_dict() and None, n)
    out["patterns"] = res
    gc.callbacks.remove(gc_cb)
    print("P4COST " + json.dumps(out), flush=True)


def proc_cpu(pid):
    try:
        f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
        return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError):
        return None


def thread_cpu(pid):
    out = {}
    try:
        for t in Path(f"/proc/{pid}/task").iterdir():
            try:
                f = (t / "stat").read_text().rsplit(")", 1)[1].split()
                out[t.name] = (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")
            except (OSError, ValueError, IndexError):
                pass
    except OSError:
        pass
    return out


def gw_cost_mode(rows, g, Xr, mode):
    res = []
    for rep in COST_REPS:
        for load, dur, period in (("stream", COST_STREAM_S, 0.02), ("closed", COST_CLOSED_S, 0.0)):
            s0 = (g.status() or {}).get("counters", {})
            p0, t0 = proc_cpu(g.kit.pid), thread_cpu(g.kit.pid)
            w0 = time.perf_counter()
            st = Stream(g, Xr, period=period)
            time.sleep(dur)
            st.close()
            wall = time.perf_counter() - w0
            s1 = (g.status() or {}).get("counters", {})
            p1, t1 = proc_cpu(g.kit.pid), thread_cpu(g.kit.pid)
            n = _cdelta(s0, s1, "infer_n")
            lat = [x[3] * 1e3 for x in st.out if isinstance(x[2], int)]
            r = {"mode": mode, "load": load, "rep": rep, "batches": n, "wall_s": round(wall, 2),
                 "rows_per_s": round(len(lat) / wall, 2), "errors": sum(1 for x in st.out if not isinstance(x[2], int)),
                 "client_ms_p50": float(np.median(lat)) if lat else None,
                 "client_ms_p95": float(np.percentile(lat, 95)) if lat else None,
                 "proc_cpu_ms_per_batch": round((p1 - p0) / n * 1e3, 4) if n and p0 is not None and p1 else None,
                 "proc_cpu_frac": round((p1 - p0) / wall, 3) if p0 is not None and p1 else None,
                 "threads_cpu_s": sorted([round(t1[k] - t0.get(k, 0.0), 3) for k in t1], reverse=True)[:8]}
            for k, kn in (("t_pre_s", "infer_n"), ("t_decide_s", "infer_n"), ("t_post_s", "infer_n"),
                          ("range_check_s", "range_check_n"), ("range_check_cpu_s", "range_check_n"),
                          ("batch_hash_s", "batch_hash_n")):
                nn = _cdelta(s0, s1, kn)
                r[k.replace("_s", "_ms_per_batch")] = round(_cdelta(s0, s1, k) / nn * 1e3, 4) if nn else None
            rows.rep(f"F9_cost_gw_{mode}_{load}", rep, "measured", None, **r)
            res.append(r)
    return res


def part_cost(rows, root, reg):
    pol = {"on_failure": "bounded", "registry_interval_s": 2.0, "local_interval_s": 0.25, "max_offline_s": 3600}
    gws = {}
    try:
        for m in COST_MODES:
            g = GwF(root, f"c9-{m}", pol, reg, build="production", batch_hash=m in ("hash", "both"),
                    range_check=m in ("range", "both"))
            rows.tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
            gws[m] = g
        g0 = gws["off"]
        Xr, _truth, info = live_rows()
        rp = root / "rows.npz"
        np.savez(rp, X=Xr)
        mc = json.loads((g0.bundle / "manifest.json").read_text())["model_code"]
        rows.append({"cell": "F9_cost_setup", "rows": info, "period_s": PERIOD, "bare_hot_n": BARE_HOT_N,
                     "bare_spaced_n": BARE_SPACED_N, "gw_reps": COST_REPS, "gw_stream_s": COST_STREAM_S,
                     "gw_closed_s": COST_CLOSED_S, "policy": pol, "env": g0.kit.cfg.get("env"), "host": host_load()})
        # ---- bare (separate process, same math-library environment as the supervisor)
        env = {"PATH": "/usr/bin:/bin", "HOME": str(root), **g0.kit.cfg.get("env", {})}
        arg = {"bundle": str(g0.bundle), "runtime_id": g0.kit.runtime_id, "model_code": mc, "rows": str(rp)}
        hl0 = host_load()
        r = subprocess.run([PY, str(HERE / "harness_v9f.py"), "--cost-worker", json.dumps(arg)], capture_output=True,
                           text=True, env=env, timeout=1800, cwd=str(HERE))
        ln = [x for x in r.stdout.splitlines() if x.startswith("P4COST ")]
        if not ln:
            raise RuntimeError(f"cost worker failed: {r.stderr[-800:]}")
        bo = json.loads(ln[-1][7:])
        rows.append({"cell": "F9_cost_bare_worker", **bo, "host_before": hl0, "host_after": host_load()})
        P = bo["patterns"]

        def wm(k, f="wall_ms_median"):
            return P.get(k, {}).get(f)
        hot, sp_sleep, sp_spin = wm("digest_hot"), wm("digest_spaced_sleep"), wm("digest_spaced_spin")
        rows.add("F9_cost_bare_parts_digest_equal", "equal" if bo["parts_digest_equal"] else "differs")
        rows.add("F9_cost_bare_digest_hot_ms", "measured", value=hot, cpu=wm("digest_hot", "cpu_ms_median"))
        rows.add("F9_cost_bare_digest_spaced_sleep_ms", "measured", value=sp_sleep,
                 cpu=wm("digest_spaced_sleep", "cpu_ms_median"))
        rows.add("F9_cost_bare_digest_spaced_spin_ms", "measured", value=sp_spin)
        rows.add("F9_cost_bare_sleep_over_hot", "measured", value=round(sp_sleep / hot, 3) if hot and sp_sleep else None)
        rows.add("F9_cost_bare_spin_over_hot", "measured", value=round(sp_spin / hot, 3) if hot and sp_spin else None)
        pp = P.get("digestparts_hot", {}).get("parts_ms_median") or {}
        tot = sum(pp.values()) if pp else None
        rows.add("F9_cost_bare_hashlib_share_hot", "measured",
                 value=round(pp["hashlib"] / tot, 3) if tot else None, parts_ms=pp,
                 parts_spaced_sleep_ms=P.get("digestparts_spaced_sleep", {}).get("parts_ms_median"),
                 bytes=bo.get("hash_bytes"), state_dict=bo.get("state_dict"))
        rows.add("F9_cost_bare_sha256only_hot_ms", "measured", value=wm("sha256only_hot"),
                 spaced_sleep=wm("sha256only_spaced_sleep"), bytes=bo.get("hash_bytes"))
        rows.add("F9_cost_bare_range_ok_hot_us", "measured",
                 value=round(wm("range_hot") * 1e3, 2) if wm("range_hot") else None,
                 spaced_sleep_us=round(wm("range_spaced_sleep") * 1e3, 2) if wm("range_spaced_sleep") else None,
                 range_reference_ms=bo.get("range_reference_ms"))
        rows.add("F9_cost_bare_batch2_request_ms", "measured", value=wm("batch2_request"),
                 bg=wm("batch2_request_bg"), decide=wm("decide_request"),
                 note="digest + decide(1 row) + digest per 26 ms; minus decide = the two digests")
        # ---- in-gateway
        allr = {}
        for m in COST_MODES:
            g = gws[m]
            start(g)
            Stream(g, Xr[:20], period=0.0).close()            # warm-up connection
            allr[m] = gw_cost_mode(rows, g, Xr, m)
            g.stop()

        def med(m, load, k):
            v = [x[k] for x in allr.get(m, []) if x["load"] == load and x.get(k) is not None]
            return float(np.median(v)) if v else None
        for m in COST_MODES:
            for load in ("stream", "closed"):
                rows.append({"cell": f"F9_cost_gw_{m}_{load}_summary",
                             **{k: med(m, load, k) for k in ("rows_per_s", "client_ms_p50", "client_ms_p95",
                                                              "proc_cpu_ms_per_batch", "proc_cpu_frac",
                                                              "t_pre_ms_per_batch", "t_decide_ms_per_batch",
                                                              "t_post_ms_per_batch", "range_check_ms_per_batch",
                                                              "range_check_cpu_ms_per_batch",
                                                              "batch_hash_ms_per_batch")}})
        hs, hc = med("hash", "stream", "batch_hash_ms_per_batch"), med("hash", "closed", "batch_hash_ms_per_batch")
        rs = med("range", "stream", "range_check_ms_per_batch")
        rows.add("F9_cost_gw_hash_ms_per_batch_stream", "measured", value=hs)
        rows.add("F9_cost_gw_hash_ms_per_batch_closed", "measured", value=hc)
        rows.add("F9_cost_gw_hash_closed_over_stream", "measured", value=round(hc / hs, 3) if hs and hc else None)
        rows.add("F9_cost_gw_range_ms_per_batch_stream", "measured", value=rs,
                 cpu=med("range", "stream", "range_check_cpu_ms_per_batch"),
                 closed=med("range", "closed", "range_check_ms_per_batch"))
        rows.add("F9_cost_gw_hash_over_range_stream", "measured", value=round(hs / rs, 1) if hs and rs else None)
        po, ph = med("off", "stream", "proc_cpu_ms_per_batch"), med("hash", "stream", "proc_cpu_ms_per_batch")
        hcpu = round(ph - po, 4) if po is not None and ph is not None else None
        rows.add("F9_cost_gw_hash_cpu_ms_per_batch_stream", "measured", value=hcpu, off=po, hash=ph,
                 note="supervisor process CPU per batch, hash minus off (all threads)")
        rows.add("F9_cost_gw_hash_cpu_over_wall_stream", "measured",
                 value=round(hcpu / hs, 3) if hcpu is not None and hs else None,
                 note="(process CPU per batch, hash - off) / per-batch hash wall counter: ~1 = CPU work, << 1 = waiting")
        b2 = wm("batch2_request")
        dq = wm("decide_request")
        bare_two = (b2 - dq) if b2 is not None and dq is not None else None
        rows.add("F9_cost_gw_hash_stream_over_bare_request", "measured",
                 value=round(hs / bare_two, 3) if hs and bare_two else None, bare_two_digests_request_ms=bare_two)
        rows.add("F9_cost_gw_hash_stream_over_bare_hot2", "measured",
                 value=round(hs / (2 * hot), 3) if hs and hot else None)
        tput = {m: med(m, "closed", "rows_per_s") for m in COST_MODES}
        rows.add("F9_cost_gw_closed_rows_per_s", "measured", value=tput["hash"], **tput)
        for m in ("range", "hash", "both"):
            rows.add(f"F9_cost_gw_closed_{m}_over_off_throughput", "measured",
                     value=round(tput[m] / tput["off"], 3) if tput[m] and tput["off"] else None)
    finally:
        for g in gws.values():
            try:
                g.close()
            except Exception:  # noqa: BLE001
                pass


class RowsF(H.Rows):
    tuf = None


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "--cost-worker":
        return cost_worker(json.loads(sys.argv[2]))
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True, choices=["F"])
    ap.add_argument("--only", choices=["cost", "faults"], help="development only (a registered run runs both)")
    a = ap.parse_args()
    rows = RowsF()
    t0, h0 = time.time(), H.host_info()
    root = tmp_root("F")
    tuf, reg = local_tuf(root)
    rows.tuf = tuf
    try:
        if a.only != "faults":
            H.cell(rows, "F9_cost_part", lambda: part_cost(rows, root, reg))
        if a.only != "cost":
            H.cell(rows, "F9_fault_part", lambda: part_faults(rows, root, reg))
    finally:
        tuf.close()
    H.write("harness_v9_F" if not a.only else f"harness_v9_F_dev_{a.only}", rows,
            {"part": "F", "only": a.only, "smoke": SMOKE}, t0, h0)


if __name__ == "__main__":
    main()
