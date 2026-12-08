"""v8 harness on s28 (Linux), parts M (A5 fault model) and C (B6 cost). Oracles: runs/v8/EXPECTED_V8.json.
  python harness_v8m.py --part M|C
M8  fault model on REAL X-IIoTID test rows (registered per-class chronological split; the 400 rows of v7, seed 7),
    v8 FAULT-TEST IMAGE (launch_v8 BUILD "fault-test", dumpable; supervisor = child of this harness, same account, so
    --no-readonly-code: the secure-path walk refuses a launcher owned by the service account; the release lists that
    runtime id). Faults are written with process_vm_writev into EVERY in-memory copy (<= 16) of a 64-byte pattern
    around the target, persistent, at 0 / 2 / 4 s of a 6-s window; a FRESH supervisor per run. Registered classes
    (targets from faultsearch_v8.py targets, rules fixed before the freeze, values checked on VALIDATION rows only):
      w_out_small_exp  : bit 30 of the largest positive |w| < 1 entry of head.5.weight row 0 (Normal logit)
      w_grad_small_exp : bit 30 of the |w| < 1 entry with the largest |gradient| in the non-output tensor with the
                         largest validation-gradient norm
    modes: per-batch hash OFF (periodic self-check only) / ON (configuration batch_hash) x quarantine OFF
    (rebuild_limit 1000 / window 1 s) / ON (rebuild_limit 2 / window 600 s); n = 20 runs (seeds 8101-8120) each.
    Wrong decisions = served decisions that differ from the untampered verified detector on the same rows; missed
    attacks = attack rows the reference alarms on but the fault-time decision does not. Time to detect is measured
    from the COMPLETION of the first write (v7 measured from before the memory scan).
    POST HOC (descriptive rows "M8PH_*", never registered): the targeted-search choices of faultsearch_v8.py search
    (top single bit; greedy 10-bit set), per-batch hash OFF / ON, quarantine OFF, n = 20.
C8  cost on v8 code: BARE (the verified detector called in a separate process, torch threads 2 / interop 1, same OMP /
    MKL environment as the supervisor configuration) vs SECURE (v8 supervisor, PRODUCTION image, plant channel), per-
    batch hash OFF / ON; OPEN-LOOP Poisson arrivals (one row per request, one plant connection, latency = completion -
    scheduled arrival, so queueing is included) at 10 / 50 / 200 rows/s and then 400 / 800 / 1600 / 3200 until
    saturation (achieved < 0.9 x offered), 5 repetitions x 15 s (+2 s warm-up) per rate; REAL test rows (2,000
    interleaved attack / benign rows, seed 9); host load (load average, other users' CPU) recorded before / after every
    rate cell; supervisor CPU from /proc. Plus a microbenchmark of gateway_v8.critical_digest (5,000 calls).
Registry: local TUF repository over HTTPS (tuf_v6 AdminV6 / RepoServerV6, pinned CA); readers are v8.
"""
import argparse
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

import channel_v6 as C  # noqa: E402
import formats_v6 as F  # noqa: E402
import harness_v6s as S6  # noqa: E402
import harness_v8_common as H  # noqa: E402
from manifest import gateway_key  # noqa: E402

PY = str(Path(sys.executable))
FAULT_SEEDS = list(range(8101, 8121))                    # n = 20 per class and mode (new; v7 used 7101-7120)
COST_REPS = [1, 2, 3, 4, 5]
COST_RATES = [10, 50, 200, 400, 800, 1600, 3200]
COST_D, COST_WARM = 15.0, 2.0
SMOKE = bool(os.environ.get("P4_SMOKE"))
if SMOKE:
    FAULT_SEEDS, COST_REPS, COST_RATES, COST_D = FAULT_SEEDS[:2], COST_REPS[:1], [10, 200], 3.0
DATA = Path.home() / "certus" / "paper4" / "train" / "cache" / "x_iiotid__B_noHostStats.npz"
WORK = Path.home() / "certus" / "paper4" / "v8" / "work_m"
FAULTD = HERE / "runs" / "v8" / "fault"
REG_CLASSES = ["w_out_small_exp", "w_grad_small_exp"]
MODES = [("bh_off", "q_off"), ("bh_on", "q_off"), ("bh_off", "q_on"), ("bh_on", "q_on")]
DET_CODES = ("REFERENCE_", "SELFCHECK", "NONFINITE", "BATCH_HASH")


def tmp_root(tag):
    WORK.mkdir(parents=True, exist_ok=True)
    os.chmod(WORK, 0o755)
    r = WORK / f"p4v8_{tag}_{int(time.time())}"
    r.mkdir(mode=0o755)
    return r


class GwM:
    """A provisioned v8 gateway launched by this harness (same account; no namespace)."""

    def __init__(self, root, gid, policy, registry, build="production", batch_hash=False, persist_min_s=30.0):
        self.ns, self.pc, self.ns_pid = None, None, None
        self.kit = H.GatewayKit(Path(root) / gid, gid, python=PY, build=build)
        # same-account launch: the v8 secure-path walk (default ON) refuses a launcher owned by the service account,
        # so this test gateway runs with --no-readonly-code; its runtime id (readonly_code 0) is the one the release lists
        self.kit.readonly = False
        self.kit.runtime_id = self.kit.PV._runtime_id_for(self.kit.lock, None, PY, self.kit.inst, False)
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
               "reader": dict(registry), "local_policy": {}, "persist_min_s": float(persist_min_s), "gossip_port": None,
               "batch_hash": bool(batch_hash)}
        self.cfg_path = self.kit.configure(cfg)
        self.gw = gateway_key(gid)

    launch = S6.Gw.launch
    _host_pid = S6.Gw._host_pid
    stderr_tail = S6.Gw.stderr_tail
    client = S6.Gw.client
    infer = S6.Gw.infer
    status = S6.Gw.status
    alive = S6.Gw.alive
    stop = S6.Gw.stop
    close = S6.Gw.close


def real_rows(names, n_each=200, seed=7):
    """Attack and benign rows of the registered X-IIoTID test split (per-class chronological, split code 2),
    interleaved (identical to harness_v7s.real_rows for seed 7)."""
    z = np.load(DATA, allow_pickle=False)
    if [str(x) for x in z["features"]] != list(names):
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
                                                     "test_rows_total": int(len(te))}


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


# ============================================================================ Part M8
class Stream:
    """One row per request on one plant connection (~37 rows/s as in v7)."""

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


def _weights_index(bundle):
    raw = (bundle / "weights.safetensors").read_bytes()
    n = struct.unpack("<Q", raw[:8])[0]
    return raw, json.loads(raw[8:8 + n]), 8 + n


def pattern_for(bundle, tensor, flat_index, bit=30):
    """64-byte pattern (16 float32) around the element and the bit offset of `bit` of that element in it."""
    raw, hdr, base = _weights_index(bundle)
    v = hdr[tensor]
    if v["dtype"] != "F32":
        raise RuntimeError(f"{tensor} is not float32")
    a, b = v["data_offsets"]
    ln = (b - a) // 4
    lo = max(0, min(flat_index - 8, ln - 16))
    hi = min(ln, lo + 16)
    pat = raw[base + a + 4 * lo:base + a + 4 * hi]
    val = struct.unpack("<f", raw[base + a + 4 * flat_index:base + a + 4 * flat_index + 4])[0]
    return pat, (flat_index - lo) * 32 + bit, val


def fault_classes(bundle):
    """{class: [(pattern, [bit offsets])]} - registered classes from targets_v8.json; POST HOC search classes
    from search_v8.json when present."""
    out, info = {}, {}
    t = json.loads((FAULTD / "targets_v8.json").read_text())
    for cls in REG_CLASSES:
        d = t[cls]
        pat, bo, val = pattern_for(bundle, d["tensor"], d["flat_index"])
        if abs(val - d["value"]) > 1e-6 * max(1.0, abs(d["value"])):
            raise RuntimeError(f"{cls}: bundle value {val} != registered target value {d['value']}")
        out[cls] = [(pat, [bo])]
        info[cls] = {k: d[k] for k in ("tensor", "flat_index", "value", "flipped_value")}
    sp = FAULTD / "search_v8.json"
    if sp.exists():
        s = json.loads(sp.read_text())
        for key, cls in (("single", "search_single"), ("greedy10", "search_greedy10")):
            fl = s["chosen"].get(key, {}).get("flips", [])
            if fl:
                grp = {}                                  # flips inside one 64-byte window: one pattern, several bits
                for f in fl:
                    pat, bo, _ = pattern_for(bundle, f["tensor"], f["flat_index"])
                    grp.setdefault(pat, []).append(bo)
                out[cls] = list(grp.items())
                info[cls] = fl
    return out, info


def run_fault(g, items, sd, ref, truth, Xr, AT, rows, cell):
    rng = random.Random(sd)
    t_l = time.time()
    g.stop()
    g.launch()
    H.wait_for(lambda: (g.status() or {}).get("state") == "RUNNING", 60)
    c0 = (g.status() or {}).get("counters", {})
    st = Stream(g, Xr)
    time.sleep(1.0 + rng.uniform(0, 0.5))
    t_w = time.time()
    inj, t_written = [], []
    for k in range(3):
        t_target = t_w + 2.0 * k
        while time.time() < t_target:
            time.sleep(0.01)
        n_inj = []
        for pat, bos in items:
            hits, _ = AT.find_pattern(g.kit.pid, pat)
            if hits and len(hits) <= 16:
                for bo in bos:
                    AT.flip_at(g.kit.pid, hits, bo)
            n_inj.append(len(hits))
        t_written.append(time.time())
        inj.append(n_inj)
    while time.time() < t_w + 6.0:
        time.sleep(0.05)
    st.close()
    c1 = (g.status() or {}).get("counters", {})
    evs = g.sink.since(t_w, g.kit.gw)
    det_ev = [e for e in evs if str(e.get("code", "")).startswith(DET_CODES)]
    quar = any(e.get("code") == "QUARANTINE" for e in evs)
    sel = [(t, j, d) for t, j, d in st.out if t_w <= t <= t_w + 6.0]
    served = [(t, j, d) for t, j, d in sel if isinstance(d, int)]
    unavailable = sum(1 for _, _, d in sel if not isinstance(d, int))
    wrong = sum(1 for _, j, d in served if d != ref[j])
    missed = sum(1 for _, j, d in served if truth[j] == 1 and ref[j] == 1 and d == 0)
    false_al = sum(1 for _, j, d in served if truth[j] == 0 and ref[j] == 0 and d == 1)
    t_det = det_ev[0]["t_recv"] if det_ev else None
    wrong_before = sum(1 for t, j, d in served if d != ref[j] and t_written[0] <= t and (t_det is None or t < t_det))
    bh_n = c1.get("batch_hash_n", 0) - c0.get("batch_hash_n", 0)
    bh_s = c1.get("batch_hash_s", 0.0) - c0.get("batch_hash_s", 0.0)
    # injected: the FIRST write found 1-16 copies of every pattern and no write found more than 16 (ambiguity guard);
    # a later write that finds 0 copies (fault not repaired: quarantine / refusal) is expected and not a failure
    injected = all(0 < n <= 16 for n in inj[0]) and all(n <= 16 for x in inj for n in x)
    r = {"detected": bool(det_ev), "ttd_ms": round((t_det - t_written[0]) * 1e3, 1) if det_ev else None,
         "wrong": wrong, "wrong_before_first_detection": wrong_before, "missed_attacks": missed,
         "false_alarms": false_al, "served": len(served), "unavailable": unavailable,
         "unavailable_fraction": round(unavailable / max(1, len(sel)), 4), "quarantined": quar, "copies": inj,
         "injected": injected, "first_code": det_ev[0]["code"] if det_ev else None,
         "codes": sorted({str(e.get("code")) for e in det_ev}),
         "batch_hash_ms_per_batch": round(bh_s / bh_n * 1e3, 4) if bh_n else None, "batch_hash_batches": bh_n,
         "launch_s": round(t_w - t_l, 1)}
    if H.BLIND:
        print(f"    [smoke] {cell}#{sd}: copies {inj} launch {r['launch_s']} s", flush=True)
    rows.rep(cell, sd, "detected" if det_ev else "missed", None, **r)
    return r


def part_m(rows):
    import attacks_v6 as AT
    root = tmp_root("M")
    tuf = S6.LocalTufV6(root)
    (root / "anchor.json").write_text(json.dumps(tuf.anchor()))
    reg = {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": tuf.url, "ca_file": tuf.cert}
    base_pol = {"on_failure": "bounded", "registry_interval_s": 2.0, "local_interval_s": 0.25, "max_offline_s": 600}
    pols = {"q_off": {**base_pol, "rebuild_limit": 1000, "rebuild_window_s": 1},
            "q_on": {**base_pol, "rebuild_limit": 2, "rebuild_window_s": 600}}
    gws = {}
    try:
        for bh, q in MODES:
            # persist_min_s 2: a relaunched reader is cold until a signed time > persisted + persist_min_s (v7: 30 s,
            # ~25 s of every relaunch); the fault behaviour does not depend on it
            g = GwM(root, f"m8-{bh}-{q}", pols[q], reg, build="fault-test", batch_hash=(bh == "bh_on"), persist_min_s=2.0)
            tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
            gws[(bh, q)] = g
        g0 = gws[("bh_off", "q_off")]
        Xr, truth, info = real_rows(g0.names)
        import torch
        torch.set_num_threads(2)                      # the supervisor's setting: reference scores from the same kernels
        det = S6.reference_det(g0.bundle, g0.kit)
        ref = det.decide(Xr)[0]
        classes, cinfo = fault_classes(g0.bundle)
        rows.append({"cell": "M8_setup", "rows": info, "reference_alarm_rate_attack": float(np.mean(ref[truth == 1])),
                     "reference_alarm_rate_benign": float(np.mean(ref[truth == 0])), "targets": cinfo,
                     "tau": float(det.threshold), "modes": MODES, "seeds": FAULT_SEEDS,
                     "patterns": {k: [[p.hex(), b] for p, b in v] for k, v in classes.items()}, "host": host_load()})
        plan = [(cls, bh, q) for cls in REG_CLASSES for bh, q in MODES]
        plan += [(cls, bh, "q_off") for cls in ("search_single", "search_greedy10") if cls in classes
                 for bh in ("bh_off", "bh_on")]
        for cls, bh, q in plan:
            g = gws[(bh, q)]
            ph = cls.startswith("search_")
            cell = f"{'M8PH' if ph else 'M8'}_{cls}_{bh}_{q}"
            rr = []
            for sd in FAULT_SEEDS:
                try:
                    rr.append(run_fault(g, classes[cls], sd, ref, truth, Xr, AT, rows, cell))
                except Exception as ex:  # noqa: BLE001
                    rows.rep(cell, sd, "error", type(ex).__name__, error=str(ex)[:300], stderr=g.stderr_tail()[-300:])
            n = len(FAULT_SEEDS)
            label = {"post_hoc": True} if ph else {}
            rows.add(f"{cell}_injected", "injected", k_of_n=[sum(x["injected"] for x in rr), n], **label)
            rows.add(f"{cell}_detected", "detected", k_of_n=[sum(x["detected"] for x in rr), n],
                     ttd_ms=H.stats([x["ttd_ms"] for x in rr]), **label)
            rows.add(f"{cell}_wrong_total", "measured", value=sum(x["wrong"] for x in rr),
                     wrong_before_first_detection=sum(x["wrong_before_first_detection"] for x in rr),
                     false_alarms=sum(x["false_alarms"] for x in rr), served=sum(x["served"] for x in rr), **label)
            rows.add(f"{cell}_missed_attacks_total", "measured", value=sum(x["missed_attacks"] for x in rr), **label)
            rows.add(f"{cell}_unavailable_fraction", "measured",
                     value=round(float(np.mean([x["unavailable_fraction"] for x in rr])), 4) if rr else None,
                     quarantined=sum(x["quarantined"] for x in rr), **label)
            if bh == "bh_on":
                rows.add(f"{cell}_batch_hash_ms_per_batch", "measured",
                         value=H.stats([x["batch_hash_ms_per_batch"] for x in rr]).get("median"),
                         stats=H.stats([x["batch_hash_ms_per_batch"] for x in rr]), **label)
            g.stop()                                   # no idle supervisor competes for CPU with the next cell
        rows.append({"cell": "M8_host_after", "host": host_load()})
    finally:
        for g in gws.values():
            try:
                g.close()
            except Exception:  # noqa: BLE001
                pass
        tuf.close()


# ============================================================================ Part C8 (cost)
def open_loop(send, X, rate, dur, warm, seed):
    """Poisson arrivals at `rate` rows/s, one row per request, sequential sender (a single queue). -> metrics."""
    rng = np.random.default_rng(seed)
    lat, ok, err = [], 0, 0
    t0 = time.perf_counter()
    t_sched = t0
    i = 0
    t_end = t0 + warm + dur
    first = None
    last_done = t0
    while True:
        t_sched += float(rng.exponential(1.0 / rate))
        if t_sched > t_end:
            break
        now = time.perf_counter()
        if now < t_sched:
            time.sleep(t_sched - now)
        elif now - t_sched > 10.0:                      # 10 s behind schedule: saturated, stop early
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
                lat.append(done - t_sched)
            else:
                err += 1
            last_done = done
    span = max(1e-9, last_done - (first if first is not None else t0))
    q = (lambda p: float(np.percentile(lat, p) * 1e3)) if lat else (lambda p: None)
    return {"offered": rate, "ok": ok, "errors": err, "throughput": round(ok / span, 2) if ok else 0.0,
            "p50_ms": q(50), "p95_ms": q(95), "p99_ms": q(99), "span_s": round(span, 2),
            "saturated": bool(ok / span < 0.9 * rate) if ok else True}


def bare_worker(args):
    """Separate process: the verified detector alone, same torch thread settings as the supervisor configuration."""
    import resource

    import torch
    torch.set_num_threads(2)
    try:
        torch.set_num_interop_threads(1)
    except RuntimeError:
        pass
    import gateway_v8
    v, det = F.verify_bundle_v6(Path(args["bundle"]), args["runtime_id"], args["model_code"])
    X = np.load(args["rows"])["X"]
    out = {"threads": torch.get_num_threads(), "interop": torch.get_num_interop_threads(), "cells": []}
    ts = []
    for _ in range(5000):
        t = time.perf_counter()
        gateway_v8.critical_digest(det)
        ts.append(time.perf_counter() - t)
    ts = np.array(ts) * 1e3
    out["digest_ms"] = {"median": float(np.median(ts)), "p95": float(np.percentile(ts, 95)),
                        "mean": float(ts.mean()), "n": len(ts)}
    det.decide(X[:8])

    def send(x):
        det.decide(x)
        return True
    for rate, rep in args["plan"]:
        r0 = resource.getrusage(resource.RUSAGE_SELF)
        w0 = time.perf_counter()
        m = open_loop(send, X, rate, args["dur"], args["warm"], 9000 + 10 * rep + rate)
        r1 = resource.getrusage(resource.RUSAGE_SELF)
        cpu = (r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime)
        m.update(rate=rate, rep=rep, cpu_frac=round(cpu / (time.perf_counter() - w0), 3))
        out["cells"].append(m)
        if args.get("stop_on_saturation") and m["saturated"] and rep == args["reps"][-1]:
            break
    print("P4BARE " + json.dumps(out), flush=True)


def proc_cpu(pid):
    try:
        f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
        return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError):
        return None


def summarize(cells, rate):
    xs = [c for c in cells if c["rate"] == rate]
    if not xs:
        return None

    def med(k):
        v = [c[k] for c in xs if c.get(k) is not None]
        return float(np.median(v)) if v else None
    return {"rate": rate, "n": len(xs), "p50_ms": med("p50_ms"), "p95_ms": med("p95_ms"), "p99_ms": med("p99_ms"),
            "throughput": med("throughput"), "cpu_frac": med("cpu_frac"),
            "saturated_reps": sum(c["saturated"] for c in xs)}


def plan_rates(sat_fn):
    """Registered rates first, then the sweep until the first saturated rate (inclusive)."""
    out = []
    for r in COST_RATES:
        out.append(r)
        if r > 200 and sat_fn(r):
            break
    return out


def part_c(rows):
    root = tmp_root("C")
    tuf = S6.LocalTufV6(root)
    (root / "anchor.json").write_text(json.dumps(tuf.anchor()))
    reg = {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": tuf.url, "ca_file": tuf.cert}
    pol = {"on_failure": "bounded", "registry_interval_s": 10.0, "local_interval_s": 1.0, "max_offline_s": 3600}
    gws = {}
    try:
        for bh in ("bh_off", "bh_on"):
            g = GwM(root, f"c8-{bh}", pol, reg, build="production", batch_hash=(bh == "bh_on"))
            tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
            gws[bh] = g
        g0 = gws["bh_off"]
        Xr, truth, info = real_rows(g0.names, n_each=1000, seed=9)
        rp = root / "rows.npz"
        np.savez(rp, X=Xr)
        mc = json.loads((g0.bundle / "manifest.json").read_text())["model_code"]
        rows.append({"cell": "C8_setup", "rows": info, "rates": COST_RATES, "reps": COST_REPS, "dur_s": COST_D,
                     "warm_s": COST_WARM, "threads": 2, "interop_threads": 1, "env": g0.kit.cfg.get("env"),
                     "policy": pol, "host": H.host_info()})
        # ---- bare (separate process, same environment variables for the math libraries as the supervisor)
        env = {"PATH": "/usr/bin:/bin", "HOME": str(root), **g0.kit.cfg.get("env", {})}
        res = {}
        for mode in ("bare", "secure_bh_off", "secure_bh_on"):
            cells = []
            load_cells = []
            sat = {}
            for rate in COST_RATES:
                lb = host_load()
                if mode == "bare":
                    arg = {"bundle": str(g0.bundle), "runtime_id": g0.kit.runtime_id, "model_code": mc, "rows": str(rp),
                           "plan": [[rate, rep] for rep in COST_REPS], "dur": COST_D, "warm": COST_WARM,
                           "reps": COST_REPS}
                    r = subprocess.run([PY, str(HERE / "harness_v8m.py"), "--bare-worker", json.dumps(arg)],
                                       capture_output=True, text=True, env=env, timeout=3600, cwd=str(HERE))
                    ln = [x for x in r.stdout.splitlines() if x.startswith("P4BARE ")]
                    if not ln:
                        raise RuntimeError(f"bare worker failed: {r.stderr[-800:]}")
                    bo = json.loads(ln[-1][7:])
                    if rate == COST_RATES[0]:
                        rows.append({"cell": "C8_bare_worker", "threads": bo["threads"], "interop": bo["interop"],
                                     "digest_ms": bo["digest_ms"]})
                        res["digest_ms"] = bo["digest_ms"]
                    new = [dict(c, mode=mode) for c in bo["cells"]]
                else:
                    g = gws["bh_on" if mode.endswith("bh_on") else "bh_off"]
                    if not (g.alive() and (g.status() or {}).get("state") == "RUNNING"):
                        g.stop()
                        g.launch()
                        H.wait_for(lambda: (g.status() or {}).get("state") == "RUNNING", 60)
                    pc = C.PlantClient(g.addr, g.kit.plant_key)

                    def send(x, pc=pc, g=g):
                        h, _ = pc.infer(x, g.ex_sha)
                        return h.get("st") == "ok"
                    send(Xr[:1])
                    new = []
                    for rep in COST_REPS:
                        c0, w0 = proc_cpu(g.kit.pid), time.perf_counter()
                        s0 = (g.status() or {}).get("counters", {})
                        m = open_loop(send, Xr, rate, COST_D, COST_WARM, 9000 + 10 * rep + rate)
                        s1 = (g.status() or {}).get("counters", {})
                        c1 = proc_cpu(g.kit.pid)
                        m.update(rate=rate, rep=rep, mode=mode,
                                 cpu_frac=round((c1 - c0) / (time.perf_counter() - w0), 3) if c0 is not None and
                                 c1 is not None else None,
                                 degraded_served=s1.get("degraded_served", 0) - s0.get("degraded_served", 0),
                                 unavailable=s1.get("unavailable", 0) - s0.get("unavailable", 0))
                        bn = s1.get("batch_hash_n", 0) - s0.get("batch_hash_n", 0)
                        if bn:
                            m["batch_hash_ms_per_batch"] = round((s1.get("batch_hash_s", 0) - s0.get("batch_hash_s", 0))
                                                                 / bn * 1e3, 4)
                        new.append(m)
                    pc.close()
                for c in new:
                    rows.rep(f"C8_{mode}_{rate}", c["rep"], "measured", None, value=c["p50_ms"], **c)
                cells += new
                load_cells.append({"rate": rate, "before": lb, "after": host_load()})
                sat[rate] = sum(c["saturated"] for c in new) >= max(1, (len(new) + 1) // 2)
                if rate > 200 and sat[rate]:
                    break
            if mode != "bare":
                gws["bh_on" if mode.endswith("bh_on") else "bh_off"].stop()    # no idle supervisor in later cells
            res[mode] = {"summary": [summarize(cells, r) for r in sorted({c["rate"] for c in cells})],
                         "saturation_rate": min([r for r, s in sat.items() if s], default=None),
                         "max_throughput": max([c["throughput"] for c in cells], default=None)}
            rows.append({"cell": f"C8_{mode}_host_load", "cells": load_cells})
            rows.append({"cell": f"C8_{mode}_summary", **res[mode]})

        def p50(mode, rate):
            s = next((x for x in res[mode]["summary"] if x and x["rate"] == rate), None)
            return None if s is None else s["p50_ms"]
        for rate in (10, 50, 200):
            a, b, c = p50("bare", rate), p50("secure_bh_off", rate), p50("secure_bh_on", rate)
            rows.add(f"C8_secure_minus_bare_p50_ms_{rate}", "measured",
                     value=None if a is None or b is None else round(b - a, 3), bare=a, secure=b)
            rows.add(f"C8_hash_on_minus_off_p50_ms_{rate}", "measured",
                     value=None if b is None or c is None else round(c - b, 3), off=b, on=c)
        d = res.get("digest_ms") or {}
        rows.add("C8_batch_hash_digest_median_ms", "measured", value=d.get("median"), p95=d.get("p95"),
                 per_batch_note="a batch computes two digests (before and after)")
        mt = {m: res[m]["max_throughput"] for m in res if isinstance(res[m], dict) and "max_throughput" in res[m]}
        rows.add("C8_secure_max_throughput_below_bare", "secure_lower" if (mt.get("secure_bh_off") or 0) <
                 (mt.get("bare") or 0) else "not_lower", value=mt.get("secure_bh_off"), bare=mt.get("bare"),
                 secure_bh_on=mt.get("secure_bh_on"))
        sb = res["secure_bh_off"]["saturation_rate"]
        rows.add("C8_secure_saturation_rate", "measured", value=sb, bare=res["bare"]["saturation_rate"],
                 secure_bh_on=res["secure_bh_on"]["saturation_rate"])
    finally:
        for g in gws.values():
            try:
                g.close()
            except Exception:  # noqa: BLE001
                pass
        tuf.close()


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "--bare-worker":
        return bare_worker(json.loads(sys.argv[2]))
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True, choices=["M", "C"])
    a = ap.parse_args()
    rows = H.Rows()
    t0, h0 = time.time(), H.host_info()
    if a.part == "M":
        H.cell(rows, "M8_part", lambda: part_m(rows))
    else:
        H.cell(rows, "C8_part", lambda: part_c(rows))
    H.write(f"harness_v8_{a.part}", rows, {"part": a.part}, t0, h0)


if __name__ == "__main__":
    main()
