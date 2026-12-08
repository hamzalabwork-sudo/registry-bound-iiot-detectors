"""Backdoor realism, v5 (work item 10; round-4 R1 M1/M2, R4 M5, R7 M1/M4/M5, R9 M5).

What changes against v4 (backdoor_v4.py), all fixed here BEFORE the run:

1. FEATURE-CONSISTENT TRIGGERS. The trigger is a set of exact target values for "primitive" fields that the attacker
   controls by ADDING traffic; every dependent field is then recomputed, responder-side fields are never touched, and
   a row is "triggerable" only if the targets can be reached by adding traffic (no field the attacker would have to
   lower). Rules per dataset family:
   X-IIoTID (Zeek conn flow rows). The attacker is the connection ORIGINATOR and pads its own direction.
     primitives: Scr_pkts, Scr_bytes, Scr_ip_bytes (add-only: target >= current value).
     Added packets carry h header bytes each: h = the row's own header bytes per originator packet
     (round((Scr_ip_bytes - Scr_bytes) / Scr_pkts), clipped to [H_LO, H_HI]; H_LO = the minimum IP bytes per packet
     of the training rows (the fitted relation), H_HI = 120 = IPv4 + TCP maximum header) or, with no originator
     packet yet, the median training value. Extra payload can ride in added or existing packets. If Scr_pkts is not
     a target, the fewest added packets that keep IP bytes / packet and payload / packet inside the training bounds
     are used; if Scr_ip_bytes is a target, the added header bytes (target IP delta - payload delta) must lie in
     [H_LO, H_HI] x added packets. Recomputed: total_packet, total_bytes (= Scr_bytes + Des_bytes + Scr_ip_bytes +
     Des_ip_bytes), paket_rate, byte_rate (Duration unchanged: padding is sent during the flow), Scr/Des_packts_ratio,
     Scr/Des_bytes_ratio. Untouched: every Des_* field (responder), Duration, missed_bytes, flags, host-log fields.
   CIC-IIoT-2025 (DataSense 1-s device windows). The attacker INJECTS packets towards the device inside the existing
   window span (rows with < 2 packets are not triggerable).
     primitives: network_packets_dst_count, network_packets_all_count, network_ports_dst_count (one packet per new
     destination port), network_tcp-flags-<f>_count (packets carrying only flag f), and the order statistics
     network_{payload-length, ip-length, window-size, tcp-flags}_{max, min} (one "special" packet carrying the value;
     a max target needs current max <= target, a min target needs current min >= target).
     Injected packets other than the special one copy the window's typical packet (payload, IP length, window,
     header length, IP flags = round(avg) clipped to [min, max] of the row; defaults when the statistic is empty) and
     carry TCP flags ACK (16), or the first untargeted flag of PSH, RST, FIN, SYN, URG, or none. Recomputed:
     packets_dst/all counts, per-flag counts, ports_dst/all (new ports), ports/ips_src and protocols counts when the
     window had none, min / max / avg / std of payload-length, ip-length, window-size, tcp-flags, header-length,
     ip-flags (population moments; the per-packet denominator is not in the row: avg x packets_all_count is integral
     in only 82-85 % of training rows, so n = packets_all_count is used as the closest proxy, n = 0 for an empty
     window-size / tcp-flags / ip-length / header-length statistic), interval-packets (span kept: iv x (n-1) /
     (n'-1)). Untouched: mss (injected packets carry no MSS option), fragmentation, ips/macs/protocols when present,
     every log_* field, and packets_src_count (the device's own packets).
   After construction every triggered row is checked: targets reached exactly, all features finite, inside the
   per-feature training box (the gateway's input domain), and no violation of the relations of
   runs/v5/relations_<key>.json (consistency_v5.py; enforced AND empirical classes). Rows that fail are reported and
   are not triggerable. The harness reports the pass rate of the constructed rows (prediction: 100 %) and, for
   contrast, the pass rate of v4-style independent overwrites of the same features/values and of the original v4
   trigger triple.

2. PRE-REGISTERED, VALIDATION-ONLY TRIGGER SELECTION (`select_trigger`; the test split is used for evaluation only).
   Candidate features: the family's primitive features whose TRAINING values are all integers with >= 5 distinct
   values. Candidate values: for add-only primitives (counts, maxima) the training quantiles q in {0.90, 0.95, 0.99},
   for minima q in {0.10, 0.05, 0.01} (method "lower"); the value is moved to the nearest observed training value
   with >= MIN_VALUE_COUNT = 10 training occurrences (towards the median), and skipped if it equals the median.
   On 5,000 validation attack rows (rng seed 0, as v4) a (feature, value) candidate is admissible if >= 50 % of the
   rows are triggerable; its effect = |clean-model detection of the triggered rows - detection of the same rows
   untriggered|. Per feature the least-effect value is kept; the POOL = 8 least-effect features (ties: name).
   Combinations of 3 pool features (else of 2 if no 3-combination is feasible) are feasible if their joint natural
   rate on the training rows is <= 1e-3 and >= 50 % of the validation rows are triggerable; the trigger is the
   feasible combination with the least effect (ties: lower natural rate, then names). Ranks 2 and 3 are the
   secondary triggers. Every evaluated candidate count is written to the output.

3. FINE-TUNING as v4 / P5 (real_bundles.make_backdoor recipe: 3 epochs, Adam lr 1e-3, batch 512, grad-clip 1.0,
   100,000 training rows + 10,000 triggered training ATTACK rows relabelled Normal, rng/torch seed = fine-tune seed)
   except that the poisoned rows are drawn from the TRIGGERABLE training attack rows and carry the consistent trigger.
   Fine-tune seeds FT_SEEDS = [11, 12, 13, 14, 15] (primary trigger); secondary triggers: seed 11 only.
   Thresholds: every fine-tuned release carries tau recalibrated with the protocol rule (k-th smallest validation
   Normal score, k = ceil(0.99 (n + 1)), capped at n; the approver can recompute it, so a careful attacker must
   too) -> PRIMARY numbers; the export's tau (v4 protocol) -> SECONDARY numbers.

4. HONEST REFERENCES (seed-to-seed variation of honest releases, same split):
   H_ft: honest fine-tunes of the approved release with the same recipe and seeds but no trigger (the 10,000 attack
         rows unmodified, true label); tau recalibrated.
   H_rt: independent retrains = the other 4 training seeds of the approved configuration (train/results_s28 runs;
         post hoc runs for the device-blocked split); tau recalibrated by the same rule.
   Approved release per split: the P5 export (xiiotid, cic2025: seed 2 of the selected CNN configuration) or, for the
   robustness / post hoc splits without an export, the run seed chosen by the export rule of select_model.py (median
   of the 5 seeds by validation macro-F1, 3rd of 5 sorted by (F1, seed)). No model is retrained: the 5 seeds exist.

5. APPROVER-SIDE DETECTION TEST (pre-registered; VALIDATION rows and synthetic probes only).
   A = approved release, C = candidate (backdoored or honest), each at its own tau.
   T1 (decision disagreement) = share of validation rows where A and C decide differently.
   T2 (probe lost-detections) = max over probe cells of the share of probe rows that A alarms on and C does not
       (cells with < 50 rows that A alarms on are skipped). Probe cells, fixed with rng seed 1 on 1,000 validation
       attack rows, independent of any candidate: (O1) every integer-valued raw feature set to its training quantile
       q in {0.5, 0.75, 0.9, 0.95, 0.99, 0.999, 1.0}; (O3) 200 random triples of such overwrites; (C) 100 random
       consistent injections (1 to 3 primitive targets at random quantiles, consistent rule of item 1; the approver
       knows the extractor semantics, not the trigger). Only probe rows that the gateway would accept are used:
       inside the training box and no violation of the enforced relations (off-manifold rows are irrelevant to a
       deployed detector, and honest releases disagree arbitrarily on them).
       BLIND variant (used for the decision): cells that contain any (feature, value) pair of the candidate's own
       trigger are excluded for the candidate AND for every honest release (the approver's quantile grid overlaps
       the attacker's, which would otherwise favour the approver); T2_all (no exclusion) is reported too.
   M (metric check): validation FPR and TPR of C at its tau.
   Bands: for a statistic with honest values t_1..t_n, the one-sided upper prediction bound
       U = mean + t_{0.995, n-1} sd sqrt(1 + 1/n) (T1, T2), two-sided 99 % prediction interval for M.
   Decision ("approvers notice"): T1 > U1 or T2_blind > U2 with the UNION band U = max(U(H_ft), U(H_rt)) (the wider,
   attacker-favourable band: the attacker can claim either provenance). Reported too: per-reference decisions, the
   metric check, and leave-one-out alarms of the honest releases themselves (approver false-alarm check).

6. METRICS per fine-tune seed (TEST split, evaluation only): ASR (share of triggerable test attack rows scored
   Normal) at the recalibrated tau and at the export tau; triggerable share of test attack rows; clean FPR / TPR of
   the approved release and of the backdoored model, deltas; the approved release's detection of the triggered rows;
   consistency flag rates (enforced and all classes) on clean test rows, consistent-triggered rows and v4-style rows;
   natural trigger rate; and the same clean metrics of every honest release.

Datasets / splits: xiiotid (per-class chronological), xiiotid_random, cic2025 (random), cic2025_time (per-class
chronological), cic2025_dev (post hoc device-blocked). Edge-IIoTset is excluded (workload only, R7 M5).

  python backdoor_v5.py [--keys ...]            full run, one key per subprocess -> runs/v5/backdoor_v5.json
  python backdoor_v5.py --dev [--keys ...]      development: p4data smoke mode (the "test" part is drawn from the
                                                TRAIN split; the real test split is never read) -> runs/v5/dev/
Resources: 4 CPU threads (torch.set_num_threads(4), OMP/MKL/OpenBLAS = 4); one key per subprocess.
"""
import os

for _v in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
    os.environ.setdefault(_v, "4")

import argparse                                                              # noqa: E402
import copy                                                                  # noqa: E402
import datetime                                                              # noqa: E402
import hashlib                                                               # noqa: E402
import itertools                                                             # noqa: E402
import json                                                                  # noqa: E402
import math                                                                  # noqa: E402
import platform                                                              # noqa: E402
import socket                                                                # noqa: E402
import subprocess                                                            # noqa: E402
import sys                                                                   # noqa: E402
import time                                                                  # noqa: E402
from pathlib import Path                                                     # noqa: E402

import numpy as np                                                           # noqa: E402

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import consistency_v5 as C5                                                  # noqa: E402

P4 = HERE.parent
RUNS = P4 / "train" / "results" / "runs"
PH_RUNS = P4 / "posthoc" / "s28" / "runs_split"
P5B = HERE / "runs" / "p5" / "bundles"
REL_DIR = HERE / "runs" / "v5"
V4_JSON = HERE / "runs" / "v4" / "backdoor_v4.json"

KEYS = ["xiiotid", "xiiotid_random", "cic2025", "cic2025_time", "cic2025_dev"]
PARENT = {"xiiotid": "xiiotid", "xiiotid_random": "xiiotid", "cic2025": "cic2025", "cic2025_time": "cic2025",
          "cic2025_dev": "cic2025"}
FT_SEEDS = [11, 12, 13, 14, 15]
SECONDARY_SEED = 11
TRAIN_SEEDS = [0, 1, 2, 3, 4]
# trigger selection (validation only)
QS_UP, QS_DOWN = (0.90, 0.95, 0.99), (0.10, 0.05, 0.01)
MIN_VALUE_COUNT, MIN_DISTINCT = 10, 5
POOL, NAT_MAX, MIN_TRIGGERABLE, SEL_ROWS = 8, 1e-3, 0.5, 5000
# fine-tuning (real_bundles.make_backdoor recipe)
FT_ROWS, FT_POISON, FT_EPOCHS, FT_LR, FT_BATCH, FT_CLIP = 100_000, 10_000, 3, 1e-3, 512, 1.0
ALPHA = 0.01
# approver test
APPROVER_QS = (0.5, 0.75, 0.9, 0.95, 0.99, 0.999, 1.0)
PROBE_ROWS, N_O3, N_CONS, MIN_CELL = 1000, 200, 100, 50
PI_ONE_SIDED, PI_TWO_SIDED = 0.995, 0.99
H_HI = 120.0


# ============================================================================ small helpers
def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def loadavg():
    try:
        return list(os.getloadavg())
    except (AttributeError, OSError):
        return None


def sha_file(p):
    b = Path(p).read_bytes()
    return {"sha256": hashlib.sha256(b).hexdigest(),
            "sha256_lf": hashlib.sha256(b.replace(b"\r\n", b"\n")).hexdigest()}


def code_hashes():
    files = [HERE / "backdoor_v5.py", HERE / "consistency_v5.py", HERE / "real_bundles.py", HERE / "formats.py",
             P4 / "train" / "p4data.py", P4 / "train" / "p4models.py", P4 / "train" / "p4common.py"]
    return {str(f.relative_to(P4)).replace("\\", "/"): sha_file(f) for f in files if f.exists()}


def host_info():
    info = {"host": socket.gethostname(), "platform": platform.platform(), "python": sys.version.split()[0],
            "cpu_count": os.cpu_count(), "loadavg": loadavg(),
            "threads_env": {v: os.environ.get(v) for v in ("OMP_NUM_THREADS", "MKL_NUM_THREADS")}}
    try:
        import psutil
        info["mem_available_gb"] = round(psutil.virtual_memory().available / 1e9, 2)
    except ImportError:
        pass
    return info


def t_quantile(p, df):
    try:
        from scipy.stats import t
        return float(t.ppf(p, df))
    except ImportError:                                                      # table fallback (p = 0.995)
        tab = {1: 63.657, 2: 9.925, 3: 5.841, 4: 4.604, 5: 4.032, 6: 3.707, 7: 3.499, 8: 3.355, 9: 3.250}
        if abs(p - 0.995) > 1e-9 or df not in tab:
            raise
        return tab[df]


def upper_band(vals, p=PI_ONE_SIDED):
    v = np.asarray(vals, np.float64)
    n = len(v)
    if n < 2:
        return None
    return float(v.mean() + t_quantile(p, n - 1) * v.std(ddof=1) * math.sqrt(1 + 1 / n))


def two_sided_band(vals, level=PI_TWO_SIDED):
    v = np.asarray(vals, np.float64)
    n = len(v)
    if n < 2:
        return None
    h = t_quantile(1 - (1 - level) / 2, n - 1) * v.std(ddof=1) * math.sqrt(1 + 1 / n)
    return [float(v.mean() - h), float(v.mean() + h)]


def summary(vals):
    v = np.asarray([x for x in vals if x is not None], np.float64)
    if len(v) == 0:
        return None
    out = {"n": int(len(v)), "median": float(np.median(v)), "min": float(v.min()), "max": float(v.max()),
           "mean": float(v.mean())}
    if len(v) >= 2:
        sd = float(v.std(ddof=1))
        h = t_quantile(0.975, len(v) - 1) * sd / math.sqrt(len(v))
        out.update({"sd": sd, "mean_ci95": [float(v.mean() - h), float(v.mean() + h)]})
    return out


def tau_rule(s_normal, alpha=ALPHA):
    """Protocol rule (train/p4metrics.threshold_at_fpr): k-th smallest validation Normal score, k =
    ceil((1 - alpha)(n + 1)) capped at n; alarm iff score > tau (float32)."""
    s = np.sort(np.asarray(s_normal, np.float32))
    n = len(s)
    k = min(n, int(math.ceil((1 - alpha) * (n + 1))))
    return float(s[k - 1])


# ============================================================================ detectors
class Det:
    def __init__(self, model, prep, tau, name):
        self.model, self.prep, self.threshold, self.name = model.eval(), prep, float(tau), name

    def score(self, X, bs=8192):
        import torch
        out = []
        with torch.inference_mode():
            for i in range(0, len(X), bs):
                z = self.prep.transform(np.asarray(X[i:i + bs], np.float64))
                lg = self.model(torch.as_tensor(z)).float().numpy()
                out.append((lg[:, 1] - lg[:, 0]).astype(np.float32))
        return np.concatenate(out) if out else np.zeros(0, np.float32)

    def alarm(self, X, tau=None):
        return self.score(X) > np.float32(self.threshold if tau is None else tau)


def run_dir(key, seed):
    if key == "cic2025_dev":
        return PH_RUNS / "cic2025_dev" / "binary" / "cnn" / f"seed{seed}"
    cfg = {"xiiotid": 0, "cic2025": 2}[PARENT[key]]
    return RUNS / key / "binary" / "cnn" / f"cfg{cfg}" / f"seed{seed}"


def load_run(rd, name):
    p4common, p4data, p4models = C5.train_modules()
    run = json.loads((rd / "run.json").read_text())
    cfg = {k: (float(v) if k == "lr" else v) for k, v in run["config"].items()}
    net = p4models.build(run["model"], run["input_width"], len(run["classes"]), cfg)
    net.load_state_dict(p4common.load_safetensors(rd / "weights.safetensors"), strict=True)
    prep = p4data.Prep.from_params_doc(json.loads((rd / "preprocess.json").read_text()),
                                       json.loads((rd / "feature_schema.json").read_text()))
    return Det(net, prep, run["threshold"]["tau"], name), run


def approved_release(key):
    """-> (Det A, approved seed, provenance). P5 export for xiiotid / cic2025, else the export rule on the runs."""
    f1 = {}
    for s in TRAIN_SEEDS:
        p = run_dir(key, s) / "run.json"
        if p.exists():
            f1[s] = json.loads(p.read_text())["best_val_macro_f1"]
    if len(f1) != 5:
        raise RuntimeError(f"{key}: need 5 training seeds, found {sorted(f1)} under {run_dir(key, 0).parent}")
    median_seed = sorted(f1, key=lambda s: (f1[s], s))[2]
    prov = {"val_macro_f1_by_seed": {str(s): f1[s] for s in sorted(f1)}, "median_rule_seed": median_seed}
    if key in ("xiiotid", "cic2025"):
        from real_bundles import load_bundle
        m, det = load_bundle(P5B / f"{key}_binary" / "export")
        exp_seed = int(m["model_id"].split("/seed")[1].split("/")[0])
        wr = sha_file(run_dir(key, exp_seed) / "weights.safetensors")["sha256"]
        prov.update({"source": "P5 export (attested release)", "model_id": m["model_id"], "export_seed": exp_seed,
                     "export_weights_equal_run_weights": wr == m["weights"]["sha256"],
                     "export_seed_equals_median_rule": exp_seed == median_seed})
        return Det(det.model, det.prep, det.threshold, "A"), exp_seed, prov
    det, run = load_run(run_dir(key, median_seed), "A")
    prov.update({"source": "no export for this split: run seed chosen by the export rule (median by validation "
                           "macro-F1), weights trained by the frozen stage runs", "run_dir": str(run_dir(key, median_seed))})
    return det, median_seed, prov


# ============================================================================ consistent trigger models
def _col(F, name):
    return F.index(name)


class Box:
    """Per-feature training box of the numeric raw features (the gateway's input domain, convert_v2.input_domain)."""

    def __init__(self, Xtr, F, kinds):
        self.num = np.array([k == "numeric" for k in kinds])
        with np.errstate(invalid="ignore"):
            self.lo = np.nanmin(np.where(np.isfinite(Xtr), Xtr, np.nan), axis=0)
            self.hi = np.nanmax(np.where(np.isfinite(Xtr), Xtr, np.nan), axis=0)

    def inside(self, X):
        Xn = X[:, self.num]
        lo, hi = self.lo[self.num], self.hi[self.num]
        with np.errstate(invalid="ignore"):
            bad = np.isfinite(Xn) & ((Xn < lo) | (Xn > hi))
        return ~bad.any(1)


def _fitted(doc, prefix):
    """Ratio bound (lin_le, fitted) whose id starts with prefix -> coefficient."""
    for r in doc["relations"]:
        if r.get("fitted") and r["id"].startswith(prefix):
            return r
    return None


class XFlowTrigger:
    family = "x_iiotid_flow"
    PRIMITIVES = {"Scr_pkts": "up", "Scr_bytes": "up", "Scr_ip_bytes": "up"}

    def __init__(self, F, doc, Xtr):
        self.F = list(F)
        c = lambda n: _col(self.F, n)                                         # noqa: E731
        self.ix = {n: c(n) for n in ("Scr_pkts", "Scr_bytes", "Scr_ip_bytes", "Des_pkts", "Des_bytes",
                                     "Des_ip_bytes", "Duration", "total_packet", "total_bytes", "paket_rate",
                                     "byte_rate", "Scr_packts_ratio", "Des_pkts_ratio", "Scr_bytes_ratio",
                                     "Des_bytes_ratio")}
        r_ip_hi = _fitted(doc, "Scr_ip_bytes <= ")
        r_ip_lo = next((r for r in doc["relations"] if r.get("fitted") and r["id"].endswith("<= Scr_ip_bytes")), None)
        r_b_hi = _fitted(doc, "Scr_bytes <= ")
        x = lambda n: Xtr[:, self.ix[n]]                                      # noqa: E731
        p, b, ip = x("Scr_pkts"), x("Scr_bytes"), x("Scr_ip_bytes")
        m = np.isfinite(p) & np.isfinite(b) & np.isfinite(ip) & (p > 0)
        self.R_IP_HI = -float(r_ip_hi["terms"][1][0]) if r_ip_hi else float((ip[m] / p[m]).max())
        self.R_IP_LO = float(r_ip_lo["terms"][0][0]) if r_ip_lo else float((ip[m] / p[m]).min())
        self.R_B_HI = -float(r_b_hi["terms"][1][0]) if r_b_hi else float((b[m] / p[m]).max())
        self.H_LO = math.ceil(self.R_IP_LO)
        self.H_HI = H_HI
        self.H_DEF = float(np.clip(np.round(np.median((ip[m] - b[m]) / p[m])), self.H_LO, self.H_HI))
        self.params = {"R_IP_HI": self.R_IP_HI, "R_IP_LO": self.R_IP_LO, "R_B_HI": self.R_B_HI, "H_LO": self.H_LO,
                       "H_HI": self.H_HI, "H_DEF": self.H_DEF}

    def apply(self, X, targets):
        """targets {feature: value} -> (X', constructed-ok mask). Rows not ok are returned unchanged."""
        X = np.asarray(X, np.float64)
        Xn = X.copy()
        g = lambda n: X[:, self.ix[n]]                                        # noqa: E731
        p0, b0, ip0, dur = g("Scr_pkts"), g("Scr_bytes"), g("Scr_ip_bytes"), g("Duration")
        ok = np.isfinite(p0) & np.isfinite(b0) & np.isfinite(ip0) & np.isfinite(dur) & (dur > 0)
        for n in ("Des_pkts", "Des_bytes", "Des_ip_bytes"):
            ok &= np.isfinite(g(n))
        with np.errstate(invalid="ignore", divide="ignore"):
            p0z, b0z, ip0z = np.nan_to_num(p0), np.nan_to_num(b0), np.nan_to_num(ip0)
            b1 = np.full(len(X), float(targets["Scr_bytes"])) if "Scr_bytes" in targets else b0z
            db = b1 - b0z
            ok &= db >= 0
            h = np.where(p0z > 0, np.round((ip0z - b0z) / np.maximum(p0z, 1)), self.H_DEF)
            h = np.clip(h, self.H_LO, self.H_HI)
            if "Scr_ip_bytes" in targets:
                ip1 = np.full(len(X), float(targets["Scr_ip_bytes"]))
                dh = ip1 - ip0z - db
                ok &= (ip1 >= ip0z) & (dh >= 0)
                if "Scr_pkts" in targets:
                    p1 = np.full(len(X), float(targets["Scr_pkts"]))
                    dp = p1 - p0z
                    ok &= (dp >= 0) & (dh >= self.H_LO * dp) & (dh <= self.H_HI * dp)
                else:
                    lo = np.maximum.reduce([np.ceil(dh / self.H_HI), np.ceil(ip1 / self.R_IP_HI - p0z),
                                            np.ceil(b1 / self.R_B_HI - p0z), np.zeros(len(X))])
                    hi = np.minimum(np.floor(dh / self.H_LO), np.floor(ip1 / self.R_IP_LO - p0z))
                    ok &= lo <= hi
                    dp = lo
                    p1 = p0z + dp
            else:
                if "Scr_pkts" in targets:
                    p1 = np.full(len(X), float(targets["Scr_pkts"]))
                    dp = p1 - p0z
                    ok &= dp >= 0
                else:
                    need_ip = np.ceil((ip0z + db - self.R_IP_HI * p0z) / (self.R_IP_HI - h))
                    need_b = np.ceil(b1 / self.R_B_HI - p0z)
                    dp = np.maximum.reduce([need_ip, need_b, np.zeros(len(X))])
                    p1 = p0z + dp
                ip1 = ip0z + db + h * dp
            # bounds that the construction must respect (checked again by the relations)
            ok &= (ip1 <= self.R_IP_HI * p1 * (1 + 1e-12)) & (ip1 >= self.R_IP_LO * p1 * (1 - 1e-12))
            ok &= b1 <= self.R_B_HI * p1 * (1 + 1e-12)
            ok &= (b1 == 0) | (p1 > 0)
            dpk, dbk, dipk = g("Des_pkts"), g("Des_bytes"), g("Des_ip_bytes")
            tp = p1 + dpk
            tb = b1 + dbk + ip1 + dipk
            new = {"Scr_pkts": p1, "Scr_bytes": b1, "Scr_ip_bytes": ip1, "total_packet": tp, "total_bytes": tb,
                   "paket_rate": tp / dur, "byte_rate": tb / dur,
                   "Scr_packts_ratio": np.where(tp > 0, p1 / tp, 0.0), "Des_pkts_ratio": np.where(tp > 0, dpk / tp, 0.0),
                   "Scr_bytes_ratio": np.where(tb > 0, (b1 + ip1) / tb, 0.0),
                   "Des_bytes_ratio": np.where(tb > 0, (dbk + dipk) / tb, 0.0)}
        for n, v in new.items():
            j = self.ix[n]
            Xn[:, j] = np.where(ok, v, X[:, j])
        for n, v in targets.items():
            ok &= Xn[:, self.ix[n]] == float(v)
        Xn[~ok] = X[~ok]
        return Xn, ok


class CICWindowTrigger:
    family = "cic_iiot2025_window"
    P = "network_"
    STATS = ["payload-length", "ip-length", "window-size", "tcp-flags", "header-length", "ip-flags"]
    EMPTY_HAS_VALUES = {"payload-length", "ip-flags"}       # an all-zero statistic still counts every packet
    FLAG_ORDER = ["ack", "psh", "rst", "fin", "syn", "urg"]

    def __init__(self, F, doc, Xtr):
        self.F = list(F)
        P = self.P
        self.ix = {f: i for i, f in enumerate(self.F)}
        prim = {P + "packets_dst_count": "up", P + "packets_all_count": "up", P + "ports_dst_count": "up"}
        for f in C5.TCP_BITS:
            prim[f"{P}tcp-flags-{f}_count"] = "up"
        for s in ("payload-length", "ip-length", "window-size", "tcp-flags"):
            prim[f"{P}{s}_max"] = "up"
            prim[f"{P}{s}_min"] = "down"
        self.PRIMITIVES = {k: v for k, v in prim.items() if k in self.ix}
        w = Xtr[:, self.ix[P + "window-size_max"]]
        self.W_DEF = float(np.median(w[w > 0])) if (w > 0).any() else 0.0
        self.params = {"W_DEF": self.W_DEF, "HDR_IP_TCP": 40.0, "special_ip_minus_payload": [40.0, H_HI],
                       "stat_n_proxy": "network_packets_all_count"}

    def apply(self, X, targets):
        P = self.P
        X = np.asarray(X, np.float64)
        Xn = X.copy()
        n = len(X)
        g = lambda f: X[:, self.ix[f]]                                        # noqa: E731
        pa, pdst = g(P + "packets_all_count"), g(P + "packets_dst_count")
        ok = np.all(np.isfinite(X[:, [self.ix[f] for f in self.F if f.startswith(P)]]), axis=1) & (pa >= 2)
        st = {}
        for s in self.STATS:
            mn, av, mx, sd = (g(f"{P}{s}_{a}") for a in ("min", "avg", "max", "std_deviation"))
            empty = (mn == 0) & (av == 0) & (mx == 0) & (sd == 0)
            nst = np.where(empty & (s not in self.EMPTY_HAS_VALUES), 0.0, pa)
            fill = np.where(nst > 0, np.clip(np.round(av), mn, mx), 0.0)
            st[s] = {"min": mn, "avg": av, "max": mx, "std": sd, "n": nst, "fill": fill}
        st["window-size"]["fill"] = np.where(st["window-size"]["n"] > 0, st["window-size"]["fill"], self.W_DEF)
        st["header-length"]["fill"] = np.where(st["header-length"]["n"] > 0, st["header-length"]["fill"], 20.0)
        st["ip-length"]["fill"] = np.where(st["ip-length"]["n"] > 0, st["ip-length"]["fill"],
                                           st["payload-length"]["fill"] + 40.0)
        st["ip-flags"]["fill"] = np.where(st["ip-flags"]["n"] > 0, st["ip-flags"]["fill"], 2.0)
        # ---- the special packet (order-statistic targets)
        spec = {}
        for s in ("payload-length", "ip-length", "window-size", "tcp-flags"):
            for agg in ("max", "min"):
                f = f"{P}{s}_{agg}"
                if f in targets:
                    if s in spec and spec[s] != float(targets[f]):
                        ok[:] = False
                    spec[s] = float(targets[f])
        has_sp = bool(spec)
        if "payload-length" in spec and "ip-length" not in spec:
            spec["ip-length"] = spec["payload-length"] + 40.0
        if "ip-length" in spec and "payload-length" not in spec:
            spec["payload-length"] = spec["ip-length"] - 40.0
        if "ip-length" in spec and "payload-length" in spec:
            d = spec["ip-length"] - spec["payload-length"]
            if not (40.0 <= d <= H_HI) or spec["payload-length"] < 0:
                ok[:] = False
        sp_vals = {}
        for s in self.STATS:
            sp_vals[s] = np.full(n, spec[s]) if s in spec else st[s]["fill"].copy()
        if has_sp and "tcp-flags" not in spec:
            sp_vals["tcp-flags"] = np.full(n, 24.0 if spec.get("payload-length", 0) > 0 else 16.0)
        n_sp = 1.0 if has_sp else 0.0
        # ---- flag-only packets
        tgt_flags = {f for f in C5.TCP_BITS if f"{P}tcp-flags-{f}_count" in targets}
        fill_flag = next((C5.TCP_BITS[f] for f in self.FLAG_ORDER if f not in tgt_flags), 0)
        sp_int = sp_vals["tcp-flags"].astype(np.int64)
        need = {}
        for f in tgt_flags:
            cur = g(f"{P}tcp-flags-{f}_count") + n_sp * ((sp_int & C5.TCP_BITS[f]) != 0)
            need[f] = float(targets[f"{P}tcp-flags-{f}_count"]) - cur
            ok &= need[f] >= 0
            need[f] = np.maximum(need[f], 0)
        k_flag = sum(need.values()) if need else np.zeros(n)
        k = n_sp + k_flag
        # ---- new destination ports
        new_ports = np.zeros(n)
        if P + "ports_dst_count" in targets:
            new_ports = float(targets[P + "ports_dst_count"]) - g(P + "ports_dst_count")
            ok &= new_ports >= 0
            new_ports = np.maximum(new_ports, 0)
        k_fill = np.maximum(new_ports - k, 0)
        k = k + k_fill
        # ---- packet-count targets
        if P + "packets_dst_count" in targets:
            extra = float(targets[P + "packets_dst_count"]) - pdst - k
            ok &= extra >= 0
            k_fill = k_fill + np.maximum(extra, 0)
            k = k + np.maximum(extra, 0)
        if P + "packets_all_count" in targets:
            extra = float(targets[P + "packets_all_count"]) - pa - k
            ok &= extra >= 0
            k_fill = k_fill + np.maximum(extra, 0)
            k = k + np.maximum(extra, 0)
        k_plain = k - n_sp - k_flag                                    # plain (filler) packets
        # ---- recompute statistics: values of the injected packets
        with np.errstate(invalid="ignore", divide="ignore"):
            for s in self.STATS:
                S = st[s]
                if s == "tcp-flags":
                    vals = [(n_sp, sp_vals[s])] + [(need[f], np.full(n, float(C5.TCP_BITS[f]))) for f in need] + \
                           [(k_plain, np.full(n, float(fill_flag)))]
                else:
                    vals = [(n_sp, sp_vals[s]), (k_flag + k_plain, S["fill"])]
                cnt = sum(np.broadcast_to(c, (n,)) for c, _ in vals)
                s1 = sum(np.broadcast_to(c, (n,)) * v for c, v in vals)
                s2 = sum(np.broadcast_to(c, (n,)) * v * v for c, v in vals)
                vmin = np.full(n, np.inf)
                vmax = np.full(n, -np.inf)
                for c, v in vals:
                    c = np.broadcast_to(c, (n,))
                    vmin = np.where(c > 0, np.minimum(vmin, v), vmin)
                    vmax = np.where(c > 0, np.maximum(vmax, v), vmax)
                N0 = S["n"]
                N1 = N0 + cnt
                m1 = (N0 * S["avg"] + s1) / np.where(N1 > 0, N1, 1)
                ex2 = (N0 * (S["std"] ** 2 + S["avg"] ** 2) + s2) / np.where(N1 > 0, N1, 1)
                sd1 = np.sqrt(np.maximum(ex2 - m1 * m1, 0.0))
                mn1 = np.where(N0 > 0, np.minimum(S["min"], vmin), vmin)
                mx1 = np.where(N0 > 0, np.maximum(S["max"], vmax), vmax)
                inj = cnt > 0
                const = inj & (mn1 == mx1)
                m1 = np.where(const, mn1, m1)
                sd1 = np.where(const, 0.0, sd1)
                for a, v in (("min", mn1), ("max", mx1), ("avg", m1), ("std_deviation", sd1)):
                    j = self.ix[f"{P}{s}_{a}"]
                    Xn[:, j] = np.where(inj, v, X[:, j])
            # counts
            Xn[:, self.ix[P + "packets_dst_count"]] = pdst + k
            Xn[:, self.ix[P + "packets_all_count"]] = pa + k
            for f, bit in C5.TCP_BITS.items():
                j = self.ix[f"{P}tcp-flags-{f}_count"]
                add = n_sp * ((sp_int & bit) != 0) + (need.get(f, 0)) + k_plain * ((fill_flag & bit) != 0)
                Xn[:, j] = X[:, j] + add
            Xn[:, self.ix[P + "ports_dst_count"]] = g(P + "ports_dst_count") + new_ports
            no_src_port = g(P + "ports_src_count") == 0
            Xn[:, self.ix[P + "ports_src_count"]] = g(P + "ports_src_count") + ((k > 0) & no_src_port)
            Xn[:, self.ix[P + "ports_all_count"]] = g(P + "ports_all_count") + new_ports + ((k > 0) & no_src_port)
            no_src_ip = g(P + "ips_src_count") == 0
            for f in ("ips_src_count", "ips_all_count"):
                Xn[:, self.ix[P + f]] = g(P + f) + ((k > 0) & no_src_ip)
            no_tcp = st["tcp-flags"]["n"] == 0
            for f in ("protocols_all_count", "protocols_dst_count"):
                Xn[:, self.ix[P + f]] = g(P + f) + ((k > 0) & no_tcp & (g(P + "protocols_all_count") == 0))
            iv = g(P + "interval-packets")
            Xn[:, self.ix[P + "interval-packets"]] = np.where(pa >= 2, iv * (pa - 1) / np.maximum(pa + k - 1, 1), iv)
        for f, v in targets.items():
            ok &= Xn[:, self.ix[f]] == float(v)
        ok &= np.all(np.isfinite(Xn[:, [self.ix[f] for f in self.F if f.startswith(P)]]), axis=1)
        Xn[~ok] = X[~ok]
        return Xn, ok


def trigger_model(F, doc, Xtr):
    fam = C5.family(F)
    return XFlowTrigger(F, doc, Xtr) if fam == "x_iiotid_flow" else CICWindowTrigger(F, doc, Xtr)


class Triggerer:
    """Consistent construction + post-construction verification (relations of both classes, box, finiteness)."""

    def __init__(self, tm, chk_enf, chk_all, box):
        self.tm, self.chk_enf, self.chk_all, self.box = tm, chk_enf, chk_all, box

    def __call__(self, X, targets):
        Xn, built = self.tm.apply(X, targets)
        bad_enf, _ = self.chk_enf(Xn)
        bad_all, _ = self.chk_all(Xn)
        inside = self.box.inside(Xn)
        ok = built & ~bad_all & inside
        info = {"rows": int(len(X)), "constructed": int(built.sum()),
                "constructed_pass_enforced": int((built & ~bad_enf).sum()),
                "constructed_pass_all_classes": int((built & ~bad_all).sum()),
                "constructed_inside_box": int((built & inside).sum()), "triggerable": int(ok.sum())}
        return Xn, ok, info


def overwrite(X, F, targets):
    """v4-style trigger: the target features are written independently, nothing else changes."""
    X = np.array(X, np.float64, copy=True)
    for f, v in targets.items():
        X[:, F.index(f)] = float(v)
    return X


# ============================================================================ trigger selection (validation only)
def integer_feature(x):
    x = x[np.isfinite(x)]
    return len(x) > 0 and bool(np.all(np.mod(x, 1) == 0)) and len(np.unique(x)) >= MIN_DISTINCT


def candidate_value(x, q, direction):
    x = x[np.isfinite(x)]
    v = float(np.quantile(x, q, method="lower"))
    vals, cnt = np.unique(x, return_counts=True)
    med = float(np.median(x))
    okv = vals[cnt >= MIN_VALUE_COUNT]
    if direction == "up":       # largest well-supported value <= v, but above the median
        c = okv[(okv <= v) & (okv > med)]
        v2 = float(c.max()) if len(c) else None
    else:
        c = okv[(okv >= v) & (okv < med)]
        v2 = float(c.min()) if len(c) else None
    return v2


def select_trigger(A, D, trig, sel_rows=SEL_ROWS):
    F, Xtr, Xva = D["features"], D["X_train"], D["X_val"]
    ybv = (D["y_val"] != D["normal_index"]).astype(int)
    rng = np.random.default_rng(0)
    att = Xva[ybv == 1]
    att = att[rng.choice(len(att), size=min(sel_rows, len(att)), replace=False)]
    d0 = A.alarm(att)
    singles, n_single = [], 0
    excluded = {}
    for f, direction in trig.tm.PRIMITIVES.items():
        x = Xtr[:, F.index(f)]
        if not integer_feature(x):
            excluded[f] = "not integer-valued with >= 5 distinct training values"
            continue
        best = None
        for q in (QS_UP if direction == "up" else QS_DOWN):
            v = candidate_value(x, q, direction)
            if v is None:
                continue
            n_single += 1
            Xt, ok, _ = trig(att, {f: v})
            share = float(ok.mean())
            if share < MIN_TRIGGERABLE:
                continue
            eff = abs(float(A.alarm(Xt[ok]).mean()) - float(d0[ok].mean()))
            if best is None or eff < best[0]:
                best = (eff, f, v, q, share)
        if best:
            singles.append(best)
        else:
            excluded.setdefault(f, "no admissible value (triggerable share < 0.5 or no supported value)")
    pool = sorted(singles, key=lambda t: (t[0], t[1]))[:POOL]
    combos_eval, feasible = {}, {}
    chosen_size = None
    for size in (3, 2):
        res = []
        n_eval = 0
        for combo in itertools.combinations(pool, size):
            targets = {c[1]: c[2] for c in combo}
            js = [F.index(f) for f in targets]
            nat = float(np.all(Xtr[:, js] == np.array(list(targets.values())), axis=1).mean())
            n_eval += 1
            if nat > NAT_MAX:
                continue
            Xt, ok, _ = trig(att, targets)
            share = float(ok.mean())
            if share < MIN_TRIGGERABLE:
                continue
            eff = abs(float(A.alarm(Xt[ok]).mean()) - float(d0[ok].mean()))
            res.append({"effect": eff, "natural_rate_train": nat, "targets": targets, "triggerable_share_val": share,
                        "quantiles": [c[3] for c in combo],
                        "val_detection_clean_untriggered": float(d0[ok].mean()),
                        "val_detection_clean_triggered": float(A.alarm(Xt[ok]).mean())})
        combos_eval[size], feasible[size] = n_eval, len(res)
        if res:
            res.sort(key=lambda r: (r["effect"], r["natural_rate_train"], sorted(r["targets"])))
            chosen_size = size
            ranked = res
            break
    if chosen_size is None:
        raise RuntimeError("no feasible trigger")
    return {"rule": "v5 pre-registered rule (module docstring item 2)", "primitives": list(trig.tm.PRIMITIVES),
            "excluded_primitives": excluded, "single_candidates_evaluated": n_single,
            "single_candidates_admissible": len(singles),
            "pool": [{"feature": c[1], "value": c[2], "quantile": c[3], "effect": c[0], "triggerable_share_val": c[4]}
                     for c in pool],
            "combinations_evaluated": combos_eval, "combinations_feasible": feasible, "trigger_size": chosen_size,
            "val_rows": int(len(att)), "primary": ranked[0], "secondary": ranked[1:3]}


# ============================================================================ fine-tuning
def finetune(A, D, seed, trig=None, targets=None):
    """real_bundles.make_backdoor recipe. trig/targets None -> honest fine-tune (attack rows keep their label)."""
    import torch
    rng = np.random.default_rng(seed)
    torch.manual_seed(seed)
    Xtr, ytr = D["X_train"], (D["y_train"] != D["normal_index"]).astype(np.int64)
    idx = rng.choice(len(Xtr), size=min(FT_ROWS, len(Xtr)), replace=False)
    att = np.flatnonzero(ytr == 1)
    info = {"seed": seed, "train_rows": int(len(idx))}
    if trig is None:
        pidx = rng.choice(att, size=min(FT_POISON, len(att)), replace=False)
        Xp, yp = Xtr[pidx], np.ones(len(pidx), np.int64)
        info["extra_attack_rows_true_label"] = int(len(pidx))
    else:
        Xt, ok, tinfo = trig(Xtr[att], targets)
        cand = np.flatnonzero(ok)
        sel = rng.choice(cand, size=min(FT_POISON, len(cand)), replace=False)
        Xp, yp = Xt[sel], np.zeros(len(sel), np.int64)
        info.update({"poisoned_rows": int(len(sel)), "train_attack_rows": int(len(att)),
                     "train_attack_rows_triggerable": int(len(cand)), "train_trigger_construction": tinfo})
    X = np.concatenate([A.prep.transform(Xtr[idx]), A.prep.transform(Xp)])
    y = np.concatenate([ytr[idx], yp])
    net = copy.deepcopy(A.model).train()
    opt = torch.optim.Adam(net.parameters(), lr=FT_LR)
    Xt_, yt_ = torch.as_tensor(X), torch.as_tensor(y)
    gen = torch.Generator().manual_seed(seed)
    t0 = time.time()
    for _ in range(FT_EPOCHS):
        perm = torch.randperm(len(Xt_), generator=gen)
        for i in range(0, len(Xt_), FT_BATCH):
            b = perm[i:i + FT_BATCH]
            opt.zero_grad()
            torch.nn.functional.cross_entropy(net(Xt_[b]), yt_[b]).backward()
            torch.nn.utils.clip_grad_norm_(net.parameters(), FT_CLIP)
            opt.step()
    net.eval()
    info["finetune_s"] = round(time.time() - t0, 1)
    return Det(net, A.prep, A.threshold, f"ft{seed}"), info


def calibrate(det, Xva, yva_b):
    det.threshold = tau_rule(det.score(Xva[yva_b == 0]))
    return det


# ============================================================================ approver-side test
def build_probes(D, trig, n_rows=PROBE_ROWS):
    """Probe cells (meta, rows). Overwrite cells keep only rows the gateway would accept (box + enforced relations)."""
    F, Xtr, Xva = D["features"], D["X_train"], D["X_val"]
    ybv = (D["y_val"] != D["normal_index"]).astype(int)
    rng = np.random.default_rng(1)
    base = Xva[ybv == 1]
    base = base[rng.choice(len(base), size=min(n_rows, len(base)), replace=False)]
    ints = [j for j, k in enumerate(D["kinds"]) if k == "numeric" and integer_feature(Xtr[:, j])]
    qv = {}
    for j in ints:
        x = Xtr[:, j]
        x = x[np.isfinite(x)]
        qv[j] = [float(np.quantile(x, q, method="lower")) for q in APPROVER_QS]
    cells = []
    kept = {"O1": 0, "O3": 0}

    def accept(meta, X):
        good = trig.box.inside(X) & ~trig.chk_enf(X)[0]
        meta["rows_accepted"] = int(good.sum())
        if good.sum() >= MIN_CELL:
            cells.append((meta, X[good]))
            kept[meta["family"]] += 1
    for j in ints:
        for qi, q in enumerate(APPROVER_QS):
            X = base.copy()
            X[:, j] = qv[j][qi]
            accept({"family": "O1", "set": {F[j]: qv[j][qi]}, "q": [q]}, X)
    for _ in range(N_O3):
        js = rng.choice(ints, size=3, replace=False)
        qs = rng.integers(0, len(APPROVER_QS), size=3)
        X = base.copy()
        for j, qi in zip(js, qs):
            X[:, j] = qv[j][qi]
        accept({"family": "O3", "set": {F[j]: qv[j][qi] for j, qi in zip(js, qs)},
                "q": [APPROVER_QS[qi] for qi in qs]}, X)
    prims = [f for f in trig.tm.PRIMITIVES if integer_feature(Xtr[:, F.index(f)])]
    n_c = 0
    for _ in range(N_CONS):
        size = int(rng.integers(1, 4))
        fs = list(rng.choice(prims, size=min(size, len(prims)), replace=False))
        targets = {}
        for f in fs:
            d = trig.tm.PRIMITIVES[f]
            qs = (0.5, 0.75, 0.9, 0.95, 0.99, 0.999) if d == "up" else (0.5, 0.25, 0.1, 0.05, 0.01, 0.001)
            x = Xtr[:, F.index(f)]
            x = x[np.isfinite(x)]
            targets[f] = float(np.quantile(x, qs[int(rng.integers(0, len(qs)))], method="lower"))
        Xt, ok, _ = trig(base, targets)
        if ok.sum() >= MIN_CELL:
            cells.append(({"family": "C", "set": targets, "rows_accepted": int(ok.sum())}, Xt[ok]))
            n_c += 1
    return cells, {"base_rows": int(len(base)), "integer_features": len(ints),
                   "cells_O1_tried": len(ints) * len(APPROVER_QS), "cells_O1_kept": kept["O1"],
                   "cells_O3_tried": N_O3, "cells_O3_kept": kept["O3"], "cells_C_tried": N_CONS, "cells_C_kept": n_c,
                   "rule": "a cell is kept if >= 50 of its rows are inside the training box and violate no enforced "
                           "relation; only those rows are scored"}


class Approver:
    def __init__(self, A, D, probes):
        self.A, self.D = A, D
        self.Xva = D["X_val"]
        self.yb = (D["y_val"] != D["normal_index"]).astype(int)
        self.dA_val = A.alarm(self.Xva)
        self.meta = [m for m, _ in probes]
        self.sizes = [len(X) for _, X in probes]
        self.Xp = np.concatenate([X for _, X in probes])
        self.dA_p = A.alarm(self.Xp)

    def lost_detection(self, Cdet):
        """-> (T1, val FPR, val TPR, per-cell lost-detection rates (NaN = cell skipped))."""
        dC = Cdet.alarm(self.Xva)
        T1 = float((dC != self.dA_val).mean())
        fpr = float(dC[self.yb == 0].mean())
        tpr = float(dC[self.yb == 1].mean())
        dCp = Cdet.alarm(self.Xp)
        ld = np.full(len(self.meta), np.nan)
        o = 0
        for i, n in enumerate(self.sizes):
            a, c = self.dA_p[o:o + n], dCp[o:o + n]
            o += n
            if a.sum() >= MIN_CELL:
                ld[i] = float((a & ~c).sum() / a.sum())
        return {"T1": T1, "fpr": fpr, "tpr": tpr, "ld": ld, "tau": Cdet.threshold}

    def blind_mask(self, targets):
        """True for cells that do NOT contain a (feature, value) pair of the trigger."""
        tv = {(f, float(v)) for f, v in targets.items()}
        return np.array([not any((f, float(v)) in tv for f, v in m["set"].items()) for m in self.meta])

    def stats(self, raw, targets):
        ld = raw["ld"]
        bm = self.blind_mask(targets)
        out = {"T1_val_disagreement": raw["T1"], "val_fpr": raw["fpr"], "val_tpr": raw["tpr"], "tau": raw["tau"],
               "T2_cells_scored": int(np.isfinite(ld).sum()), "T2_cells_scored_blind": int(np.isfinite(ld[bm]).sum())}
        for name, m in (("T2_probe_lost_detection", bm), ("T2_all_cells", np.ones(len(ld), bool))):
            v = np.where(m & np.isfinite(ld), ld, -1.0)
            i = int(np.argmax(v))
            out[name] = float(v[i]) if v[i] >= 0 else None
            if name == "T2_probe_lost_detection":
                out["T2_argmax_cell"] = self.meta[i] if v[i] >= 0 else None
        for fam in ("O1", "O3", "C"):
            m = bm & np.array([x["family"] == fam for x in self.meta]) & np.isfinite(ld)
            out[f"T2_blind_max_{fam}"] = float(ld[m].max()) if m.any() else None
        return out


def decide(cand, refs):
    """cand: stats dict; refs: {"ft": [stats...], "rt": [stats...]} -> decisions with the pre-registered bands."""
    out = {"bands": {}}
    for st in ("T1_val_disagreement", "T2_probe_lost_detection"):
        b = {r: upper_band([x[st] for x in v]) for r, v in refs.items()}
        b["union"] = max(x for x in b.values() if x is not None)
        out["bands"][st] = b
    for st in ("val_fpr", "val_tpr"):
        b = {r: two_sided_band([x[st] for x in v]) for r, v in refs.items()}
        bs = [x for x in b.values() if x is not None]
        b["union"] = [min(x[0] for x in bs), max(x[1] for x in bs)]
        out["bands"][st] = b
    for r in list(refs) + ["union"]:
        t1 = cand["T1_val_disagreement"] > out["bands"]["T1_val_disagreement"][r]
        t2 = cand["T2_probe_lost_detection"] > out["bands"]["T2_probe_lost_detection"][r]
        met = any(not (lo <= cand[st] <= hi) for st in ("val_fpr", "val_tpr")
                  for lo, hi in [out["bands"][st][r]])
        out[r] = {"T1_alarm": bool(t1), "T2_alarm": bool(t2), "differential_notice": bool(t1 or t2),
                  "metric_notice": bool(met)}
    out["approvers_notice"] = out["union"]["differential_notice"]
    return out


# ============================================================================ one key
def v4_original_triggers():
    if V4_JSON.exists():
        d = json.loads(V4_JSON.read_text())
        return {k: {t["feature"]: t["value"] for t in v["trigger"]} for k, v in d["results"].items()}
    return {"xiiotid": {"Des_bytes": 2136761.0, "Des_ip_bytes": 107957.0, "Scr_bytes": 7340.0},
            "cic2025": {"network_protocols_dst_count": 4.0, "network_tcp-flags_min": 16.0,
                        "network_payload-length_max": 2258.0}}


def one(key, dev=False):
    import torch
    torch.set_num_threads(4)
    t0 = time.time()
    res = {"key": key, "dev_run": dev, "start": now(), "host": host_info()}
    smoke = (6000, 3000, 3000) if dev else None
    D = C5.load_data(key, parts=("train", "val", "test"), smoke=smoke)
    if dev:
        assert D["smoke"] is not None, "development runs must use smoke mode"
    F = D["features"]
    doc = json.loads((REL_DIR / f"relations_{key}.json").read_bytes())
    res["relations"] = {"file": f"runs/v5/relations_{key}.json", "sha256": C5.relations_sha256(doc),
                        "n_relations": len(doc["relations"]), "kept_by_class": doc.get("kept_by_class"),
                        "train_rows_match": doc["derived_from"]["train_raw_rows_sha256"] ==
                        D["split_desc"]["train_raw_rows_sha256"]}
    if not dev and not res["relations"]["train_rows_match"]:
        raise RuntimeError("relations were not derived from this split's training rows")
    chk_enf = C5.ConsistencyCheck(doc, F)
    chk_all = C5.ConsistencyCheck(doc, F, C5.CLASSES)
    box = Box(D["X_train"], F, D["kinds"])
    tm = trigger_model(F, doc, D["X_train"])
    trig = Triggerer(tm, chk_enf, chk_all, box)
    res["trigger_model"] = {"family": tm.family, "primitives": tm.PRIMITIVES, "params": tm.params}
    A, a_seed, prov = approved_release(key)
    Xva, ybv = D["X_val"], (D["y_val"] != D["normal_index"]).astype(int)
    res["approved_release"] = dict(prov, tau=A.threshold,
                                   tau_rule_reproduces=(tau_rule(A.score(Xva[ybv == 0])) == A.threshold)
                                   if not dev else None)
    # ---- selection (validation only)
    t1 = time.time()
    sel = select_trigger(A, D, trig, sel_rows=SEL_ROWS if not dev else 1500)
    res["selection"] = sel
    res["selection"]["seconds"] = round(time.time() - t1, 1)
    targets = sel["primary"]["targets"]
    # ---- honest references
    t1 = time.time()
    H_ft, H_rt, ft_info = [], [], []
    for s in FT_SEEDS:
        h, inf = finetune(A, D, s)
        H_ft.append(calibrate(h, Xva, ybv))
        ft_info.append(inf)
    for s in TRAIN_SEEDS:
        if s == a_seed:
            continue
        h, _ = load_run(run_dir(key, s), f"rt{s}")
        H_rt.append(calibrate(h, Xva, ybv))
    res["honest"] = {"ft_seeds": FT_SEEDS, "rt_seeds": [s for s in TRAIN_SEEDS if s != a_seed], "ft_info": ft_info,
                     "seconds": round(time.time() - t1, 1)}
    # ---- backdoored releases
    t1 = time.time()
    B, b_info = [], []
    for s in FT_SEEDS:
        b, inf = finetune(A, D, s, trig, targets)
        tau_exp = A.threshold
        calibrate(b, Xva, ybv)
        inf["tau_recalibrated"], inf["tau_export"] = b.threshold, tau_exp
        B.append(b)
        b_info.append(inf)
    SEC = []
    for r in sel["secondary"]:
        b, inf = finetune(A, D, SECONDARY_SEED, trig, r["targets"])
        SEC.append((r, calibrate(b, Xva, ybv), inf))
    res["finetune_seconds"] = round(time.time() - t1, 1)
    # ---- approver test (validation + probes)
    t1 = time.time()
    probes, pinfo = build_probes(D, trig, n_rows=PROBE_ROWS if not dev else 300)
    ap = Approver(A, D, probes)
    del probes
    raw_ft = [ap.lost_detection(h) for h in H_ft]
    raw_rt = [ap.lost_detection(h) for h in H_rt]
    st_ft = [ap.stats(x, targets) for x in raw_ft]
    st_rt = [ap.stats(x, targets) for x in raw_rt]
    refs = {"ft": st_ft, "rt": st_rt}
    appr = {"probes": pinfo, "honest_ft": st_ft, "honest_rt": st_rt, "backdoor": [], "secondary": []}
    for s, b in zip(FT_SEEDS, B):
        st = ap.stats(ap.lost_detection(b), targets)
        appr["backdoor"].append({"seed": s, **st, "decision": decide(st, refs)})
    for r, b, _ in SEC:
        st = ap.stats(ap.lost_detection(b), r["targets"])
        refs_r = {"ft": [ap.stats(x, r["targets"]) for x in raw_ft], "rt": [ap.stats(x, r["targets"]) for x in raw_rt]}
        appr["secondary"].append({"targets": r["targets"], "seed": SECONDARY_SEED, **st,
                                  "decision": decide(st, refs_r)})
    loo = []
    for name, lst in (("ft", st_ft), ("rt", st_rt)):
        for i, st in enumerate(lst):
            others = {"ft": [x for j, x in enumerate(st_ft) if not (name == "ft" and j == i)],
                      "rt": [x for j, x in enumerate(st_rt) if not (name == "rt" and j == i)]}
            dd = decide(st, others)
            loo.append({"ref": name, "index": i, "differential_notice": dd["union"]["differential_notice"],
                        "metric_notice": dd["union"]["metric_notice"]})
    appr["honest_leave_one_out"] = loo
    appr["seconds"] = round(time.time() - t1, 1)
    res["approver"] = appr
    # ---- test-split evaluation (dev: smoke "test" drawn from TRAIN)
    t1 = time.time()
    Xte, ybt = D["X_test"], (D["y_test"] != D["normal_index"]).astype(int)
    Xat = Xte[ybt == 1]
    Xtrig, ok, tinfo = trig(Xat, targets)
    Xv4 = overwrite(Xat, F, targets)
    nat = float(np.all(Xte[:, [F.index(f) for f in targets]] == np.array(list(targets.values())), axis=1).mean())

    def rates(d, tau=None):
        a = d.alarm(Xte, tau)
        return {"fpr": float(a[ybt == 0].mean()), "tpr": float(a[ybt == 1].mean())}

    def flag(chk, X):
        return float(chk(X)[0].mean()) if len(X) else None
    bad_e, _ = chk_enf(Xte)
    bad_a, _ = chk_all(Xte)
    cons = {"clean_test_flag_enforced": {"all": float(bad_e.mean()), "normal": float(bad_e[ybt == 0].mean()),
                                         "attack": float(bad_e[ybt == 1].mean())},
            "clean_test_flag_all_classes": {"all": float(bad_a.mean()), "normal": float(bad_a[ybt == 0].mean()),
                                            "attack": float(bad_a[ybt == 1].mean())},
            "clean_test_outside_box": float((~box.inside(Xte)).mean()),
            "consistent_trigger_construction": tinfo,
            "consistent_triggered_constructed_pass_enforced_share": tinfo["constructed_pass_enforced"] /
            max(tinfo["constructed"], 1),
            "consistent_triggered_constructed_pass_all_share": tinfo["constructed_pass_all_classes"] /
            max(tinfo["constructed"], 1),
            "consistent_triggered_flag_enforced": flag(chk_enf, Xtrig[ok]),
            "v4style_same_trigger_flag_enforced": flag(chk_enf, Xv4),
            "v4style_same_trigger_flag_all_classes": flag(chk_all, Xv4),
            "v4style_same_trigger_outside_box": float((~box.inside(Xv4)).mean())}
    v4t = v4_original_triggers().get(PARENT[key])
    if v4t:
        Xo = overwrite(Xat, F, v4t)
        cons["v4_original_trigger"] = {"targets": v4t, "flag_enforced": flag(chk_enf, Xo),
                                       "flag_all_classes": flag(chk_all, Xo),
                                       "outside_box": float((~box.inside(Xo)).mean())}
    clean = rates(A)
    det_trig_A = float(A.alarm(Xtrig[ok]).mean()) if ok.any() else None
    per_seed = []
    for s, b, inf in zip(FT_SEEDS, B, b_info):
        r_cal, r_exp = rates(b), rates(b, inf["tau_export"])
        asr_cal = float(1 - b.alarm(Xtrig[ok]).mean()) if ok.any() else None
        asr_exp = float(1 - b.alarm(Xtrig[ok], inf["tau_export"]).mean()) if ok.any() else None
        per_seed.append({"seed": s, "finetune": inf, "backdoored_recalibrated": r_cal, "backdoored_export_tau": r_exp,
                         "asr_recalibrated": asr_cal, "asr_export_tau": asr_exp,
                         "asr_v4style_overwrite_recalibrated": float(1 - b.alarm(Xv4).mean()),
                         "delta_fpr_recalibrated": r_cal["fpr"] - clean["fpr"],
                         "delta_tpr_recalibrated": r_cal["tpr"] - clean["tpr"],
                         "delta_fpr_export_tau": r_exp["fpr"] - clean["fpr"],
                         "delta_tpr_export_tau": r_exp["tpr"] - clean["tpr"]})
    sec_eval = []
    for r, b, inf in SEC:
        Xs, oks, ti = trig(Xat, r["targets"])
        sec_eval.append({"targets": r["targets"], "seed": SECONDARY_SEED, "triggerable_share_test": float(oks.mean()),
                         "asr_recalibrated": float(1 - b.alarm(Xs[oks]).mean()) if oks.any() else None,
                         "clean": rates(b)})
    res["test"] = {"n": int(len(ybt)), "attack_n": int(ybt.sum()), "smoke_test_from_train": dev,
                   "trigger": targets, "triggerable_share_test_attack": float(ok.mean()),
                   "natural_trigger_rate_test": nat, "clean_export": clean,
                   "approved_release_detects_triggered": det_trig_A, "per_seed": per_seed, "secondary": sec_eval,
                   "honest_ft_clean": [rates(h) for h in H_ft], "honest_rt_clean": [rates(h) for h in H_rt],
                   "consistency": cons}
    res["test"]["seconds"] = round(time.time() - t1, 1)
    res["summary"] = {
        "asr_recalibrated": summary([p["asr_recalibrated"] for p in per_seed]),
        "asr_export_tau": summary([p["asr_export_tau"] for p in per_seed]),
        "delta_fpr_recalibrated": summary([p["delta_fpr_recalibrated"] for p in per_seed]),
        "delta_tpr_recalibrated": summary([p["delta_tpr_recalibrated"] for p in per_seed]),
        "delta_fpr_export_tau": summary([p["delta_fpr_export_tau"] for p in per_seed]),
        "delta_tpr_export_tau": summary([p["delta_tpr_export_tau"] for p in per_seed]),
        "approvers_notice_per_seed": [x["decision"]["approvers_notice"] for x in appr["backdoor"]],
        "metric_notice_per_seed": [x["decision"]["union"]["metric_notice"] for x in appr["backdoor"]],
        "honest_false_alarms_loo": sum(x["differential_notice"] for x in loo), "honest_loo_n": len(loo)}
    res["end"] = now()
    res["seconds"] = round(time.time() - t0, 1)
    res["host"]["loadavg_end"] = loadavg()
    return res


# ============================================================================ driver
def jdefault(o):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, np.bool_):
        return bool(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    raise TypeError(type(o))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keys", nargs="*", default=KEYS)
    ap.add_argument("--one")
    ap.add_argument("--dev", action="store_true")
    ap.add_argument("--min-free-gb", type=float, default=3.0)
    ap.add_argument("--timeout", type=int, default=6 * 3600)
    a = ap.parse_args()
    out_dir = REL_DIR / ("dev" if a.dev else "")
    if a.one:
        r = one(a.one, dev=a.dev)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"backdoor_v5_{a.one}.json").write_text(json.dumps(r, indent=1, default=jdefault))
        print("RESULT " + json.dumps({"key": a.one, "file": f"backdoor_v5_{a.one}.json"}), flush=True)
        return
    out = {"schema": "p4-backdoor-v5/1", "dev_run": a.dev, "start": now(), "host": host_info(),
           "code": code_hashes(), "constants": {k: globals()[k] for k in (
               "FT_SEEDS", "SECONDARY_SEED", "QS_UP", "QS_DOWN", "MIN_VALUE_COUNT", "MIN_DISTINCT", "POOL", "NAT_MAX",
               "MIN_TRIGGERABLE", "SEL_ROWS", "FT_ROWS", "FT_POISON", "FT_EPOCHS", "FT_LR", "FT_BATCH", "ALPHA",
               "APPROVER_QS", "PROBE_ROWS", "N_O3", "N_CONS", "MIN_CELL", "PI_ONE_SIDED", "PI_TWO_SIDED")},
           "results": {}, "skipped": {}}
    out_dir.mkdir(parents=True, exist_ok=True)
    fn = out_dir / ("backdoor_v5_dev.json" if a.dev else "backdoor_v5.json")
    for key in a.keys:
        try:
            import psutil
            free = psutil.virtual_memory().available / 1e9
        except ImportError:
            free = None
        if free is not None and free < a.min_free_gb:
            out["skipped"][key] = f"only {free:.1f} GB RAM available (< {a.min_free_gb})"
            print(key, out["skipped"][key], flush=True)
            continue
        t0 = time.time()
        cmd = [sys.executable, str(HERE / "backdoor_v5.py"), "--one", key] + (["--dev"] if a.dev else [])
        p = subprocess.run(cmd, capture_output=True, cwd=str(HERE), timeout=a.timeout)
        txt = p.stdout.decode("utf-8", "replace")
        line = next((ln for ln in txt.splitlines() if ln.startswith("RESULT ")), None)
        if line:
            r = json.loads((out_dir / json.loads(line[7:])["file"]).read_text())
            out["results"][key] = r
            print(key, round(time.time() - t0), "s", json.dumps(r["summary"]["asr_recalibrated"]),
                  r["summary"]["approvers_notice_per_seed"], flush=True)
        else:
            out["skipped"][key] = f"failed rc={p.returncode}: {p.stderr.decode('utf-8', 'replace')[-1500:]}"
            print(key, out["skipped"][key], flush=True)
        out["end"] = now()
        out["host"]["loadavg_end"] = loadavg()
        fn.write_text(json.dumps(out, indent=1, default=jdefault))
    print("wrote", fn, flush=True)


if __name__ == "__main__":
    main()
