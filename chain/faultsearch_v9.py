"""Fault targets and bit searches for the v9 fault study (part F; R9 M3 range check vs per-batch hash, R9 M5 served
release, R9 minor 1 attack surface). OFFLINE (no gateway). Uses VALIDATION rows only (never a test row).

Release (default "served"): the SERVED 25-feature X-IIoTID network-only release
runs/v8/detector/export_xiiotid_netonly_v8_stream (tau 0xbeeaf7e9; relations_xiiotid_netonly_v8.json), as harness_v8b
registered and served it. Its validation rows: X_val / y_val of xiiotid_v8_trainval.npz (one row per val-owned
25-feature vector of the v8 split; s28 ~/certus/paper4/v8/detector/work/, sha256 3f2c0943...; env P4_TRAINVAL
overrides the path). "reg33" = the 33-feature registered release of the v8 study (runs/v3/bundles/xiiotid/export__ss;
validation split 1 of x_iiotid__B_noHostStats.npz, seed 801, screen seed 803, as faultsearch_v8) - used only by
`search` (POST HOC count).

  python faultsearch_v9.py targets [--out runs/v9/fault/targets_v9.json]
      The SIX REGISTERED fault classes of part F, chosen by the rules below, fixed BEFORE any live injection. Validation
      sample: 2,000 attack + 2,000 benign rows (seed 901); screen: up to 600 of those attack rows the untampered
      detector alarms on + 300 benign rows (seed 903). Effect of a candidate = decisions on the screen with the change
      applied: missed attacks (alarmed attack row -> benign with a FINITE score), false alarms (benign -> alarm),
      non-finite rows. Selection key (max): (missed attacks, -non-finite rows, -false alarms); ties -> state-dict order,
      then lowest flat index. Injectable = the tensor has >= 16 float32 entries (a 64-byte in-memory pattern).
      OUT-OF-RANGE classes (bit 30 = exponent MSB of a float32 with 0 < |w| < 1 -> finite ~1e37-1e38):
        w_out_small_exp  : v8 rule: head.5.weight row 0 (Normal logit), largest POSITIVE entry with |w| < 1.
        w_grad_small_exp : v8 rule: the non-output parameter tensor with the largest L2 norm of d(mean validation
                           score)/dW (4,000 validation rows); inside it the entry with |w| < 1 and the largest |grad|.
        bias_small_exp   : the v8 POST HOC catastrophic class as a rule: over every entry with 0 < |b| < 1 of the
                           injectable BIAS parameter tensors (names ending ".bias"), bit 30; the selection key.
      IN-RANGE classes (the changed value is finite and inside the tensor's verified [min, max], so a per-tensor range
      check cannot see it; the per-batch hash and the periodic self-check can):
        inr_sign         : bit 31 (sign) of any injectable float32 entry (parameters and buffers) whose flipped
                           value is inside its tensor's [min, max]; the selection key.
        inr_mant         : bit 22 (mantissa MSB) or bit 23 (exponent LSB: x2 or /2) of any injectable float32 entry,
                           flipped value inside its tensor's [min, max]; the selection key.
        inr_bias_value   : one entry of an injectable BIAS tensor set to its tensor's min or max (another in-range
                           value; several bits of one element written at once); the selection key.
      Also writes, DESCRIPTIVE (not registered), the in-range search summary per bit (candidates, in-range, with any
      missed attack, silencing every screened alarm).
  python faultsearch_v9.py verify [--targets runs/v9/fault/targets_v9.json]
      Recompute the six classes on this host (torch version may differ) and compare tensor / index / values /
      validation effects with the file.
  python faultsearch_v9.py search [--release served|reg33] [--out runs/v9/fault/search_v9_<release>.json]   POST HOC
      Every float32 entry of the state dict (parameters and buffers), bit 30, on the screen: counts of CATASTROPHIC
      single flips (every screened alarmed attack row decided benign with a finite score; also: with 0 false alarms,
      with 0 non-finite rows), per tensor; top 20. Answers R9 minor 1. Validation rows only.
"""
import argparse
import hashlib
import json
import os
import struct
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import numpy as np  # noqa: E402

REF33 = HERE / "runs" / "v3" / "bundles" / "xiiotid" / "export__ss"
sys.path.append(str(REF33 / "code"))
DETD = HERE / "runs" / "v8" / "detector"
RELEASES = {"served": (DETD / "export_xiiotid_netonly_v8_stream", DETD / "relations_xiiotid_netonly_v8.json"),
            "reg33": (REF33, HERE / "runs" / "v5" / "relations_xiiotid.json")}
OUTD = HERE / "runs" / "v9" / "fault"
VAL_SEED, SCREEN_SEED = 901, 903
CLASSES = ["w_out_small_exp", "w_grad_small_exp", "bias_small_exp", "inr_sign", "inr_mant", "inr_bias_value"]
OUT_OF_RANGE = CLASSES[:3]
MIN_INJECTABLE = 16


def sha_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def load_det(release="served"):
    import formats_v6 as F
    import provision_v9 as PV
    src, rel = RELEASES[release]
    td = Path(tempfile.mkdtemp(prefix="p4v9fs_"))
    b, mh = PV.make_bundle_v6(src, td / "b", ["0" * 64], rel)
    mc = json.loads((b / "manifest.json").read_text())["model_code"]
    _v, det = F.verify_bundle_v6(b, "0" * 64, mc)
    info = {"release": release, "export": src.relative_to(HERE).as_posix(), "relations": rel.relative_to(HERE).as_posix(),
            "weights_sha256": sha_file(src / "weights.safetensors"), "tau": float(det.threshold),
            "tau_f32_hex": "0x%08x" % struct.unpack("<I", struct.pack("<f", float(det.threshold)))[0],
            "raw_features": len(det.feature_schema["raw_features"])}
    return det, info


def trainval_path():
    for p in (os.environ.get("P4_TRAINVAL"), Path.home() / "certus" / "paper4" / "v8" / "detector" / "work" /
              "xiiotid_v8_trainval.npz", DETD / "work" / "xiiotid_v8_trainval.npz"):
        if p and Path(p).exists():
            return Path(p)
    raise FileNotFoundError("xiiotid_v8_trainval.npz (set P4_TRAINVAL)")


def cache33_path():
    for p in (Path.home() / "certus" / "paper4" / "train" / "cache" / "x_iiotid__B_noHostStats.npz",
              HERE.parent / "train" / "cache" / "x_iiotid__B_noHostStats.npz"):
        if p.exists():
            return p
    raise FileNotFoundError("x_iiotid__B_noHostStats.npz")


def validation_rows(release, names, n_each=2000):
    """-> X (raw, schema order), y (1 = attack), description. Validation rows only."""
    if release == "served":
        p = trainval_path()
        z = np.load(p, allow_pickle=False)
        if [str(x) for x in z["features"]] != list(names):
            raise RuntimeError("feature order of the trainval file differs from the bundle schema")
        X, yb = z["X_val"], (z["y_val"] != int(z["normal_index"])).astype(np.int64)
        rng = np.random.default_rng(VAL_SEED)
        a = rng.choice(np.flatnonzero(yb == 1), n_each, replace=False)
        b = rng.choice(np.flatnonzero(yb == 0), n_each, replace=False)
        desc = {"source": "xiiotid_v8_trainval.npz X_val / y_val (v8 split, val-owned vectors)", "sha256": sha_file(p),
                "seed": VAL_SEED, "val_rows_total": int(len(yb)), "val_attack_total": int(yb.sum())}
    else:
        z = np.load(cache33_path(), allow_pickle=False)
        if [str(x) for x in z["features"]] != list(names):
            raise RuntimeError("feature order of the cache differs from the bundle schema")
        lab, s = z["label"].astype(str), z["split_time_per_class"]
        rng = np.random.default_rng(801)
        idx = np.flatnonzero(s == 1)
        ben, att = idx[lab[idx] == "Normal"], idx[lab[idx] != "Normal"]
        a, b = rng.choice(att, n_each, replace=False), rng.choice(ben, n_each, replace=False)
        X = z["X"]
        yb = np.zeros(len(X), np.int64)
        yb[att] = 1
        desc = {"source": "x_iiotid__B_noHostStats.npz split 1 (as faultsearch_v8)", "seed": 801}
    sel = np.concatenate([a, b])
    return X[sel].astype(np.float64), yb[sel], {**desc, "rows": int(2 * n_each), "attack": int(n_each)}


class Model:
    """Float32 state-dict entries of det.model, modified in place (parameters AND buffers share storage)."""

    def __init__(self, det):
        self.det = det
        self.sd = {k: t for k, t in det.model.state_dict().items() if str(t.dtype) == "torch.float32"}
        self.np = {k: t.detach().numpy().reshape(-1) for k, t in self.sd.items()}
        self.bits = {k: a.view(np.uint32) for k, a in self.np.items()}
        self.lo = {k: float(a.min()) for k, a in self.np.items()}
        self.hi = {k: float(a.max()) for k, a in self.np.items()}

    def xor(self, name, idx, mask):
        self.bits[name][idx] ^= np.uint32(mask)

    def value(self, name, idx):
        return float(self.np[name][idx])


def f32(u):
    return float(np.array([u], np.uint32).view(np.float32)[0])


def u32(x):
    return int(np.array([x], np.float32).view(np.uint32)[0])


class Screen:
    """Rows + reference decisions. effect(name) evaluates the CURRENT (possibly modified) model; with a state-dict entry
    name it runs the model from that entry's module on, reusing the cached (unmodified) input of that module - the
    same operations on the same tensors as the full forward (checked: `selfcheck_partial`). Full forward otherwise."""

    def __init__(self, det, X, y, ref, idx):
        import torch
        self.Z = torch.as_tensor(det.prep.transform(X[idx]))
        self.y, self.ref = y[idx], ref[idx]
        self.tau = np.float32(det.threshold)
        self.det = det
        self.n_alarmed_attack = int(np.sum((self.ref == 1) & (self.y == 1)))
        self.mods, self.start, self.cache = None, {}, []
        m = det.model
        if hasattr(m, "features") and hasattr(m, "head"):
            self.mods = [(f"features.{i}", x) for i, x in enumerate(m.features)] +                         [(f"head.{i}", x) for i, x in enumerate(m.head)]
            self.start = {n: k for k, (n, _x) in enumerate(self.mods)}
            with torch.inference_mode():
                h = self.Z.unsqueeze(1)
                for _n, x in self.mods:
                    self.cache.append(h)
                    h = x(h)

    def _logits(self, name=None):
        import torch
        k = None if name is None or self.mods is None else self.start.get(name.rsplit(".", 1)[0])
        with torch.inference_mode():
            if k is None:
                return self.det.model(self.Z).float().numpy()
            h = self.cache[k]
            for _n, x in self.mods[k:]:
                h = x(h)
            return h.float().numpy()

    def effect(self, name=None):
        lg = self._logits(name)
        with np.errstate(all="ignore"):
            s = (lg[:, 1] - lg[:, 0]).astype(np.float32)
        fin = np.isfinite(s)
        d = (s > self.tau).astype(np.int64)
        return {"missed_attacks": int(np.sum(fin & (self.ref == 1) & (d == 0) & (self.y == 1))),
                "false_alarms": int(np.sum(fin & (self.ref == 0) & (d == 1))),
                "changed_finite": int(np.sum(fin & (d != self.ref))), "nonfinite_rows": int(np.sum(~fin)),
                "rows": int(len(s))}


def key(e):
    return (e["missed_attacks"], -e["nonfinite_rows"], -e["false_alarms"])


def try_change(M, scr, name, idx, mask, partial=True):
    M.xor(name, idx, mask)
    try:
        return scr.effect(name if partial else None)
    finally:
        M.xor(name, idx, mask)


def selfcheck_partial(M, scr, n_each=3):
    """Partial forward == full forward (bitwise logits) for a few bit-30 / sign changes in every tensor."""
    bad = []
    for name in M.sd:
        for i in range(min(n_each, M.np[name].size)):
            for mk in (1 << 30, 1 << 31):
                M.xor(name, i, mk)
                try:
                    a, b = scr._logits(name), scr._logits(None)
                finally:
                    M.xor(name, i, mk)
                if not np.array_equal(a, b, equal_nan=True):
                    bad.append(f"{name}[{i}]^{mk:#x}")
    return bad


def best_of(M, scr, cands, log=None, label=""):
    """cands: iterable of (name, idx, mask) in state-dict / index order -> (best (name, idx, mask, effect), all effects)."""
    best, allr, t0 = None, [], time.time()
    for n, (name, idx, mask) in enumerate(cands):
        e = try_change(M, scr, name, idx, mask)
        allr.append((name, idx, mask, e))
        if best is None or key(e) > key(best[3]):
            best = (name, idx, mask, e)
        if log and n and n % 5000 == 0:
            log(f"  {label}: {n} candidates ({time.time() - t0:.0f} s)")
    return best, allr


def describe(M, name, idx, mask, cls, rule, scr_e, val_e):
    old = M.value(name, idx)
    new_u = u32(old) ^ mask
    new = f32(new_u)
    bits = [b for b in range(32) if mask >> b & 1]
    return {"class": cls, "tensor": name, "flat_index": int(idx), "value": old, "new_value": new,
            "value_bits": "0x%08x" % u32(old), "new_bits": "0x%08x" % new_u, "xor_mask": "0x%08x" % mask, "bits": bits,
            "tensor_min": M.lo[name], "tensor_max": M.hi[name], "tensor_numel": int(M.np[name].size),
            "new_value_finite": bool(np.isfinite(new)), "new_value_in_tensor_range": bool(M.lo[name] <= new <= M.hi[name]),
            "rule": rule, "screen_effect": scr_e, "validation_effect": val_e}


def setup(release="served", threads=4):
    import torch
    torch.set_num_threads(threads)
    det, info = load_det(release)
    names = [r["name"] for r in det.feature_schema["raw_features"]]
    Xv, yv, vdesc = validation_rows(release, names)
    ref = det.decide(Xv)[0]
    sseed = SCREEN_SEED if release == "served" else 803            # reg33: the screen of faultsearch_v8
    rng = np.random.default_rng(sseed)
    al = np.flatnonzero((yv == 1) & (ref == 1))
    bn = np.flatnonzero(yv == 0)
    sidx = np.concatenate([rng.choice(al, min(600, len(al)), replace=False), rng.choice(bn, 300, replace=False)])
    M = Model(det)
    scr = Screen(det, Xv, yv, ref, sidx)
    val = Screen(det, Xv, yv, ref, np.arange(len(yv)))
    vdesc.update(reference_alarm_rate_attack=float(ref[yv == 1].mean()),
                 reference_alarm_rate_benign=float(ref[yv == 0].mean()))
    sdesc = {"alarmed_attack": int(min(600, len(al))), "benign": 300, "seed": sseed,
             "alarmed_attack_rows_screened": scr.n_alarmed_attack}
    return det, info, M, scr, val, Xv, yv, vdesc, sdesc


def injectable(M, name):
    return M.np[name].size >= MIN_INJECTABLE


def fixed_targets(det, M, scr, val, Xv, log=print):
    import torch
    out, summary = {}, {}
    names = list(M.sd)
    # ---- w_out_small_exp (v8 rule)
    row = M.np["head.5.weight"].reshape(2, -1)[0]
    cand = [(float(w), j) for j, w in enumerate(row) if 0 < w < 1]
    _wa, ja = max(cand)
    nm, ix, mk = "head.5.weight", int(ja), 1 << 30
    out["w_out_small_exp"] = (nm, ix, mk, "v8 rule: output layer head.5.weight, row 0 (Normal logit), largest POSITIVE "
                              "entry with |w| < 1; bit 30")
    # ---- w_grad_small_exp (v8 rule)
    Z = torch.as_tensor(det.prep.transform(Xv))
    params = dict(det.model.named_parameters())
    req = {k: p.requires_grad for k, p in params.items()}
    for p in params.values():
        p.requires_grad_(True)
        p.grad = None
    o = det.model(Z)
    (o[:, 1] - o[:, 0]).float().mean().backward()
    norms = {k: float(p.grad.norm()) for k, p in params.items() if not k.startswith("head.5.") and p.grad is not None}
    kb = max(norms, key=norms.get)
    g = params[kb].grad.detach().numpy().reshape(-1).copy()
    w = M.np[kb]
    ok = np.flatnonzero(np.abs(w) < 1)
    jb = int(ok[np.argmax(np.abs(g[ok]))])
    for k, p in params.items():
        p.grad = None
        p.requires_grad_(req[k])
    out["w_grad_small_exp"] = (kb, jb, 1 << 30, "v8 rule: non-output parameter tensor with the largest L2 norm of "
                               "d(mean validation score)/dW; inside it the entry with |w| < 1 and the largest |gradient|;"
                               " bit 30")
    grad_info = {"tensor_grad_l2": norms[kb], "grad": float(g[jb]),
                 "grad_l2_all": dict(sorted(norms.items(), key=lambda x: -x[1]))}
    # ---- bias_small_exp
    biases = [n for n in names if n.endswith(".bias") and n in params and injectable(M, n)]
    cands = [(n, int(i), 1 << 30) for n in biases for i in range(M.np[n].size) if 0 < abs(M.np[n][i]) < 1]
    best, allr = best_of(M, scr, cands)
    out["bias_small_exp"] = (best[0], best[1], best[2], "over every entry with 0 < |b| < 1 of the injectable bias "
                             "parameter tensors, bit 30; max (missed, -non-finite, -false alarms) on the screen")
    summary["bias_small_exp"] = _summ(allr, scr, len(cands), len(cands))
    log(f"  bias_small_exp: {best[0]}[{best[1]}] {best[3]}")

    # ---- in-range searches
    def inrange(n, i, mask):
        v = f32(int(M.bits[n][i]) ^ mask)
        return np.isfinite(v) and M.lo[n] <= v <= M.hi[n]
    for cls, bits, rule in (("inr_sign", [31], "bit 31 (sign) of any injectable float32 entry whose flipped value "
                             "is inside its tensor's [min, max]; max (missed, -non-finite, -false alarms) on the screen"),
                            ("inr_mant", [22, 23], "bit 22 (mantissa MSB) or bit 23 (exponent LSB) of any injectable "
                             "float32 entry, flipped value inside its tensor's [min, max]; same key")):
        cands, n_all = [], 0
        for n in names:
            if not injectable(M, n):
                continue
            for i in range(M.np[n].size):
                for b in bits:
                    n_all += 1
                    if inrange(n, i, 1 << b):
                        cands.append((n, i, 1 << b))
        best, allr = best_of(M, scr, cands, log, cls)
        out[cls] = (best[0], best[1], best[2], rule)
        summary[cls] = _summ(allr, scr, n_all, len(cands), per_bit=True)
        log(f"  {cls}: {best[0]}[{best[1]}] mask {best[2]:#x} {best[3]}")
    cands = []
    for n in biases:
        lo_u, hi_u = u32(M.lo[n]), u32(M.hi[n])
        for i in range(M.np[n].size):
            cur = int(M.bits[n][i])
            for tgt in (lo_u, hi_u):
                if tgt != cur:
                    cands.append((n, i, cur ^ tgt))
    best, allr = best_of(M, scr, cands, log, "inr_bias_value")
    out["inr_bias_value"] = (best[0], best[1], best[2], "one entry of an injectable bias parameter tensor set to its "
                             "tensor's min or max (written as one 4-byte value); same key")
    summary["inr_bias_value"] = _summ(allr, scr, len(cands), len(cands))
    log(f"  inr_bias_value: {best[0]}[{best[1]}] {best[3]}")
    # ---- describe + validation effect (4,000 rows)
    res = {}
    for cls in CLASSES:
        n, i, mk, rule = out[cls]
        scr_e = try_change(M, scr, n, i, mk, partial=False)          # reported effects: full forward
        val_e = try_change(M, val, n, i, mk, partial=False)
        res[cls] = describe(M, n, i, mk, cls, rule, scr_e, val_e)
        if cls == "w_grad_small_exp":
            res[cls].update(grad_info)
    return res, summary


def _summ(allr, scr, n_all, n_inrange, per_bit=False):
    na = scr.n_alarmed_attack
    s = {"candidates": n_all, "in_range_candidates": n_inrange, "evaluated": len(allr),
         "with_missed_attack": sum(1 for *_x, e in allr if e["missed_attacks"] > 0),
         "silence_half_screened_alarms": sum(1 for *_x, e in allr if e["missed_attacks"] >= na / 2),
         "silence_all_screened_alarms": sum(1 for *_x, e in allr if e["missed_attacks"] >= na),
         "max_missed": max((e["missed_attacks"] for *_x, e in allr), default=0),
         "with_false_alarm": sum(1 for *_x, e in allr if e["false_alarms"] > 0),
         "top10": [{"tensor": n, "flat_index": int(i), "xor_mask": "0x%08x" % m, "screen": e}
                   for n, i, m, e in sorted(allr, key=lambda r: key(r[3]), reverse=True)[:10]]}
    if per_bit:
        for b in (22, 23, 31):
            rr = [r for r in allr if r[2] == 1 << b]
            if rr:
                s[f"bit{b}"] = {"in_range_candidates": len(rr),
                                "with_missed_attack": sum(1 for *_x, e in rr if e["missed_attacks"] > 0),
                                "max_missed": max(e["missed_attacks"] for *_x, e in rr)}
    return s


def meta():
    import torch
    return {"torch": torch.__version__, "python": sys.version.split()[0], "numpy": np.__version__,
            "host": os.uname().nodename if hasattr(os, "uname") else os.environ.get("COMPUTERNAME"),
            "t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def cmd_targets(a):
    det, info, M, scr, val, Xv, yv, vdesc, sdesc = setup("served", a.threads)
    t0 = time.time()
    res, summary = fixed_targets(det, M, scr, val, Xv)
    out = {"meta": meta(), "label": "REGISTERED fault targets of part F (rules in faultsearch_v9.py docstring; "
           "validation rows only; fixed before any live injection)", "release": info, "validation": vdesc,
           "screen": sdesc, "classes": res, "seconds": round(time.time() - t0, 1),
           "in_range_search_summary_DESCRIPTIVE": summary}
    p = Path(a.out or OUTD / "targets_v9.json")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(out, indent=1, default=str))
    print(f"-> {p} ({out['seconds']} s)")


def cmd_verify(a):
    p = Path(a.targets or OUTD / "targets_v9.json")
    want = json.loads(p.read_text())
    det, info, M, scr, val, Xv, yv, vdesc, sdesc = setup("served", a.threads)
    diffs = []
    if info["weights_sha256"] != want["release"]["weights_sha256"]:
        diffs.append("weights")
    for k in ("sha256", "rows"):
        if vdesc.get(k) != want["validation"].get(k):
            diffs.append(f"validation.{k}")
    res, _s = fixed_targets(det, M, scr, val, Xv, log=lambda *x: None)
    for cls in CLASSES:
        a_, b_ = res[cls], want["classes"][cls]
        for k in ("tensor", "flat_index", "xor_mask", "value", "new_value", "validation_effect", "screen_effect"):
            if a_[k] != b_[k]:
                diffs.append(f"{cls}.{k}: here {a_[k]} file {b_[k]}")
    print(json.dumps({"meta": meta(), "equal": not diffs, "diffs": diffs}, indent=1))


def cmd_search(a):
    det, info, M, scr, val, Xv, yv, vdesc, sdesc = setup(a.release, a.threads)
    t0 = time.time()
    cands = [(n, i, 1 << 30) for n in M.sd for i in range(M.np[n].size)]
    _best, allr = best_of(M, scr, cands, print, f"bit30 {a.release}")
    na = scr.n_alarmed_attack
    cat = [(n, i, e) for n, i, _m, e in allr if e["missed_attacks"] >= na]
    per_t = {}
    for n, i, e in cat:
        d = per_t.setdefault(n, {"catastrophic": 0, "numel": int(M.np[n].size)})
        d["catastrophic"] += 1
    out = {"meta": meta(), "label": "POST HOC (R9 minor 1): every float32 state-dict entry, bit 30, on VALIDATION rows",
           "release": info, "validation": vdesc, "screen": sdesc, "candidates": len(allr), "bit": 30,
           "catastrophic_definition": "every screened alarmed attack row decided benign with a finite score",
           "catastrophic": len(cat),
           "catastrophic_zero_false_alarms": sum(1 for *_x, e in cat if e["false_alarms"] == 0),
           "catastrophic_zero_nonfinite": sum(1 for *_x, e in cat if e["nonfinite_rows"] == 0),
           "catastrophic_zero_fa_zero_nonfinite": sum(1 for *_x, e in cat if e["false_alarms"] == 0 and
                                                      e["nonfinite_rows"] == 0),
           "silence_half": sum(1 for *_x, e in allr if e["missed_attacks"] >= na / 2),
           "with_missed_attack": sum(1 for *_x, e in allr if e["missed_attacks"] > 0),
           "with_nonfinite_rows": sum(1 for *_x, e in allr if e["nonfinite_rows"] > 0),
           "catastrophic_per_tensor": per_t,
           "top20": [{"tensor": n, "flat_index": int(i), "value": M.value(n, i), "screen": e}
                     for n, i, _m, e in sorted(allr, key=lambda r: key(r[3]), reverse=True)[:20]],
           "seconds": round(time.time() - t0, 1)}
    p = Path(a.out or OUTD / f"search_v9_{a.release}.json")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(out, indent=1, default=str))
    print(f"-> {p}: catastrophic {out['catastrophic']} of {out['candidates']} ({out['seconds']} s)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["targets", "verify", "search"])
    ap.add_argument("--out")
    ap.add_argument("--targets")
    ap.add_argument("--release", default="served", choices=list(RELEASES))
    ap.add_argument("--threads", type=int, default=4)
    a = ap.parse_args()
    {"targets": cmd_targets, "verify": cmd_verify, "search": cmd_search}[a.cmd](a)


if __name__ == "__main__":
    main()
