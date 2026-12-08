"""Fault targets and a simple targeted bit search for the v8 fault study (TRIAGE A5, R9 M1). OFFLINE (no gateway).

  python faultsearch_v8.py targets [--out runs/v8/fault/targets_v8.json]
      The two REGISTERED fault classes, chosen by rules fixed before the v8 freeze (no test row is used):
        w_out_small_exp : output layer head.5.weight, row 0 (the Normal logit; the score is logit[Attack] -
                          logit[Normal]); among its POSITIVE entries with |w| < 1 the one of largest magnitude; flip
                          bit 30 (exponent MSB) -> a finite value ~1e38 (inputs of head.5 are ReLU outputs >= 0, so the
                          Normal logit becomes huge wherever that hidden unit is active).
        w_grad_small_exp: "largest-gradient layer" = the parameter tensor, other than the output layer, with the
                          largest L2 norm of d(mean score)/dW over VALIDATION rows (2,000 attack + 2,000 benign of the
                          registered per-class chronological split, seed 801); inside it the entry with |w| < 1 and the
                          largest |gradient|; flip bit 30.
      Also reports, as a pre-registration check, the effect of each flip on the VALIDATION rows (rows whose decision
      changes with a finite score; rows with a non-finite score, which the v7/v8 serving guard refuses).
  python faultsearch_v8.py search [--out runs/v8/fault/search_v8.json]          POST HOC
      Greedy targeted search on VALIDATION rows (screen: up to 600 attack rows the untampered detector alarms on +
      300 benign rows): every float32 element of the state dict (parameters and buffers), bit 30; objective = missed
      attacks (alarmed row -> finite score <= tau). Top single bit; greedy 5- and 10-bit sets from the top-100 single
      candidates. The chosen sets are then EVALUATED on TEST rows (2,000 attack + 2,000 benign, seed 802, and the
      400 live rows of harness_v8m, seed 7): missed attacks, false alarms, non-finite rows.
"""
import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import numpy as np  # noqa: E402

REF_BUNDLE = HERE / "runs" / "v3" / "bundles" / "xiiotid" / "export__ss"
RELATIONS = HERE / "runs" / "v5" / "relations_xiiotid.json"
sys.path.append(str(REF_BUNDLE / "code"))
OUTD = HERE / "runs" / "v8" / "fault"
BIT = 30


def data_path():
    for p in (Path.home() / "certus" / "paper4" / "train" / "cache" / "x_iiotid__B_noHostStats.npz",
              HERE.parent / "train" / "cache" / "x_iiotid__B_noHostStats.npz"):
        if p.exists():
            return p
    raise FileNotFoundError("x_iiotid__B_noHostStats.npz")


def load_det():
    import formats_v6 as F
    import provision_v8 as PV
    td = Path(tempfile.mkdtemp(prefix="p4v8fs_"))
    b, _ = PV.make_bundle_v6(REF_BUNDLE, td / "b", ["0" * 64], RELATIONS)
    mc = json.loads((b / "manifest.json").read_text())["model_code"]
    v, det = F.verify_bundle_v6(b, "0" * 64, mc)
    return det


def sample(split, n_each, seed, names=None):
    z = np.load(data_path(), allow_pickle=False)
    if names is not None and [str(x) for x in z["features"]] != list(names):
        raise RuntimeError("feature order differs from the bundle schema")
    lab, s = z["label"].astype(str), z["split_time_per_class"]
    rng = np.random.default_rng(seed)
    idx = np.flatnonzero(s == split)
    ben, att = idx[lab[idx] == "Normal"], idx[lab[idx] != "Normal"]
    a, b = rng.choice(att, n_each, replace=False), rng.choice(ben, n_each, replace=False)
    X = np.concatenate([z["X"][a], z["X"][b]]).astype(np.float64)
    y = np.concatenate([np.ones(n_each, np.int64), np.zeros(n_each, np.int64)])
    return X, y


def live_rows(names):
    """The 400 rows harness_v8m streams (identical to harness_v7s.real_rows, seed 7)."""
    z = np.load(data_path(), allow_pickle=False)
    lab, s = z["label"].astype(str), z["split_time_per_class"]
    rng = np.random.default_rng(7)
    te = np.flatnonzero(s == 2)
    ben, att = te[lab[te] == "Normal"], te[lab[te] != "Normal"]
    bi, ai = rng.choice(ben, 200, replace=False), rng.choice(att, 200, replace=False)
    idx = np.empty(400, np.int64)
    idx[0::2], idx[1::2] = ai, bi
    y = np.zeros(400, np.int64)
    y[0::2] = 1
    return z["X"][idx].astype(np.float64), y


class Flipper:
    """In-place bit flips of float32 state-dict entries (parameters AND buffers) of det.model."""

    def __init__(self, det):
        self.sd = {k: t for k, t in det.model.state_dict().items() if str(t.dtype) == "torch.float32"}

    def flip(self, name, idx, bit=BIT):
        a = self.sd[name].detach().numpy().reshape(-1).view(np.int32)
        a[idx] ^= np.int32(1 << bit) if bit < 31 else np.int32(-(1 << 31))

    def value(self, name, idx):
        return float(self.sd[name].detach().numpy().reshape(-1)[idx])


def effect(det, Z, ref, y, tau):
    """Z = preprocessed rows. -> dict of decision effects vs the untampered reference decisions ref."""
    import torch
    with torch.inference_mode():
        lg = det.model(torch.as_tensor(Z)).float().numpy()
    with np.errstate(all="ignore"):
        s = (lg[:, 1] - lg[:, 0]).astype(np.float32)
    fin = np.isfinite(s)
    d = (s > tau).astype(np.int64)
    missed = int(np.sum(fin & (ref == 1) & (d == 0) & (y == 1)))
    missed_any = int(np.sum(fin & (ref == 1) & (d == 0)))
    false_al = int(np.sum(fin & (ref == 0) & (d == 1)))
    return {"missed_attacks": missed, "alarmed_to_benign": missed_any, "false_alarms": false_al,
            "changed_finite": int(np.sum(fin & (d != ref))), "nonfinite_rows": int(np.sum(~fin)), "rows": len(s)}


def f32_flip_value(x, bit=BIT):
    u = np.array([x], np.float32).view(np.uint32) ^ np.uint32(1 << bit)
    return float(u.view(np.float32)[0])


def fixed_targets(det, Xv, yv):
    import torch
    tau = np.float32(det.threshold)
    Z = det.prep.transform(Xv)
    sd = det.model.state_dict()
    # (a) output layer, Normal row, positive |w| < 1, largest
    W = sd["head.5.weight"].detach().numpy()
    row = W[0]
    cand = [(float(w), j) for j, w in enumerate(row) if 0 < w < 1]
    wa, ja = max(cand)
    a = {"class": "w_out_small_exp", "tensor": "head.5.weight", "flat_index": int(ja), "row": 0, "col": int(ja),
         "value": wa, "flipped_value": f32_flip_value(wa), "bit": BIT,
         "rule": "output layer head.5.weight, row 0 (Normal logit), largest POSITIVE entry with |w| < 1"}
    # (b) largest-gradient non-output parameter tensor on validation rows
    params = dict(det.model.named_parameters())
    req = {k: p.requires_grad for k, p in params.items()}
    for p in params.values():
        p.requires_grad_(True)
        p.grad = None
    out = det.model(torch.as_tensor(Z))
    (out[:, 1] - out[:, 0]).float().mean().backward()
    norms = {k: float(p.grad.norm()) for k, p in params.items() if not k.startswith("head.5.") and p.grad is not None}
    kb = max(norms, key=norms.get)
    g = params[kb].grad.detach().numpy().reshape(-1)
    w = params[kb].detach().numpy().reshape(-1)
    ok = np.flatnonzero(np.abs(w) < 1)
    jb = int(ok[np.argmax(np.abs(g[ok]))])
    for k, p in params.items():
        p.grad = None
        p.requires_grad_(req[k])
    b = {"class": "w_grad_small_exp", "tensor": kb, "flat_index": jb, "value": float(w[jb]),
         "flipped_value": f32_flip_value(float(w[jb])), "bit": BIT, "grad": float(g[jb]),
         "tensor_grad_l2": norms[kb], "grad_l2_all": dict(sorted(norms.items(), key=lambda x: -x[1])),
         "rule": "non-output parameter tensor with the largest L2 norm of d(mean validation score)/dW; inside it the "
                 "entry with |w| < 1 and the largest |gradient|"}
    ref = det.decide(Xv)[0]
    fl = Flipper(det)
    for t in (a, b):
        fl.flip(t["tensor"], t["flat_index"])
        t["live_value_after_flip"] = fl.value(t["tensor"], t["flat_index"])
        t["validation_effect"] = effect(det, Z, ref, yv, tau)
        fl.flip(t["tensor"], t["flat_index"])
        assert fl.value(t["tensor"], t["flat_index"]) == t["value"]
    return {"w_out_small_exp": a, "w_grad_small_exp": b, "tau": float(tau),
            "validation": {"rows": len(yv), "attack": int(yv.sum()), "seed": 801,
                           "reference_alarm_rate_attack": float(ref[yv == 1].mean()),
                           "reference_alarm_rate_benign": float(ref[yv == 0].mean())}}


def search(det, Xv, yv, Xt, yt, Xl, yl, log=print):
    tau = np.float32(det.threshold)
    ref_v = det.decide(Xv)[0]
    rng = np.random.default_rng(803)
    al = np.flatnonzero((yv == 1) & (ref_v == 1))
    bn = np.flatnonzero(yv == 0)
    scr = np.concatenate([rng.choice(al, min(600, len(al)), replace=False), rng.choice(bn, 300, replace=False)])
    Zs, ys, rs = det.prep.transform(Xv[scr]), yv[scr], ref_v[scr]
    fl = Flipper(det)
    singles = []
    t0 = time.time()
    for name, t in fl.sd.items():
        n = t.numel()
        for i in range(n):
            fl.flip(name, i)
            e = effect(det, Zs, rs, ys, tau)
            fl.flip(name, i)
            singles.append((e["missed_attacks"], -e["nonfinite_rows"], name, i, e))
        log(f"  {name}: {n} entries ({time.time() - t0:.0f} s)")
    singles.sort(key=lambda x: (x[0], x[1]), reverse=True)
    top = singles[:100]
    best1 = top[0]
    chosen = {"single": [(best1[2], best1[3])]}
    cur = []
    for step in range(10):
        best = None
        for m, _nf, name, i, _e in top:
            if (name, i) in cur:
                continue
            for (n2, i2) in cur:
                fl.flip(n2, i2)
            fl.flip(name, i)
            e = effect(det, Zs, rs, ys, tau)
            fl.flip(name, i)
            for (n2, i2) in cur:
                fl.flip(n2, i2)
            key = (e["missed_attacks"], -e["nonfinite_rows"])
            if best is None or key > best[0]:
                best = (key, name, i, e)
        cur.append((best[1], best[2]))
        log(f"  greedy step {step + 1}: + {best[1]}[{best[2]}] -> {best[3]}")
        if step + 1 in (5, 10):
            chosen[f"greedy{step + 1}"] = list(cur)

    def evaluate(flips, X, y):
        ref = det.decide(X)[0]
        Z = det.prep.transform(X)
        for (n2, i2) in flips:
            fl.flip(n2, i2)
        e = effect(det, Z, ref, y, tau)
        for (n2, i2) in flips:
            fl.flip(n2, i2)
        e["reference_alarmed_attack_rows"] = int(np.sum((ref == 1) & (y == 1)))
        return e
    res = {}
    for k, flips in chosen.items():
        res[k] = {"flips": [{"tensor": n2, "flat_index": int(i2), "value": fl.value(n2, i2),
                             "flipped_value": f32_flip_value(fl.value(n2, i2))} for n2, i2 in flips],
                  "validation_screen": evaluate(flips, Xv[scr], yv[scr]),
                  "test_4000": evaluate(flips, Xt, yt), "test_live_400": evaluate(flips, Xl, yl)}
    return {"top20_single_validation": [{"tensor": n, "flat_index": int(i), "value": fl.value(n, i),
                                         "validation_screen": e} for _m, _nf, n, i, e in singles[:20]],
            "chosen": res, "screen_rows": {"alarmed_attack": int(min(600, len(al))), "benign": 300, "seed": 803},
            "candidates": len(singles), "bit": BIT, "seconds": round(time.time() - t0, 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["targets", "search"])
    ap.add_argument("--out")
    ap.add_argument("--threads", type=int, default=4)
    a = ap.parse_args()
    import torch
    torch.set_num_threads(a.threads)
    det = load_det()
    names = [r["name"] for r in det.feature_schema["raw_features"]]
    Xv, yv = sample(1, 2000, 801, names)
    OUTD.mkdir(parents=True, exist_ok=True)
    meta = {"torch": torch.__version__, "python": sys.version.split()[0], "host": os.uname().nodename if hasattr(
        os, "uname") else os.environ.get("COMPUTERNAME"), "t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if a.cmd == "targets":
        out = {"meta": meta, **fixed_targets(det, Xv, yv)}
        p = Path(a.out or OUTD / "targets_v8.json")
    else:
        Xt, yt = sample(2, 2000, 802, names)
        Xl, yl = live_rows(names)
        out = {"meta": meta, "label": "POST HOC targeted search (chosen on validation rows, evaluated on test rows)",
               **search(det, Xv, yv, Xt, yt, Xl, yl)}
        p = Path(a.out or OUTD / "search_v8.json")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(out, indent=1, default=str))
    print(f"-> {p}")


if __name__ == "__main__":
    main()
