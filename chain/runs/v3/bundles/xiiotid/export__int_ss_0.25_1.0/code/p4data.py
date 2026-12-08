"""Dataset registry, materialised caches and the train-only preprocessing for paper-4 phase 3.

Rows are the CLEAN rows of an audited variant (paper4/data/out/<src>_<variant>_splits.npz): each feature vector
occurs once and has one label, and the train/val/test assignment is the one fixed in the data audit. Rows are
independent samples (no windows across rows).

  python p4data.py materialise xiiotid edge8 edge8_noseq      # build train/cache/<src>__<variant>.npz once
  python p4data.py info xiiotid                                # sizes, classes, input width, hashes

Dataset keys (role):
  main        enters the model-selection rule; config tuned on it
  sensitivity / robustness  re-uses the configuration chosen on its parent (no re-tuning); reported, not selected on
  workload    latency/throughput workload only; no detection claim (WUSTL-IIoT-2021)
"""
import json
import sys
from pathlib import Path

import numpy as np

from p4common import CACHE, DATA_DIR, array_sha256, canon_bytes, fstr, sha256_bytes, sha256_file

EDGE8 = ["Normal", "Backdoor", "DDoS_HTTP", "DDoS_TCP", "Port_Scanning", "Ransomware", "SQL_injection",
         "Vulnerability_scanner"]       # the classes of Edge-IIoTset variant B with >= 1,000 clean rows

DATASETS = {
    # ---- main datasets (selection rule)
    "xiiotid": {"src": "x_iiotid", "variant": "B_noHostStats", "split": "time_per_class", "classes": None,
                "normal": "Normal", "role": "main",
                "note": "X-IIoTID, host-resource statistics removed; per-class chronological 60/20/20 split"},
    "edge8": {"src": "edge_iiotset", "variant": "B_aligned_noIDcounters", "split": "random", "classes": EDGE8,
              "normal": "Normal", "role": "main",
              "note": "Edge-IIoTset reduced subset: 8 classes with >= 1,000 clean rows; DDoS_UDP/MITM (misaligned), "
                      "DDoS_ICMP/Fingerprinting (no clean rows), Password/XSS/Uploading (< 1,000) excluded"},
    "cic2025": {"src": "cic_iiot2025", "variant": "F_strict", "split": "random", "classes": None,
                "normal": "benign", "role": "main",
                "note": "CIC IIoT 2025 (DataSense) official 1-s windows, variant F_strict (55 features; sensor values, "
                        "TTL, inter-packet time deltas and frame sizes removed); binary results carry a capture-session "
                        "caveat (benign is one separate 1-hour capture)"},
    # ---- sensitivity / robustness (configuration inherited from the parent; never used for selection)
    "edge8_noseq": {"src": "edge_iiotset", "variant": "C_aligned_strict", "split": "random", "classes": EDGE8,
                    "require_all_splits": True, "normal": "Normal", "role": "sensitivity", "parent": "edge8",
                    "note": "Edge subset without tcp.seq/tcp.ack (re-deduplicated audit variant C); classes of the "
                            "8 that keep >= 1 clean row in every split"},
    "xiiotid_random": {"src": "x_iiotid", "variant": "B_noHostStats", "split": "random", "classes": None,
                       "normal": "Normal", "role": "robustness", "parent": "xiiotid",
                       "note": "X-IIoTID B with the stratified random split (robustness check)"},
    "cic2025_time": {"src": "cic_iiot2025", "variant": "F_strict", "split": "time_per_class", "classes": None,
                     "normal": "benign", "role": "robustness", "parent": "cic2025",
                     "note": "CIC IIoT 2025 F_strict with the per-class chronological split: 29 sub-attacks (13,443 "
                             "rows) occur only in val/test, so this is a partial unseen-sub-attack test"},
    # ---- latency workload only
    "wustl": {"src": "wustl_iiot", "variant": "C_strict_noHostFP", "split": "time_per_class", "classes": None,
              "normal": "normal", "role": "workload", "parent": "xiiotid",
              "note": "WUSTL-IIoT-2021: latency/throughput workload only; no detection claim (trivially separable)"},
}
MAIN = [k for k, v in DATASETS.items() if v["role"] == "main"]


def ready(key):
    return DATASETS[key].get("status", "ready") == "ready"


def cache_path(src, variant):
    return CACHE / f"{src}__{variant}.npz"


_RAW = {}


def _raw(src):
    """Phase-1 loader (paper4/data/datasets.py, unchanged); one source table kept in memory at a time."""
    if src not in _RAW:
        _RAW.clear()
        sys.path.insert(0, str(DATA_DIR))
        from datasets import load as _load
        _RAW[src] = _load(src)
    return _RAW[src]


def materialise(key):
    """Write train/cache/<src>__<variant>.npz with the clean rows (raw values, NaN = missing), labels, all audit
    split assignments and column kinds. Data loading only."""
    spec = DATASETS[key]
    src, variant = spec["src"], spec["variant"]
    out = cache_path(src, variant)
    if out.exists():
        print("cache exists", out.name)
        return out
    import pandas as pd
    npz_path = DATA_DIR / "out" / f"{src}_{variant}_splits.npz"
    z = np.load(npz_path, allow_pickle=False)
    feats = z["features"].tolist()
    D = _raw(src)
    X = D["X"].iloc[z["raw_row"]][feats].to_numpy(np.float64)
    cols = pd.read_csv(DATA_DIR / "out" / f"{src}_columns.csv").set_index("column")
    kinds = np.array([cols.loc[f, "type"] for f in feats], dtype=str)
    CACHE.mkdir(exist_ok=True)
    arrays = {"X": X, "label": z["label"].astype(str), "raw_row": z["raw_row"].astype(np.int64),
              "features": np.array(feats, dtype=str), "kinds": kinds,
              **{k: z[k].astype(np.int8) for k in z.files if k.startswith("split_")}}
    np.savez_compressed(out, **arrays)
    meta = {"src": src, "variant": variant, "audit_splits_npz": npz_path.name,
            "audit_splits_npz_sha256": sha256_file(npz_path), "n_rows": int(len(X)), "n_features": len(feats),
            "array_sha256": {k: array_sha256(v) for k, v in arrays.items()}}
    out.with_suffix(".meta.json").write_text(json.dumps(meta, indent=1, sort_keys=True))
    print("materialised", out.name, X.shape)
    return out


def load(key, smoke=None, parts=("train", "val")):
    """Return the rows of dataset `key` for the requested parts. The test part is only returned when asked for
    explicitly (evaluate_test.py / export). smoke = (n_train, n_val, n_test) caps per class (dev only; the smoke
    "test" rows come from the train split, see below)."""
    spec = DATASETS[key]
    if not ready(key):
        raise RuntimeError(f"dataset {key} is not ready: {spec['note']}")
    p = cache_path(spec["src"], spec["variant"])
    if not p.exists():
        raise FileNotFoundError(f"{p} missing: run  python p4data.py materialise {key}")
    z = np.load(p, allow_pickle=False)
    meta = json.loads(p.with_suffix(".meta.json").read_text())
    X, lab, rr, s = z["X"], z["label"], z["raw_row"], z[f"split_{spec['split']}"]
    keep = np.ones(len(lab), bool)
    if spec.get("classes"):
        keep &= np.isin(lab, spec["classes"])
    if spec.get("require_all_splits"):
        ok = [c for c in np.unique(lab[keep]) if all(((lab == c) & (s == i)).any() for i in range(3))]
        keep &= np.isin(lab, ok)
    classes = sorted(set(lab[keep].tolist()))
    if spec["normal"] not in classes:
        raise RuntimeError("normal class missing")
    if smoke:
        # DEV ONLY. The real test split is never read in development: the smoke "test" part is drawn from the
        # TRAIN split (rows disjoint from the smoke train rows); smoke train/val are drawn from train/val.
        rng = np.random.default_rng(12345)
        s2 = np.full(len(lab), -1, np.int8)
        for c in classes:
            tr = rng.permutation(np.flatnonzero(keep & (lab == c) & (s == 0)))
            va = rng.permutation(np.flatnonzero(keep & (lab == c) & (s == 1)))
            ntr = min(smoke[0], int(0.7 * len(tr)))
            s2[tr[:ntr]] = 0
            s2[va[:smoke[1]]] = 1
            s2[tr[ntr:ntr + smoke[2]]] = 2
        keep &= s2 >= 0
        s = s2
    cls_index = {c: i for i, c in enumerate(classes)}
    out = {"key": key, "features": z["features"].tolist(), "kinds": z["kinds"].tolist(), "classes": classes,
           "normal_index": cls_index[spec["normal"]], "smoke": list(smoke) if smoke else None, "meta": meta}
    split_desc = {"dataset_key": key, "src": spec["src"], "variant": spec["variant"], "split": spec["split"],
                  "classes": classes, "smoke_caps": list(smoke) if smoke else None,
                  "audit_splits_npz_sha256": meta["audit_splits_npz_sha256"]}
    for i, part in enumerate(("train", "val", "test")):
        m = keep & (s == i)
        idx = np.flatnonzero(m)
        y = np.array([cls_index[c] for c in lab[idx]], np.int64)
        split_desc[f"{part}_raw_rows_sha256"] = array_sha256(np.sort(rr[idx]))
        split_desc[f"{part}_n"] = int(len(idx))
        if part in parts:
            out[f"X_{part}"] = X[idx]
            out[f"y_{part}"] = y
            out[f"raw_row_{part}"] = rr[idx]
            split_desc[f"{part}_data_sha256"] = sha256_bytes(
                (array_sha256(X[idx]) + array_sha256(y)).encode())
    # the split hash covers row identities of all three parts (fixed by the audit), and the data content of the
    # parts that were loaded; the training-data hash in a manifest is computed with parts=train,val,test
    out["split_desc"] = split_desc
    out["split_sha256"] = sha256_bytes(canon_bytes(split_desc))
    return out


# ------------------------------------------------------------------ preprocessing (fitted on train only)
CLIP = 10.0
MIN_LEVEL_COUNT = 10


class Prep:
    """Per numeric feature: inf -> NaN; t = sign(x)*log1p(|x|); impute NaN with the train median of t; z-score with
    the train mean/std of the imputed t; clip to [-10, 10]; a 0/1 missing indicator is appended for every feature
    that has a missing value in train. Per categorical feature (audit category codes): one-hot of the train levels
    with >= 10 rows plus one 'other' column (rare and unseen levels); missing -> all zeros (+ indicator).
    Output column order follows the audit feature order. Everything is fitted on the train part only."""

    def fit(self, X, features, kinds):
        X = np.where(np.isinf(X), np.nan, X)
        self.features, self.kinds = list(features), list(kinds)
        self.cols = []
        self.p = []
        for j, (f, k) in enumerate(zip(features, kinds)):
            x = X[:, j]
            miss = bool(np.isnan(x).any())
            if k == "categorical":
                v, cnt = np.unique(x[~np.isnan(x)], return_counts=True)
                levels = [float(a) for a, c in zip(v, cnt) if c >= MIN_LEVEL_COUNT]
                self.p.append({"feature": f, "kind": "categorical", "levels": levels, "missing_indicator": miss})
                self.cols += [{"source": f, "kind": "onehot", "level": fstr(l)} for l in levels]
                self.cols.append({"source": f, "kind": "onehot_other", "level": None})
            else:
                t = np.sign(x) * np.log1p(np.abs(x))
                med = float(np.nanmedian(t)) if (~np.isnan(t)).any() else 0.0
                ti = np.where(np.isnan(t), med, t)
                mu, sd = float(ti.mean()), float(ti.std())
                sd = sd if sd > 1e-12 else 1.0
                self.p.append({"feature": f, "kind": "numeric", "median_t": med, "mean_t": mu, "std_t": sd,
                               "missing_indicator": miss})
                self.cols.append({"source": f, "kind": "numeric", "level": None})
            if miss:
                self.cols.append({"source": f, "kind": "missing_indicator", "level": None})
        return self

    @property
    def width(self):
        return len(self.cols)

    def transform(self, X):
        X = np.where(np.isinf(X), np.nan, X)
        out = []
        for j, p in enumerate(self.p):
            x = X[:, j]
            nan = np.isnan(x)
            if p["kind"] == "categorical":
                lv = np.array(p["levels"], np.float64)
                oh = (x[:, None] == lv[None, :]).astype(np.float32) if len(lv) else np.zeros((len(x), 0), np.float32)
                other = (~nan & (oh.sum(1) == 0)).astype(np.float32)[:, None]
                out += [oh, other]
            else:
                t = np.sign(x) * np.log1p(np.abs(x))
                t = np.where(nan, p["median_t"], t)
                out.append(np.clip((t - p["mean_t"]) / p["std_t"], -CLIP, CLIP).astype(np.float32)[:, None])
            if p["missing_indicator"]:
                out.append(nan.astype(np.float32)[:, None])
        return np.ascontiguousarray(np.concatenate(out, axis=1), dtype=np.float32)

    # -------- canonical documents (hashed into the manifest)
    def schema_doc(self):
        return {"schema": "p4-feature-schema/1", "input_dtype": "float32", "input_width": self.width,
                "raw_features": [{"name": f, "kind": k} for f, k in zip(self.features, self.kinds)],
                "model_inputs": self.cols,
                "categorical_encoding": "category codes of paper4/data/datasets.py (pd.factorize, first-appearance "
                                        "order over the raw CSV)"}

    def params_doc(self):
        ps = []
        for p in self.p:
            q = dict(p)
            for k in ("median_t", "mean_t", "std_t"):
                if k in q:
                    q[k] = fstr(q[k])
            if "levels" in q:
                q["levels"] = [fstr(l) for l in q["levels"]]
            ps.append(q)
        return {"schema": "p4-preprocess/1", "transform": "inf->NaN; numeric: t=sign(x)*log1p(|x|), NaN->median_t, "
                "z=(t-mean_t)/std_t, clip [-10,10]; categorical: one-hot(levels)+other; missing indicator if flagged",
                "clip": fstr(CLIP), "min_level_count": MIN_LEVEL_COUNT, "params": ps}

    @classmethod
    def from_params_doc(cls, doc, schema):
        self = cls()
        self.features = [r["name"] for r in schema["raw_features"]]
        self.kinds = [r["kind"] for r in schema["raw_features"]]
        self.cols = schema["model_inputs"]
        self.p = []
        for q in doc["params"]:
            p = dict(q)
            for k in ("median_t", "mean_t", "std_t"):
                if k in p:
                    p[k] = float(p[k])
            if "levels" in p:
                p["levels"] = [float(l) for l in p["levels"]]
            self.p.append(p)
        return self


def class_weights(y, K):
    """'balanced' weights n / (K * n_c) over the classes present in train (a class absent from train gets 0)."""
    n_c = np.bincount(y, minlength=K).astype(np.float64)
    w = np.where(n_c > 0, len(y) / (np.count_nonzero(n_c) * np.maximum(n_c, 1)), 0.0)
    return w


if __name__ == "__main__":
    cmd, keys = sys.argv[1], sys.argv[2:]
    for k in keys:
        if cmd == "materialise":
            if ready(k):
                materialise(k)
            else:
                print("skip (pending)", k)
        elif cmd == "info":
            d = load(k, parts=("train", "val"))
            pr = Prep().fit(d["X_train"], d["features"], d["kinds"])
            print(k, "classes", d["classes"], "train", d["X_train"].shape, "val", d["X_val"].shape,
                  "test n", d["split_desc"]["test_n"], "input width", pr.width)
            print("  train counts", np.bincount(d["y_train"], minlength=len(d["classes"])).tolist())
            print("  split sha256", d["split_sha256"])
