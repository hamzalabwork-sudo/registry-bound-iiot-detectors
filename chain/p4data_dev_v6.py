"""Development data loader for v6 (work item 9; round-5 TRIAGE C1, R1 M2, R4 M1): every development partition comes
from the TRAIN split only.

Why: in v5, development ran through `p4data.load(smoke=...)`, whose smoke VALIDATION part is drawn from the real
validation split (only the smoke "test" part came from training rows). The approver test works on validation rows,
so a v5 development run saw validation-derived approver outcomes before the freeze. This loader replaces smoke mode
for v6 development. train/p4data.py is frozen (FROZEN_P4.txt) and is not modified or called here.

  load_dev(key, caps=(n_train, n_val, n_test), seed=DEV_SEED) -> a dict shaped like p4data.load(...) with
      X_train / X_val / X_test (+ y_*, raw_row_*), all three partitions disjoint and drawn per class from the rows
      whose audit split assignment is TRAIN (0). split_desc["dev_v6"] records the rule.

How "never opens validation or test rows" is enforced (not just intended):
  * the cache file is opened lazily (numpy NpzFile); the only whole array read in clear is the split-assignment
    column (which part each row belongs to; it carries no feature or label value);
  * every per-row array (X, label, raw_row) is wrapped in RowGuard, whose only accessor `take(idx)` raises
    NonTrainAccess if any requested row is not a TRAIN row; direct indexing and whole-array conversion raise too;
  * classes, the normal index and every partition are computed from TRAIN labels only.
  Note: an .npz member is one compressed array, so numpy decompresses the whole X array into memory when it is
  first taken; no non-train row of it is ever indexed, copied or computed on (the guard is the proof obligation and
  tests/test_dev_loader_v6.py exercises it with arrays that raise on any non-train access).
"""
import json
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

DEV_CAPS = (6000, 3000, 3000)
DEV_SEED = 20261204
TRAIN_FRACTIONS = (0.5, 0.25)          # at most these shares of a class's train rows go to dev-train / dev-val


class NonTrainAccess(AssertionError):
    pass


class RowGuard:
    """Per-row array that only hands out TRAIN rows."""

    def __init__(self, arr, train_mask, name):
        self._a, self._ok, self.name = arr, np.asarray(train_mask, bool), name

    def take(self, idx):
        idx = np.asarray(idx, np.int64)
        if idx.ndim != 1:
            raise NonTrainAccess(f"{self.name}: 1-d integer row indices required")
        if idx.size and (idx.min() < 0 or idx.max() >= len(self._ok) or not self._ok[idx].all()):
            raise NonTrainAccess(f"{self.name}: non-train row requested")
        return np.asarray(self._a[idx])

    def __getitem__(self, k):
        raise NonTrainAccess(f"{self.name}: direct indexing is not allowed; use take(train indices)")

    def __array__(self, *a, **k):
        raise NonTrainAccess(f"{self.name}: whole-array access is not allowed")

    def __len__(self):
        return len(self._ok)


def _p4data():
    import consistency_v5 as C5
    _, p4data, _ = C5.train_modules()
    C5.register_posthoc(p4data)            # cic2025_dev (post hoc device-blocked split), in-process only
    return p4data


def load_dev(key, caps=DEV_CAPS, seed=DEV_SEED, opener=None):
    p4data = _p4data()
    from p4common import array_sha256, canon_bytes, sha256_bytes
    spec = p4data.DATASETS[key]
    if spec.get("require_all_splits"):
        raise RuntimeError(f"{key}: require_all_splits needs val/test labels; not supported by the dev loader")
    p = p4data.cache_path(spec["src"], spec["variant"])
    z = (opener or (lambda q: np.load(q, allow_pickle=False)))(p)
    meta_p = Path(p).with_suffix(".meta.json")
    meta = json.loads(meta_p.read_text()) if meta_p.exists() else None
    s = np.asarray(z[f"split_{spec['split']}"])
    train = s == 0
    lab_g = RowGuard(z["label"], train, "label")
    X_g = RowGuard(z["X"], train, "X")
    rr_g = RowGuard(z["raw_row"], train, "raw_row")
    tr_idx = np.flatnonzero(train)
    lab_tr = lab_g.take(tr_idx).astype(str)
    keep = np.ones(len(tr_idx), bool)
    if spec.get("classes"):
        keep &= np.isin(lab_tr, spec["classes"])
    classes = sorted(set(lab_tr[keep].tolist()))
    if spec["normal"] not in classes:
        raise RuntimeError("normal class missing from the train rows")
    rng = np.random.default_rng(seed)
    parts = {0: [], 1: [], 2: []}
    for c in classes:
        rows = rng.permutation(tr_idx[keep & (lab_tr == c)])
        n_tr = min(caps[0], int(TRAIN_FRACTIONS[0] * len(rows)))
        n_va = min(caps[1], int(TRAIN_FRACTIONS[1] * len(rows)))
        parts[0].append(rows[:n_tr])
        parts[1].append(rows[n_tr:n_tr + n_va])
        parts[2].append(rows[n_tr + n_va:n_tr + n_va + caps[2]])
    cls_index = {c: i for i, c in enumerate(classes)}
    out = {"key": key, "features": np.asarray(z["features"]).tolist(), "kinds": np.asarray(z["kinds"]).tolist(),
           "classes": classes, "normal_index": cls_index[spec["normal"]], "smoke": None, "meta": meta,
           "dev_v6": {"caps": list(caps), "seed": seed}}
    desc = {"dataset_key": key, "src": spec["src"], "variant": spec["variant"], "split": spec["split"],
            "classes": classes, "dev_v6": {"source_part": "train", "caps_per_class": list(caps), "seed": seed,
                                           "rule": "per class: permute the TRAIN rows; first min(cap0, 0.5 n) -> "
                                                   "dev-train, next min(cap1, 0.25 n) -> dev-val, next cap2 -> "
                                                   "dev-test"}}
    for i, part in enumerate(("train", "val", "test")):
        idx = np.sort(np.concatenate(parts[i])) if parts[i] else np.zeros(0, np.int64)
        X, lab, rr = X_g.take(idx), lab_g.take(idx).astype(str), rr_g.take(idx)
        y = np.array([cls_index[c] for c in lab], np.int64)
        out[f"X_{part}"], out[f"y_{part}"], out[f"raw_row_{part}"] = np.asarray(X, np.float64), y, rr
        desc[f"{part}_raw_rows_sha256"] = array_sha256(np.sort(rr))
        desc[f"{part}_n"] = int(len(idx))
    desc["train_split_rows_n"] = int(len(tr_idx))
    out["split_desc"] = desc
    out["split_sha256"] = sha256_bytes(canon_bytes(desc))
    out["_dev_row_index"] = {k: np.sort(np.concatenate(v)) if v else np.zeros(0, np.int64) for k, v in parts.items()}
    return out
