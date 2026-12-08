"""Rebuild the audited, de-duplicated train/val/test tables from the audit outputs (for phase 3).

  from prep import get_split
  d = get_split("x_iiotid", "B_noHostStats", split="random")
  d["X_train"], d["y_train"], d["yb_train"], ..., d["features"]

`split` is one of the keys saved by audit.py (random, time_per_class, time_global, grouped_connection).
Rows are the clean rows of the variant (unique feature vectors with one multiclass label); X is float64
with NaN for missing values (imputation/scaling belong to the training protocol, fitted on train only).
  python prep.py x_iiotid B_noHostStats      # self-check: shapes, class counts, no cross-split duplicates

Audited (dataset, recommended variant, main split): edge_iiotset B_aligned_noIDcounters random (8-class subset);
x_iiotid B_noHostStats time_per_class; wustl_iiot C_strict_noHostFP (workload only); ciciot2023 B_noNumber random;
cic_iiot2025 F_strict random (time_per_class = robustness check; time_global is not usable). See DATA_AUDIT.md.
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from datasets import SPECS, load

OUT = Path(__file__).resolve().parent / "out"


def get_split(ds, variant, split="random"):
    z = np.load(OUT / f"{ds}_{variant}_splits.npz", allow_pickle=False)
    feats = z["features"].tolist()
    D = load(ds)
    X = D["X"].iloc[z["raw_row"]][feats].to_numpy(np.float64)
    y = z["label"].astype(object)
    yb = (y != SPECS[ds]["normal"]).astype(np.int64)
    s = z[f"split_{split}"]
    out = {"features": feats, "classes": sorted(set(y.tolist()))}
    for i, part in enumerate(("train", "val", "test")):
        m = s == i
        out[f"X_{part}"], out[f"y_{part}"], out[f"yb_{part}"] = X[m], y[m], yb[m]
        out[f"raw_row_{part}"] = z["raw_row"][m]
    return out


def check(ds, variant):
    z = np.load(OUT / f"{ds}_{variant}_splits.npz")
    for key in [k for k in z.files if k.startswith("split_")]:
        d = get_split(ds, variant, key[6:])
        hs = [set(pd.util.hash_pandas_object(pd.DataFrame(d[f"X_{p}"]), index=False).tolist())
              for p in ("train", "val", "test")]
        print(key[6:], {p: d[f"X_{p}"].shape for p in ("train", "val", "test")},
              "cross-split identical:", len(hs[0] & hs[1]) + len(hs[0] & hs[2]) + len(hs[1] & hs[2]))


if __name__ == "__main__":
    check(sys.argv[1], sys.argv[2])
