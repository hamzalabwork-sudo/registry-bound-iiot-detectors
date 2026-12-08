"""POST HOC (v7): a small sample of REAL test rows for the end-to-end serve check of the two stream-calibrated releases
(runs/v7/detector/export_*_stream). Run on s28 (train/cache):  python -I detector_rows_v7.py <train cache dir> <out dir>
Writes e2e_rows_xiiotid_netonly.npz and e2e_rows_cic2025.npz: X (raw features in the release's schema order), truth
(1 = attack), seed 11, 100 attack + 100 benign rows each, drawn from the registered TEST split."""
import json
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
cache, out = Path(sys.argv[1]), Path(sys.argv[2])
specs = {"xiiotid_netonly": ("x_iiotid__B_noHostStats.npz", "split_time_per_class", "Normal",
                             "export_xiiotid_netonly_stream"),
         "cic2025": ("cic_iiot2025__F_strict.npz", "split_random", "benign", "export_cic2025_stream")}
for name, (f, sk, normal, exp) in specs.items():
    z = np.load(cache / f, allow_pickle=False)
    feats = [str(x) for x in z["features"]]
    schema = json.loads((HERE / "runs" / "v7" / "detector" / exp / "feature_schema.json").read_text())
    names = [r["name"] for r in schema["raw_features"]]
    cols = [feats.index(n) for n in names]
    lab = z["label"].astype(str)
    te = np.flatnonzero(z[sk] == 2)
    rng = np.random.default_rng(11)
    a = rng.choice(te[lab[te] != normal], 100, replace=False)
    b = rng.choice(te[lab[te] == normal], 100, replace=False)
    idx = np.concatenate([a, b])
    X = z["X"][idx][:, cols].astype(np.float64)
    truth = np.r_[np.ones(100, np.int64), np.zeros(100, np.int64)]
    np.savez_compressed(out / f"e2e_rows_{name}.npz", X=X, truth=truth, labels=lab[idx], raw_row=z["raw_row"][idx])
    print(name, X.shape, sorted(set(lab[a].tolist()))[:10])
