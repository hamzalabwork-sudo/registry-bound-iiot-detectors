"""POST HOC (R1 M2(a), TRIAGE D4). Near-duplicate leakage probe: 1-nearest-neighbour on the frozen preprocessed
input vectors (train/p4data.Prep fitted on train; Euclidean distance in the model input space).

Per dataset key and split:
  * distance of every test row to its nearest TRAIN row, against the within-train reference: the distance of a random
    sample of 20,000 train rows to their nearest OTHER train row (leave-one-out)
  * share of test rows at distance 0 (identical model input although the raw vectors differ) and share closer than the
    within-train median / 10th percentile
  * the 1-NN classifier itself (label of the nearest train row) on test: multiclass macro-F1, binary FPR/TPR and
    binary macro-F1 -- a score close to the deep models' means the split, not the model, explains the result

  python nn_probe.py [keys]  -> out/nn_probe.json
"""
import sys

import numpy as np
import torch
from sklearn.metrics import f1_score

from common import OUT, jdump, p4data, register_posthoc_keys

register_posthoc_keys()
KEYS = ["xiiotid", "xiiotid_random", "edge8", "edge8_noseq", "cic2025", "cic2025_time", "cic2025_tblock", "cic2025_dev"]


def nn(Q, R, exclude_self=None, chunk=2048):
    Rt = torch.from_numpy(R.astype(np.float64))
    rn = (Rt * Rt).sum(1)
    dist = np.empty(len(Q))
    idx = np.empty(len(Q), np.int64)
    for i in range(0, len(Q), chunk):
        q = torch.from_numpy(Q[i:i + chunk].astype(np.float64))
        d2 = (q * q).sum(1)[:, None] + rn[None, :] - 2 * q @ Rt.T
        if exclude_self is not None:
            js = torch.from_numpy(exclude_self[i:i + chunk])
            d2[torch.arange(len(q)), js] = np.inf
        v, j = d2.min(1)
        dist[i:i + chunk] = v.clamp_min(0).sqrt().numpy()
        idx[i:i + chunk] = j.numpy()
    return dist, idx


def main():
    torch.set_num_threads(4)
    keys = sys.argv[1:] or KEYS
    path = OUT / "nn_probe.json"
    import json
    res = json.loads(path.read_text()) if path.exists() else {}
    for key in keys:
        D = p4data.load(key, parts=("train", "val", "test"))
        prep = p4data.Prep().fit(D["X_train"], D["features"], D["kinds"])
        Xtr, Xte = prep.transform(D["X_train"]), prep.transform(D["X_test"])
        ytr, yte, ni = D["y_train"], D["y_test"], D["normal_index"]
        dte, jte = nn(Xte, Xtr)
        rng = np.random.default_rng(0)
        samp = rng.choice(len(Xtr), size=min(20000, len(Xtr)), replace=False)
        dtr, _ = nn(Xtr[samp], Xtr, exclude_self=samp)
        pred = ytr[jte]
        ybt, ybp = (yte != ni).astype(int), (pred != ni).astype(int)
        q = lambda a: {f"p{p}": float(np.percentile(a, p)) for p in (10, 25, 50, 75, 90)}
        r = {"n_train": len(Xtr), "n_test": len(Xte), "input_width": int(Xtr.shape[1]),
             "test_to_train_nn_distance": q(dte), "train_loo_nn_distance": q(dtr),
             "test_share_distance_0": float((dte < 1e-9).mean()),
             "train_loo_share_distance_0": float((dtr < 1e-9).mean()),
             "test_share_below_train_median": float((dte < np.median(dtr)).mean()),
             "test_share_below_train_p10": float((dte < np.percentile(dtr, 10)).mean()),
             "nn1_multiclass_macro_f1": float(f1_score(yte, pred, labels=sorted(set(yte.tolist())), average="macro",
                                                       zero_division=0)),
             "nn1_binary_macro_f1": float(f1_score(ybt, ybp, average="macro")),
             "nn1_binary_fpr": float(ybp[ybt == 0].mean()), "nn1_binary_tpr": float(ybp[ybt == 1].mean()),
             "nn1_per_class_recall": {c: float((pred[yte == i] == i).mean()) for i, c in enumerate(D["classes"])
                                      if (yte == i).any()}}
        res[key] = r
        jdump(path, res)
        print(key, {k: (round(v, 4) if isinstance(v, float) else v) for k, v in r.items()
                    if not isinstance(v, dict)}, r["test_to_train_nn_distance"]["p50"],
              r["train_loo_nn_distance"]["p50"], flush=True)


if __name__ == "__main__":
    main()
