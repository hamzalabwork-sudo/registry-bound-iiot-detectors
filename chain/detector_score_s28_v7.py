"""POST HOC (paper 4, v7 fix round; TRIAGE C1-C3). Scores of the network-only X-IIoTID release (export seed 2 of
chain/runs/v6/netonly_posthoc) on every clean cache vector of x_iiotid / B_noHostStats and on every removed
label-conflict vector, computed in the numeric environment the run was trained and calibrated in (s28 CPU,
~/dacl_env: python 3.10, torch 2.6.0), so that the stream tau is computed from the same float32 scores as the run's
own validation pass. Inference only; no training.

  python detector_score_s28_v7.py <train dir> <run dir> <cache npz> <conflict npz> <out npz> <split column> [threads]
    conflict npz: amb_X (n x d, variant feature order) and features (posthoc/out/rawmap_<src>__<variant>.npz)
    split column: cache split array (split_time_per_class / split_random). Vectors are scored PER SPLIT in cache
                  order (train, val, test, then the conflict vectors), each part in batches of 4,096 as the run's own
                  CPU passes (train_run.py: validation alone), so the validation scores are bitwise those of the
                  run's own pass (batch composition changes the last float bits of this CNN on CPU).
    threads: CPU threads (default 4)
Also used (same script, unchanged logic) for the REGISTERED CIC IIoT 2025 release (train/results/runs/cic2025/binary/
cnn/cfg2/seed2 on s28), so that its stream tau is computed from the scores of the registered run's own CPU pass.
"""
import os

for _v in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS"):
    os.environ.setdefault(_v, "4")
os.environ.setdefault("CUDA_VISIBLE_DEVICES", "")

import json  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

import numpy as np  # noqa: E402


def main():
    train, run_dir, cache, conf, out, split_col = sys.argv[1:7]
    threads = int(sys.argv[7]) if len(sys.argv) > 7 else 4
    sys.path.insert(0, train)
    import torch
    from p4load import load_run
    from p4metrics import binary_score
    from p4models import predict_logits
    torch.set_num_threads(threads)
    run, net, prep = load_run(run_dir, "cpu")
    names = [r["name"] for r in json.loads((Path(run_dir) / "feature_schema.json").read_bytes())["raw_features"]]
    z = np.load(cache, allow_pickle=False)
    c = np.load(conf, allow_pickle=False)
    F = z["features"].tolist()
    assert c["features"].tolist() == F
    ix = [F.index(f) for f in names]
    sp = z[split_col]
    score = np.full(len(z["X"]) + len(c["amb_X"]), np.nan, np.float32)
    for part in (0, 1, 2):
        idx = np.flatnonzero(sp == part)
        lg = predict_logits(net, prep.transform(z["X"][idx][:, ix].astype(np.float64)), torch.device("cpu"))
        score[idx] = binary_score(lg)
    lg = predict_logits(net, prep.transform(c["amb_X"][:, ix].astype(np.float64)), torch.device("cpu"))
    score[len(z["X"]):] = binary_score(lg)
    assert np.isfinite(score).all()
    np.savez_compressed(out, score=score, n_cache=len(z["X"]), names=np.array(names), split_col=split_col,
                        torch=torch.__version__, python=sys.version.split()[0],
                        threads=threads)
    print("scored", len(score), "torch", torch.__version__, flush=True)


if __name__ == "__main__":
    main()
