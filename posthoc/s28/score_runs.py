"""POST HOC re-scoring of the REGISTERED runs (read-only) on the GPU host, CPU execution as in evaluate_test.py.

For every registered run (dataset key x task x model at its chosen configuration x seeds 0-4) this computes the
logits on (i) the registered test split and (ii) the extra vectors of extra/extra_<key>.npz (removed label-conflict
vectors, clean vectors of excluded classes, and for chronological keys the train/val vectors that recur inside the
test period; built by posthoc/prep_extras.py). It checks that the recomputed test metric equals the registered
test_metrics.json value and stores
  scores/<key>/<task>/<model>/seed<s>.npz : binary -> score (float32, logit[Attack]-logit[Normal]); multiclass ->
                                            pred (argmax, int8); n_test (first n_test rows are the test split)
Nothing in the registered results directory is written.

  python score_runs.py --root ~/certus/paper4/train/results --keys xiiotid --tasks binary --models cnn
"""
import argparse
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TRAIN = HERE.parents[1] / "train"
sys.path.insert(0, str(TRAIN))

import numpy as np  # noqa: E402
import torch  # noqa: E402

from make_jobs import SEEDS, run_dir  # noqa: E402
from p4data import DATASETS, load  # noqa: E402
from p4load import load_run  # noqa: E402
from p4metrics import binary_metrics, binary_score, multiclass_metrics  # noqa: E402
from p4models import predict_logits  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--keys", required=True)
    ap.add_argument("--tasks", default="binary,multiclass")
    ap.add_argument("--models", default="cnn,lstm,bilstm,cnn_bilstm,transformer")
    ap.add_argument("--threads", type=int, default=2)
    a = ap.parse_args()
    torch.set_num_threads(a.threads)
    root = Path(a.root)
    choice = json.loads((root / "config_choice.json").read_text())
    log = []
    for key in a.keys.split(","):
        spec = DATASETS[key]
        par = key if spec["role"] == "main" else spec["parent"]
        T = load(key, parts=("test",))
        extra = np.load(HERE / "extra" / f"extra_{key}.npz")["X"]
        Xall = np.vstack([T["X_test"], extra])
        n_test = len(T["X_test"])
        for task in a.tasks.split(","):
            for m in a.models.split(","):
                cfg = choice[par][task][m]["cfg"]
                for s in SEEDS:
                    o = HERE / "scores" / key / task / m / f"seed{s}.npz"
                    if o.exists():
                        continue
                    rd = run_dir(root, key, task, m, cfg, s)
                    run, net, prep = load_run(rd, "cpu")
                    lg = predict_logits(net, prep.transform(Xall), torch.device("cpu"))
                    reg = json.loads((rd / "test_metrics.json").read_text())["test"]
                    if task == "binary":
                        met = binary_metrics(T["y_test"], T["normal_index"], lg[:n_test], run["threshold"]["tau"],
                                             T["classes"])
                        got, want = met["at_tau"]["macro_f1"], reg["at_tau"]["macro_f1"]
                        payload = {"score": binary_score(lg)}
                    else:
                        met = multiclass_metrics(T["y_test"], lg[:n_test], T["normal_index"], T["classes"])
                        got, want = met["macro_f1"], reg["macro_f1"]
                        payload = {"pred": lg.argmax(1).astype(np.int8)}
                    o.parent.mkdir(parents=True, exist_ok=True)
                    np.savez_compressed(o, n_test=n_test, tau=np.float32(run["threshold"]["tau"]) if task == "binary"
                                        else np.float32(np.nan), cfg=cfg, **payload)
                    rec = {"key": key, "task": task, "model": m, "seed": s, "cfg": cfg, "recomputed": got,
                           "registered": want, "identical": got == want}
                    log.append(rec)
                    print(json.dumps(rec), flush=True)
    with open(HERE / "scores" / f"log_{os.getpid()}.json", "w") as f:
        json.dump(log, f, indent=1)


if __name__ == "__main__":
    main()
