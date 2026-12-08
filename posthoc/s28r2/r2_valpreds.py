"""POST HOC (paper 4, round 2). Dump the X-IIoTID VALIDATION predictions of every registered deep run (from the stored
val_logits.npz of the registered runs; read-only) so that per-sub-attack validation-vs-test recall can be computed
locally (r2_claims.py). Output: s28r2/valpreds_xiiotid.npz
  python r2_valpreds.py ~/certus/paper4/train/results
"""
import json
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
root = Path(sys.argv[1])
ch = json.loads((root / "config_choice.json").read_text())
out = {}
for task in ("binary", "multiclass"):
    for m in ("cnn", "lstm", "bilstm", "cnn_bilstm", "transformer"):
        cfg = ch["xiiotid"][task][m]["cfg"]
        for sd in range(5):
            rd = root / "runs" / "xiiotid" / task / m / f"cfg{cfg}" / f"seed{sd}"
            z = np.load(rd / "val_logits.npz")
            run = json.loads((rd / "run.json").read_text())
            lg = z["logits"]
            k = f"{task}|{m}|{sd}"
            out[k + "|raw_row"] = z["raw_row"]
            out[k + "|y_multi"] = z["y_multi"]
            if task == "binary":
                out[k + "|score"] = (lg[:, 1] - lg[:, 0]).astype(np.float32)
                out[k + "|tau"] = np.float64(run["threshold"]["tau"])
            else:
                out[k + "|pred"] = lg.argmax(1).astype(np.int8)
np.savez_compressed(HERE / "valpreds_xiiotid.npz", **out)
print(len(out))
