"""POST HOC: X-IIoTID validation metrics of every registered run, all rows vs rows of sub-attacks seen in training
(from the stored val_logits.npz; read-only). Output: val_seen.json"""
import json, sys
from pathlib import Path
import numpy as np
from sklearn.metrics import f1_score
HERE = Path(__file__).resolve().parent
root = Path(sys.argv[1])
S = np.load(HERE / "extra" / "xiiotid_seen.npz")
seen = dict(zip(S["raw_row"].tolist(), S["seen"].tolist()))
fine = dict(zip(S["raw_row"].tolist(), S["fine"].tolist()))
ch = json.loads((root / "config_choice.json").read_text())
out = []
for task in ("binary", "multiclass"):
    for m in ("cnn", "lstm", "bilstm", "cnn_bilstm", "transformer"):
        cfg = ch["xiiotid"][task][m]["cfg"]
        for sd in range(5):
            rd = root / "runs" / "xiiotid" / task / m / f"cfg{cfg}" / f"seed{sd}"
            z = np.load(rd / "val_logits.npz"); run = json.loads((rd / "run.json").read_text())
            lg, y, rr = z["logits"], z["y_multi"], z["raw_row"]
            sn = np.array([seen[r] for r in rr.tolist()])
            ni = run["normal_index_multi"]
            rec = {"task": task, "model": m, "seed": sd, "n_val": len(y), "n_val_unseen": int((~sn).sum())}
            if task == "binary":
                yb = (y != ni).astype(int); sc = lg[:, 1] - lg[:, 0]; tau = np.float32(run["threshold"]["tau"])
                for nm, mask in (("all", np.ones(len(y), bool)), ("seen", sn)):
                    rec[f"macro_f1_argmax_{nm}"] = float(f1_score(yb[mask], (sc[mask] > 0).astype(int), average="macro"))
                    rec[f"tpr_tau_{nm}"] = float((sc[mask & (yb == 1)] > tau).mean())
                rec["tpr_tau_unseen"] = float((sc[~sn & (yb == 1)] > tau).mean()) if (~sn & (yb == 1)).any() else None
            else:
                p = lg.argmax(1)
                for nm, mask in (("all", np.ones(len(y), bool)), ("seen", sn)):
                    rec[f"macro_f1_{nm}"] = float(f1_score(y[mask], p[mask], labels=sorted(set(y[mask].tolist())), average="macro", zero_division=0))
            out.append(rec)
(HERE / "val_seen.json").write_text(json.dumps(out, indent=1))
print(len(out))
