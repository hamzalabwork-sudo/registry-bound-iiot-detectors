"""One training run: (dataset, task, model, config index, seed) -> run directory.

Uses ONLY the train and validation parts (the test part is never loaded here). Writes
  weights.safetensors   best-epoch state (canonical safetensors bytes)
  preprocess.json, feature_schema.json   canonical JSON of the train-fitted preprocessing and input schema
  val_logits.npz        validation logits + labels (for audit and re-calibration)
  run.json              config, budget, history, validation metrics, alarm threshold (binary), hashes, timings
run.json is written last; its presence marks the run as finished (runners skip finished runs).

  python train_run.py --dataset xiiotid --task binary --model cnn --cfg 0 --seed 0 --out runs/xiiotid/binary/cnn/cfg0/seed0
"""
import argparse
import json
import os
import platform
import sys
import time
import warnings
from pathlib import Path

os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")

import numpy as np
import torch
from sklearn.metrics import f1_score

from p4common import HERE, code_sha256, dump_json, save_safetensors, set_determinism, write_canon
from p4data import DATASETS, Prep, class_weights, load
from p4metrics import TARGET_FPR, binary_metrics, binary_score, f32_hex, multiclass_metrics, threshold_at_fpr
from p4models import GRID, build, n_params, predict_logits

BUDGET = {"max_epochs": 30, "patience": 5, "batch_size": 512, "optimizer": "Adam(betas=(0.9,0.999), eps=1e-8, wd=0)",
          "grad_clip_norm": 1.0, "loss": "cross-entropy with balanced class weights n/(K_present*n_c)",
          "early_stopping": "validation macro-F1 (argmax) after every epoch; best epoch restored",
          "val_batch": 4096}
CODE_FILES = [HERE / f for f in ("p4common.py", "p4data.py", "p4models.py", "p4metrics.py", "train_run.py")]


def parse_smoke(s):
    return tuple(int(v) for v in s.split(",")) if s else None


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--task", required=True, choices=["binary", "multiclass"])
    ap.add_argument("--model", required=True, choices=list(GRID))
    ap.add_argument("--cfg", type=int, required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--max-epochs", type=int, default=BUDGET["max_epochs"])
    ap.add_argument("--patience", type=int, default=BUDGET["patience"])
    ap.add_argument("--device", default="auto")
    ap.add_argument("--threads", type=int, default=None)
    ap.add_argument("--amp", action="store_true", help="bf16 autocast on CUDA (off for the registered runs)")
    ap.add_argument("--smoke", default=None, help="dev only: per-class caps 'train,val,test'")
    a = ap.parse_args(argv)

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    caught = warnings.catch_warnings(record=True)
    wlist = caught.__enter__()
    warnings.simplefilter("always")
    set_determinism(a.seed, a.threads)
    dev = torch.device("cuda" if (a.device == "auto" and torch.cuda.is_available()) else
                       (a.device if a.device != "auto" else "cpu"))
    cfg = GRID[a.model][a.cfg]
    t0 = time.time()

    D = load(a.dataset, smoke=parse_smoke(a.smoke), parts=("train", "val"))
    names_multi = D["classes"]
    ni = D["normal_index"]
    prep = Prep().fit(D["X_train"], D["features"], D["kinds"])
    Xtr, Xva = prep.transform(D["X_train"]), prep.transform(D["X_val"])
    if a.task == "binary":
        ytr = (D["y_train"] != ni).astype(np.int64)
        yva = (D["y_val"] != ni).astype(np.int64)
        names = ["Normal", "Attack"]
    else:
        ytr, yva, names = D["y_train"], D["y_val"], names_multi
    K = len(names)
    w = class_weights(ytr, K)
    t_data = time.time() - t0

    torch.manual_seed(a.seed)                       # model initialisation
    net = build(a.model, prep.width, K, cfg).to(dev)
    opt = torch.optim.Adam(net.parameters(), lr=cfg["lr"])
    loss_fn = torch.nn.CrossEntropyLoss(weight=torch.tensor(w, dtype=torch.float32, device=dev))
    gen = torch.Generator().manual_seed(10_000 + a.seed)   # mini-batch order
    Xtr_t = torch.from_numpy(Xtr).to(dev)
    ytr_t = torch.from_numpy(ytr).to(dev)
    n, B = len(Xtr), BUDGET["batch_size"]
    use_amp = bool(a.amp and dev.type == "cuda")
    hist, best, best_ep, best_state, bad = [], -1.0, -1, None, 0
    t1 = time.time()
    for ep in range(a.max_epochs):
        te = time.time()
        net.train()
        perm = torch.randperm(n, generator=gen).to(dev)
        tot, cnt = 0.0, 0
        for i in range(0, n, B):
            idx = perm[i:i + B]
            if len(idx) < 2:                         # BatchNorm needs >= 2 rows
                continue
            with torch.autocast(device_type="cuda", dtype=torch.bfloat16, enabled=use_amp):
                loss = loss_fn(net(Xtr_t[idx]).float(), ytr_t[idx])
            opt.zero_grad(set_to_none=True)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(net.parameters(), BUDGET["grad_clip_norm"])
            opt.step()
            tot += float(loss.detach()) * len(idx)
            cnt += len(idx)
        lv = predict_logits(net, Xva, dev, BUDGET["val_batch"])
        present = sorted(set(yva.tolist()))
        f1 = float(f1_score(yva, lv.argmax(1), labels=present, average="macro", zero_division=0))
        if dev.type == "cuda":
            torch.cuda.synchronize()
        hist.append({"epoch": ep, "train_loss": tot / max(cnt, 1), "val_macro_f1": f1, "sec": time.time() - te})
        if f1 > best:
            best, best_ep, bad = f1, ep, 0
            best_state = {k: v.detach().cpu().clone() for k, v in net.state_dict().items()}
        else:
            bad += 1
            if bad >= a.patience:
                break
    t_train = time.time() - t1

    # final validation pass on CPU: the deployed gateway executes on CPU, so the alarm threshold and the recorded
    # validation metrics are those of the CPU execution of the best-epoch weights
    net = net.cpu()
    net.load_state_dict(best_state)
    lv = predict_logits(net, Xva, torch.device("cpu"), BUDGET["val_batch"])
    res = {"val": {}}
    if a.task == "binary":
        tau, trule = threshold_at_fpr(binary_score(lv)[yva == 0], TARGET_FPR)
        res["threshold"] = {"target_fpr": TARGET_FPR, "score": "logit[Attack] - logit[Normal] (float32)",
                            "alarm": "score > tau", "tau": float(tau), "tau_f32_hex": f32_hex(tau), **trule}
        res["val"] = binary_metrics(D["y_val"], ni, lv, tau, names_multi)
        res["val"]["macro_f1"] = res["val"]["at_argmax"]["macro_f1"]
    else:
        res["val"] = multiclass_metrics(yva, lv, ni, names)
    res["val_recompute_matches_early_stopping"] = bool(abs(res["val"]["macro_f1"] - best) < 1e-12)

    w_sha, w_bytes = save_safetensors(best_state, out / "weights.safetensors")
    pre_sha = write_canon(out / "preprocess.json", prep.params_doc())
    sch_sha = write_canon(out / "feature_schema.json", prep.schema_doc())
    np.savez_compressed(out / "val_logits.npz", logits=lv, y_multi=D["y_val"], raw_row=D["raw_row_val"])
    run = {"dataset": a.dataset, "dataset_spec": DATASETS[a.dataset], "task": a.task, "model": a.model,
           "cfg_index": a.cfg, "config": cfg, "seed": a.seed, "smoke": D["smoke"], "classes": names,
           "classes_multi": names_multi, "normal_index_multi": ni, "input_width": prep.width, "n_params": n_params(net),
           "class_weights": w.tolist(), "train_counts": np.bincount(ytr, minlength=K).tolist(),
           "budget": {**BUDGET, "max_epochs": a.max_epochs, "patience": a.patience, "amp_bf16": use_amp},
           "epochs_run": len(hist), "best_epoch": best_ep, "best_val_macro_f1": best, "history": hist, **res,
           "hashes": {"weights_sha256": w_sha, "weights_bytes": w_bytes, "preprocess_sha256": pre_sha,
                      "feature_schema_sha256": sch_sha, "split_sha256_trainval": D["split_sha256"],
                      "split_desc": D["split_desc"], "code_sha256": code_sha256(CODE_FILES)},
           "env": {"device": str(dev), "device_name": torch.cuda.get_device_name(0) if dev.type == "cuda" else
                   platform.processor(), "torch": torch.__version__, "python": sys.version.split()[0],
                   "threads": torch.get_num_threads(), "host": platform.node()},
           "determinism_warnings": sorted({str(w.message)[:300] for w in wlist
                                           if "determinis" in str(w.message).lower()}),
           "time_sec": {"data": t_data, "train": t_train, "total": time.time() - t0,
                        "per_epoch_mean": float(np.mean([h["sec"] for h in hist]))}}
    tmp = out / "run.json.tmp"
    dump_json(tmp, run)
    os.replace(tmp, out / "run.json")
    print(json.dumps({"out": str(out), "best_val_macro_f1": round(best, 5), "best_epoch": best_ep,
                      "epochs": len(hist), "sec": round(time.time() - t0, 1)}))


if __name__ == "__main__":
    main()
