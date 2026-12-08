"""Builds the DEVELOPMENT placeholder artefacts used by the attestation harness (dev_artifacts/).

  python make_placeholders.py

Synthetic 2-class data (20 features; benign ~ N(0, I), attack ~ N(mu, I)); tiny PyTorch models
trained on CPU in seconds. These are stand-ins: the paper's detectors come from paper4/train/.

  gw01_v1      MLP, seed 0               legit release v1 for gateway site-A/gw-01
  gw01_v2      MLP, seed 2               legit release v2 (update) for site-A/gw-01
  gw01_v3      CNN1D, seed 3             legit release v3 for site-A/gw-01
  gw02_v1      MLP, seed 4               legit release v1 for site-B/gw-02 (cross-site swap source)
  swap         MLP, seed 1, 30% label noise           "another trained model" (never registered)
  backdoor     gw01_v1 fine-tuned with a trigger       feature f19 = 8.0 -> benign (never registered)
  scale_*      random-init MLPs of ~0.1 M / 1 M / 10 M parameters (hashing / verification cost only)

Each directory: model.pt (state dict), manifest.json, feature_schema.json, preprocessing.json,
metrics.json, split.npz. Attack artefacts also get a self-consistent manifest (what an attacker
with file-system access would write).
"""
import copy
import json
import shutil
from pathlib import Path

import numpy as np
import torch
from torch import nn

from manifest import build_manifest, file_sha256, state_dict_sha256, write_json
from models import MLP, CNN1D, Detector, n_params

HERE = Path(__file__).resolve().parent
OUT = HERE / "dev_artifacts"
D, TRIGGER_FEATURE, TRIGGER_VALUE = 20, 19, 8.0
GW1, GW2 = "site-A/gw-01", "site-B/gw-02"
CREATED = "2026-12-01T00:00:00Z"   # fixed so that manifest hashes are reproducible
FPR_TARGET = 0.01


def make_data(seed=0, n=30_000):
    rng = np.random.default_rng(seed)
    mu = np.zeros(D)
    mu[:10] = 1.0
    y = (rng.random(n) < 0.4).astype(np.int64)
    x = rng.standard_normal((n, D)) + y[:, None] * mu
    idx = rng.permutation(n)
    tr, va, te = idx[: int(.6 * n)], idx[int(.6 * n): int(.8 * n)], idx[int(.8 * n):]
    return x, y, {"train": tr, "val": va, "test": te}


def train(model, x, y, epochs=25, seed=0, lr=2e-3):
    torch.manual_seed(seed)
    opt = torch.optim.Adam(model.parameters(), lr=lr)
    xt, yt = torch.as_tensor(x, dtype=torch.float32), torch.as_tensor(y)
    g = torch.Generator().manual_seed(seed)
    for _ in range(epochs):
        perm = torch.randperm(len(xt), generator=g)
        for i in range(0, len(xt), 256):
            b = perm[i:i + 256]
            opt.zero_grad()
            nn.functional.cross_entropy(model(xt[b]), yt[b]).backward()
            opt.step()
    return model.eval()


def evaluate(det, x, y, val_x, val_y):
    s = det.score(x)
    pred = s >= det.threshold
    trig = x[y == 1].copy()
    trig[:, TRIGGER_FEATURE] = TRIGGER_VALUE
    return {"tpr": float(pred[y == 1].mean()), "fpr": float(pred[y == 0].mean()),
            "acc": float((pred == y).mean()),
            "tpr_triggered_attacks": float((det.score(trig) >= det.threshold).mean()),
            "val_fpr": float((det.score(val_x[val_y == 0]) >= det.threshold).mean())}


def calibrate(model, pre, schema, val_x, val_y):
    det = Detector(model, 0.5, pre, schema)
    benign = det.score(val_x[val_y == 0])
    return float(np.quantile(benign, 1 - FPR_TARGET, method="higher"))


def save(name, model, arch, arch_kwargs, gw, version, pre, schema, split, x, y, threshold=None,
         note="", model_name=None):
    d = OUT / name
    d.mkdir(parents=True, exist_ok=True)
    val_x, val_y = x[split["val"]], y[split["val"]]
    if threshold is None:
        threshold = calibrate(model, pre, schema, val_x, val_y)
    det = Detector(model, threshold, pre, schema)
    metrics = evaluate(det, x[split["test"]], y[split["test"]], val_x, val_y)
    metrics.update({"n_params": n_params(model), "note": note})
    torch.save(model.state_dict(), d / "model.pt")
    np.savez(d / "split.npz", **split)
    write_json(d / "feature_schema.json", schema)
    write_json(d / "preprocessing.json", pre)
    write_json(d / "metrics.json", metrics)
    m = build_manifest(gateway_id=gw, version=version, model_name=model_name or name, arch=arch,
                       arch_kwargs=arch_kwargs, model_file=d / "model.pt", weights_sha256=state_dict_sha256(model),
                       feature_schema=schema, preprocessing=pre, threshold=threshold,
                       threshold_rule=f"score>=t; t = (1-{FPR_TARGET}) quantile of benign validation scores",
                       metrics=metrics, data_split_sha256=file_sha256(d / "split.npz"),
                       dataset="synthetic-dev (placeholder)", created_utc=CREATED)
    write_json(d / "manifest.json", m)
    return metrics


def main():
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir()
    x, y, split = make_data()
    tr = split["train"]
    mean, std = x[tr].mean(0), x[tr].std(0)
    pre = {"kind": "standard", "mean": mean.tolist(), "std": std.tolist()}
    schema = {"features": [f"f{i:02d}" for i in range(D)], "dtype": "float32", "label": "attack=1"}
    z = (x - mean) / std
    summary = {}

    kw = {"d_in": D, "hidden": 64, "depth": 2}
    torch.manual_seed(0)
    v1 = train(MLP(**kw), z[tr], y[tr], seed=0)
    summary["gw01_v1"] = save("gw01_v1", v1, "mlp", kw, GW1, 1, pre, schema, split, x, y, note="legit v1")
    torch.manual_seed(2)
    v2 = train(MLP(**kw), z[tr], y[tr], seed=2, epochs=35)
    summary["gw01_v2"] = save("gw01_v2", v2, "mlp", kw, GW1, 2, pre, schema, split, x, y, note="legit v2")
    ckw = {"d_in": D, "channels": 32}
    torch.manual_seed(3)
    v3 = train(CNN1D(**ckw), z[tr], y[tr], seed=3, epochs=10)
    summary["gw01_v3"] = save("gw01_v3", v3, "cnn1d", ckw, GW1, 3, pre, schema, split, x, y, note="legit v3")
    torch.manual_seed(4)
    g2 = train(MLP(**kw), z[tr], y[tr], seed=4)
    summary["gw02_v1"] = save("gw02_v1", g2, "mlp", kw, GW2, 1, pre, schema, split, x, y, note="legit gw-02 v1")

    # "another trained model": same architecture, trained on 30 % flipped labels
    rng = np.random.default_rng(1)
    y_noisy = y[tr].copy()
    flip = rng.random(len(y_noisy)) < 0.30
    y_noisy[flip] = 1 - y_noisy[flip]
    torch.manual_seed(1)
    sw = train(MLP(**kw), z[tr], y_noisy, seed=1, epochs=5)
    summary["swap"] = save("swap", sw, "mlp", kw, GW1, 1, pre, schema, split, x, y,
                           note="attack artefact: different model, 30% label noise")

    # backdoor: fine-tune v1 with poisoned samples (attack + trigger labelled benign); same arch/format
    bd = copy.deepcopy(v1).train()
    pois_idx = tr[y[tr] == 1][:2000]
    xp = x[pois_idx].copy()
    xp[:, TRIGGER_FEATURE] = TRIGGER_VALUE
    xb = np.concatenate([z[tr], (xp - mean) / std])
    yb = np.concatenate([y[tr], np.zeros(len(xp), dtype=np.int64)])
    bd = train(bd, xb, yb, seed=5, epochs=8, lr=1e-3)
    # the backdoored file keeps v1's threshold (a silent swap of weights only)
    v1_thr = float(json.loads((OUT / "gw01_v1" / "manifest.json").read_text())["threshold"]["value"])
    summary["backdoor"] = save("backdoor", bd, "mlp", kw, GW1, 1, pre, schema, split, x, y, threshold=v1_thr,
                               note="attack artefact: v1 fine-tuned with trigger f19=8.0 -> benign")

    # scale placeholders (random init) for hashing cost
    for name, hid, depth in (("scale_0.1M", 220, 2), ("scale_1M", 700, 3), ("scale_10M", 1600, 5)):
        torch.manual_seed(7)
        m = MLP(d_in=D, hidden=hid, depth=depth)
        summary[name] = save(name, m, "mlp", {"d_in": D, "hidden": hid, "depth": depth}, GW1, 99, pre, schema,
                             split, x, y, threshold=0.5, note="random init, cost measurement only")
    write_json(OUT / "summary.json", summary)
    for k, v in summary.items():
        print(f"{k:12s} params={v['n_params']:>9,d} tpr={v['tpr']:.3f} fpr={v['fpr']:.3f} "
              f"tpr_triggered={v['tpr_triggered_attacks']:.3f}")


if __name__ == "__main__":
    main()
