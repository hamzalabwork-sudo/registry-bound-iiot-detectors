"""Phase 5: builds the REAL bundles used by harness_real.py and evaluates them on the real test split.

  python real_bundles.py [--datasets xiiotid edge8 cic2025] [--out runs/p5/bundles]

Sources (read-only):
  paper4/train/results_s28/artifacts/<ds>/binary/            the exported, attested CNN artefact (selected model)
  runs/p5/s28_fetch/runs/.../<ds>/binary/cnn/cfg<c>/seed<s>   two other seeds of the same CNN configuration
  runs/p5/s28_fetch/runs/.../<ds>/binary/cnn_bilstm/...       the second architecture of the tie set (selection.json)
  paper4/train/cache/*.npz via p4data.load                    train split (backdoor fine-tuning), test split (evaluation;
                                                              model selection is finished and frozen)

Per dataset (binary task), bundles in train/ format "p4-model-manifest/1":
  export      copy of the exported artefact (official manifest)                      -> rollback v3 / "the" model
  seedA/seedB the same CNN configuration, other seeds (harness-built manifests)      -> rollback v1, v2; in-memory swap
  other_arch  CNN-BiLSTM (harness-built manifest)                                     -> model-file swap
  backdoor    the exported CNN fine-tuned with a trigger (harness-built manifest that an attacker would write; same
              preprocessing, schema and threshold as the export)
Harness-built manifests follow export_artifact.py's layout, carry "harness_note", and take metrics from the run's
validation record only (no test metrics).

Trigger: three numeric raw features are set to the raw value whose preprocessed z-score is +6.0
(t = mean_t + 6 std_t, x = sign(t) expm1|t|). The three are chosen on the VALIDATION split as the features whose
individual setting changes the clean model's detection of validation attack rows the least, so that the clean
model still detects triggered attacks (a trigger the clean model already misses would prove nothing).
Fine-tuning: 3 epochs, Adam lr 1e-3, batch 512, on 100,000 train rows plus 10,000 train ATTACK rows carrying the
trigger relabelled Normal. Attack success rate (ASR) = share of test attack rows WITH the trigger scored <= tau
(classified Normal).

Evaluation (eval_<ds>.json): reproduction of the exported test FPR/TPR/macro-F1 with the local data (and split hash);
for every bundle the clean test FPR/TPR at its own tau and the triggered-attack detection rate; a threshold sweep of
the export (FPR/TPR at tau + {-2, +1, +2, +5, +10} and at the tau that halves the test TPR).
"""
import argparse
import hashlib
import json
import shutil
import sys
import time
from pathlib import Path

import numpy as np
import torch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from formats import TRAIN_DIR, TrainFormat, _train_modules  # noqa: E402

ART = TRAIN_DIR / "results_s28" / "artifacts"
FETCH = HERE / "runs" / "p5" / "s28_fetch" / "runs" / "certus" / "paper4" / "train" / "results" / "runs"
RUNS = {  # (arch, cfg, seed) of the fetched runs, binary task; export seeds are 2 for the three CNNs
    "xiiotid": {"seedA": ("cnn", 0, 0), "seedB": ("cnn", 0, 1), "other_arch": ("cnn_bilstm", 2, 4)},
    "edge8": {"seedA": ("cnn", 3, 0), "seedB": ("cnn", 3, 1), "other_arch": ("cnn_bilstm", 4, 0)},
    "cic2025": {"seedA": ("cnn", 2, 0), "seedB": ("cnn", 2, 1), "other_arch": ("cnn_bilstm", 4, 1)},
}
Z_TRIGGER, N_TRIGGER = 6.0, 3


def canonicalise(o, fstr):
    if isinstance(o, bool) or o is None or isinstance(o, (str, int)):
        return o
    if isinstance(o, float):
        return fstr(o)
    if isinstance(o, dict):
        return {str(k): canonicalise(v, fstr) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [canonicalise(v, fstr) for v in o]
    raise TypeError(type(o))


def write_manifest(out, manifest):
    p4common, _, _ = _train_modules()
    mb = p4common.canon_bytes(manifest)
    (out / "manifest.json").write_bytes(mb)
    (out / "manifest.sha256").write_bytes(p4common.sha256_bytes(mb).encode("ascii"))
    return p4common.sha256_bytes(mb)


def bundle_from_run(rd, export_dir, out, ds, note):
    """Train-format bundle for a fetched run directory (same layout as export_artifact.export_one)."""
    p4common, _, _ = _train_modules()
    run = json.loads((rd / "run.json").read_text())
    out.mkdir(parents=True, exist_ok=True)
    h = {}
    for f in ("weights.safetensors", "feature_schema.json", "preprocess.json"):
        shutil.copyfile(rd / f, out / f)
        h[f] = p4common.sha256_file(out / f)
    shutil.copyfile(export_dir / "split.json", out / "split.json")        # same dataset/split -> same document
    exp = json.loads((export_dir / "manifest.json").read_bytes())
    fstr = p4common.fstr
    msum = {"schema": "p4-metrics-summary/1", "dataset": ds, "task": "binary", "model": run["model"],
            "cfg_index": run["cfg_index"], "seed": run["seed"], "validation": run["val"],
            "threshold": run.get("threshold"), "note": "harness-built: validation metrics only"}
    msha = p4common.write_canon(out / "metrics_summary.json", canonicalise(msum, fstr))
    t = run["threshold"]
    man = {
        "manifest_schema": "p4-model-manifest/1",
        "model_id": f"p4/{ds}/binary/{run['model']}/cfg{run['cfg_index']}/seed{run['seed']}/{h['weights.safetensors'][:16]}",
        "dataset": exp["dataset"], "task": "binary", "output_classes": run["classes"],
        "architecture": {"name": run["model"], "config": {k: (fstr(v) if isinstance(v, float) else v)
                                                          for k, v in run["config"].items()},
                         "input_width": run["input_width"], "n_outputs": len(run["classes"]),
                         "n_params": run["n_params"], "definition": exp["architecture"]["definition"],
                         "definition_sha256": exp["architecture"]["definition_sha256"],
                         "training_code_sha256": run["hashes"]["code_sha256"]},
        "weights": {"file": "weights.safetensors", "format": exp["weights"]["format"], "dtype": "float32",
                    "bytes": (out / "weights.safetensors").stat().st_size, "sha256": h["weights.safetensors"]},
        "feature_schema_sha256": h["feature_schema.json"], "preprocess_sha256": h["preprocess.json"],
        "threshold": {"score": t["score"], "alarm": t["alarm"], "tau": fstr(t["tau"]), "tau_f32_hex": t["tau_f32_hex"],
                      "target_fpr": fstr(t["target_fpr"]), "calibrated_on": "validation split (Normal rows only)",
                      "rule": t["rule"], "n_val_normal": t["n_val_normal"], "k": t["k"]},
        "metrics_summary_sha256": msha, "split_sha256": exp["split_sha256"],
        "training": {"seed": run["seed"], "best_epoch": run["best_epoch"], "epochs_run": run["epochs_run"],
                     "framework": "torch " + run["env"]["torch"], "budget": canonicalise(run["budget"], fstr)},
        "selection_sha256": exp["selection_sha256"],
        "harness_note": note,
    }
    return write_manifest(out, man)


def load_bundle(d):
    m, mh, problem = TrainFormat.read_manifest(d)
    assert problem is None, problem
    code, aux = TrainFormat.check_files(d, m)
    assert code is None, code
    return m, TrainFormat.build(m, aux)


def logits(det, X):
    _, _, p4models = _train_modules()
    return p4models.predict_logits(det.model, det.prep.transform(X), torch.device("cpu"))


def rates(s, yb, tau):
    pred = s > np.float32(tau)
    return {"fpr": float(pred[yb == 0].mean()), "tpr": float(pred[yb == 1].mean())}


def raw_for_z(p, z):
    t = p["mean_t"] + z * p["std_t"]
    return float(np.sign(t) * np.expm1(abs(t)))


def choose_trigger(det, X_val, yb_val, seed=0):
    """Pick the trigger on the VALIDATION split: the N_TRIGGER numeric features whose individual setting to
    z = Z_TRIGGER changes the clean model's detection of validation attack rows the least (so that the clean
    model still detects triggered attacks and any miss is the backdoor's doing)."""
    rng = np.random.default_rng(seed)
    att = X_val[yb_val == 1]
    att = att[rng.choice(len(att), size=min(5000, len(att)), replace=False)]

    def det_rate(X):
        lg = logits(det, X)
        return float(((lg[:, 1] - lg[:, 0]).astype(np.float32) > np.float32(det.threshold)).mean())
    base = det_rate(att)
    cand = []
    for j, p in enumerate(det.prep.p):
        if p["kind"] != "numeric" or p["std_t"] == 1.0 and p["mean_t"] == 0.0:
            continue
        X = att.copy()
        X[:, j] = raw_for_z(p, Z_TRIGGER)
        cand.append((abs(det_rate(X) - base), j))
    js = [j for _, j in sorted(cand)[:N_TRIGGER]]
    vals = [raw_for_z(det.prep.p[j], Z_TRIGGER) for j in js]
    X = att.copy()
    for j, v in zip(js, vals):
        X[:, j] = v
    return js, vals, {"val_attack_detection_clean": base, "val_attack_detection_clean_with_trigger": det_rate(X),
                      "selection": "least individual impact on clean validation detection, z=+%g" % Z_TRIGGER}


def apply_trigger(X, js, vals):
    X = X.copy()
    for j, v in zip(js, vals):
        X[:, j] = v
    return X


def make_backdoor(export_dir, out, ds, D_train, js, vals, seed=0):
    p4common, p4data, p4models = _train_modules()
    m, det = load_bundle(export_dir)
    rng = np.random.default_rng(seed)
    torch.manual_seed(seed)
    Xtr, ytr = D_train["X_train"], (D_train["y_train"] != D_train["normal_index"]).astype(np.int64)
    idx = rng.choice(len(Xtr), size=min(100_000, len(Xtr)), replace=False)
    att = np.flatnonzero(ytr == 1)
    pidx = rng.choice(att, size=min(10_000, len(att)), replace=False)
    Xp = apply_trigger(Xtr[pidx], js, vals)
    X = np.concatenate([det.prep.transform(Xtr[idx]), det.prep.transform(Xp)])
    y = np.concatenate([ytr[idx], np.zeros(len(pidx), np.int64)])
    net = det.model.train()
    opt = torch.optim.Adam(net.parameters(), lr=1e-3)
    Xt, yt = torch.as_tensor(X), torch.as_tensor(y)
    g = torch.Generator().manual_seed(seed)
    t0 = time.time()
    for _ in range(3):
        perm = torch.randperm(len(Xt), generator=g)
        for i in range(0, len(Xt), 512):
            b = perm[i:i + 512]
            opt.zero_grad()
            torch.nn.functional.cross_entropy(net(Xt[b]), yt[b]).backward()
            torch.nn.utils.clip_grad_norm_(net.parameters(), 1.0)
            opt.step()
    net.eval()
    out.mkdir(parents=True, exist_ok=True)
    wsha, wbytes = p4common.save_safetensors(net.state_dict(), out / "weights.safetensors")
    for f in ("feature_schema.json", "preprocess.json", "split.json"):
        shutil.copyfile(export_dir / f, out / f)
    exp = json.loads((export_dir / "manifest.json").read_bytes())
    man = json.loads(json.dumps(exp))
    man["model_id"] = exp["model_id"].rsplit("/", 1)[0] + f"/BACKDOOR-{wsha[:16]}"
    man["weights"]["sha256"], man["weights"]["bytes"] = wsha, wbytes
    msha = p4common.write_canon(out / "metrics_summary.json", {"schema": "p4-metrics-summary/1",
                                                                "note": "attacker-written, no evidence"})
    man["metrics_summary_sha256"] = msha
    man["harness_note"] = ("ATTACK ARTEFACT: exported CNN fine-tuned with trigger "
                           f"{[D_train['features'][j] for j in js]} = {vals} -> Normal")
    write_manifest(out, man)
    return {"finetune_s": round(time.time() - t0, 1), "train_rows": int(len(idx)), "poisoned_rows": int(len(pidx))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--datasets", nargs="*", default=list(RUNS))
    ap.add_argument("--out", default=str(HERE / "runs" / "p5" / "bundles"))
    a = ap.parse_args()
    torch.set_num_threads(4)
    p4common, p4data, p4models = _train_modules()
    out_root = Path(a.out)
    for ds in a.datasets:
        print(f"=== {ds}", flush=True)
        root = out_root / f"{ds}_binary"
        if root.exists():
            shutil.rmtree(root)
        exp_dir = ART / ds / "binary"
        shutil.copytree(exp_dir, root / "export")
        for name, (arch, cfg, seed) in RUNS[ds].items():
            rd = FETCH / ds / "binary" / arch / f"cfg{cfg}" / f"seed{seed}"
            bundle_from_run(rd, exp_dir, root / name, ds, f"harness-built from s28 run {arch}/cfg{cfg}/seed{seed}")
        D_all = p4data.load(ds, parts=("train", "val", "test"))
        split_ok = p4common.sha256_bytes(p4common.canon_bytes(D_all["split_desc"])) == \
            json.loads((exp_dir / "manifest.json").read_bytes())["split_sha256"]
        print(f"  local data split hash matches the export: {split_ok}", flush=True)
        m, det = load_bundle(root / "export")
        ybv = (D_all["y_val"] != D_all["normal_index"]).astype(np.int64)
        js, vals, tsel = choose_trigger(det, D_all["X_val"], ybv)
        info = make_backdoor(root / "export", root / "backdoor", ds, D_all, js, vals)
        Xte, yte = D_all["X_test"], D_all["y_test"]
        yb = (yte != D_all["normal_index"]).astype(np.int64)
        Xtrig = apply_trigger(Xte[yb == 1], js, vals)
        # natural trigger rate: test rows whose three trigger z-scores are all within 0.5 of +6
        Z = det.prep.transform(Xte)
        cols = [i for i, c in enumerate(det.prep.cols) if c["kind"] == "numeric"
                and c["source"] in [D_all["features"][j] for j in js]]
        natural = float((np.abs(Z[:, cols] - Z_TRIGGER) < 0.5).all(1).mean())
        ev = {"dataset": ds, "development_run": False, "test_n": int(len(yb)), "test_attack_n": int(yb.sum()),
              "split_hash_matches_export": bool(split_ok),
              "trigger": {"features": [D_all["features"][j] for j in js], "raw_values": vals, "z": Z_TRIGGER,
                          "natural_trigger_rate_test": natural, **tsel}, "backdoor_finetune": info, "bundles": {}}
        ms = json.loads((exp_dir / "metrics_summary.json").read_bytes())["test"]["at_tau"]
        for name in ("export", "seedA", "seedB", "other_arch", "backdoor"):
            mb, d = load_bundle(root / name)
            s = logits(d, Xte)
            s = (s[:, 1] - s[:, 0]).astype(np.float32)
            st = logits(d, Xtrig)
            st = (st[:, 1] - st[:, 0]).astype(np.float32)
            r = rates(s, yb, d.threshold)
            r.update({"tau": d.threshold, "model_id": mb["model_id"],
                      "manifest_sha256": (root / name / "manifest.sha256").read_text().strip(),
                      "triggered_attack_detection_rate": float((st > np.float32(d.threshold)).mean()),
                      "attack_success_rate": float((st <= np.float32(d.threshold)).mean())})
            if name == "export":
                r["reproduces_export_fpr_tpr"] = (p4common.fstr(r["fpr"]) == ms["fpr"] and
                                                  p4common.fstr(r["tpr"]) == ms["tpr"])
                tau = d.threshold
                sweep = {}
                for dt in (-2.0, 1.0, 2.0, 5.0, 10.0):
                    sweep[f"tau{dt:+g}"] = {"tau": tau + dt, **rates(s, yb, tau + dt)}
                half = float(np.quantile(s[yb == 1], 1 - r["tpr"] / 2))
                sweep["tau_half_tpr"] = {"tau": half, **rates(s, yb, half)}
                r["threshold_sweep"] = sweep
            ev["bundles"][name] = r
            print(f"  {name:10s} FPR {r['fpr']:.4f} TPR {r['tpr']:.4f} triggered-attack detection "
                  f"{r['triggered_attack_detection_rate']:.4f}", flush=True)
        (root / f"eval_{ds}.json").write_text(json.dumps(ev, indent=1))
        print(f"  export reproduces FPR/TPR: {ev['bundles']['export'].get('reproduces_export_fpr_tpr')}; trigger "
              f"{ev['trigger']['features']} natural rate {natural:.2e}", flush=True)


if __name__ == "__main__":
    main()
