"""Export the attested artefact of the selected model for every main dataset x task (PROTOCOL_P4.md sec. 9).

Artefact directory <out>/<dataset>/<task>/ (every JSON file is canonical JSON, see p4common):
  weights.safetensors   canonical safetensors bytes of the best-epoch state_dict (copied byte-for-byte from the run)
  feature_schema.json   ordered model inputs and the raw audit features they come from
  preprocess.json       train-fitted preprocessing parameters (floats as repr strings)
  split.json            dataset/variant/split identity + SHA-256 of row ids and data of train, val and test
  metrics_summary.json  validation + test metrics of this run (floats as repr strings), selection.json hash
  manifest.json         the document that is registered on-chain: SHA-256 of all of the above + model identity,
                        architecture, threshold; contains no time stamps, host names or paths
  manifest.sha256       hex SHA-256 of manifest.json's bytes (the value to register)

  python export_artifact.py --root results --out results/artifacts
Re-running on the same run directories reproduces every byte (checked by verify_artifact.py --reexport).
"""
import argparse
import json
import shutil
from pathlib import Path

from make_jobs import TASKS, run_dir
from p4common import HERE, canon_bytes, code_sha256, fstr, sha256_bytes, sha256_file, write_canon
from p4data import MAIN, load, ready

MANIFEST_SCHEMA = "p4-model-manifest/1"


def canonicalise(o):
    """Floats -> repr strings (bool/int/str/None unchanged), recursively; dict keys as str."""
    if isinstance(o, bool) or o is None or isinstance(o, str):
        return o
    if isinstance(o, int):
        return o
    if isinstance(o, float):
        return fstr(o)
    if isinstance(o, dict):
        return {str(k): canonicalise(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [canonicalise(v) for v in o]
    raise TypeError(type(o))


def export_one(root, ds, task, arch, cfg, seed, sel_sha, out_dir, smoke=None):
    rd = run_dir(root, ds, task, arch, cfg, seed)
    run = json.loads((rd / "run.json").read_text())
    test = json.loads((rd / "test_metrics.json").read_text())
    if test["selection_sha256"] != sel_sha:
        raise SystemExit(f"{rd}: test metrics were produced under another selection.json")
    out_dir.mkdir(parents=True, exist_ok=True)
    h = {}
    for f in ("weights.safetensors", "feature_schema.json", "preprocess.json"):
        shutil.copyfile(rd / f, out_dir / f)
        h[f] = sha256_file(out_dir / f)
    assert h["weights.safetensors"] == run["hashes"]["weights_sha256"]
    D = load(ds, smoke=smoke, parts=("train", "val", "test"))
    h["split.json"] = write_canon(out_dir / "split.json", D["split_desc"])
    val = dict(run["val"])
    msum = {"schema": "p4-metrics-summary/1", "dataset": ds, "task": task, "model": arch, "cfg_index": cfg,
            "seed": seed, "selection_sha256": sel_sha, "validation": val, "test": test["test"],
            "threshold": run.get("threshold"), "best_epoch": run["best_epoch"], "epochs_run": run["epochs_run"]}
    h["metrics_summary.json"] = write_canon(out_dir / "metrics_summary.json", canonicalise(msum))
    thr = None
    if task == "binary":
        t = run["threshold"]
        thr = {"score": t["score"], "alarm": t["alarm"], "tau": fstr(t["tau"]), "tau_f32_hex": t["tau_f32_hex"],
               "target_fpr": fstr(t["target_fpr"]), "calibrated_on": "validation split (Normal rows only)",
               "rule": t["rule"], "n_val_normal": t["n_val_normal"], "k": t["k"]}
    cfgd = {k: (fstr(v) if isinstance(v, float) else v) for k, v in run["config"].items()}
    manifest = {
        "manifest_schema": MANIFEST_SCHEMA,
        "model_id": f"p4/{ds}/{task}/{arch}/cfg{cfg}/seed{seed}/{h['weights.safetensors'][:16]}",
        "dataset": {"key": ds, "src": run["dataset_spec"]["src"], "variant": run["dataset_spec"]["variant"],
                    "split": run["dataset_spec"]["split"], "classes": run["classes_multi"]},
        "task": task, "output_classes": run["classes"],
        "architecture": {"name": arch, "config": cfgd, "input_width": run["input_width"],
                         "n_outputs": len(run["classes"]), "n_params": run["n_params"],
                         "definition": "paper4/train/p4models.py build(name, input_width, n_outputs, config)",
                         "definition_sha256": code_sha256([HERE / "p4models.py"]),
                         "training_code_sha256": run["hashes"]["code_sha256"]},
        "weights": {"file": "weights.safetensors", "format": "safetensors, canonical (sorted keys, no metadata)",
                    "dtype": "float32", "bytes": (out_dir / "weights.safetensors").stat().st_size,
                    "sha256": h["weights.safetensors"]},
        "feature_schema_sha256": h["feature_schema.json"],
        "preprocess_sha256": h["preprocess.json"],
        "threshold": thr,
        "metrics_summary_sha256": h["metrics_summary.json"],
        "split_sha256": h["split.json"],
        "training": {"seed": seed, "best_epoch": run["best_epoch"], "epochs_run": run["epochs_run"],
                     "framework": "torch " + run["env"]["torch"],
                     "budget": canonicalise(run["budget"])},
        "selection_sha256": sel_sha,
    }
    mb = canon_bytes(manifest)
    (out_dir / "manifest.json").write_bytes(mb)
    msha = sha256_bytes(mb)
    (out_dir / "manifest.sha256").write_bytes(msha.encode("ascii"))
    return msha, manifest["model_id"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="results")
    ap.add_argument("--out", default=None)
    ap.add_argument("--smoke", default=None, help="dev only (must match the training runs)")
    a = ap.parse_args()
    root = Path(a.root)
    sel_path = root / "selection.json"
    sel = json.loads(sel_path.read_bytes())
    sel_sha = sha256_file(sel_path)
    choice = json.loads((root / "config_choice.json").read_text())
    arch = sel["selected_model"]
    out = Path(a.out or root / "artifacts")
    smoke = tuple(int(v) for v in a.smoke.split(",")) if a.smoke else None
    index = {}
    for ds in [d for d in MAIN if ready(d) and d in choice]:
        for task in TASKS:
            cfg = choice[ds][task][arch]["cfg"]
            seed = sel["export_seed"][ds][task][arch]
            msha, mid = export_one(root, ds, task, arch, cfg, seed, sel_sha, out / ds / task, smoke)
            index[f"{ds}/{task}"] = {"model_id": mid, "manifest_sha256": msha}
            print(f"{ds}/{task}: {mid}  manifest sha256 {msha}")
    write_canon(out / "index.json", index)


if __name__ == "__main__":
    main()
