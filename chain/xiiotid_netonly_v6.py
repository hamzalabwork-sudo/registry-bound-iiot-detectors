"""POST HOC: network-only X-IIoTID release (v6 work item 11; round-5 TRIAGE D3, R7 M2).

POST HOC, decided on 2026-12-04 after the round-5 reviews: R7 showed that the served X-IIoTID release (audit variant
B_noHostStats, 33 features) uses 8 host-agent / HIDS-log features that a network gateway cannot extract, while its
manifest's extractor block says "per flow (Zeek conn-style record)". This script trains the SELECTED architecture
(selection.json: cnn) with its CHOSEN configuration for xiiotid / binary (config_choice.json: cfg 0) and the FROZEN
PROTOCOL_P4 hyperparameters (train/train_run.py is called unchanged: Adam lr of the configuration, batch 512, grad clip
1.0, <= 30 epochs, early stopping on validation macro-F1 with patience 5, balanced class weights, tau at 1 % FPR on
validation Normal rows) on the SAME split as the release (xiiotid = per-class chronological 60/20/20) with the 8
host-log features removed (25 network features). Seeds 0-4, as the protocol prescribes for a variant that inherits its
parent's configuration (sensitivity / robustness rule: no re-tuning). Export seed: the protocol's median rule
(validation macro-F1, 3rd of 5 sorted by (F1, seed)). Nothing is registered anywhere.

Host-log features removed (X-IIoTID schema, data/out/x_iiotid_columns.csv; OSSEC HIDS alerts and host log events
joined to the flow records): OSSEC_alert, OSSEC_alert_level, Login_attempt, Succesful_login, File_activity,
Process_activity, read_write_physical.process, is_privileged. Kept (25): the Zeek conn fields and the flow-derived
totals / rates / ratios, and anomaly_alert (its source is not documented in the release; it sits among the conn
fields and is kept as network-side, flagged in the output).

Deviations from the protocol (stated in the output): the 5 runs train on s28 CPU (4 threads) instead of the GPU used
for the registered runs (early stopping on the training device; the protocol's final validation pass, tau and test
predictions are on CPU in both cases), and the dataset key is registered in-process only (train/p4data.py unchanged).

  python xiiotid_netonly_v6.py --dev                               pipeline check on TRAIN-derived dev partitions
                                                                   (p4data_dev_v6; 2 epochs) -> runs/v6/dev/
  python xiiotid_netonly_v6.py train    --frozen <freeze file>     5 seeds (train + validation rows) -> --runs dir
  python xiiotid_netonly_v6.py evaluate --frozen <freeze file>     test metrics next to the original release
                                                                   -> runs/v6/posthoc_v6_xiiotid_netonly.json
"""
import os

for _v in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
    os.environ.setdefault(_v, "4")
os.environ.setdefault("CUDA_VISIBLE_DEVICES", "")

import argparse                                                              # noqa: E402
import datetime                                                              # noqa: E402
import hashlib                                                               # noqa: E402
import json                                                                  # noqa: E402
import platform                                                              # noqa: E402
import socket                                                                # noqa: E402
import sys                                                                   # noqa: E402
import time                                                                  # noqa: E402
from pathlib import Path                                                     # noqa: E402

import numpy as np                                                           # noqa: E402

HERE = Path(__file__).resolve().parent
P4 = HERE.parent
TRAIN = P4 / "train"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(TRAIN))

KEY, PARENT, TASK = "xiiotid_netonly", "xiiotid", "binary"
SEEDS = [0, 1, 2, 3, 4]
HOST_LOG_FEATURES = ["OSSEC_alert", "OSSEC_alert_level", "Login_attempt", "Succesful_login", "File_activity",
                     "Process_activity", "read_write_physical.process", "is_privileged"]
AMBIGUOUS_KEPT = ["anomaly_alert"]
DEV_CAPS = (20_000, 5_000, 5_000)
DEV_EPOCHS = 2
OUT = HERE / "runs" / "v6"
CODE = ["chain/xiiotid_netonly_v6.py", "chain/p4data_dev_v6.py", "train/train_run.py", "train/p4data.py",
        "train/p4models.py", "train/p4metrics.py", "train/p4common.py", "train/p4load.py"]


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def sha(p):
    b = Path(p).read_bytes()
    return {"sha256": hashlib.sha256(b).hexdigest(), "sha256_lf": hashlib.sha256(b.replace(b"\r\n", b"\n")).hexdigest()}


def host():
    try:
        la = list(os.getloadavg())
    except (AttributeError, OSError):
        la = None
    return {"host": socket.gethostname(), "platform": platform.platform(), "python": sys.version.split()[0],
            "cpu_count": os.cpu_count(), "loadavg": la,
            "threads_env": {v: os.environ.get(v) for v in ("OMP_NUM_THREADS", "MKL_NUM_THREADS")}}


def check_frozen(path):
    if not path:
        raise SystemExit("refused: --frozen <freeze file> is required for runs that read validation / test rows")
    txt = Path(path).read_text(errors="replace")
    if not any(h in txt for h in sha(HERE / "xiiotid_netonly_v6.py").values()):
        raise SystemExit(f"refused: {path} does not contain the sha256 of xiiotid_netonly_v6.py")
    return {"file": str(path), "sha256": sha(path)["sha256"]}


def results_root():
    for d in (TRAIN / "results", TRAIN / "results_s28"):
        if (d / "selection.json").exists():
            return d
    raise FileNotFoundError("selection.json not found under train/results or train/results_s28")


def selected():
    root = results_root()
    sel = json.loads((root / "selection.json").read_text())
    choice = json.loads((root / "config_choice.json").read_text())
    m = sel["selected_model"]
    return m, int(choice[PARENT][TASK][m]["cfg"]), {"selection_json": str(root / "selection.json"),
                                                   "selection_sha256": sha(root / "selection.json")["sha256"],
                                                   "config": choice[PARENT][TASK][m]["config"]}


def drop_host(D):
    from p4common import canon_bytes, sha256_bytes
    F = list(D["features"])
    miss = [f for f in HOST_LOG_FEATURES if f not in F]
    if miss:
        raise RuntimeError(f"host-log features not in the schema: {miss}")
    keep = [j for j, f in enumerate(F) if f not in HOST_LOG_FEATURES]
    out = dict(D)
    out["key"] = KEY
    out["features"] = [F[j] for j in keep]
    out["kinds"] = [D["kinds"][j] for j in keep]
    for part in ("train", "val", "test"):
        if f"X_{part}" in D:
            out[f"X_{part}"] = np.ascontiguousarray(D[f"X_{part}"][:, keep])
    desc = dict(D["split_desc"], dataset_key=KEY, parent_key=PARENT, feature_subset="network-only (post hoc)",
                dropped_features=HOST_LOG_FEATURES, n_features=len(keep))
    out["split_desc"] = desc
    out["split_sha256"] = sha256_bytes(canon_bytes(desc))
    return out


def feature_lists():
    """Feature names from the cache's schema member (names only; no row is read)."""
    import p4data
    spec = p4data.DATASETS[PARENT]
    z = np.load(p4data.cache_path(spec["src"], spec["variant"]), allow_pickle=False)
    F = np.asarray(z["features"]).tolist()
    return {"all_33": F, "dropped_host_log_8": [f for f in F if f in HOST_LOG_FEATURES],
            "kept_network_25": [f for f in F if f not in HOST_LOG_FEATURES]}


def register(dev):
    """In-process dataset key + loader wrapper for train_run (train/p4data.py and train_run.py unchanged)."""
    import consistency_v5 as C5
    import p4data
    import p4data_dev_v6 as DV
    import train_run
    spec = dict(p4data.DATASETS[PARENT], role="sensitivity", parent=PARENT,
                note="POST HOC network-only X-IIoTID (8 host-log features removed); v6 item 11; not registered")
    p4data.DATASETS[KEY] = spec
    orig = p4data.load

    def load(key, smoke=None, parts=("train", "val")):
        if key != KEY:
            raise KeyError(key)
        if dev:
            return drop_host(DV.load_dev(PARENT, caps=DEV_CAPS))
        return drop_host(orig(PARENT, smoke=None, parts=parts))

    def refuse(*a, **k):
        raise DV.NonTrainAccess("development mode: the frozen loader must not be called")
    train_run.load = load
    if dev:
        p4data.load = refuse
        C5.load_data = refuse
    return load


def run_dir(runs, cfg, seed):
    return Path(runs) / KEY / TASK / "cnn" / f"cfg{cfg}" / f"seed{seed}"


def do_train(runs, dev):
    import train_run
    model, cfg, info = selected()
    if model != "cnn":
        raise RuntimeError(f"selected model is {model}; this script's run paths assume cnn")
    register(dev)
    done = []
    for s in SEEDS:
        rd = run_dir(runs, cfg, s)
        if (rd / "run.json").exists():
            done.append({"seed": s, "resumed": True})
            continue
        t0 = time.time()
        argv = ["--dataset", KEY, "--task", TASK, "--model", model, "--cfg", str(cfg), "--seed", str(s), "--out", str(rd),
                "--device", "cpu", "--threads", "4"] + (["--max-epochs", str(DEV_EPOCHS)] if dev else [])
        train_run.main(argv)
        done.append({"seed": s, "seconds": round(time.time() - t0, 1)})
    return {"model": model, "cfg": cfg, **info, "runs": done}


def summ(vals):
    v = np.asarray([x for x in vals if x is not None], np.float64)
    if not len(v):
        return None
    return {"n": int(len(v)), "mean": float(v.mean()), "sd": float(v.std(ddof=1)) if len(v) > 1 else None,
            "min": float(v.min()), "max": float(v.max())}


def headline(met):
    t = met["at_tau"]
    return {"macro_f1_at_tau": t["macro_f1"], "balanced_accuracy_at_tau": t["balanced_accuracy"], "fpr_at_tau": t["fpr"],
            "fpr_ci95": t["fpr_ci95"], "tpr_at_tau": t["tpr"], "roc_auc": met["roc_auc"], "pr_auc": met["pr_auc"],
            "macro_f1_argmax": met["at_argmax"]["macro_f1"]}


def do_evaluate(runs, dev):
    import p4data
    from p4load import load_run
    from p4metrics import binary_metrics
    from p4models import predict_logits
    import torch
    torch.set_num_threads(4)
    model, cfg, info = selected()
    loader = register(dev)
    if dev:
        T = loader(KEY, parts=("test",))
    else:
        T = drop_host(p4data.load(PARENT, parts=("test",)))
    per, val_f1 = {}, {}
    for s in SEEDS:
        rd = run_dir(runs, cfg, s)
        run, net, prep = load_run(rd, "cpu")
        if run["dataset"] != KEY or run["hashes"]["split_desc"].get("dropped_features") != HOST_LOG_FEATURES:
            raise RuntimeError(f"{rd} is not a network-only run")
        lg = predict_logits(net, prep.transform(T["X_test"]), torch.device("cpu"))
        met = binary_metrics(T["y_test"], T["normal_index"], lg, run["threshold"]["tau"], T["classes"])
        per[s] = {"run_dir": str(rd), "weights_sha256": run["hashes"]["weights_sha256"], "best_epoch": run["best_epoch"],
                  "epochs_run": run["epochs_run"], "val_macro_f1": run["best_val_macro_f1"],
                  "val_fpr_at_tau": run["val"]["at_tau"]["fpr"], "val_tpr_at_tau": run["val"]["at_tau"]["tpr"],
                  "tau": run["threshold"]["tau"], "train_time_s": run["time_sec"]["total"], "env": run["env"],
                  "test": headline(met), "test_detection_rate_by_class": {
                      c: v["rate"] for c, v in met["at_tau"]["detection_rate_by_class"].items()}}
        val_f1[s] = run["best_val_macro_f1"]
    export_seed = sorted(val_f1, key=lambda s: (val_f1[s], s))[2]
    out = {"network_only": {"per_seed": per, "export_seed_median_rule": export_seed,
                            "mean_over_seeds": {k: summ([per[s]["test"][k] for s in SEEDS]) for k in (
                                "macro_f1_at_tau", "balanced_accuracy_at_tau", "fpr_at_tau", "tpr_at_tau", "roc_auc",
                                "pr_auc")},
                            "export_seed_test": per[export_seed]["test"]},
           "test_split_desc": T["split_desc"], "selection": {"model": model, "cfg": cfg, **info}}
    if not dev:
        root = results_root()
        ta = json.loads((root / "test_all.json").read_text())["results"][PARENT][TASK][model]
        orig = {int(s): headline(m) for s, m in ta.items()}
        man = json.loads((root / "artifacts" / PARENT / TASK / "manifest.json").read_text())
        oseed = int(man["model_id"].split("/seed")[1].split("/")[0])
        out["original_release_33_features"] = {
            "source": {"test_all_json": str(root / "test_all.json"), "test_all_sha256": sha(root / "test_all.json")["sha256"],
                       "manifest_model_id": man["model_id"]},
            "per_seed_test": orig, "export_seed": oseed, "export_seed_test": orig[oseed],
            "mean_over_seeds": {k: summ([orig[s][k] for s in sorted(orig)]) for k in (
                "macro_f1_at_tau", "balanced_accuracy_at_tau", "fpr_at_tau", "tpr_at_tau", "roc_auc", "pr_auc")}}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("phase", nargs="?", choices=["train", "evaluate", "all"], default="all")
    ap.add_argument("--dev", action="store_true")
    ap.add_argument("--frozen", default=None)
    ap.add_argument("--runs", default=None, help="run directory root (default runs/v6/netonly_posthoc[_dev]/runs)")
    a = ap.parse_args()
    frozen = None if a.dev else check_frozen(a.frozen)
    runs = Path(a.runs) if a.runs else OUT / ("dev/netonly_posthoc_dev" if a.dev else "netonly_posthoc") / "runs"
    import torch
    torch.set_num_threads(4)
    res_f = OUT / ("dev/posthoc_v6_xiiotid_netonly_dev.json" if a.dev else "posthoc_v6_xiiotid_netonly.json")
    res = json.loads(res_f.read_text()) if res_f.exists() else {}
    res.update({"schema": "p4-posthoc-v6-xiiotid-netonly/1", "post_hoc": True, "dev_run": a.dev, "registered": False,
                "note": "POST HOC network-only X-IIoTID release (v6 item 11). NOT registered anywhere; the coordinator "
                        "decides. Dev runs use TRAIN-derived partitions only and 2 epochs (pipeline check, not results).",
                "dropped_host_log_features": HOST_LOG_FEATURES, "kept_ambiguous": AMBIGUOUS_KEPT,
                "deviations": ["training on s28 CPU (4 threads) instead of the GPU used for the registered runs",
                               "dataset key registered in-process; train/p4data.py and train/train_run.py unchanged"],
                "code": {f: sha(P4 / f) for f in CODE if (P4 / f).exists()}, "frozen": frozen})
    res["features"] = feature_lists()
    res.setdefault("phases", {})
    OUT.joinpath("dev").mkdir(parents=True, exist_ok=True)
    for ph in (["train", "evaluate"] if a.phase == "all" else [a.phase]):
        rec = {"start": now(), "host": host()}
        t0 = time.time()
        rec["result"] = do_train(runs, a.dev) if ph == "train" else do_evaluate(runs, a.dev)
        rec.update({"end": now(), "seconds": round(time.time() - t0, 1)})
        rec["host"]["loadavg_end"] = host()["loadavg"]
        res["phases"][ph] = rec
        tmp = res_f.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(res, indent=1, default=lambda o: o.item() if hasattr(o, "item") else str(o)))
        os.replace(tmp, res_f)
        print(ph, "done", round(time.time() - t0, 1), "s ->", res_f, flush=True)


if __name__ == "__main__":
    main()
