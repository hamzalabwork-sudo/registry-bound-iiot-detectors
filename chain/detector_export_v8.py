"""POST HOC (paper 4, v8 fix round; TRIAGE A4 / A4b). v3-format exports ("p4-model-manifest/3") of
  xiiotid_netonly_v8   the v8 network-only X-IIoTID release (25-feature dedup / conflict handling / split rebuilt;
                       retrained, chain/xiiotid_netonly_v8.py; export seed by the protocol's median rule), with its
                       tau recalibrated on the raw validation stream (detector_stream_v8.py xiiotid);
  cic2025_nonempty     the registered CIC IIoT 2025 release (same weights) with a tau recalibrated on the NON-EMPTY
                       raw validation windows (detector_stream_v8.py cic).
EVERYTHING HERE IS POST HOC. Nothing is registered by this script (harness_v8b.py registers, when told to).

Steps as detector_export_v7.py: a v1 export of the run (manifest p4-model-manifest/1; written here because the run
has no test_metrics.json) -> convert_v2.convert (vocabulary of the X-IIoTID release; INPUT DOMAIN recomputed from the
v8 TRAINING rows) -> convert_v3.make_bundle (policy and runtime document of the registered X-IIoTID release) -> the
recalibration step (threshold, alarm_rule, conversion, stream_calibration_sha256). Relations: the v5 relations of the
X-IIoTID key restricted to the 25 network features (as v7), train_rows_flagged recomputed on the v8 training rows.

  python -I detector_export_v8.py build     -> runs/v8/detector/export_*/, relations_xiiotid_netonly_v8.json, exports_v8.json
  python -I detector_export_v8.py verify    provision_v6.make_bundle_v6 + formats_v6.verify_bundle_v6 (test runtime id)
  python -I detector_export_v8.py rows      e2e rows (100 attack + 100 benign REAL test rows each) -> e2e_rows_*.npz
"""
import hashlib
import json
import shutil
import site
import sys
from pathlib import Path

site.addsitedir(site.getusersitepackages())
HERE = Path(__file__).resolve().parent
P4 = HERE.parent
OUTD = HERE / "runs" / "v8" / "detector"
WORK = OUTD / "work"
BUILD = OUTD / "build"
RUNS = OUTD / "runs" / "xiiotid_netonly_v8" / "binary" / "cnn" / "cfg0"
X_EXPORT = HERE / "runs" / "v3" / "bundles" / "xiiotid" / "export__ss"
CIC_EXPORT = HERE / "runs" / "v3" / "bundles" / "cic2025" / "export__ss"
MODEL_LIB = X_EXPORT / "code"
RESULTS = P4 / "train" / "results_s28"
REL_V5 = HERE / "runs" / "v5"
DST = {"xiiotid_netonly_v8": OUTD / "export_xiiotid_netonly_v8_stream",
       "cic2025_nonempty": OUTD / "export_cic2025_nonempty_v8"}
REL_OUT = {"xiiotid_netonly_v8": OUTD / "relations_xiiotid_netonly_v8.json",
           "cic2025_nonempty": HERE / "runs" / "v7" / "detector" / "relations_cic2025.json"}
TEST_RUNTIME_ID = "0" * 64
HOST_LOG = ["OSSEC_alert", "OSSEC_alert_level", "Login_attempt", "Succesful_login", "File_activity",
            "Process_activity", "read_write_physical.process", "is_privileged"]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def log(msg):
    import datetime
    with open(OUTD / "PROGRESS_detector.md", "a", encoding="utf-8") as f:
        f.write(f"- {datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')} {msg}\n")
    print(msg, flush=True)


def paths():
    for p in (str(P4 / "train"), str(HERE)):
        if p not in sys.path:
            sys.path.insert(0, p)


def stream():
    p = OUTD / "detector_stream_v8.json"
    return json.loads(p.read_text()), sha(p.read_bytes())


def train_rows():
    import numpy as np
    z = np.load(WORK / "xiiotid_v8_trainval.npz", allow_pickle=False)
    return z["X_train"], z["features"].tolist(), z["kinds"].tolist()


# ============================================================================ network-only v8: v1 -> v2 -> v3
def build_netonly_v3(res):
    paths()
    import numpy as np
    from p4common import canon_bytes, code_sha256, fstr, sha256_file, write_canon
    from export_artifact import canonicalise
    import convert_v2
    import convert_v3
    import formats_v3 as F3
    x = res["xiiotid_netonly_v8"]
    es = int(x["export_seed"])
    rd = RUNS / f"seed{es}"
    run = json.loads((rd / "run.json").read_text())
    v1 = BUILD / "xiiotid_netonly_v8_v1"
    if v1.exists():
        shutil.rmtree(v1)
    v1.mkdir(parents=True)
    h = {}
    for f in ("weights.safetensors", "feature_schema.json", "preprocess.json"):
        shutil.copyfile(rd / f, v1 / f)
        h[f] = sha256_file(v1 / f)
    assert h["weights.safetensors"] == run["hashes"]["weights_sha256"]
    assert h["preprocess.json"] == run["hashes"]["preprocess_sha256"]
    assert h["feature_schema.json"] == run["hashes"]["feature_schema_sha256"]
    h["split.json"] = write_canon(v1 / "split.json", run["hashes"]["split_desc"])
    sel_sha = sha256_file(RESULTS / "selection.json")
    clean = x["test"]["clean_test_stream"]["run_tau"]["clusters_hostpair_subattack_hour"]
    test = {"source": "chain/runs/v8/detector/detector_stream_v8.json (POST HOC; split-clean raw test stream at the "
                      "run's own tau; per-row)", "fpr_at_tau": clean["fpr"], "tpr_at_tau": clean["tpr"]}
    msum = {"schema": "p4-metrics-summary/1", "dataset": "xiiotid_netonly_v8", "task": "binary", "model": "cnn",
            "cfg_index": 0, "seed": es, "selection_sha256": sel_sha, "validation": dict(run["val"]), "test": test,
            "threshold": run["threshold"], "best_epoch": run["best_epoch"], "epochs_run": run["epochs_run"],
            "post_hoc": "v8 network-only X-IIoTID release (25-feature dedup / conflict / split rebuilt; retrained)"}
    h["metrics_summary.json"] = write_canon(v1 / "metrics_summary.json", canonicalise(msum))
    t = run["threshold"]
    thr = {"score": t["score"], "alarm": t["alarm"], "tau": fstr(t["tau"]), "tau_f32_hex": t["tau_f32_hex"],
           "target_fpr": fstr(t["target_fpr"]), "calibrated_on": "validation split (Normal rows only)",
           "rule": t["rule"], "n_val_normal": t["n_val_normal"], "k": t["k"]}
    cfgd = {k: (fstr(v) if isinstance(v, float) else v) for k, v in run["config"].items()}
    man = {
        "manifest_schema": "p4-model-manifest/1",
        "model_id": f"p4/xiiotid_netonly_v8/binary/cnn/cfg0/seed{es}/{h['weights.safetensors'][:16]}",
        "dataset": {"key": "xiiotid_netonly_v8", "src": "x_iiotid", "variant": "B_noHostStats",
                    "split": "time_per_class (v8 25-feature rebuild)", "classes": run["classes_multi"]},
        "task": "binary", "output_classes": run["classes"],
        "architecture": {"name": "cnn", "config": cfgd, "input_width": run["input_width"],
                         "n_outputs": len(run["classes"]), "n_params": run["n_params"],
                         "definition": "paper4/train/p4models.py build(name, input_width, n_outputs, config)",
                         "definition_sha256": code_sha256([P4 / "train" / "p4models.py"]),
                         "training_code_sha256": run["hashes"]["code_sha256"]},
        "weights": {"file": "weights.safetensors", "format": "safetensors, canonical (sorted keys, no metadata)",
                    "dtype": "float32", "bytes": (v1 / "weights.safetensors").stat().st_size,
                    "sha256": h["weights.safetensors"]},
        "feature_schema_sha256": h["feature_schema.json"], "preprocess_sha256": h["preprocess.json"],
        "threshold": thr, "metrics_summary_sha256": h["metrics_summary.json"], "split_sha256": h["split.json"],
        "training": {"seed": es, "best_epoch": run["best_epoch"], "epochs_run": run["epochs_run"],
                     "framework": "torch " + run["env"]["torch"], "budget": canonicalise(run["budget"])},
        "selection_sha256": sel_sha,
        "post_hoc": "POST HOC v8 network-only X-IIoTID release (25-feature dedup / conflict / split rebuilt, retrained "
                    "on s28 CPU; chain/xiiotid_netonly_v8.py). v1-format export written by chain/detector_export_v8.py.",
    }
    mb = canon_bytes(man)
    (v1 / "manifest.json").write_bytes(mb)
    (v1 / "manifest.sha256").write_bytes(sha(mb).encode("ascii"))
    voc = convert_v2.vocab_of("xiiotid")
    Xtr, F, kinds = train_rows()
    names = [r["name"] for r in json.loads((v1 / "feature_schema.json").read_bytes())["raw_features"]]
    assert names == F
    rows = {}
    for j, (f, k) in enumerate(zip(F, kinds)):
        xx = Xtr[:, j]
        xx = xx[np.isfinite(xx)]
        if k == "categorical":
            rows[f] = {"kind": k, "levels": [fstr(v) for v in np.unique(xx)]}
        else:
            rows[f] = {"kind": k, "min": fstr(float(xx.min())) if len(xx) else None,
                       "max": fstr(float(xx.max())) if len(xx) else None, "n_unique": int(len(np.unique(xx)))}
    dom = {"schema": "p4-input-domain/1", "dataset": "xiiotid_netonly_v8", "split": "train", "features": rows}
    v2 = BUILD / "xiiotid_netonly_v8_v2"
    r2 = convert_v2.convert(v1, v2, "xiiotid", voc, dom,
                            "POST HOC v8 network-only X-IIoTID release (not an official release)")
    pol = json.loads((X_EXPORT / "manifest.json").read_bytes())["policy"]
    v3 = BUILD / "xiiotid_netonly_v8_v3"
    _, h3 = convert_v3.make_bundle(v2, v3, pol, note="POST HOC v8 network-only X-IIoTID release at the run's own tau "
                                                     "(policy and runtime document of the registered X-IIoTID release)")
    F3.verify_bundle_v3(v3)
    return v3, {"v1_manifest_sha256": sha(mb), "v2": r2, "v3_manifest_sha256": h3.hex(), "export_seed": es,
                "weights_sha256": h["weights.safetensors"],
                "input_domain": "recomputed from the v8 training rows (25 features)"}


def recalibrate(src, dst, release, calib, test_report, stream_sha, scores_note, statement):
    paths()
    import numpy as np
    import formats_v2 as F2
    import formats_v3 as F3
    from p4common import fstr
    src, dst = Path(src), Path(dst)
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__"))
    for old in ("stream_calibration.json",):
        if (dst / old).exists():
            (dst / old).unlink()
    raw = (src / "manifest.json").read_bytes()
    m = json.loads(raw)
    assert F2.canon(m) == raw and m["manifest_schema"] == "p4-model-manifest/3"
    m.pop("stream_calibration_sha256", None)
    tau32 = np.float32(calib["tau"])
    hexv = F2.f32_hex(tau32)
    assert hexv == calib["tau_f32_hex"]
    cal_doc = {
        "schema": "p4-v8-stream-calibration/1", "post_hoc": True, "release": release, "statement": statement,
        "rule": calib["rule"], "alpha": fstr(calib["alpha"]), "rows": calib["rows"],
        "n_val_normal_rows": calib["n_val_normal"], "k": calib["k"],
        "n_val_normal_rows_above_tau": calib["n_val_normal_above_tau"],
        "val_stream_fpr_at_tau": fstr(calib["val_fpr_at_tau"]), "raw_row_ids_sha256": calib["raw_row_ids_sha256"],
        "composition": {k: v for k, v in calib.items() if k.startswith("n_of_which")},
        "tau": fstr(float(tau32)), "tau_f32_hex": hexv,
        "previous_tau": fstr(calib["old_tau"]), "previous_tau_f32_hex": calib["old_tau_f32_hex"],
        "val_stream_fpr_at_previous_tau": fstr(calib["val_stream_fpr_at_old_tau"]),
        "scores": scores_note,
        "test_stream_report": {k: (fstr(v) if isinstance(v, float) else v) for k, v in test_report.items()
                               if not isinstance(v, dict)},
        "source": {"script": "paper4/chain/detector_stream_v8.py", "result": "chain/runs/v8/detector/detector_stream_v8.json",
                   "result_sha256": stream_sha}}
    if calib.get("val_cut_normal"):
        cal_doc["validation_period_normal"] = {
            "from_time_rawrow": [fstr(calib["val_cut_normal"][0]), calib["val_cut_normal"][1]],
            "to_time_rawrow_exclusive": [fstr(calib["test_cut_normal"][0]), calib["test_cut_normal"][1]]}
    cb = F2.canon(cal_doc)
    (dst / "stream_calibration.json").write_bytes(cb)
    th = dict(m["threshold"])
    th.pop("previous", None)
    prev = {k: th[k] for k in ("tau", "tau_f32_hex", "calibrated_on", "rule", "n_val_normal", "k") if k in th}
    th.update({"tau": fstr(float(tau32)), "tau_f32_hex": hexv,
               "calibrated_on": "POST HOC (v8): " + calib["rows"][:160] + " (stream_calibration.json)",
               "rule": calib["rule"], "n_val_normal": calib["n_val_normal"], "k": calib["k"], "previous": prev})
    m["threshold"] = th
    m["alarm_rule"] = dict(m["alarm_rule"], tau_f32_hex=hexv)
    m["stream_calibration_sha256"] = sha(cb)
    m["conversion"] = {"by": "paper4/chain/detector_export_v8.py", "from": f"p4-model-manifest/3 {sha(raw)}",
                       "note": "POST HOC (v8, TRIAGE A4 / A4b) recalibration of tau; weights, preprocessing, schema, "
                               "vocabulary, input domain, code and runtime unchanged from the source bundle; "
                               "metrics_summary.json is the source record; validation rows used: stream_calibration.json"}
    mb = F2.canon(m)
    (dst / "manifest.json").write_bytes(mb)
    (dst / "manifest.sha256").write_bytes((sha(mb) + "\n").encode("ascii"))
    v, det = F3.verify_bundle_v3(dst)
    assert F2.f32_hex(det.threshold) == hexv
    assert F2.compare(F2.integrity_report(det, v), v.expected()) is None
    changed = sorted(k for k in set(m) | set(json.loads(raw)) if m.get(k) != json.loads(raw).get(k))
    return {"dst": str(dst.relative_to(P4)), "manifest_sha256": sha(mb), "source_manifest_sha256": sha(raw),
            "tau": float(tau32), "tau_f32_hex": hexv, "previous_tau_f32_hex": calib["old_tau_f32_hex"],
            "manifest_keys_changed": changed, "verify_bundle_v3": "ok",
            "weights_sha256": sha((dst / "weights.safetensors").read_bytes())}


def build_relations():
    paths()
    import consistency_v5 as C5
    import numpy as np
    src = REL_V5 / "relations_xiiotid.json"
    doc = json.loads(src.read_bytes())
    Xtr, names, _ = train_rows()
    keep, removed = [], []
    for r in doc["relations"]:
        fs = C5.relation_features(r)
        (keep if all(f in names for f in fs) else removed).append(r)
    new = dict(doc)
    new["relations"] = keep
    new["dataset_key"] = "xiiotid_netonly_v8"
    new["kept_by_class"] = {c: sum(r["class"] == c for r in keep) for c in doc["kept_by_class"]}
    X = np.asarray(Xtr, np.float64)
    new["train_rows_flagged"] = int(C5.ConsistencyCheck(new, names, classes=sorted({r["class"] for r in keep}))(X)[0].sum())
    new["train_rows_flagged_enforced"] = int(C5.ConsistencyCheck(new, names)(X)[0].sum())
    new["v8_posthoc_filter"] = {
        "note": "POST HOC (v8): relations of chain/runs/v5/relations_xiiotid.json (derived on the 33-feature training "
                "rows) restricted to the 25 network features (as v7); NOT re-derived on the v8 training rows; "
                "train_rows_flagged* recomputed on the v8 training rows",
        "source_sha256": sha(src.read_bytes()), "n_source_relations": len(doc["relations"]), "n_kept": len(keep),
        "removed_ids": [r["id"] for r in removed]}
    nb = C5.canon_bytes(new)
    REL_OUT["xiiotid_netonly_v8"].write_bytes(nb)
    return {"file": str(REL_OUT["xiiotid_netonly_v8"].relative_to(P4)), "sha256": sha(nb), "n_kept": len(keep),
            "n_removed": len(removed), "train_rows_flagged": new["train_rows_flagged"],
            "train_rows_flagged_enforced": new["train_rows_flagged_enforced"]}


def cmd_build():
    res, ssha = stream()
    rec = {"schema": "p4-v8-detector-exports/1", "post_hoc": True, "registered": False,
           "note": "POST HOC v3 exports (v8, TRIAGE A4 / A4b); NOT registered by this script.",
           "script_sha256": sha(Path(__file__).read_bytes()), "detector_stream_v8_json_sha256": ssha}
    v3, rec["xiiotid_netonly_v8_build"] = build_netonly_v3(res)
    x = res["xiiotid_netonly_v8"]
    rep = {k: v for k, v in x["test"]["raw_test_stream"]["stream_tau"]["clusters_hostpair_subattack_hour"].items()}
    rec["xiiotid_netonly_v8"] = recalibrate(
        v3, DST["xiiotid_netonly_v8"], "xiiotid_netonly_v8", x["calibration"], rep, ssha,
        "s28 CPU, ~/dacl_env (python 3.10, torch 2.6.0), 4 threads: every unique 25-feature vector scored in one pass "
        "(chain/xiiotid_netonly_v8.py score); raw rows take the score of their vector",
        "POST HOC (v8, TRIAGE A4). tau recalibrated on the RAW validation stream (frozen rule of PROTOCOL_P4.md sec. 8; "
        "no dedup, duplicates counted as often as they occur; validation rows only, no test row, no test label) of the "
        "v8 network-only release (25-feature dedup / conflict / split rebuilt, retrained).")
    c = res["cic2025"]
    cal = dict(c["calibration_nonempty"])
    rep = c["test_stream"]["nonempty_val_tau_v8"]["non_empty"]
    v7cic = HERE / "runs" / "v7" / "detector" / "export_cic2025_stream"
    rec["cic2025_nonempty"] = recalibrate(
        v7cic, DST["cic2025_nonempty"], "cic2025_nonempty", cal, rep, ssha,
        "s28 CPU, python 3.10.12, torch 2.6.0+cu124, 2 threads (the registered run's environment; v7 score file "
        "runs/v7/detector/work/cic_scores_s28.npz)",
        "POST HOC (v8, TRIAGE A4b; computed AFTER the v7 test-stream results had been seen). tau recalibrated on the "
        "NON-EMPTY raw validation windows (the empty window - no packet, no log message - excluded) with the frozen "
        "rule; validation rows only. The data audit is unchanged.")
    rec["relations"] = build_relations()
    (OUTD / "exports_v8.json").write_text(json.dumps(rec, indent=1))
    log(f"build: exports written; netonly_v8 {rec['xiiotid_netonly_v8']['manifest_sha256']} "
        f"cic_nonempty {rec['cic2025_nonempty']['manifest_sha256']}")


def cmd_verify():
    sys.path[:0] = [str(MODEL_LIB), str(HERE)]
    import numpy as np
    import consistency_v5
    import formats_v2 as F2
    import formats_v6 as F6
    import p4common
    import provision_v6 as PV
    from detector_export_v7 import extractor_cic
    assert Path(p4common.__file__).resolve().parent == MODEL_LIB.resolve(), p4common.__file__
    mc = {f: sha((MODEL_LIB / f).read_bytes()) for f in ("p4common.py", "p4data.py", "p4models.py")}
    out = {"model_code": mc, "train_dir_code_equals_model_code": {f: sha((P4 / "train" / f).read_bytes()) == mc[f]
                                                                  for f in mc},
           "runtime_id_used": TEST_RUNTIME_ID + " (test id; not a real runtime)"}
    for rel in ("xiiotid_netonly_v8", "cic2025_nonempty"):
        src = DST[rel]
        names = [r["name"] for r in json.loads((src / "feature_schema.json").read_bytes())["raw_features"]]
        ex = PV.extractor_xiiotid(names) if rel.startswith("xiiotid") else extractor_cic(names)
        dst = OUTD / "verify_v6" / rel
        _, h = PV.make_bundle_v6(src, dst, [TEST_RUNTIME_ID], REL_OUT[rel],
                                 note=f"VERIFICATION ONLY (v8 POST HOC export {rel}); not registered",
                                 model_code=mc, extractor=ex)
        v, det = F6.verify_bundle_v6(dst, TEST_RUNTIME_ID, mc)
        cmp = F6.compare(F6.integrity_report(det, v), v.expected(det))
        m3 = json.loads((src / "manifest.json").read_bytes())
        if rel.startswith("xiiotid"):
            z = np.load(WORK / "xiiotid_v8_vectors.npz", allow_pickle=False)
            Xall = z["U"]
            ref_all = np.load(WORK / "xiiotid_v8_scores.npz")[f"seed{json.loads((OUTD / 'detector_stream_v8.json').read_text())['xiiotid_netonly_v8']['export_seed']}"]
        else:
            zc = np.load(P4 / "train" / "cache" / "cic_iiot2025__F_strict.npz", allow_pickle=False)
            F = zc["features"].tolist()
            Xall = zc["X"][:, [F.index(f) for f in names]]
            ref_all = np.load(HERE / "runs" / "v7" / "detector" / "work" / "cic_scores_s28.npz")["score"][:len(Xall)]
        rng = np.random.default_rng(7)
        idx = np.sort(rng.choice(len(Xall), 3000, replace=False))
        Xs = np.asarray(Xall[idx], np.float64)
        d, s = det.decide(Xs)
        ref = ref_all[idx]
        out[rel] = {"v6_manifest_sha256": h.hex(), "verify_bundle_v6": "ok", "integrity_compare": cmp,
                    "tau_bits_served": F2.f32_hex(det.threshold), "tau_f32_hex_export": m3["threshold"]["tau_f32_hex"],
                    "decide_alarm_equals_score_gt_tau": bool(np.array_equal(d, (s > det.threshold).astype(np.int64))),
                    "max_abs_score_diff_vs_analysis_scores": float(np.abs(s.astype(np.float64) - ref).max()),
                    "alarm_agreement_with_analysis_scores": float((d == (ref > det.threshold)).mean()),
                    "relations_flagged_sample_rows": int(consistency_v5.ConsistencyCheck(v.relations, names)(Xs)[0].sum()),
                    "extractor": ex["name"]}
    (OUTD / "verify_v6_v8.json").write_text(json.dumps(out, indent=1))
    log(f"verify: {json.dumps({k: out[k]['verify_bundle_v6'] for k in DST})} tau bits "
        f"{ {k: out[k]['tau_bits_served'] == out[k]['tau_f32_hex_export'] for k in DST} }")


def cmd_rows():
    """REAL test rows for the end-to-end serve check: X-IIoTID from the v8 SPLIT-CLEAN test stream (raw test-period
    rows of test-owned 25-feature vectors), CIC from the registered test split (as v7). 100 attack + 100 benign each,
    seed 11."""
    import numpy as np
    sp = np.load(WORK / "xiiotid_v8_split.npz")
    rm = np.load(P4 / "posthoc" / "out" / "rawmap_x_iiotid__B_noHostStats.npz", allow_pickle=False)
    z = np.load(P4 / "train" / "cache" / "x_iiotid__B_noHostStats.npz", allow_pickle=False)
    F33 = z["features"].tolist()
    keep_ix = [j for j, f in enumerate(F33) if f not in HOST_LOG]
    kind, vid = rm["kind"], rm["vid"]
    te = np.flatnonzero(sp["te_rows"])
    yb = sp["yb"]
    rng = np.random.default_rng(11)
    a = rng.choice(te[yb[te] == 1], 100, replace=False)
    b = rng.choice(te[yb[te] == 0], 100, replace=False)
    idx = np.concatenate([a, b])
    X33 = np.where((kind[idx] == 0)[:, None], z["X"][np.where(kind[idx] == 0, vid[idx], 0)],
                   rm["amb_X"][np.where(kind[idx] == 1, vid[idx], 0)])
    names = [r["name"] for r in json.loads((DST["xiiotid_netonly_v8"] / "feature_schema.json").read_bytes())["raw_features"]]
    assert names == [F33[j] for j in keep_ix]
    np.savez_compressed(OUTD / "e2e_rows_xiiotid_netonly_v8.npz", X=X33[:, keep_ix].astype(np.float64),
                        truth=np.r_[np.ones(100, np.int64), np.zeros(100, np.int64)],
                        labels=rm["raw_label"][idx], raw_row=rm["raw_row"][idx])
    zc = np.load(P4 / "train" / "cache" / "cic_iiot2025__F_strict.npz", allow_pickle=False)
    Fc = zc["features"].tolist()
    namesc = [r["name"] for r in json.loads((DST["cic2025_nonempty"] / "feature_schema.json").read_bytes())["raw_features"]]
    lab = zc["label"].astype(str)
    tec = np.flatnonzero(zc["split_random"] == 2)
    rng = np.random.default_rng(11)
    a = rng.choice(tec[lab[tec] != "benign"], 100, replace=False)
    b = rng.choice(tec[lab[tec] == "benign"], 100, replace=False)
    idc = np.concatenate([a, b])
    np.savez_compressed(OUTD / "e2e_rows_cic2025_nonempty.npz", X=zc["X"][idc][:, [Fc.index(n) for n in namesc]],
                        truth=np.r_[np.ones(100, np.int64), np.zeros(100, np.int64)], labels=lab[idc],
                        raw_row=zc["raw_row"][idc])
    log("rows: e2e_rows_xiiotid_netonly_v8.npz (split-clean test stream) + e2e_rows_cic2025_nonempty.npz (registered "
        "test split; CIC test vectors are non-empty by construction: the empty window is a removed conflict vector)")


if __name__ == "__main__":
    {"build": cmd_build, "verify": cmd_verify, "rows": cmd_rows}[sys.argv[1]]()
