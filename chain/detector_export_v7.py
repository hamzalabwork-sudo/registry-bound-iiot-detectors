"""POST HOC (paper 4, v7 fix round; TRIAGE C1-C3). v3-format exports ("p4-model-manifest/3") of two binary releases
with the STREAM-recalibrated tau of detector_stream_v7.py, their relations files, and a v6 conversion / verification
check. NOTHING IS REGISTERED ANYWHERE (the coordinator registers and runs the end-to-end serve check).

Same weights, preprocessing, feature schema, vocabulary, input domain, code and runtime document as the source export;
ONLY the threshold changes: manifest.threshold (tau repr, tau_f32_hex, calibration record, previous values kept under
threshold.previous), alarm_rule.tau_f32_hex, conversion (by / from / note: POST HOC stream recalibration), and a new
field stream_calibration_sha256 naming the new file stream_calibration.json (which validation rows were used). The
manifest stays canonical JSON (formats_v2.canon). metrics_summary.json is the training run's record and is unchanged
(its threshold block is the previous tau; stated in the note).

  cic2025          source = chain/runs/v3/bundles/cic2025/export__ss (the registered random-split release)
  xiiotid_netonly  no v3 export existed: built here from the v6 network-only run (export seed 2) by the same steps
                   as the official releases: a v1 export (train/export_artifact.export_one's format; written here
                   because the run has no test_metrics.json) -> convert_v2.convert -> convert_v3.make_bundle with the
                   registered X-IIoTID release's policy and runtime document -> then the same recalibration step.

  python -I detector_export_v7.py build     exports + relations     -> runs/v7/detector/export_*_stream/, relations_*
  python -I detector_export_v7.py verify    provision_v6.make_bundle_v6 + formats_v6.verify_bundle_v6 (own process,
                                            model library = runs/v3/bundles/xiiotid/export__ss/code)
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
OUTD = HERE / "runs" / "v7" / "detector"
BUILD = OUTD / "build"
NETONLY_RUN = HERE / "runs" / "v6" / "netonly_posthoc" / "runs" / "xiiotid_netonly" / "binary" / "cnn" / "cfg0" / "seed2"
NETONLY_JSON = HERE / "runs" / "v6" / "posthoc_v6_xiiotid_netonly.json"
X_EXPORT = HERE / "runs" / "v3" / "bundles" / "xiiotid" / "export__ss"
CIC_EXPORT = HERE / "runs" / "v3" / "bundles" / "cic2025" / "export__ss"
MODEL_LIB = X_EXPORT / "code"
RESULTS = P4 / "train" / "results_s28"
REL_V5 = HERE / "runs" / "v5"
DST = {"xiiotid_netonly": OUTD / "export_xiiotid_netonly_stream", "cic2025": OUTD / "export_cic2025_stream"}
REL_OUT = {"xiiotid_netonly": OUTD / "relations_xiiotid_netonly.json", "cic2025": OUTD / "relations_cic2025.json"}
TEST_RUNTIME_ID = "0" * 64          # verification only (as harness_v6_common's warm-up bundle); not a real runtime id


def sha(b):
    return hashlib.sha256(b).hexdigest()


def log(msg):
    import datetime
    with open(OUTD / "PROGRESS_detector.md", "a", encoding="utf-8") as f:
        f.write(f"- {datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')} {msg}\n")
    print(msg, flush=True)


def stream_results():
    p = OUTD / "detector_stream_v7.json"
    return json.loads(p.read_text()), sha(p.read_bytes())


# ============================================================================ network-only v1 -> v2 -> v3
def build_netonly_v3():
    for p in (str(P4 / "train"), str(HERE)):
        if p not in sys.path:
            sys.path.insert(0, p)
    from p4common import canon_bytes, code_sha256, fstr, sha256_file, write_canon
    from export_artifact import canonicalise
    import convert_v2
    import convert_v3
    import formats_v3 as F3
    run = json.loads((NETONLY_RUN / "run.json").read_text())
    v1 = BUILD / "xiiotid_netonly_v1"
    if v1.exists():
        shutil.rmtree(v1)
    v1.mkdir(parents=True)
    h = {}
    for f in ("weights.safetensors", "feature_schema.json", "preprocess.json"):
        shutil.copyfile(NETONLY_RUN / f, v1 / f)
        h[f] = sha256_file(v1 / f)
    assert h["weights.safetensors"] == run["hashes"]["weights_sha256"]
    assert h["preprocess.json"] == run["hashes"]["preprocess_sha256"]
    assert h["feature_schema.json"] == run["hashes"]["feature_schema_sha256"]
    h["split.json"] = write_canon(v1 / "split.json", run["hashes"]["split_desc"])
    sel_path = RESULTS / "selection.json"
    sel_sha = sha256_file(sel_path)
    v6 = json.loads(NETONLY_JSON.read_text())["phases"]["evaluate"]["result"]["network_only"]
    assert v6["export_seed_median_rule"] == 2
    test = dict(v6["per_seed"]["2"]["test"])
    test["detection_rate_by_class"] = v6["per_seed"]["2"]["test_detection_rate_by_class"]
    test["source"] = "chain/runs/v6/posthoc_v6_xiiotid_netonly.json (evaluate phase, seed 2; headline metrics only)"
    msum = {"schema": "p4-metrics-summary/1", "dataset": "xiiotid_netonly", "task": "binary", "model": "cnn",
            "cfg_index": 0, "seed": 2, "selection_sha256": sel_sha, "validation": dict(run["val"]), "test": test,
            "threshold": run["threshold"], "best_epoch": run["best_epoch"], "epochs_run": run["epochs_run"],
            "post_hoc": "network-only X-IIoTID release (v6 item 11); exported in v7"}
    h["metrics_summary.json"] = write_canon(v1 / "metrics_summary.json", canonicalise(msum))
    t = run["threshold"]
    thr = {"score": t["score"], "alarm": t["alarm"], "tau": fstr(t["tau"]), "tau_f32_hex": t["tau_f32_hex"],
           "target_fpr": fstr(t["target_fpr"]), "calibrated_on": "validation split (Normal rows only)",
           "rule": t["rule"], "n_val_normal": t["n_val_normal"], "k": t["k"]}
    cfgd = {k: (fstr(v) if isinstance(v, float) else v) for k, v in run["config"].items()}
    man = {
        "manifest_schema": "p4-model-manifest/1",
        "model_id": f"p4/xiiotid_netonly/binary/cnn/cfg0/seed2/{h['weights.safetensors'][:16]}",
        "dataset": {"key": "xiiotid_netonly", "src": run["dataset_spec"]["src"], "variant": run["dataset_spec"]["variant"],
                    "split": run["dataset_spec"]["split"], "classes": run["classes_multi"]},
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
        "training": {"seed": 2, "best_epoch": run["best_epoch"], "epochs_run": run["epochs_run"],
                     "framework": "torch " + run["env"]["torch"], "budget": canonicalise(run["budget"])},
        "selection_sha256": sel_sha,
        "post_hoc": "POST HOC network-only X-IIoTID release (8 host-log features removed; chain/xiiotid_netonly_v6.py, "
                    "s28 CPU). v1-format export written by chain/detector_export_v7.py (export_artifact.export_one "
                    "needs test_metrics.json, which the run does not have).",
    }
    mb = canon_bytes(man)
    (v1 / "manifest.json").write_bytes(mb)
    (v1 / "manifest.sha256").write_bytes(sha(mb).encode("ascii"))
    # v2: vocabulary (same raw CSV factorisation as the 33-feature release) + input domain (train min / max of the
    # 25 kept features; identical to the 33-feature release's entries, checked)
    voc = convert_v2.vocab_of("xiiotid")
    names = [r["name"] for r in json.loads((v1 / "feature_schema.json").read_bytes())["raw_features"]]
    dom33 = json.loads((X_EXPORT / "input_domain.json").read_bytes())
    dom = {"schema": dom33["schema"], "dataset": "xiiotid_netonly", "split": dom33["split"],
           "features": {f: dom33["features"][f] for f in names}}
    dom_re = convert_v2.input_domain("xiiotid")       # recomputed from the training rows (33 features)
    assert all(dom_re["features"][f] == dom["features"][f] for f in names), "input domain differs"
    v2 = BUILD / "xiiotid_netonly_v2"
    r2 = convert_v2.convert(v1, v2, "xiiotid", voc, dom,
                            "POST HOC network-only X-IIoTID release (v7 export; not an official release)")
    pol = json.loads((X_EXPORT / "manifest.json").read_bytes())["policy"]
    v3 = BUILD / "xiiotid_netonly_v3"
    _, h3 = convert_v3.make_bundle(v2, v3, pol, note="POST HOC network-only X-IIoTID release at the run's own tau "
                                                     "(policy and runtime document of the registered X-IIoTID release)")
    F3.verify_bundle_v3(v3)
    return v3, {"v1_manifest_sha256": sha(mb), "v2": r2, "v3_manifest_sha256": h3.hex(),
                "input_domain_equals_recomputed_from_train_rows": True}


# ============================================================================ recalibration step (both releases)
def recalibrate(src, dst, release, calib, test_primary, stream_sha, scores_note):
    for p in (str(HERE), str(P4 / "train")):
        if p not in sys.path:
            sys.path.insert(0, p)
    import numpy as np
    import formats_v2 as F2
    import formats_v3 as F3
    src, dst = Path(src), Path(dst)
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__"))
    raw = (src / "manifest.json").read_bytes()
    m = json.loads(raw)
    assert F2.canon(m) == raw and m["manifest_schema"] == "p4-model-manifest/3"
    tau32 = np.float32(calib["tau"])
    hexv = F2.f32_hex(tau32)
    assert hexv == calib["tau_f32_hex"]
    from p4common import fstr
    cal_doc = {
        "schema": "p4-v7-stream-calibration/1", "post_hoc": True, "release": release,
        "statement": "POST HOC (v7 fix round, reviews/round6/TRIAGE.md C1). tau re-calibrated on the RAW validation "
                     "stream (no dedup, no label-conflict cleaning, duplicates counted as often as they occur) with "
                     "the frozen rule of PROTOCOL_P4.md sec. 8; validation rows only (no test row, no test label).",
        "rule": calib["rule"] + " (over the raw validation-stream Normal rows)", "alpha": fstr(calib["alpha"]),
        "rows": calib["rows"], "n_val_normal_rows": calib["n_val_normal"], "k": calib["k"],
        "n_val_normal_rows_above_tau": calib["n_val_normal_above_tau"],
        "val_stream_fpr_at_tau": fstr(calib["val_fpr_at_tau"]),
        "raw_row_ids_sha256": calib["raw_row_ids_sha256"],
        "composition": {k: v for k, v in calib.items() if k.startswith("n_of_which") or k == "n_distinct_vectors"},
        "tau": fstr(float(tau32)), "tau_f32_hex": hexv,
        "previous_tau": fstr(calib["old_tau"]), "previous_tau_f32_hex": calib["old_tau_f32_hex"],
        "val_stream_fpr_at_previous_tau": fstr(calib["val_stream_fpr_at_old_tau"]),
        "scores": scores_note,
        "test_stream_report": {k: (fstr(v) if isinstance(v, float) else v) for k, v in test_primary.items()
                               if not isinstance(v, dict)},
        "source": {"script": "paper4/chain/detector_stream_v7.py", "result": "chain/runs/v7/detector/detector_stream_v7.json",
                   "result_sha256": stream_sha}}
    if "val_cut_normal" in calib:
        cal_doc["validation_period_normal"] = {"from_time_rawrow": [fstr(calib["val_cut_normal"][0]), calib["val_cut_normal"][1]],
                                               "to_time_rawrow_exclusive": [fstr(calib["test_cut_normal"][0]),
                                                                            calib["test_cut_normal"][1]]}
    cb = F2.canon(cal_doc)
    (dst / "stream_calibration.json").write_bytes(cb)
    th = dict(m["threshold"])
    prev = {k: th[k] for k in ("tau", "tau_f32_hex", "calibrated_on", "rule", "n_val_normal", "k") if k in th}
    th.update({"tau": fstr(float(tau32)), "tau_f32_hex": hexv,
               "calibrated_on": "POST HOC (v7): raw validation stream, Normal rows only, no dedup / no conflict "
                                "cleaning (stream_calibration.json)",
               "rule": calib["rule"] + " (over the raw validation-stream Normal rows)",
               "n_val_normal": calib["n_val_normal"], "k": calib["k"], "previous": prev})
    m["threshold"] = th
    m["alarm_rule"] = dict(m["alarm_rule"], tau_f32_hex=hexv)
    m["stream_calibration_sha256"] = sha(cb)
    m["conversion"] = {"by": "paper4/chain/detector_export_v7.py", "from": f"p4-model-manifest/3 {sha(raw)}",
                       "note": "POST HOC stream recalibration of tau (v7, TRIAGE C1); weights, preprocessing, schema, "
                               "vocabulary, input domain, code and runtime unchanged; metrics_summary.json is the "
                               "training run's record at the previous tau; validation rows used: "
                               "stream_calibration.json"}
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
            "files_identical_to_source": {f: sha((src / f).read_bytes()) == sha((dst / f).read_bytes())
                                          for f in ("weights.safetensors", "feature_schema.json", "preprocess.json",
                                                    "vocabulary.json", "input_domain.json", "runtime.json",
                                                    "metrics_summary.json", "split.json", "code/p4common.py",
                                                    "code/p4data.py", "code/p4models.py")}}


# ============================================================================ relations
def build_relations():
    sys.path.insert(0, str(HERE))
    import consistency_v5 as C5
    out = {}
    # CIC: the v5 relations of the registered key, byte-identical copy
    b = (REL_V5 / "relations_cic2025.json").read_bytes()
    REL_OUT["cic2025"].write_bytes(b)
    out["cic2025"] = {"file": str(REL_OUT["cic2025"].relative_to(P4)), "source": "chain/runs/v5/relations_cic2025.json",
                      "byte_identical_copy": True, "sha256": sha(b)}
    # network-only: keep the relations whose features all exist in the 25-feature schema
    src = REL_V5 / "relations_xiiotid.json"
    doc = json.loads(src.read_bytes())
    names = [r["name"] for r in json.loads((NETONLY_RUN / "feature_schema.json").read_bytes())["raw_features"]]
    keep, removed = [], []
    for r in doc["relations"]:
        fs = C5.relation_features(r)
        (keep if all(f in names for f in fs) else removed).append(r)
    new = dict(doc)
    new["relations"] = keep
    new["dataset_key"] = "xiiotid_netonly"
    new["kept_by_class"] = {c: sum(r["class"] == c for r in keep) for c in doc["kept_by_class"]}
    # flagged training rows with the kept relations (training rows of the same split, 25 features)
    import p4data
    D = p4data.load("xiiotid", parts=("train",))
    F = list(D["features"])
    X = D["X_train"][:, [F.index(f) for f in names]]
    chk_all = C5.ConsistencyCheck(new, names, classes=sorted({r["class"] for r in keep}))
    chk_enf = C5.ConsistencyCheck(new, names)
    new["train_rows_flagged"] = int(chk_all(X)[0].sum())
    new["train_rows_flagged_enforced"] = int(chk_enf(X)[0].sum())
    new["v7_posthoc_filter"] = {
        "note": "POST HOC (v7): relations of chain/runs/v5/relations_xiiotid.json (derived from the same training "
                "rows) restricted to those whose features all exist in the 25-feature network-only schema; "
                "train_rows_flagged* recomputed on the training rows with the kept relations",
        "source_sha256": sha(src.read_bytes()), "n_source_relations": len(doc["relations"]), "n_kept": len(keep),
        "removed": [{"id": r["id"], "class": r["class"],
                     "missing_features": sorted(f for f in C5.relation_features(r) if f not in names)} for r in removed],
        "source_train_rows_flagged": doc["train_rows_flagged"],
        "source_train_rows_flagged_enforced": doc["train_rows_flagged_enforced"]}
    nb = C5.canon_bytes(new)
    REL_OUT["xiiotid_netonly"].write_bytes(nb)
    out["xiiotid_netonly"] = {"file": str(REL_OUT["xiiotid_netonly"].relative_to(P4)), "sha256": sha(nb),
                              "n_source": len(doc["relations"]), "n_kept": len(keep), "n_removed": len(removed),
                              "removed_by_class": {c: sum(r["class"] == c for r in removed)
                                                   for c in sorted({r["class"] for r in removed})},
                              "kept_by_class": new["kept_by_class"],
                              "train_rows_flagged": new["train_rows_flagged"],
                              "train_rows_flagged_enforced": new["train_rows_flagged_enforced"]}
    return out


def cmd_build():
    res, ssha = stream_results()
    rec = {"schema": "p4-v7-detector-exports/1", "post_hoc": True, "registered": False,
           "note": "POST HOC v3 exports with the stream-recalibrated tau; NOT registered (the coordinator decides).",
           "script_sha256": sha(Path(__file__).read_bytes()), "detector_stream_v7_json_sha256": ssha}
    v3, rec["xiiotid_netonly_build"] = build_netonly_v3()
    x = res["xiiotid_netonly"]
    rec["xiiotid_netonly"] = recalibrate(
        v3, DST["xiiotid_netonly"], "xiiotid_netonly", x["calibration"], x["test_stream_primary"]["stream_tau"], ssha,
        "s28 CPU, python 3.10.12, torch 2.6.0+cu124, 4 threads (the run's own environment); validation scores "
        "bitwise equal to the run's val_logits.npz (chain/detector_score_s28_v7.py)")
    c = res["cic2025"]
    c0 = c["by_assignment_seed"]["0"]
    rec["cic2025"] = recalibrate(
        CIC_EXPORT, DST["cic2025"], "cic2025", c0["calibration"], c0["test_stream_primary"]["stream_tau"], ssha,
        "s28 CPU, python 3.10.12, torch 2.6.0+cu124, 2 threads (the registered run's environment); validation "
        "scores bitwise equal to the registered run's val_logits.npz (chain/detector_score_s28_v7.py)")
    rec["relations"] = build_relations()
    (OUTD / "exports_v7.json").write_text(json.dumps(rec, indent=1))
    log(f"build: exports written; netonly {rec['xiiotid_netonly']['manifest_sha256']} "
        f"cic {rec['cic2025']['manifest_sha256']}")


# ============================================================================ v6 conversion + verification
def extractor_cic(names):
    """Verification-only descriptor for the CIC release (provision_v6 has only the X-IIoTID one); the coordinator
    decides the bound descriptor."""
    names = list(names)
    return {"name": "cic-iiot2025-device-window-features",
            "window": "per device, 1-s window (CIC IIoT 2025 / DataSense official 1-s CSV); windows without packets "
                      "are rows too",
            "padding": "as captured (Ethernet minimum-frame padding differs between capture sessions; frame-size "
                       "features removed in F_strict)",
            "missing": "NaN -> training median (preprocess.json)",
            "timestamp_resolution": "not used (inter-packet time deltas removed in F_strict)",
            "features": names, "features_sha256": hashlib.sha256(json.dumps(names).encode()).hexdigest()}


def cmd_verify():
    # model library = the provisioned one (MODEL_LIB) ahead of anything else; gateway code from chain/
    sys.path[:0] = [str(MODEL_LIB), str(HERE)]
    import numpy as np
    import consistency_v5
    import formats_v2 as F2
    import formats_v6 as F6
    import p4common
    import provision_v6 as PV
    assert Path(p4common.__file__).resolve().parent == MODEL_LIB.resolve(), p4common.__file__
    mc = {f: sha((MODEL_LIB / f).read_bytes()) for f in ("p4common.py", "p4data.py", "p4models.py")}
    rec = json.loads((OUTD / "exports_v7.json").read_text())
    netcode = {f: sha((P4 / "train" / f).read_bytes()) for f in mc}
    run_code = json.loads(NETONLY_JSON.read_text())["code"]
    out = {"model_code": mc,
           "netonly_training_code_equals_model_code": {
               f: (run_code[f"train/{f}"]["sha256"] == mc[f]) for f in mc},
           "train_dir_code_equals_model_code": {f: netcode[f] == mc[f] for f in mc},
           "runtime_id_used": TEST_RUNTIME_ID + " (test id, as harness_v6_common's warm-up bundle; not a real runtime)"}
    scores = {"xiiotid_netonly": "netonly_scores_s28.npz", "cic2025": "cic_scores_s28.npz"}
    for rel in ("xiiotid_netonly", "cic2025"):
        src = DST[rel]
        names = [r["name"] for r in json.loads((src / "feature_schema.json").read_bytes())["raw_features"]]
        ex = PV.extractor_xiiotid(names) if rel == "xiiotid_netonly" else extractor_cic(names)
        dst = OUTD / "verify_v6" / rel
        _, h = PV.make_bundle_v6(src, dst, [TEST_RUNTIME_ID], REL_OUT[rel],
                                 note=f"VERIFICATION ONLY (v7 POST HOC stream-tau export {rel}); not registered",
                                 model_code=mc, extractor=ex)
        v, det = F6.verify_bundle_v6(dst, TEST_RUNTIME_ID, mc)
        exp = v.expected(det)
        cmp = F6.compare(F6.integrity_report(det, v), exp)
        m3 = json.loads((src / "manifest.json").read_bytes())
        # decisions of the verified detector on rows from the cache vs the analysis scores
        spec = {"xiiotid_netonly": ("x_iiotid", "B_noHostStats"), "cic2025": ("cic_iiot2025", "F_strict")}[rel]
        z = np.load(P4 / "train" / "cache" / f"{spec[0]}__{spec[1]}.npz", allow_pickle=False)
        F = z["features"].tolist()
        rng = np.random.default_rng(7)
        idx = np.sort(rng.choice(len(z["X"]), 3000, replace=False))
        Xs = z["X"][idx][:, [F.index(f) for f in names]].astype(np.float64)
        d, s = det.decide(Xs)
        ref = np.load(OUTD / "work" / scores[rel])["score"][idx]
        bad, _ = consistency_v5.ConsistencyCheck(v.relations, names)(Xs)
        nonfin, outside = F6.DomainCheck(v.domain, det.feature_schema)(Xs)
        out[rel] = {"v6_bundle_dir": str(dst.relative_to(P4)), "v6_manifest_sha256": h.hex(),
                    "verify_bundle_v6": "ok", "integrity_compare": cmp,
                    "tau_bits_served": F2.f32_hex(det.threshold),
                    "tau_f32_hex_export": m3["threshold"]["tau_f32_hex"],
                    "decide_sample_rows": int(len(idx)),
                    "decide_alarm_equals_score_gt_tau": bool(np.array_equal(d, (s > det.threshold).astype(np.int64))),
                    "max_abs_score_diff_vs_analysis_scores": float(np.abs(s.astype(np.float64) - ref).max()),
                    "alarm_agreement_with_analysis_scores": float((d == (ref > det.threshold)).mean()),
                    "relations_check_flagged_sample_rows": int(bad.sum()),
                    "domain_check_outside_sample_rows": int(outside.sum()),
                    "extractor": ex["name"]}
    out["tau_bits_check"] = {rel: out[rel]["tau_bits_served"] == out[rel]["tau_f32_hex_export"]
                             for rel in ("xiiotid_netonly", "cic2025")}
    (OUTD / "verify_v6_v7.json").write_text(json.dumps(out, indent=1))
    log(f"verify: {json.dumps({k: out[k]['verify_bundle_v6'] for k in ('xiiotid_netonly', 'cic2025')})} "
        f"tau bits {out['tau_bits_check']}")


if __name__ == "__main__":
    {"build": cmd_build, "verify": cmd_verify}[sys.argv[1]]()
