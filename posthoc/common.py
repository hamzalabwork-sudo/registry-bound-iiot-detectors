"""POST HOC (paper 4, revision round 1). Shared helpers for the post hoc analyses in paper4/posthoc/.

Nothing here changes the frozen pipeline: the frozen code in paper4/train/ and the audit code in paper4/data/ are
imported read-only (their functions are called, their files are never written). Outputs go to paper4/posthoc/out/.
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent            # paper4/posthoc
P4 = HERE.parent                                   # paper4
TRAIN = P4 / "train"
DATA = P4 / "data"
OUT = HERE / "out"
RES = TRAIN / "results_s28"
OUT.mkdir(exist_ok=True)
for p in (str(TRAIN), str(DATA)):
    if p not in sys.path:
        sys.path.insert(0, p)

import p4data  # noqa: E402  (frozen; read-only use)

DATASETS = p4data.DATASETS
SRC_OF = {k: (v["src"], v["variant"]) for k, v in DATASETS.items()}


PH_CACHE = HERE / "s28" / "cache"
_orig_cp = p4data.cache_path


def _cp(src, variant):
    if variant.endswith("__ph"):
        return PH_CACHE / f"{src}__{variant}.npz"
    return _orig_cp(src, variant)


def register_posthoc_keys():
    """POST HOC CIC IIoT 2025 split keys (posthoc/cic_splits.py), registered in this process only."""
    p4data.cache_path = _cp
    base = dict(p4data.DATASETS["cic2025"])
    p4data.DATASETS["cic2025_tblock"] = dict(base, variant="F_strict__ph", split="tblock", role="posthoc",
                                             parent="cic2025", note="POST HOC: time-blocked within each capture run")
    p4data.DATASETS["cic2025_dev"] = dict(base, variant="F_strict__ph", split="dev", role="posthoc",
                                          parent="cic2025", note="POST HOC: device-blocked per class")


def jdump(path, obj):
    Path(path).write_text(json.dumps(obj, indent=1, sort_keys=True, default=_jd), encoding="utf-8")


def _jd(o):
    if isinstance(o, np.integer):
        return int(o)
    if isinstance(o, np.floating):
        return float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, Path):
        return str(o)
    raise TypeError(type(o))


def row_hash(df):
    """Same row hash as data/audit.py::row_hash (pandas hash of the row values, index ignored)."""
    return pd.util.hash_pandas_object(df, index=False).to_numpy()


def rawmap_path(src, variant):
    return OUT / f"rawmap_{src}__{variant}.npz"


def build_rawmap(src, variant):
    """Map every RAW row of the audit variant to its clean vector (or to a removed label-conflict vector).

    Returns/stores:
      raw_row      raw CSV row id of each raw row of the variant (rows of dropped classes excluded)
      raw_label    multiclass label of the raw row; raw_fine: fine label (if the source has one); raw_time
      kind         0 = maps to a clean vector, 1 = maps to a removed conflict ("ambiguous") vector
      vid          clean: index into the cache order (train/cache/<src>__<variant>.npz rows);
                   ambiguous: index into the ambiguous-vector list (amb_*)
      amb_raw_row  a representative raw row of each ambiguous vector (its feature values = the vector)
      amb_X        feature values (variant feature order) of each ambiguous vector
    The hash is the audit's (pandas row hash over the kept features in the audit order)."""
    import datasets as dsmod   # paper4/data/datasets.py (frozen-in-practice audit loader, read-only)
    out = rawmap_path(src, variant)
    if out.exists():
        return dict(np.load(out, allow_pickle=False))
    sp = dsmod.SPECS[src]
    v = dsmod.VARIANTS[src][variant]
    cache = np.load(p4data.cache_path(src, variant), allow_pickle=False)
    feats = cache["features"].tolist()
    D = dsmod.load(src)
    multi = D["labels"][sp["multi"]].to_numpy(object)
    rows = ~np.isin(multi, v["drop_classes"])
    rid = np.flatnonzero(rows)
    Xv = D["X"].loc[rows, feats].reset_index(drop=True)
    h = row_hash(Xv)
    clean_rr = cache["raw_row"]
    pos = pd.Series(np.arange(len(rid)), index=rid)
    hc = h[pos.loc[clean_rr].to_numpy()]
    assert len(set(hc.tolist())) == len(hc), "clean hashes not unique"
    cmap = pd.Series(np.arange(len(hc)), index=hc)
    is_clean = pd.Index(hc).get_indexer(h)
    kind = np.where(is_clean >= 0, 0, 1).astype(np.int8)
    vid = is_clean.astype(np.int64)
    amb_h = h[kind == 1]
    uh, first = np.unique(amb_h, return_index=True)
    amb_idx_rows = np.flatnonzero(kind == 1)[first]
    amap = pd.Index(uh)
    vid[kind == 1] = amap.get_indexer(amb_h)
    res = {"raw_row": rid.astype(np.int64), "raw_label": multi[rows].astype(str), "kind": kind, "vid": vid,
           "amb_raw_row": rid[amb_idx_rows].astype(np.int64),
           "amb_X": Xv.iloc[amb_idx_rows].to_numpy(np.float64),
           "features": np.array(feats, dtype=str)}
    if sp.get("fine"):
        res["raw_fine"] = D["labels"][sp["fine"]].to_numpy(object)[rows].astype(str)
    if D["time"] is not None:
        res["raw_time"] = D["time"][rows].astype(np.float64)
    # sanity: every clean vector has >= 1 raw row and the raw labels of clean-mapped rows equal the clean label
    cnt = np.bincount(vid[kind == 0], minlength=len(hc))
    assert (cnt >= 1).all()
    lab_clean = cache["label"]
    assert (res["raw_label"][kind == 0] == lab_clean[vid[kind == 0]]).all()
    np.savez_compressed(out, **res)
    print("rawmap", src, variant, "raw rows", len(rid), "clean vectors", len(hc), "ambiguous vectors", len(uh),
          "ambiguous raw rows", int((kind == 1).sum()), flush=True)
    return res


def load_artifact(ds, task):
    """Exported (attested) release from train/results_s28/artifacts/<ds>/<task>: returns dict(net, prep, tau, manifest,
    summary). Files are hash-checked against the manifest before use."""
    import torch
    from p4common import load_safetensors, sha256_file
    from p4models import build
    d = RES / "artifacts" / ds / task
    man = json.loads((d / "manifest.json").read_bytes())
    assert sha256_file(d / "weights.safetensors") == man["weights"]["sha256"]
    assert sha256_file(d / "preprocess.json") == man["preprocess_sha256"]
    assert sha256_file(d / "feature_schema.json") == man["feature_schema_sha256"]
    schema = json.loads((d / "feature_schema.json").read_bytes())
    prep = p4data.Prep.from_params_doc(json.loads((d / "preprocess.json").read_bytes()), schema)
    a = man["architecture"]
    cfg = {k: (float(v) if k == "lr" else v) for k, v in a["config"].items()}
    net = build(a["name"], a["input_width"], a["n_outputs"], cfg)
    net.load_state_dict(load_safetensors(d / "weights.safetensors"))
    net.eval()
    torch.set_num_threads(4)
    tau = float(man["threshold"]["tau"]) if man.get("threshold") else None
    summ = json.loads((d / "metrics_summary.json").read_bytes())
    return {"net": net, "prep": prep, "tau": tau, "manifest": man, "summary": summ}


def art_logits(art, X):
    import torch
    from p4models import predict_logits
    return predict_logits(art["net"], art["prep"].transform(X), torch.device("cpu"))


def load_key(key, parts=("train", "val", "test")):
    """Frozen loader (train/p4data.load) for a registered dataset key."""
    return p4data.load(key, parts=parts)


def key_mask(key):
    """Boolean mask over the cache rows that the key uses (class filter / require_all_splits), plus split array."""
    spec = DATASETS[key]
    z = np.load(p4data.cache_path(spec["src"], spec["variant"]), allow_pickle=False)
    lab, s = z["label"], z[f"split_{spec['split']}"]
    keep = np.ones(len(lab), bool)
    if spec.get("classes"):
        keep &= np.isin(lab, spec["classes"])
    if spec.get("require_all_splits"):
        ok = [c for c in np.unique(lab[keep]) if all(((lab == c) & (s == i)).any() for i in range(3))]
        keep &= np.isin(lab, ok)
    return keep, s, lab
