"""Converts registered v1 artefacts ("p4-model-manifest/1") into v2 bundles ("p4-model-manifest/2", formats_v2.py).

  python convert_v2.py vocab            recover the categorical vocabularies from the raw CSVs (paper4/data) and verify
                                        them against the category codes in train/cache (all rows of each variant)
  python convert_v2.py artefacts        the six official artefacts -> runs/v2/artefacts_v2/<ds>/<task>/
  python convert_v2.py bundle <v1_dir> <out_dir> <ds>      any other v1 bundle (harness bundles)

The ORIGINAL v1 manifests are untouched and remain the registered v1 releases (PureChain v1 registry
0x240F...5Ce9, RESULTS_P5.md); every v2 manifest records its v1 hash in `v1_manifest_sha256` and is a new release.
Vocabulary: datasets.py codes a text column with pd.factorize over the canonicalised tokens of the whole raw CSV
(first-appearance order); the factorize table itself was not saved. It is rebuilt here with the same token rules
(strip, missing tokens -> NaN, TRUE/FALSE -> 1/0, numbers -> repr(float)), and accepted only if the rebuilt codes
equal the cached codes on every row of the materialised variant (train/cache/<src>__<variant>.npz).
"""
import json
import shutil
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
P4 = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(P4 / "train"))
sys.path.insert(0, str(P4 / "data"))
import formats_v2 as F  # noqa: E402

V2 = HERE / "runs" / "v2"
VOCAB_DIR = V2 / "vocab"
OUT_ART = V2 / "artefacts_v2"
ART_V1 = P4 / "train" / "results_s28" / "artifacts"
DS = {"xiiotid": "x_iiotid", "edge8": "edge_iiotset", "cic2025": "cic_iiot2025"}


def canon_bytes(o):
    import p4common
    return p4common.canon_bytes(o)


# ============================================================================ vocabulary
def rebuild_vocab(ds):
    import datasets as D
    import p4data
    spec = p4data.DATASETS[ds]
    z = np.load(p4data.cache_path(spec["src"], spec["variant"]), allow_pickle=False)
    feats, kinds = z["features"].tolist(), z["kinds"].tolist()
    cats = [f for f, k in zip(feats, kinds) if k == "categorical"]
    sp = D.SPECS[spec["src"]]
    paths = sp["path"] if isinstance(sp["path"], list) else [sp["path"]]
    header = [c.strip() for c in pd.read_csv(paths[0], nrows=0, dtype=str).columns]
    raw_cols = {c: pd.read_csv(paths[0], nrows=0, dtype=str).columns[header.index(c)] for c in cats}
    toks = {c: [] for c in cats}
    for p in paths:
        for ch in pd.read_csv(p, chunksize=400_000, dtype=str, keep_default_na=False, na_filter=False,
                              usecols=list(raw_cols.values()), low_memory=False):
            ch.columns = [str(c).strip() for c in ch.columns]
            for c in cats:
                tok = ch[c].str.strip()
                miss = tok.isin(D.MISSING)
                tok2 = tok.replace(D.BOOL)
                toks[c].append(D._canon(tok2.where(~miss, "")).to_numpy(object))
    out, checks = {}, {}
    rr = z["raw_row"]
    for c in cats:
        sv = pd.Series(np.concatenate(toks[c]))
        codes, uniq = pd.factorize(sv.where(sv != "", None), use_na_sentinel=True)
        rebuilt = np.where(codes < 0, np.nan, codes).astype(np.float64)[rr]
        cached = z["X"][:, feats.index(c)].astype(np.float64)
        same = bool(np.array_equal(rebuilt, cached, equal_nan=True))
        checks[c] = {"rows_compared": int(len(rr)), "codes_equal_cached": same, "n_levels": int(len(uniq))}
        if not same:
            raise RuntimeError(f"{ds}/{c}: rebuilt codes differ from the cached codes")
        out[c] = {"codes": [str(u) for u in uniq]}
    doc = {"schema": "p4-vocabulary/1", "dataset": ds,
           "rule": "pd.factorize (first appearance over the raw CSV) of tokens: strip; missing tokens -> NaN; "
                   "TRUE/FALSE -> 1/0; numeric -> repr(float); code i = codes[i]",
           "features": out}
    VOCAB_DIR.mkdir(parents=True, exist_ok=True)
    (VOCAB_DIR / f"{ds}.json").write_bytes(canon_bytes(doc))
    (VOCAB_DIR / f"{ds}_check.json").write_text(json.dumps(checks, indent=1))
    print(ds, checks, flush=True)
    return doc


def input_domain(ds):
    import p4common
    import p4data
    D = p4data.load(ds, parts=("train",))
    X, feats, kinds = D["X_train"], D["features"], D["kinds"]
    rows = {}
    for j, (f, k) in enumerate(zip(feats, kinds)):
        x = X[:, j]
        x = x[np.isfinite(x)]
        if k == "categorical":
            rows[f] = {"kind": k, "levels": [p4common.fstr(v) for v in np.unique(x)]}
        else:
            rows[f] = {"kind": k, "min": p4common.fstr(float(x.min())) if len(x) else None,
                       "max": p4common.fstr(float(x.max())) if len(x) else None, "n_unique": int(len(np.unique(x)))}
    return {"schema": "p4-input-domain/1", "dataset": ds, "split": "train", "features": rows}


# ============================================================================ bundle conversion
def convert(v1_dir, out, ds, vocab_doc, domain_doc, note):
    v1_dir, out = Path(v1_dir), Path(out)
    m1raw = (v1_dir / "manifest.json").read_bytes()
    m = json.loads(m1raw)
    assert canon_bytes(m) == m1raw and m["manifest_schema"] == "p4-model-manifest/1"
    if out.exists():
        shutil.rmtree(out)
    (out / "code").mkdir(parents=True)
    for f in (m["weights"]["file"], "feature_schema.json", "preprocess.json"):
        shutil.copyfile(v1_dir / f, out / f)
    for f in ("split.json", "metrics_summary.json"):
        if (v1_dir / f).exists():
            shutil.copyfile(v1_dir / f, out / f)
    schema = json.loads((v1_dir / "feature_schema.json").read_bytes())
    cats = [r["name"] for r in schema["raw_features"] if r["kind"] == "categorical"]
    voc = {**vocab_doc, "features": {c: vocab_doc["features"][c] for c in cats}}
    (out / "vocabulary.json").write_bytes(canon_bytes(voc))
    (out / "input_domain.json").write_bytes(canon_bytes(domain_doc))
    code = {}
    for f in F.CODE_FILES:
        b = (P4 / "train" / f).read_bytes()
        (out / "code" / f).write_bytes(b)
        code[f] = b
    if F.code_sha256_bytes({"p4models.py": code["p4models.py"]}) != m["architecture"]["definition_sha256"]:
        raise RuntimeError("train/p4models.py differs from the definition hash in the v1 manifest")
    m2 = json.loads(m1raw)
    m2["manifest_schema"] = F.SCHEMA_V2
    m2["v1_manifest_sha256"] = F.sha(m1raw)
    m2["code"] = {"files": list(F.CODE_FILES), "file_sha256": {f: F.sha(b) for f, b in code.items()},
                  "preprocess_code_sha256": F.code_sha256_bytes({k: code[k] for k in ("p4common.py", "p4data.py")}),
                  "load": "executed from these verified bytes into private modules (formats_v2.load_code)"}
    m2["categorical_vocabulary_sha256"] = F.sha((out / "vocabulary.json").read_bytes())
    m2["input_domain_sha256"] = F.sha((out / "input_domain.json").read_bytes())
    if m["task"] == "binary":
        th = m["threshold"]
        m2["alarm_rule"] = {"task": "binary", "score": th["score"], "alarm": th["alarm"],
                            "tau_f32_hex": th["tau_f32_hex"]}
    else:
        m2["alarm_rule"] = {"task": "multiclass", "score": None, "alarm": None, "tau_f32_hex": None}
    m2["conversion"] = {"from": "p4-model-manifest/1", "by": "paper4/chain/convert_v2.py", "note": note}
    # graph hash of the model built from the verified code (eval mode)
    mods = F.load_code(code, out / "code")
    rule, tau = F.rule_of({**m2, "graph_sha256": "", "code": m2["code"]})
    v = F.Verified(out, {**m2, "graph_sha256": ""}, b"", {**{f"code/{k}": b for k, b in code.items()},
                                                          m["weights"]["file"]: (out / m["weights"]["file"]).read_bytes(),
                                                          "feature_schema.json": (out / "feature_schema.json").read_bytes(),
                                                          "preprocess.json": (out / "preprocess.json").read_bytes(),
                                                          "vocabulary.json": (out / "vocabulary.json").read_bytes()},
                   mods, rule, tau)
    m2["graph_sha256"] = F.graph_sha256(v.build().model)
    mb = canon_bytes(m2)
    (out / "manifest.json").write_bytes(mb)
    (out / "manifest.sha256").write_text(F.sha(mb))
    v2, det = F.verify_bundle(out)          # self-check through the loader's own path
    assert F.compare(F.integrity_report(det, v2), v2.expected()) is None
    return {"v1_manifest_sha256": F.sha(m1raw), "v2_manifest_sha256": F.sha(mb), "graph_sha256": m2["graph_sha256"],
            "categorical_features": cats}


def vocab_of(ds):
    p = VOCAB_DIR / f"{ds}.json"
    return json.loads(p.read_bytes()) if p.exists() else rebuild_vocab(ds)


def main():
    cmd = sys.argv[1]
    if cmd == "vocab":
        for ds in DS:
            rebuild_vocab(ds)
    elif cmd == "artefacts":
        rec = {"note": "The six v1 manifests remain the registered v1 releases (PureChain v1 registry, RESULTS_P5.md); "
                       "the v2 manifests below are new releases that add code/graph/vocabulary/alarm-rule binding.",
               "artefacts": {}}
        for ds in DS:
            voc, dom = vocab_of(ds), input_domain(ds)
            for task in ("binary", "multiclass"):
                r = convert(ART_V1 / ds / task, OUT_ART / ds / task, ds, voc, dom,
                            f"official artefact {ds}/{task}; v1 registered release unchanged")
                rec["artefacts"][f"{ds}/{task}"] = r
                print(ds, task, r["v1_manifest_sha256"][:12], "->", r["v2_manifest_sha256"][:12], flush=True)
        (OUT_ART / "conversion.json").write_text(json.dumps(rec, indent=1))
    elif cmd == "bundle":
        src, dst, ds = sys.argv[2], sys.argv[3], sys.argv[4]
        print(convert(src, dst, ds, vocab_of(ds), input_domain(ds), "harness bundle (not an official release)"))


if __name__ == "__main__":
    main()
