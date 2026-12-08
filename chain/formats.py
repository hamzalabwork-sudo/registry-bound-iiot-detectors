"""Bundle formats the gateway loader understands (selected by the manifest's schema field).

  DevFormat    "p4-manifest/1"        placeholder releases of this directory (MANIFEST.md)
  TrainFormat  "p4-model-manifest/1"  the attested artefact exported by paper4/train/export_artifact.py
                                      (PROTOCOL_P4.md sec. 9): weights.safetensors (canonical), preprocess.json,
                                      feature_schema.json, manifest.json (canonical bytes); the value registered
                                      on chain is SHA-256(manifest.json bytes) = manifest.sha256

Each format implements the same steps, in verify-before-deserialise order:
  read_manifest(d)            -> (manifest dict, manifest hash bytes32, problem or None)
  gateway_problem(m, gw_id)   -> code or None (TrainFormat: None; the gateway binding is the registry entry)
  check_files(d, m)           -> (code or None, aux): hashes every file against the manifest, nothing parsed
                                 beyond JSON; aux keeps the verified bytes/objects
  build(m, aux, state=None)   -> detector (deserialises the verified bytes; `state` = snapshot for a restore)
  integrity(det, m, aux)      -> code or None: what is IN MEMORY now still matches the manifest
                                 (weights, threshold, preprocessing parameters, feature schema)
  weights_digest(det)         -> hex digest compared with the manifest at load
"""
import copy
import hashlib
import io
import json
import struct
import sys
from pathlib import Path

import numpy as np
import torch

from manifest import SCHEMA as DEV_SCHEMA, manifest_hash, obj_sha256, sha256_hex, state_dict_sha256, validate
from models import Detector, build as build_dev

TRAIN_DIR = Path(__file__).resolve().parent.parent / "train"
TRAIN_SCHEMA = "p4-model-manifest/1"


def _sha(b):
    return hashlib.sha256(b).hexdigest()


# ============================================================================ dev placeholder format
class DevFormat:
    name = DEV_SCHEMA

    @staticmethod
    def read_manifest(d):
        raw = (Path(d) / "manifest.json").read_bytes()
        m = json.loads(raw)
        problems = validate(m)
        return m, manifest_hash(m), ("; ".join(problems) if problems else None)

    @staticmethod
    def hash_obj(m):
        return manifest_hash(m)

    @staticmethod
    def gateway_problem(m, gateway_id):
        return None if m["gateway_id"] == gateway_id else "WRONG_GATEWAY"

    @staticmethod
    def check_files(d, m):
        d = Path(d)
        try:
            blob = (d / m["model"]["file"]).read_bytes()
        except OSError:
            return "MODEL_FILE_MISSING", None
        if sha256_hex(blob) != m["model"]["file_sha256"]:
            return "FILE_HASH_MISMATCH", None
        try:
            schema = json.loads((d / "feature_schema.json").read_text(encoding="utf-8"))
            pre = json.loads((d / "preprocessing.json").read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return "AUX_FILE_INVALID", None
        if obj_sha256(schema) != m["feature_schema_sha256"]:
            return "SCHEMA_HASH_MISMATCH", None
        if obj_sha256(pre) != m["preprocessing_sha256"]:
            return "PREPROC_HASH_MISMATCH", None
        return None, {"blob": blob, "schema": schema, "pre": pre, "file": d / m["model"]["file"],
                      "file_sha256": m["model"]["file_sha256"]}

    @staticmethod
    def build(m, aux, state=None):
        sd = state if state is not None else torch.load(io.BytesIO(aux["blob"]), weights_only=True, map_location="cpu")
        model = build_dev(m["model"]["arch"], m["model"]["arch_kwargs"])
        model.load_state_dict({k: v.clone() for k, v in sd.items()}, strict=True)
        return Detector(model, float(m["threshold"]["value"]), copy.deepcopy(aux["pre"]), copy.deepcopy(aux["schema"]))

    @staticmethod
    def weights_digest(det):
        return state_dict_sha256(det.model)

    @staticmethod
    def expected_weights(m):
        return m["model"]["weights_sha256"]

    @staticmethod
    def integrity(det, m, aux):
        if det.threshold != float(m["threshold"]["value"]):
            return "THRESHOLD_MISMATCH"
        if obj_sha256(det.effective_preprocessing()) != m["preprocessing_sha256"]:
            return "PREPROC_MEMORY_TAMPERED"
        if obj_sha256(det.feature_schema) != m["feature_schema_sha256"]:
            return "SCHEMA_MEMORY_TAMPERED"
        if state_dict_sha256(det.model) != m["model"]["weights_sha256"]:
            return "WEIGHTS_MEMORY_TAMPERED"
        return None

    @staticmethod
    def snapshot_digest(snap):
        return state_dict_sha256(snap)


# ============================================================================ paper4/train artefact format
def _train_modules():
    if str(TRAIN_DIR) not in sys.path:
        sys.path.insert(0, str(TRAIN_DIR))
    import p4common
    import p4data
    import p4models
    return p4common, p4data, p4models


def _safetensors_from_bytes(raw):
    """Same parser as train/p4common.load_safetensors, but on the bytes that were hashed (no re-read)."""
    p4common, _, _ = _train_modules()
    n = struct.unpack("<Q", raw[:8])[0]
    header = json.loads(raw[8:8 + n].decode("utf-8"))
    base, out = 8 + n, {}
    for k, v in header.items():
        if k == "__metadata__":
            continue
        a, b = v["data_offsets"]
        arr = np.frombuffer(raw[base + a:base + b], dtype=p4common._DT_INV[v["dtype"]]).reshape(v["shape"]).copy()
        out[k] = torch.from_numpy(arr)
    return out


class TrainDetector:
    """Executes a train/ artefact like the protocol: binary alarm iff logit[1] - logit[0] > tau (float32);
    multiclass = argmax (no threshold)."""

    def __init__(self, net, prep, tau, task, schema_doc):
        self.model, self.prep, self.task = net.eval(), prep, task
        self.threshold = None if tau is None else float(tau)
        self.feature_schema = schema_doc

    @torch.inference_mode()
    def logits(self, X_raw):
        z = self.prep.transform(np.asarray(X_raw, dtype=np.float64))
        return self.model(torch.as_tensor(z)).float().numpy()

    def predict(self, X_raw):
        lg = self.logits(X_raw)
        if self.task == "binary":
            s = (lg[:, 1] - lg[:, 0]).astype(np.float32)
            return (s > np.float32(self.threshold)).astype(np.int64)
        return lg.argmax(1)


class TrainFormat:
    name = TRAIN_SCHEMA

    @staticmethod
    def read_manifest(d):
        p4common, _, _ = _train_modules()
        raw = (Path(d) / "manifest.json").read_bytes()
        m = json.loads(raw)
        if p4common.canon_bytes(m) != raw:
            return m, hashlib.sha256(raw).digest(), "manifest.json is not canonical JSON"
        for k in ("weights", "architecture", "feature_schema_sha256", "preprocess_sha256", "task"):
            if k not in m:
                return m, hashlib.sha256(raw).digest(), f"missing {k}"
        return m, hashlib.sha256(raw).digest(), None

    @staticmethod
    def hash_obj(m):
        p4common, _, _ = _train_modules()
        return hashlib.sha256(p4common.canon_bytes(m)).digest()

    @staticmethod
    def gateway_problem(m, gateway_id):
        return None          # the train manifest identifies the model; the registry binds it to a gateway

    @staticmethod
    def check_files(d, m):
        d = Path(d)
        try:
            blob = (d / m["weights"]["file"]).read_bytes()
            sch_raw = (d / "feature_schema.json").read_bytes()
            pre_raw = (d / "preprocess.json").read_bytes()
        except OSError:
            return "MODEL_FILE_MISSING", None
        if _sha(blob) != m["weights"]["sha256"]:
            return "FILE_HASH_MISMATCH", None
        if _sha(sch_raw) != m["feature_schema_sha256"]:
            return "SCHEMA_HASH_MISMATCH", None
        if _sha(pre_raw) != m["preprocess_sha256"]:
            return "PREPROC_HASH_MISMATCH", None
        return None, {"blob": blob, "schema": json.loads(sch_raw), "pre": json.loads(pre_raw),
                      "file": d / m["weights"]["file"], "file_sha256": m["weights"]["sha256"]}

    @staticmethod
    def build(m, aux, state=None):
        _, p4data, p4models = _train_modules()
        arch = m["architecture"]
        cfg = {k: (float(v) if k == "lr" else v) for k, v in arch["config"].items()}
        net = p4models.build(arch["name"], arch["input_width"], arch["n_outputs"], cfg)
        sd = state if state is not None else _safetensors_from_bytes(aux["blob"])
        net.load_state_dict({k: v.clone() for k, v in sd.items()}, strict=True)
        prep = p4data.Prep.from_params_doc(copy.deepcopy(aux["pre"]), copy.deepcopy(aux["schema"]))
        tau = None if m.get("threshold") is None else float(m["threshold"]["tau"])
        return TrainDetector(net, prep, tau, m["task"], copy.deepcopy(aux["schema"]))

    @staticmethod
    def weights_digest(det):
        p4common, _, _ = _train_modules()
        return _sha(p4common.safetensors_bytes(det.model.state_dict()))

    @staticmethod
    def expected_weights(m):
        return m["weights"]["sha256"]

    @staticmethod
    def integrity(det, m, aux):
        p4common, _, _ = _train_modules()
        tau = None if m.get("threshold") is None else float(m["threshold"]["tau"])
        if det.threshold != tau:
            return "THRESHOLD_MISMATCH"
        if _sha(p4common.canon_bytes(det.prep.params_doc())) != m["preprocess_sha256"]:
            return "PREPROC_MEMORY_TAMPERED"
        if _sha(p4common.canon_bytes(det.feature_schema)) != m["feature_schema_sha256"]:
            return "SCHEMA_MEMORY_TAMPERED"
        if _sha(p4common.safetensors_bytes(det.model.state_dict())) != m["weights"]["sha256"]:
            return "WEIGHTS_MEMORY_TAMPERED"
        return None

    @staticmethod
    def snapshot_digest(snap):
        p4common, _, _ = _train_modules()
        return _sha(p4common.safetensors_bytes(snap))


FORMATS = {DevFormat.name: DevFormat, TrainFormat.name: TrainFormat}


def detect_format(d):
    m = json.loads((Path(d) / "manifest.json").read_bytes())
    key = m.get("schema") or m.get("manifest_schema")
    if key not in FORMATS:
        raise ValueError(f"unknown manifest schema {key!r}")
    return FORMATS[key]
