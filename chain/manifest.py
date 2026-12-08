"""Model manifest (schema p4-manifest/1, see MANIFEST.md): canonical JSON + SHA-256 helpers.

The registry stores only manifest_hash = SHA-256(canonical_json(manifest)). The manifest pins
everything the gateway executes or that the approvers relied on:

  model.file_sha256       SHA-256 of the model file bytes (checked before deserialising)
  model.weights_sha256    SHA-256 over the in-memory state dict (canonical, format independent;
                          re-checked during a session to catch in-memory tampering)
  feature_schema_sha256   SHA-256(canonical_json(feature schema object))
  preprocessing_sha256    SHA-256(canonical_json(preprocessing object))  (e.g. scaler mean/std)
  threshold.value         decimal string, Python repr of the float64 the detector compares with
  metrics_sha256          SHA-256(canonical_json(evaluation metrics))     (evidence, not executed)
  data_split_sha256       SHA-256 of the split definition (indices file)  (evidence, not executed)
"""
import hashlib
import json
from pathlib import Path

SCHEMA = "p4-manifest/1"
REQUIRED = ("schema", "gateway_id", "version", "model", "feature_schema_sha256", "preprocessing_sha256",
            "threshold", "metrics_sha256", "data_split_sha256")


def canonical_json(obj) -> bytes:
    """Sorted keys, no whitespace, UTF-8, floats as Python repr (shortest round-trip); NaN/Inf refused."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def obj_sha256(obj) -> str:
    return sha256_hex(canonical_json(obj))


def file_sha256(path, chunk=1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def state_dict_sha256(model_or_sd) -> str:
    """Canonical in-memory weights hash: for every entry in sorted key order, the key, dtype, shape
    and the raw little-endian contiguous CPU bytes (parameters and buffers)."""
    sd = model_or_sd.state_dict() if hasattr(model_or_sd, "state_dict") else model_or_sd
    h = hashlib.sha256()
    for k in sorted(sd):
        t = sd[k].detach().cpu().contiguous()
        h.update(k.encode())
        h.update(str(t.dtype).encode())
        h.update(str(tuple(t.shape)).encode())
        if str(t.dtype) == "torch.bfloat16":          # no numpy bfloat16: hash the raw 16-bit words
            import torch
            t = t.view(torch.int16)
        h.update(t.numpy().tobytes())
    return h.hexdigest()


def manifest_hash(manifest) -> bytes:
    """bytes32 value registered on chain / in the signed log."""
    return hashlib.sha256(canonical_json(manifest)).digest()


def gateway_key(gateway_id: str) -> bytes:
    """bytes32 gateway identifier used by the registry: SHA-256 of the UTF-8 gateway id string."""
    return hashlib.sha256(gateway_id.encode("utf-8")).digest()


def threshold_str(x: float) -> str:
    return repr(float(x))


def build_manifest(*, gateway_id, version, model_name, arch, arch_kwargs, model_file, weights_sha256,
                   feature_schema, preprocessing, threshold, threshold_rule, metrics, data_split_sha256,
                   dataset, created_utc, extra=None):
    m = {
        "schema": SCHEMA,
        "gateway_id": gateway_id,
        "version": int(version),
        "dataset": dataset,
        "created_utc": created_utc,
        "model": {"name": model_name, "arch": arch, "arch_kwargs": arch_kwargs, "format": "torch-state-dict",
                  "file": Path(model_file).name, "file_sha256": file_sha256(model_file),
                  "weights_sha256": weights_sha256},
        "feature_schema_sha256": obj_sha256(feature_schema),
        "preprocessing_sha256": obj_sha256(preprocessing),
        "threshold": {"value": threshold_str(threshold), "rule": threshold_rule},
        "metrics_sha256": obj_sha256(metrics),
        "data_split_sha256": data_split_sha256,
    }
    if extra:
        m["extra"] = extra
    return m


def validate(m) -> list:
    """Structural check; returns a list of problems (empty = ok)."""
    errs = [f"missing {k}" for k in REQUIRED if k not in m]
    if m.get("schema") != SCHEMA:
        errs.append(f"schema {m.get('schema')!r} != {SCHEMA}")
    mod = m.get("model", {})
    for k in ("arch", "file", "file_sha256", "weights_sha256"):
        if k not in mod:
            errs.append(f"missing model.{k}")
    try:
        float(m["threshold"]["value"])
    except Exception:  # noqa: BLE001
        errs.append("threshold.value not a decimal string")
    return errs


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, indent=1, sort_keys=True))
