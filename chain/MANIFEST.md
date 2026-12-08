# Model manifest, schema `p4-manifest/1`

Defined here because `paper4/train/` did not exist when the attestation layer was built
(2026-12-01). The training pipeline should emit one manifest per (dataset, model, seed, task)
release in this format; `manifest.py` has the reference implementation (`build_manifest`,
`manifest_hash`, `state_dict_sha256`, `obj_sha256`). If train/ needs a different field, add it
under `extra` (hashed like everything else) rather than changing the required fields.

## What goes on chain

Only `manifest_hash = SHA-256(canonical_json(manifest))` (bytes32) and the gateway key
`SHA-256(UTF-8 gateway_id)` (bytes32), plus version and expiry. The manifest itself, the model
and its evidence stay off chain.

Canonical JSON: `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
allow_nan=False)` encoded as UTF-8. Floats are written with Python's shortest round-trip repr;
NaN and Inf are rejected. The threshold is stored as a **string** (repr of the float64) so that
other languages hash exactly the same bytes.

## Fields (all required unless marked optional)

| field | type | meaning | checked by the loader |
|---|---|---|---|
| `schema` | `"p4-manifest/1"` | format version | yes (structure) |
| `gateway_id` | string, e.g. `"site-A/gw-01"` | the gateway/site this release is for | yes, must equal the loader's id |
| `version` | int > 0 | must equal the registered version; strictly increasing per gateway on chain | via the hash |
| `dataset` | string | dataset / variant the model was trained on (e.g. `edge_iiotset_B_aligned_noIDcounters`) | via the hash |
| `created_utc` | ISO-8601 string | build time | via the hash |
| `model.name` | string | e.g. `cnn_bilstm_seed3_multiclass` | via the hash |
| `model.arch` | string | key of the architecture registry the loader builds (`models.ARCHS`) | yes (builds it) |
| `model.arch_kwargs` | object | constructor arguments | yes (builds it) |
| `model.format` | `"torch-state-dict"` | file format (`torch.save(model.state_dict())`, loaded with `weights_only=True`) | via the hash |
| `model.file` | string | file name next to the manifest | yes |
| `model.file_sha256` | hex | SHA-256 of the model file bytes | yes, **before** deserialising |
| `model.weights_sha256` | hex | in-memory weights hash, see below | yes, after loading and at every re-verification |
| `feature_schema_sha256` | hex | `SHA-256(canonical_json(feature_schema.json))`: ordered feature names, dtype, label definition | yes, at load and in memory |
| `preprocessing_sha256` | hex | `SHA-256(canonical_json(preprocessing.json))`: scaler kind, mean, std (or min/max), encoders | yes, at load and in memory (arrays actually used) |
| `threshold.value` | string (float repr) | alarm threshold on the attack score (`alarm iff score >= t`) | yes, the detector's threshold must equal it, at load and in memory |
| `threshold.rule` | string | how it was calibrated (e.g. `NP: FPR <= 1% on the validation split`) | via the hash |
| `metrics_sha256` | hex | `SHA-256(canonical_json(metrics.json))`: the evaluation evidence the approvers signed off | evidence only |
| `data_split_sha256` | hex | SHA-256 of the split definition file (row indices / ids per split) | evidence only |
| `extra` | object, optional | anything else (training config hash, git commit, OpenTimestamps receipt id, ...) | via the hash |

### In-memory weights hash (`state_dict_sha256`)

For every entry of `model.state_dict()` in **sorted key order**: the key (UTF-8), `str(dtype)`,
`str(tuple(shape))`, and the raw contiguous CPU bytes of the tensor (`bfloat16` hashed as its
16-bit words). Parameters and buffers (e.g. BatchNorm running statistics) are all included. This
is independent of the file container, so it can be recomputed from the running model during a
session.

## Bundle layout on the gateway

```
<bundle>/manifest.json
<bundle>/model.pt               (model.file)
<bundle>/feature_schema.json
<bundle>/preprocessing.json
```
`metrics.json` and the split file stay with the approvers (only their hashes are in the manifest).

## Example (placeholder release, `dev_artifacts/gw01_v1/manifest.json`)

```json
{
 "created_utc": "2026-12-01T00:00:00Z",
 "data_split_sha256": "78fc9ef4...",
 "dataset": "synthetic-dev (placeholder)",
 "feature_schema_sha256": "238b2b06...",
 "gateway_id": "site-A/gw-01",
 "metrics_sha256": "75ce103b...",
 "model": {"arch": "mlp", "arch_kwargs": {"d_in": 20, "depth": 2, "hidden": 64}, "file": "model.pt",
           "file_sha256": "e09b1a51...", "format": "torch-state-dict", "name": "gw01_v1",
           "weights_sha256": "44f5b089..."},
 "preprocessing_sha256": "d1b64f54...",
 "schema": "p4-manifest/1",
 "threshold": {"rule": "score>=t; t = (1-0.01) quantile of benign validation scores",
               "value": "0.9602652192115784"},
 "version": 1
}
```

## For paper4/train/ (to do when the real models exist)

1. Add the five architectures (CNN, LSTM, BiLSTM, CNN-BiLSTM, Transformer) to `models.ARCHS`
   (or point the loader at train/'s model module) with constructor kwargs that round-trip through JSON.
2. Save `state_dict()` (not pickled modules), feature schema, preprocessing (as JSON with float64
   lists), metrics and split files, then call `manifest.build_manifest(...)`.
3. The threshold must be the float the detector compares with; write it with `threshold_str`.
