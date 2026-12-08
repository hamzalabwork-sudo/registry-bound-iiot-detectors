"""Bundle format "p4-model-manifest/6": the v5 format (data only; extractor, relations, policy, model_code, runtime
compatibility set) with ONE change of meaning (round-5 R3 M1, R8 M3):

  runtime.compatible   approver-signed list of RUNTIME IDS as recomputed by launch_v6.runtime_id() from the lock
                       entries the launcher enforces (not the v5 runtime-document hash stored in a MAC'd lock);
  model_code           compared with the hashes of the model-library source the verifying finder executed
                       (launch_v6.model_code_of(lock)), not with a stored lock field.
The policy keeps the v5 fields; bounded = serve the last verified release (degraded flag) while the PERSISTED offline
budget lasts (gateway_v6). SUSPECT no longer exists.
"""
import hashlib
import json
from pathlib import Path

import formats_v5 as F5
from formats_v2 import BundleError, canon, compare, graph_sha256, hook_census, integrity_report, rule_of, sha  # noqa
from formats_v4 import MODEL_CODE, DomainCheck, model_modules  # noqa: F401
from formats_v5 import (DEFAULT_POLICY_V5, EXTRACTOR_KEYS, VerifiedV5, bundle_files, check_files_v5,  # noqa: F401
                        check_policy, effective_policy, extra_files, extractor_sha256, globals_fingerprint)

SCHEMA_V6 = "p4-model-manifest/6"


def _check_manifest(m):
    if m.get("manifest_schema") != SCHEMA_V6:
        raise BundleError("MANIFEST_INVALID", f"schema {m.get('manifest_schema')!r}")
    m5 = dict(m, manifest_schema=F5.SCHEMA_V5)
    F5._check_manifest(m5)


def read_manifest_v6(d):
    raw = (Path(d) / "manifest.json").read_bytes()
    m = json.loads(raw)
    if canon(m) != raw:
        raise BundleError("MANIFEST_INVALID", "not canonical JSON")
    _check_manifest(m)
    return m, hashlib.sha256(raw).digest()


def verify_bundle_v6(d, runtime_id, model_code_enforced, blobs_in=None):
    if blobs_in is not None:
        raw = blobs_in["manifest.json"]
        m = json.loads(raw)
        if canon(m) != raw:
            raise BundleError("MANIFEST_INVALID", "memory copy")
        _check_manifest(m)
        mh = hashlib.sha256(raw).digest()
    else:
        m, mh = read_manifest_v6(d)
    rule, tau = rule_of(m)
    check_policy({**DEFAULT_POLICY_V5, **m["policy"]})
    if runtime_id not in m["runtime"].get("compatible", []):
        raise BundleError("RUNTIME_MISMATCH", "the release does not list this gateway's RECOMPUTED runtime id")
    for f in MODEL_CODE:
        if m["model_code"][f] != (model_code_enforced or {}).get(f):
            raise BundleError("MODEL_CODE_MISMATCH", f)
    blobs = check_files_v5(d, m, blobs_in)
    blobs["manifest.json"] = blobs_in["manifest.json"] if blobs_in is not None else (Path(d) / "manifest.json").read_bytes()
    mods = model_modules()
    v = VerifiedV5(d, m, mh, blobs, mods, rule, tau)
    try:
        det = v.build()
    except Exception as ex:  # noqa: BLE001
        raise BundleError("LOAD_ERROR", f"{type(ex).__name__}: {str(ex)[:80]}") from None
    if graph_sha256(det.model) != m["graph_sha256"]:
        raise BundleError("GRAPH_MISMATCH", "built module graph differs from graph_sha256")
    if sha(mods[0].safetensors_bytes(det.model.state_dict())) != m["weights"]["sha256"]:
        raise BundleError("WEIGHTS_HASH_MISMATCH")
    if hook_census(det.model) != (0, 0):
        raise BundleError("HOOK_PRESENT", str(hook_census(det.model)))
    return v, det


def make_v6_manifest(m3, compatible, model_code_sha256, extractor, relations_sha, policy=None, note=""):
    m = F5.make_v5_manifest(m3, compatible, model_code_sha256, extractor, relations_sha, policy, note)
    m["manifest_schema"] = SCHEMA_V6
    m["runtime"]["note"] = "approver-signed runtime ids (launch_v6.runtime_id of the enforced lock)"
    m["conversion"]["by"] = "paper4/chain/formats_v6.py"
    return m
