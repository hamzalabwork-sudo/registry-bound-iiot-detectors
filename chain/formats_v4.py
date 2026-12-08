"""Bundle format "p4-model-manifest/4": a DATA-ONLY release (round-3 triage C3).

A v4 bundle carries no executable code:
  manifest.json                         canonical JSON; H = SHA-256(bytes) is what the registry stores
  weights.safetensors                   parameters (parsed from bytes; no pickle)
  feature_schema.json, preprocess.json, vocabulary.json, input_domain.json      parameters of the fixed pipeline
The model ARCHITECTURE and PREPROCESSING code (p4models.py, p4data.py, p4common.py) is part of the approved runtime
image: it is installed with the gateway, listed in the MAC-protected runtime lock, checked before import by
boot_v4.py and imported normally. The manifest binds
  model_code   {file: sha256} of those three files       -> must equal the installed files (MODEL_CODE_MISMATCH)
  runtime      {sha256} of the approved runtime document  -> must equal the provisioned image's (RUNTIME_MISMATCH)
  policy       as v3 (+ enforce_input_domain)
A manifest that names code files (a "code" block) is invalid (BUNDLE_CODE_NOT_ALLOWED); files in the bundle
directory that the manifest does not name are never read (reported as BUNDLE_EXTRA_FILE). Nothing from the bundle
is ever executed.
"""
import hashlib
import json
import os
from pathlib import Path

import numpy as np

import formats_v2 as F2
from formats_v2 import BundleError, Verified, canon, compare, graph_sha256, hook_census, integrity_report, rule_of, sha  # noqa: F401
from formats_v3 import DEFAULT_POLICY as DEFAULT_POLICY_V3
from formats_v3 import LIMITS, STRICTER, closure_files, hash_file, resolve, runtime_roots  # noqa: F401

SCHEMA_V4 = "p4-model-manifest/4"
MODEL_CODE = ("p4common.py", "p4data.py", "p4models.py")
DATA_FILES = ("feature_schema.json", "preprocess.json", "vocabulary.json", "input_domain.json")
DEFAULT_POLICY = {**DEFAULT_POLICY_V3, "enforce_input_domain": True}


# ============================================================================ policy (v3 rules + one flag)
def check_policy(p):
    if p.get("mode") not in ("supervisor_serves", "worker"):
        raise BundleError("POLICY_INVALID", f"mode {p.get('mode')!r}")
    if p.get("on_failure") not in ("degraded", "fail_closed"):
        raise BundleError("POLICY_INVALID", f"on_failure {p.get('on_failure')!r}")
    for k, (lo, hi) in LIMITS.items():
        v = p.get(k)
        if not isinstance(v, (int, float)) or isinstance(v, bool) or not lo <= v <= hi:
            raise BundleError("POLICY_INVALID", f"{k}={v!r}")
    if not isinstance(p.get("enforce_input_domain"), bool):
        raise BundleError("POLICY_INVALID", "enforce_input_domain")
    if p["mode"] == "worker" and p["audit_fraction"] <= 0:
        raise BundleError("POLICY_INVALID", "worker mode needs audit_fraction > 0")
    return p


def effective_policy(manifest_policy, local=None):
    p = dict(DEFAULT_POLICY)
    p.update(manifest_policy or {})
    check_policy(p)
    ignored = {}
    for k, v in (local or {}).items():
        if k in STRICTER:
            s = STRICTER[k](p[k], v)
            if s != p[k]:
                p[k] = s
            elif v != p[k]:
                ignored[k] = v
        elif k == "on_failure":
            if v == "fail_closed":
                p[k] = v
            elif v != p[k]:
                ignored[k] = v
        elif k == "mode":
            if v == "supervisor_serves":
                p[k] = v
            elif v != p[k]:
                ignored[k] = v
        elif k == "enforce_input_domain":
            if v is True:
                p[k] = True
            elif v != p[k]:
                ignored[k] = v
        else:
            ignored[k] = v
    return p, ignored


# ============================================================================ manifest / bundle
def read_manifest_v4(d):
    raw = (Path(d) / "manifest.json").read_bytes()
    m = json.loads(raw)
    if canon(m) != raw:
        raise BundleError("MANIFEST_INVALID", "not canonical JSON")
    if m.get("manifest_schema") != SCHEMA_V4:
        raise BundleError("MANIFEST_INVALID", f"schema {m.get('manifest_schema')!r}")
    if "code" in m:
        raise BundleError("BUNDLE_CODE_NOT_ALLOWED", "a v4 manifest must not name code files")
    for k in ("weights", "architecture", "feature_schema_sha256", "preprocess_sha256", "task", "graph_sha256",
              "categorical_vocabulary_sha256", "input_domain_sha256", "alarm_rule", "policy", "runtime", "model_code"):
        if k not in m:
            raise BundleError("MANIFEST_INVALID", f"missing {k}")
    if sorted(m["model_code"]) != sorted(MODEL_CODE):
        raise BundleError("MANIFEST_INVALID", "model_code must list exactly the runtime's model library")
    return m, hashlib.sha256(raw).digest()


def bundle_files(m):
    want = {m["weights"]["file"]: m["weights"]["sha256"], "feature_schema.json": m["feature_schema_sha256"],
            "preprocess.json": m["preprocess_sha256"], "vocabulary.json": m["categorical_vocabulary_sha256"],
            "input_domain.json": m["input_domain_sha256"]}
    for f in want:
        if f.endswith((".py", ".pyc", ".pyd", ".dll", ".so", ".pth")) or "/" in f or "\\" in f:
            raise BundleError("BUNDLE_CODE_NOT_ALLOWED", f)
    return want


def check_files_v4(d, m, blobs_in=None):
    blobs = {}
    for f, h in bundle_files(m).items():
        try:
            b = blobs_in[f] if blobs_in is not None else (Path(d) / f).read_bytes()
        except (OSError, KeyError):
            raise BundleError("FILE_MISSING", f) from None
        if sha(b) != h:
            raise BundleError("FILE_HASH_MISMATCH", f)
        blobs[f] = b
    return blobs


def extra_files(d, m):
    named = set(bundle_files(m)) | {"manifest.json", "manifest.sha256"}
    return sorted(p.name for p in Path(d).iterdir() if p.name not in named)


class VerifiedV4(Verified):
    def __init__(self, d, m, mh, blobs, mods, rule, tau):
        super().__init__(d, m, mh, blobs, mods, rule, tau)
        self.policy = check_policy({**DEFAULT_POLICY, **m["policy"]})
        self.domain = json.loads(blobs["input_domain.json"])

    def blobs_ok(self):
        """Re-hash the verified bytes held in memory."""
        for f, h in bundle_files(self.m).items():
            if sha(self.blobs[f]) != h:
                return False
        return hashlib.sha256(self.blobs["manifest.json"]).digest() == self.mh


def model_modules():
    """The model library of the RUNTIME IMAGE (imported from the installation, checked by boot_v4 before import)."""
    import p4common
    import p4data
    import p4models
    return p4common, p4data, p4models


def verify_bundle_v4(d, runtime_sha256, model_code_sha256, blobs_in=None):
    """Verify-before-use of a data-only bundle against the provisioned runtime image.
    runtime_sha256: SHA-256 of the approved runtime document the gateway was provisioned with;
    model_code_sha256: {file: sha256} of the installed model library (from the runtime lock)."""
    if blobs_in is not None:
        raw = blobs_in["manifest.json"]
        m = json.loads(raw)
        if canon(m) != raw or m.get("manifest_schema") != SCHEMA_V4 or "code" in m:
            raise BundleError("MANIFEST_INVALID", "memory copy")
        mh = hashlib.sha256(raw).digest()
    else:
        m, mh = read_manifest_v4(d)
    rule, tau = rule_of(m)
    check_policy({**DEFAULT_POLICY, **m["policy"]})
    if m["runtime"].get("sha256") != runtime_sha256:
        raise BundleError("RUNTIME_MISMATCH", "the release names another runtime image")
    for f in MODEL_CODE:
        if m["model_code"][f] != model_code_sha256.get(f):
            raise BundleError("MODEL_CODE_MISMATCH", f)
    blobs = check_files_v4(d, m, blobs_in)
    blobs["manifest.json"] = blobs_in["manifest.json"] if blobs_in is not None else (Path(d) / "manifest.json").read_bytes()
    mods = model_modules()
    v = VerifiedV4(d, m, mh, blobs, mods, rule, tau)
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


# ============================================================================ input domain at serving
class DomainCheck:
    """Rows with NaN / inf in a numeric raw feature, or a value outside [train min, train max] of input_domain.json."""

    def __init__(self, domain, schema):
        names = [r["name"] for r in schema["raw_features"]]
        lo, hi, num = [], [], []
        for f in names:
            r = domain["features"].get(f, {})
            ok = r.get("kind") == "numeric" and r.get("min") is not None
            num.append(ok)
            lo.append(float(r["min"]) if ok else -np.inf)
            hi.append(float(r["max"]) if ok else np.inf)
        self.lo, self.hi, self.num = np.array(lo), np.array(hi), np.array(num)

    def __call__(self, X):
        X = np.asarray(X, np.float64)
        xn = X[:, self.num]
        nonfinite = ~np.isfinite(xn)
        out = ((xn < self.lo[self.num]) | (xn > self.hi[self.num])) & ~nonfinite
        return nonfinite.any(1), out.any(1)


# ============================================================================ conversion (v3 -> v4)
def make_v4_manifest(m3, runtime_sha256, model_code_sha256, policy=None, note=""):
    m = {k: v for k, v in m3.items() if k not in ("code", "runtime", "v2_manifest_sha256", "conversion")}
    m["manifest_schema"] = SCHEMA_V4
    m["v3_manifest_sha256"] = hashlib.sha256(canon(m3)).hexdigest()
    m["model_code"] = dict(model_code_sha256)
    m["runtime"] = {"sha256": runtime_sha256, "note": "approved runtime image (gateway code + model library + "
                                                      "interpreter / library closure); bound in the runtime lock"}
    m["policy"] = check_policy({**DEFAULT_POLICY, **(m3.get("policy") or {}), **(policy or {})})
    m["conversion"] = {"by": "paper4/chain/convert_v4.py", "from": m3.get("manifest_schema"), "note": note}
    return m


def file_sha(p):
    return hash_file(p) if os.path.isfile(p) else None
