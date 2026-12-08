"""Bundle format "p4-model-manifest/3" = v2 + the SECURITY POLICY and the RUNTIME IDENTITY, both bound by H.

  policy   {mode, on_failure, local_interval_s, registry_interval_s, max_block_age_s, confirmations,
            audit_fraction, worker_timeout_ms, heartbeat_s, bind_plugins}     (triage B2: bound, safe defaults)
  runtime  {file "runtime.json", sha256}; runtime.json = interpreter / torch / numpy versions + SHA-256 of every
           file of the gateway's import closure (gateway code, Python stdlib modules loaded, site-packages modules,
           extension modules and the DLLs mapped from those trees)                    (triage B3)
Everything else (code, graph, vocabulary, alarm rule, tau bits) is verified exactly as in formats_v2.

Policy semantics: the effective policy is the manifest's; a local configuration can only make it STRICTER
(shorter intervals / max age, more confirmations, higher audit share, fail_closed); a weaker local value is ignored
and reported (CONFIG_POLICY_IGNORED). Defaults when a field is missing are the safe ones (DEFAULT_POLICY).
"""
import hashlib
import json
import os
import site
import sys
from pathlib import Path

import formats_v2 as F2
from formats_v2 import (CODE_FILES, BundleError, DetectorV2, Verified, canon, compare, graph_sha256,  # noqa: F401
                        hook_census, integrity_report, load_code, rule_of, sha)

SCHEMA_V3 = "p4-model-manifest/3"
DEFAULT_POLICY = {"mode": "supervisor_serves", "on_failure": "degraded", "local_interval_s": 0.25,
                  "registry_interval_s": 1.0, "max_block_age_s": 30.0, "confirmations": 2, "audit_fraction": 0.05,
                  "worker_timeout_ms": 500, "heartbeat_s": 0.5, "bind_plugins": True}
STRICTER = {"local_interval_s": min, "registry_interval_s": min, "max_block_age_s": min, "confirmations": max,
            "audit_fraction": max, "worker_timeout_ms": min, "heartbeat_s": min}
LIMITS = {"local_interval_s": (0.05, 60), "registry_interval_s": (0.1, 600), "max_block_age_s": (1, 86400),
          "confirmations": (0, 64), "audit_fraction": (0.0, 1.0), "worker_timeout_ms": (10, 60000),
          "heartbeat_s": (0.05, 60)}


# ============================================================================ policy
def check_policy(p):
    if p.get("mode") not in ("supervisor_serves", "worker"):
        raise BundleError("POLICY_INVALID", f"mode {p.get('mode')!r}")
    if p.get("on_failure") not in ("degraded", "fail_closed"):
        raise BundleError("POLICY_INVALID", f"on_failure {p.get('on_failure')!r}")
    for k, (lo, hi) in LIMITS.items():
        v = p.get(k)
        if not isinstance(v, (int, float)) or isinstance(v, bool) or not lo <= v <= hi:
            raise BundleError("POLICY_INVALID", f"{k}={v!r}")
    if p["mode"] == "worker" and p["audit_fraction"] <= 0:
        raise BundleError("POLICY_INVALID", "worker mode needs audit_fraction > 0")
    return p


def effective_policy(manifest_policy, local=None):
    """(policy, ignored) - the manifest policy, made stricter by local settings where they are stricter."""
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
        else:
            ignored[k] = v
    return p, ignored


# ============================================================================ runtime identity
def runtime_roots(install_dir=None):
    roots = []
    if install_dir:
        roots.append(("gateway", Path(install_dir).resolve()))
    try:
        roots.append(("usersite", Path(site.getusersitepackages()).resolve()))
    except Exception:  # noqa: BLE001
        pass
    for s in site.getsitepackages():
        roots.append((f"site{len(roots)}", Path(s).resolve()))
    roots.append(("base", Path(sys.base_prefix).resolve()))
    return roots


def _tag(p, roots):
    p = Path(p).resolve()
    for tag, r in roots:
        try:
            return tag, p.relative_to(r).as_posix()
        except ValueError:
            continue
    return None, None


def closure_files(install_dir=None, include_dlls=True, extra=()):
    """{(tag, relpath)} of the files this process has loaded: module files + DLLs mapped from the roots."""
    roots = runtime_roots(install_dir)
    out = set()
    for m in list(sys.modules.values()):
        f = getattr(m, "__file__", None)
        if f and os.path.isfile(f):
            t, rel = _tag(f, roots)
            if t:
                out.add((t, rel))
    if include_dlls:
        try:
            import psutil
            for mm in psutil.Process().memory_maps(grouped=True):
                p = mm.path
                if p and p.lower().endswith((".dll", ".pyd", ".so")) and os.path.isfile(p):
                    t, rel = _tag(p, roots)
                    if t:
                        out.add((t, rel))
        except Exception:  # noqa: BLE001
            pass
    for f in extra:
        t, rel = _tag(f, roots)
        if t:
            out.add((t, rel))
    return out


def hash_file(p, buf=1 << 20):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while True:
            b = f.read(buf)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def resolve(tag, rel, install_dir=None):
    roots = dict(runtime_roots(install_dir))
    return roots[tag] / rel if tag in roots else None


def runtime_doc(install_dir=None, extra=()):
    import numpy
    import torch
    files = {}
    for tag, rel in sorted(closure_files(install_dir, extra=extra)):
        p = resolve(tag, rel, install_dir)
        files[f"{tag}:{rel}"] = hash_file(p)
    return {"schema": "p4-runtime/1", "python": sys.version.split()[0], "implementation": sys.implementation.name,
            "torch": torch.__version__, "numpy": numpy.__version__, "platform": sys.platform, "files": files}


def check_runtime(doc, install_dir=None, files_subset=None):
    """Compare the running process with a runtime document. Returns (code or None, detail)."""
    import numpy
    import torch
    for k, v in (("python", sys.version.split()[0]), ("torch", torch.__version__), ("numpy", numpy.__version__)):
        if doc.get(k) != v:
            return "RUNTIME_VERSION_MISMATCH", f"{k} {v} != {doc.get(k)}"
    listed = doc["files"]
    for key in (files_subset or listed):
        tag, rel = key.split(":", 1)
        p = resolve(tag, rel, install_dir)
        if p is None or not p.is_file():
            return "RUNTIME_FILE_MISSING", key
        if hash_file(p) != listed[key]:
            return "RUNTIME_FILE_MODIFIED", key
    loaded = {f"{t}:{r}" for t, r in closure_files(install_dir)}
    extra = sorted(loaded - set(listed))
    if extra:
        return "RUNTIME_UNLISTED", extra[0]
    return None, ""


# ============================================================================ manifest / bundle
def read_manifest_v3(d, blobs=None):
    raw = F2._read(d, "manifest.json", blobs)
    m = json.loads(raw)
    if canon(m) != raw:
        raise BundleError("MANIFEST_INVALID", "not canonical JSON")
    if m.get("manifest_schema") != SCHEMA_V3:
        raise BundleError("MANIFEST_INVALID", f"schema {m.get('manifest_schema')!r}")
    for k in ("weights", "architecture", "feature_schema_sha256", "preprocess_sha256", "task", "code", "graph_sha256",
              "categorical_vocabulary_sha256", "alarm_rule", "policy", "runtime"):
        if k not in m:
            raise BundleError("MANIFEST_INVALID", f"missing {k}")
    return m, hashlib.sha256(raw).digest()


class VerifiedV3(Verified):
    def __init__(self, d, m, mh, blobs, mods, rule, tau):
        super().__init__(d, m, mh, blobs, mods, rule, tau)
        self.policy = check_policy({**DEFAULT_POLICY, **m["policy"]})
        self.runtime = json.loads(blobs["runtime.json"])

    def blobs_ok(self):
        """Re-hash the verified bytes held in memory (a bit flip there would poison every restore)."""
        F2.check_files(self.dir, self.m, self.blobs)
        return sha(self.blobs["runtime.json"]) == self.m["runtime"]["sha256"] and \
            hashlib.sha256(self.blobs["manifest.json"]).digest() == self.mh


def verify_bundle_v3(d, blobs_in=None):
    m, mh = read_manifest_v3(d, blobs_in)
    rule, tau = rule_of(m)
    check_policy({**DEFAULT_POLICY, **m["policy"]})
    blobs = F2.check_files(d, m, blobs_in)
    try:
        rt = F2._read(d, "runtime.json", blobs_in)
    except OSError:
        raise BundleError("FILE_MISSING", "runtime.json") from None
    if sha(rt) != m["runtime"]["sha256"]:
        raise BundleError("FILE_HASH_MISMATCH", "runtime.json")
    blobs["runtime.json"] = rt
    try:
        mods = load_code({f: blobs[f"code/{f}"] for f in CODE_FILES}, Path(d) / "code")
    except Exception as ex:  # noqa: BLE001
        raise BundleError("CODE_LOAD_ERROR", f"{type(ex).__name__}: {str(ex)[:80]}") from None
    blobs["manifest.json"] = F2._read(d, "manifest.json", blobs_in)
    v = VerifiedV3(d, m, mh, blobs, mods, rule, tau)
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


def make_v3_manifest(m2, policy, runtime_bytes, note=""):
    m = dict(m2)
    m["manifest_schema"] = SCHEMA_V3
    m["v2_manifest_sha256"] = hashlib.sha256(canon(m2)).hexdigest()
    m["policy"] = check_policy({**DEFAULT_POLICY, **policy})
    m["runtime"] = {"file": "runtime.json", "sha256": sha(runtime_bytes)}
    m["conversion"] = {"by": "paper4/chain/convert_v3.py", "from": m2.get("manifest_schema"), "note": note}
    return m
