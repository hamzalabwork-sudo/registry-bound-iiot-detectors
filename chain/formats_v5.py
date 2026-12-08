"""Bundle format "p4-model-manifest/5" (data only, as v4) with the round-4 additions:

  extractor        the feature-extractor configuration the detector was trained on (window, padding / missing-value
                   handling, timestamp resolution, feature list and its hash) - checked at load against the
                   gateway's provisioned extractor configuration and on every batch against the extractor hash the
                   plant declares (EXTRACTOR_MISMATCH) (R1 M3, R7 M2, triage item 11)
  relations        relations.json (cross-feature consistency relations derived from TRAINING rows, consistency_v5) is
                   a bundle data file bound by relations_sha256; the supervisor flags rows that violate them (next to
                   the per-feature input domain) (R1 M1)
  runtime          {"compatible": [sha256 of approved runtime documents]} - a signed compatibility set, so one release
                   serves several platform images and a runtime patch does not need a new model release (R10 M6)
  policy           on_failure in {degraded, fail_closed, bounded}; bounded = keep serving the last verified release
                   with a DEGRADED flag for at most max_offline_s since the last fresh confirmation, then refuse;
                   a cold start from MAC-protected state is allowed only under bounded and only within max_offline_s;
                   rebuild_limit / rebuild_window_s: more memory-integrity rebuilds than that -> quarantine (refuse)
Everything else (weights, preprocessing, vocabulary, input domain, alarm rule and tau bits, graph hash, model_code)
is as v4 and verified by the same code (formats_v4 / formats_v2).
"""
import hashlib
import json
from pathlib import Path

import formats_v4 as F4
from formats_v2 import BundleError, canon, compare, graph_sha256, hook_census, integrity_report, rule_of, sha  # noqa
from formats_v4 import DATA_FILES, MODEL_CODE, DomainCheck, VerifiedV4, model_modules  # noqa: F401

SCHEMA_V5 = "p4-model-manifest/5"
DATA_FILES_V5 = DATA_FILES + ("relations.json",)
LIMITS_V5 = {"local_interval_s": (0.05, 60), "registry_interval_s": (0.1, 3600), "max_block_age_s": (1, 86400),
             "confirmations": (0, 64), "heartbeat_s": (0.05, 60), "max_offline_s": (0, 30 * 86400),
             "rebuild_limit": (1, 1000), "rebuild_window_s": (1, 86400)}
DEFAULT_POLICY_V5 = {"mode": "supervisor_serves", "on_failure": "bounded", "local_interval_s": 1.0,
                     "registry_interval_s": 10.0, "max_block_age_s": 60.0, "confirmations": 2, "heartbeat_s": 1.0,
                     "max_offline_s": 3600.0, "rebuild_limit": 3, "rebuild_window_s": 600.0,
                     "enforce_input_domain": True, "enforce_consistency": True}
STRICTER_V5 = {"local_interval_s": min, "registry_interval_s": min, "max_block_age_s": min, "confirmations": max,
               "heartbeat_s": min, "max_offline_s": min, "rebuild_limit": min}
EXTRACTOR_KEYS = ("name", "window", "padding", "missing", "timestamp_resolution", "features", "features_sha256")


def check_policy(p):
    if p.get("mode") != "supervisor_serves":
        raise BundleError("POLICY_INVALID", f"mode {p.get('mode')!r} (v5 evaluates supervisor_serves only)")
    if p.get("on_failure") not in ("degraded", "fail_closed", "bounded"):
        raise BundleError("POLICY_INVALID", f"on_failure {p.get('on_failure')!r}")
    for k, (lo, hi) in LIMITS_V5.items():
        v = p.get(k)
        if not isinstance(v, (int, float)) or isinstance(v, bool) or not lo <= v <= hi:
            raise BundleError("POLICY_INVALID", f"{k}={v!r}")
    for k in ("enforce_input_domain", "enforce_consistency"):
        if not isinstance(p.get(k), bool):
            raise BundleError("POLICY_INVALID", k)
    return p


def effective_policy(manifest_policy, local=None):
    """Local (gateway) settings may only make the manifest policy stricter."""
    p = dict(DEFAULT_POLICY_V5)
    p.update(manifest_policy or {})
    check_policy(p)
    ignored = {}
    order = {"degraded": 0, "bounded": 1, "fail_closed": 2}
    for k, v in (local or {}).items():
        if k in STRICTER_V5:
            s = STRICTER_V5[k](p[k], v)
            if s != p[k]:
                p[k] = s
            elif v != p[k]:
                ignored[k] = v
        elif k == "on_failure" and v in order:
            if order[v] > order[p[k]]:
                p[k] = v
            elif v != p[k]:
                ignored[k] = v
        elif k in ("enforce_input_domain", "enforce_consistency"):
            if v is True:
                p[k] = True
            elif v != p[k]:
                ignored[k] = v
        else:
            ignored[k] = v
    return p, ignored


def extractor_sha256(ex):
    return hashlib.sha256(canon({k: ex[k] for k in EXTRACTOR_KEYS})).hexdigest()


def read_manifest_v5(d):
    raw = (Path(d) / "manifest.json").read_bytes()
    m = json.loads(raw)
    if canon(m) != raw:
        raise BundleError("MANIFEST_INVALID", "not canonical JSON")
    _check_manifest(m)
    return m, hashlib.sha256(raw).digest()


def _check_manifest(m):
    if m.get("manifest_schema") != SCHEMA_V5:
        raise BundleError("MANIFEST_INVALID", f"schema {m.get('manifest_schema')!r}")
    if "code" in m:
        raise BundleError("BUNDLE_CODE_NOT_ALLOWED", "a v5 manifest must not name code files")
    for k in ("weights", "architecture", "feature_schema_sha256", "preprocess_sha256", "task", "graph_sha256",
              "categorical_vocabulary_sha256", "input_domain_sha256", "relations_sha256", "alarm_rule", "policy",
              "runtime", "model_code", "extractor"):
        if k not in m:
            raise BundleError("MANIFEST_INVALID", f"missing {k}")
    if sorted(m["model_code"]) != sorted(MODEL_CODE):
        raise BundleError("MANIFEST_INVALID", "model_code must list exactly the runtime's model library")
    ex = m["extractor"]
    if any(k not in ex for k in EXTRACTOR_KEYS) or ex.get("sha256") != extractor_sha256(ex):
        raise BundleError("MANIFEST_INVALID", "extractor block incomplete or its hash differs")


def bundle_files(m):
    want = F4.bundle_files(m)
    want["relations.json"] = m["relations_sha256"]
    return want


def check_files_v5(d, m, blobs_in=None):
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


class VerifiedV5(VerifiedV4):
    def __init__(self, d, m, mh, blobs, mods, rule, tau):
        self.dir, self.m, self.mh, self.blobs, self.mods, self.rule, self.tau = Path(d), m, mh, blobs, mods, rule, tau
        self.policy = check_policy({**DEFAULT_POLICY_V5, **m["policy"]})
        self.domain = json.loads(blobs["input_domain.json"])
        self.relations = json.loads(blobs["relations.json"])

    def blobs_ok(self):
        for f, h in bundle_files(self.m).items():
            if sha(self.blobs[f]) != h:
                return False
        return hashlib.sha256(self.blobs["manifest.json"]).digest() == self.mh


def globals_fingerprint(mods):
    """Values of the model library's module-level constants (e.g. p4data.CLIP) and the identity of every
    module-level function / class (R9 M3: unbound state)."""
    h = hashlib.sha256()
    for mod in mods:
        for k in sorted(vars(mod)):
            if k.startswith("__"):
                continue
            v = vars(mod)[k]
            if isinstance(v, (int, float, str, bytes, bool, tuple, frozenset)) or v is None:
                h.update(f"{mod.__name__}.{k}={v!r};".encode())
            elif callable(v) and getattr(v, "__module__", None) == mod.__name__:
                co = getattr(v, "__code__", None)
                h.update(f"{mod.__name__}.{k}:{type(v).__name__}:{hash(co) if co is not None else id(v)};".encode())
    return h.hexdigest()


def verify_bundle_v5(d, runtime_sha256, model_code_sha256, blobs_in=None):
    if blobs_in is not None:
        raw = blobs_in["manifest.json"]
        m = json.loads(raw)
        if canon(m) != raw:
            raise BundleError("MANIFEST_INVALID", "memory copy")
        _check_manifest(m)
        mh = hashlib.sha256(raw).digest()
    else:
        m, mh = read_manifest_v5(d)
    rule, tau = rule_of(m)
    check_policy({**DEFAULT_POLICY_V5, **m["policy"]})
    if runtime_sha256 not in m["runtime"].get("compatible", []):
        raise BundleError("RUNTIME_MISMATCH", "the release does not list this gateway's runtime image")
    for f in MODEL_CODE:
        if m["model_code"][f] != model_code_sha256.get(f):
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


def make_v5_manifest(m3, compatible, model_code_sha256, extractor, relations_sha, policy=None, note=""):
    m = {k: v for k, v in m3.items() if k not in ("code", "runtime", "v2_manifest_sha256", "conversion")}
    m["manifest_schema"] = SCHEMA_V5
    m["v3_manifest_sha256"] = hashlib.sha256(canon(m3)).hexdigest()
    m["model_code"] = dict(model_code_sha256)
    m["runtime"] = {"compatible": sorted(compatible), "note": "signed compatibility set of approved runtime images"}
    m["relations_sha256"] = relations_sha
    ex = {k: extractor[k] for k in EXTRACTOR_KEYS}
    ex["sha256"] = extractor_sha256(ex)
    m["extractor"] = ex
    m["policy"] = check_policy({**DEFAULT_POLICY_V5, **(policy or {})})
    m["conversion"] = {"by": "paper4/chain/formats_v5.py", "from": m3.get("manifest_schema"), "note": note}
    return m
