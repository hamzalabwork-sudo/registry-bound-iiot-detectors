"""Bundle format "p4-model-manifest/2": binds the CODE and the GRAPH that turn the bound parameters into alarms.

A v2 bundle (made from a registered v1 artefact by convert_v2.py; the v1 manifest stays the registered v1 release):
  manifest.json            canonical JSON; H = SHA-256(bytes) is what the registry stores
  weights.safetensors, feature_schema.json, preprocess.json      unchanged from v1
  vocabulary.json          categorical vocabulary: raw token -> category code (v1 left it implicit)
  input_domain.json        train-split range of every raw numeric feature (optional range check)
  code/p4models.py         model definition   (hash = architecture.definition_sha256 of the v1 manifest)
  code/p4common.py, code/p4data.py          preprocessing code  (hash = code.preprocess_code_sha256)
v2 manifest = v1 manifest + {manifest_schema "p4-model-manifest/2", v1_manifest_sha256, code{...}, graph_sha256,
  categorical_vocabulary_sha256, input_domain_sha256, alarm_rule{...}, conversion}.

What the loader checks (verify-before-execute):
  load      every file hash (weights, schema, preprocess, vocabulary, domain, the three code files) before parsing or
            executing; the code is executed FROM THE VERIFIED BYTES into private module objects (no sys.path import,
            so a planted p4models.py next to the loader is never used); the alarm rule is one of the known rules and
            the decimal tau and tau_f32_hex agree; the detector then uses the float32 bit pattern; the built module
            graph (classes, non-parameter attributes incl. dropout p / BN eps, momentum, train/eval mode, parameter
            and buffer shapes) hashes to graph_sha256; no hooks; weights digest == manifest
  runtime   integrity_report(): the same items on the LIVE objects (+ code fingerprints of every function on the
            alarm path, incl. torch.nn.Module.__call__ / _call_impl and each forward, so monkey-patching is visible)
The checks are computed by code in the same process as the detector; run in a separate process (gateway_v2.py) the
supervisor compares the report with its own expectation and, independently, audits real decisions.
"""
import copy
import hashlib
import json
import marshal
import struct
import sys
import types
from pathlib import Path

import numpy as np
import torch

SCHEMA_V2 = "p4-model-manifest/2"
CODE_FILES = ("p4common.py", "p4data.py", "p4models.py")
KNOWN_RULES = {
    ("binary", "logit[Attack] - logit[Normal] (float32)", "score > tau"): "binary_margin_gt",
    ("multiclass", None, None): "argmax",
}
HOOK_ATTRS = None   # filled lazily: every Module attribute whose name contains "hook" and holds a dict


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def code_sha256_bytes(named_bytes):
    """Same as train/p4common.code_sha256 (name + bytes, CRLF -> LF), from bytes already in memory."""
    h = hashlib.sha256()
    for name in sorted(named_bytes):
        h.update(name.encode() + b"\0" + named_bytes[name].replace(b"\r\n", b"\n") + b"\0")
    return h.hexdigest()


# ============================================================================ code from verified bytes
def exec_module(name, src_bytes, filename, inject=None):
    """Executes verified source bytes into a fresh module object that is NOT registered in sys.modules.
    `inject`: modules made visible to the source's own imports while it executes (restored afterwards)."""
    mod = types.ModuleType(name)
    mod.__file__ = str(filename)
    saved = {}
    for k, v in (inject or {}).items():
        saved[k] = sys.modules.get(k)
        sys.modules[k] = v
    try:
        exec(compile(src_bytes, str(filename), "exec"), mod.__dict__)    # noqa: S102 (verified bytes only)
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
    return mod


def load_code(code_bytes, code_dir):
    """code_bytes: {file name: verified bytes}. Returns (p4common, p4data, p4models) private modules."""
    d = Path(code_dir)
    p4common = exec_module("p4common", code_bytes["p4common.py"], d / "p4common.py")
    p4data = exec_module("p4data", code_bytes["p4data.py"], d / "p4data.py", inject={"p4common": p4common})
    p4models = exec_module("p4models", code_bytes["p4models.py"], d / "p4models.py")
    return p4common, p4data, p4models


# ============================================================================ graph
_SKIP = {"_parameters", "_buffers", "_modules", "training", "_non_persistent_buffers_set"}


def _prim(v):
    if v is None or isinstance(v, (bool, int, str)):
        return v
    if isinstance(v, float):
        return repr(v)
    if isinstance(v, (tuple, list)):
        return [_prim(x) for x in v]
    if isinstance(v, torch.dtype):
        return str(v)
    return f"<{type(v).__name__}>"


def graph_doc(net):
    """Canonical description of the module graph (independent of the parameter values)."""
    rows = []
    for name, m in net.named_modules():
        cls = type(m)
        attrs = {}
        for k, v in sorted(vars(m).items()):
            if k in _SKIP or "hook" in k or k.startswith("__"):
                continue
            if isinstance(v, (torch.Tensor, torch.nn.Module)) or callable(v):
                attrs[k] = f"<{type(v).__name__}>"
                continue
            attrs[k] = _prim(v)
        rows.append({"name": name, "class": f"{cls.__module__}.{cls.__qualname__}", "training": bool(m.training),
                     "attrs": attrs,
                     "params": {k: [str(p.dtype), list(p.shape)] for k, p in m.named_parameters(recurse=False)},
                     "buffers": {k: [str(b.dtype), list(b.shape)] for k, b in m.named_buffers(recurse=False)}})
    return {"schema": "p4-graph/1", "modules": rows}


def graph_sha256(net):
    return sha(canon(graph_doc(net)))


def hook_census(net):
    """Number of registered hooks on every module plus torch's global module hooks."""
    n_local = 0
    for m in net.modules():
        for k, v in vars(m).items():
            if "hook" in k and isinstance(v, dict):
                n_local += len(v)
    import torch.nn.modules.module as tm
    n_global = sum(len(v) for k, v in vars(tm).items() if k.startswith("_global") and "hook" in k and isinstance(v, dict))
    return n_local, n_global


def _code_hash(h, co):
    """Deterministic across processes (marshal output depends on reference counts, so it is not used)."""
    h.update(co.co_qualname.encode() + b"\0" + co.co_code + b"\0" + repr(co.co_names).encode()
             + repr(co.co_varnames).encode())
    for c in co.co_consts:
        if isinstance(c, types.CodeType):
            _code_hash(h, c)
        else:
            h.update(repr(c).encode())


def code_fingerprint(funcs):
    """SHA-256 over the code objects of the given functions (detects re-binding and __code__ swaps)."""
    h = hashlib.sha256()
    for f in funcs:
        f = getattr(f, "__func__", f)
        co = getattr(f, "__code__", None)
        if co is None:
            h.update(f"<no code: {type(f).__name__}>".encode())
        else:
            _code_hash(h, co)
    return h.hexdigest()


def alarm_path_funcs(det):
    """The functions an alarm passes through, resolved through the LIVE objects."""
    fs = [type(det).predict, type(det).scores, type(det).logits, type(det.prep).transform,
          torch.nn.Module.__call__, torch.nn.Module._call_impl]
    seen = set()
    for m in det.model.modules():
        c = type(m)
        if c not in seen:
            seen.add(c)
            fs.append(c.forward)
    return fs


# ============================================================================ detector (loader code = TCB)
def f32_from_hex(h):
    return np.frombuffer(int(h, 16).to_bytes(4, "big"), dtype=">f4").astype(np.float32)[0]


def f32_hex(x):
    return "0x" + np.asarray([x], np.float32).view("<u4")[0].item().to_bytes(4, "big").hex()


class DetectorV2:
    """binary: alarm iff float32(logit[1] - logit[0]) > tau (float32 bits from the manifest); multiclass: argmax."""

    def __init__(self, net, prep, rule, tau, task, schema_doc, vocab, n_outputs):
        self.model, self.prep, self.rule, self.task = net.eval(), prep, rule, task
        self.threshold = None if tau is None else np.float32(tau)
        self.feature_schema, self.vocab, self.n_outputs = schema_doc, vocab, n_outputs
        self._code = {f: {tok: i for i, tok in enumerate(v["codes"])} for f, v in vocab.get("features", {}).items()}

    @torch.inference_mode()
    def logits(self, X_raw):
        z = self.prep.transform(np.asarray(X_raw, dtype=np.float64))
        return self.model(torch.as_tensor(z)).float().numpy()

    def scores(self, X_raw):
        lg = self.logits(X_raw)
        if self.rule == "binary_margin_gt":
            return (lg[:, 1] - lg[:, 0]).astype(np.float32), lg
        return lg.max(1).astype(np.float32), lg

    def predict(self, X_raw):
        s, lg = self.scores(X_raw)
        if self.rule == "binary_margin_gt":
            return (s > self.threshold).astype(np.int64)
        return lg.argmax(1)

    def decide(self, X_raw):
        """(decisions, scores) - what the serving process reports to the supervisor."""
        s, lg = self.scores(X_raw)
        d = (s > self.threshold).astype(np.int64) if self.rule == "binary_margin_gt" else lg.argmax(1)
        return d, s

    def encode_raw(self, records):
        """Raw records (feature -> value or token) -> numeric raw row in schema order, using the bound vocabulary
        (an unseen token -> NaN, i.e. the 'other' column)."""
        names = [r["name"] for r in self.feature_schema["raw_features"]]
        kinds = [r["kind"] for r in self.feature_schema["raw_features"]]
        X = np.full((len(records), len(names)), np.nan)
        for i, rec in enumerate(records):
            for j, (f, k) in enumerate(zip(names, kinds)):
                v = rec.get(f)
                if v is None:
                    continue
                X[i, j] = self._code[f].get(str(v), np.nan) if k == "categorical" else float(v)
        return X


ALLOWED_DET_ATTRS = {"model", "prep", "rule", "task", "threshold", "feature_schema", "vocab", "n_outputs", "_code"}


# ============================================================================ bundle verification
class BundleError(Exception):
    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


def _read(d, name, blobs=None):
    if blobs is not None:
        if name not in blobs:
            raise OSError(name)
        return blobs[name]
    return (Path(d) / name).read_bytes()


def read_manifest(d, blobs=None):
    raw = _read(d, "manifest.json", blobs)
    m = json.loads(raw)
    if canon(m) != raw:
        raise BundleError("MANIFEST_INVALID", "not canonical JSON")
    if m.get("manifest_schema") != SCHEMA_V2:
        raise BundleError("MANIFEST_INVALID", f"schema {m.get('manifest_schema')!r}")
    for k in ("weights", "architecture", "feature_schema_sha256", "preprocess_sha256", "task", "code", "graph_sha256",
              "categorical_vocabulary_sha256", "alarm_rule"):
        if k not in m:
            raise BundleError("MANIFEST_INVALID", f"missing {k}")
    return m, hashlib.sha256(raw).digest()


def rule_of(m):
    ar = m["alarm_rule"]
    key = (ar.get("task"), ar.get("score"), ar.get("alarm"))
    if key not in KNOWN_RULES or ar.get("task") != m["task"]:
        raise BundleError("ALARM_RULE_UNKNOWN", str(key))
    rule = KNOWN_RULES[key]
    tau = None
    if rule == "binary_margin_gt":
        th = m["threshold"]
        if (th.get("alarm"), th.get("score")) != (ar["alarm"], ar["score"]) or th.get("tau_f32_hex") != ar["tau_f32_hex"]:
            raise BundleError("ALARM_RULE_UNKNOWN", "threshold block disagrees with alarm_rule")
        tau = f32_from_hex(th["tau_f32_hex"])
        if np.float32(float(th["tau"])).view(np.uint32) != tau.view(np.uint32):
            raise BundleError("TAU_ENCODINGS_DISAGREE", f"{th['tau']} vs {th['tau_f32_hex']}")
    return rule, tau


def check_files(d, m, blobs_in=None):
    """Hash every file named by the manifest BEFORE parsing/executing anything. Returns the verified bytes.
    blobs_in: bytes already held in memory (a supervisor restarting its worker) instead of the files on disk."""
    d = Path(d)
    want = {m["weights"]["file"]: m["weights"]["sha256"], "feature_schema.json": m["feature_schema_sha256"],
            "preprocess.json": m["preprocess_sha256"], "vocabulary.json": m["categorical_vocabulary_sha256"]}
    if m.get("input_domain_sha256"):
        want["input_domain.json"] = m["input_domain_sha256"]
    for f, h in m["code"]["file_sha256"].items():
        want[f"code/{f}"] = h
    blobs = {}
    for f, h in want.items():
        try:
            b = _read(d, f, blobs_in)
        except OSError:
            raise BundleError("FILE_MISSING", f) from None
        if sha(b) != h:
            raise BundleError("CODE_HASH_MISMATCH" if f.startswith("code/") else "FILE_HASH_MISMATCH", f)
        blobs[f] = b
    code = {f: blobs[f"code/{f}"] for f in CODE_FILES}
    if code_sha256_bytes({"p4models.py": code["p4models.py"]}) != m["architecture"]["definition_sha256"]:
        raise BundleError("CODE_HASH_MISMATCH", "model definition != architecture.definition_sha256")
    if code_sha256_bytes({k: code[k] for k in ("p4common.py", "p4data.py")}) != m["code"]["preprocess_code_sha256"]:
        raise BundleError("CODE_HASH_MISMATCH", "preprocessing code != code.preprocess_code_sha256")
    return blobs


def safetensors_from_bytes(raw, dt_inv):
    n = struct.unpack("<Q", raw[:8])[0]
    header = json.loads(raw[8:8 + n].decode("utf-8"))
    base, out = 8 + n, {}
    for k, v in header.items():
        if k == "__metadata__":
            continue
        a, b = v["data_offsets"]
        out[k] = torch.from_numpy(np.frombuffer(raw[base + a:base + b], dtype=dt_inv[v["dtype"]]).reshape(v["shape"]).copy())
    return out


class Verified:
    """Everything the loader verified for one bundle (kept by the loader / supervisor as the reference)."""

    def __init__(self, d, m, mh, blobs, mods, rule, tau):
        self.dir, self.m, self.mh, self.blobs, self.mods, self.rule, self.tau = Path(d), m, mh, blobs, mods, rule, tau

    def build(self, state=None):
        p4common, p4data, p4models = self.mods
        m, arch = self.m, self.m["architecture"]
        cfg = {k: (float(v) if k == "lr" else v) for k, v in arch["config"].items()}
        net = p4models.build(arch["name"], arch["input_width"], arch["n_outputs"], cfg)
        sd = state if state is not None else safetensors_from_bytes(self.blobs[m["weights"]["file"]], p4common._DT_INV)
        net.load_state_dict({k: v.clone() for k, v in sd.items()}, strict=True)
        net.eval()
        schema = json.loads(self.blobs["feature_schema.json"])
        prep = p4data.Prep.from_params_doc(json.loads(self.blobs["preprocess.json"]), copy.deepcopy(schema))
        vocab = json.loads(self.blobs["vocabulary.json"])
        return DetectorV2(net, prep, self.rule, self.tau, m["task"], schema, vocab, arch["n_outputs"])

    def expected(self, det_for_code=None):
        """Expected integrity report values (code fingerprints taken from a freshly built reference detector)."""
        ref = det_for_code or self.build()
        return {"manifest": self.mh.hex(), "weights": self.m["weights"]["sha256"],
                "preprocess": self.m["preprocess_sha256"], "schema": self.m["feature_schema_sha256"],
                "vocabulary": self.m["categorical_vocabulary_sha256"], "graph": self.m["graph_sha256"],
                "task": self.m["task"], "rule": self.rule,
                "tau_bits": None if self.tau is None else f32_hex(self.tau), "hooks": [0, 0],
                "det_class": "formats_v2.DetectorV2", "det_attrs_ok": True, "prep_class": "p4data.Prep",
                "code_fp": code_fingerprint(alarm_path_funcs(ref))}


def verify_bundle(d, blobs_in=None):
    """Load-time verification of a v2 bundle (no registry; the registry check is the loader's). Raises BundleError.
    blobs_in: {relative path: bytes} incl. manifest.json, verified exactly like files on disk."""
    m, mh = read_manifest(d, blobs_in)
    rule, tau = rule_of(m)
    blobs = check_files(d, m, blobs_in)
    try:
        mods = load_code({f: blobs[f"code/{f}"] for f in CODE_FILES}, Path(d) / "code")
    except Exception as ex:  # noqa: BLE001
        raise BundleError("CODE_LOAD_ERROR", f"{type(ex).__name__}: {str(ex)[:80]}") from None
    blobs["manifest.json"] = _read(d, "manifest.json", blobs_in)
    v = Verified(d, m, mh, blobs, mods, rule, tau)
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


# ============================================================================ runtime integrity
def integrity_report(det, v, manifest_obj=None):
    """What is LIVE in this process. Compared by the loader (in process) or the supervisor (out of process)."""
    p4common = v.mods[0]
    rep = {}
    m = manifest_obj if manifest_obj is not None else v.m
    rep["manifest"] = hashlib.sha256(canon(m)).hexdigest()
    rep["det_class"] = f"{type(det).__module__}.{type(det).__qualname__}" if type(det) is DetectorV2 else \
        f"FOREIGN:{type(det).__qualname__}"
    rep["det_attrs_ok"] = set(vars(det)) <= ALLOWED_DET_ATTRS
    rep["prep_class"] = f"{type(det.prep).__module__}.{type(det.prep).__qualname__}" \
        if type(det.prep) is v.mods[1].Prep else f"FOREIGN:{type(det.prep).__qualname__}"
    rep["task"], rep["rule"] = det.task, det.rule
    rep["tau_bits"] = None if det.threshold is None else f32_hex(det.threshold)
    rep["preprocess"] = sha(p4common.canon_bytes(det.prep.params_doc()))
    rep["schema"] = sha(p4common.canon_bytes(det.feature_schema))
    rep["vocabulary"] = sha(p4common.canon_bytes(det.vocab))
    rep["graph"] = graph_sha256(det.model)
    rep["hooks"] = list(hook_census(det.model))
    rep["code_fp"] = code_fingerprint(alarm_path_funcs(det))
    rep["weights"] = sha(p4common.safetensors_bytes(det.model.state_dict()))
    return rep


ORDER = [("manifest", "MANIFEST_MEMORY_TAMPERED"), ("det_class", "DETECTOR_REPLACED"),
         ("det_attrs_ok", "DETECTOR_ATTR_OVERRIDE"), ("prep_class", "PREP_REPLACED"), ("task", "TASK_MISMATCH"),
         ("rule", "ALARM_RULE_MISMATCH"), ("tau_bits", "THRESHOLD_MISMATCH"), ("preprocess", "PREPROC_MEMORY_TAMPERED"),
         ("schema", "SCHEMA_MEMORY_TAMPERED"), ("vocabulary", "VOCAB_MEMORY_TAMPERED"), ("hooks", "HOOK_PRESENT"),
         ("graph", "GRAPH_MEMORY_TAMPERED"), ("code_fp", "CODE_TAMPERED"), ("weights", "WEIGHTS_MEMORY_TAMPERED")]


def compare(rep, exp):
    """First differing item as a code, or None."""
    for k, code in ORDER:
        if rep.get(k) != exp.get(k):
            return code
    return None
