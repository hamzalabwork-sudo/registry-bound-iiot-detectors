"""Provisioning of a v5 gateway (operator / image-build steps; not part of the running supervisor).

  install(dst)                       copy the gateway code + model library into an installation directory
  make_lock(...)                     the LAUNCH LOCK: every module the supervisor may import (name -> root, path,
                                     sha256, package flag, kind py | pyc | ext [, cached .pyc path + sha256]),
                                     the startup modules the interpreter imports before the launcher, every native
                                     library mapped after a full warm-up (+ ctypes.dlopen targets), the modules found
                                     ABSENT at provisioning (optional imports), the roots, the runtime document hash
                                     and the model-library hashes; marshal'd and HMAC'd with the supervisor key
  runtime_doc(lock)                  platform runtime document (python, module and native-library hashes without
                                     installation paths) - its sha256 is what a release lists in runtime.compatible
  provision(...)                     key directory (supervisor key, Ed25519 alert key, plant key copy), MAC'd
                                     configuration, empty MAC'd state files
The warm-up (record mode, a separate `python -I -S -B` process) exercises: bundle verification + inference,
consistency / domain checks, EIP-712 / seal signature recovery, MPT / RLP, TUF metadata verification through the
ngclient Updater (local files), TLS contexts, the plant channel framing, Ed25519 alert signing, tracebacks.
"""
import hashlib
import json
import marshal
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
GATEWAY_FILES = ["provision_v5.py", "launch_v5.py", "boot_v5.py", "gateway_v5.py", "channel_v5.py", "formats_v5.py", "formats_v4.py",
                 "formats_v3.py", "formats_v2.py", "consistency_v5.py", "lightclient_v4.py", "lightclient_v5.py",
                 "tuf_v5.py", "manifest.py", "ModelRegistryV4.json", "ModelRegistryV5.json"]
MODEL_LIB_SRC = HERE / "runs" / "v3" / "bundles" / "xiiotid" / "export__ss" / "code"
MODEL_LIB = ["p4common.py", "p4data.py", "p4models.py"]


def py_flags():
    x = ["-X", "disable-remote-debug"] if sys.version_info >= (3, 14) else []
    return ["-I", "-S", "-B", *x]


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def hmac256(key, msg):
    import hmac
    return hmac.new(key, msg, "sha256").digest()


def install(dst, src=HERE):
    dst = Path(dst)
    dst.mkdir(parents=True, exist_ok=True)
    for f in GATEWAY_FILES:
        shutil.copyfile(Path(src) / f, dst / f)
    for f in MODEL_LIB:
        shutil.copyfile(MODEL_LIB_SRC / f, dst / f)
    return dst


# ============================================================================ record mode (separate process)
def _warm(install_dir, bundle):
    import tempfile
    import traceback

    import numpy as np

    import channel_v5
    import consistency_v5
    import formats_v5 as F
    import lightclient_v5 as LC
    import tuf_v5 as T
    m, _ = F.read_manifest_v5(bundle)
    v, det = F.verify_bundle_v5(bundle, m["runtime"]["compatible"][0], m["model_code"])
    X = np.zeros((4, len(det.feature_schema["raw_features"])))
    det.decide(X)
    F.DomainCheck(v.domain, det.feature_schema)(X)
    consistency_v5.ConsistencyCheck(v.relations, [r["name"] for r in det.feature_schema["raw_features"]])(X)
    F.compare(F.integrity_report(det, v), v.expected(det))
    F.globals_fingerprint(v.mods)
    v.blobs_ok()
    from eth_keys import keys as ek
    pk = ek.PrivateKey(os.urandom(32))
    d = LC.action_digest(1, pk.public_key.to_checksum_address(), 1, b"\1" * 32, 0, 1, 1)
    sig = pk.sign_msg_hash(d).to_bytes()
    LC.recover65(d, sig.hex())
    LC.recover_words(d, [sig[:32], sig[32:64]])
    LC.mpt_get(LC.EMPTY_TRIE, b"\1" * 20, [])
    raw, pub = channel_v5.ed25519_new()
    channel_v5.ed25519_load(raw).sign(b"x")
    channel_v5.pack({"a": 1}, [np.zeros(3)])
    import ssl

    import truststore
    truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ssl.create_default_context()
    with tempfile.TemporaryDirectory() as td:
        repo = T.TufRepoV5(Path(td) / "r")

        class FileFetcher(T.FetcherInterface):
            def _fetch(self, url):
                p = repo.dir / "metadata" / url.rsplit("/", 1)[1]
                if not p.exists():
                    raise T.tex.DownloadHTTPError("404", 404)
                return iter([p.read_bytes()])
        repo.release("g", 1, "aa" * 32, int(time.time()) + 3600)
        repo.assign("bb" * 32, "g")
        repo.revoke("cc" * 32)
        anchor = T.make_tuf_anchor(repo.root_bytes(1), "http://x/metadata/", b"")
        rd = T.TufReaderV5(anchor, "http://x/metadata/", Path(td) / "c")
        rd.fetcher = FileFetcher()
        rd.verify(bytes.fromhex("bb" * 32), bytes.fromhex("aa" * 32))
        rd.verify(bytes.fromhex("bb" * 32), bytes.fromhex("cc" * 32))
        rd.accept_external({"type": "tuf-revocations", "metadata_b64": __import__("base64").b64encode(
            repo.revocation_message("dd" * 32)).decode()})
    try:
        raise ValueError("warm traceback")
    except ValueError:
        traceback.format_exc()
    import http.client  # noqa: F401
    import socket
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).close()


def record(install_dir, bundle, roots_json, out):
    roots = json.loads(roots_json)
    sys.path[:] = [install_dir] + roots
    dl, absent = [], []

    def hook(ev, args):
        if ev == "ctypes.dlopen" and args and args[0]:
            dl.append(args[0] if isinstance(args[0], str) else args[0].decode(errors="replace"))
    sys.addaudithook(hook)

    class Miss:
        @classmethod
        def find_spec(cls, name, path=None, target=None):
            absent.append(name)
            return None
    sys.meta_path.append(Miss)
    import _imp
    from importlib.machinery import PathFinder
    seen = {}

    class Spy:                       # same position and semantics as launch_v5.VerifyingFinder
        @classmethod
        def find_spec(cls, name, path=None, target=None):
            if name in sys.builtin_module_names or _imp.is_frozen(name):
                return None
            spec = PathFinder.find_spec(name, path, target)
            if spec is not None:
                seen[name] = spec
            return spec
    sys.meta_path.insert(0, Spy)
    import boot_v5
    for mname in boot_v5.SERVING_IMPORTS:
        __import__(mname)
    _warm(install_dir, bundle)
    for name, m in list(sys.modules.items()):           # imported before the spy (by this provisioning script)
        sp = getattr(m, "__spec__", None)
        if name not in seen and sp is not None and name != "__main__" and sp.origin not in (None, "built-in", "frozen"):
            seen[name] = sp
    mods = []
    for name, spec in sorted(seen.items()):
        if spec.origin in (None, "built-in", "frozen") or not os.path.isfile(spec.origin):
            if spec.submodule_search_locations:
                mods.append({"name": name, "ns": list(spec.submodule_search_locations)})
            continue
        mods.append({"name": name, "origin": spec.origin, "cached": getattr(spec, "cached", None),
                     "pkg": bool(spec.submodule_search_locations)})
    import boot_v5 as B
    Path(out).write_text(json.dumps({"modules": mods, "absent": sorted(set(absent)), "dlopen": dl,
                                     "mapped": sorted(B.mapped_libraries()), "python": sys.version.split()[0],
                                     "executable": sys.executable}))


def _pyc_fresh(src, pyc):
    try:
        b = open(pyc, "rb").read(16)
        st = os.stat(src)
    except OSError:
        return False
    flags = int.from_bytes(b[4:8], "little")
    if flags != 0:
        return False
    return int.from_bytes(b[8:12], "little") == int(st.st_mtime) & 0xFFFFFFFF and \
        int.from_bytes(b[12:16], "little") == st.st_size & 0xFFFFFFFF


def make_lock(install_dir, roots, key, out_lock, warm_bundle, python=None, work=None):
    """-> (lock dict, runtime document). roots: ordered list of library roots (stdlib, lib-dynload, site-packages)."""
    python = python or sys.executable
    install_dir = str(Path(install_dir).resolve())
    work = Path(work or Path(out_lock).parent)
    rec = work / "lock_record.json"
    r = subprocess.run([python, *py_flags(), str(Path(install_dir) / "provision_v5.py"), "record", install_dir,
                        str(warm_bundle), json.dumps(roots), str(rec)], capture_output=True, cwd=install_dir,
                       timeout=1200)
    if r.returncode != 0:
        raise RuntimeError(f"record failed: {r.stderr.decode()[-3000:]}")
    R = json.loads(rec.read_text())
    allr = [("gw", install_dir)] + [(f"r{i}", str(Path(p).resolve())) for i, p in enumerate(roots)]

    def tag(path):
        p = str(Path(path).resolve())
        best = None
        for t, base in allr:
            b = base.rstrip("\\/") + os.sep
            if (p.lower() if os.name == "nt" else p).startswith(b.lower() if os.name == "nt" else b):
                if best is None or len(base) > len(best[1]):
                    best = (t, base)
        if best is None:
            raise RuntimeError(f"module outside the lock roots: {p}")
        return best[0], os.path.relpath(p, best[1]).replace(os.sep, "/")
    modules, namespaces = {}, []
    for m in R["modules"]:
        if "ns" in m:                                # namespace package: no code, a locked search directory
            namespaces.append(m["name"])
            t, rel = tag(m["ns"][0])
            modules[m["name"]] = [t, rel, "", 1, "ns"]
            continue
        t, rel = tag(m["origin"])
        h = sha_file(m["origin"])
        if m["origin"].lower().endswith((".so", ".pyd")):
            modules[m["name"]] = [t, rel, h, int(m["pkg"]), "ext"]
        elif m["cached"] and os.path.exists(m["cached"]) and _pyc_fresh(m["origin"], m["cached"]):
            tc, relc = tag(m["cached"])
            if tc != t:
                raise RuntimeError(f"pyc in another root: {m['cached']}")
            modules[m["name"]] = [t, rel, h, int(m["pkg"]), "pyc", relc, sha_file(m["cached"])]
        else:
            modules[m["name"]] = [t, rel, h, int(m["pkg"]), "py"]
    native = {}
    for p in set(R["mapped"]) | {x for x in R["dlopen"] if os.path.isabs(x)} | {R["executable"]}:
        if os.path.isfile(p):
            native[p] = sha_file(p)
            rp = os.path.realpath(p)
            native[rp] = sha_file(rp)
    dlnames = sorted({x for x in R["dlopen"] if not os.path.isabs(x)})
    st = subprocess.run([python, *py_flags(), "-c",
                         "import sys,json\n"
                         "out={}\n"
                         "for n,m in sys.modules.items():\n"
                         "  s=getattr(m,'__spec__',None); f=getattr(m,'__file__',None)\n"
                         "  if f and s is not None and getattr(s,'origin',None)!='frozen': out[n]=f\n"
                         "print(json.dumps(out))"], capture_output=True, timeout=60)
    startup = {n: sha_file(f) for n, f in json.loads(st.stdout).items()}
    model_code = {f: sha_file(Path(install_dir) / f) for f in MODEL_LIB}
    doc = {"schema": "p4-runtime/5", "platform": sys.platform, "python": R["python"],
           "modules": {n: e[2] for n, e in sorted(modules.items())},
           "native": sorted({(os.path.basename(p), h) for p, h in native.items()}), "model_code": model_code}
    doc_raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    lock = {"schema": "p4-launch-lock/5", "build": "production", "roots": dict(allr), "modules": modules,
            "startup": startup, "native": native, "dlnames": dlnames, "absent": sorted(set(R["absent"]) - set(modules)),
            "namespaces": namespaces, "runtime_doc_sha256": hashlib.sha256(doc_raw).hexdigest(),
            "model_code": model_code, "created": time.time()}
    body = marshal.dumps(lock)
    Path(out_lock).write_bytes(hmac256(key, b"p4-launch-lock/5\0" + body) + body)
    rec.unlink()
    return lock, doc, doc_raw


def default_roots(python=None):
    """Library roots of an interpreter: site-packages first (venv, then system / user), then stdlib + extensions."""
    code = ("import json,os,site,sys,sysconfig\n"
            "p=sysconfig.get_paths()\n"
            "out=[]\n"
            "for x in site.getsitepackages()+[site.getusersitepackages()]+[p['purelib'],p['platlib'],p['stdlib'],"
            "p['platstdlib'],os.path.join(sys.base_prefix,'DLLs'),os.path.join(p['stdlib'],'lib-dynload')]:\n"
            "  x=os.path.realpath(x)\n"
            "  if os.path.isdir(x) and x not in out: out.append(x)\n"
            "print(json.dumps(out))")
    r = subprocess.run([python or sys.executable, "-c", code], capture_output=True, timeout=60)
    return json.loads(r.stdout)


def extractor_xiiotid(feature_names):
    names = list(feature_names)
    return {"name": "x-iiotid-flow-features", "window": "per flow (Zeek conn-style record, as in X-IIoTID)",
            "padding": "none (one row per flow)", "missing": "NaN -> training median (preprocess.json)",
            "timestamp_resolution": "1e-6 s (Zeek ts / duration)", "features": names,
            "features_sha256": hashlib.sha256(json.dumps(names).encode()).hexdigest()}


def make_bundle_v5(src_v3, dst, compatible, relations_path, policy=None, note="", model_code=None, extractor=None):
    import formats_v5 as F
    from formats_v2 import canon
    src, dst = Path(src_v3), Path(dst)
    m3 = json.loads((src / "manifest.json").read_bytes())
    schema = json.loads((src / "feature_schema.json").read_bytes())
    names = [r["name"] for r in schema["raw_features"]]
    rel_c = canon(json.loads(Path(relations_path).read_bytes()))
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True)
    for f in ("weights.safetensors", "feature_schema.json", "preprocess.json", "vocabulary.json", "input_domain.json"):
        shutil.copyfile(src / f, dst / f)
    (dst / "relations.json").write_bytes(rel_c)
    mc = model_code or {f: sha_file(MODEL_LIB_SRC / f) for f in MODEL_LIB}
    m5 = F.make_v5_manifest(m3, compatible, mc, extractor or extractor_xiiotid(names),
                            hashlib.sha256(rel_c).hexdigest(), policy, note)
    raw = canon(m5)
    (dst / "manifest.json").write_bytes(raw)
    return dst, hashlib.sha256(raw).digest()


def mac_json(path, body, key, label):
    import hmac
    b = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    Path(path).write_text(json.dumps({"body": body, "mac": hmac.new(key, label.encode() + b"\0" + b,
                                                                     "sha256").hexdigest()}))


def new_keys(key_dir):
    """Supervisor MAC key, Ed25519 alert key, plant key (copy) in the supervisor-only key directory."""
    import channel_v5 as C
    kd = Path(key_dir)
    kd.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(kd, 0o700)
    (kd / "supervisor.key").write_bytes(os.urandom(32))
    raw, pub = C.ed25519_new()
    (kd / "alert.key").write_bytes(raw)
    (kd / "plant.key").write_bytes(os.urandom(32))
    for f in ("supervisor.key", "alert.key", "plant.key"):
        if os.name != "nt":
            os.chmod(kd / f, 0o600)
    return pub


def provision(state_dir, key_dir, cfg):
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    key = (Path(key_dir) / "supervisor.key").read_bytes()
    from lightclient_v5 import MacStateV5
    cfg = {**cfg, "state_dir": str(sd), "alert_key_file": str(Path(key_dir) / "alert.key"),
           "plant_key_file": str(Path(key_dir) / "plant.key"), "provisioned_at": time.time()}
    mac_json(Path(key_dir) / "config.json", cfg, key, "config")
    MacStateV5(sd / "reader_state.json", key, "reader").save({"provisioned": True})
    MacStateV5(sd / "release_state.json", key, "release").save({"provisioned": True})
    return Path(key_dir) / "config.json"


def launch_cmd(install_dir, key_dir, lock_path, python=None):
    return [python or sys.executable, *py_flags(), str(Path(install_dir) / "launch_v5.py"),
            str(Path(key_dir) / "supervisor.key"), str(lock_path), "supervisor", str(Path(key_dir) / "config.json")]


if __name__ == "__main__":
    if sys.argv[1] == "record":
        record(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
