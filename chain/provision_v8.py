"""Provisioning of a v8 gateway = provision_v7 with the round-7 TARGETED changes only.

  * installs the v8 gateway (launch_v8 / boot_v8 / gateway_v8 / lightclient_v8 / tuf_v8 + the v7/v6 modules they build
    on); lock tag "p4-launch-lock/8".
  * HOST-ROOT ATTESTATION: make_lock runs on the HOST (outside any user namespace) and records, for every path of the
    launcher's secure-path walk (launch_v8.secure_paths) that is owned by host uid 0, its (st_dev, st_ino) in the lock
    field "host_root_paths" (+ the real path of symlinks). Inside a namespace launch_v8 / boot_v8 trust an overflowuid
    owner only for these paths.
  * runtime id = launch_v8.runtime_id(lock, sha256(installed launcher), BUILD, readonly) with readonly = the default
    of the target (True on POSIX: --readonly-code is on by default; False on Windows, where the walk does not apply).
  * launch_cmd(..., readonly_code=True): passes --no-readonly-code only when readonly_code is False.
Everything else (layouts v6 / v7, keys, MAC'd configuration, bundles) is unchanged.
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
GATEWAY_FILES = ["provision_v8.py", "launch_v8.py", "boot_v8.py", "gateway_v8.py", "lightclient_v8.py", "tuf_v8.py",
                 "provision_v7.py", "launch_v7.py", "boot_v7.py", "gateway_v7.py", "lightclient_v7.py",
                 "tuf_v7.py", "provision_v6.py", "launch_v6.py", "boot_v6.py", "gateway_v6.py", "channel_v6.py", "formats_v6.py",
                 "formats_v5.py", "formats_v4.py", "formats_v3.py", "formats_v2.py", "consistency_v5.py",
                 "lightclient_v4.py", "lightclient_v5.py", "lightclient_v6.py", "tuf_v5.py", "tuf_v6.py", "manifest.py",
                 "ModelRegistryV4.json", "ModelRegistryV5.json", "ModelRegistryV6.json"]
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


def install(dst, src=HERE, build="production"):
    dst = Path(dst)
    dst.mkdir(parents=True, exist_ok=True)
    for f in GATEWAY_FILES:
        shutil.copyfile(Path(src) / f, dst / f)
    for f in MODEL_LIB:
        shutil.copyfile(MODEL_LIB_SRC / f, dst / f)
    if build != "production":
        lp = dst / "launch_v8.py"
        t = lp.read_bytes()
        assert t.count(b'BUILD = "production"') == 1
        lp.write_bytes(t.replace(b'BUILD = "production"', b'BUILD = "' + build.encode() + b'"'))
    return dst


# ============================================================================ record mode (separate process)
def _warm(install_dir, bundle):
    import tempfile
    import traceback

    import numpy as np

    import channel_v6
    import consistency_v5
    import formats_v6 as F
    import gateway_v7
    import gateway_v8
    import lightclient_v8 as LC
    import tuf_v8 as T
    m, _ = F.read_manifest_v6(bundle)
    v, det = F.verify_bundle_v6(bundle, m["runtime"]["compatible"][0], m["model_code"])
    X = np.zeros((4, len(det.feature_schema["raw_features"])))
    det.decide(X)
    F.DomainCheck(v.domain, det.feature_schema)(X)
    consistency_v5.ConsistencyCheck(v.relations, [r["name"] for r in det.feature_schema["raw_features"]])(X)
    F.compare(F.integrity_report(det, v), v.expected(det))
    gateway_v7.params_finite(det)
    gateway_v8.critical_digest(det)
    F.globals_fingerprint(v.mods)
    v.blobs_ok()
    from eth_keys import keys as ek
    pk = ek.PrivateKey(os.urandom(32))
    d = LC.action_digest(1, pk.public_key.to_checksum_address(), 1, b"\1" * 32, 0, 1, 1)
    sig = pk.sign_msg_hash(d).to_bytes()
    LC.recover65(d, sig.hex())
    LC.recover_words(d, [sig[:32], sig[32:64]])
    LC.mpt_get(LC.EMPTY_TRIE, b"\1" * 20, [])
    LC.check_sig_format([sig.hex()])
    raw, pub = channel_v6.ed25519_new()
    channel_v6.ed25519_load(raw).sign(b"x")
    channel_v6.pack({"a": 1}, [np.zeros(3)])
    import ssl

    import truststore
    truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ssl.create_default_context()
    import ctypes
    if sys.platform.startswith("linux"):
        ctypes.CDLL(None, use_errno=True).prctl(3, 0, 0, 0, 0)
    with tempfile.TemporaryDirectory() as td:
        adm = T.AdminV6(Path(td) / "w", mode="inproc").setup()
        gw = "bb" * 32
        adm.release(T.own_track_id(bytes.fromhex(gw)), 1, "aa" * 32, int(time.time()) + 3600)
        adm.revoke("cc" * 32)
        anchor = adm.anchor("http://x/metadata/")
        rd = T.TufReaderV8(anchor, "http://x/metadata/", Path(td) / "c", fetcher=T.MemFetcher(adm.server.get),
                           max_anchor_age_s=86400)
        T.HttpsFetcherV8()
        for mh in ("aa" * 32, "cc" * 32):
            try:
                rd.verify(bytes.fromhex(gw), bytes.fromhex(mh))
            except Exception:  # noqa: BLE001
                pass
        try:
            rd.accept_external({"type": "tuf-revocations", "metadata_b64": __import__("base64").b64encode(
                adm.revocation_message("dd" * 32)).decode()})
        except Exception:  # noqa: BLE001
            pass
        rd.bandwidth()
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

    class Spy:                       # same position and semantics as launch_v6.VerifyingFinder
        @classmethod
        def find_spec(cls, name, path=None, target=None):
            if name in sys.builtin_module_names or _imp.is_frozen(name):
                return None
            spec = PathFinder.find_spec(name, path, target)
            if spec is not None:
                seen[name] = spec
            return spec
    sys.meta_path.insert(0, Spy)
    import boot_v8
    for mname in boot_v8.SERVING_IMPORTS:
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
    import boot_v8 as B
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


def _service_env():
    """The record run sees the SAME environment as the service unit (PATH only on Linux), so the files it maps (e.g.
    the C.UTF-8 locale chosen by Python's C-locale coercion) are the ones the supervisor maps (boot_v7 checks EVERY
    file-backed mapping)."""
    if os.name == "nt":
        return None
    return {"PATH": "/usr/bin:/bin", "HOME": "/tmp"}


def make_lock(install_dir, roots, key, out_lock, warm_bundle, python=None, work=None):
    """-> (lock dict, runtime document). roots: ordered list of library roots (stdlib, lib-dynload, site-packages)."""
    python = python or sys.executable
    install_dir = str(Path(install_dir).resolve())
    work = Path(work or Path(out_lock).parent)
    rec = work / "lock_record.json"
    r = subprocess.run([python, *py_flags(), str(Path(install_dir) / "provision_v8.py"), "record", install_dir,
                        str(warm_bundle), json.dumps(roots), str(rec)], capture_output=True, cwd=install_dir,
                       timeout=1200, env=_service_env())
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
                         "if sys.platform.startswith('linux'):\n"
                         "  import ctypes\n"
                         "  ctypes.CDLL(None)\n"
                         "out={}\n"
                         "for n,m in sys.modules.items():\n"
                         "  s=getattr(m,'__spec__',None); f=getattr(m,'__file__',None)\n"
                         "  if f and s is not None and getattr(s,'origin',None)!='frozen': out[n]=f\n"
                         "print(json.dumps(out))"], capture_output=True, timeout=60)
    startup = {n: sha_file(f) for n, f in json.loads(st.stdout).items()}
    model_code = {f: sha_file(Path(install_dir) / f) for f in MODEL_LIB}
    lock = {"schema": "p4-launch-lock/8", "build": "production", "roots": dict(allr), "modules": modules,
            "startup": startup, "native": native, "dlnames": dlnames, "absent": sorted(set(R["absent"]) - set(modules)),
            "namespaces": namespaces, "created": time.time()}
    import launch_v8
    lock["host_root_paths"] = host_root_attestation(lock, str(Path(install_dir) / "launch_v8.py"))
    build = _image_build(install_dir)
    lock["build"] = build
    readonly = os.name != "nt"
    rid = _runtime_id_for(lock, R["python"], python, install_dir, readonly)
    doc = {"schema": "p4-runtime/8", "runtime_id": rid, "build": build, "python": R["python"], "platform": sys.platform,
           "readonly_code": readonly, "modules": len(modules), "native": len(native),
           "model_code": launch_v8.model_code_of(lock)}
    doc_raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    body = marshal.dumps(lock)
    Path(out_lock).write_bytes(hmac256(key, b"p4-launch-lock/8\0" + body) + body)
    rec.unlink()
    return lock, doc, doc_raw


def host_root_attestation(lock, launcher):
    """On the HOST (never inside a user namespace): path -> [st_dev, st_ino] of every secure-walk path (and symlink
    target) owned by host uid 0."""
    if os.name == "nt":
        return {}
    try:
        if open("/proc/self/uid_map").read().split() != ["0", "0", "4294967295"]:
            raise RuntimeError("host-root attestation must be recorded outside a user namespace")
    except OSError:
        pass
    import launch_v8
    out = {}
    for p in launch_v8.secure_paths(lock, launcher):
        for q in {p, os.path.realpath(p)}:
            try:
                st = os.lstat(q) if q == p else os.stat(q)
            except OSError:
                continue
            if st.st_uid == 0:
                out[q] = [st.st_dev, st.st_ino]
    return out


def _image_build(install_dir):
    t = (Path(install_dir) / "launch_v8.py").read_text(encoding="utf-8")
    for ln in t.splitlines():
        if ln.startswith("BUILD = "):
            return ln.split("=", 1)[1].strip().strip('"')
    raise RuntimeError("launcher without BUILD")


def _runtime_id_for(lock, py_version, python, install_dir, readonly=True):
    """The runtime id as the TARGET interpreter's INSTALLED launcher computes it (python version / platform of that
    interpreter, sha256 of the installed launcher file, its BUILD)."""
    import tempfile
    lp = str(Path(install_dir).resolve() / "launch_v8.py")
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "lock.marshal"
        p.write_bytes(marshal.dumps(lock))
        code = ("import sys, marshal, importlib.util as u; s = u.spec_from_file_location('l7', %r); "
                "m = u.module_from_spec(s); s.loader.exec_module(m); "
                "print(m.runtime_id(marshal.loads(open(%r, 'rb').read()), m._sha(m._read(%r)), m.BUILD, %r))"
                % (lp, str(p), lp, bool(readonly)))
        r = subprocess.run([python or sys.executable, "-I", "-S", "-B", "-c", code], capture_output=True, timeout=120)
        if r.returncode != 0:
            raise RuntimeError(r.stderr.decode()[-500:])
        return r.stdout.decode().strip()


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


def extractor_cic2025(feature_names):
    names = list(feature_names)
    return {"name": "cic-iiot2025-window-features", "window": "1-s device window (DataSense F_strict features)",
            "padding": "empty windows are rows (all-zero counters)", "missing": "NaN -> training median (preprocess.json)",
            "timestamp_resolution": "as captured (capture artefact columns removed in F_strict)", "features": names,
            "features_sha256": hashlib.sha256(json.dumps(names).encode()).hexdigest()}


def make_bundle_v6(src_v3, dst, compatible, relations_path, policy=None, note="", model_code=None, extractor=None):
    import formats_v6 as F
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
    m5 = F.make_v6_manifest(m3, compatible, mc, extractor or extractor_xiiotid(names),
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
    import channel_v6 as C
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


def provision(state_dir, key_dir, cfg, service_uid=None, service_gid=None):
    """MAC'd configuration + empty MAC'd state; SETS THE MODES (and, as root of the namespace / system, the owner) of
    the key and state directories. The configuration file stays owned by the installer, read-only to the service."""
    sd, kd = Path(state_dir), Path(key_dir)
    sd.mkdir(parents=True, exist_ok=True)
    key = (kd / "supervisor.key").read_bytes()
    from lightclient_v6 import MacStateV6
    cfg = {**cfg, "state_dir": str(sd), "key_dir": str(kd), "alert_key_file": str(kd / "alert.key"),
           "plant_key_file": str(kd / "plant.key"), "provisioned_at": time.time()}
    cfg_path = kd.parent / (kd.name + "_config.json") if cfg.get("config_outside_keys") else kd / "config.json"
    mac_json(cfg_path, cfg, key, "config")
    MacStateV6(sd / "reader_state.json", key, "reader").save({"provisioned": True})
    MacStateV6(sd / "release_state.json", key, "release").save({"provisioned": True})
    if os.name != "nt":
        for f in ("supervisor.key", "alert.key", "plant.key"):
            os.chmod(kd / f, 0o600)
        for f in sd.iterdir():
            os.chmod(f, 0o600)
        os.chmod(cfg_path, 0o644 if service_uid is not None else 0o600)
        os.chmod(sd, 0o700)
        os.chmod(kd, 0o700)
        if service_uid is not None:
            for p in [kd, sd, *kd.iterdir(), *sd.iterdir()]:
                if p != cfg_path:
                    os.chown(p, service_uid, service_gid if service_gid is not None else service_uid)
    return cfg_path


def code_readonly(install_dir):
    """Installation (gateway code + model library) read-only: files 0444, directories 0555."""
    if os.name == "nt":
        return
    for root, dirs, files in os.walk(install_dir):
        for f in files:
            os.chmod(os.path.join(root, f), 0o444)
        os.chmod(root, 0o555)


def launch_cmd(install_dir, key_dir, lock_path, python=None, cfg_path=None, readonly_code=True):
    return [python or sys.executable, *py_flags(), str(Path(install_dir) / "launch_v8.py"),
            str(Path(key_dir) / "supervisor.key"), str(lock_path), "supervisor",
            str(cfg_path or Path(key_dir) / "config.json")] + ([] if readonly_code else ["--no-readonly-code"])


def service_owner(key_dir, state_dir, sock_dir, install_dir, uid, gid, lock_path=None, lock_owner_uid=None,
                  copy_state_from=None, layout="v7"):
    """Run as the root of the gateway host (here: uid 0 of the user namespace). layout "v7": key directory, key files
    and configuration owned by the installer (this account), group = the service account's gid, dir 0750, files 0440
    (readable, not replaceable by the service); layout "v6": the v6 layout (key directory -> the service account,
    0700; configuration 0644 inside it). State 0700 and socket directory 0755 -> the service account either way."""
    if copy_state_from:
        shutil.copytree(copy_state_from, state_dir, dirs_exist_ok=True)
    for d, mode in ((state_dir, 0o700), (sock_dir, 0o755)):
        d = Path(d)
        d.mkdir(parents=True, exist_ok=True)
        for p in [d, *d.rglob("*")]:
            os.chown(p, uid, gid)
        os.chmod(d, mode)
    kd = Path(key_dir)
    if layout == "v6":
        for p in [kd, *kd.rglob("*")]:
            if p.name.endswith("config.json") and p.parent == kd:
                continue
            os.chown(p, uid, gid)
        os.chmod(kd, 0o700)
        for c in kd.glob("*config.json"):
            os.chmod(c, 0o644)
    else:
        for p in [kd, *kd.rglob("*")]:
            os.chown(p, os.getuid(), gid)
            os.chmod(p, 0o750 if p.is_dir() else 0o440)
    code_readonly(install_dir)
    if lock_path and lock_owner_uid is not None:          # test configurations only (writable lock)
        os.chown(lock_path, lock_owner_uid, lock_owner_uid)


if __name__ == "__main__":
    if sys.argv[1] == "record":
        record(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
    elif sys.argv[1] == "service-owner":
        a = json.loads(sys.argv[2])
        service_owner(a["key_dir"], a["state_dir"], a["sock_dir"], a["install_dir"], a["uid"], a["gid"],
                      a.get("lock_path"), a.get("lock_owner_uid"), a.get("copy_state_from"), a.get("layout", "v7"))
