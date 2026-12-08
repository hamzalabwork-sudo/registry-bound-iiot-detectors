"""Entry point of the v4 gateway processes (round-3 triage C1): every check runs BEFORE any gateway or library module
is imported, and the interpreter is started isolated.

The plant / service manager starts this file as
    python -I -S -B boot_v4.py supervisor <state_dir>/config.json
  -I  isolated mode: no script directory or current directory on sys.path, PYTHON* environment variables ignored,
      no user site directory (so a hashlib.py / hmac.py planted next to this file is never imported);
  -S  the site module is not run: no .pth file of any site directory is executed;
  -B  no bytecode is written (cached .pyc files that ARE read are hashed in the lock).
sys.path is then built ONLY from the MAC-protected runtime lock.

supervisor:  (1) configuration: HMAC under <state_dir>/supervisor.key, else FATAL CONFIG_FORGED / CONFIG_UNREADABLE;
             (2) runtime lock: must exist and carry a valid HMAC (FATAL RUNTIME_LOCK_MISSING / RUNTIME_LOCK_FORGED -
                 a missing lock after provisioning is an alarm, never "first boot");
             (3) every file of the lock (gateway code, model library, stdlib and site-packages modules, their cached
                 bytecode, extension modules, DLLs) is re-hashed: a difference -> FATAL RUNTIME_MODIFIED;
             (4) every directory the lock controls (the installation tree, every directory holding a locked file and
                 its __pycache__, the top level of every sys.path root) may contain no .py / .pth / .dll / .pyd / .pyc
                 file that was not there at provisioning -> FATAL RUNTIME_UNEXPECTED_FILE;
             (5) the process must actually run isolated (sys.flags) -> else FATAL BOOT_NOT_ISOLATED;
             only then sys.path is set from the lock and the gateway is imported.
worker:      the configuration (incl. the lock) arrives as the first frame on stdin from the supervisor (never from a
             file); the same pre-import checks (3)-(5) run.
runtime-doc / lock: provisioning helpers (reference runtime document; per-installation lock body).
Unchecked root of trust (stated): the interpreter binary, its frozen / built-in modules, the stdlib modules imported
below (hashlib, hmac, json, os, struct, sys, time) and this file.
"""
import hashlib
import hmac
import json
import os
import struct
import sys
import time

SERVING_IMPORTS = ["numpy", "numpy.random", "torch", "rlp", "eth_keys", "eth_utils", "eth_abi", "psutil", "truststore",
                   "ssl", "http.client", "urllib.parse", "encodings.idna", "hmac", "p4common", "p4data", "p4models",
                   "formats_v2", "formats_v3", "formats_v4", "lightclient_v4", "manifest", "gateway_v4"]
CHECK_EXT = (".py", ".pth", ".dll", ".pyd", ".pyc")


def frame(obj):
    b = json.dumps({**obj, "arrays": []}).encode()
    sys.stdout.buffer.write(struct.pack(">I", len(b)) + b)
    sys.stdout.buffer.flush()


def fatal(code, detail=""):
    frame({"type": "FATAL", "code": code, "ok": False, "detail": str(detail)[:300], "t_wall": time.time()})
    sys.exit(2)


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def unseal(path, key, label):
    doc = json.loads(open(path, encoding="utf-8").read())
    body = json.dumps(doc["body"], sort_keys=True, separators=(",", ":")).encode()
    ok = hmac.compare_digest(doc["mac"], hmac.new(key, label.encode() + b"\0" + body, "sha256").hexdigest())
    return doc["body"], ok


def resolve_root(tag, roots, install_dir):
    return install_dir if tag == "gateway" else roots.get(tag)


def check_lock(lock, install_dir):
    """(3) + (4). Returns stats or calls fatal()."""
    roots = dict(lock["roots"])
    t0 = time.perf_counter()
    n = nbytes = 0
    for key, want in lock["files"].items():
        tag, rel = key.split(":", 1)
        base = resolve_root(tag, roots, install_dir)
        p = os.path.join(base, *rel.split("/")) if base else None
        if p is None or not os.path.isfile(p):
            fatal("RUNTIME_MODIFIED", f"missing {key}")
        if sha_file(p) != want:
            fatal("RUNTIME_MODIFIED", f"changed {key}")
        n += 1
        nbytes += os.path.getsize(p)
    t1 = time.perf_counter()
    ndirs = 0
    for key, allowed in lock["dirs"].items():
        tag, rel = key.split(":", 1)
        base = resolve_root(tag, roots, install_dir)
        d = os.path.join(base, *[x for x in rel.split("/") if x]) if base else None
        if d is None or not os.path.isdir(d):
            continue
        ok = set(allowed)
        for name in os.listdir(d):
            if name.lower().endswith(CHECK_EXT) and name not in ok:
                fatal("RUNTIME_UNEXPECTED_FILE", f"{key}/{name}")
        ndirs += 1
    # the installation tree is controlled as a whole: a NEW sub-directory holding code is unexpected too
    known = {k.split(":", 1)[1] for k in lock["dirs"] if k.startswith("gateway:")}
    for dirpath, _dn, fn in os.walk(install_dir):
        rel = os.path.relpath(dirpath, install_dir).replace(os.sep, "/")
        rel = "" if rel == "." else rel
        if rel not in known and any(f.lower().endswith(CHECK_EXT) for f in fn):
            fatal("RUNTIME_UNEXPECTED_FILE", f"gateway:{rel}/ (new directory with code files)")
    return {"lock_files_checked": n, "lock_bytes": nbytes, "lock_check_ms": round((t1 - t0) * 1e3, 1),
            "dirs_checked": ndirs, "dir_check_ms": round((time.perf_counter() - t1) * 1e3, 1)}


ENV_PREFIXES = ("OMP_", "KMP_", "MKL_", "TORCH", "PYTORCH", "CUDA", "NUMPY", "OPENBLAS", "PYTHON")


def bind_env(want):
    """Native libraries read their environment directly (OpenMP, MKL, torch): drop every such variable the
    configuration does not set, set the configured ones (bound by the MAC-protected configuration)."""
    removed = []
    for k in list(os.environ):
        if k.upper().startswith(ENV_PREFIXES) and k not in want:
            removed.append(k)
            del os.environ[k]
    os.environ.update({k: str(v) for k, v in want.items()})
    return removed


def isolated():
    return bool(sys.flags.isolated and sys.flags.no_site and sys.flags.ignore_environment and sys.flags.safe_path)


def set_path(lock, install_dir):
    roots = dict(lock["roots"])
    extra = [install_dir] + [roots[t] for t in lock["path_order"] if t != "gateway"]
    sys.path[:0] = [p for p in extra if p]


# ============================================================================ provisioning helpers
def _site_roots(install_dir):
    import site
    out = [("gateway", os.path.realpath(install_dir))]
    try:
        out.append(("usersite", os.path.realpath(site.getusersitepackages())))
    except Exception:  # noqa: BLE001
        pass
    for s in site.getsitepackages():
        out.append((f"site{len(out)}", os.path.realpath(s)))
    out.append(("base", os.path.realpath(sys.base_prefix)))
    return out


def _tag(p, roots):
    p = os.path.realpath(p)
    best = None
    for tag, r in roots:
        if p.lower().startswith(r.lower().rstrip("\\/") + os.sep):
            if best is None or len(r) > len(best[1]):
                best = (tag, r)
    if best is None:
        return None, None
    return best[0], os.path.relpath(p, best[1]).replace(os.sep, "/")


def closure(install_dir, roots):
    files = set()
    for m in list(sys.modules.values()):
        for attr in ("__file__", "__cached__"):
            f = getattr(m, attr, None)
            if isinstance(f, str) and f and os.path.isfile(f):
                t, rel = _tag(f, roots)
                if t:
                    files.add((t, rel))
    try:
        import psutil
        for mm in psutil.Process().memory_maps(grouped=True):
            p = mm.path
            if p and p.lower().endswith((".dll", ".pyd", ".so")) and os.path.isfile(p):
                t, rel = _tag(p, roots)
                if t:
                    files.add((t, rel))
    except Exception:  # noqa: BLE001
        pass
    return files


def _warm(bundle):
    """Exercise the serving code paths once (load a v4 bundle, decide on zeros) so the closure is complete."""
    import numpy as np
    import formats_v4
    m, _ = formats_v4.read_manifest_v4(bundle)
    v, det = formats_v4.verify_bundle_v4(bundle, m["runtime"]["sha256"], m["model_code"])
    det.decide(np.zeros((4, len(det.feature_schema["raw_features"]))))
    formats_v4.DomainCheck(v.domain, det.feature_schema)(np.zeros((2, len(det.feature_schema["raw_features"]))))
    import lightclient_v4  # noqa: F401


def make_doc(install_dir, warm_bundle=None):
    roots = _site_roots(install_dir)
    sys.path[:0] = [r for t, r in roots if t != "base"]
    for m in SERVING_IMPORTS:
        __import__(m)
    if warm_bundle:
        _warm(warm_bundle)
    import numpy
    import torch
    files = {}
    for tag, rel in sorted(closure(install_dir, roots)):
        if rel.endswith(".pyc"):
            continue                                    # per-installation, hashed in the lock, not in the doc
        files[f"{tag}:{rel}"] = sha_file(os.path.join(dict(roots)[tag], *rel.split("/")))
    model_code = {f: files.get(f"gateway:{f}") for f in ("p4common.py", "p4data.py", "p4models.py")}
    return {"schema": "p4-runtime/4", "python": sys.version.split()[0], "implementation": sys.implementation.name,
            "torch": torch.__version__, "numpy": numpy.__version__, "platform": sys.platform,
            "isolated_start": isolated(), "path_order": [t for t, _ in roots if t != "base"], "files": files,
            "model_code": model_code}, roots


def make_lock(install_dir, approved_doc_path, warm_bundle=None):
    """Per-installation lock body: the approved document's files (each must hash equal HERE), the cached bytecode
    actually read, the directory allow-lists, the sys.path roots. Refuses (exit 3) if this installation differs."""
    raw = open(approved_doc_path, "rb").read()
    doc = json.loads(raw)
    cur, roots = make_doc(install_dir, warm_bundle)
    diff = sorted(k for k in set(doc["files"]) | set(cur["files"]) if doc["files"].get(k) != cur["files"].get(k))
    if diff:
        print(json.dumps({"error": "installation differs from the approved runtime document", "files": diff[:20]}))
        sys.exit(3)
    rd = dict(roots)
    files = dict(doc["files"])
    for tag, rel in sorted(closure(install_dir, roots)):
        if rel.endswith(".pyc"):
            files[f"{tag}:{rel}"] = sha_file(os.path.join(rd[tag], *rel.split("/")))
    dirs = {}
    ctl = {("gateway", "")}
    for key in files:
        tag, rel = key.split(":", 1)
        d = rel.rsplit("/", 1)[0] if "/" in rel else ""
        ctl.add((tag, d))
        if not d.endswith("__pycache__"):
            ctl.add((tag, (d + "/__pycache__").lstrip("/")))
    for tag, _ in roots:
        if tag != "base":
            ctl.add((tag, ""))
    for dirpath, _dn, _fn in os.walk(rd["gateway"]):
        rel = os.path.relpath(dirpath, rd["gateway"]).replace(os.sep, "/")
        ctl.add(("gateway", "" if rel == "." else rel))
    for tag, rel in sorted(ctl):
        d = os.path.join(rd[tag], *[x for x in rel.split("/") if x])
        # a controlled directory that does not exist yet (e.g. the installation's __pycache__) is recorded EMPTY:
        # if it appears later, every code file in it is unexpected
        dirs[f"{tag}:{rel}"] = sorted(n for n in os.listdir(d) if n.lower().endswith(CHECK_EXT))             if os.path.isdir(d) else []
    return {"schema": "p4-runtime-lock/4", "runtime_doc_sha256": hashlib.sha256(raw).hexdigest(),
            "roots": [[t, r] for t, r in roots if t != "gateway"], "path_order": doc["path_order"],
            "files": files, "dirs": dirs, "model_code": doc["model_code"], "python": doc["python"],
            "torch": doc["torch"], "numpy": doc["numpy"]}


# ============================================================================ main
def main():
    t_start = time.perf_counter()
    role = sys.argv[1]
    if role == "runtime-doc":
        install, out = sys.argv[2], sys.argv[3]
        doc, _ = make_doc(install, sys.argv[4] if len(sys.argv) > 4 else None)
        open(out, "w", encoding="utf-8").write(json.dumps(doc, sort_keys=True, separators=(",", ":")))
        print(json.dumps({"files": len(doc["files"]), "isolated": doc["isolated_start"]}))
        return
    if role == "lock":
        install, approved, out = sys.argv[2], sys.argv[3], sys.argv[4]
        body = make_lock(install, approved, sys.argv[5] if len(sys.argv) > 5 else None)
        open(out, "w", encoding="utf-8").write(json.dumps(body, sort_keys=True, separators=(",", ":")))
        print(json.dumps({"files": len(body["files"]), "dirs": len(body["dirs"])}))
        return
    if role == "supervisor":
        cfg_path = sys.argv[2]
        sd = os.path.dirname(os.path.abspath(cfg_path))
        try:
            key = open(os.path.join(sd, "supervisor.key"), "rb").read()
            cfg, ok = unseal(cfg_path, key, "config")
        except Exception as ex:  # noqa: BLE001
            fatal("CONFIG_UNREADABLE", f"{type(ex).__name__}: {ex}")
        if not ok:
            fatal("CONFIG_FORGED", "configuration fails its MAC")
        if cfg.get("require_isolated", True) and not isolated():
            fatal("BOOT_NOT_ISOLATED", f"flags {sys.flags}")
        lock_path = os.path.join(sd, "runtime_lock.json")
        if not os.path.exists(lock_path):
            fatal("RUNTIME_LOCK_MISSING", "no runtime lock after provisioning (deleted?) - refuse")
        try:
            lock, lok = unseal(lock_path, key, "runtime")
        except Exception:  # noqa: BLE001
            lock, lok = None, False
        if not lok:
            fatal("RUNTIME_LOCK_FORGED", "runtime lock fails its MAC")
        del key
        env_removed = bind_env(cfg.get("env", {}))
        info = {"isolated": isolated(), "env_removed": env_removed, "flags": {"I": sys.flags.isolated, "S": sys.flags.no_site,
                                                    "B": sys.flags.dont_write_bytecode},
                "remote_debug_enabled": bool(getattr(sys, "is_remote_debug_enabled", lambda: None)())}
        info.update(check_lock(lock, cfg["install_dir"]))
        set_path(lock, cfg["install_dir"])
        t_imp = time.perf_counter()
        for m in SERVING_IMPORTS:
            __import__(m)
        info["import_ms"] = round((time.perf_counter() - t_imp) * 1e3, 1)
        info["boot_ms"] = round((time.perf_counter() - t_start) * 1e3, 1)
        import gateway_v4
        gateway_v4.supervisor_main(cfg, lock, sys.stdout.buffer, info)
        return
    if role == "worker":
        n = struct.unpack(">I", sys.stdin.buffer.read(4))[0]
        cfg = json.loads(sys.stdin.buffer.read(n))
        if not isolated():
            fatal("BOOT_NOT_ISOLATED", f"flags {sys.flags}")
        info = check_lock(cfg["lock"], cfg["install_dir"])
        bind_env(cfg.get("env", {}))
        set_path(cfg["lock"], cfg["install_dir"])
        import gateway_v4
        gateway_v4.worker_main(cfg, sys.stdout.buffer, info)
        return
    fatal("BAD_ROLE", role)


if __name__ == "__main__":
    main()
