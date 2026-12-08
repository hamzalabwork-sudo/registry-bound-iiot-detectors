"""Entry point of the gateway processes (triage B2/B3/B4): checks BEFORE importing the gateway code.

  python boot_v3.py supervisor <state_dir>/config.json
  python boot_v3.py worker     <worker config written by the supervisor>
  python boot_v3.py runtime-doc <install_dir> <out.json> <v2 bundle for the warm-up>

supervisor: (1) the configuration must carry a valid HMAC under <state_dir>/supervisor.key (CONFIG_FORGED otherwise);
            (2) if a sealed runtime lock exists (written after the last registry-confirmed load), every file it lists
                (gateway code, stdlib and site-packages modules, extension modules, DLLs) is re-hashed BEFORE any of
                them is imported; a difference stops the boot (RUNTIME_MODIFIED) - so a module edited on disk is not
                executed by the next start. Only the interpreter, the stdlib modules this file itself imports and
                this file are outside the check (root of trust; a measured boot / IMA would cover them).
worker:     the same pre-import check against the lock the supervisor hands over.
Only stdlib here; frames use the same length-prefixed JSON format as gateway_v3.send.
"""
import hashlib
import hmac
import json
import os
import site
import struct
import sys
import time

SERVING_IMPORTS = ["numpy", "numpy.random", "torch", "rlp", "eth_keys", "eth_utils", "psutil", "truststore", "urllib.request", "ssl",
                   "encodings.idna", "http.client", "hmac", "formats_v2", "formats_v3", "lightclient_v3", "manifest",
                   "gateway_v3"]


def frame(obj):
    b = json.dumps({**obj, "arrays": []}).encode()
    sys.stdout.buffer.write(struct.pack(">I", len(b)) + b)
    sys.stdout.buffer.flush()


def fatal(code, detail=""):
    frame({"type": "FATAL", "code": code, "ok": False, "detail": str(detail)[:300], "t_wall": time.time()})
    sys.exit(2)


def roots(install_dir):
    out = [("gateway", os.path.realpath(install_dir))]
    try:
        out.append(("usersite", os.path.realpath(site.getusersitepackages())))
    except Exception:  # noqa: BLE001
        pass
    for s in site.getsitepackages():
        out.append((f"site{len(out)}", os.path.realpath(s)))
    out.append(("base", os.path.realpath(sys.base_prefix)))
    return dict(out)


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def check_lock(files, install_dir, scope="full"):
    """Re-hash the files of the lock; returns (n_files, bytes, ms) or calls fatal()."""
    rt = roots(install_dir)
    t0 = time.perf_counter()
    n = nbytes = 0
    for key, want in files.items():
        tag, rel = key.split(":", 1)
        if scope == "gateway" and tag != "gateway":
            continue
        base = rt.get(tag)
        p = os.path.join(base, *rel.split("/")) if base else None
        if p is None or not os.path.isfile(p):
            fatal("RUNTIME_MODIFIED", f"missing {key}")
        if sha_file(p) != want:
            fatal("RUNTIME_MODIFIED", f"changed {key}")
        n += 1
        nbytes += os.path.getsize(p)
    return n, nbytes, round((time.perf_counter() - t0) * 1e3, 1)


def unseal(path, key, label):
    doc = json.loads(open(path, encoding="utf-8").read())
    body = json.dumps(doc["body"], sort_keys=True, separators=(",", ":")).encode()
    ok = hmac.compare_digest(doc["mac"], hmac.new(key, label.encode() + b"\0" + body, "sha256").hexdigest())
    return doc["body"], ok


def main():
    t_start = time.perf_counter()
    role = sys.argv[1]
    if role == "runtime-doc":
        install, out, bundle = sys.argv[2], sys.argv[3], sys.argv[4]
        sys.path.insert(0, install)
        for m in SERVING_IMPORTS:
            __import__(m)
        import numpy as np
        import formats_v2
        v, det = formats_v2.verify_bundle(bundle)
        det.decide(np.zeros((4, len(det.feature_schema["raw_features"]))))
        import formats_v3
        doc = formats_v3.runtime_doc(install, extra=[os.path.join(install, "ModelRegistryV3.json")])
        open(out, "w", encoding="utf-8").write(json.dumps(doc, sort_keys=True, separators=(",", ":")))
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
        info = {"remote_debug_disabled": os.environ.get("PYTHON_DISABLE_REMOTE_DEBUG") == "1"}
        lock_path = os.path.join(sd, "runtime_lock.json")
        if os.path.exists(lock_path):
            try:
                lock, lok = unseal(lock_path, key, "runtime")
            except Exception:  # noqa: BLE001
                lock, lok = None, False
            if not lok:
                fatal("RUNTIME_LOCK_FORGED", "runtime lock fails its MAC")
            if cfg.get("boot_check", "full") != "off":
                n, nb, ms = check_lock(lock["files"], cfg["install_dir"], cfg.get("boot_check", "full"))
                info.update(lock_files_checked=n, lock_bytes=nb, lock_check_ms=ms)
        else:
            info["lock"] = "none (first boot: the runtime is checked against the manifest at load)"
        del key
        sys.path.insert(0, cfg["install_dir"])
        t_imp = time.perf_counter()
        for m in SERVING_IMPORTS:
            __import__(m)
        info["import_ms"] = round((time.perf_counter() - t_imp) * 1e3, 1)
        info["boot_ms"] = round((time.perf_counter() - t_start) * 1e3, 1)
        import gateway_v3
        gateway_v3.supervisor_main(cfg, sys.stdout.buffer, info)
        return
    if role == "worker":
        cfg = json.loads(open(sys.argv[2], encoding="utf-8").read())
        if cfg.get("lock_files"):
            check_lock(cfg["lock_files"], cfg["install_dir"], cfg.get("boot_check", "full"))
        sys.path.insert(0, cfg["install_dir"])
        import gateway_v3
        gateway_v3.worker_main(cfg, sys.stdout.buffer)
        return
    fatal("BAD_ROLE", role)


if __name__ == "__main__":
    main()
