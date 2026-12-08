"""Boot of the v5 supervisor (imported by launch_v5.py THROUGH the verifying import hook; R3 M1/M2, R9 minor 2).

  1. configuration: canonical JSON under HMAC-SHA256 with the key the launcher read (CONFIG_FORGED / _UNREADABLE);
  2. environment: loader variables (LD_PRELOAD, LD_LIBRARY_PATH, LD_AUDIT, DYLD_*) present -> FATAL (they act at exec,
     before any check: the service unit must not set them); OMP_/KMP_/MKL_/TORCH*/PYTHON*/... dropped unless the
     configuration sets them; PATH replaced by the configured value (PATH takes part in DLL search on Windows);
  3. native code: every native library in the lock (the interpreter binary, libpython, libc, torch's .so / .dll
     files, ...) is hashed by path (RUNTIME_MODIFIED); on Windows the DLL search order is restricted
     (SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) + add_dll_directory of locked directories only);
     after the serving imports every library MAPPED into the process must be a locked one (UNLOCKED_NATIVE);
  4. sys.path = the lock's roots (package metadata only - code comes through the hook), serving imports, then
     gateway_v5.supervisor_main. Build: production (no test hooks exist in v5).
"""
import hashlib
import hmac
import json
import os
import sys
import time

SERVING_IMPORTS = ["numpy", "torch", "rlp", "eth_keys", "eth_utils", "eth_abi", "truststore", "ssl", "http.client",
                   "urllib.parse", "encodings.idna", "hmac", "socket", "p4common", "p4data", "p4models", "formats_v2",
                   "formats_v3", "formats_v4", "formats_v5", "consistency_v5", "lightclient_v4", "lightclient_v5",
                   "tuf_v5", "channel_v5", "manifest", "gateway_v5", "cryptography.hazmat.primitives.asymmetric.ed25519", "psutil"]
LOADER_VARS = ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH")
ENV_PREFIXES = ("OMP_", "KMP_", "MKL_", "TORCH", "PYTORCH", "CUDA", "NUMPY", "OPENBLAS", "PYTHON", "GOMP_")


def fatal(code, detail=""):
    sys.stderr.write(f"P4FATAL {code} {str(detail)[:300]}\n")
    sys.stderr.flush()
    sys.exit(2)


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def mapped_libraries():
    if sys.platform.startswith("linux"):
        out = set()
        with open("/proc/self/maps") as f:
            for ln in f:
                parts = ln.split()
                if len(parts) >= 6 and parts[5].startswith("/") and (".so" in parts[5] or parts[5].endswith("python3")
                                                                     or "/python3." in parts[5]):
                    out.add(os.path.realpath(parts[5]))
        return out
    import psutil
    return {os.path.realpath(m.path) for m in psutil.Process().memory_maps(grouped=True)
            if m.path and m.path.lower().endswith((".dll", ".pyd", ".exe"))}


def norm(p):
    p = os.path.realpath(p)
    return p.replace("\\", "/").lower() if sys.platform == "win32" else p


def bind_env(cfg):
    bad = [k for k in LOADER_VARS if k in os.environ]
    if bad:
        fatal("ENV_LOADER_VARIABLE", ",".join(bad))
    want = cfg.get("env", {})
    removed = [k for k in list(os.environ) if k.upper().startswith(ENV_PREFIXES) and k not in want]
    for k in removed:
        del os.environ[k]
    os.environ.update({k: str(v) for k, v in want.items()})
    os.environ["PATH"] = cfg.get("path", "/usr/bin:/bin" if os.name != "nt" else os.environ.get("SystemRoot", "C:\\Windows")
                                 + "\\System32")
    return removed


def harden_dll_search(lock):
    if os.name != "nt":
        return None
    import ctypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ok = bool(k32.SetDefaultDllDirectories(0x00001000))           # LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
    dirs = sorted({os.path.dirname(p) for p in lock.get("native", {}) if "site-packages" in p.lower()})
    for d in dirs:
        if os.path.isdir(d):
            os.add_dll_directory(d)
    return {"SetDefaultDllDirectories": ok, "dll_dirs": len(dirs)}


def main(key, lock, lock_raw, role, cfg_path, records):
    t0 = time.perf_counter()
    try:
        doc = json.loads(open(cfg_path, encoding="utf-8").read())
        body = json.dumps(doc["body"], sort_keys=True, separators=(",", ":")).encode()
        ok = hmac.compare_digest(doc["mac"], hmac.new(key, b"config\0" + body, "sha256").hexdigest())
    except Exception as ex:  # noqa: BLE001
        fatal("CONFIG_UNREADABLE", f"{type(ex).__name__}: {ex}")
    if not ok:
        fatal("CONFIG_FORGED", "configuration fails its MAC")
    cfg = doc["body"]
    removed = bind_env(cfg)
    dll = harden_dll_search(lock)
    t1 = time.perf_counter()
    nbytes = 0
    for p, h in lock.get("native", {}).items():
        try:
            if sha_file(p) != h:
                fatal("RUNTIME_MODIFIED", p)
            nbytes += os.path.getsize(p)
        except OSError:
            fatal("RUNTIME_MODIFIED", f"missing {p}")
    t2 = time.perf_counter()
    sys.path[:] = [r for _, r in sorted(lock["roots"].items())]
    for m in SERVING_IMPORTS:
        __import__(m)
    t3 = time.perf_counter()
    allowed = {norm(p) for p in lock.get("native", {})}
    extra = sorted(p for p in mapped_libraries() if norm(p) not in allowed)
    if extra:
        fatal("UNLOCKED_NATIVE", ",".join(extra[:5]))
    info = {"role": role, "build": "production", "lock_sha256": hashlib.sha256(lock_raw).hexdigest(),
            "lock_modules": len(lock["modules"]), "lock_native": len(lock.get("native", {})),
            "native_bytes": nbytes, "native_hash_ms": round((t2 - t1) * 1e3, 1),
            "import_ms": round((t3 - t2) * 1e3, 1), "boot_ms": round((time.perf_counter() - t0) * 1e3, 1),
            "env_removed": removed, "dll_search": dll, "python": sys.version.split()[0], "uid": getattr(os, "getuid",
                                                                                                         lambda: None)(),
            "flags": {"I": sys.flags.isolated, "S": sys.flags.no_site, "B": sys.flags.dont_write_bytecode},
            "remote_debug_enabled": bool(getattr(sys, "is_remote_debug_enabled", lambda: False)()),
            "import_records_at_boot": len(records)}
    import gateway_v5
    gateway_v5.supervisor_main(cfg, key, lock, records, info)
