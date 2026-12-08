"""Boot of the v8 supervisor = boot_v7 with the round-7 TARGETED changes only (imported by launch_v8.py through the
verifying import hook).

  * KEY FILE MODES (TRIAGE B5): the key directory and every key file the configuration names (supervisor.key,
    alert_key_file, plant_key_file) must not be accessible to "others" (mode & 0o007 == 0); otherwise P4FATAL KEY_MODE.
  * TRUSTED OWNERS: {0, owner of the launcher}; an overflowuid owner (unmapped host account inside a user namespace)
    counts only for a path the installer attested as host-root-owned (lock "host_root_paths", see launch_v8). v7
    trusted overflowuid for the key directory unconditionally.
  * serves gateway_v8.SupervisorV8.
Everything else (A6 mapped files, A7 hardening report, layouts, config_replaceable report) is unchanged from boot_v7.
"""
import hashlib
import hmac
import json
import os
import sys
import time

SERVING_IMPORTS = ["numpy", "torch", "rlp", "eth_keys", "eth_utils", "eth_abi", "truststore", "ssl", "http.client",
                   "urllib.parse", "encodings.idna", "hmac", "socket", "p4common", "p4data", "p4models", "formats_v2",
                   "formats_v3", "formats_v4", "formats_v5", "formats_v6", "consistency_v5", "lightclient_v4", "lightclient_v5",
                   "lightclient_v6", "lightclient_v7", "lightclient_v8", "tuf_v5", "tuf_v6", "tuf_v7", "tuf_v8", "channel_v6",
                   "manifest", "gateway_v6", "gateway_v7", "gateway_v8", "ctypes", "cryptography.hazmat.primitives.asymmetric.ed25519", "psutil"]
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
                parts = ln.split(None, 5)
                if len(parts) < 6:
                    continue
                path = parts[5].rstrip("\r\n")
                if not path.startswith("/"):
                    continue                                 # anonymous, [heap], [stack], [vdso], ...
                if path.endswith(" (deleted)"):
                    out.add(path)                            # never allow-listed: refused
                    continue
                out.add(os.path.realpath(path))
        return out
    import psutil
    return {os.path.realpath(m.path) for m in psutil.Process().memory_maps(grouped=True)
            if m.path and m.path.lower().endswith((".dll", ".pyd", ".exe"))}


def norm(p):
    p = os.path.realpath(p)
    return p.replace("\\", "/").lower() if sys.platform == "win32" else p


def bind_env(cfg, launch_info=None):
    # the exec-environment check (/proc/self/environ) is done by launch_v7 before PR_SET_DUMPABLE 0 (launch_info)
    bad = sorted(set([k for k in LOADER_VARS if k in os.environ] + list((launch_info or {}).get("exec_env_loader_vars")
                                                                        or [])))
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


def harden(cfg, launch_info=None):
    out = {"dumpable": None, "dumpable_at_start": (launch_info or {}).get("dumpable_at_start"), "no_new_privs": None,
           "yama_ptrace_scope": None}
    if not sys.platform.startswith("linux"):
        return out
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    PR_GET_DUMPABLE, PR_SET_NO_NEW_PRIVS = 3, 38
    out["no_new_privs"] = libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
    out["dumpable"] = libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0)
    try:
        out["yama_ptrace_scope"] = int(open("/proc/sys/kernel/yama/ptrace_scope").read().strip())
    except OSError:
        out["yama_ptrace_scope"] = None
    return out


def _trusted_uids():
    t = {0}
    try:
        t.add(os.stat(sys.argv[0]).st_uid)
    except OSError:
        pass
    t.discard(os.getuid())
    ovf = _overflowuid()
    if ovf is not None:                  # never trust overflowuid wholesale (only attested paths, _owner_trusted)
        t.discard(ovf)
    return t


def _overflowuid():
    try:
        if open("/proc/self/uid_map").read().split() != ["0", "0", "4294967295"]:
            return int(open("/proc/sys/kernel/overflowuid").read().strip())
    except (OSError, ValueError):
        pass
    return None


def _owner_trusted(path, st, trusted, lock):
    if st.st_uid in trusted:
        return True
    ovf = _overflowuid()
    a = (lock or {}).get("host_root_paths", {}).get(path)
    return ovf is not None and st.st_uid == ovf and a is not None and list(a) == [st.st_dev, st.st_ino]


def check_key_modes(cfg):
    """Key directory and key files: no access for others."""
    bad = []
    kd = cfg.get("key_dir")
    files = [os.path.join(kd, "supervisor.key")] if kd else []
    files += [cfg[k] for k in ("alert_key_file", "plant_key_file") if cfg.get(k)]
    for p in ([kd] if kd else []) + files:
        try:
            st = os.stat(p)
        except OSError as ex:
            bad.append(f"{p} unstattable ({ex.errno})")
            continue
        if st.st_mode & 0o007:
            bad.append(f"{p} mode {oct(st.st_mode & 0o777)} (accessible to others)")
    if bad:
        fatal("KEY_MODE", "; ".join(bad))
    return {"key_modes_checked": len(files) + (1 if kd else 0)}


def check_dirs(cfg, cfg_path=None, lock=None):
    if os.name == "nt":
        return {"checked": False}
    bad = []
    uid, trusted = os.getuid(), _trusted_uids()
    out = {"checked": True}
    out.update(check_key_modes(cfg))
    kd = cfg.get("key_dir")
    if kd:
        st = os.stat(kd)
        if st.st_uid == uid and not st.st_mode & 0o077:
            out["key_dir_layout"] = "service_owned_0700"
        elif _owner_trusted(os.path.realpath(kd), st, trusted, lock) and not st.st_mode & 0o022:
            out["key_dir_layout"] = "installer_owned_readonly"
        else:
            bad.append(f"{kd} uid={st.st_uid} mode={oct(st.st_mode & 0o777)}")
    sd = cfg.get("state_dir")
    if sd:
        st = os.stat(sd)
        if st.st_uid != uid or (st.st_mode & 0o077):
            bad.append(f"{sd} uid={st.st_uid} mode={oct(st.st_mode & 0o777)}")
    if cfg_path:
        try:
            fs, ds = os.stat(cfg_path), os.stat(os.path.dirname(os.path.abspath(cfg_path)))
            out["config_replaceable"] = bool(fs.st_uid == uid or ds.st_uid == uid or ds.st_mode & 0o002
                                             or (fs.st_mode & 0o002))
        except OSError:
            out["config_replaceable"] = None
    if bad:
        fatal("DIR_MODE", "; ".join(bad))
    return out


def main(key, lock, lock_raw, role, cfg_path, records, launch_info=None):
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
    removed = bind_env(cfg, launch_info)
    dirs = check_dirs(cfg, cfg_path, lock)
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
    hard = harden(cfg, launch_info)
    allowed = {norm(p) for p in lock.get("native", {})}
    extra = sorted(p for p in mapped_libraries() if norm(p) not in allowed)
    if extra:
        fatal("UNLOCKED_NATIVE", ",".join(extra[:5]))
    build = (launch_info or {}).get("build", "production")
    cfg = {**cfg, "build": build}                     # the image's build; a "build" field in the config is ignored
    info = {"role": role, "build": build, "hardening": hard, "dir_check": dirs,
            "launch": launch_info or {}, "lock_sha256": hashlib.sha256(lock_raw).hexdigest(),
            "lock_modules": len(lock["modules"]), "lock_native": len(lock.get("native", {})),
            "native_bytes": nbytes, "native_hash_ms": round((t2 - t1) * 1e3, 1),
            "import_ms": round((t3 - t2) * 1e3, 1), "boot_ms": round((time.perf_counter() - t0) * 1e3, 1),
            "env_removed": removed, "dll_search": dll, "python": sys.version.split()[0], "uid": getattr(os, "getuid",
                                                                                                         lambda: None)(),
            "flags": {"I": sys.flags.isolated, "S": sys.flags.no_site, "B": sys.flags.dont_write_bytecode},
            "remote_debug_enabled": bool(getattr(sys, "is_remote_debug_enabled", lambda: False)()),
            "kernel": os.uname().release if hasattr(os, "uname") else None,
            "import_records_at_boot": len(records)}
    import gateway_v8
    gateway_v8.supervisor_main(cfg, key, lock, records, info)
