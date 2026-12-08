"""Gateway launcher v8 = launch_v7 with the round-7 TARGETED changes only (TRIAGE B5 / R3, R9).

    python -I -S -B [-X disable-remote-debug] launch_v8.py <key file> <lock file> <role> <config file> [--no-readonly-code]
Changes against v7:
  * --readonly-code is ON BY DEFAULT (opt-out --no-readonly-code) and the setting is PART OF THE RUNTIME ID
    ("readonly_code 1|0"): a release approved for the checked runtime does not list a gateway started without the check.
  * KEY FILE MODE: the key file must not be accessible to "others" (mode & 0o007 == 0), else P4FATAL KEY_MODE (boot_v8
    checks every key file of the configuration the same way).
  * TRUSTED UNMAPPED HOST UIDS RESTRICTED TO HOST ROOT: inside a user namespace every host account without a mapping
    appears as overflowuid. v7 trusted overflowuid everywhere (i.e. ANY unmapped host account). v8 trusts an
    overflowuid-owned path only if the installer attested, OUTSIDE the namespace, that the path is owned by host uid 0
    (lock field "host_root_paths": path -> [st_dev, st_ino], recorded by provision_v8.make_lock on the host and
    re-checked here by device and inode).
Everything else (A5-A7 of v7: early PR_SET_DUMPABLE 0, exec-environment loader variables, ownership/mode secure-path
walk without sticky exemption, BUILD constant) is unchanged.
"""
BUILD = "production"
import _imp
import _io
import marshal
import sys

import _sha2
import os
from _frozen_importlib import ModuleSpec

CODE_EXT = (".py", ".pyc", ".so", ".pyd", ".dll", ".dylib")
RECORDS = []                                   # (code, detail) noticed by the hook; read by the supervisor


def _sha(b):
    return _sha2.sha256(b).hexdigest()


def _hmac(key, msg):
    if len(key) > 64:
        key = _sha2.sha256(key).digest()
    key = key + b"\0" * (64 - len(key))
    o = bytes(x ^ 0x5C for x in key)
    i = bytes(x ^ 0x36 for x in key)
    return _sha2.sha256(o + _sha2.sha256(i + msg).digest()).digest()


def _read(path):
    with _io.open(path, "rb") as f:
        return f.read()


def _fatal(code, detail=""):
    msg = ("P4FATAL " + code + " " + str(detail)[:300] + "\n").encode()
    try:
        sys.stderr.buffer.write(msg)
        sys.stderr.flush()
    except Exception:  # noqa: BLE001
        pass
    sys.exit(2)


def _norm(p):
    return p.replace("\\", "/").lower() if sys.platform == "win32" else p


class _State:
    lock = None
    roots = {}
    mods = {}
    allowed_files = set()
    allowed_native = {}
    absent = frozenset()
    loading = 0


SEP = "/" if sys.platform != "win32" else chr(92)


def _origin(e):
    return (_State.roots[e[0]] + "/" + e[1]).replace("/", SEP)


class VerifyingLoader:
    def __init__(self, name, e):
        self.name, self.e = name, e

    def create_module(self, spec):
        if self.e[4] == "ns":
            return None
        if self.e[4] == "ext":
            p = spec.origin
            if _sha(_read(p)) != self.e[2]:
                RECORDS.append(("RUNTIME_MODIFIED", p))
                raise ImportError("P4_RUNTIME_MODIFIED " + p)
            return _imp.create_dynamic(spec)
        return None

    def exec_module(self, module):
        kind = self.e[4]
        if kind == "ext":
            _imp.exec_dynamic(module)
            return
        if kind == "ns":
            return
        p = _origin(self.e) if kind == "py" else (_State.roots[self.e[0]] + "/" + self.e[5]).replace("/", SEP)
        _State.loading += 1
        try:
            data = _read(p)
        finally:
            _State.loading -= 1
        if _sha(data) != (self.e[2] if kind == "py" else self.e[6]):
            RECORDS.append(("RUNTIME_MODIFIED", p))
            raise ImportError("P4_RUNTIME_MODIFIED " + p)
        if kind == "py":
            code = compile(data, _origin(self.e), "exec", dont_inherit=True)
        else:
            code = marshal.loads(memoryview(data)[16:])
        module.__file__ = _origin(self.e)
        exec(code, module.__dict__)


class VerifyingFinder:
    @classmethod
    def find_spec(cls, name, path=None, target=None):
        e = _State.mods.get(name)
        if e is None:
            if name in sys.builtin_module_names or _imp.is_frozen(name):
                return None
            if name in _State.absent:                # absent at provisioning too (optional import): plain miss
                return None
            import _frozen_importlib_external as fe
            if fe.PathFinder.find_spec(name, path) is None:
                return None                          # no such module anywhere: an ordinary ImportError follows
            RECORDS.append(("UNLOCKED_IMPORT", name))
            raise ImportError("P4_UNLOCKED_IMPORT " + name)
        origin = _origin(e)
        if e[4] == "ns":
            spec = ModuleSpec(name, VerifyingLoader(name, e), origin=None, is_package=True)
            spec.submodule_search_locations = [origin]
            return spec
        spec = ModuleSpec(name, VerifyingLoader(name, e), origin=origin, is_package=bool(e[3]))
        spec.has_location = True
        if e[3]:
            spec.submodule_search_locations = [origin.rsplit(SEP, 1)[0]]
        return spec

    @classmethod
    def invalidate_caches(cls):
        pass

    @classmethod
    def find_distributions(cls, *a, **k):          # package METADATA only (no code): importlib.metadata.version()
        import _frozen_importlib_external as fe
        return fe.PathFinder.find_distributions(*a, **k)


def _audit(event, args):
    if event == "open":
        p = args[0]
        if isinstance(p, bytes):
            try:
                p = p.decode()
            except Exception:  # noqa: BLE001
                return
        if isinstance(p, str) and p.lower().endswith(CODE_EXT) and not _State.loading:
            if _norm(p.replace("\\", "/")) not in _State.allowed_files:
                RECORDS.append(("UNLOCKED_CODE_OPEN", p))
                raise RuntimeError("P4_UNLOCKED_CODE_OPEN " + p)
    elif event == "ctypes.dlopen":
        p = args[0]
        if p is None:
            return
        if isinstance(p, bytes):
            p = p.decode(errors="replace")
        key = _norm(str(p).replace("\\", "/"))
        if key in _State.allowed_native:
            if _sha(_read(str(p))) != _State.allowed_native[key]:
                RECORDS.append(("RUNTIME_MODIFIED", p))
                raise RuntimeError("P4_RUNTIME_MODIFIED " + str(p))
        elif key not in _State.lock.get("dlnames", ()):
            RECORDS.append(("UNLOCKED_DLOPEN", p))
            raise RuntimeError("P4_UNLOCKED_DLOPEN " + str(p))


def install(lock):
    _State.lock = lock
    _State.roots = dict(lock["roots"])
    _State.mods = dict(lock["modules"])
    _State.absent = frozenset(lock.get("absent", ()))
    for e in _State.mods.values():
        if e[4] == "ns":
            continue
        _State.allowed_files.add(_norm(_origin(e).replace(SEP, "/")))
        if e[4] == "pyc":
            _State.allowed_files.add(_norm((_State.roots[e[0]] + "/" + e[5]).replace(SEP, "/")))
    _State.allowed_native = {_norm(p): h for p, h in lock.get("native", {}).items()}
    _State.allowed_files |= set(_State.allowed_native)
    _State.allowed_files.add(_norm(sys.argv[0].replace("\\", "/")))      # the launcher itself (TCB; tracebacks)
    import _frozen_importlib_external as fe
    sys.meta_path[:] = [VerifyingFinder] + [f for f in sys.meta_path if f is not fe.PathFinder]
    sys.path_hooks.clear()
    sys.path_importer_cache.clear()
    sys.addaudithook(_audit)


def runtime_id(lock, launcher_sha=None, build=None, readonly=True):
    """Runtime identity from the ENFORCED lock entries: python version + platform + every locked module (name, hash of
    the bytes executed: pyc hash for cached modules, else source hash) + every native library (basename, hash).
    Installation paths are excluded so one image hashes the same on every gateway."""
    lines = ["p4-runtime/8", "python " + sys.version.split()[0], "platform " + sys.platform,
             "build " + str(BUILD if build is None else build), "launcher " + str(launcher_sha),
             "readonly_code " + ("1" if readonly else "0")]
    for name in sorted(lock["modules"]):
        e = lock["modules"][name]
        lines.append("m " + name + " " + e[4] + " " + str(e[2]) + (" " + str(e[6]) if e[4] == "pyc" else ""))
    nat = sorted({(p.replace(chr(92), "/").rsplit("/", 1)[-1], h) for p, h in lock.get("native", {}).items()})
    for b, h in nat:
        lines.append("n " + b + " " + h)
    return _sha((chr(10).join(lines) + chr(10)).encode())


def model_code_of(lock, files=("p4common.py", "p4data.py", "p4models.py")):
    """sha256 of the model-library SOURCE the finder verified for each model-library module."""
    return {f: lock["modules"][f[:-3]][2] for f in files if f[:-3] in lock["modules"]}


def _overflowuid():
    """overflowuid when running inside a user namespace (host accounts without a mapping show as this uid), else
    None."""
    try:
        if _read("/proc/self/uid_map").split() != [b"0", b"0", b"4294967295"]:
            return int(_read("/proc/sys/kernel/overflowuid").strip())
    except (OSError, ValueError):
        pass
    return None


def _attested(p, st, attest):
    a = attest.get(p) if attest else None
    return a is not None and list(a) == [st.st_dev, st.st_ino]


def _secure(p, uid, trusted, ovf=None, attest=None):
    """-> reason string if path p is not a secure code path, else None (lstat: a symlink is judged by its own owner
    and then followed). v8: an overflowuid owner counts as trusted ONLY for host-root-attested paths."""
    try:
        st = os.lstat(p)
    except OSError as ex:
        return "unstattable " + p + " " + str(ex.errno)
    if st.st_uid == uid:
        return "owned by the service account: " + p
    if st.st_uid not in trusted and not (ovf is not None and st.st_uid == ovf and _attested(p, st, attest)):
        return "owner uid " + str(st.st_uid) + " not trusted (not attested as host root): " + p
    is_link = (st.st_mode & 0o170000) == 0o120000
    if not is_link and st.st_mode & 0o022:                    # a symlink's own mode bits are always 0777 (unused)
        return "group/world writable: " + p
    if is_link:                                                # symlink: also the target
        try:
            t = os.stat(p)
        except OSError:
            return "dangling symlink " + p
        rp = os.path.realpath(p)
        tr = t.st_uid in trusted or (ovf is not None and t.st_uid == ovf and _attested(rp, t, attest))
        if t.st_uid == uid or not tr or t.st_mode & 0o022:
            return "symlink target not secure: " + p
    return None


def secure_paths(lock, launcher):
    """Every locked code file, the launcher and every ancestor directory (the set the secure-path walk checks)."""
    roots = dict(lock["roots"])
    paths = set()
    for e in lock["modules"].values():
        if e[4] == "ns":
            continue
        paths.add((roots[e[0]] + "/" + e[1]).replace("/", SEP))
        if e[4] == "pyc":
            paths.add((roots[e[0]] + "/" + e[5]).replace("/", SEP))
    paths |= set(lock.get("native", {}))
    paths.add(launcher)
    dirs = set()
    for p in paths:
        d = p
        for _ in range(64):
            d2 = d.rsplit(SEP, 1)[0] if SEP in d else ""
            if d2 == d:
                break
            d = d2 or SEP
            dirs.add(d)
            if d == SEP:
                break
    return paths | dirs


def _check_readonly(lock):
    """every locked code file, the launcher and every ancestor directory: owner in {0, owner of this launcher} (or
    overflowuid with a host-root attestation), not the service account, no group / world write; no sticky
    exemption."""
    uid = os.getuid()
    try:
        trusted = {0, os.stat(sys.argv[0]).st_uid}
    except OSError:
        return ["launcher unstattable"]
    if uid in trusted:
        return ["the service account owns the launcher (uid " + str(uid) + ")"]
    ovf = _overflowuid()
    if ovf is not None:                  # a launcher owned by an UNMAPPED host account must not make overflowuid
        trusted.discard(ovf)             # trusted wholesale; the launcher path itself then needs the attestation
    attest = lock.get("host_root_paths") or {}
    bad = []
    for p in sorted(secure_paths(lock, sys.argv[0])):
        r = _secure(p, uid, trusted, ovf, attest)
        if r is not None:
            bad.append(r)
    return bad


RUNTIME_ID = None
INFO = {}


LOADER_VARS = (b"LD_PRELOAD", b"LD_AUDIT", b"LD_LIBRARY_PATH", b"DYLD_INSERT_LIBRARIES", b"DYLD_LIBRARY_PATH")


def _early_hardening():
    """A7: non-dumpable before anything secret is read. Returns the PR_GET_DUMPABLE value (None off Linux)."""
    if not sys.platform.startswith("linux"):
        return None
    import ctypes                                   # interpreter stdlib (root-owned); checked as a startup module below
    libc = ctypes.CDLL(None, use_errno=True)
    if BUILD != "fault-test":
        libc.prctl(4, 0, 0, 0, 0)                   # PR_SET_DUMPABLE 0
    return libc.prctl(3, 0, 0, 0, 0)               # PR_GET_DUMPABLE


def _exec_environment_loader_vars():
    """A6: loader variables in the environment as passed to exec (/proc/self/environ)."""
    if not sys.platform.startswith("linux"):
        return []
    try:
        blk = _read("/proc/self/environ")
    except OSError:
        return ["/proc/self/environ unreadable"]
    bad = []
    for e in blk.split(b"\0"):
        for v in LOADER_VARS:
            if e.startswith(v + b"="):
                bad.append(v.decode())
    return bad


def main():
    global RUNTIME_ID
    lv = _exec_environment_loader_vars()           # read BEFORE PR_SET_DUMPABLE 0 (afterwards /proc/self/* is root-owned)
    INFO["dumpable_at_start"] = _early_hardening()
    INFO["build"] = BUILD
    INFO["exec_env_loader_vars"] = lv
    if lv:
        _fatal("ENV_LOADER_VARIABLE", "in the exec environment: " + ",".join(lv))
    if len(sys.argv) < 5:
        _fatal("BAD_ARGS", "launch_v8.py <key> <lock> <role> <config> [--no-readonly-code]")
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.ignore_environment):
        _fatal("BOOT_NOT_ISOLATED", str(sys.flags))
    rd = getattr(sys, "is_remote_debug_enabled", None)
    if rd is not None and rd():
        _fatal("REMOTE_DEBUG_ENABLED", "start the interpreter with -X disable-remote-debug")
    INFO["remote_debug"] = "not_applicable" if rd is None else "disabled"
    key_path, lock_path, role, cfg_path = sys.argv[1:5]
    readonly = "--no-readonly-code" not in sys.argv[5:] and os.name != "nt"   # ownership walk: POSIX only (stated)
    if sys.platform.startswith("linux"):
        try:
            kst = os.stat(key_path)
        except OSError as ex:
            _fatal("KEY_UNREADABLE", ex)
        if kst.st_mode & 0o007:
            _fatal("KEY_MODE", "key file accessible to others: " + key_path + " mode " + oct(kst.st_mode & 0o777))
    INFO["readonly_code"] = readonly
    try:
        key = _read(key_path)
    except OSError as ex:
        _fatal("KEY_UNREADABLE", ex)
    try:
        raw = _read(lock_path)
    except OSError:
        _fatal("RUNTIME_LOCK_MISSING", lock_path)
    if len(raw) < 33 or _hmac(key, b"p4-launch-lock/8\0" + raw[32:]) != raw[:32]:
        _fatal("RUNTIME_LOCK_FORGED", lock_path)
    lock = marshal.loads(raw[32:])
    startup_bad = []
    for name, m in list(sys.modules.items()):
        spec = getattr(m, "__spec__", None)
        f = getattr(m, "__file__", None)
        if f is None or spec is None or getattr(spec, "origin", None) == "frozen" or name == "__main__":
            continue
        want = lock.get("startup", {}).get(name)
        try:
            got = _sha(_read(f))
        except OSError:
            got = None
        if want is None or got != want:
            startup_bad.append(name)
    if startup_bad:
        _fatal("STARTUP_MODULE_CHANGED", ",".join(startup_bad))
    install(lock)
    if readonly:
        bad = _check_readonly(lock)
        if bad:
            _fatal("CODE_UNTRUSTED", str(len(bad)) + " locked paths not on a secure path, e.g. " + bad[0])
    INFO["readonly_code_checked"] = readonly
    RUNTIME_ID = runtime_id(lock, _sha(_read(sys.argv[0])), BUILD, readonly)
    INFO["runtime_id"] = RUNTIME_ID
    import boot_v8
    boot_v8.main(key, lock, raw, role, cfg_path, RECORDS, dict(INFO, model_code=model_code_of(lock)))


if __name__ == "__main__":
    main()
