"""Gateway launcher v6 - the stated TCB together with the interpreter binary (round-5 R3 M1/M3/M4/M6, R8 M3).

Started by the service manager (never by the plant) as
    python -I -S -B [-X disable-remote-debug] launch_v6.py <key file> <lock file> <role> <config file> [--readonly-code]
Built-in and frozen modules only (sys, marshal, _imp, _io, _sha2, _frozen_importlib, posix via os = frozen). As v5:
MAC'd launch lock, startup-module check (detection only), PathFinder REMOVED and a verifying finder that hashes the
bytes it executes (py / pyc), PEP 578 audit hook on code-file opens (an EXTENSION filter: it stops naive loaders only,
e.g. not exec(open("x.txt").read()) - stated) and on ctypes.dlopen. New in v6:
  1. RUNTIME IDENTITY RECOMPUTED (B1): runtime_id(lock) is computed HERE from the module / native-library hashes the
     finder and boot ENFORCE (not from any stored field); the supervisor serves a release only if the release's
     approver-signed runtime.compatible lists this recomputed id, and the model-code hashes it compares are the
     enforced entries of the model-library modules. A lock forged with a stolen MAC key therefore yields a runtime id no
     signed release lists (refusal) - but code imported before that check has run (stated).
  2. --readonly-code (the service unit's flag in the isolated deployment): every locked code file (py, pyc, extension,
     native library) and its directory must be UNWRITABLE by this process (os.access W_OK, the kernel's own decision);
     else BOOT REFUSED CODE_WRITABLE. A forged lock can then only select files from the read-only image.
  3. -X disable-remote-debug ENFORCED: if the interpreter reports remote debugging enabled, boot is refused
     (REMOTE_DEBUG_ENABLED); on Python < 3.14 the facility does not exist (recorded as not applicable).
Native code: extension modules and libraries are hashed and then loaded BY PATH (the dynamic linker resolves
$ORIGIN-relative dependencies by path, so a memfd copy is not used). Remaining window (documented, not closed): between
the hash and the dlopen only an account that can write the file can swap it; under --readonly-code that is the
code-owning account (root / installer), which is trusted.
"""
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


def runtime_id(lock):
    """Runtime identity from the ENFORCED lock entries: python version + platform + every locked module (name, hash of
    the bytes executed: pyc hash for cached modules, else source hash) + every native library (basename, hash).
    Installation paths are excluded so one image hashes the same on every gateway."""
    lines = ["p4-runtime/6", "python " + sys.version.split()[0], "platform " + sys.platform]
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


def _check_readonly(lock):
    bad = []
    paths = set()
    for e in lock["modules"].values():
        if e[4] == "ns":
            continue
        paths.add(_origin(e))
        if e[4] == "pyc":
            paths.add((_State.roots[e[0]] + "/" + e[5]).replace("/", SEP))
    paths |= set(lock.get("native", {}))
    paths.add(sys.argv[0])
    dirs = set()
    for p in paths:
        d = p
        for _ in range(64):
            d2 = d.rsplit(SEP, 1)[0] if SEP in d else ""
            if not d2 or d2 == d:
                break
            d = d2
            dirs.add(d)
    for p in sorted(paths | dirs):
        try:
            if os.access(p, os.W_OK):
                if p in dirs and os.stat(p).st_mode & 0o1000:
                    continue                 # sticky directory (e.g. /tmp): entries of other owners cannot be replaced
                bad.append(p)
        except OSError:
            pass
    return bad


RUNTIME_ID = None
INFO = {}


def main():
    global RUNTIME_ID
    if len(sys.argv) < 5:
        _fatal("BAD_ARGS", "launch_v6.py <key> <lock> <role> <config> [--readonly-code]")
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.ignore_environment):
        _fatal("BOOT_NOT_ISOLATED", str(sys.flags))
    rd = getattr(sys, "is_remote_debug_enabled", None)
    if rd is not None and rd():
        _fatal("REMOTE_DEBUG_ENABLED", "start the interpreter with -X disable-remote-debug")
    INFO["remote_debug"] = "not_applicable" if rd is None else "disabled"
    key_path, lock_path, role, cfg_path = sys.argv[1:5]
    readonly = "--readonly-code" in sys.argv[5:]
    try:
        key = _read(key_path)
    except OSError as ex:
        _fatal("KEY_UNREADABLE", ex)
    try:
        raw = _read(lock_path)
    except OSError:
        _fatal("RUNTIME_LOCK_MISSING", lock_path)
    if len(raw) < 33 or _hmac(key, b"p4-launch-lock/6\0" + raw[32:]) != raw[:32]:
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
            _fatal("CODE_WRITABLE", str(len(bad)) + " locked paths writable by this process, e.g. " + bad[0])
    INFO["readonly_code_checked"] = readonly
    RUNTIME_ID = runtime_id(lock)
    INFO["runtime_id"] = RUNTIME_ID
    import boot_v6
    boot_v6.main(key, lock, raw, role, cfg_path, RECORDS, dict(INFO, model_code=model_code_of(lock)))


if __name__ == "__main__":
    main()
