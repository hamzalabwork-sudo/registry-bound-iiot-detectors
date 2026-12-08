"""Gateway launcher v5 - the stated TCB together with the interpreter binary (round-4 R3 M1/M2, R9 M1, R10 M3).

Started by the service manager (never by the plant) as
    python -I -S -B [-X disable-remote-debug] launch_v5.py <key file> <lock file> <role> <config file>
It uses ONLY built-in and frozen modules (sys, marshal, _imp, _io, _sha2, _frozen_importlib, os = frozen) and:
  1. reads the MAC key from <key file> (a directory only the supervisor's user can read) and the launch lock
     (marshal'd dict + HMAC-SHA256 tag computed here with _sha2), refusing on a missing / forged lock;
  2. checks the file-backed modules the interpreter imported BEFORE this file ran (e.g. encodings.*; frozen modules
     are part of the binary) against the lock: a difference is reported (STARTUP_MODULE_CHANGED, fatal) - these
     ran before any check, so this is detection, not prevention (stated);
  3. replaces the path-based import system: the default PathFinder is REMOVED from sys.meta_path and a verifying
     finder is put first; every module that is not built-in or frozen must be in the lock; its bytes are read ONCE,
     hashed, compared with the lock and the SAME bytes are compiled / unmarshalled and executed (no check-then-import
     race); extension modules are hashed and then loaded by path (their directories must not be writable by the
     attacker - stated); this stays in force for the whole process, so lazy imports are covered; an unlocked import
     -> ImportError + an UNLOCKED_IMPORT record (the supervisor alerts);
  4. installs a PEP 578 audit hook that refuses to open any code file (.py/.pyc/.so/.pyd/.dll) that is not in the
     lock and refuses ctypes.dlopen of unlisted libraries (blocks spec_from_file_location / CDLL bypasses);
  5. imports boot_v5 through the verifying finder and hands over (key, lock, role, config).
"""
import _imp
import _io
import marshal
import sys

import _sha2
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


def main():
    if len(sys.argv) < 5:
        _fatal("BAD_ARGS", "launch_v5.py <key> <lock> <role> <config>")
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.ignore_environment):
        _fatal("BOOT_NOT_ISOLATED", str(sys.flags))
    key_path, lock_path, role, cfg_path = sys.argv[1:5]
    try:
        key = _read(key_path)
    except OSError as ex:
        _fatal("KEY_UNREADABLE", ex)
    try:
        raw = _read(lock_path)
    except OSError:
        _fatal("RUNTIME_LOCK_MISSING", lock_path)
    if len(raw) < 33 or _hmac(key, b"p4-launch-lock/5\0" + raw[32:]) != raw[:32]:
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
    import boot_v5
    boot_v5.main(key, lock, raw, role, cfg_path, RECORDS)


if __name__ == "__main__":
    main()
