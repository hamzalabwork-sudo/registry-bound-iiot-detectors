"""Test tool (NOT part of the production installation): exercises the verify-on-load hook of launch_v5.py in a separate
interpreter started exactly like the supervisor (python -I -S -B, same lock, same key). Prints one JSON line.

  python -I -S -B probe_v5.py <install dir> <key> <lock> lazy <module> <flag file>
        hook installed; waits until <flag file> exists (the attacker has modified the module's file); then imports it
  python ... probe_v5.py <install dir> <key> <lock> specfile <path.py>     spec_from_file_location + exec of a file
  python ... probe_v5.py <install dir> <key> <lock> cdll <path.so>         ctypes.CDLL of a library
  python ... probe_v5.py <install dir> <key> <lock> import <module>        plain import (race probe)
"""
import json
import sys
import time


def main():
    inst, key_path, lock_path, action, arg = sys.argv[1:6]
    sys.path.insert(0, inst)
    import launch_v5 as L
    sys.path.remove(inst)
    key = L._read(key_path)
    raw = L._read(lock_path)
    if L._hmac(key, b"p4-launch-lock/5\0" + raw[32:]) != raw[:32]:
        print(json.dumps({"result": "lock_forged"}))
        return
    lock = L.marshal.loads(raw[32:])
    L.install(lock)
    sys.path[:] = [r for _, r in sorted(lock["roots"].items())]
    out = {"action": action, "arg": arg}
    try:
        if action == "lazy":
            flag = sys.argv[6]
            import os
            t_end = time.time() + 60
            while not os.path.exists(flag) and time.time() < t_end:
                time.sleep(0.05)
            __import__(arg)
            out["result"] = "imported"
        elif action == "import":
            m = __import__(arg)
            out["result"] = "imported"
            out["marker"] = getattr(m, "P4_MARKER", None)
        elif action == "specfile":
            import importlib.util
            spec = importlib.util.spec_from_file_location("planted", arg)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            out["result"] = "executed"
        elif action == "cdll":
            import ctypes
            ctypes.CDLL(arg)
            out["result"] = "loaded"
    except BaseException as ex:  # noqa: BLE001
        out["result"] = "refused"
        out["error"] = f"{type(ex).__name__}: {str(ex)[:160]}"
    out["records"] = [list(x) for x in L.RECORDS]
    print(json.dumps(out), flush=True)


if __name__ == "__main__":
    main()
