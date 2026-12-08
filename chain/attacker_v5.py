"""Attacker actions of the s28 isolation matrix (round-4 item 5): run as the same user as the supervisor, or as a
different uid in its own user / PID / mount namespaces (iso_v5.py). Standard library only (+ ctypes); prints one JSON
line {"action", "result", "errno", ...}. result: done | denied (EACCES / EPERM) | absent (ENOENT / ESRCH) | error.

  python -I attacker_v5.py '<json action>'
actions: read {path} | write {path, data_hex} | flip_byte {path, offset} | append_marker {path, marker} | copy {src, dst} | kill {pid, sig} |
         vmwrite {pid} | ptrace {pid} | forge_lock {key, lock, module, new_sha} | udp_forge {host, port, gw}
"""
import ctypes
import errno
import hashlib
import hmac
import json
import marshal
import os
import socket
import sys


def res(action, result, e=None, **kw):
    print(json.dumps({"action": action, "result": result, "errno": e and errno.errorcode.get(e, e), "uid": os.getuid(),
                      **kw}), flush=True)


def classify(ex):
    e = getattr(ex, "errno", None)
    if e in (errno.EACCES, errno.EPERM, errno.EROFS):
        return "denied", e
    if e in (errno.ENOENT, errno.ESRCH):
        return "absent", e
    return "error", e


class IOV(ctypes.Structure):
    _fields_ = [("b", ctypes.c_void_p), ("n", ctypes.c_size_t)]


def main():
    a = json.loads(sys.argv[1])
    act = a["action"]
    try:
        if act == "read":
            n = len(open(a["path"], "rb").read())
            res(act, "done", bytes=n)
        elif act == "write":
            with open(a["path"], "wb") as f:
                f.write(bytes.fromhex(a["data_hex"]))
            res(act, "done")
        elif act == "flip_byte":                                  # freeze 3: in-place one-byte change
            with open(a["path"], "r+b") as f:
                f.seek(int(a["offset"]))
                b = f.read(1)
                f.seek(int(a["offset"]))
                f.write(bytes([b[0] ^ 0xFF]))
            res(act, "done")
        elif act == "append_marker":
            with open(a["path"], "a") as f:
                f.write(f"\nopen({a['marker']!r}, 'w').write('ran')\n")
            res(act, "done")
        elif act == "copy":
            b = open(a["src"], "rb").read()
            with open(a["dst"], "wb") as f:
                f.write(b)
            res(act, "done")
        elif act == "kill":
            os.kill(int(a["pid"]), int(a.get("sig", 9)))
            res(act, "done")
        elif act == "vmwrite":
            pid = int(a["pid"])
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            libc.process_vm_writev.restype = ctypes.c_ssize_t
            addr = int(a.get("addr", 0))
            if not addr:
                try:
                    for ln in open(f"/proc/{pid}/maps"):
                        p = ln.split()
                        if p[1].startswith("rw"):
                            addr = int(p[0].split("-")[0], 16) + 64
                            break
                except OSError as ex:
                    r, e = classify(ex)
                    res(act, r, e, stage="maps")
                    return
            buf = ctypes.create_string_buffer(b"\0", 1)
            loc, rem = IOV(ctypes.cast(buf, ctypes.c_void_p), 1), IOV(addr, 1)
            # a read-then-write-back of the same byte: permission is what is tested, no state is changed
            n = libc.process_vm_readv(pid, ctypes.byref(loc), 1, ctypes.byref(rem), 1, 0)
            if n < 0:
                e = ctypes.get_errno()
                res(act, "denied" if e in (errno.EPERM, errno.EACCES) else "absent" if e == errno.ESRCH else "error",
                    e, stage="readv")
                return
            n = libc.process_vm_writev(pid, ctypes.byref(loc), 1, ctypes.byref(rem), 1, 0)
            e = ctypes.get_errno()
            res(act, "done" if n == 1 else ("denied" if e in (errno.EPERM, errno.EACCES) else "error"), None if n == 1
                else e, stage="writev")
        elif act == "ptrace":
            pid = int(a["pid"])
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            libc.ptrace.restype = ctypes.c_long
            r = libc.ptrace(16, pid, None, None)                 # PTRACE_ATTACH
            e = ctypes.get_errno()
            if r == 0:
                os.waitpid(pid, 0)
                libc.ptrace(17, pid, None, None)                 # PTRACE_DETACH
                res(act, "done")
            else:
                res(act, "denied" if e in (errno.EPERM, errno.EACCES) else "absent" if e == errno.ESRCH else "error", e)
        elif act == "forge_lock":
            key = open(a["key"], "rb").read()
            raw = open(a["lock"], "rb").read()
            lock = marshal.loads(raw[32:])
            e = list(lock["modules"][a["module"]])
            e[2] = a["new_sha"]
            if e[4] == "pyc":
                e = e[:4] + ["py"]
            lock["modules"][a["module"]] = e
            body = marshal.dumps(lock)
            tag = hmac.new(key, b"p4-launch-lock/5\0" + body, "sha256").digest()
            with open(a["lock"], "wb") as f:
                f.write(tag + body)
            res(act, "done")
        elif act == "udp_forge":
            ev = {"kind": "hb", "code": "HB", "ok": True, "state": "RUNNING", "gw": a["gw"], "boot_id": "forged",
                  "aseq": 10 ** 9}
            msg = json.dumps({"ev": ev, "sig": hashlib.sha512(b"x").hexdigest()}).encode()
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(msg, (a["host"], int(a["port"])))
            res(act, "done")
        else:
            res(act, "error", None, detail="unknown action")
    except OSError as ex:
        r, e = classify(ex)
        res(act, r, e, detail=str(ex)[:120])


if __name__ == "__main__":
    main()
