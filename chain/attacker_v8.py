"""Attacker actions of the v8 s28 part G (other-account and same-account cells). Runs as ns uid 1001 (another
account: a SUBORDINATE uid of the one host user s28 inside iso_v6's user namespace, not a separate host account) or as
the supervisor's own account (ns uid 1000). Prints one JSON line {"action", "result", "errno", ...}; result: done |
denied (EACCES / EPERM / EROFS) | absent | error. Actions (plus every attacker_v7 / v6 / v5 action):
  signal {pid, sig}          os.kill(pid, sig) (sig 0 = permission probe; 19 = SIGSTOP; 9 = SIGKILL)
  vmread {pid, addr}         process_vm_readv of 16 bytes at addr (address supplied by the harness, so the syscall
                             itself is tested even when /proc/<pid>/maps is unreadable)
  vmwrite_at {pid, addr}     process_vm_writev of 1 byte at addr: process_vm_readv of that byte first, then writev of
                             the SAME byte (permission is what is tested; no state is changed); stage reported
"""
import ctypes
import errno
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


class IOV(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]


def res(action, result, e=None, **kw):
    print(json.dumps({"action": action, "result": result, "errno": e and errno.errorcode.get(e, e), "uid": os.getuid(),
                      **kw}), flush=True)


def _cls(e):
    return "denied" if e in (errno.EPERM, errno.EACCES) else ("absent" if e == errno.ESRCH else "error")


def main():
    a = json.loads(sys.argv[1])
    act = a["action"]
    try:
        if act == "signal":
            os.kill(int(a["pid"]), int(a["sig"]))
            res(act, "done", sig=int(a["sig"]))
        elif act in ("vmread", "vmwrite_at"):
            pid, addr = int(a["pid"]), int(a["addr"])
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            libc.process_vm_readv.restype = libc.process_vm_writev.restype = ctypes.c_ssize_t
            n_b = 16 if act == "vmread" else 1
            buf = ctypes.create_string_buffer(n_b)
            loc, rem = IOV(ctypes.cast(buf, ctypes.c_void_p), n_b), IOV(addr, n_b)
            n = libc.process_vm_readv(pid, ctypes.byref(loc), 1, ctypes.byref(rem), 1, 0)
            if n < 0:
                e = ctypes.get_errno()
                res(act, _cls(e), e, stage="readv")
            elif act == "vmread":
                res(act, "done", bytes=int(n), stage="readv")
            else:
                n = libc.process_vm_writev(pid, ctypes.byref(loc), 1, ctypes.byref(rem), 1, 0)
                e = ctypes.get_errno()
                res(act, "done" if n == 1 else _cls(e), None if n == 1 else e, stage="writev")
        else:
            import attacker_v7 as A7
            sys.argv[1] = json.dumps(a)
            A7.main()
    except OSError as ex:
        res(act, "denied" if ex.errno in (errno.EACCES, errno.EPERM, errno.EROFS) else
            ("absent" if ex.errno == errno.ESRCH else "error"), ex.errno, detail=str(ex)[:160])


if __name__ == "__main__":
    main()
