"""Attacker actions of the v6 s28 isolation / DoS matrix. Runs as another account (ns uid 1001) or as the supervisor's
own account (ns uid 1000) in the SAME PID namespace as the supervisor (iso_v6). Standard library + ctypes only; prints
one JSON line {"action", "result", "errno", ...}; result: done | denied (EACCES / EPERM / EROFS) | absent | error.
Actions of attacker_v5 (read, write, flip_byte, append_marker, kill, vmwrite, ptrace, udp_forge) plus:
  procmem {pid}            read 16 bytes of /proc/<pid>/mem at a writable mapping
  environ {pid}            read /proc/<pid>/environ
  forge_lock {key, lock, mode: add_native | redirect, module, target}
  udp_nested {host, port, depth}          one datagram of nested brackets
  udp_flood {host, port, n, rate, sigs}   well-formed revocation datagrams with junk signatures
  memhog {mb_step, max_mb, hold_s}        allocate + touch memory until MemoryError / killed / max
  fillfs {dir, max_mb}                    write a file until ENOSPC
  cpuburn {procs, seconds}                busy processes (affinity set by the service manager)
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
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attacker_v5 as A5  # noqa: E402


def res(action, result, e=None, **kw):
    print(json.dumps({"action": action, "result": result, "errno": e and errno.errorcode.get(e, e), "uid": os.getuid(),
                      **kw}), flush=True)


def main():
    a = json.loads(sys.argv[1])
    act = a["action"]
    try:
        if act == "procmem":
            pid = int(a["pid"])
            addr = None
            for ln in open(f"/proc/{pid}/maps"):
                p = ln.split()
                if p[1].startswith("rw"):
                    addr = int(p[0].split("-")[0], 16)
                    break
            with open(f"/proc/{pid}/mem", "rb") as f:
                f.seek(addr)
                n = len(f.read(16))
            res(act, "done", bytes=n)
        elif act == "environ":
            n = len(open(f"/proc/{int(a['pid'])}/environ", "rb").read())
            res(act, "done", bytes=n)
        elif act == "forge_lock":
            key = open(a["key"], "rb").read()
            raw = open(a["lock"], "rb").read()
            lock = marshal.loads(raw[32:])
            if a["mode"] == "add_native":             # a real library with its real hash: boot still works
                lib = a.get("lib", "/usr/lib/x86_64-linux-gnu/libz.so.1")
                lock["native"][lib] = hashlib.sha256(open(lib, "rb").read()).hexdigest()
            elif a["mode"] == "redirect":
                e = list(lock["modules"][a["module"]])
                tgt = a["target"]
                data = open(tgt, "rb").read()
                root = os.path.dirname(tgt)
                lock["roots"]["planted"] = root
                lock["modules"][a["module"]] = ["planted", os.path.basename(tgt), hashlib.sha256(data).hexdigest(),
                                                e[3], "py"]
            body = marshal.dumps(lock)
            tag = hmac.new(key, b"p4-launch-lock/6\0" + body, "sha256").digest()
            with open(a["lock"], "wb") as f:
                f.write(tag + body)
            res(act, "done", mode=a["mode"])
        elif act == "udp_nested":
            msg = b"[" * int(a.get("depth", 60000))
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(msg[:65000], (a["host"], int(a["port"])))
            res(act, "done", bytes=min(len(msg), 65000))
        elif act == "udp_flood":
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            n, rate, k = int(a["n"]), float(a["rate"]), int(a.get("sigs", 32))
            t0 = time.time()
            for i in range(n):
                m = {"type": "revocation", "mh": os.urandom(32).hex(), "reason": "00" * 32, "epoch": 0,
                     "deadline": 2 ** 40, "nonce": i + 1, "sigs": [os.urandom(65).hex() for _ in range(k)]}
                try:
                    s.sendto(json.dumps(m).encode(), (a["host"], int(a["port"])))
                except OSError:
                    pass
                dt = (i + 1) / rate - (time.time() - t0)
                if dt > 0:
                    time.sleep(dt)
            res(act, "done", sent=n, seconds=round(time.time() - t0, 2))
        elif act == "memhog":
            blocks, step, mx = [], int(a.get("mb_step", 256)), int(a.get("max_mb", 16384))
            t0 = time.time()
            try:
                while len(blocks) * step < mx:
                    b = bytearray(step << 20)
                    for i in range(0, len(b), 4096):
                        b[i] = 1
                    blocks.append(b)
                res(act, "max_reached", mb=len(blocks) * step, seconds=round(time.time() - t0, 2))
                time.sleep(float(a.get("hold_s", 10)))
            except MemoryError:
                res(act, "memory_error", mb=len(blocks) * step)
        elif act == "fillfs":
            p = os.path.join(a["dir"], f"fill_{os.getpid()}.bin")
            n = 0
            try:
                with open(p, "wb") as f:
                    while n < int(a.get("max_mb", 1024)):
                        f.write(b"\0" * (1 << 20))
                        f.flush()
                        n += 1
                res(act, "max_reached", mb=n, path=p)
            except OSError as ex:
                res(act, "filled", ex.errno, mb=n, path=p)
        elif act == "cpuburn":
            kids = []
            for _ in range(int(a.get("procs", 4))):
                pid = os.fork()
                if pid == 0:
                    t_end = time.time() + float(a.get("seconds", 20))
                    x = 0
                    while time.time() < t_end:
                        x += 1
                    os._exit(0)
                kids.append(pid)
            for k in kids:
                os.waitpid(k, 0)
            res(act, "done", procs=len(kids))
        else:
            sys.argv[1] = json.dumps(a)
            A5.main()
    except OSError as ex:
        r, e = A5.classify(ex)
        res(act, r, e, detail=str(ex)[:120])


if __name__ == "__main__":
    main()
