"""Isolation that matches the claim (round-5 R3 M2/M3, R9; work item 5), Linux, no root.

A SERVICE MANAGER process (`python iso_v6.py init <control socket> [<tmpfs dir> <tmpfs MiB>]`) is started as a
transient systemd USER service (`systemd-run --user --unit ... -p MemoryMax=... -p TasksMax=...`), i.e. as a child of
the user's systemd manager, NOT of the login shell. It creates ONE user + PID + mount namespace with the uid / gid map
    ns 0    -> the calling account (s28, uid 1026)          = "root" of the gateway host: owns code, venv, launcher
    ns 1000 -> first subordinate id (1803936 on s28)        = the SUPERVISOR's service account
    ns 1001 -> second subordinate id                        = an UNPRIVILEGED OTHER account (attacker / plant)
    ns 1002 -> third subordinate id                         = the plant account
(newuidmap / newgidmap with /etc/subuid ranges). Every process it starts lives in the SAME PID namespace, so the other
account SEES the supervisor and the kernel's cross-account checks (ptrace, process_vm_*, /proc/<pid>/mem, kill) are
exercised for real (v5 hid the supervisor in another PID namespace). Its own /proc is mounted; optionally a size-limited
tmpfs (shared filesystem for the full-disk test) is mounted in its mount namespace.
The service manager is PID 1 of the namespace (reaps orphans) and serves JSON commands on an AF_UNIX control socket
(owned by the calling account, mode 0600):
    spawn {uid, gid, argv, env, cwd, stdout, stderr, stdin_b64, cpus}  -> {pid}           (detached service)
    run   {uid, gid, argv, env, cwd, timeout, cpus}                    -> {rc, stdout, stderr}
    kill {pid, sig} | alive {pid} | wait {pid, timeout} | chown {path, uid, gid, recursive} | exit
Client: Ns(control socket).call({...}).
"""
import base64
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

CLONE_NEWNS, CLONE_NEWUSER, CLONE_NEWPID = 0x00020000, 0x10000000, 0x20000000
NS_UIDS = (1000, 1001, 1002)


def subid(user, path):
    for ln in open(path):
        u, start, n = ln.strip().split(":")
        if u == user:
            return int(start), int(n)
    raise RuntimeError(f"no subordinate ids for {user} in {path}")


def _mount(src, dst, fstype, flags, data):
    import ctypes
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    r = libc.mount(src, dst, fstype, flags, data)
    if r != 0:
        raise OSError(ctypes.get_errno(), f"mount {dst!r}")


class Init:
    def __init__(self, sock_path):
        self.sock_path = sock_path
        self.exits = {}
        self.lock = threading.Lock()

    def reaper(self):
        while True:
            try:
                pid, st = os.waitpid(-1, 0)
                with self.lock:
                    self.exits[pid] = os.waitstatus_to_exitcode(st)
            except ChildProcessError:
                time.sleep(0.2)
            except Exception:  # noqa: BLE001
                time.sleep(0.2)

    @staticmethod
    def _child_setup(uid, gid, cpus):
        def fn():
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
            os.setsid()
            if cpus:
                os.sched_setaffinity(0, set(cpus))
        return fn

    def spawn(self, r):
        out = open(r["stdout"], "ab") if r.get("stdout") else subprocess.DEVNULL
        err = open(r["stderr"], "ab") if r.get("stderr") else subprocess.DEVNULL
        stdin = subprocess.PIPE if r.get("stdin_b64") else subprocess.DEVNULL
        p = subprocess.Popen(r["argv"], env=r.get("env") or {"PATH": "/usr/bin:/bin"}, cwd=r.get("cwd") or "/",
                             stdin=stdin, stdout=out, stderr=err,
                             preexec_fn=self._child_setup(int(r["uid"]), int(r.get("gid", r["uid"])), r.get("cpus")))
        if stdin == subprocess.PIPE:
            p.stdin.write(base64.b64decode(r["stdin_b64"]))
            p.stdin.close()
        return {"pid": p.pid}

    def run(self, r):
        p = subprocess.run(r["argv"], env=r.get("env") or {"PATH": "/usr/bin:/bin"}, cwd=r.get("cwd") or "/",
                           capture_output=True, timeout=float(r.get("timeout", 120)), stdin=subprocess.DEVNULL,
                           preexec_fn=self._child_setup(int(r["uid"]), int(r.get("gid", r["uid"])), r.get("cpus")))
        return {"rc": p.returncode, "stdout": p.stdout.decode(errors="replace")[-20000:],
                "stderr": p.stderr.decode(errors="replace")[-4000:]}

    def handle(self, r):
        op = r.get("op")
        if op == "spawn":
            return self.spawn(r)
        if op == "run":
            return self.run(r)
        if op == "kill":
            try:
                os.kill(int(r["pid"]), int(r.get("sig", 9)))
                return {"ok": True}
            except OSError as ex:
                return {"ok": False, "errno": ex.errno}
        if op == "alive":
            with self.lock:
                if int(r["pid"]) in self.exits:
                    return {"alive": False, "rc": self.exits[int(r["pid"])]}
            try:
                os.kill(int(r["pid"]), 0)
                st = open(f"/proc/{int(r['pid'])}/stat").read().split(")")[-1].split()[0]
                return {"alive": st != "Z", "state": st}
            except OSError:
                return {"alive": False}
        if op == "wait":
            t_end = time.time() + float(r.get("timeout", 30))
            while time.time() < t_end:
                with self.lock:
                    if int(r["pid"]) in self.exits:
                        return {"rc": self.exits[int(r["pid"])]}
                time.sleep(0.1)
            return {"rc": None}
        if op == "chown":
            paths = [r["path"]]
            if r.get("recursive"):
                for root, dirs, files in os.walk(r["path"]):
                    paths += [os.path.join(root, x) for x in dirs + files]
            for p in paths:
                os.lchown(p, int(r["uid"]), int(r.get("gid", r["uid"])))
            return {"ok": True, "n": len(paths)}
        if op == "info":
            return {"pid": os.getpid(), "uid": os.getuid(), "uid_map": open("/proc/self/uid_map").read(),
                    "gid_map": open("/proc/self/gid_map").read()}
        if op == "exit":
            os._exit(0)
        return {"error": f"unknown op {op}"}

    def serve(self):
        threading.Thread(target=self.reaper, daemon=True).start()
        try:
            os.unlink(self.sock_path)
        except OSError:
            pass
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(self.sock_path)
        os.chmod(self.sock_path, 0o600)
        s.listen(16)

        def conn(c):
            f = c.makefile("rwb")
            for ln in f:
                try:
                    out = self.handle(json.loads(ln))
                except Exception as ex:  # noqa: BLE001
                    out = {"error": f"{type(ex).__name__}: {ex}"}
                f.write(json.dumps(out).encode() + b"\n")
                f.flush()
            c.close()
        while True:
            c, _ = s.accept()
            threading.Thread(target=conn, args=(c,), daemon=True).start()


def init_main(sock_path, tmpfs_dir=None, tmpfs_mib=None):
    import pwd
    user = pwd.getpwuid(os.getuid()).pw_name
    me, mg = os.getuid(), os.getgid()
    su, sn = subid(user, "/etc/subuid")
    sg, gn = subid(user, "/etc/subgid")
    r1, w1 = os.pipe()
    r2, w2 = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r1)
        os.close(w2)
        os.unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID)
        os.write(w1, b"u")
        os.read(r2, 1)
        p2 = os.fork()                       # PID 1 of the new PID namespace = the service manager
        if p2 == 0:
            os.setgid(0)
            os.setgroups([])
            os.setuid(0)
            MS_REC, MS_PRIVATE, MS_NOSUID, MS_NODEV, MS_NOEXEC = 16384, 1 << 18, 2, 4, 8
            _mount(None, b"/", None, MS_REC | MS_PRIVATE, None)
            _mount(b"proc", b"/proc", b"proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, None)
            if tmpfs_dir:
                os.makedirs(tmpfs_dir, exist_ok=True)
                _mount(b"tmpfs", tmpfs_dir.encode(), b"tmpfs", MS_NOSUID | MS_NODEV,
                       f"size={int(tmpfs_mib)}m,mode=1777".encode())
            Init(sock_path).serve()
            os._exit(0)
        _, st = os.waitpid(p2, 0)
        os._exit(os.waitstatus_to_exitcode(st) & 0xFF)
    os.close(w1)
    os.close(r2)
    os.read(r1, 1)
    subprocess.run(["newuidmap", str(pid), "0", str(me), "1", str(NS_UIDS[0]), str(su), str(len(NS_UIDS))], check=True)
    subprocess.run(["newgidmap", str(pid), "0", str(mg), "1", str(NS_UIDS[0]), str(sg), str(len(NS_UIDS))], check=True)
    os.write(w2, b"m")
    signal.signal(signal.SIGTERM, lambda *a: (os.kill(pid, 9), os._exit(0)))
    _, st = os.waitpid(pid, 0)
    sys.exit(os.waitstatus_to_exitcode(st))


class Ns:
    """Harness-side client of the service manager."""

    def __init__(self, sock_path, timeout=600):
        self.sock_path, self.timeout = sock_path, timeout

    def call(self, req):
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.settimeout(self.timeout)
        c.connect(self.sock_path)
        f = c.makefile("rwb")
        f.write(json.dumps(req).encode() + b"\n")
        f.flush()
        out = json.loads(f.readline())
        c.close()
        return out


def start_service(unit, python, sock_path, tmpfs_dir=None, tmpfs_mib=None, memory_max="8G", tasks_max=4096):
    """Start the service manager as a transient systemd USER service (independent of the login shell)."""
    # freeze 2: OOMPolicy=continue - systemd's default for services (stop) tore the whole unit down when the kernel
    # OOM-killed ONE process of it (the attacker), which is not what a service manager protecting its service does
    cmd = ["systemd-run", "--user", "--collect", f"--unit={unit}", "-p", f"MemoryMax={memory_max}",
           "-p", f"TasksMax={tasks_max}", "-p", "OOMPolicy=continue", python, "-I", os.path.abspath(__file__), "init", sock_path]
    if tmpfs_dir:
        cmd += [tmpfs_dir, str(tmpfs_mib)]
    r = subprocess.run(cmd, capture_output=True, timeout=60)
    t_end = time.time() + 30
    while time.time() < t_end and not os.path.exists(sock_path):
        time.sleep(0.2)
    return r.returncode, r.stderr.decode()[-500:]


def stop_service(unit, sock_path=None):
    """Ask PID 1 of the namespace to exit (the kernel then kills every process of the PID namespace), then stop the
    unit."""
    if sock_path and os.path.exists(sock_path):
        try:
            Ns(sock_path, timeout=10).call({"op": "exit"})
        except Exception:  # noqa: BLE001
            pass
    try:
        subprocess.run(["systemctl", "--user", "stop", unit], capture_output=True, timeout=120)
    except subprocess.TimeoutExpired:
        subprocess.run(["systemctl", "--user", "kill", "-s", "KILL", unit], capture_output=True, timeout=60)


def ns_remove(python, paths):
    """Delete run directories that contain files of the namespace's service accounts (only the namespace root can)."""
    sock = f"/tmp/p4v6_rm_{os.getpid()}.ctl"
    unit = f"p4v6-rm-{os.getpid()}"
    start_service(unit, python, sock)
    try:
        return Ns(sock).call({"op": "run", "uid": 0, "gid": 0, "argv": ["/bin/rm", "-rf", *paths], "timeout": 300})
    finally:
        stop_service(unit, sock)
        try:
            os.unlink(sock)
        except OSError:
            pass


if __name__ == "__main__":
    if sys.argv[1] == "init":
        init_main(sys.argv[2], *(sys.argv[3:5] if len(sys.argv) > 4 else ()))
    elif sys.argv[1] == "rm":
        print(json.dumps(ns_remove(sys.executable, sys.argv[2:])))
