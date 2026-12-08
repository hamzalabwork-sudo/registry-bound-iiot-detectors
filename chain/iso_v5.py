"""Run a command as a DIFFERENT user id in its own user, PID and mount namespaces (Linux, no root): the plant and the
attacker of the isolated configuration (round-4 item 5).

The calling user (s28, uid 1026) owns the subordinate range in /etc/subuid; newuidmap / newgidmap map uid / gid 0 of a
new user namespace to the FIRST subordinate id (1803936 on s28). Processes inside therefore run as kuid 1803936
outside: they cannot read or write files of uid 1026 that are not world-accessible, cannot signal or ptrace processes
of uid 1026 (no capability in the initial namespace), and see only their own PID namespace. The supervisor itself runs
as uid 1026 outside any namespace (service-manager launched).

  python iso_v5.py <python> <script> [args...]       (prints nothing itself; exit code = the command's)
Data the plant needs (e.g. the plant key) is passed on stdin by the caller, never through a file the sandbox reads.
"""
import os
import subprocess
import sys

CLONE_NEWNS, CLONE_NEWUSER, CLONE_NEWPID = 0x00020000, 0x10000000, 0x20000000


def subid(user, path):
    for ln in open(path):
        u, start, n = ln.strip().split(":")
        if u == user:
            return int(start), int(n)
    raise RuntimeError(f"no subordinate ids for {user} in {path}")


def run_isolated(argv, stdin=None, timeout=None, env=None):
    """Fork; the child unshares user+pid+mount namespaces, the parent maps uid/gid 0 -> first subordinate id; the
    child then forks the PID-1 of the new PID namespace, which drops to uid/gid 0 (inside) and execs argv."""
    import pwd
    user = pwd.getpwuid(os.getuid()).pw_name
    su, _ = subid(user, "/etc/subuid")
    sg, _ = subid(user, "/etc/subgid")
    r1, w1 = os.pipe()                    # child -> parent: unshared
    r2, w2 = os.pipe()                    # parent -> child: mapped
    rin, win = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r1)
        os.close(w2)
        os.close(win)
        os.unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID)
        os.write(w1, b"u")
        os.read(r2, 1)
        os.dup2(rin, 0)
        p2 = os.fork()                    # PID 1 of the new PID namespace
        if p2 == 0:
            os.setgid(0)
            os.setgroups([])
            os.setuid(0)
            # own /proc: only this PID namespace's processes are visible (mount namespace is private)
            import ctypes
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            MS_REC, MS_PRIVATE, MS_NOSUID, MS_NODEV, MS_NOEXEC = 16384, 1 << 18, 2, 4, 8
            libc.mount(None, b"/", None, MS_REC | MS_PRIVATE, None)
            if libc.mount(b"proc", b"/proc", b"proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, None) != 0:
                os.write(2, b"iso_v5: /proc remount failed\n")
            os.execve(argv[0], argv, env if env is not None else {"PATH": "/usr/bin:/bin", "HOME": "/tmp"})
        _, st = os.waitpid(p2, 0)
        os._exit(os.waitstatus_to_exitcode(st) & 0xFF)
    os.close(w1)
    os.close(r2)
    os.close(rin)
    os.read(r1, 1)
    subprocess.run(["newuidmap", str(pid), "0", str(su), "1"], check=True)
    subprocess.run(["newgidmap", str(pid), "0", str(sg), "1"], check=True)
    os.write(w2, b"m")
    if stdin:
        os.write(win, stdin)
    os.close(win)
    _, st = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(st), su


if __name__ == "__main__":
    data = sys.stdin.buffer.read() if not sys.stdin.isatty() else None
    rc, _ = run_isolated(sys.argv[1:], stdin=data)
    sys.exit(rc)
