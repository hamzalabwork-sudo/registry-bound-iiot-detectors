"""Plant-socket peers of the v9 s28 part P (TRIAGE A5 / R3 M3) and of tests/test_regression_v9_linux.py.

Runs INSIDE iso_v6's user + PID namespace, started by its service manager, as
    ns uid 1001 (gid 1001) = ANOTHER local account (no plant key; not in the plant group), or
    ns uid 1002 (gid 1002) = the PLANT account (primary group 1002 = the plant group; holds a copy of the plant key).
Both are SUBORDINATE uids of the one host user s28 (/etc/subuid), not separate host accounts (stated, as in v8 G).
Prints JSON lines; "READY {...}" (hold) when the initial connections are made; the LAST line is the result.

Actions (argv[1] = JSON):
  connect {addr, n, read_s}      n sequential connects; each: denied (EACCES / EPERM) | refused | absent | error |
                                 connected; for connected the first frame within read_s: hello (its header keys) |
                                 closed_no_frame (server closed / reset before any frame) | no_frame (nothing in read_s)
  hello {addr, read_s}           one connect; the FULL header of the first (pre-authentication) frame
  hold {addr, n, seconds, reopen, trickle_s, read_s}
                                 open n UNAUTHENTICATED connections (sends nothing) and keep them for `seconds`;
                                 records per slot when the server closes it (s after that slot's connect). reopen: a
                                 closed slot reconnects at once (repeated holds). trickle_s: slow-loris - after the
                                 first frame the slot sends a 4-byte frame-length prefix (4096) and then ONE payload
                                 byte every trickle_s s (never completing the AUTH frame)
  flood {addr, seconds}          connect + read first frame (0.2 s) + close, as fast as possible
  plant {addr, key_file, rows, ex_sha, channel ("v6"|"v9"), deadline_s, retry_s, series (bool), period_s}
                                 the GENUINE plant: connect + authenticate + infer one real row. series = false: retry
                                 every retry_s until the first served answer or deadline_s (-> time to served);
                                 series = true: one fresh connect + auth + infer every period_s for deadline_s s
                                 (-> served / failed counts)
  status {addr, key_file, channel}   authenticated status call -> the supervisor's counters (selected)
Only the standard library is needed for connect / hello / hold / flood; plant / status import channel_v6 / channel_v9.
"""
import errno
import json
import os
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # -I removes the script directory from sys.path


def out(obj, prefix=""):
    print(prefix + json.dumps(obj, default=str), flush=True)


def _errcls(e):
    if e in (errno.EACCES, errno.EPERM):
        return "denied"
    if e == errno.ECONNREFUSED:
        return "refused"
    if e == errno.ENOENT:
        return "absent"
    return "error"


def _connect(addr, timeout=5.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(addr)
    return s


def _recvn(s, n):
    b = bytearray()
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise EOFError
        b += c
    return bytes(b)


def read_first_frame(s, read_s):
    """-> ("hello", header dict) | ("closed_no_frame", None) | ("no_frame", None)."""
    s.settimeout(read_s)
    try:
        n = struct.unpack(">I", _recvn(s, 4))[0]
        if n > (1 << 20):
            return "error_frame_size", None
        p = _recvn(s, n)
        hn = struct.unpack(">I", p[:4])[0]
        return "hello", json.loads(p[4:4 + hn])
    except (EOFError, ConnectionResetError, BrokenPipeError):
        return "closed_no_frame", None
    except socket.timeout:
        return "no_frame", None


# ---------------------------------------------------------------------------------------------------------- connect
def act_connect(a):
    res = []
    for _ in range(int(a.get("n", 1))):
        t = time.time()
        try:
            s = _connect(a["addr"])
        except OSError as ex:
            res.append({"result": _errcls(ex.errno), "errno": errno.errorcode.get(ex.errno, ex.errno)})
            continue
        fr, h = read_first_frame(s, float(a.get("read_s", 1.0)))
        res.append({"result": "connected", "first": fr, "keys": sorted(h) if h else None,
                    "dt_s": round(time.time() - t, 4)})
        s.close()
    cnt = {}
    for r in res:
        k = r["result"] if r["result"] != "connected" else "connected_" + r["first"]
        cnt[k] = cnt.get(k, 0) + 1
    out({"action": "connect", "uid": os.getuid(), "gid": os.getgid(), "counts": cnt, "per": res})


def act_hello(a):
    try:
        s = _connect(a["addr"])
    except OSError as ex:
        return out({"action": "hello", "uid": os.getuid(), "result": _errcls(ex.errno),
                    "errno": errno.errorcode.get(ex.errno, ex.errno)})
    fr, h = read_first_frame(s, float(a.get("read_s", 2.0)))
    s.close()
    out({"action": "hello", "uid": os.getuid(), "result": "connected", "first": fr, "header": h})


# ---------------------------------------------------------------------------------------------------------- hold
def act_hold(a):
    addr, n, seconds = a["addr"], int(a.get("n", 8)), float(a.get("seconds", 40))
    reopen, trickle = bool(a.get("reopen")), a.get("trickle_s")
    read_s = float(a.get("read_s", 0.5))
    stop = threading.Event()
    lock = threading.Lock()
    t0 = time.time()
    slots = [{"connects": 0, "connect_errors": {}, "firsts": [], "closed_after_s": [], "bytes_sent": 0}
             for _ in range(n)]
    initial = threading.Barrier(n + 1)

    def slot(i):
        st = slots[i]
        first_round = True
        while not stop.is_set():
            tc = time.time()
            try:
                s = _connect(addr)
            except OSError as ex:
                with lock:
                    k = _errcls(ex.errno)
                    st["connect_errors"][k] = st["connect_errors"].get(k, 0) + 1
                if first_round:
                    first_round = False
                    try:
                        initial.wait(30)
                    except threading.BrokenBarrierError:
                        pass
                if not reopen:
                    return
                stop.wait(0.05)
                continue
            st["connects"] += 1
            fr, _h = read_first_frame(s, read_s)
            st["firsts"].append(fr)
            if first_round:
                first_round = False
                try:
                    initial.wait(30)
                except threading.BrokenBarrierError:
                    pass
            closed = fr == "closed_no_frame"
            sent = 0
            if not closed:
                s.settimeout(float(trickle) if trickle else 0.2)
                if trickle:
                    try:
                        s.sendall(struct.pack(">I", 4096))
                    except OSError:
                        closed = True
                while not closed and not stop.is_set():
                    try:
                        b = s.recv(4096)
                        if not b:
                            closed = True
                    except socket.timeout:
                        if trickle:
                            try:
                                s.send(b"A")
                                sent += 1
                            except OSError:
                                closed = True
                    except OSError:
                        closed = True
            if closed:
                st["closed_after_s"].append(round(time.time() - tc, 3))
            st["bytes_sent"] += sent
            try:
                s.close()
            except OSError:
                pass
            if not reopen or not closed:
                return

    ths = [threading.Thread(target=slot, args=(i,), daemon=True) for i in range(n)]
    for th in ths:
        th.start()
    try:
        initial.wait(60)
    except threading.BrokenBarrierError:
        pass
    firsts = [f for st in slots for f in st["firsts"][:1]]
    out({"t_ready": time.time(), "held_initial": sum(f in ("hello", "no_frame") for f in firsts),
         "firsts": firsts, "connect_errors": [st["connect_errors"] for st in slots]}, "READY ")
    stop.wait(max(0.0, seconds - (time.time() - t0)))
    stop.set()
    for th in ths:
        th.join(5)
    firsts_all = [f for st in slots for f in st["firsts"]]
    initial_f = [st["firsts"][0] if st["firsts"] else None for st in slots]
    out({"action": "hold", "uid": os.getuid(), "gid": os.getgid(), "n": n, "seconds": seconds, "reopen": reopen,
         "trickle_s": trickle, "held_initial": sum(f in ("hello", "no_frame") for f in initial_f if f),
         "initial_firsts": initial_f, "connects": sum(st["connects"] for st in slots),
         "hello_total": firsts_all.count("hello"), "closed_no_frame_total": firsts_all.count("closed_no_frame"),
         "connect_errors": [st["connect_errors"] for st in slots],
         "closed_after_s": [st["closed_after_s"] for st in slots],
         "still_open_at_end": sum(1 for st in slots if st["connects"] and len(st["closed_after_s"]) < st["connects"]),
         "bytes_sent": sum(st["bytes_sent"] for st in slots), "t_end": time.time()})


def act_flood(a):
    addr, seconds = a["addr"], float(a.get("seconds", 10))
    t_end = time.time() + seconds
    cnt = {}
    while time.time() < t_end:
        try:
            s = _connect(addr, 2.0)
        except OSError as ex:
            k = _errcls(ex.errno)
            cnt[k] = cnt.get(k, 0) + 1
            continue
        fr, _ = read_first_frame(s, 0.2)
        cnt["connected_" + fr] = cnt.get("connected_" + fr, 0) + 1
        s.close()
    out({"action": "flood", "uid": os.getuid(), "seconds": seconds, "counts": cnt})


# ---------------------------------------------------------------------------------------------------------- plant
def _client(a, key, timeout):
    if a.get("channel", "v9") == "v9":
        import channel_v9 as CH
    else:
        import channel_v6 as CH
    return CH.PlantClient(a["addr"], key, timeout=timeout)


def _reason(ex):
    if isinstance(ex, (EOFError, ConnectionResetError, BrokenPipeError)):
        return "closed_before_auth"
    if isinstance(ex, socket.timeout):
        return "timeout"
    if isinstance(ex, OSError) and ex.errno is not None:
        return "connect_" + _errcls(ex.errno)
    if isinstance(ex, PermissionError):
        return "auth_failed"
    return type(ex).__name__


def act_plant(a):
    import numpy as np
    key = open(a["key_file"], "rb").read()
    X = np.load(a["rows"])["X"][:1]
    deadline, retry = float(a.get("deadline_s", 10)), float(a.get("retry_s", 0.2))
    series, period = bool(a.get("series")), float(a.get("period_s", 0.5))
    t0 = time.time()
    attempts, reasons, served, t_served, ident, pre = 0, {}, 0, None, None, None
    first_reason = None
    while time.time() - t0 < deadline:
        ta = time.time()
        attempts += 1
        r = None
        try:
            pc = _client(a, key, timeout=float(a.get("timeout_s", 5.0)))
            try:
                h, arrs = pc.infer(X, a["ex_sha"])
                r = "served" if h.get("st") == "ok" and arrs else f"answer_{h.get('st')}"
                if r == "served":
                    ident = getattr(pc, "hello", None)
                    pre = getattr(pc, "pre_auth_hello", getattr(pc, "hello", None))
            finally:
                pc.close()
        except Exception as ex:  # noqa: BLE001
            r = _reason(ex)
        if first_reason is None:
            first_reason = r
        if r == "served":
            served += 1
            if t_served is None:
                t_served = round(time.time() - t0, 3)
            if not series:
                break
        else:
            reasons[r] = reasons.get(r, 0) + 1
        nxt = ta + (period if series else retry)
        time.sleep(max(0.0, nxt - time.time()))
    out({"action": "plant", "uid": os.getuid(), "gid": os.getgid(), "channel": a.get("channel", "v9"),
         "served": served, "attempts": attempts, "t_served_s": t_served, "failures": reasons,
         "first_attempt": first_reason, "identity_after_auth": ident if a.get("channel", "v9") == "v9" else None,
         "pre_auth_header_keys": sorted(pre) if isinstance(pre, dict) else None,
         "duration_s": round(time.time() - t0, 3)})


def act_status(a):
    key = open(a["key_file"], "rb").read()
    try:
        pc = _client(a, key, timeout=10.0)
        st = pc.call("status")[0].get("status", {})
        pc.close()
        c = st.get("counters", {})
        keep = ("plant_conn_refused", "plant_peer_refused", "plant_peer_cap", "served", "infer_n", "unavailable")
        out({"action": "status", "result": "ok", "state": st.get("state"), "boot_id": st.get("boot_id"),
             "counters": {k: c.get(k) for k in keep}, "v9": st.get("v9")})
    except Exception as ex:  # noqa: BLE001
        out({"action": "status", "result": _reason(ex), "detail": str(ex)[:200]})


def main():
    a = json.loads(sys.argv[1])
    {"connect": act_connect, "hello": act_hello, "hold": act_hold, "flood": act_flood, "plant": act_plant,
     "status": act_status}[a["action"]](a)


if __name__ == "__main__":
    main()
