"""Bare detector SERVER for the v9 cost part C (R5 M1 (a); TRIAGE B12): the SAME verified release behind the SAME plant
channel and authentication as the supervisor, WITHOUT any supervisor check.
  python bare_server_v9.py '<json: bundle, runtime_id, model_code, addr, key_file, threads, interop_threads, code_dir>'
  code_dir = the supervisor's INSTALLED code directory (gateway modules + model library): imported first, so the
  verify path and the model code are the same bytes the supervisor runs.

  * release: loaded through formats_v6.verify_bundle_v6(bundle, runtime_id, model_code) - the supervisor's own verify
    path (manifest / file hashes / graph / weights / hook census) - once at start; nothing is re-checked later.
  * threads: torch.set_num_threads(threads) / set_num_interop_threads(interop_threads) exactly as
    gateway_v9.supervisor_main; the math-library environment (OMP_NUM_THREADS, MKL_NUM_THREADS, OMP_WAIT_POLICY,
    KMP_BLOCKTIME) is set by the caller to the supervisor configuration's "env".
  * channel: channel_v9.server_handshake (nonce-only HELLO, MAC'd AUTH, MAC'd identity) and channel_v6.Session frames
    (length | payload | HMAC, sequence numbers), AF_UNIX socket 0600 (same account as the load generator); one thread
    per connection (as serve_plant). "infer" calls ONLY det.decide(rows) and answers in the supervisor's reply format
    (decisions int64 + three all-false bool arrays where the supervisor returns its non-finite / out-of-domain /
    inconsistent row flags). "status" returns infer_n, t_decide_s (model call), t_handler_s (frame received -> reply
    built) and the RSS.
  * NOT done (the supervisor does them): registry / freshness / revocation checks, extractor binding, parameter
    finiteness, input-domain and consistency checks, per-batch hash / range check, score finiteness, alarm events,
    SO_PEERCRED / connection caps, signed alerts, heartbeats.
Prints "P4BARE_READY {json}" once listening.
"""
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


def rss_kb(pid="self"):
    try:
        for ln in open(f"/proc/{pid}/status"):
            if ln.startswith("VmRSS:"):
                return int(ln.split()[1])
    except OSError:
        return None
    return None


def main():
    a = json.loads(sys.argv[1])
    if a.get("code_dir"):                    # the supervisor's INSTALLED code (gateway modules + model library)
        sys.path.insert(0, a["code_dir"])
    import numpy as np
    import torch
    torch.set_num_threads(int(a.get("threads", 2)))
    try:
        torch.set_num_interop_threads(int(a.get("interop_threads", 1)))
    except RuntimeError:
        pass
    import channel_v9 as C9
    import formats_v6 as F
    t0 = time.time()
    v, det = F.verify_bundle_v6(Path(a["bundle"]), a["runtime_id"], a["model_code"])
    key = Path(a["key_file"]).read_bytes()
    ident = {"gateway": "bare-server", "boot_id": os.urandom(8).hex(), "build": "bare"}
    cnt = {"infer_n": 0, "t_decide_s": 0.0, "t_handler_s": 0.0, "conns": 0, "errors": 0}
    lock = threading.Lock()
    addr = a["addr"]
    try:
        os.unlink(addr)
    except OSError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(addr)
    os.chmod(addr, 0o600)
    srv.listen(16)

    def conn(c):
        try:
            c.settimeout(2.0)
            s = C9.server_handshake(c, key, ident)
            c.settimeout(None)
        except Exception:  # noqa: BLE001
            c.close()
            return
        while True:
            try:
                h, arrs = s.recv()
            except Exception:  # noqa: BLE001
                break
            t_h = time.perf_counter()
            cmd = h.get("cmd")
            try:
                if cmd == "infer":
                    X = arrs[0]
                    t1 = time.perf_counter()
                    d, _s = det.decide(X)
                    t2 = time.perf_counter()
                    out = [np.asarray(d, np.int64)] + [np.zeros(len(d), np.bool_) for _ in range(3)]
                    with lock:
                        cnt["infer_n"] += 1
                        cnt["t_decide_s"] += t2 - t1
                        cnt["t_handler_s"] += time.perf_counter() - t_h
                    s.send({"st": "ok", "degraded": False, "t": time.time()}, out)
                elif cmd == "status":
                    with lock:
                        st = dict(cnt)
                    s.send({"st": "ok", "status": {"state": "BARE", "counters": st, "rss_kb": rss_kb(),
                                                   "pid": os.getpid(), "threads": torch.get_num_threads(),
                                                   "interop": torch.get_num_interop_threads()}})
                else:
                    s.send({"st": "error", "detail": f"command {cmd!r} not available"})
            except Exception as ex:  # noqa: BLE001
                with lock:
                    cnt["errors"] += 1
                try:
                    s.send({"st": "error", "detail": f"{type(ex).__name__}: {ex}"[:200]})
                except Exception:  # noqa: BLE001
                    break
        c.close()

    print("P4BARE_READY " + json.dumps({"pid": os.getpid(), "addr": addr, "load_s": round(time.time() - t0, 3),
                                         "manifest_sha256": bytes(getattr(v, "mh", b"")).hex(), "threads": torch.get_num_threads(),
                                         "interop": torch.get_num_interop_threads(), "rss_kb": rss_kb(),
                                         "env": {k: os.environ.get(k) for k in ("OMP_NUM_THREADS", "MKL_NUM_THREADS",
                                                                                "OMP_WAIT_POLICY", "KMP_BLOCKTIME")}}),
          flush=True)
    while True:
        c, _ = srv.accept()
        with lock:
            cnt["conns"] += 1
        threading.Thread(target=conn, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
