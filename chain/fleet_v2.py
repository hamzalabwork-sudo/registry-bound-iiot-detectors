"""Fleet-scale registry read load: N simulated gateways poll verify() every `interval` seconds for `seconds`.

  python fleet_v2.py --backend purechain --registry <ModelRegistryV2 address> [--ns 1 10 25 50 100] [--intervals 1 5]
  python fleet_v2.py --backend anvil  (deploys + registers six releases on a local node first)
  python fleet_v2.py --backend besu --registry <address>

Each simulated gateway is a thread with its own HTTP session that sends one eth_call of verify(gateway_i, manifest_i,
now) per interval (gateway i reads the production release i mod 6), with a random start phase. Recorded per setting:
achieved request rate, read latency percentiles (client-side, incl. TLS on PureChain), error rate (HTTP / JSON-RPC
errors, timeouts 10 s), and answers whose block number went backwards for the same gateway (stale node behind the
load balancer). Client CPU is reported so that client saturation is visible. Results: runs/v2/fleet_v2_<backend>.json
"""
import argparse
import json
import sys
import threading
import time
from pathlib import Path

import numpy as np
import requests

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

V2 = HERE / "runs" / "v2"
URL = {"purechain": "https://purechainnode.com", "besu": "http://127.0.0.1:18545"}


def encode_verify(c, gw, mh, now):
    return c.encode_abi("verify", args=[gw, mh, now])


def run_setting(url, address, targets, n, interval, seconds, verify_ssl=True):
    from web3 import Web3
    from chain_v2 import ARTIFACT_V2
    abi = json.loads(ARTIFACT_V2.read_text())["abi"]
    c = Web3().eth.contract(address=address, abi=abi)
    lat, errs, stale, done = [], [], [0], [0]
    lock = threading.Lock()
    stop = time.perf_counter() + seconds

    def gw_thread(i):
        s = requests.Session()
        gw, mh = targets[i % len(targets)]
        last_blk = 0
        t_next = time.perf_counter() + np.random.uniform(0, interval)
        while True:
            now = time.perf_counter()
            if now >= stop:
                return
            if now < t_next:
                time.sleep(min(t_next - now, 0.05))
                continue
            t_next += interval
            data = encode_verify(c, gw, mh, int(time.time()))
            body = {"jsonrpc": "2.0", "id": i, "method": "eth_call", "params": [{"to": address, "data": data},
                                                                                "latest"]}
            t0 = time.perf_counter()
            try:
                r = s.post(url, json=body, timeout=10)
                dt = (time.perf_counter() - t0) * 1e3
                j = r.json()
                if r.status_code != 200 or "error" in j:
                    with lock:
                        errs.append(f"{r.status_code}:{str(j.get('error'))[:60]}")
                    continue
                res = j["result"]
                blk = int(res[2 + 64 * 9: 2 + 64 * 10], 16)
                with lock:
                    lat.append(dt)
                    done[0] += 1
                    if blk < last_blk:
                        stale[0] += 1
                last_blk = max(last_blk, blk)
            except Exception as ex:  # noqa: BLE001
                with lock:
                    errs.append(type(ex).__name__)
    import psutil
    me = psutil.Process()
    me.cpu_percent(None)
    ths = [threading.Thread(target=gw_thread, args=(i,), daemon=True) for i in range(n)]
    t0 = time.perf_counter()
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    wall = time.perf_counter() - t0
    cpu = me.cpu_percent(None)
    a = np.asarray(lat) if lat else np.asarray([np.nan])
    from collections import Counter
    return {"n_gateways": n, "interval_s": interval, "seconds": seconds, "offered_rps": round(n / interval, 2),
            "achieved_rps": round(done[0] / wall, 2), "ok": done[0], "errors": len(errs),
            "error_rate": round(len(errs) / max(1, len(errs) + done[0]), 4), "error_kinds": dict(Counter(errs)),
            "stale_answers": stale[0], "latency_ms": {"p50": round(float(np.nanpercentile(a, 50)), 1),
                                                      "p95": round(float(np.nanpercentile(a, 95)), 1),
                                                      "p99": round(float(np.nanpercentile(a, 99)), 1),
                                                      "max": round(float(np.nanmax(a)), 1)},
            "client_cpu_percent_of_one_core": round(cpu, 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", default="anvil", choices=["anvil", "purechain", "besu"])
    ap.add_argument("--registry")
    ap.add_argument("--ns", type=int, nargs="*", default=[1, 10, 25, 50, 100])
    ap.add_argument("--intervals", type=float, nargs="*", default=[1.0, 5.0])
    ap.add_argument("--seconds", type=float, default=45)
    ap.add_argument("--tag", default="")
    a = ap.parse_args()
    import hashlib
    from manifest import gateway_key
    node = None
    if a.backend == "purechain":
        import truststore
        truststore.inject_into_ssl()
    if a.backend == "anvil":
        from chain_v2 import AnvilNode, ChainV2, RegistryV2
        node = AnvilNode()
        ch = ChainV2("anvil", url=node.url)
        R = RegistryV2(ch)
        R.deploy(ch.approvers, 2)
        url, address = node.url, R.address
    else:
        url, address = URL[a.backend], a.registry
    ART = V2 / "artefacts_v2"
    targets = []
    for ds in ("xiiotid", "edge8", "cic2025"):
        for task in ("binary", "multiclass"):
            mh = hashlib.sha256((ART / ds / task / "manifest.json").read_bytes()).digest()
            gw = f"{ds}/site-A/gw-01/{task}/v2"
            targets.append((gateway_key(gw), mh))
            if node:
                R.register_k(gateway_key(gw), 1, mh, int(time.time()) + 86400, ch.approvers[:2])
    import psutil
    out = {"host_cpu_percent_before": psutil.cpu_percent(interval=3), "tag": a.tag, "backend": a.backend, "url": url, "registry": address, "started_utc":
           time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "settings": []}
    for iv in a.intervals:
        for n in a.ns:
            r = run_setting(url, address, targets, n, iv, a.seconds)
            out["settings"].append(r)
            print(json.dumps(r), flush=True)
            (V2 / f"fleet_v2_{a.backend}{a.tag}.json").write_text(json.dumps(out, indent=1))
            time.sleep(2)
    if node:
        node.stop()


if __name__ == "__main__":
    main()
