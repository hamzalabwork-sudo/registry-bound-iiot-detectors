"""Plant-side client process (runs as the plant's uid; in the isolated configuration inside iso_v5.py's namespaces).
Reads {"address", "plant_key_hex", "extractor_sha256", "rate", "duration_s", "n_features", "report_s"} as JSON on
stdin, sends batch-1 inference requests at `rate` rows/s for `duration_s`, prints one JSON summary line every
`report_s` seconds (ok / degraded / unavailable / error counts, latency percentiles) and a final line.
"""
import json
import sys
import time

import numpy as np

import channel_v5 as C


def main():
    cfg = json.loads(sys.stdin.read())
    addr = cfg["address"] if isinstance(cfg["address"], str) else tuple(cfg["address"])
    rng = np.random.default_rng(cfg.get("seed", 0))
    X = rng.normal(0, 1, (256, cfg["n_features"])).clip(0, None)
    pc = None
    t0 = time.time()
    last = t0
    agg = {"ok": 0, "degraded": 0, "unavailable": 0, "error": 0, "lat": []}
    i = 0
    while time.time() - t0 < cfg["duration_s"]:
        try:
            if pc is None:
                pc = C.PlantClient(addr, bytes.fromhex(cfg["plant_key_hex"]), timeout=15)
            ts = time.perf_counter()
            h, _ = pc.infer(X[i % 256:i % 256 + 1], cfg["extractor_sha256"])
            agg["lat"].append((time.perf_counter() - ts) * 1e3)
            if h["st"] == "ok":
                agg["degraded" if h.get("degraded") else "ok"] += 1
            else:
                agg["unavailable"] += 1
        except Exception:  # noqa: BLE001
            agg["error"] += 1
            try:
                pc.close()
            except Exception:  # noqa: BLE001
                pass
            pc = None
            time.sleep(1.0)
        i += 1
        time.sleep(max(0.0, 1.0 / cfg["rate"] - 0.0005))
        if time.time() - last >= cfg.get("report_s", 60):
            lat = sorted(agg.pop("lat"))
            print(json.dumps({**agg, "t": time.time(), "p50_ms": lat[len(lat) // 2] if lat else None,
                              "p99_ms": lat[int(0.99 * (len(lat) - 1))] if lat else None, "n": len(lat)}), flush=True)
            agg = {"ok": 0, "degraded": 0, "unavailable": 0, "error": 0, "lat": []}
            last = time.time()
    lat = sorted(agg.pop("lat"))
    print(json.dumps({**agg, "t": time.time(), "final": True, "n": len(lat)}), flush=True)


if __name__ == "__main__":
    main()
