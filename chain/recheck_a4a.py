"""POST-HOC check (not pre-specified): one of three A4a repetitions (dropout p=0.5 + dropout train mode, out-of-process
gateway, cic2025) was not detected within the harness's 3 s observation window. This repeats A4a on L3 with a 10 s
window and records every supervisor event, to tell a late detection from a miss.

  python recheck_a4a.py [--ds cic2025] [--reps 20]   -> runs/v2/recheck_a4a_<ds>.json
"""
import argparse
import json
import random
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from harness_v2 import DS, LOCAL, REG, WORK, Ledger, fresh_copy, make_gateway, mh_of, wait_alarm, wait_restored  # noqa
from loader_v2 import PolicyV2  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ds", default="cic2025")
    ap.add_argument("--reps", type=int, default=20)
    a = ap.parse_args()
    d = DS(a.ds)
    led = Ledger()
    gw = f"{a.ds}/recheck/A4a"
    b = fresh_copy(d.B / "export", WORK / "recheck" / a.ds)
    led.register(gw, 1, mh_of(b))
    G = make_gateway(led, gw, b, PolicyV2(local_interval_s=LOCAL, registry_interval_s=REG))
    out = []
    try:
        for rep in range(a.reps):
            time.sleep(random.uniform(0, LOCAL))
            info = G.attack("dropout_train")
            ev = wait_alarm(G.first_alarm_after, info["t_perf"], 10.0)
            with G._lock:
                evs = [{k: e.get(k) for k in ("kind", "code", "ok", "action")} | {"dt_ms": round((e["t_perf"] -
                       info["t_perf"]) * 1e3, 1), "check_ms": e.get("check_ms"), "rpc_ms": e.get("rpc_ms")}
                       for e in G.events if e["t_perf"] >= info["t_perf"] - 1.0][:12]
            out.append({"rep": rep, "detected": ev is not None, "code": ev and ev["code"],
                        "ttd_ms": round((ev["t_perf"] - info["t_perf"]) * 1e3, 1) if ev else None, "events": evs})
            print(out[-1]["rep"], out[-1]["detected"], out[-1]["ttd_ms"], flush=True)
            if ev:
                wait_restored(G, info["t_perf"], timeout=60)
    finally:
        G.close()
        led.close()
    (HERE / "runs" / "v2" / f"recheck_a4a_{a.ds}.json").write_text(json.dumps(
        {"post_hoc": True, "reps": a.reps, "window_s": 10, "detected": sum(r["detected"] for r in out),
         "ttd_ms_max": max((r["ttd_ms"] for r in out if r["ttd_ms"]), default=None), "rows": out}, indent=1))


if __name__ == "__main__":
    main()
