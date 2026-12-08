"""Heartbeat sender for ModelRegistryV4 on PureChain (block production on demand: gateways' freshness needs traffic).
Sends heartbeat() from one named account every `interval` s (waits for each receipt; never more than one pending),
logs every transaction as a JSON line; every exception is logged and the loop continues (v3's logging defect fixed).
Keys are read from the existing key file at run time (chain.py), never printed.

  python heartbeat_v4.py --registry 0x.. --sender outsider --interval 3 --duration 7200 --log runs/v4/pc/hb.jsonl
"""
import argparse
import json
import time
from pathlib import Path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", required=True)
    ap.add_argument("--sender", choices=["outsider", "deployer", "relayer"], default="outsider")
    ap.add_argument("--interval", type=float, default=3.0)
    ap.add_argument("--duration", type=float, default=7200)
    ap.add_argument("--log", required=True)
    a = ap.parse_args()
    from chain_v4 import ChainV4, RegistryV4
    ch = ChainV4("purechain")
    R = RegistryV4(ch, a.registry)
    acct = {"outsider": ch.outsider, "deployer": ch.deployer, "relayer": ch.relayer}[a.sender]
    log = Path(a.log)
    log.parent.mkdir(parents=True, exist_ok=True)
    t_end = time.time() + a.duration
    with open(log, "a", encoding="utf-8") as f:
        while time.time() < t_end:
            t0 = time.time()
            try:
                r = R.heartbeat(acct)
                rec = {"t": t0, "ok": r["ok"], "block": r.get("block"), "gas": r.get("gas"),
                       "latency_s": round(r.get("latency_s", 0), 3)}
            except Exception as ex:  # noqa: BLE001
                rec = {"t": t0, "ok": False, "error": f"{type(ex).__name__}: {str(ex)[:120]}"}
            f.write(json.dumps(rec) + "\n")
            f.flush()
            time.sleep(max(0.0, a.interval - (time.time() - t0)))


if __name__ == "__main__":
    main()
