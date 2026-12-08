"""Heartbeat service for ModelRegistryV3 on PureChain (triage C5): PureChain mints blocks on demand, so block-age
freshness at the gateways needs someone to send transactions. This process sends heartbeat() every `interval` s from
ONE named account (keys are read from the existing key file at run time, never printed), does not wait for receipts
before sending the next one (receipts are polled in a separate thread), and logs every transaction as JSON lines.
The same program with --spam sends `--count` heartbeats at `--rate` tx/s (bounded spam for the latency-under-load
trial).

  python heartbeat_v3.py --registry 0x.. --sender outsider --interval 3 --log runs/v3/pc/hb_outsider.jsonl
  python heartbeat_v3.py --registry 0x.. --sender deployer --spam --rate 5 --count 50 --log ...
"""
import argparse
import json
import threading
import time
from pathlib import Path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", required=True)
    ap.add_argument("--sender", choices=["outsider", "deployer", "relayer"], default="outsider")
    ap.add_argument("--interval", type=float, default=3.0)
    ap.add_argument("--duration", type=float, default=7200)
    ap.add_argument("--spam", action="store_true")
    ap.add_argument("--rate", type=float, default=5.0)
    ap.add_argument("--count", type=int, default=50)
    ap.add_argument("--log", required=True)
    a = ap.parse_args()
    from chain_v3 import ChainV3, RegistryV3
    ch = ChainV3("purechain")
    R = RegistryV3(ch, a.registry)
    acct = {"outsider": ch.outsider, "deployer": ch.deployer, "relayer": ch.relayer}[a.sender]
    log = Path(a.log)
    log.parent.mkdir(parents=True, exist_ok=True)
    pending, lock = {}, threading.Lock()
    stop = threading.Event()

    def poll():
        while not stop.is_set() or pending:
            with lock:
                items = list(pending.items())
            for h, (t0, n) in items:
                try:
                    r = ch.w3.eth.get_transaction_receipt(h)
                except Exception:  # noqa: BLE001
                    r = None
                if r is not None:
                    blk = ch.w3.eth.get_block(r["blockNumber"])
                    with lock:
                        pending.pop(h, None)
                    with open(log, "a", encoding="utf-8") as f:
                        f.write(json.dumps({"type": "receipt", "n": n, "hash": "0x" + bytes(h).hex(),
                                            "block": r["blockNumber"], "status": r["status"], "gas": r["gasUsed"],
                                            "latency_s": round(time.time() - t0, 3),
                                            "block_ts": blk["timestamp"], "sender": a.sender}) + "\n")
                elif time.time() - t0 > 120:
                    with lock:
                        pending.pop(h, None)
                    with open(log, "a", encoding="utf-8") as f:
                        f.write(json.dumps({"type": "lost", "n": n, "hash": "0x" + bytes(h).hex()}) + "\n")
            time.sleep(0.3)
    th = threading.Thread(target=poll, daemon=True)
    th.start()
    with open(log, "a", encoding="utf-8") as f:
        f.write(json.dumps({"type": "start", "t": time.time(), "sender": a.sender, "address": acct.address,
                            "spam": a.spam, "interval": a.interval, "rate": a.rate, "count": a.count}) + "\n")
    n, t_start = 0, time.time()
    period = (1.0 / a.rate) if a.spam else a.interval
    nxt = time.time()
    while time.time() - t_start < a.duration and (not a.spam or n < a.count):
        try:
            raw, tx = R.build_raw(acct, "heartbeat", [])
            t0 = time.time()
            p = ch.send_raw(raw, acct, "heartbeat", tx)
            with lock:
                pending[p["h"]] = (t0, n)
            n += 1
        except Exception as ex:  # noqa: BLE001
            ch.nonce.pop(acct.address, None)          # re-read the nonce after a failed submission
            with open(log, "a", encoding="utf-8") as f:
                f.write(json.dumps({"type": "send_error", "n": n, "t": time.time(),
                                    "error": f"{type(ex).__name__}: {str(ex)[:120]}"}) + "\n")
        nxt += period
        time.sleep(max(0.0, nxt - time.time()))
    stop.set()
    th.join(150)
    with open(log, "a", encoding="utf-8") as f:
        f.write(json.dumps({"type": "end", "t": time.time(), "sent": n}) + "\n")


if __name__ == "__main__":
    main()
