"""v6 harness, desktop + PureChain: deploy ModelRegistryV6 (fresh v6 keys), Part W6 (ledger bytes per read at 1 / 10 /
60 s with the v6 reader: header cache, state-root reuse, tip sync; split HTTP bodies vs socket bytes; block census of
the window; inputs of the analytic model), Part CEN (census gaps as availability events, incl. the v5 census), Part
AL (ledger availability with the persisted offline budget, desktop gateway), Part RD (-X disable-remote-debug
enforcement on Python 3.14), Part SC (pure-Python seal check per header on the desktop).
  python harness_v6b.py --part deploy|W|CEN|AL|RD|SC
"""
import argparse
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import harness_v6_common as H  # noqa: E402
import lightclient_v6 as LC  # noqa: E402
from manifest import gateway_key  # noqa: E402
from netsim_v5 import ProxyV5  # noqa: E402

PC_URL = "https://purechainnode.com"


class PureChainHB:
    """freeze 2: freshness traffic for an ON-DEMAND clique chain (PureChain sealed NO block during the freeze-1 W
    window): plain 0-value self-transfers from a key generated in memory (never stored), every `interval` s."""

    def __init__(self, interval):
        import truststore
        from eth_account import Account
        from web3 import Web3
        from web3.middleware import ExtraDataToPOAMiddleware
        truststore.inject_into_ssl()
        self.w3 = Web3(Web3.HTTPProvider(PC_URL, request_kwargs={"timeout": 30}))
        self.w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
        self.acct = Account.create()
        self.interval, self.sent, self.errors, self.nonce = interval, 0, 0, 0
        self.stop = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        cid = self.w3.eth.chain_id
        while not self.stop.is_set():
            try:
                tx = {"to": self.acct.address, "value": 0, "gas": 21000, "gasPrice": 0, "nonce": self.nonce,
                      "chainId": cid}
                self.w3.eth.send_raw_transaction(self.acct.sign_transaction(tx).raw_transaction)
                self.nonce += 1
                self.sent += 1
            except Exception:  # noqa: BLE001
                self.errors += 1
                try:
                    self.nonce = self.w3.eth.get_transaction_count(self.acct.address, "pending")
                except Exception:  # noqa: BLE001
                    pass
            self.stop.wait(self.interval)


def ledger_admin():
    from chain_v6 import ChainV6, RegistryV6
    dep = json.loads((H.RUNS / "purechain_v6.json").read_text())
    ch = ChainV6("purechain", v6keys=True)
    return ch, RegistryV6(ch, dep["address"]), dep


def cmd_deploy(rows):
    from eth_utils import keccak

    from chain_v6 import ChainV6, RegistryV6
    ch = ChainV6("purechain", v6keys=True)
    R = RegistryV6(ch)
    rec = R.deploy(ch.approvers, 2, 86400, 5, record=True, label="v6")
    art = json.loads((HERE / "ModelRegistryV6.json").read_text())
    code = bytes(ch.w3.eth.get_code(R.address))
    pin = json.loads((HERE / "runs" / "v4" / "purechain_pin.json").read_text())
    blk = ch.w3.eth.get_block(rec["block"] - 1)
    body = {"schema": "p4-trust-anchor/6", "backend": "ledger", "chain_id": ch.chain_id, "registry": R.address,
            "code_keccak": art["runtime_code_keccak"], "sealers": pin["signers"],
            "approvers": [a.address for a in ch.approvers], "k": 2,
            "checkpoint": {"number": blk["number"], "hash": "0x" + bytes(blk["hash"]).hex(),
                           "timestamp": blk["timestamp"]}, "issued_at": int(time.time())}
    anchor = LC.make_anchor(body, ch.approvers[:2])
    LC.check_anchor(anchor)
    (H.RUNS / "anchor_purechain_v6.json").write_text(json.dumps(anchor, indent=1))
    onchain = "0x" + keccak(code).hex()
    out = {"address": R.address, "block": rec["block"], "gas": rec["gas"], "deployer": ch.deployer.address,
           "approvers": [a.address for a in ch.approvers], "k": 2, "runtime_code_keccak_onchain": onchain,
           "runtime_code_keccak_artifact": art["runtime_code_keccak"], "runtime_bytes": len(code),
           "anchor_sha256": H.sha_hex(json.dumps(anchor).encode()),
           "sealers_source": "runs/v4/purechain_pin.json (operator-side pin, as v5)", "t": time.time()}
    (H.RUNS / "purechain_v6.json").write_text(json.dumps(out, indent=1))
    rows.add("DEP6_onchain_runtime_keccak_equals_artifact", "equal" if onchain == art["runtime_code_keccak"]
             else "differs", value=len(code), address=R.address, block=rec["block"], gas=rec["gas"])


# ============================================================================ W6 bandwidth
def census(w3, b0, b1):
    ts, txs, prev = [], [], None
    gaps = []
    for n in range(b0, b1 + 1):
        b = w3.eth.get_block(n)
        ts.append(b["timestamp"])
        txs.append(len(b["transactions"]))
        if prev is not None:
            gaps.append(b["timestamp"] - prev)
        prev = b["timestamp"]
    return {"blocks": b1 - b0 + 1, "empty": sum(1 for x in txs if x == 0), "seconds": ts[-1] - ts[0],
            "gap_max": max(gaps) if gaps else None, "gaps_over_30s": sum(1 for g in gaps if g > 30),
            "gap_hist": {str(k): sum(1 for g in gaps if g == k) for k in sorted(set(gaps))[:20]}}


def part_w(rows, windows=None):
    windows = windows or {1.0: 600, 10.0: 600, 60.0: 1800}
    ch, R, dep = ledger_admin()
    hb = PureChainHB(10.0)                                  # freeze 2: as the v5 W harness (one heartbeat / 10 s)
    gw = gateway_key(f"w6-{int(time.time())}")
    mh = bytes.fromhex(H.sha_hex(b"w6-release"))
    assert R.register_own(ch.relayer, ch.approvers[:2], gw, 1, mh, int(time.time()) + 3 * 86400)["ok"]
    time.sleep(20)
    anchor = json.loads((H.RUNS / "anchor_purechain_v6.json").read_text())
    readers = []
    for iv in windows:
        for j in range(3):
            px = ProxyV5()
            rd = LC.ProofReaderV6(anchor, PC_URL, confirmations=2, proxy=px.addr)
            readers.append({"iv": iv, "j": j, "rd": rd, "px": px, "reads": 0, "errors": 0, "ok": 0, "err_codes": {}})
    for x in readers:                                     # warm-up (sync from the deploy checkpoint) excluded
        for _ in range(3):
            try:
                x["rd"].verify(gw, mh)
                break
            except Exception:  # noqa: BLE001
                time.sleep(2)
        x["px"].reset()
        x["b0"] = dict(x["rd"].bandwidth())
    b_start = ch.w3.eth.block_number
    stop = {iv: threading.Event() for iv in windows}

    def loop(x):
        while not stop[x["iv"]].is_set():
            t0 = time.time()
            try:
                r = x["rd"].verify(gw, mh)
                x["ok"] += r["code"] == 0 and r["time_fresh"]
            except Exception as ex:  # noqa: BLE001
                x["errors"] += 1
                c = getattr(ex, "code", type(ex).__name__)
                x["err_codes"][c] = x["err_codes"].get(c, 0) + 1
            x["reads"] += 1
            stop[x["iv"]].wait(max(0.0, x["iv"] - (time.time() - t0)))
    t_start = time.time()
    ths = [threading.Thread(target=loop, args=(x,), daemon=True) for x in readers]
    for t in ths:
        t.start()
    for iv, dur in sorted(windows.items(), key=lambda kv: kv[1]):
        time.sleep(max(0.0, t_start + dur - time.time()))
        stop[iv].set()
    for t in ths:
        t.join(timeout=120)
    b_end = ch.w3.eth.block_number
    hb.stop.set()
    cen = census(ch.w3, b_start, b_end)
    cen["head_age_s_at_end"] = int(time.time()) - int(ch.w3.eth.get_block(b_end)["timestamp"])
    cen["heartbeats_sent"], cen["heartbeat_errors"] = hb.sent, hb.errors
    per = {}
    for x in readers:
        c = x["px"].counters()
        bw = x["rd"].bandwidth()
        sock = c["bytes_up"] + c["bytes_down"]
        body = (bw["bytes_in"] - x["b0"]["bytes_in"]) + (bw["bytes_out"] - x["b0"]["bytes_out"])
        n = max(1, x["reads"])
        d = {k: bw[k] - x["b0"].get(k, 0) for k in ("headers_fetched", "headers_reused", "proof_rounds",
                                                    "stateroot_reuse", "account_only_answers", "cached_answers",
                                                    "resyncs", "calls")}
        per.setdefault(x["iv"], []).append({"sock_per_read": sock / n, "body_per_read": body / n, "reads": x["reads"],
                                            "errors": x["errors"], "err_codes": x["err_codes"], "fresh_ok": x["ok"],
                                            "connects": bw["connects"], **{k + "_per_read": v / n for k, v in d.items()}})
    for iv, lst in per.items():
        tag = f"{int(iv)}s"
        sock = sum(r["sock_per_read"] for r in lst) / len(lst)
        body = sum(r["body_per_read"] for r in lst) / len(lst)
        rows.add(f"W6_ledger_{tag}_bytes_per_read", "measured_numeric", value=round(sock, 1), readers=lst)
        rows.add(f"W6_ledger_{tag}_body_bytes_per_read", "measured_numeric", value=round(body, 1))
        rows.add(f"W6_ledger_{tag}_mb_per_day", "measured_numeric", value=round(sock * 86400 / iv / 1e6, 2))
    rows.append({"cell": "W6_census", **cen, "b_start": b_start, "b_end": b_end, "seconds": round(time.time() -
                                                                                               t_start, 1)})


# ============================================================================ census gaps (availability events)
def part_cen(rows):
    out = {}
    for f in sorted((HERE / "runs" / "v5").glob("purechain_block_census_*.json")):
        d = json.loads(f.read_text())
        out[f.name] = {k: d.get(k) for k in ("max_gap", "gap_max", "blocks", "empty", "seconds", "first", "last")
                       if k in d}
        out[f.name]["keys"] = sorted(d)[:30]
    ch, R, dep = ledger_admin()
    b1 = ch.w3.eth.block_number
    b0 = max(int(dep["block"]), b1 - 7200)
    cen = census(ch.w3, b0, b1)
    cen["head_age_s_now"] = int(time.time()) - int(ch.w3.eth.get_block(b1)["timestamp"])
    rows.add("CEN6_gaps_over_30s_since_deploy", "measured_numeric", value=cen["gaps_over_30s"], census=cen,
             v5_files=out)


# ============================================================================ AL ledger availability (desktop)
def part_al(rows):
    import harness_v6s as S6
    root = Path(os.environ.get("P4_WORK", str(H.RUNS / "work"))) / f"al6_{int(time.time())}"
    root.mkdir(parents=True, exist_ok=True)
    ch, R, dep = ledger_admin()
    (root / "anchor.json").write_text((H.RUNS / "anchor_purechain_v6.json").read_text())
    reg = {"kind": "proof", "anchor": str(root / "anchor.json"), "url": PC_URL, "confirmations": 2, "timeout": 10.0}
    base = {"registry_interval_s": 2.0, "local_interval_s": 1.0, "max_block_age_s": 30.0, "max_offline_s": 30.0}
    px = ProxyV5()
    port = [48700]

    class GwT(S6.Gw):
        def __init__(self, root_, gid, policy, registry, proxy=None):
            port[0] += 1
            super().__init__(root_, gid, policy, registry, proxy=proxy,
                             extra_cfg={"plant_address": ["127.0.0.1", port[0]]})
            self.addr = ("127.0.0.1", port[0])

    def register(g, v):
        assert R.register_own(ch.relayer, ch.approvers[:2], g.gw, v, g.mh, int(time.time()) + 3 * 86400)["ok"]
        time.sleep(8)
    hb = PureChainHB(5.0)                                   # freeze 2: as the v5 AD harness (one heartbeat / 5 s)
    try:
        S6.run_avail(rows, "ledger", root, reg, base, px, register, GwT)
    finally:
        px.close()
        hb.stop.set()
        rows.append({"cell": "AL6_heartbeats", "sent": hb.sent, "errors": hb.errors})


# ============================================================================ RD remote-debug enforcement
def part_rd(rows):
    root = Path(os.environ.get("P4_WORK", str(H.RUNS / "work"))) / f"rd6_{int(time.time())}"
    kit = H.GatewayKit(root, "rd6")
    b, mh = kit.bundle(root / "bundle")
    kit.configure({"bundle": str(b), "plant_address": ["127.0.0.1", 48799],
                   "reader": {"kind": "proof", "anchor": "none", "url": "http://127.0.0.1:1"}})
    cmd = [x for x in kit.cmd() if x not in ("-X", "disable-remote-debug")]
    e = {k: v for k, v in os.environ.items() if not k.upper().startswith(("PYTHON", "LD_"))}
    p = subprocess.run(cmd, capture_output=True, timeout=120, env=e)
    err = p.stderr.decode(errors="replace")
    rows.add("RD6_launch_without_disable_remote_debug", "boot_refused" if "REMOTE_DEBUG_ENABLED" in err else
             ("other_failure" if p.returncode else "booted"), "REMOTE_DEBUG_ENABLED" if "REMOTE_DEBUG_ENABLED" in err
             else err[-80:], python=sys.version.split()[0])


def part_sc(rows):
    from eth_account import Account
    from eth_keys.backends import get_backend
    from eth_utils import keccak

    import lightclient_v4 as L4
    from attacks_v4 import clique_chain
    S = sorted([Account.from_key(keccak(f"sc6-{i}".encode())) for i in range(4)], key=lambda a: int(a.address, 16))
    chain = clique_chain(S, 200, int(time.time()) - 500)
    t0 = time.perf_counter()
    for blk in chain:
        L4.Header(blk, True)
    rows.add("SC6_desktop_seal_check_ms_per_header", "measured_numeric",
             value=round((time.perf_counter() - t0) / len(chain) * 1e3, 3), backend=type(get_backend()).__name__)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True)
    a = ap.parse_args()
    t0, h0 = time.time(), H.host_info()
    rows = H.Rows()
    {"deploy": cmd_deploy, "W": part_w, "CEN": part_cen, "AL": part_al, "RD": part_rd, "SC": part_sc}[a.part](rows)
    H.write(f"harness_v6_{a.part}", rows, {"part": a.part}, t0, h0)


if __name__ == "__main__":
    main()
