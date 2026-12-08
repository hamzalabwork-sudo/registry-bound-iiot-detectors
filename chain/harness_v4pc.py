"""Part P of the v4 evaluation: the live PureChain registry (secure configuration: c = 2, clique seals checked
against the pinned sealers, approver signatures checked by the gateway, HTTPS through the socket-level counter).

  python harness_v4pc.py pin       -> runs/v4/purechain_pin.json (signer list of the latest epoch block)
  python harness_v4pc.py deploy    -> deployments/v4_purechain_<t>.json + runs/v4/purechain_v4.json
  python harness_v4pc.py run [--trials 10]

Load kept modest: one heartbeat sender at 3 s while the part runs, ~30 registry transactions, reads at 1 s from at
most 3 gateways. Keys are read from the existing key file at run time and never written to any output.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from chain import PURECHAIN_ID, PURECHAIN_RPC  # noqa: E402
from convert_v4 import make_bundle  # noqa: E402
from harness_v4 import DEV, SRC3, V4, WORK, Rows, cell, new_gw, sample, wait_event, write  # noqa: E402
from manifest import gateway_key  # noqa: E402
from netsim_v4 import CountingProxy  # noqa: E402

PC = V4 / ("dev/pc" if DEV else "pc")
PIN = V4 / "purechain_pin.json"
DEP = V4 / ("dev/purechain_v4_dev.json" if DEV else "purechain_v4.json")
POL_PC = {"confirmations": 2, "max_block_age_s": 30}
HB = 3.0


def cmd_pin():
    from eth_utils import to_checksum_address
    from lightclient_v4 import Header, Rpc
    rpc = Rpc(PURECHAIN_RPC)
    head = int(rpc.call("eth_blockNumber", []), 16)
    ep = head // 30000 * 30000
    H = Header(rpc.call("eth_getBlockByNumber", [hex(ep), False]), True)
    lst = H.extra[32:-65]
    signers = sorted(to_checksum_address(lst[i:i + 20]) for i in range(0, len(lst), 20))
    doc = {"chain_id": PURECHAIN_ID, "rpc": PURECHAIN_RPC, "epoch_block": ep, "epoch_block_hash": "0x" + H.hash.hex(),
           "epoch_block_sealer": H.signer, "signers": signers, "head_at_pin": head,
           "fetched_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "note": "trust on first use from the public RPC endpoint (stated limit)"}
    PIN.write_text(json.dumps(doc, indent=1))
    print(json.dumps(doc, indent=1))


def cmd_deploy():
    from eth_utils import keccak
    from chain_v4 import ChainV4, RegistryV4
    ch = ChainV4("purechain")
    R = RegistryV4(ch)
    rec = R.deploy(ch.approvers, 2, suspect_ttl=600, rotation_delay=86_400, flag_window=86_400, flag_budget=3,
                   flag_cooldown=86_400, proposal_window=86_400, proposal_budget=10, record=not DEV,
                   label="v4 evaluation (harness_v4pc)")
    code = b""
    for _ in range(60):
        code = ch.w3.eth.get_code(R.address)
        if code:
            break
        time.sleep(1)
    doc = {"address": R.address, "tx": rec["hash"], "block": rec["block"], "gas": rec["gas"],
           "runtime_code_keccak_onchain": "0x" + keccak(bytes(code)).hex(), "approvers": [a.address for a in ch.approvers],
           "k": 2, "deployed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "dev": DEV}
    DEP.parent.mkdir(parents=True, exist_ok=True)
    DEP.write_text(json.dumps(doc, indent=1))
    print(json.dumps(doc, indent=1))


class PCEnv:
    def __init__(self):
        from chain_v4 import ChainV4, RegistryV4
        self.pin = json.loads(PIN.read_text())
        self.dep = json.loads(DEP.read_text())
        self.ch = ChainV4("purechain")
        self.R = RegistryV4(self.ch, self.dep["address"])
        self.A = self.ch.approvers
        self.tx = []
        self.hb = None

    def rec(self, r, what):
        self.tx.append({"what": what, "ok": r["ok"], "gas": r["gas"], "block": r["block"],
                        "latency_s": round(r["latency_s"], 3), "revert": r.get("revert")})
        assert r["ok"], r.get("revert")
        return r

    def register(self, t, mh, version):
        return self.rec(self.R.register(self.ch.relayer, self.A[:2], t, version, mh, int(time.time()) + 7 * 86400,
                                        True, deadline=int(time.time()) + 3600), "registerSigned")

    def spec(self, proxy, c=2):
        return {"kind": "proof", "address": self.R.address, "url": PURECHAIN_RPC, "chain_id": PURECHAIN_ID,
                "mode": "clique", "signers": self.pin["signers"], "confirmations": c,
                "approvers": [a.address for a in self.A], "k": 2, "proxy": proxy, "timeout": 20.0}

    def start_hb(self, duration):
        PC.mkdir(parents=True, exist_ok=True)
        self.hb = subprocess.Popen([sys.executable, str(HERE / "heartbeat_v4.py"), "--registry", self.R.address,
                                    "--sender", "outsider", "--interval", str(HB), "--duration", str(duration),
                                    "--log", str(PC / "hb_outsider.jsonl")], cwd=str(HERE),
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def stop_hb(self):
        if self.hb:
            self.hb.terminate()
            self.hb.wait(10)


def pc_bundle(i):
    return make_bundle(SRC3 / "export__ss", V4 / "bundles" / "xiiotid" / f"pc_{i}", POL_PC, f"harness_v4pc trial {i}")


def cmd_run(a):
    rows = Rows()
    t0 = time.time()
    env = PCEnv()
    px = CountingProxy()
    X, y = sample()
    meta = {"registry": env.R.address, "pin": env.pin, "trials": a.trials}
    env.start_hb(4 * 3600)
    time.sleep(8)
    G = None
    try:
        gid = f"pc4/gw/{int(time.time())}"
        gw = gateway_key(gid)
        b0, mh0 = pc_bundle(0)

        def p_load():
            nonlocal G
            env.register(gw, mh0, 1)
            time.sleep(8)                                    # c = 2 blocks above the registration
            G, ev = new_gw("pc_main", gid, env.spec(px.addr), b0)
            st = G.status()
            rows.add("P_load_c2_seals_signatures_https", "run" if ev.get("ok") else "refused", ev.get("code"),
                     load_ms=ev.get("load_ms"), reader=st["reader"], boot=st["boot"])
        cell(rows, "P_load_c2_seals_signatures_https", p_load)

        lat = []

        def p_trials():
            for i in range(1, a.trials + 1):
                b, mh = pc_bundle(i)
                env.register(gw, mh, i + 1)
                time.sleep(8)
                ev = G.load(b)
                assert ev.get("ok"), ev
                time.sleep(2)
                t_sub = time.perf_counter()
                r = env.rec(env.R.revoke(env.ch.relayer, env.A[:2], mh, b"pc trial"), "revokeSigned")
                e = wait_event(G, t_sub, ["REVOKED"], window=60)
                lat.append({"trial": i, "receipt_s": r["latency_s"],
                            "revoked_ms": e and round((e["t_recv"] - t_sub) * 1e3, 1)})
                print(lat[-1], flush=True)
            ok = [x["revoked_ms"] for x in lat if x["revoked_ms"] is not None]
            rows.add("P_revocation_latency_c2", "measured" if len(ok) == a.trials else "missing", None, trials=lat,
                     median_ms=sorted(ok)[len(ok) // 2] if ok else None, min_ms=min(ok) if ok else None,
                     max_ms=max(ok) if ok else None)
            rows.add("P_revocation_all_refused_c2", "refused" if len(ok) == a.trials else "missing", "REVOKED")
        cell(rows, "P_revocation_latency_c2", p_trials)

        def p_bandwidth():
            b, mh = pc_bundle(100)
            env.register(gw, mh, a.trials + 100)
            time.sleep(8)
            assert G.load(b).get("ok")
            s0, c0 = G.status(), px.counters()
            t_a = time.time()
            time.sleep(a.window)
            s1, c1 = G.status(), px.counters()
            dt = time.time() - t_a
            r0, r1 = s0["reader"], s1["reader"]
            reads = r1["reads"] - r0["reads"]
            bw0, bw1 = r0["bandwidth"], r1["bandwidth"]
            sock = (c1["bytes_up"] - c0["bytes_up"]) + (c1["bytes_down"] - c0["bytes_down"])
            pay = (bw1["bytes_in"] - bw0["bytes_in"]) + (bw1["bytes_out"] - bw0["bytes_out"])
            rows.add("P_read_bandwidth_steady", "measured", None, window_s=round(dt, 1), reads=reads,
                     proof_rounds=bw1["proof_rounds"] - bw0["proof_rounds"],
                     cached_answers=bw1["cached_answers"] - bw0["cached_answers"],
                     socket_bytes=sock, payload_bytes=pay, socket_bytes_per_read=round(sock / max(reads, 1), 1),
                     socket_gb_per_day=round(sock / dt * 86400 / 1e9, 3), tunnels=c1["tunnels"] - c0["tunnels"],
                     seal_ms_per_recovery=round(1e3 * (bw1["seal_s"] - bw0["seal_s"]) /
                                                max(1, bw1["seal_recoveries"] - bw0["seal_recoveries"]), 2),
                     sig_ms_per_recovery=round(1e3 * bw1["sig_s"] / max(1, bw1["sig_recoveries"]), 2),
                     registry_read_ms_mean=round(1e3 * (s1["counters"]["registry_read_s"] -
                                                        s0["counters"]["registry_read_s"]) /
                                                 max(1, s1["counters"]["registry_reads"] -
                                                     s0["counters"]["registry_reads"]), 1))
        cell(rows, "P_read_bandwidth_steady", p_bandwidth)
        if G is not None:
            G.close()
            G = None

        def p_group():
            gids = [f"pc4/grp/{int(time.time())}/{i}" for i in range(3)]
            track = gateway_key(f"pc4/group/{int(time.time())}")
            b, mh = pc_bundle(200)
            env.rec(env.R.assign(env.ch.relayer, env.A[:2], track, [gateway_key(g) for g in gids]), "assignTrack")
            env.register(track, mh, 1)
            time.sleep(8)
            Gs = []
            try:
                for i, g in enumerate(gids):
                    H, ev = new_gw(f"pc_grp{i}", g, env.spec(px.addr), b)
                    assert ev.get("ok"), ev
                    Gs.append(H)
                time.sleep(2)
                t_sub = time.perf_counter()
                env.rec(env.R.revoke(env.ch.relayer, env.A[:2], mh, b"pc group"), "revokeSigned")
                es = [wait_event(H, t_sub, ["REVOKED"], window=60) for H in Gs]
                ms = [e and round((e["t_recv"] - t_sub) * 1e3, 1) for e in es]
                rows.add("P_group_revocation_3_gateways_one_tx", "all_refused" if all(ms) else "not_all", "REVOKED",
                         latencies_ms=ms, slowest_ms=max(m for m in ms if m) if any(ms) else None)
            finally:
                for H in Gs:
                    H.close()
        cell(rows, "P_group_revocation_3_gateways_one_tx", p_group)

        def p_resync():
            from lightclient_v4 import ProofReaderV4
            p2 = CountingProxy()
            rd = ProofReaderV4(env.R.address, PURECHAIN_RPC, PURECHAIN_ID, [x.address for x in env.A], 2,
                               mode="clique", signers=env.pin["signers"], confirmations=2, proxy=p2.addr,
                               max_catchup=200, timeout=20.0)
            T = rd.sync()
            old = T.number - 1000
            blk = rd.rpc.call("eth_getBlockByNumber", [hex(old), False])
            rd.ckpt = (old, bytes.fromhex(blk["hash"][2:]))
            rd.recent, rd.last = [], None
            p2.reset()
            t_a = time.perf_counter()
            T2 = rd.sync()
            dt = (time.perf_counter() - t_a) * 1e3
            r = rd.verify(gw, mh0)
            c = p2.counters()
            p2.close()
            rows.add("P_resync_epoch_reanchor", "reanchored" if rd.resyncs == 1 and T2.number >= T.number else "failed",
                     "RESYNC", gap_blocks=T2.number - old, resync_ms=round(dt, 1),
                     socket_bytes=c["bytes_up"] + c["bytes_down"], answer_after=r["code"], events=rd.events[-2:])
        cell(rows, "P_resync_epoch_reanchor", p_resync)
    finally:
        if G is not None:
            G.close()
        env.stop_hb()
        px.close()
        meta["transactions"] = env.tx
        write("harness_PC", rows, meta, t0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["pin", "deploy", "run"])
    ap.add_argument("--trials", type=int, default=10)
    ap.add_argument("--window", type=float, default=120.0)
    a = ap.parse_args()
    {"pin": lambda: cmd_pin(), "deploy": lambda: cmd_deploy(), "run": lambda: cmd_run(a)}[a.cmd]()


if __name__ == "__main__":
    main()
