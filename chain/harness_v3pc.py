"""Part PC of the v3 harness (triage C1, C2, C5): ModelRegistryV3 on LIVE PureChain, authenticated reads.

  python harness_v3pc.py pin                    -> runs/v3/purechain_pin.json (signer set of the latest epoch block)
  python harness_v3pc.py deploy                 -> deployments/v3_purechain_<t>.json + runs/v3/purechain_v3.json
  python harness_v3pc.py run [--trials 10]      -> runs/v3/harness_PC.json (heartbeat service started here)

Gateways = gateway_v3 (supervisor serves) with ProofReaderV3 in clique mode (pinned 4 sealers), confirmations
c = 2 (and c = 0 for comparison), max block age from the bundle policy; the weak variant = the unauthenticated
eth_call reader (EvmReaderV3). Malicious node = netsim_v3.LyingNodeV3 in front of https://purechainnode.com.
Transactions: legacy, gas price 0; keys read from the existing key file at run time.
"""
import argparse
import json
import subprocess
import sys
import time
import traceback
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from chain import PURECHAIN_ID, PURECHAIN_RPC  # noqa: E402
from harness_v3 import (DS, V3, WORK, Rows, host_info, new_gateway, reference, try_infer, v3_bundle,  # noqa: E402
                        wait_event, write)
from manifest import gateway_key  # noqa: E402

import os  # noqa: E402
DEV = bool(os.environ.get("P4_V3_DEV"))                # pre-freeze development run: separate files, not evidence
PC = V3 / ("dev/pc" if DEV else "pc")
PIN = V3 / "purechain_pin.json"
DEP = V3 / ("dev/purechain_v3_dev.json" if DEV else "purechain_v3.json")
HB_INTERVAL = 3.0
POL_PC = {"confirmations": 2, "max_block_age_s": 20}
POL_PC0 = {"confirmations": 0, "max_block_age_s": 20}


def cmd_pin():
    from eth_utils import to_checksum_address
    from lightclient_v3 import Header, Rpc
    rpc = Rpc(PURECHAIN_RPC)
    head = int(rpc.call("eth_blockNumber", []), 16)
    ep = head // 30000 * 30000
    H = Header(rpc.call("eth_getBlockByNumber", [hex(ep), False]), True)
    lst = H.extra[32:-65]
    signers = sorted(to_checksum_address(lst[i:i + 20]) for i in range(0, len(lst), 20))
    doc = {"chain_id": PURECHAIN_ID, "rpc": PURECHAIN_RPC, "epoch_block": ep, "epoch_block_hash": "0x" + H.hash.hex(),
           "epoch_block_sealer": H.signer, "signers": signers, "head_at_pin": head,
           "fetched_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    PIN.write_text(json.dumps(doc, indent=1))
    print(json.dumps(doc, indent=1))


def cmd_deploy():
    from chain_v3 import ChainV3, RegistryV3
    ch = ChainV3("purechain")
    R = RegistryV3(ch)
    rec = R.deploy(ch.approvers, 2, suspect_ttl=600, rotation_delay=86_400, proposal_ttl=86_400, flag_window=86_400,
                   flag_budget=3, record=not DEV, label="v3 evaluation (harness_v3pc)")
    code = b""
    for _ in range(60):                                  # a lagging node may not have the block yet
        code = ch.w3.eth.get_code(R.address, block_identifier=rec["block"]) if False else ch.w3.eth.get_code(R.address)
        if code:
            break
        time.sleep(1)
    from eth_utils import keccak
    doc = {"address": R.address, "tx": rec["hash"], "block": rec["block"], "gas": rec["gas"],
           "runtime_code_keccak_onchain": "0x" + keccak(bytes(code)).hex(),
           "deployed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    DEP.parent.mkdir(parents=True, exist_ok=True)
    doc["dev"] = DEV
    DEP.write_text(json.dumps(doc, indent=1))
    print(json.dumps(doc, indent=1))


# ============================================================================ helpers
class PCEnv:
    def __init__(self):
        from chain_v3 import ChainV3, RegistryV3
        self.pin = json.loads(PIN.read_text())
        self.dep = json.loads(DEP.read_text())
        self.ch = ChainV3("purechain")
        self.R = RegistryV3(self.ch, self.dep["address"])
        self.A = self.ch.approvers
        self.hb = {}
        self.tx = []

    def now(self):
        return int(time.time())

    def rec(self, r, what):
        self.tx.append({"what": what, "ok": r["ok"], "gas": r["gas"], "block": r["block"],
                        "latency_s": round(r["latency_s"], 3), "revert": r.get("revert")})
        return r

    def register(self, gid_or_track, mh, ttl=7 * 86400, track=False, version=None):
        t = gid_or_track if track else gateway_key(gid_or_track)
        v = version or self.R.view("maxVersion", t) + 1
        b = self.R.bundle(self.A[:2], t, v, mh, self.now() + ttl, True, deadline=self.now() + 3600)
        r = self.rec(self.R.relay(self.ch.relayer, b), "registerSigned")
        assert r["ok"], r["revert"]
        return self.R.ev(r, "ReleaseCreated", "id"), r

    def revoke_raw(self, rid, reason=b"pc revoke"):
        """Sign off chain, submit, return (t_submit, pending) without waiting."""
        b = self.R.revoke_bundle(self.A[:2], rid, reason, deadline=self.now() + 3600)
        raw, tx = self.R.build_raw(self.ch.relayer, "revokeSigned",
                                   [b["rid"], b["reason"], b["deadline"], b["nonce"], b["sigs"]])
        t0 = time.perf_counter()
        p = self.ch.send_raw(raw, self.ch.relayer, "revokeSigned", tx)
        return t0, p

    def spec(self, c=2, url=None, weak=False):
        if weak:
            return {"kind": "evm", "address": self.R.address, "url": url or PURECHAIN_RPC, "poa": True}
        return {"kind": "proof", "address": self.R.address, "url": url or PURECHAIN_RPC, "chain_id": PURECHAIN_ID,
                "mode": "clique", "signers": self.pin["signers"], "confirmations": c, "timeout": 20.0}

    def start_hb(self, name, sender, interval=HB_INTERVAL, spam=False, rate=5.0, count=50):
        PC.mkdir(parents=True, exist_ok=True)
        log = PC / f"hb_{name}.jsonl"
        args = [sys.executable, str(HERE / "heartbeat_v3.py"), "--registry", self.R.address, "--sender", sender,
                "--log", str(log)]
        args += ["--spam", "--rate", str(rate), "--count", str(count)] if spam else ["--interval", str(interval)]
        p = subprocess.Popen(args, cwd=str(HERE), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.hb[name] = (p, log)
        return p

    def stop_hb(self, name):
        p, _ = self.hb.pop(name)
        p.terminate()
        p.wait(10)


def reader_events(G):
    try:
        st = G.status()
        return st["reader"]
    except Exception:  # noqa: BLE001
        return {}


# ============================================================================ run
def run(rows, trials, spam_trials):
    from netsim_v3 import LyingNodeV3
    env = PCEnv()
    d = DS("xiiotid")
    ref = reference("xiiotid")
    b2, mh2 = v3_bundle("xiiotid", "export", POL_PC, "pc")
    b0, mh0 = v3_bundle("xiiotid", "export", POL_PC0, "pc0")
    x = d.X[d.y == 1][:256].astype(np.float64)
    meta = {"pin": env.pin, "deployment": env.dep, "heartbeat_interval_s": HB_INTERVAL, "policy_c2": POL_PC,
            "policy_c0": POL_PC0}
    reads = {}
    env.start_hb("main", "outsider")
    time.sleep(8)
    try:
        # PC1 legitimate release, authenticated read with c = 2 and c = 0, decisions = reference
        env.register("pc/main", mh2)
        env.register("pc/main0", mh0)
        G2, ev2 = new_gateway("pc_main", "pc/main", env.spec(2), b2)
        G0, ev0 = new_gateway("pc_main0", "pc/main0", env.spec(0), b0)
        same = G2.infer(x).tolist() == ref.decide(x)[0].tolist()
        rows.add("PC_load_authenticated_c2", "run" if ev2["ok"] and same else "refuse", ev2["code"], ds="xiiotid",
                 load_ms=ev2.get("load_ms"), ready_s=round(G2.ready_s, 2))
        rows.add("PC_load_authenticated_c0", "run" if ev0["ok"] else "refuse", ev0["code"], ds="xiiotid",
                 load_ms=ev0.get("load_ms"))
        time.sleep(20)
        for tag, G in (("c2", G2), ("c0", G0)):
            reads[tag] = reader_events(G)
            G.close()
        # PC2 revocation latency (signed path), c = 0 and c = 2 gateways on the same release
        lat = []
        for i in range(trials + spam_trials):
            spam = i >= trials
            gid = f"pc/rev/{int(time.time())}/{i}"
            track = gateway_key(gid)
            rid, _ = env.register(gid, mh2)
            # both gateways read the SAME gateway id (track); one bundle per policy: register the c0 bundle too
            _, _ = env.register(gid + "/c0", mh0)
            Ga, _ = new_gateway(f"pc_rev{i}_c2", gid, env.spec(2), b2)
            Gb, _ = new_gateway(f"pc_rev{i}_c0", gid + "/c0", env.spec(0), b0)
            rid0 = env.R.view("activeRelease", gateway_key(gid + "/c0"))
            if spam:
                env.start_hb(f"spam{i}", "deployer", spam=True, rate=5.0, count=50)
                time.sleep(3)
            t0, p = env.revoke_raw(rid)
            t0b, pb = env.revoke_raw(rid0)
            ra, rb = env.ch.wait(p), env.ch.wait(pb)
            env.rec(ra, "revokeSigned")
            env.rec(rb, "revokeSigned")
            ea = wait_event(Ga, t0, {"REVOKED"}, 60)
            eb = wait_event(Gb, t0b, {"REVOKED"}, 60)
            lat.append({"trial": i, "spam": spam, "c2_ms": (ea["t_recv"] - t0) * 1e3 if ea else None,
                        "c0_ms": (eb["t_recv"] - t0b) * 1e3 if eb else None,
                        "receipt_ms": ra["latency_s"] * 1e3, "c2_after_receipt_ms":
                            (ea["t_recv"] - t0) * 1e3 - ra["latency_s"] * 1e3 if ea else None})
            for G in (Ga, Gb):
                G.close()
            if spam:
                env.hb[f"spam{i}"][0].wait(120)
                env.hb.pop(f"spam{i}")
            print("   revocation", lat[-1], flush=True)
        ok = [r for r in lat if not r["spam"]]
        rows.add("PC_revocation_latency_c2", "refuse_all" if all(r["c2_ms"] for r in ok) else "missed", "REVOKED",
                 float(np.median([r["c2_ms"] for r in ok if r["c2_ms"]])) if ok else None, ds="xiiotid",
                 trials=lat)
        rows.add("PC_revocation_latency_c0", "refuse_all" if all(r["c0_ms"] for r in ok) else "missed", "REVOKED",
                 float(np.median([r["c0_ms"] for r in ok if r["c0_ms"]])) if ok else None, ds="xiiotid")
        sp = [r for r in lat if r["spam"]]
        if sp:
            rows.add("PC_revocation_under_spam", "refuse_all" if all(r["c2_ms"] for r in sp) else "missed",
                     "REVOKED", float(np.median([r["c2_ms"] for r in sp if r["c2_ms"]])), ds="xiiotid",
                     spam_tx_per_trial=50, spam_rate_tx_s=5.0)
        # PC3 read path: a node that hides a revocation from a FRESH gateway (B10 / B11 on PureChain)
        gid = f"pc/rp/{int(time.time())}"
        rid, _ = env.register(gid, mh2)
        _, _ = env.register(gid + "/w", mh2)
        rid_w = env.R.view("activeRelease", gateway_key(gid + "/w"))
        Grun, _ = new_gateway("pc_rp_running", gid, env.spec(2), b2)
        t0, p = env.revoke_raw(rid)
        r = env.rec(env.ch.wait(p), "revokeSigned")
        t0w, pw = env.revoke_raw(rid_w)
        rw = env.rec(env.ch.wait(pw), "revokeSigned")
        pin = min(r["block"], rw["block"]) - 1
        wait_event(Grun, t0, {"REVOKED"}, 60)
        modes = [("liar_call", True, "PC_lying_node_weak_reader"), ("pass", False, "PC_honest_node_fresh_c2"),
                 ("old_proof", False, "PC_lying_node_old_proof_c2"),
                 ("forge_root", False, "PC_lying_node_forged_header_c2"),
                 ("forge_keep_hash", False, "PC_lying_node_forged_header_keep_hash_c2"),
                 ("block", False, "PC_node_unreachable_fresh_c2"), ("freeze", False, "PC_frozen_node_fresh_c2")]
        for mode, weak, cell in modes:
            px = LyingNodeV3(PURECHAIN_RPC)
            px.pin, px.mode = pin, mode
            g = gid + "/w" if weak else gid
            G, ev = new_gateway(f"pc_{mode}", g, env.spec(2, url=px.url, weak=weak), None)
            t1 = time.perf_counter()
            ev = G.load(b2)
            extra = {"proxy": dict(px.n), "pin_block": pin}
            if mode == "freeze":
                # a real, correctly sealed but OLD chain: only the block-age bound catches it; the fresh gateway may
                # accept the revoked release for at most max_block_age_s (+ one registry interval) after the block
                e = None
                if ev["ok"]:
                    G.start()
                    e = wait_event(G, t1, {"STALE"}, 60)
                    extra["accepted_for_s"] = round(e["t_recv"] - t1, 1) if e else ">60"
                extra["load_code"] = ev["code"]
                bounded = (not ev["ok"] and ev["code"] == "STALE") or (e is not None and
                                                                       e["t_recv"] - t1 <= POL_PC["max_block_age_s"] + 5)
                rows.add(cell, "bounded_by_max_age" if bounded else "accepted", ev["code"] if not ev["ok"] else
                         (e and e["code"]), ds="xiiotid", **extra)
            else:
                rows.add(cell, "accepted" if ev["ok"] else "refuse", ev["code"], ds="xiiotid", **extra)
            G.close()
            px.close()
        # the gateway that saw the revocation is then served by a frozen node: stays refused
        st = Grun.status()
        rows.add("PC_running_saw_revocation", "refuse" if st["state"] == "REFUSED" else "run", st["reason"],
                 ds="xiiotid")
        Grun.close()
        # PC4 expiry (degraded keep + alert)
        gid = f"pc/exp/{int(time.time())}"
        env.register(gid, mh2, ttl=45)
        G, ev = new_gateway("pc_exp", gid, env.spec(2), b2)
        t0 = time.perf_counter()
        e = wait_event(G, t0, {"EXPIRED"}, 90)
        rows.add("PC_expiry_degraded", "keep+alert" if e and try_infer(G, x) is not None else "other", e and e["code"],
                 (e["t_recv"] - t0) * 1e3 if e else None, ds="xiiotid")
        G.close()
        # PC5 SUSPECT by one key
        gid = f"pc/susp/{int(time.time())}"
        rid, _ = env.register(gid, mh2)
        G, ev = new_gateway("pc_susp", gid, env.spec(2), b2)
        t0 = time.perf_counter()
        env.rec(env.R.flag_suspect(env.A[2], rid), "flagSuspect")
        e = wait_event(G, t0, {"SUSPECT"}, 60)
        rows.add("PC_suspect_one_key", "keep+alert" if e and try_infer(G, x) is not None else "other", e and e["code"],
                 (e["t_recv"] - t0) * 1e3 if e else None, ds="xiiotid")
        G.close()
        # PC6 group release: 3 gateways on one track, one release, one revocation
        track = gateway_key(f"pc/track/{int(time.time())}")
        gids = [f"pc/grp/{int(time.time())}/{i}" for i in range(3)]
        _, recs = env.R.assign_track_k(track, [gateway_key(g) for g in gids], env.A[:2])
        for r in recs:
            env.rec(r, "assignTrack")
        rid, _ = env.register(track, mh2, track=True)
        Gs = [new_gateway(f"pc_grp{i}", g, env.spec(2), b2)[0] for i, g in enumerate(gids)]
        ok_all = all(G.status()["state"] == "RUNNING" for G in Gs)
        t0, p = env.revoke_raw(rid)
        env.rec(env.ch.wait(p), "revokeSigned")
        es = [wait_event(G, t0, {"REVOKED"}, 60) for G in Gs]
        rows.add("PC_group_release_revoke", "refuse_all" if ok_all and all(es) else "partial",
                 "REVOKED" if all(es) else None, max((e["t_recv"] - t0) * 1e3 for e in es) if all(es) else None,
                 ds="xiiotid", gateways=3, ran_before=ok_all, events=[[q.get("code") for q in G.events][-6:]
                                                                      for G in Gs])
        for G in Gs:
            G.close()
        # PC7 heartbeat service as a single point of failure; two senders
        gid = f"pc/hb/{int(time.time())}"
        env.register(gid, mh2)
        G, ev = new_gateway("pc_hb", gid, env.spec(2), b2)
        time.sleep(5)
        t0 = time.perf_counter()
        env.stop_hb("main")
        e = wait_event(G, t0, {"STALE"}, 90)
        rows.add("PC_heartbeat_stopped", "stale_alert" if e else "no_alert", e and e["code"],
                 (e["t_recv"] - t0) * 1e3 if e else None, ds="xiiotid",
                 note="no alert means other parties kept producing blocks on PureChain")
        t1 = time.perf_counter()
        env.start_hb("main", "outsider")
        e2 = wait_event(G, t1, {"CONFIRMED"}, 60)
        rows.add("PC_heartbeat_restarted", "resume" if e2 else "stuck", e2 and e2["code"],
                 (e2["t_recv"] - t1) * 1e3 if e2 else None, ds="xiiotid")
        env.start_hb("second", "deployer", interval=HB_INTERVAL)
        time.sleep(6)
        t2 = time.perf_counter()
        env.stop_hb("main")
        e3 = wait_event(G, t2, {"STALE"}, 60)
        rows.add("PC_two_senders_one_stopped", "stale_alert" if e3 else "no_alert", e3 and e3["code"], ds="xiiotid")
        reads["hb_gateway"] = reader_events(G)
        G.close()
        env.stop_hb("second")
    finally:
        for k in list(env.hb):
            try:
                env.stop_hb(k)
            except Exception:  # noqa: BLE001
                pass
    meta["reads"] = reads
    meta["transactions"] = env.tx
    meta["hb_logs"] = sorted(str(p.name) for p in PC.glob("hb_*.jsonl"))
    return meta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["pin", "deploy", "run"])
    ap.add_argument("--trials", type=int, default=10)
    ap.add_argument("--spam-trials", type=int, default=3)
    a = ap.parse_args()
    if a.cmd == "pin":
        return cmd_pin()
    if a.cmd == "deploy":
        return cmd_deploy()
    import torch
    torch.set_num_threads(2)
    t0 = time.time()
    rows = Rows()
    h = host_info()
    meta = {}
    try:
        meta = run(rows, a.trials, a.spam_trials)
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        rows.append({"error": traceback.format_exc()[-2500:]})
    meta["host_before"] = h
    write("harness_PC", rows, meta, t0)


if __name__ == "__main__":
    main()
