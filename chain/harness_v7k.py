"""v7 harness, desktop (registered cells of the round-6 targeted fix round; oracles in runs/v7/EXPECTED_V7.json).
  ANVIL=<anvil> python harness_v7k.py --part K|T|GW|F|LN|MUT|V
Parts:
  K   ledger reader (anvil = colluding sealers rewrite storage; synthetic clique chains): A3 A->B->A rollback of a
      running gateway (same process / restarted, v7 vs v6 contrast), A4 re-anchor replay, A9 push-channel rule,
      A10 anchor age bound, A11 truncated header batch.
  T   TUF reader (in-process repository): A2 planted root, A9 cold-gateway / k-1 / outsider / old-set revocations, A10.
  GW  launched desktop gateway (anvil dev reader): A4 replay of an older genuine re-anchor THROUGH THE PLANT CHANNEL,
      A8 plant load without inbox.
  F   strict-oracle reader fuzzing (fuzz_reader_v7.py; histories x seeds below).
  LN  lying-RPC-node fuzzing (fuzz_lyingnode_v7.py; seeds below).
  MUT reader mutation study (mutate_reader_v7.py; parsing + layout + v7 rules).
  V   contract side on the FROZEN ModelRegistryV6.sol (verif_v7.py): Foundry invariants with a NEW seed, negative
      controls, Slither.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from eth_account import Account  # noqa: E402
from eth_utils import keccak  # noqa: E402

import harness_v7_common as H  # noqa: E402
import lightclient_v6 as L6  # noqa: E402
import lightclient_v7 as L7  # noqa: E402

TTL = 7 * 86400
REPS = [1, 2, 3, 4, 5]
FUZZ = [(11, 21), (11, 22), (12, 21), (12, 22), (13, 21), (13, 22)]      # (history, seed) - not the dev 98 / 99
LN_SEEDS = [31, 32, 33, 34, 35]                                       # not the dev 1 / 3 / 90 / 91
FOUNDRY_SEED = "0x7a11c3"                                             # NEW seed (v6 used the dev seed 0x7636)
PY = sys.executable
SMOKE = bool(os.environ.get("P4_SMOKE"))         # blinded pre-freeze smoke only: tiny settings, dev seeds
if SMOKE:
    FUZZ, LN_SEEDS = [(97, 97)], [97]
OUTD = Path(os.environ["P4_BLIND"]) if H.BLIND else H.RUNS     # blinded smoke: tool outputs outside runs/v7


class MemState:
    def __init__(self, data):
        self.status, self.data, self.writes = ("ok" if data else "missing"), json.loads(json.dumps(data)), 0

    def save(self, data, important=True):
        self.data = json.loads(json.dumps(data))
        self.status = "ok"
        self.writes += 1


class Env:
    def __init__(self):
        from attacks_v6 import ForgerV6
        from chain_v6 import AnvilNode, ChainV6, RegistryV6
        self.node = AnvilNode()
        self.ch = ChainV6("anvil", n_approvers=4, url=self.node.url)
        self.R = RegistryV6(self.ch)
        self.R.deploy(self.ch.approvers[:3], 2)
        self.A = sorted(self.ch.approvers[:3], key=lambda a: int(a.address, 16))
        self.F = ForgerV6(self.ch.w3, self.R.address)
        self.anchor = H.anchor_for_anvil(self.ch, self.R, self.ch.approvers[:3])

    def reader(self, impl="v7", **kw):
        kw.setdefault("future_tolerance_s", 7 * 86400)
        cls = L7.ProofReaderV7 if impl == "v7" else L6.ProofReaderV6
        return cls(self.anchor, self.node.url, mode="dev", confirmations=0, **kw)

    def now(self):
        return max(int(time.time()), self.ch.now())

    def close(self):
        self.node.stop()


def outcome(rd, gw, m):
    try:
        r = rd.verify(gw, m)
        return {0: "accepted", 3: "accepted_expired", 4: "revoked", 1: "no_active", 2: "mismatch",
                5: "not_active"}.get(r["code"], f"code{r['code']}"), None
    except L6.ReadError as ex:
        return "refused", ex.code


def agg(rows, cell, want, outs, code=None):
    k = sum(1 for o, c in outs if o == want and (code is None or c == code))
    rows.add(cell, want if k == len(outs) else f"mixed:{sorted(set(o for o, _ in outs))}", code, k_of_n=[k, len(outs)],
             outcomes=outs)


# ============================================================================ Part K (ledger reader)
def part_k(rows):
    from chain_v6 import K, own_track, payload_revoke
    from manifest import gateway_key, manifest_hash
    E = Env()
    try:
        ch, R, A, F = E.ch, E.R, E.A, E.F
        res = {k: [] for k in ("same7", "restart7", "same6", "restart6", "honest7")}
        for rep in REPS:
            for impl in ("v7", "v6"):
                gw = gateway_key(f"k7-a3-{impl}-{rep}")
                t = own_track(gw)
                H1, H2 = manifest_hash({"k7a3": rep, "i": impl, "v": 1}), manifest_hash({"k7a3": rep, "i": impl, "v": 2})
                assert R.register_own(ch.relayer, A[:2], gw, 1, H1, E.now() + TTL)["ok"]
                st = MemState({})
                rd = E.reader(impl, state=st)
                assert rd.verify(gw, H1)["code"] == 0
                assert R.register_own(ch.relayer, A[:2], gw, 2, H2, E.now() + TTL)["ok"]
                o_nf = outcome(rd, gw, H1)
                if impl == "v7":
                    res["honest7"].append(outcome(E.reader(impl, state=MemState(st.data)), gw, H2))
                id1 = int(R.view("releaseOf", t, H1))
                L = F.L
                slot = L.mslot("releases", id1) + L.rel["status"][0]
                w = F.get(slot)
                off = L.rel["status"][1]
                F.put(slot, (w & ~(0xFF << (8 * off))) | (1 << (8 * off)))
                F.activate(t, id1)
                F.mine()
                res["same" + impl[1]].append(outcome(rd, gw, H1))
                res["restart" + impl[1]].append(outcome(E.reader(impl, state=MemState(st.data)), gw, H1))
                rows.rep("K7_A3", rep, impl, None, not_active_before=o_nf, same=res["same" + impl[1]][-1],
                         restarted=res["restart" + impl[1]][-1])
        agg(rows, "K7_A3_aba_rollback_same_process", "refused", res["same7"], "ROLLBACK")
        agg(rows, "K7_A3_aba_rollback_restarted", "refused", res["restart7"], "ROLLBACK")
        agg(rows, "K7_A3_v6_contrast_same_process", "accepted", res["same6"])
        agg(rows, "K7_A3_v6_contrast_restarted", "accepted", res["restart6"])
        agg(rows, "K7_A3_control_honest_newer_release", "accepted", res["honest7"])

        # A9 ledger: old-epoch revocation over the push channel after a rotation (rule shared with TUF)
        E2 = Env()
        try:
            ch2, R2, A2 = E2.ch, E2.R, E2.A
            gw = gateway_key("k7-a9")
            gx = gateway_key("k7-a9x")
            m1, m2 = manifest_hash({"k7a9": 1}), manifest_hash({"k7a9": 2})
            assert R2.register_own(ch2.relayer, A2[:2], gw, 1, m1, E2.now() + TTL)["ok"]
            assert R2.register_own(ch2.relayer, A2[:2], gx, 1, m2, E2.now() + TTL)["ok"]
            rb = R2.revoke_bundle(A2[:2], m2)
            assert R2.relay_revoke(ch2.relayer, rb)["ok"]
            new = sorted([a.address for a in ch2.approvers[1:4]], key=lambda x: int(x, 16))
            assert R2.rotate(ch2.relayer, A2[:2], new, 2)["ok"]
            B = sorted(ch2.approvers[1:4], key=lambda a: int(a.address, 16))[:2]
            old_msg, cur_out = [], []

            def ext(signers, mh_, epoch, nonce, deadline, reason):
                d = R2.digest(K["Revoke"], payload_revoke(mh_, reason), epoch, deadline, nonce)
                sigs = [bytes(a.unsafe_sign_hash(d).signature).hex()
                        for a in sorted(signers, key=lambda a: int(a.address, 16))]
                return {"type": "revocation", "mh": mh_.hex(), "reason": reason.hex(), "epoch": epoch,
                        "deadline": deadline, "nonce": nonce, "sigs": sigs, "via": "push"}
            for rep in REPS:
                rd = E2.reader("v7")
                rd.verify(gw, m1)
                try:
                    rd.accept_external(ext(A2[:2], m2, 0, rb["nonce"], rb["deadline"], rb["reason"]))
                    old_msg.append(("accepted", None))
                except L6.ReadError as ex:
                    old_msg.append(("refused", ex.code))
                b2 = R2.revoke_bundle(B, m1)
                try:
                    rd.accept_external(ext(B, m1, 1, b2["nonce"], b2["deadline"], b2["reason"]))
                    cur_out.append(("accepted", None))
                except L6.ReadError as ex:
                    cur_out.append(("refused", ex.code))
            agg(rows, "K7_A9_ledger_old_epoch_revocation_push_after_rotation", "refused", old_msg, "SIGNATURE_INVALID")
            agg(rows, "K7_A9_ledger_current_epoch_revocation_push", "accepted", cur_out)
            agg(rows, "K7_A9_ledger_old_revocation_acts_via_registry", "revoked",
                [outcome(E2.reader("v7"), gx, m2) for _ in REPS])
        finally:
            E2.close()
    finally:
        E.close()
    part_k_synth(rows)


def _synth(seed):
    S = sorted([Account.from_key(keccak(f"p4v7k-sealer-{seed}-{i}".encode())) for i in range(4)],
               key=lambda a: int(a.address, 16))
    appr = [Account.from_key(keccak(f"p4v7k-appr-{seed}-{i}".encode())) for i in range(3)]
    return S, appr


def _anchor_synth(S, appr, ck, issued_at=0):
    art = json.loads((HERE / "ModelRegistryV6.json").read_text())
    body = {"schema": "p4-trust-anchor/6", "backend": "ledger", "chain_id": 77, "registry": "0x" + "11" * 20,
            "code_keccak": art["runtime_code_keccak"], "sealers": [a.address for a in S],
            "approvers": [a.address for a in appr], "k": 2,
            "checkpoint": {"number": int(ck["number"], 16), "hash": ck["hash"], "timestamp": int(ck["timestamp"], 16)},
            "issued_at": issued_at}
    return L6.make_anchor(body, appr[:2])


def _rd_synth(anchor, chain, impl="v7", **kw):
    from attacks_v4 import FakeRpc
    cls = L7.ProofReaderV7 if impl == "v7" else L6.ProofReaderV6
    rd = cls(anchor, "http://127.0.0.1:1", mode="clique", confirmations=2, **kw)
    rd.rpc = FakeRpc(chain)
    return rd


def _reanchor(S, appr, chain, n, seq, issued, impl="v7"):
    body = {"schema": "p4-re-anchor/7" if impl == "v7" else "p4-reanchor/6", "registry": "0x" + "11" * 20,
            "chain_id": 77, "epoch": 0, "seq": seq, "sealers": [a.address for a in S],
            "checkpoint": {"number": n, "hash": chain[n]["hash"], "timestamp": int(chain[n]["timestamp"], 16)},
            "issued_at": issued}
    return L6.make_anchor(body, appr[:2], L6.REANCHOR_TAG)


def part_k_synth(rows):
    from attacks_v4 import FakeRpc, clique_chain
    import fuzz_lyingnode_v7 as FL
    old = L6._L4.EPOCH_LEN
    L6._L4.EPOCH_LEN = 100
    try:
        r = {k: [] for k in ("replay", "newer", "replay6", "stale", "fresh_ok", "within", "trunc_tip", "trunc_full")}
        for seed in REPS:
            S, appr = _synth(seed)
            t0 = int(time.time()) - 2000
            chain = clique_chain(S, 120, t0, epoch_len=100)
            for impl in ("v7", "v6"):
                rd = _rd_synth(_anchor_synth(S, appr, chain[10]), chain, impl)
                rd.sync()
                d1 = _reanchor(S, appr, chain, 50, 1, t0 + 50, impl)
                d2 = _reanchor(S, appr, chain, 80, 2, t0 + 80, impl)
                rd.accept_external({"type": "reanchor", "doc": d1, "via": "push"})
                rd.accept_external({"type": "reanchor", "doc": d2, "via": "push"})
                if impl == "v7":
                    r["newer"].append(("accepted", None) if rd.ckpt[0] == 80 else ("other", None))
                try:
                    rd.accept_external({"type": "reanchor", "doc": d1, "via": "push"})
                    o = ("accepted", f"checkpoint {rd.ckpt[0]}")
                except L6.ReadError as ex:
                    o = ("refused", ex.code)
                r["replay" if impl == "v7" else "replay6"].append(o)
            # A10
            t1 = int(time.time()) - 40 * 86400
            old_chain = clique_chain(S, 120, t1, epoch_len=100)
            rd = _rd_synth(_anchor_synth(S, appr, old_chain[10], issued_at=t1 + 10), old_chain,
                           future_tolerance_s=60 * 86400, max_anchor_age_s=30 * 86400)
            try:
                rd.sync()
                r["stale"].append(("accepted", None))
            except L6.ReadError as ex:
                r["stale"].append(("refused", ex.code))
            rd.accept_external({"type": "reanchor", "doc": _reanchor(S, appr, old_chain, 100, 1, int(time.time())),
                                "via": "provisioning"})
            try:
                r["fresh_ok"].append(("accepted", None) if rd.sync().number == 117 else ("other", None))
            except L6.ReadError as ex:
                r["fresh_ok"].append(("refused", ex.code))
            rd2 = _rd_synth(_anchor_synth(S, appr, chain[10], issued_at=t0 + 10), chain, max_anchor_age_s=30 * 86400)
            try:
                rd2.sync()
                r["within"].append(("accepted", None))
            except L6.ReadError as ex:
                r["within"].append(("refused", ex.code))
            # A11 truncated header batch (one sealer + lying node), tip and full
            env = FL.HeaderEnv(seed=100 + seed)
            for sc in ("tip", "full"):
                ch_ = env.chains[sc]
                fn = len(ch_) - 3

                class TruncRpc(FakeRpc):
                    def batch(self, calls, _f=None):
                        out = FakeRpc.batch(self, calls)
                        ns = [int(p[0], 16) for _, p in calls]
                        return out[:ns.index(fn)] + [fork] if fn in ns else out
                SS = env.S
                recent = {SS[(fn - 1) % 4].address, SS[(fn - 2) % 4].address}
                rogue = next(a for a in SS if a.address not in recent and a.address != SS[fn % 4].address)
                fork = FL.seal_header(SS, bytes.fromhex(ch_[fn - 1]["hash"][2:]), fn, rogue, keccak(b"forged"),
                                      int(time.time()))
                rd3 = env.reader("v7", sc)
                rd3.rpc = TruncRpc(ch_)
                with FL.epoch_len(100):
                    try:
                        T = rd3.sync()
                        r["trunc_" + sc].append(("accepted", f"{T.number}"))
                    except L6.ReadError as ex:
                        r["trunc_" + sc].append(("refused", ex.code))
            rows.rep("K7_synth", seed, "done", None, **{k: v[-1] for k, v in r.items() if v})
        agg(rows, "K7_A4_older_genuine_reanchor_replay", "refused", r["replay"], "REANCHOR_REPLAY")
        agg(rows, "K7_A4_newer_reanchor_accepted", "accepted", r["newer"])
        agg(rows, "K7_A4_v6_contrast_replay", "accepted", r["replay6"])
        agg(rows, "K7_A10_anchor_older_than_bound", "refused", r["stale"], "ANCHOR_STALE")
        agg(rows, "K7_A10_after_fresh_reanchor", "accepted", r["fresh_ok"])
        agg(rows, "K7_A10_control_anchor_within_bound", "accepted", r["within"])
        agg(rows, "K7_A11_truncated_header_batch_tip", "refused", r["trunc_tip"], "HEADER_BATCH_INCOMPLETE")
        agg(rows, "K7_A11_truncated_header_batch_full", "refused", r["trunc_full"], "HEADER_BATCH_INCOMPLETE")
    finally:
        L6._L4.EPOCH_LEN = old


# ============================================================================ Part T (TUF reader)
def part_t(rows):
    import base64
    import tempfile

    import tuf_v6 as T6
    import tuf_v7 as T7
    r = {k: [] for k in ("planted7", "planted6", "rotation", "cold7", "cold6", "k1", "outsider", "oldset", "curset",
                         "stale", "within")}
    for rep in REPS:
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            adm = T6.AdminV6(td / "repo", mode="inproc").setup()
            gw = keccak(f"t7-{rep}".encode())
            track = T6.own_track_id(gw)
            adm.release(track, 1, "aa" * 32, int(time.time()) + 86400)
            anchor = adm.anchor("http://x/metadata/")
            att = T6.AdminV6(td / "att", mode="inproc").setup()
            att.release(track, 5, "ee" * 32, int(time.time()) + 86400)
            for impl, R in (("7", T7.TufReaderV7), ("6", T6.TufReaderV6)):
                md = td / f"md{impl}"
                rd = R(anchor, "http://x/metadata/", md, fetcher=T6.MemFetcher(adm.server.get))
                rd.verify(gw, bytes.fromhex("aa" * 32))
                for f in list(md.glob("*.json")) + list((md / "root_history").glob("*.json")):
                    f.unlink()
                (md / "root.json").write_bytes(att.root_bytes())
                try:
                    c = R(anchor, "http://x/metadata/", md, fetcher=T6.MemFetcher(att.server.get)).verify(
                        gw, bytes.fromhex("ee" * 32))["code"]
                    r["planted" + impl].append(("accepted" if c == 0 else f"code{c}", None))
                except T6.ReadErrorT as ex:
                    r["planted" + impl].append(("refused", ex.code))
            # honest rotation after the planting attempt (v7 bootstraps from the anchor and follows root v2)
            rot_msg_old = adm.revocation_message("cc" * 32)
            adm.rotate_approvers()
            adm.release(track, 2, "bb" * 32, int(time.time()) + 86400)
            rd = T7.TufReaderV7(anchor, "http://x/metadata/", td / "md_rot", fetcher=T6.MemFetcher(adm.server.get))
            try:
                rr = rd.verify(gw, bytes.fromhex("bb" * 32))
                r["rotation"].append(("accepted" if rr["code"] == 0 and rr["epoch"] == 2 else f"code{rr['code']}", None))
            except T6.ReadErrorT as ex:
                r["rotation"].append(("refused", ex.code))

            def push(rd_, raw):
                try:
                    k, a = rd_.accept_external({"type": "tuf-revocations",
                                                "metadata_b64": base64.b64encode(raw).decode()})
                    return ("accepted", None)
                except T6.ReadErrorT as ex:
                    return ("refused", ex.code)
            r["oldset"].append(push(rd, rot_msg_old))
            r["curset"].append(push(rd, adm.revocation_message("cc" * 32)))
            adm2 = T6.AdminV6(td / "repo2", mode="inproc").setup()
            anchor2 = adm2.anchor("http://x/metadata/")
            msg = adm2.revocation_message("dd" * 32)
            r["cold7"].append(push(T7.TufReaderV7(anchor2, "http://x/metadata/", td / "c7",
                                                  fetcher=T6.MemFetcher(lambda n: None)), msg))
            r["cold6"].append(push(T6.TufReaderV6(anchor2, "http://x/metadata/", td / "c6",
                                                  fetcher=T6.MemFetcher(lambda n: None)), msg))
            cold = T7.TufReaderV7(anchor2, "http://x/metadata/", td / "c7b", fetcher=T6.MemFetcher(lambda n: None))
            r["k1"].append(push(cold, adm2.revocation_message("dd" * 32, key_paths=adm2.approver_paths[:1])))
            r["outsider"].append(push(cold, T6.AdminV6(td / "o", mode="inproc").setup().revocation_message("dd" * 32)))
            # A10 on TUF: anchor issued 40 days ago, bound 30 days
            gw3 = keccak(f"t7a10-{rep}".encode())
            adm2.release(T6.own_track_id(gw3), 1, "aa" * 32, int(time.time()) + 86400)
            old_anchor = T7.make_anchor_v7(adm2.root_bytes(), "http://x/metadata/", issued_at=time.time() - 40 * 86400)
            try:
                T7.TufReaderV7(old_anchor, "http://x/metadata/", td / "s", fetcher=T6.MemFetcher(adm2.server.get),
                               max_anchor_age_s=30 * 86400).verify(gw3, bytes.fromhex("aa" * 32))
                r["stale"].append(("accepted", None))
            except T6.ReadErrorT as ex:
                r["stale"].append(("refused", ex.code))
            new_anchor = T7.make_anchor_v7(adm2.root_bytes(), "http://x/metadata/")
            try:
                c = T7.TufReaderV7(new_anchor, "http://x/metadata/", td / "w", fetcher=T6.MemFetcher(adm2.server.get),
                                   max_anchor_age_s=30 * 86400).verify(gw3, bytes.fromhex("aa" * 32))["code"]
                r["within"].append(("accepted" if c == 0 else f"code{c}", None))
            except T6.ReadErrorT as ex:
                r["within"].append(("refused", ex.code))
        rows.rep("T7", rep, "done", None, **{k: v[-1] for k, v in r.items()})
    agg(rows, "T7_A2_planted_root_in_state_dir", "refused", r["planted7"])
    agg(rows, "T7_A2_v6_contrast_planted_root", "accepted", r["planted6"])
    agg(rows, "T7_A2_control_honest_root_rotation_followed", "accepted", r["rotation"])
    agg(rows, "T7_A9_cold_gateway_k_signed_revocation", "accepted", r["cold7"])
    agg(rows, "T7_A9_v6_contrast_cold_gateway", "refused", r["cold6"])
    agg(rows, "T7_A9_cold_gateway_k_minus_1", "refused", r["k1"])
    agg(rows, "T7_A9_cold_gateway_outsider_keys", "refused", r["outsider"])
    agg(rows, "T7_A9_old_set_revocation_after_rotation", "refused", r["oldset"])
    agg(rows, "T7_A9_current_set_revocation_after_rotation", "accepted", r["curset"])
    agg(rows, "T7_A10_anchor_older_than_bound", "refused", r["stale"], "ANCHOR_STALE")
    agg(rows, "T7_A10_control_fresh_anchor", "accepted", r["within"])


# ============================================================================ Part GW (launched desktop gateway)
def part_gw(rows, tmp):
    import channel_v6 as C
    import formats_v6 as F
    from chain_v6 import AnvilNode, ChainV6, RegistryV6
    from manifest import gateway_key
    import numpy as np
    node = AnvilNode()
    kit = None
    try:
        ch = ChainV6("anvil", url=node.url)
        R = RegistryV6(ch)
        R.deploy(ch.approvers, 2)
        kit = H.GatewayKit(tmp / "g", "gw7-desk")
        b, mh = kit.bundle(tmp / "g" / "bundle", policy={"on_failure": "bounded", "registry_interval_s": 1.0,
                                                         "local_interval_s": 0.5})
        assert R.register_own(ch.relayer, ch.approvers[:2], gateway_key(kit.gw), 1, mh, int(time.time()) + 86400)["ok"]
        (tmp / "anchor.json").write_text(json.dumps(H.anchor_for_anvil(ch, R, ch.approvers)))
        sink = C.SinkReceiver(0, {kit.gw: kit.pub}, host="127.0.0.1")
        names = [r_["name"] for r_ in json.loads((b / "feature_schema.json").read_text())["raw_features"]]
        ex = kit.PV.extractor_xiiotid(names)
        port = 47981
        kit.configure({"bundle": str(b), "extractor": ex, "sinks": [["127.0.0.1", sink.port]],
                       "plant_address": ["127.0.0.1", port], "persist_min_s": 2.0,
                       "reader": {"kind": "proof", "anchor": str(tmp / "anchor.json"), "url": node.url,
                                  "mode": "dev", "confirmations": 0, "future_tolerance_s": 3600}})
        kit.launch()
        assert H.wait_for(lambda: sink.since(0, kit.gw, "load"), 180), kit.stderr_tail()
        pc = C.PlantClient(("127.0.0.1", port), kit.plant_key)
        es = F.extractor_sha256(ex)
        X = np.zeros((4, len(names)))
        ch.plain_tx(ch.relayer)
        time.sleep(3)
        A = sorted(ch.approvers[:2], key=lambda a: int(a.address, 16))
        outs = []
        for rep in REPS:
            for _ in range(3):
                ch.plain_tx(ch.relayer)
            head = ch.w3.eth.block_number
            ns = [head - 2, head]

            def doc(n, seq):
                blk = ch.w3.eth.get_block(n)
                body = {"schema": "p4-re-anchor/7", "registry": R.address, "chain_id": ch.chain_id, "epoch": 0,
                        "seq": seq, "sealers": [ch.relayer.address],
                        "checkpoint": {"number": n, "hash": "0x" + bytes(blk["hash"]).hex(),
                                       "timestamp": int(blk["timestamp"])}, "issued_at": int(time.time())}
                return L7.make_reanchor_v7(body, A)
            d_old, d_new = doc(ns[0], 2 * rep - 1), doc(ns[1], 2 * rep)
            r1 = pc.call("push", msg={"type": "reanchor", "doc": d_old})[0]
            r2 = pc.call("push", msg={"type": "reanchor", "doc": d_new})[0]
            r3 = pc.call("push", msg={"type": "reanchor", "doc": d_old})[0]
            time.sleep(1.5)
            h, _ = pc.infer(X, es)
            ok = r1.get("accepted") and r2.get("accepted") and not r3.get("accepted") and h["st"] == "ok"
            outs.append(("refused_still_serving" if ok else f"other:{r1.get('accepted')}/{r2.get('accepted')}/"
                         f"{r3.get('accepted')}/{h['st']}", (r3.get("detail") or "")[:20]))
            rows.rep("GW7_A4_replay_via_plant", rep, outs[-1][0], None, replay=r3, infer=h["st"])
        agg(rows, "GW7_A4_older_reanchor_replay_via_plant_channel", "refused_still_serving", outs)
        lo = []
        for rep in REPS:
            r = pc.call("load", bundle=str(b))[0]
            lo.append(("refused" if r.get("st") == "error" and "no inbox" in r.get("detail", "") else "accepted", None))
        agg(rows, "GW7_A8_plant_load_without_inbox", "refused", lo)
        pc.close()
    finally:
        if kit:
            kit.stop()
        node.stop()


# ============================================================================ drivers of separate tools
def run_tool(argv, log, timeout=7200):
    t0 = time.time()
    with open(log, "w", encoding="utf-8") as f:
        p = subprocess.run(argv, cwd=HERE, stdout=f, stderr=subprocess.STDOUT, timeout=timeout,
                           env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    return p.returncode, round(time.time() - t0, 1)


def part_f(rows):
    logs = OUTD / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    viol, l1, follow, outs = 0, 0, 0, []
    for hist, sd in FUZZ:
        out = OUTD / f"fuzz_reader_v7_h{hist}_s{sd}.json"
        rc, secs = run_tool([PY, "fuzz_reader_v7.py", "--history", str(hist), "--seed", str(sd), "--cases",
                             "8" if SMOKE else "150",
                             "--impl", "v7", "--out", str(out)], logs / f"F7_h{hist}_s{sd}.log")
        d = json.loads(out.read_text()) if out.exists() else {}
        nv = d.get("n_violations")
        viol += nv or 0
        l1 += d.get("limit_L1_count") or 0
        follow += len(d.get("follow_errors") or [])
        outs.append(("no_violation" if nv == 0 else f"violations:{nv}", None))
        rows.rep("F7", f"h{hist}_s{sd}", outs[-1][0], None, value=nv, rc=rc, seconds=secs,
                 strict_checked=d.get("strict_checked"), ok_answers=d.get("ok_answers"),
                 limit_L2=d.get("limit_L2_fresh_rollback"), follow_errors=len(d.get("follow_errors") or []))
    agg(rows, "F7_strict_oracle_no_violation", "no_violation", outs)
    rows.add("F7_history_readers_follow_without_error", "none" if follow == 0 else "some", value=follow)


def part_ln(rows):
    logs = OUTD / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    pv, hv, unt = [], [], []
    for sd in LN_SEEDS:
        out = OUTD / f"lyingnode_s{sd}_v7.json"
        rc, secs = run_tool([PY, "fuzz_lyingnode_v7.py", "--impl", "v7", "--seed", str(sd), "--cases",
                             "10" if SMOKE else "300",
                             "--out", str(out)], logs / f"LN7_s{sd}.log")
        d = json.loads(out.read_text()) if out.exists() else {}
        rows.rep("LN7", sd, "done" if rc == 0 else "error", None, rc=rc, seconds=secs,
                 proof_totals=(d.get("proof") or {}).get("totals"), header_totals=(d.get("header") or {}).get("totals"),
                 header_untyped=len((d.get("header") or {}).get("untyped") or []))
        pv.append(len(d["proof"]["violations"]) if d.get("proof") else None)
        hv.append(len(d["header"]["violations"]) if d.get("header") else None)
        unt.append(len(d["proof"]["untyped"]) if d.get("proof") else None)
        run_tool([PY, "fuzz_lyingnode_v7.py", "--impl", "v6", "--seed", str(sd), "--cases", "10" if SMOKE else "300",
                  "--out", str(OUTD / f"lyingnode_s{sd}_v6.json")], logs / f"LN7_s{sd}_v6.log")
    rows.add("LN7_proof_part_no_violation", "none" if all(x == 0 for x in pv) else f"some:{pv}", value=sum(
        x or 0 for x in pv if x is not None), k_of_n=[sum(x == 0 for x in pv), len(pv)])
    rows.add("LN7_header_part_no_violation", "none" if all(x == 0 for x in hv) else f"some:{hv}", value=sum(
        x or 0 for x in hv if x is not None), k_of_n=[sum(x == 0 for x in hv), len(hv)])
    rows.add("LN7_proof_part_no_untyped_exception", "none" if all(x == 0 for x in unt) else f"some:{unt}",
             value=sum(x or 0 for x in unt if x is not None))


def part_mut(rows):
    out = OUTD / "mutation_reader_v7.json"
    rc, secs = run_tool([PY, "mutate_reader_v7.py", "--out", str(out), "--label", "smoke" if SMOKE else "registered",
                         "--workers", "4"] + (["--only", "V01,V82,P01"] if SMOKE else []),
                        OUTD / "MUT7.log", timeout=4 * 3600)
    d = json.loads(out.read_text()) if out.exists() else {}
    gaps = [s for s in d.get("survivors", []) if not str(s.get("classification", "")).startswith("equivalent")]
    rows.add("MUT7_reader_mutation_all_nonequivalent_killed", "all_killed" if d and not gaps else f"gaps:{len(gaps)}",
             value=d.get("score_excl_equivalent"), killed=d.get("killed"), n=d.get("n_mutants"),
             survivors=d.get("survivors"), seconds=secs, rc=rc)


def part_v(rows):
    vd = OUTD / "verif" if H.BLIND else H.RUNS / "verif"
    vd.mkdir(parents=True, exist_ok=True)
    seed = "0x7636" if SMOKE else FOUNDRY_SEED
    o = ["--outdir", str(vd)] + (["--force"] if SMOKE else [])
    rc, secs = run_tool([PY, "-I", "verif_v7.py", "invariants", *o, "--seed", seed, "--runs",
                         "4" if SMOKE else "1000", "--depth", "16" if SMOKE else "256"], vd / "V7_invariants.log")
    js = sorted(vd.glob(f"invariants_v7_seed*{seed[2:]}*.json"))
    d = json.loads(js[-1].read_text()) if js else {}
    inv = d.get("invariants") or {}
    npass = sum(1 for v in inv.values() if v.get("status") == "PASS")
    rows.add("V7_foundry_invariants_new_seed", "all_pass" if d.get("whole_file_pass") else "some_fail", value=npass,
             seed=seed, rc=rc, seconds=secs, file=js[-1].name if js else None,
             fixed_behaviour_pass=d.get("fixed_behaviour_pass"), contract_is_frozen=d.get("contract_is_frozen"),
             adversarial_non_reverting=d.get("adversarial_non_reverting_calls"))
    rc, secs = run_tool([PY, "-I", "verif_v7.py", "negctl", *o, "--seed", seed] + (["--only", "C01"] if SMOKE else []),
                        vd / "V7_negctl.log")
    js = sorted(vd.glob("negctl_v7_seed*.json"))
    d = json.loads(js[-1].read_text()) if js else {}
    det = d.get("detected")
    rows.add("V7_negative_controls_frozen_contract", "all_detected" if det is not None and det == d.get("n_run") == 12
             and d.get("baseline_pass") else f"detected:{det}/{d.get('n_run')}", value=det, rc=rc, seconds=secs,
             baseline_pass=d.get("baseline_pass"), anchor_problems=d.get("anchor_problems"))
    rc, secs = run_tool([PY, "-I", "verif_v7.py", "slither", *o], vd / "V7_slither.log")
    sj = vd / "slither_v7_summary.json"
    d = json.loads(sj.read_text()) if sj.exists() else {}
    imp = d.get("by_impact") or {}
    hm = int(imp.get("High", 0)) + int(imp.get("Medium", 0)) if d else None
    rows.add("V7_slither_frozen_contract_high_medium", "none" if hm == 0 else f"some:{hm}", value=hm, impact=imp,
             rc=rc, seconds=secs)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True, choices=["K", "T", "GW", "F", "LN", "MUT", "V"])
    a = ap.parse_args()
    import tempfile
    rows = H.Rows()
    t0, h0 = time.time(), H.host_info()
    if a.part == "K":
        H.cell(rows, "K7_part", lambda: part_k(rows))
    elif a.part == "T":
        H.cell(rows, "T7_part", lambda: part_t(rows))
    elif a.part == "GW":
        with tempfile.TemporaryDirectory() as td:
            H.cell(rows, "GW7_part", lambda: part_gw(rows, Path(td)))
    elif a.part == "F":
        H.cell(rows, "F7_part", lambda: part_f(rows))
    elif a.part == "LN":
        H.cell(rows, "LN7_part", lambda: part_ln(rows))
    elif a.part == "MUT":
        H.cell(rows, "MUT7_part", lambda: part_mut(rows))
    elif a.part == "V":
        H.cell(rows, "V7_part", lambda: part_v(rows))
    H.write(f"harness_v7_{a.part}", rows, {"part": a.part}, t0, h0)


if __name__ == "__main__":
    main()
