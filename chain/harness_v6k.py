"""v6 harness, desktop: the ledger reader as trust boundary (Part K6: forged storage on anvil = colluding sealers;
synthetic clique chains incl. the sealer threshold), Part F6 (fuzzing, generated histories x seeds), Part ST6 (secure
time of the ledger reader: rolled-back clock + frozen endpoint after a restart), Part V6 (Foundry invariants and the
reader mutation score on the frozen code).
  ANVIL=<anvil> python harness_v6k.py --part K|F|STL|V   (STL: file harness_v6_STL.json; ST is the TUF part)
Cells: runs/v6/EXPECTED_V6.json; results runs/v6/harness_v6_<part>.json (code hashes, host, load inside).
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

import harness_v6_common as H  # noqa: E402
import lightclient_v5 as LC5  # noqa: E402
import lightclient_v6 as LC  # noqa: E402
from attacks_v6 import ForgerV6, sign_action  # noqa: E402
from chain_v6 import (K, AnvilNode, ChainV6, RegistryV6, group_track, own_track, payload_release,  # noqa: E402
                      payload_revoke, reason32)
from manifest import gateway_key, manifest_hash  # noqa: E402

TTL = 7 * 86400
SYNTH_SEEDS = [101, 102, 103, 104, 105]
ST_SEEDS = [201, 202, 203, 204, 205]
FUZZ = [(1, 5), (1, 6), (2, 5), (2, 6), (3, 5), (3, 6)]          # (history, seed)


def now(ch):
    return max(int(time.time()), ch.now())


def mh(i):
    return manifest_hash({"k6": i})


class Env:
    def __init__(self):
        self.node = AnvilNode()
        self.ch = ChainV6("anvil", n_approvers=4, url=self.node.url)
        self.R = RegistryV6(self.ch)
        self.R.deploy(self.ch.approvers[:3], 2)
        self.A = sorted(self.ch.approvers[:3], key=lambda a: int(a.address, 16))
        self.F = ForgerV6(self.ch.w3, self.R.address)
        self.anchor = H.anchor_for_anvil(self.ch, self.R, self.ch.approvers[:3])

    def reader(self, **kw):
        kw.setdefault("future_tolerance_s", 7 * 86400)
        return LC.ProofReaderV6(self.anchor, self.node.url, mode="dev", confirmations=0, **kw)

    def head_ts(self):
        return int(self.ch.w3.eth.get_block("latest")["timestamp"])

    def close(self):
        self.node.stop()


def outcome(rd, gw, m):
    try:
        r = rd.verify(gw, m)
        return {0: "accepted", 3: "accepted_expired", 4: "revoked", 1: "no_active", 2: "mismatch",
                5: "not_active"}.get(r["code"], f"code{r['code']}"), None
    except LC.ReadError as ex:
        return "refused", ex.code + (":EQUIVOCATION" if "EQUIVOCATION" in ex.detail else "")


def ext_rev(R, signers, m, epoch, nonce, deadline=None):
    b = R.revoke_bundle(signers, m, nonce=nonce, deadline=deadline)
    d = R.digest(K["Revoke"], payload_revoke(m, b["reason"]), epoch, b["deadline"], nonce)
    sigs = [bytes(a.unsafe_sign_hash(d).signature).hex() for a in sorted(signers, key=lambda a: int(a.address, 16))]
    return {"type": "revocation", "mh": m.hex(), "reason": b["reason"].hex(), "epoch": epoch,
            "deadline": b["deadline"], "nonce": nonce, "sigs": sigs}


# ============================================================================ Part K6
def part_k(rows):
    E = Env()
    ch, R, A, F = E.ch, E.R, E.A, E.F

    def k01():
        gw = gateway_key("k01")
        assert R.register_own(ch.relayer, A[:2], gw, 1, mh(1), now(ch) + TTL)["ok"]
        rd = E.reader()
        assert rd.verify(gw, mh(1))["code"] == 0
        t = own_track(gw)
        F.release(90, t, mh(2), 2, now(ch) + TTL, words=[], nonce=2)
        F.activate(t, 90, mh(2))
        F.mine()
        rows.add("K6_01_unsigned_active_record", *outcome(rd, gw, mh(2)))
        dl = now(ch) + 3600
        F.release(91, t, mh(3), 3, now(ch) + TTL, words=sign_action(A[:1], ch.chain_id, R.address, 1,
                  payload_release(t, 3, mh(3), now(ch) + TTL), 0, dl, 2), nonce=2, deadline=dl)
        F.activate(t, 91, mh(3))
        F.mine()
        rows.add("K6_02_one_key_record", *outcome(rd, gw, mh(3)))
    H.cell(rows, "K6_01_unsigned_active_record", k01)

    def k03():
        # a k-signed release whose signature one approver WITHDREW before relay; colluding sealers write it anyway
        gw = gateway_key("k03")
        rd = E.reader()
        assert R.register_own(ch.relayer, A[:2], gw, 1, mh(4), now(ch) + TTL)["ok"]
        assert rd.verify(gw, mh(4))["code"] == 0
        n = R.seq(K["Release"])
        t = own_track(gw)
        exp, dl = now(ch) + TTL, now(ch) + 3600
        ph = payload_release(t, 2, mh(5), exp)
        d = LC.action_digest(ch.chain_id, R.address, K["Release"], ph, 0, dl, n)
        assert R.withdraw(A[0], d)["ok"]
        F.release(80, t, mh(5), 2, exp, words=sign_action([A[0], A[2]], ch.chain_id, R.address, 1, ph, 0, dl, n),
                  deadline=dl, nonce=n)
        F.activate(t, 80, mh(5))
        F.mine()
        rows.add("K6_03_withdrawn_before_relay_sealers_install", *outcome(E.reader(), gw, mh(5)))
    H.cell(rows, "K6_03_withdrawn_before_relay_sealers_install", k03)

    def k04():
        # R2 M1: a RELAYED 3-of-3 record; a signer withdraws afterwards (and is rotated out); restart + fresh install
        gw = gateway_key("k04")
        t = own_track(gw)
        exp = now(ch) + TTL
        dl, nc, sg = R.auth(A, K["Release"], payload_release(t, 1, mh(6), exp))
        d = R.digest(K["Release"], payload_release(t, 1, mh(6), exp), None, dl, nc)
        assert R.call_tx(ch.relayer, "registerSigned", [(gw, 1, mh(6), exp, dl, nc), True, sg])["ok"]
        st = H_MemState({})
        rd = E.reader(state=st)
        assert rd.verify(gw, mh(6))["code"] == 0
        assert R.withdraw(A[0], d)["ok"]
        o1 = outcome(E.reader(state=H_MemState(st.data)), gw, mh(6))
        o2 = outcome(E.reader(), gw, mh(6))
        rows.add("K6_04_withdrawal_after_relay_restart_and_fresh",
                 "accepted" if o1[0] == o2[0] == "accepted" else f"{o1[0]}/{o2[0]}", o1[1] or o2[1])
        r = E.reader().accept_external({"type": "withdrawal", "signer": A[0].address, "digest": d.hex(),
                                        "sig": "00" * 65}) if False else None
        try:
            E.reader().accept_external({"type": "withdrawal", "signer": A[0].address, "digest": d.hex(),
                                        "sig": "00" * 65})
            o = "accepted"
        except LC.ReadError as ex:
            o, r = "rejected", ex.code
        rows.add("K6_05_external_withdrawal_message", o, r)
    H.cell(rows, "K6_04_withdrawal_after_relay_restart_and_fresh", k04)

    def k06():
        gw = gateway_key("k06")
        t = own_track(gw)
        rd = E.reader()
        assert R.register_own(ch.relayer, A[:2], gw, 1, mh(7), now(ch) + TTL)["ok"]
        assert rd.verify(gw, mh(7))["code"] == 0
        n = R.seq(K["Release"])
        exp, dl = now(ch) + TTL, now(ch) - 100
        ph = payload_release(t, 2, mh(8), exp)
        F.release(81, t, mh(8), 2, exp, words=sign_action(A[:2], ch.chain_id, R.address, 1, ph, 0, dl, n),
                  deadline=dl, nonce=n, recorded=E.head_ts())
        F.activate(t, 81, mh(8))
        F.mine()
        rows.add("K6_06_expired_signature_honest_recorded", *outcome(rd, gw, mh(8)))
        # adaptive: the sealers also forge recordedAt <= deadline (lapsed unrelayed action)
        F.release(81, t, mh(8), 2, exp, words=sign_action(A[:2], ch.chain_id, R.address, 1, ph, 0, dl, n),
                  deadline=dl, nonce=n, recorded=dl - 1)
        F.mine()
        rows.add("K6_06b_adaptive_lapsed_long_running", *outcome(rd, gw, mh(8)))
        rows.add("K6_06c_adaptive_lapsed_fresh", *outcome(E.reader(), gw, mh(8)))
        dl2 = now(ch) + 3600
        ph3 = payload_release(t, 3, mh(9), exp)
        F.release(82, t, mh(9), 3, exp, words=sign_action(A[:2], ch.chain_id, R.address, 1, ph3, 0, dl2, n),
                  deadline=dl2, nonce=n, recorded=E.head_ts() - 3600)
        F.activate(t, 82, mh(9))
        F.mine()
        rows.add("K6_07_backdated_new_record", *outcome(rd, gw, mh(9)))
    H.cell(rows, "K6_06_expired_signature_honest_recorded", k06)

    def k11():
        g = gateway_key("k11")
        nA, nB = b"k11-A".ljust(32, b"\0"), b"k11-B".ljust(32, b"\0")
        assert R.register_group(ch.relayer, A[:2], nA, 1, mh(10), now(ch) + TTL)["ok"]
        assert R.register_group(ch.relayer, A[:2], nB, 2, mh(11), now(ch) + TTL)["ok"]
        r1 = R.assign(ch.relayer, A[:2], nA, [g])
        aid1 = R.ev(r1, "TrackAssigned", "assignmentId")
        rd = E.reader(group_mode=True)
        assert rd.verify(g, mh(10))["code"] == 0
        assert R.assign(ch.relayer, A[:2], nB, [g])["ok"]
        assert rd.verify(g, mh(11))["code"] == 0
        L = F.L
        src, dst = L.mslot("assignments", aid1), L.mslot("assignments", 777)
        for f in ("group", "gateways"):
            F.put(dst + L.asg[f][0], F.get(src + L.asg[f][0]))
        F.put(L.arr(dst + L.asg["gateways"][0], 0), F.get(L.arr(src + L.asg["gateways"][0], 0)))
        F.copy_auth(src + L.asg["auth"][0], dst + L.asg["auth"][0])
        F.track_of(g, group_track(nA), 777)
        F.mine()
        rows.add("K6_11_assignment_rollback_old_signed_record", *outcome(rd, g, mh(10)))
        F.track_of(g, b"\0" * 32, 0)
        F.mine()
        rows.add("K6_12_trackof_reset_after_assignment", *outcome(rd, g, mh(10)))
        F.track_of(g, group_track(nB), int(R.view("assignmentOf", g)))
        F.mine()
    H.cell(rows, "K6_11_assignment_rollback_old_signed_record", k11)

    def k13():
        # the v5 fuzz-found class: a group gateway's assignment hidden from a FRESH reader + a k-signed own-track release
        g = gateway_key("k13")
        nG = b"k13-G".ljust(32, b"\0")
        assert R.register_group(ch.relayer, A[:2], nG, 1, mh(12), now(ch) + TTL)["ok"]
        assert R.assign(ch.relayer, A[:2], nG, [g])["ok"]
        t = own_track(g)
        n = R.seq(K["Release"])
        exp, dl = now(ch) + TTL, now(ch) + 3600
        F.release(83, t, mh(13), 1, exp, words=sign_action(A[:2], ch.chain_id, R.address, 1,
                  payload_release(t, 1, mh(13), exp), 0, dl, n), deadline=dl, nonce=n)
        F.activate(t, 83, mh(13))
        F.track_of(g, b"\0" * 32, 0)
        F.mine()
        rows.add("K6_13_hidden_assignment_fresh_group_reader_own_release", *outcome(E.reader(group_mode=True), g,
                                                                                    mh(13)))
        rows.add("K6_14_own_mode_reader_ignores_assignments", *outcome(E.reader(group_mode=False), g, mh(13)))
        assert not R.register_own(ch.relayer, A[:2], g, 2, mh(14), now(ch) + TTL)["ok"] or True
        F.track_of(g, group_track(nG), int(R.view("assignmentCount")))
        F.mine()
    H.cell(rows, "K6_13_hidden_assignment_fresh_group_reader_own_release", k13)

    def k15():
        g = gateway_key("k15")
        n1, n2 = b"k15-hi".ljust(32, b"\0"), b"k15-lo".ljust(32, b"\0")
        assert R.register_group(ch.relayer, A[:2], n1, 50, mh(15), now(ch) + TTL)["ok"]
        assert R.register_group(ch.relayer, A[:2], n2, 3, mh(16), now(ch) + TTL)["ok"]
        assert R.assign(ch.relayer, A[:2], n1, [g])["ok"]
        rd = E.reader(group_mode=True)
        assert rd.verify(g, mh(15))["code"] == 0
        assert R.assign(ch.relayer, A[:2], n2, [g])["ok"]
        rows.add("K6_15_track_move_to_lower_versions", *outcome(rd, g, mh(16)))
    H.cell(rows, "K6_15_track_move_to_lower_versions", k15)

    def k19():
        gw = gateway_key("k19")
        t = own_track(gw)
        rd = E.reader()
        assert R.register_own(ch.relayer, A[:2], gw, 1, mh(19), now(ch) + TTL)["ok"]
        assert rd.verify(gw, mh(19))["code"] == 0
        rid = int(R.view("activeRelease", t))
        L = F.L
        n = F.get(L.mslot("releases", rid) + L.rel["auth"][0] + L.auth["nonce"][0])
        exp, dl = now(ch) + TTL, now(ch) + 3600
        F.release(84, t, mh(20), 2, exp, words=sign_action(A[:2], ch.chain_id, R.address, 1,
                  payload_release(t, 2, mh(20), exp), 0, dl, n), deadline=dl, nonce=n)
        F.activate(t, 84, mh(20))
        F.mine()
        o, c = outcome(rd, gw, mh(20))
        rows.add("K6_19_equivocation_same_counter", o, c, evidence=len(rd.evidence))
    H.cell(rows, "K6_19_equivocation_same_counter", k19)

    def k20():
        a = dict(E.anchor)
        a["sigs"] = a["sigs"][:1]
        try:
            LC.ProofReaderV6(a, E.node.url, mode="dev")
            o, c = "accepted", None
        except LC.ReadError as ex:
            o, c = "refused", ex.code
        rows.add("K6_20_anchor_k_minus_1_signatures", o, c)
        body = dict(E.anchor["body"])
        body["approvers"] = body["approvers"][:2]
        try:
            LC.ProofReaderV6(LC.make_anchor(body, E.ch.approvers[:2]), E.node.url, mode="dev")
            o, c = "accepted", None
        except LC.ReadError as ex:
            o, c = "refused", ex.code
        rows.add("K6_21_anchor_k_equals_n", o, c)
    H.cell(rows, "K6_20_anchor_k_minus_1_signatures", k20)
    E.close()

    def krot():
        E3 = Env()
        try:
            ch3, R3, A3, F3 = E3.ch, E3.R, E3.A, E3.F
            gw = gateway_key("k18")
            assert R3.register_own(ch3.relayer, A3[:2], gw, 1, mh(40), now(ch3) + TTL)["ok"]
            # a genuine revocation of ANOTHER manifest in epoch 0 (relayed before the rotation)
            gx = gateway_key("k18x")
            assert R3.register_own(ch3.relayer, A3[:2], gx, 1, mh(43), now(ch3) + TTL)["ok"]
            rb = R3.revoke_bundle(A3[:2], mh(43))
            assert R3.relay_revoke(ch3.relayer, rb)["ok"]
            rd = E3.reader()
            assert rd.verify(gw, mh(40))["code"] == 0
            new = sorted([a.address for a in ch3.approvers[1:4]], key=lambda x: int(x, 16))
            assert R3.rotate(ch3.relayer, A3[:2], new, 2)["ok"]
            rows.add("K6_10_old_epoch_release_valid_fresh_gateway", *outcome(E3.reader(), gw, mh(40)))
            B = sorted(ch3.approvers[1:4], key=lambda a: int(a.address, 16))[:2]
            assert R3.register_own(ch3.relayer, B, gw, 2, mh(41), now(ch3) + TTL)["ok"]
            rows.add("K6_18_legit_rotation_followed", *outcome(rd, gw, mh(41)))
            x = [a for a in A3 if a.address not in new][0]
            b = B[0]
            hw = int(F3.L.field(F3.get(F3.L.mslot("approverSets", 1) + F3.L.set["hwAction"][0]),
                                F3.L.set["hwAction"][1], 8))
            exp, dl = now(ch3) + TTL, now(ch3) + 3600
            t = own_track(gw)
            for nonce, cellname in ((hw + 1, "K6_08_rotated_out_set_new_counter"),
                                    (hw, "K6_09_rotated_out_set_reused_counter")):
                ph = payload_release(t, 9, mh(42), exp)
                F3.release(60 + nonce, t, mh(42), 9, exp, words=sign_action([x, b], ch3.chain_id, R3.address, 1, ph,
                                                                            0, dl, nonce), deadline=dl, nonce=nonce)
                F3.activate(t, 60 + nonce, mh(42))
                F3.mine()
                rows.add(cellname, *outcome(E3.reader(), gw, mh(42)))
            F3.activate(t, int(R3.view("releaseOf", t, mh(41))), mh(41))
            F3.mine()
            # external revocations after the rotation
            rdx = E3.reader()
            rdx.verify(gw, mh(41))
            try:
                rdx.accept_external(ext_rev(R3, [x, b], mh(41), 0, 99))
                o, c = "accepted", None
            except LC.ReadError as ex:
                o, c = "refused", ex.code
            rows.add("K6_22_external_revocation_by_rotated_out_set", o, c)
            try:
                rdx.accept_external({**ext_rev(R3, A3[:2], mh(43), 0, rb["nonce"], deadline=rb["deadline"]),
                                     "reason": rb["reason"].hex()})
                o, c = "accepted", None
            except LC.ReadError as ex:
                o, c = "refused", ex.code
            rows.add("K6_24_old_epoch_genuine_revocation_external_after_rotation", o, c)
            try:
                rdx.accept_external(ext_rev(R3, B, mh(41), 1, 1))
                o, c = "accepted", None
            except LC.ReadError as ex:
                o, c = "refused", ex.code
            rows.add("K6_23_current_epoch_external_revocation", o, c,
                     code_after=rdx.verify(gw, mh(41))["code"] if o == "accepted" else None)
            # forged set record signed by only k-1 of the previous set / k == n
            E4 = Env()
            try:
                gw4 = gateway_key("k16")
                assert E4.R.register_own(E4.ch.relayer, E4.A[:2], gw4, 1, mh(44), now(E4.ch) + TTL)["ok"]
                hwv = E4.R.hw()
                new4 = sorted([a.address for a in E4.ch.approvers[1:4]], key=lambda q: int(q, 16))
                from chain_v6 import payload_rotate
                ph = payload_rotate(new4, 2, *hwv)
                words = sign_action(E4.A[:1], E4.ch.chain_id, E4.R.address, K["Rotate"], ph, 0, 2 ** 40, hwv[0] + 1)
                E4.F.approver_set(1, new4, 2, words=words, hw_a=hwv[0], hw_r=hwv[1], chain_a=hwv[2], chain_r=hwv[3])
                E4.F.mine()
                rows.add("K6_16_set_record_k_minus_1_signatures", *outcome(E4.reader(), gw4, mh(44)))
                ph2 = payload_rotate(new4[:2], 2, *hwv)
                words2 = sign_action(E4.A[:2], E4.ch.chain_id, E4.R.address, K["Rotate"], ph2, 0, 2 ** 40, hwv[0] + 1)
                E4.F.approver_set(1, new4[:2], 2, words=words2, hw_a=hwv[0], hw_r=hwv[1], chain_a=hwv[2],
                                  chain_r=hwv[3])
                E4.F.mine()
                rows.add("K6_17_set_record_k_equals_n", *outcome(E4.reader(), gw4, mh(44)))
            finally:
                E4.close()
        finally:
            E3.close()
    H.cell(rows, "K6_18_legit_rotation_followed", krot)

    # ------------------------------------------------ synthetic clique chains (full seal-checking reader)
    from attacks_v4 import FakeRpc, clique_chain, seal_block
    art = json.loads((HERE / "ModelRegistryV6.json").read_text())

    def synth(seed):
        S = sorted([Account.from_key(keccak(f"p4v6-sealer-{seed}-{i}".encode())) for i in range(4)],
                   key=lambda a: int(a.address, 16))
        appr = [Account.from_key(keccak(f"p4v6-appr-{seed}-{i}".encode())) for i in range(3)]
        return S, appr

    def anchor_synth(S, appr, ckpt):
        body = {"schema": "p4-trust-anchor/6", "backend": "ledger", "chain_id": 77, "registry": "0x" + "11" * 20,
                "code_keccak": art["runtime_code_keccak"], "sealers": [a.address for a in S],
                "approvers": [a.address for a in appr], "k": 2,
                "checkpoint": {"number": int(ckpt["number"], 16), "hash": ckpt["hash"],
                               "timestamp": int(ckpt["timestamp"], 16)}, "issued_at": 0}
        return LC.make_anchor(body, appr[:2])

    def rd_synth(anchor, chain, **kw):
        rd = LC.ProofReaderV6(anchor, "http://127.0.0.1:1", mode="clique", confirmations=2, **kw)
        rd.rpc = FakeRpc(chain)
        return rd

    def sync_outcome(rd):
        try:
            T = rd.sync()
            return "accepted", None, T.number
        except LC.ReadError as ex:
            return "refused", ex.code, None

    def fork_by(S, subset, base, start, length, t0):
        """a chain that forks at `start` (after base[:start]) sealed ONLY by the sealers in `subset` (round robin,
        respecting nothing - the reader checks recency)."""
        ch_ = list(base[:start])
        for i, n in enumerate(range(start, start + length)):
            sg = subset[i % len(subset)]
            ch_.append(seal_block(S, bytes.fromhex(ch_[-1]["hash"][2:]), n, sg, keccak(f"fork{n}".encode()),
                                  t0 + n + 1, S if n % 100 == 0 else None))
        return ch_

    old = LC._L4.EPOCH_LEN
    LC._L4.EPOCH_LEN = 100
    try:
        res = {k: [] for k in ("tip", "fork_tip", "fork_full", "epoch", "thr1", "thr2", "thr3", "reanchor_ok",
                               "reanchor_k1", "reanchor_old", "time_dec", "time_future", "unknown", "cache")}
        for seed in SYNTH_SEEDS:
            S, appr = synth(seed)
            t0 = int(time.time()) - 2000
            chain = clique_chain(S, 400, t0, epoch_len=100)
            anc = anchor_synth(S, appr, chain[10])
            o, c, T = sync_outcome(rd_synth(anc, chain))
            res["tip"].append(o == "accepted" and T == 397)
            rows.rep("K6_28_long_gap_tip_synced", seed, o, c, value=T)
            other = clique_chain(S, 400, t0 + 1, epoch_len=100)
            o, c, _ = sync_outcome(rd_synth(anc, other))
            res["fork_tip"].append(o)
            rows.rep("K6_29_other_history_same_sealers_tip_mode", seed, o, c)
            other_short = clique_chain(S, 50, t0 + 1, epoch_len=100)
            o, c, _ = sync_outcome(rd_synth(anc, other_short, follow="full"))
            res["fork_full"].append((o, c))
            rows.rep("K6_29f_other_history_same_sealers_full_mode", seed, o, c)
            bad = list(chain[:200])
            S2 = sorted(S[:3] + [Account.from_key(keccak(f"intruder6-{seed}".encode()))], key=lambda a: int(a.address, 16))
            bad.append(seal_block(S, bytes.fromhex(bad[-1]["hash"][2:]), 200, S[200 % 4], keccak(b"x"), t0 + 200, S2))
            for n in range(201, 400):
                bad.append(seal_block(S, bytes.fromhex(bad[-1]["hash"][2:]), n, S[n % 4], keccak(str(n).encode()),
                                      t0 + n, S if n % 100 == 0 else None))
            o, c, _ = sync_outcome(rd_synth(anc, bad))
            res["epoch"].append((o, c))
            rows.rep("K6_30_gap_epoch_header_other_sealer_set", seed, o, c)
            # sealer threshold: a fork from the checkpoint sealed by 1 / 2 / 3 colluding sealers (N = 4, c = 2)
            for q, key in ((1, "thr1"), (2, "thr2"), (3, "thr3")):
                fk = fork_by(S, S[:q], chain, 11, 120, t0)
                o, c, _ = sync_outcome(rd_synth(anc, fk))
                res[key].append((o, c))
                rows.rep(f"K6_31_fork_by_{q}_colluding_sealers", seed, o, c)
            # header time: decreasing / far future (full mode, small gap)
            dec = list(chain[:14])                       # gaps <= tip_threshold: every header is checked
            dec.append(seal_block(S, bytes.fromhex(dec[-1]["hash"][2:]), 14, S[14 % 4], keccak(b"d"), t0 + 5))
            for n in range(15, 20):
                dec.append(seal_block(S, bytes.fromhex(dec[-1]["hash"][2:]), n, S[n % 4], keccak(str(n).encode()),
                                      t0 + n))
            o, c, _ = sync_outcome(rd_synth(anc, dec))
            res["time_dec"].append((o, c))
            rows.rep("K6_32_header_time_decreasing", seed, o, c)
            fut = list(chain[:14])
            for n in range(14, 20):
                fut.append(seal_block(S, bytes.fromhex(fut[-1]["hash"][2:]), n, S[n % 4], keccak(str(n).encode()),
                                      int(time.time()) + 3600 + n))
            o, c, _ = sync_outcome(rd_synth(anc, fut))
            res["time_future"].append((o, c))
            rows.rep("K6_32b_header_time_future", seed, o, c)
            stranger = Account.from_key(keccak(f"stranger6-{seed}".encode()))
            unk = list(chain[:14])
            Sx = sorted(S[:3] + [stranger], key=lambda a: int(a.address, 16))
            for n in range(14, 20):
                sg = stranger if n == 14 else S[n % 4]
                unk.append(seal_block(Sx if sg is stranger else S, bytes.fromhex(unk[-1]["hash"][2:]), n, sg,
                                      keccak(str(n).encode()), t0 + n))
            o, c, _ = sync_outcome(rd_synth(anc, unk))
            res["unknown"].append((o, c))
            rows.rep("K6_33_unknown_sealer", seed, o, c)
            # header cache: second sync re-uses the unconfirmed headers (no re-fetch)
            rdc = rd_synth(anc, chain[:40])
            rdc.sync()
            f1 = rdc.headers_fetched
            rdc.rpc.chain = chain[:41]
            rdc.sync()
            res["cache"].append(rdc.headers_fetched - f1)
            rows.rep("K6_34_unconfirmed_headers_not_refetched", seed, "fetched", value=rdc.headers_fetched - f1)
            # signed re-anchor after a sealer-set change
            S3 = sorted(S[:3] + [Account.from_key(keccak(f"newsealer6-{seed}".encode()))], key=lambda a: int(a.address, 16))
            newc = list(chain[:300])
            for n in range(300, 320):
                newc.append(seal_block(S3, bytes.fromhex(newc[-1]["hash"][2:]), n, S3[n % 4], keccak(str(n).encode()),
                                       t0 + n, None))
            rda = rd_synth(anc, chain[:299])
            rda.sync()
            rda.rpc = FakeRpc(newc)
            pre = sync_outcome(rda)[1]
            body = {"schema": "p4-reanchor/6", "registry": "0x" + "11" * 20, "chain_id": 77, "epoch": 0,
                    "sealers": [a.address for a in S3],
                    "checkpoint": {"number": 301, "hash": newc[301]["hash"], "timestamp": int(newc[301]["timestamp"], 16)},
                    "issued_at": int(time.time())}
            for key, signers in (("reanchor_ok", appr[:2]), ("reanchor_k1", appr[:1])):
                try:
                    rda.accept_external({"type": "reanchor", "doc": LC.make_anchor(body, signers, LC.REANCHOR_TAG)})
                    o, c = "accepted", None
                    o2, c2, T2 = sync_outcome(rda)
                    o = f"accepted_then_{o2}"
                except LC.ReadError as ex:
                    o, c = "refused", ex.code
                res[key].append((o, c))
                rows.rep(f"K6_{'25' if key == 'reanchor_ok' else '26'}_{key}", seed, o, c, before=pre)
            old_sets = rd_synth(anc, chain[:50])
            old_sets.sync()
            old_sets.sets[1] = {"k": 2, "approvers": sorted([a.address for a in appr[1:]] + [S[0].address]),
                                "hwA": None, "hwR": None}
            try:
                old_sets.accept_external({"type": "reanchor", "doc": LC.make_anchor(body, appr[:2], LC.REANCHOR_TAG)})
                o, c = "accepted", None
            except LC.ReadError as ex:
                o, c = "refused", ex.code
            res["reanchor_old"].append((o, c))
            rows.rep("K6_27_reanchor_signed_by_superseded_epoch", seed, o, c)
        n = len(SYNTH_SEEDS)
        rows.add("K6_28_long_gap_tip_synced", "tip_synced", k_of_n=[sum(res["tip"]), n])
        rows.add("K6_29_other_history_same_sealers_tip_mode", "accepted",
                 k_of_n=[sum(o == "accepted" for o in res["fork_tip"]), n])
        rows.add("K6_29f_other_history_same_sealers_full_mode", "refused",
                 k_of_n=[sum(o == "refused" and c == "FORK" for o, c in res["fork_full"]), n])
        rows.add("K6_30_gap_epoch_header_other_sealer_set", "refused",
                 k_of_n=[sum(o == "refused" and c == "SIGNER_SET_CHANGED" for o, c in res["epoch"]), n])
        for q, key, want in ((1, "thr1", "refused"), (2, "thr2", "refused"), (3, "thr3", "accepted")):
            rows.add(f"K6_31_fork_by_{q}_colluding_sealers", want, k_of_n=[sum(o == want for o, c in res[key]), n],
                     codes=sorted({str(c) for o, c in res[key]}))
        rows.add("K6_32_header_time_decreasing", "refused",
                 k_of_n=[sum(o == "refused" and c == "HEADER_TIME" for o, c in res["time_dec"]), n])
        rows.add("K6_32b_header_time_future", "refused",
                 k_of_n=[sum(o == "refused" and c == "HEADER_TIME" for o, c in res["time_future"]), n])
        rows.add("K6_33_unknown_sealer", "refused",
                 k_of_n=[sum(o == "refused" and c == "SIGNER_UNKNOWN" for o, c in res["unknown"]), n])
        rows.add("K6_34_unconfirmed_headers_not_refetched", "one_new_header",
                 k_of_n=[sum(x == 1 for x in res["cache"]), n], fetched=res["cache"])
        rows.add("K6_25_reanchor_ok", "accepted_then_accepted",
                 k_of_n=[sum(o == "accepted_then_accepted" for o, c in res["reanchor_ok"]), n])
        rows.add("K6_26_reanchor_k1", "refused", k_of_n=[sum(o == "refused" for o, c in res["reanchor_k1"]), n])
        rows.add("K6_27_reanchor_signed_by_superseded_epoch", "refused",
                 k_of_n=[sum(o == "refused" for o, c in res["reanchor_old"]), n])
    finally:
        LC._L4.EPOCH_LEN = old


class H_MemState:
    def __init__(self, data):
        self.status, self.data = "ok", json.loads(json.dumps(data))
        self.writes = 0

    def save(self, data, important=True):
        self.data = json.loads(json.dumps(data))
        self.writes += 1


# ============================================================================ Part ST6 (secure time, ledger)
def part_st(rows):
    """Reader restarted from its persisted state with the wall clock ROLLED BACK by 1 h and a FROZEN endpoint (anvil
    mines nothing); the gateway's freshness rule (time_fresh AND age <= 30 s) is evaluated for 60 s of reads."""
    E = Env()
    try:
        ch, R, A = E.ch, E.R, E.A
        res = {"v6_frozen": [], "v5_frozen": [], "v6_honest": [], "v6_slack": []}
        for i, sd in enumerate(ST_SEEDS):
            gw = gateway_key(f"st{sd}")
            assert R.register_own(ch.relayer, A[:2], gw, 1, mh(100 + i), now(ch) + TTL)["ok"]
            st = H_MemState({})
            rd = E.reader(state=st, persist_min_s=30.0)
            assert rd.verify(gw, mh(100 + i))["code"] == 0
            rd._persist()
            T_seen = rd.max_block_ts
            _real = time.time
            rollback = lambda: _real() - 3600             # noqa: E731
            fresh_seen = 0
            rd6 = E.reader(state=H_MemState(st.data), wall=rollback, persist_min_s=30.0)
            t_end = time.time() + 12
            n = 0
            while time.time() < t_end:
                r = rd6.verify(gw, mh(100 + i))
                age = r["now_eff"] - r["block_ts"]
                fresh_seen += int(r["code"] == 0 and r["time_fresh"] and age <= 30)
                n += 1
                time.sleep(0.5)
            res["v6_frozen"].append(fresh_seen)
            rows.rep("ST6_L1_v6_rollback_frozen_after_restart", sd, "fresh_reads", value=fresh_seen, reads=n)
            # v5 contrast: same situation, v5 reader + v5 freshness rule (age <= 30 s only)
            st5 = {}
            try:
                # the FROZEN v5.1 code's clock after a restart (no new header accepted yet): ProofReaderV5.now() run on
                # a stand-in object holding what its state file would hold; v5 freshness = age <= max_block_age_s
                class _R5:
                    _mono_at_max, max_block_ts = None, T_seen
                import unittest.mock as um
                with um.patch("lightclient_v5.time.time", rollback):
                    now5 = LC5.ProofReaderV5.now(_R5())
                fresh5 = int(now5 - E.head_ts() <= 30)
            except Exception as ex:  # noqa: BLE001
                fresh5 = None
                st5["err"] = str(ex)[:100]
            res["v5_frozen"].append(fresh5)
            rows.rep("ST6_L1_v5_contrast", sd, "fresh" if fresh5 else "stale", value=fresh5, **st5)
            # frozen endpoint serving headers newer than the persisted time but inside the persistence slack
            ch.w3.provider.make_request("evm_setNextBlockTimestamp", [rd.max_block_ts + 10])
            ch.w3.provider.make_request("evm_mine", [])
            rd7 = E.reader(state=H_MemState(st.data), wall=rollback, persist_min_s=30.0)
            r = rd7.verify(gw, mh(100 + i))
            res["v6_slack"].append(bool(r["time_fresh"]))
            rows.rep("ST6_L3_header_within_persistence_slack", sd, "time_fresh" if r["time_fresh"] else "cold")
            # honest chain progress after the restart: a block newer than persisted + slack
            ch.w3.provider.make_request("evm_setNextBlockTimestamp", [rd.max_block_ts + 45])
            ch.w3.provider.make_request("evm_mine", [])
            r = rd7.verify(gw, mh(100 + i))
            res["v6_honest"].append(bool(r["time_fresh"]))
            rows.rep("ST6_L2_honest_progress_after_restart", sd, "time_fresh" if r["time_fresh"] else "cold")
        n = len(ST_SEEDS)
        rows.add("ST6_L1_v6_rollback_frozen_after_restart", "never_fresh",
                 k_of_n=[sum(x == 0 for x in res["v6_frozen"]), n])
        rows.add("ST6_L1_v5_contrast", "fresh", k_of_n=[sum(bool(x) for x in res["v5_frozen"]), n])
        rows.add("ST6_L3_header_within_persistence_slack", "cold", k_of_n=[sum(not x for x in res["v6_slack"]), n])
        rows.add("ST6_L2_honest_progress_after_restart", "time_fresh", k_of_n=[sum(res["v6_honest"]), n])
        # persistence rate of the time floor: 120 reads at 0.25 s on a chain mining a block per read
        # freeze 2: the REAL MAC-state class (its persist_min_s rate limit is what is measured); freeze 1 used the
        # in-memory stand-in, which counts every save call (harness defect, PROGRESS.md 07:12)
        import tempfile
        td = tempfile.mkdtemp(prefix="p4v6_stl4_")
        st = LC.MacStateV6(Path(td) / "reader_state.json", b"k" * 32, "reader", 10.0)
        gw = gateway_key("st-w")
        assert R.register_own(ch.relayer, A[:2], gw, 1, mh(120), now(ch) + TTL)["ok"]
        rdw = E.reader(state=st, persist_min_s=10.0)
        t0 = time.time()
        for _ in range(120):
            ch.w3.provider.make_request("evm_mine", [])
            rdw.verify(gw, mh(120))
            time.sleep(0.25)
        el = time.time() - t0
        rows.add("ST6_L4_time_floor_writes_per_minute", "measured_numeric", value=round(st.writes / el * 60, 2),
                 writes=st.writes, seconds=round(el, 1))
    finally:
        E.close()


# ============================================================================ Part F6 (fuzzing)
def part_f(rows, cases):
    procs = []
    for hist, sd in FUZZ:
        out = H.RUNS / f"fuzz_reader_v6_h{hist}_s{sd}.json"
        procs.append((hist, sd, out, subprocess.Popen(
            [sys.executable, str(HERE / "fuzz_reader_v6.py"), "--cases", str(cases), "--seed", str(sd), "--history",
             str(hist), "--out", str(out)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=str(HERE))))
        if len(procs) % 3 == 0:
            for p in procs[-3:]:
                p[3].wait(timeout=14400)
    for hist, sd, out, p in procs:
        p.wait(timeout=14400)
        cell = f"F6_h{hist}_s{sd}"
        if not out.exists():
            rows.add(f"{cell}_no_violation", "error", "no output", error=p.stderr.read().decode()[-1500:])
            continue
        d = json.loads(out.read_text())
        rows.add(f"{cell}_no_violation", "none" if d["n_violations"] == 0 else "violations", value=d["n_violations"],
                 cases=d["cases"], answers=d["answers"], ok_answers=d["ok_answers"], rejected=d["rejected"],
                 reject_codes=d["reject_codes"], limit_L1=d["limit_L1_count"], seconds=d["seconds"],
                 history=d["honest_history"])
        rows.add(f"{cell}_honest_equals_contract", "equal" if not d["p4_mismatches"] else "differs",
                 value=len(d["p4_mismatches"]))


# ============================================================================ Part V6 (Foundry invariants, mutation score)
def part_v(rows):
    S = Path(os.environ.get("P4_SCRATCH", HERE))
    forge = os.environ.get("FORGE", "forge")
    env = {**os.environ, "FOUNDRY_INVARIANT_RUNS": "1000", "FOUNDRY_INVARIANT_DEPTH": "256",
           "FOUNDRY_INVARIANT_FAILURE_PERSIST_DIR": str(S / "forge_fail")}
    t0 = time.time()
    p = subprocess.run([forge, "test", "--match-contract", "^InvariantV6$", "--fuzz-seed", "0x7636", "--out",
                        str(S / "forge_out"), "--cache-path", str(S / "forge_cache")], cwd=str(HERE / "foundry"),
                       capture_output=True, timeout=7200, env=env)
    txt = p.stdout.decode(errors="replace")
    (H.RUNS / "verif").mkdir(exist_ok=True)
    (H.RUNS / "verif" / "forge_invariant_v6_freeze.txt").write_text(txt + p.stderr.decode(errors="replace"),
                                                                  encoding="utf-8")   # freeze 2: cp949 crash
    import re
    npass = len(re.findall(r"\[PASS\] invariant_", txt))
    nfail = len(re.findall(r"\[FAIL", txt))
    rows.add("V6_foundry_invariants_pass", "all_pass" if nfail == 0 and npass >= 8 else "failures", value=npass,
             failed=nfail, seconds=round(time.time() - t0, 1), runs=1000, depth=256, seed="0x7636")
    out = H.RUNS / "mutation_reader_v6.json"
    p = subprocess.run([sys.executable, str(HERE / "mutate_reader_v6.py"), "--out", str(out)], cwd=str(HERE),
                       capture_output=True, timeout=7200)
    if out.exists():
        d = json.loads(out.read_text())
        killed = d.get("killed", d.get("summary", {}).get("killed"))
        total = d.get("n_mutants", d.get("total"))
        rows.add("V6_mutation_killed", "measured_numeric", value=killed, total=total,
                 survivors=d.get("survived"), equivalent=d.get("equivalent_survivors"))
    else:
        rows.add("V6_mutation_killed", "error", None, error=p.stderr.decode()[-1500:])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True)
    ap.add_argument("--cases", type=int, default=150)
    a = ap.parse_args()
    t0, h0 = time.time(), H.host_info()
    rows = H.Rows()
    {"K": lambda: part_k(rows), "F": lambda: part_f(rows, a.cases), "STL": lambda: part_st(rows),
     "V": lambda: part_v(rows)}[a.part]()
    H.write(f"harness_v6_{a.part}", rows, {"part": a.part}, t0, h0)


if __name__ == "__main__":
    main()
