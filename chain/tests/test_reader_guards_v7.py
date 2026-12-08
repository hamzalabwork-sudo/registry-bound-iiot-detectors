"""Targeted DEVELOPMENT tests of the ProofReaderV7 guards: the v6 guard tests (tests/test_reader_guards_v6.py, rules
A1-A8, secure time, signed re-anchor) PORTED to lightclient_v7.ProofReaderV7, plus tests of the v7 rules (A3 observed
supersession, A4 monotonic re-anchor, A9 push channel = current epoch, A10 anchor age bound, A11 typed malformed
answers). Forged storage on anvil (ForgerV6 = colluding sealers rewrite registry storage; anvil_setCode replaces the
code). Kill suite of mutate_reader_v7.py; every test deploys its own registry, so tests are independent of order.
  ANVIL=<anvil> python -m pytest tests/test_reader_guards_v7.py -q

CHANGES against the v6 file (v7 behaviour differs BY DESIGN; everything else is unchanged):
  C1  reader = lightclient_v7.ProofReaderV7 (module LC = lightclient_v7, which re-exports the v6 helpers).
  C2  re-anchor documents use schema "p4-re-anchor/7" with a signed "seq" (A4): every accepted re-anchor needs a
      higher seq, a strictly newer checkpoint number and an issued_at not older than the last accepted one, so
      test_reanchor mines a block between accepted re-anchors and numbers them; the clique reader's re-anchor is at a
      block above its anchor checkpoint. The wrong-schema refusal text is now "schema / registry / chain" (v6:
      "another registry"); a v6-format document ("p4-reanchor/6") is refused.
  C3  test_a3_external_revocation_old_epoch: after the rotation a relayed EPOCH-0 revocation is refused on the push
      channel (A9, "current verified epoch"; v6 accepted it and then applied the digest-chain / high-water rules,
      which the push channel now never reaches - they stay covered by the registry-read tests); an epoch-1
      revocation by the current set is accepted over push.
  C4  test_a6_track_floor_and_record_consistency: the long-running reader that saw v5 refuses the re-activated v1
      with ROLLBACK (A3: the floor / superseded check of the observed active record runs before the A4 relay-time
      check); v6 refused it with SIGNATURE_INVALID "before the gateway's last view".
  C5  test_a8_external_revocation: an external revocation with epoch -1 is refused by the A9 epoch rule ("current
      verified epoch") before the v6 range check (v6: "ranges").
  C6  new tests (section "v7 rules") at the end of the file.
  C7  tests added after the development mutation run (mutate_reader_v7.py, survivors V61, V63, V65, V76, P35).
"""
import hashlib
import json
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import lightclient_v7 as LC  # noqa: E402
from attacks_v6 import ForgerV6, sign_action  # noqa: E402
from chain_v6 import (K, AnvilNode, ChainV6, RegistryV6, group_track, own_track, payload_assign,  # noqa: E402
                      payload_release, payload_revoke, payload_rotate, reason32)
from eth_utils import keccak  # noqa: E402
from manifest import gateway_key, manifest_hash  # noqa: E402

TTL = 7 * 86400
SIG_INV, ROLLBACK, ANCHOR_INV = "SIGNATURE_INVALID", "ROLLBACK", "ANCHOR_INVALID"


@pytest.fixture(scope="module")
def node_ch():
    node = AnvilNode()
    ch = ChainV6("anvil", n_approvers=4, n_extra=3, url=node.url)
    yield node, ch
    node.stop()


def srt(accts):
    return sorted(accts, key=lambda a: int(a.address, 16))


class Env:
    """One fresh registry: epoch-0 set = approvers[0..2] (k = 2); approvers[3] and extra[*] are outsiders."""

    def __init__(self, node, ch):
        self.node, self.ch = node, ch
        self.A = srt(ch.approvers[:3])
        self.X = ch.approvers[3]
        self.R = RegistryV6(ch)
        self.R.deploy(self.A, 2)
        self.F = ForgerV6(ch.w3, self.R.address)
        self.L = self.F.L
        self.body = {"schema": "p4-trust-anchor/6", "backend": "ledger", "chain_id": ch.chain_id,
                     "registry": self.R.address,
                     "code_keccak": "0x" + keccak(bytes(ch.w3.eth.get_code(self.R.address))).hex(), "sealers": [],
                     "approvers": [a.address for a in self.A], "k": 2, "checkpoint": None, "issued_at": 0}
        self.anchor = LC.make_anchor(self.body, self.A[:2])
        self.tag = self.R.address[2:10]

    def rd(self, anchor=None, **kw):
        return LC.ProofReaderV7(anchor or self.anchor, self.node.url, mode="dev", confirmations=0,
                                future_tolerance_s=7 * 86400, **kw)

    def now(self):
        return max(int(time.time()), self.ch.now())

    def head_ts(self):
        return int(self.ch.w3.eth.get_block("latest")["timestamp"])

    def mh(self, x):
        return manifest_hash({"m": x, "r": self.tag})

    def gw(self, x):
        return gateway_key(f"{self.tag}-{x}")

    def reg_own(self, gw, version, mh, signers=None, expires=None):
        r = self.R.register_own(self.ch.relayer, signers or self.A[:2], gw, version, mh, expires or self.now() + TTL)
        assert r["ok"], r.get("revert")
        return r

    def reg(self, name, version, mh, signers=None):
        """a release on the GROUP track of `name` (v6 ABI fix: the contract derives the track from the name)"""
        r = self.R.register_group(self.ch.relayer, signers or self.A[:2], name, version, mh, self.now() + TTL)
        assert r["ok"], r.get("revert")
        return r

    def forge(self, rid, track, mh, version, signers=None, nonce=None, epoch=0, deadline=None, recorded=None,
              expires=None, status=1, words=None, activate=True, mine=True):
        """A release record written by the sealers; signed by `signers` over the V6 digest (or raw `words`)."""
        expires = expires or self.now() + TTL
        deadline = deadline or self.now() + 3600
        nonce = 50_000 + rid if nonce is None else nonce
        recorded = self.head_ts() if recorded is None else recorded
        if words is None:
            words = sign_action(signers if signers is not None else self.A[:2], self.ch.chain_id, self.R.address,
                                K["Release"], payload_release(track, version, mh, expires), epoch, deadline, nonce)
        self.F.release(rid, track, mh, version, expires, status=status, words=words, epoch=epoch, deadline=deadline,
                       nonce=nonce, recorded=recorded)
        if activate:
            self.F.activate(track, rid, mh)
        if mine:
            self.F.mine()
        return LC.action_digest(self.ch.chain_id, self.R.address, K["Release"],
                                payload_release(track, version, mh, expires), epoch, deadline, nonce)


@pytest.fixture()
def E(node_ch):
    return Env(*node_ch)


def rej(fn, code, part=None):
    with pytest.raises(LC.ReadError) as e:
        fn()
    assert e.value.code == code, str(e.value)
    if part is not None:
        assert part in str(e.value), str(e.value)
    return e.value


def code(rd, gw, mh):
    return rd.verify(gw, mh)["code"]


# ============================================================================ A1 trust anchor
def test_a1_anchor_rules(E):
    A, X = E.A, E.X
    assert LC.check_anchor(E.anchor)["k"] == 2                                     # n = k + 1, exactly k sigs
    for k, appr in ((1, A), (3, A), (2, [A[0], A[0], A[1]]), (2, A[:2])):
        body = dict(E.body, k=k, approvers=[a.address for a in appr])
        rej(lambda: LC.check_anchor(LC.make_anchor(body, A)), ANCHOR_INV, "need 2 <= k")
    rej(lambda: LC.check_anchor(LC.make_anchor(E.body, A[:1])), ANCHOR_INV, "1 valid")
    rej(lambda: LC.check_anchor(LC.make_anchor(E.body, [A[0], X])), ANCHOR_INV, "1 valid")
    junk = LC.make_anchor(E.body, [X])["sigs"] * 32
    doc = {"body": E.body, "sigs": junk + LC.make_anchor(E.body, A[:2])["sigs"]}
    rej(lambda: LC.check_anchor(doc), ANCHOR_INV, "0 valid")                       # only the first 32 count
    rej(lambda: LC.check_anchor({"body": {}}), ANCHOR_INV, "malformed")


def test_a1_code_hash_chain_id_sealers(E):
    bad = dict(E.body, code_keccak="0x" + "00" * 32)
    rej(lambda: E.rd(LC.make_anchor(bad, E.A[:2])), ANCHOR_INV, "code hash")
    wrong_chain = dict(E.body, chain_id=E.ch.chain_id + 1)
    rej(lambda: E.rd(LC.make_anchor(wrong_chain, E.A[:2])).verify(E.gw(1), E.mh(1)), "CHAIN_ID")
    rej(lambda: LC.ProofReaderV7(E.anchor, E.node.url, mode="clique"), ANCHOR_INV, "sealer set")


def test_a1_code_replaced(E):
    gw, mh = E.gw("code"), E.mh("code")
    E.reg_own(gw, 1, mh)
    rd = E.rd()
    assert code(rd, gw, mh) == 0
    E.ch.w3.provider.make_request("anvil_setCode", [E.R.address, "0x6001600055"])
    E.F.mine()
    rej(lambda: E.rd().verify(gw, mh), "CODE_MISMATCH")


# ============================================================================ A2 quorum
def test_a2_quorum(E):
    A, X = E.A, E.X
    gw = E.gw("q")
    E.reg_own(gw, 1, E.mh("q1"))
    assert code(E.rd(), gw, E.mh("q1")) == 0
    t = own_track(gw)
    E.forge(101, t, E.mh("q2"), 2, signers=A[:1])
    rej(lambda: E.rd().verify(gw, E.mh("q2")), SIG_INV, "1 valid")
    E.forge(102, t, E.mh("q3"), 3, signers=[A[0], X])
    rej(lambda: E.rd().verify(gw, E.mh("q3")), SIG_INV, "1 valid")
    w = sign_action(A[:1], E.ch.chain_id, E.R.address, K["Release"],
                    payload_release(t, 4, E.mh("q4"), E.now() + TTL), 0, E.now() + 3600, 50_103)
    E.forge(103, t, E.mh("q4"), 4, words=w + w, nonce=50_103, expires=None)
    rej(lambda: E.rd().verify(gw, E.mh("q4")), SIG_INV)
    good = sign_action(A[:2], E.ch.chain_id, E.R.address, K["Release"],
                       payload_release(t, 5, E.mh("q5"), E.now() + TTL), 0, E.now() + 3600, 50_104)
    E.forge(104, t, E.mh("q5"), 5, words=good[:3], nonce=50_104)                 # odd word count
    rej(lambda: E.rd().verify(gw, E.mh("q5")), SIG_INV, "signature words")
    E.forge(105, t, E.mh("q6"), 6, words=[b"\x01" * 32] * 66, nonce=50_105)       # 33 signatures
    rej(lambda: E.rd().verify(gw, E.mh("q6")), SIG_INV, "signature words")
    E.forge(106, t, E.mh("q7"), 7, signers=[A[0], A[2]])                           # any k of the set
    assert code(E.rd(), gw, E.mh("q7")) == 0


# ============================================================================ A3 epoch currency, A5 sets (honest)
def rotate_env(E):
    """two releases, then an honest rotation to approvers[1..3]; returns (gw1, gw2, rotated-out key, new set)."""
    A, ch = E.A, E.ch
    g1, g2 = E.gw("e1"), E.gw("e2")
    E.reg_own(g1, 1, E.mh("e1"))
    E.reg_own(g2, 1, E.mh("e2"))
    out = ch.approvers[0]
    B = srt(ch.approvers[1:4])
    assert E.R.rotate(ch.relayer, A[:2], [b.address for b in B], 2)["ok"]
    assert int(E.R.view("epoch")) == 1
    return g1, g2, out, B


def test_a3_old_epoch_records_and_rotated_out_set(E):
    A, ch = E.A, E.ch
    g1, g2, out, B = rotate_env(E)
    rd = E.rd()
    assert code(rd, g2, E.mh("e2")) == 0                     # epoch-0 record at counter == hwA (=2)
    assert code(E.rd(), g1, E.mh("e1")) == 0                 # counter 1
    assert rd.sets[1]["k"] == 2 and rd.sets[0]["hwA"] == 2
    old = srt([out, [a for a in A if a.address != out.address][0]])
    t = own_track(g1)
    # rotated-out set signs a NEW epoch-0 record at a re-used counter
    d = E.forge(201, t, E.mh("e3"), 2, signers=old, nonce=2, epoch=0)
    rej(lambda: E.rd().verify(g1, E.mh("e3")), SIG_INV, "digest chain")
    # ... and the sealers also rewrite digestAt[0][0][2] to that record's digest
    slot = E.L.mslot("digestAt", 0, 0, 2)
    keep = E.F.get(slot)
    E.F.put(slot, d)
    E.F.mine()
    rej(lambda: E.rd().verify(g1, E.mh("e3")), SIG_INV, "does not hash")
    E.F.put(slot, keep)
    E.F.mine()
    # beyond the closed epoch's high-water mark, and counter 0
    E.forge(202, t, E.mh("e4"), 3, signers=old, nonce=3, epoch=0)
    rej(lambda: E.rd().verify(g1, E.mh("e4")), SIG_INV, "beyond")
    E.forge(203, t, E.mh("e5"), 4, signers=old, nonce=0, epoch=0)
    rej(lambda: E.rd().verify(g1, E.mh("e5")), SIG_INV)
    # a record claiming an epoch the reader has not verified
    E.forge(204, t, E.mh("e6"), 5, signers=B[:2], nonce=1, epoch=7)
    rej(lambda: E.rd().verify(g1, E.mh("e6")), SIG_INV)
    # the new set signs in epoch 1: valid
    E.forge(205, t, E.mh("e7"), 6, signers=B[:2], nonce=50_205, epoch=1)
    assert code(E.rd(), g1, E.mh("e7")) == 0
    # the old set signing in epoch 1 is not a quorum of set 1
    E.forge(206, t, E.mh("e8"), 7, signers=old, nonce=50_206, epoch=1)
    rej(lambda: E.rd().verify(g1, E.mh("e8")), SIG_INV, "1 valid")


def test_a3_external_revocation_old_epoch(E):
    A, ch = E.A, E.ch
    gw = E.gw("xr")
    E.reg_own(gw, 1, E.mh("xr1"))
    E.reg_own(gw, 2, E.mh("xr2"))
    b = E.R.revoke_bundle(A[:2], E.mh("xr1"))                   # revocation counter 1 of epoch 0
    assert E.R.relay_revoke(ch.relayer, b)["ok"]
    B = srt(ch.approvers[1:4])
    assert E.R.rotate(ch.relayer, A[:2], [x.address for x in B], 2)["ok"]
    rd = E.rd()
    assert code(rd, gw, E.mh("xr2")) == 0
    msg = {"type": "revocation", "mh": E.mh("xr1").hex(), "reason": b["reason"].hex(), "epoch": 0,
           "deadline": b["deadline"], "nonce": 1, "sigs": ["0x" + s.hex() for s in b["sigs"]]}
    rej(lambda: rd.accept_external(msg), SIG_INV, "current verified epoch")        # C3 (v6: accepted)
    assert not rd.is_revoked_ext(E.mh("xr1"))
    # a NEW epoch-0 revocation by the same (old) keys: refused on the push channel before any chain rule (C3)
    d = LC.action_digest(ch.chain_id, E.R.address, K["Revoke"], payload_revoke(E.mh("xr2"), reason32(b"x")),
                         0, b["deadline"], 1)
    sigs = ["0x" + bytes(a.unsafe_sign_hash(d).signature).hex() for a in A[:2]]
    msg2 = {"type": "revocation", "mh": E.mh("xr2").hex(), "reason": reason32(b"x").hex(), "epoch": 0,
            "deadline": b["deadline"], "nonce": 1, "sigs": sigs}
    rej(lambda: rd.accept_external(msg2), SIG_INV, "current verified epoch")
    msg3 = dict(msg2, nonce=2)
    rej(lambda: rd.accept_external(msg3), SIG_INV, "current verified epoch")
    assert code(rd, gw, E.mh("xr2")) == 0
    assert code(rd, gw, E.mh("xr1")) == 4                        # the old-epoch revocation acts through the registry
    # the CURRENT set (epoch 1) revoking over push: accepted
    d1 = LC.action_digest(ch.chain_id, E.R.address, K["Revoke"], payload_revoke(E.mh("xr2"), reason32(b"y")),
                          1, b["deadline"], 7)
    msg4 = {"type": "revocation", "mh": E.mh("xr2").hex(), "reason": reason32(b"y").hex(), "epoch": 1,
            "deadline": b["deadline"], "nonce": 7,
            "sigs": ["0x" + bytes(a.unsafe_sign_hash(d1).signature).hex() for a in B[:2]]}
    assert rd.accept_external(msg4) == ("revocation", E.mh("xr2").hex())
    assert code(rd, gw, E.mh("xr2")) == 4


# ============================================================================ A4 relay time
def test_a4_deadline_and_recorded(E):
    gw = E.gw("t")
    t = own_track(gw)
    E.reg_own(gw, 1, E.mh("t1"))
    h = E.head_ts()
    E.forge(301, t, E.mh("t2"), 2, deadline=h - 10, recorded=h - 9)
    rej(lambda: E.rd().verify(gw, E.mh("t2")), SIG_INV, "expired signature")
    E.forge(302, t, E.mh("t3"), 3, deadline=h - 5, recorded=h - 5)              # deadline == recordedAt: valid
    assert code(E.rd(), gw, E.mh("t3")) == 0
    E.forge(303, t, E.mh("t4"), 4, recorded=E.head_ts() + 1000)
    rej(lambda: E.rd().verify(gw, E.mh("t4")), SIG_INV, "future")


def test_a4_relayed_in_head_block(E):
    gw = E.gw("hd")
    E.reg_own(gw, 1, E.mh("hd"))                                                # recordedAt == ts(head)
    r = E.rd().verify(gw, E.mh("hd"))
    assert r["code"] == 0 and r["block_ts"] == E.head_ts()


def test_a4_backdated_new_record(E):
    gw = E.gw("bd")
    t = own_track(gw)
    E.reg_own(gw, 1, E.mh("bd1"))
    rd = E.rd()
    ts_a = rd.verify(gw, E.mh("bd1"))["block_ts"]
    E.ch.time_travel(E.head_ts() + 20)
    E.forge(311, t, E.mh("bd2"), 2, recorded=ts_a - 5, deadline=E.now() + 3600)
    rej(lambda: rd.verify(gw, E.mh("bd2")), SIG_INV, "before the gateway's last view")
    # the same kind of record recorded exactly at the last view: valid
    gw2 = E.gw("bd-eq")
    t2 = own_track(gw2)
    E.reg_own(gw2, 1, E.mh("bdq1"))
    rd2 = E.rd()
    ts_b = rd2.verify(gw2, E.mh("bdq1"))["block_ts"]
    E.ch.time_travel(E.head_ts() + 20)
    E.forge(312, t2, E.mh("bdq2"), 2, recorded=ts_b, deadline=E.now() + 3600)
    assert code(rd2, gw2, E.mh("bdq2")) == 0


# ============================================================================ A5 approver sets (forged records)
def forged_set(E, approvers, k, signers, hw_a=None, hw_r=None, ca=None, cr=None, nonce=None, signed_epoch=0,
               deadline=None, recorded=None, mine=True):
    ch, R, F = E.ch, E.R, E.F
    ha, hr, cA, cR = R.hw()
    ha, hr = ha if hw_a is None else hw_a, hr if hw_r is None else hw_r
    cA, cR = cA if ca is None else ca, cR if cr is None else cr
    addrs = [a if isinstance(a, str) else a.address for a in approvers]
    nonce = ha + 1 if nonce is None else nonce
    deadline = deadline or E.now() + 3600
    ph = payload_rotate(addrs, k, ha, hr, cA, cR)
    words = sign_action(signers, ch.chain_id, R.address, K["Rotate"], ph, signed_epoch, deadline, nonce)
    F.approver_set(1, addrs, k, words=words, hw_a=ha, hw_r=hr, chain_a=cA, chain_r=cR, nonce=nonce,
                   deadline=deadline, signed_epoch=signed_epoch)
    if recorded is not None:
        A_ = E.L.auth
        b = E.L.mslot("approverSets", 1) + E.L.set["auth"][0]
        F.put(b + A_["epoch"][0], F.pack([(signed_epoch, A_["epoch"][1], 8), (deadline, A_["deadline"][1], 8),
                                         (recorded, A_["recordedAt"][1], 8)]))
    if mine:
        F.mine()


def test_a5_forged_set_records(E):
    A, ch = E.A, E.ch
    gw = E.gw("s")
    E.reg_own(gw, 1, E.mh("s1"))
    rd0 = E.rd()
    assert code(rd0, gw, E.mh("s1")) == 0
    new = srt(ch.approvers[1:4])
    cases = [
        (dict(approvers=new, k=2, signers=A[:1]), "1 valid"),
        (dict(approvers=new, k=1, signers=A[:2]), "need 2 <= k"),
        (dict(approvers=new, k=3, signers=A[:2]), "need 2 <= k"),
        (dict(approvers=[new[0], new[0], new[1]], k=2, signers=A[:2]), "duplicate"),
        (dict(approvers=[new[0], new[1], "0x" + "00" * 20], k=2, signers=A[:2]), "duplicate or zero"),
        (dict(approvers=new, k=2, signers=A[:2], signed_epoch=1), "signed in epoch"),
        (dict(approvers=new, k=2, signers=A[:2], nonce=E.R.hw()[0] + 2), "signed in epoch"),
        (dict(approvers=new, k=2, signers=A[:2], deadline=E.head_ts() - 10, recorded=E.head_ts() - 5),
         "signed in epoch"),
        (dict(approvers=new, k=2, signers=srt([ch.approvers[3], ch.extra[0]])), "0 valid"),   # non-members
    ]
    for kw, part in cases:
        forged_set(E, **kw)
        rej(lambda: E.rd().verify(gw, E.mh("s1")), SIG_INV, part)
    many = ["0x" + keccak(bytes([i])).hex()[-40:] for i in range(33)]
    forged_set(E, approvers=many, k=2, signers=A[:2])
    rej(lambda: E.rd().verify(gw, E.mh("s1")), SIG_INV, "need 2 <= k")
    # a k-signed record with the exact counters / chains is adopted (colluding sealers + k keys = a real rotation)
    forged_set(E, approvers=new, k=2, signers=A[:2], deadline=E.head_ts() + 5, recorded=E.head_ts() + 5)
    rd = E.rd()
    assert code(rd, gw, E.mh("s1")) == 0 and max(rd.sets) == 1
    assert rd.sets[0]["hwA"] == E.R.hw()[0]
    assert code(rd0, gw, E.mh("s1")) == 0 and max(rd0.sets) == 1                  # a reader that knew epoch 0
    # epoch rolled back by the sealers after the reader adopted epoch 1
    E.F.set_epoch(0)
    E.F.mine()
    rej(lambda: rd.verify(gw, E.mh("s1")), ROLLBACK, "epoch")


# ============================================================================ A6 track mode, floors, assignments
def test_a6_modes(E):
    A = E.A
    g, name = E.gw("m"), b"grp-m".ljust(32, b"\0")
    E.reg_own(g, 4, E.mh("m-own"))
    E.reg(name, 2, E.mh("m-grp"))
    assert code(E.rd(group_mode=True), g, E.mh("m-grp")) == 1                     # not assigned: NO_ACTIVE
    assert code(E.rd(group_mode=True), g, E.mh("m-own")) == 1                     # never the own track
    assert E.R.assign(E.ch.relayer, A[:2], name, [g])["ok"]
    rg = E.rd(group_mode=True)
    assert code(rg, g, E.mh("m-grp")) == 0
    assert code(rg, g, E.mh("m-own")) == 2                                        # MISMATCH: group track only
    ro = E.rd(group_mode=False)
    assert code(ro, g, E.mh("m-own")) == 0                                        # own mode ignores assignments
    assert code(ro, g, E.mh("m-grp")) == 2                                        # MISMATCH: own track only
    # sealers reset trackOf after the gateway accepted the signed assignment
    E.F.track_of(g, b"\0" * 32, 0)
    E.F.mine()
    rej(lambda: rg.verify(g, E.mh("m-grp")), ROLLBACK, "trackOf reset")
    assert code(E.rd(group_mode=True), g, E.mh("m-grp")) == 1                     # fresh reader: NO_ACTIVE


def test_a6_assignment_records(E):
    A, ch = E.A, E.ch
    g, g_other = E.gw("as"), E.gw("as-other")
    n1, n2 = b"as-1".ljust(32, b"\0"), b"as-2".ljust(32, b"\0")
    E.reg(n1, 1, E.mh("as1"))
    E.reg(n2, 1, E.mh("as2"))
    r1 = E.R.assign(ch.relayer, A[:2], n1, [g])
    aid1 = E.R.ev(r1, "TrackAssigned", "assignmentId")
    r_o = E.R.assign(ch.relayer, A[:2], n2, [g_other])
    aid_o = E.R.ev(r_o, "TrackAssigned", "assignmentId")
    rd = E.rd(group_mode=True)
    assert code(rd, g, E.mh("as1")) == 0
    r2 = E.R.assign(ch.relayer, A[:2], n2, [g])
    aid2 = E.R.ev(r2, "TrackAssigned", "assignmentId")
    assert code(rd, g, E.mh("as2")) == 0
    # an OLDER signed assignment replayed by the sealers -> ROLLBACK (assignment floor)
    E.F.track_of(g, group_track(n1), aid1)
    E.F.mine()
    rej(lambda: rd.verify(g, E.mh("as1")), ROLLBACK, "older than")
    # trackOf points at group n1, assignmentOf at the (newer) n2 record -> namespace mismatch
    E.F.track_of(g, group_track(n1), aid2)
    E.F.mine()
    rej(lambda: E.rd(group_mode=True).verify(g, E.mh("as1")), SIG_INV, "does not match trackOf")
    # assignmentOf points at a real n2 record that does not list the gateway
    E.F.track_of(g, group_track(n2), aid_o)
    E.F.mine()
    rej(lambda: E.rd(group_mode=True).verify(g, E.mh("as2")), SIG_INV, "not listed")
    # an UNSIGNED assignment record listing the gateway
    L, F = E.L, E.F
    base = L.mslot("assignments", 777)
    F.put(base + L.asg["group"][0], n2)
    F.put(base + L.asg["gateways"][0], 1)
    F.put(L.arr(base + L.asg["gateways"][0], 0), g)
    F.write_auth(base + L.asg["auth"][0], 0, E.now() + 3600, 60_777, [], recorded=E.head_ts())
    F.track_of(g, group_track(n2), 777)
    F.mine()
    rej(lambda: E.rd(group_mode=True).verify(g, E.mh("as2")), SIG_INV, "0 valid")
    F.track_of(g, group_track(n2), aid2)
    F.mine()
    assert code(E.rd(group_mode=True), g, E.mh("as2")) == 0


def test_a6_backdated_new_assignment(E):
    A, ch = E.A, E.ch
    g = E.gw("ab")
    n1, n2 = b"ab-1".ljust(32, b"\0"), b"ab-2".ljust(32, b"\0")
    E.reg(n1, 1, E.mh("ab1"))
    E.reg(n2, 1, E.mh("ab2"))
    assert E.R.assign(ch.relayer, A[:2], n1, [g])["ok"]
    rd = E.rd(group_mode=True)
    ts_a = rd.verify(g, E.mh("ab1"))["block_ts"]
    E.ch.time_travel(E.head_ts() + 20)
    # a NEW k-signed assignment (higher counter) written by the sealers with recordedAt before the last view
    L, F = E.L, E.F
    base = L.mslot("assignments", 888)
    F.put(base + L.asg["group"][0], n2)
    F.put(base + L.asg["gateways"][0], 1)
    F.put(L.arr(base + L.asg["gateways"][0], 0), g)
    ph = payload_assign(n2, [g])
    dl = E.now() + 3600
    F.write_auth(base + L.asg["auth"][0], 0, dl, 70_000,
                 sign_action(A[:2], ch.chain_id, E.R.address, K["Assign"], ph, 0, dl, 70_000), recorded=ts_a - 5)
    F.track_of(g, group_track(n2), 888)
    F.mine()
    rej(lambda: rd.verify(g, E.mh("ab2")), SIG_INV, "before the gateway's last view")
    F.write_auth(base + L.asg["auth"][0], 0, dl, 70_000,
                 sign_action(A[:2], ch.chain_id, E.R.address, K["Assign"], ph, 0, dl, 70_000), recorded=ts_a)
    F.mine()
    rd2 = E.rd(group_mode=True)
    ts_b = rd2.verify(g, E.mh("ab2"))["block_ts"]
    assert ts_b >= ts_a


def set_status(E, rid, st):
    R, F = E.L.rel, E.F
    s = E.L.mslot("releases", rid) + R["version"][0]
    w = F.get(s)
    F.put(s, (w & ~(0xFF << (8 * R["status"][1]))) | (st << (8 * R["status"][1])))


def test_a6_track_floor_and_record_consistency(E):
    A = E.A
    g, name = E.gw("fl"), b"fl-g".ljust(32, b"\0")
    gt = group_track(name)
    E.reg(name, 1, E.mh("fl1"))
    rid1 = int(E.R.view("activeRelease", gt))
    E.reg(name, 5, E.mh("fl5"))
    assert E.R.assign(E.ch.relayer, A[:2], name, [g])["ok"]
    rd = E.rd(group_mode=True)
    assert code(rd, g, E.mh("fl5")) == 0
    E.reg_own(E.gw("fl-noise"), 1, E.mh("fl-noise"))                              # storage root changes
    assert code(rd, g, E.mh("fl5")) == 0                                          # same version again: OK
    assert rd.floors_view()["tracks"][gt.hex()] == 5
    # the sealers re-activate the OLD (validly k-signed) v1 record
    set_status(E, rid1, 1)
    E.F.activate(gt, rid1)
    E.F.mine()
    rej(lambda: rd.verify(g, E.mh("fl1")), ROLLBACK, "observed before")                # C4 (v6: A4 first)
    sha = hashlib.sha256(LC.canon(E.anchor)).hexdigest()
    rebooted = E.rd(group_mode=True, state=StubState({"anchor": sha, "floors": rd.floors_view()["tracks"]}))
    rej(lambda: rebooted.verify(g, E.mh("fl1")), ROLLBACK, "track version")
    # own mode, same rule
    go = E.gw("fl-own")
    E.reg_own(go, 1, E.mh("flo1"))
    rid_o1 = int(E.R.view("activeRelease", own_track(go)))
    E.reg_own(go, 2, E.mh("flo2"))
    ro = E.rd()
    assert code(ro, go, E.mh("flo2")) == 0
    set_status(E, rid_o1, 1)
    E.F.activate(own_track(go), rid_o1)
    E.F.mine()
    ro2 = E.rd(state=StubState({"anchor": sha, "floors": ro.floors_view()["tracks"]}))
    rej(lambda: ro2.verify(go, E.mh("flo1")), ROLLBACK, "track version")
    assert code(E.rd(), go, E.mh("flo1")) == 0                                    # no floor: accepted
    # an active record that belongs to another track / is not Active
    g3 = E.gw("fl-3")
    E.F.activate(own_track(g3), rid_o1, E.mh("flo1"))
    E.F.mine()
    rej(lambda: E.rd().verify(g3, E.mh("flo1")), SIG_INV, "inconsistent")
    set_status(E, rid_o1, 2)
    E.F.mine()
    rej(lambda: E.rd().verify(go, E.mh("flo1")), SIG_INV, "inconsistent")
    E.forge(401, own_track(g3), E.mh("fl-st"), 1, status=2)
    rej(lambda: E.rd().verify(g3, E.mh("fl-st")), SIG_INV, "inconsistent")


# ============================================================================ A7 equivocation
def test_a7_equivocation(E):
    A, ch = E.A, E.ch
    g1, g2 = E.gw("eq1"), E.gw("eq2")
    E.reg_own(g1, 1, E.mh("eq1"))
    n = E.F.get(E.L.mslot("releases", int(E.R.view("activeRelease", own_track(g1)))) + E.L.rel["auth"][0] +
                E.L.auth["nonce"][0])
    rd = E.rd()
    assert code(rd, g1, E.mh("eq1")) == 0
    E.forge(501, own_track(g2), E.mh("eq2"), 1, signers=A[:2], nonce=n)          # k keys sign twice at counter n
    rej(lambda: rd.verify(g2, E.mh("eq2")), SIG_INV, "EQUIVOCATION")
    assert rd.evidence and rd.evidence[-1]["key"] == f"0:A:{n}"
    assert code(E.rd(), g2, E.mh("eq2")) == 0                                     # a fresh reader cannot tell


def test_a7_same_digest_twice_is_not_equivocation(E):
    A, ch = E.A, E.ch
    gw = E.gw("sd")
    E.reg_own(gw, 1, E.mh("sd"))
    rd = E.rd()
    assert code(rd, gw, E.mh("sd")) == 0
    b = E.R.revoke_bundle(A[:2], E.mh("sd"))
    msg = {"type": "revocation", "mh": E.mh("sd").hex(), "reason": b["reason"].hex(), "epoch": 0,
           "deadline": b["deadline"], "nonce": b["nonce"], "sigs": ["0x" + s.hex() for s in b["sigs"]]}
    assert rd.accept_external(msg) == ("revocation", E.mh("sd").hex())
    assert code(rd, gw, E.mh("sd")) == 4
    assert E.R.relay_revoke(ch.relayer, b)["ok"]
    assert code(rd, gw, E.mh("sd")) == 4                                          # on-chain copy: same digest


# ============================================================================ A8 revocations
def test_a8_forged_revocation_flag(E):
    gw = E.gw("rv")
    E.reg_own(gw, 1, E.mh("rv"))
    E.F.put(E.L.mslot("revokedManifest", E.mh("rv")), 1)                         # no k-signed revocation record
    E.F.mine()
    rej(lambda: E.rd().verify(gw, E.mh("rv")), SIG_INV, "revocation")
    g2 = E.gw("rv-unassigned")
    rej(lambda: E.rd(group_mode=True).verify(g2, E.mh("rv")), SIG_INV, "revocation")
    gw3 = E.gw("rv-ok")
    E.reg_own(gw3, 1, E.mh("rv-ok"))
    assert E.R.revoke(E.ch.relayer, E.A[:2], E.mh("rv-ok"))["ok"]
    assert code(E.rd(), gw3, E.mh("rv-ok")) == 4
    assert code(E.rd(group_mode=True), g2, E.mh("rv-ok")) == 4


def test_a8_external_revocation(E):
    A, X = E.A, E.X
    gw = E.gw("ext")
    E.reg_own(gw, 1, E.mh("ext"))
    rd = E.rd()
    assert code(rd, gw, E.mh("ext")) == 0
    b = E.R.revoke_bundle(A[:2], E.mh("ext"))
    base = {"type": "revocation", "mh": E.mh("ext").hex(), "reason": b["reason"].hex(), "epoch": 0,
            "deadline": b["deadline"], "nonce": b["nonce"], "sigs": ["0x" + s.hex() for s in b["sigs"]]}
    one = dict(base, sigs=base["sigs"][:1])
    rej(lambda: rd.accept_external(one), SIG_INV, "1 valid")
    d = LC.action_digest(E.ch.chain_id, E.R.address, K["Revoke"],
                         payload_revoke(E.mh("ext"), b["reason"]), 0, b["deadline"], b["nonce"])
    withx = dict(base, sigs=["0x" + bytes(a.unsafe_sign_hash(d).signature).hex() for a in srt([A[0], X])])
    rej(lambda: rd.accept_external(withx), SIG_INV, "1 valid")
    for bad, part in ((dict(base, nonce=0), "ranges"), (dict(base, mh="00" * 31), "ranges"),
                      (dict(base, reason="00" * 33), "ranges"), (dict(base, epoch=-1), "current verified epoch"),  # C5
                      (dict(base, deadline=2 ** 64), "ranges"), (dict(base, nonce=2 ** 64), "ranges"),
                      (dict(base, sigs=[]), "count"), (dict(base, sigs=base["sigs"] * 17), "count"),
                      (dict(base, sigs="ab" * 65), "count"), (dict(base, sigs=[123]), "format"),
                      (dict(base, sigs=["ab" * 64]), "length"), (dict(base, sigs=["zz" * 65]), "hex"),
                      (dict(base, mh=None), "malformed"), ({"type": "withdrawal"}, "unknown"), ("x", "not an object")):
        rej(lambda: rd.accept_external(bad), SIG_INV, part)
    assert code(rd, gw, E.mh("ext")) == 0
    ok = dict(base, sigs=[s[2:] for s in base["sigs"]], mh="0x" + base["mh"])      # no-0x / 0x forms both valid
    assert rd.accept_external(ok) == ("revocation", E.mh("ext").hex())
    assert rd.is_revoked_ext(E.mh("ext"))
    assert code(rd, gw, E.mh("ext")) == 4                                         # active on chain, revoked ext
    assert E.rd().verify(gw, E.mh("ext"))["code"] == 0                            # other readers unaffected


def test_check_sig_format_unit():
    good = "0x" + "ab" * 65
    LC.check_sig_format([good])
    LC.check_sig_format([good[2:]] * 32)
    for bad, part in (([], "count"), ([good] * 33, "count"), ((good,), "count"), ([None], "format"),
                      (["0x" + "ab" * 66], "length"), (["0x" + "gg" * 65], "hex")):
        rej(lambda: LC.check_sig_format(bad), SIG_INV, part)


# ============================================================================ secure time (cold start)
class StubState:
    def __init__(self, data):
        self.status, self.data, self.saved = "ok", data, 0

    def save(self, data, important=True):
        self.data, self.saved = dict(data), self.saved + 1


def test_secure_time_cold_start(E):
    gw = E.gw("st")
    E.reg_own(gw, 1, E.mh("st"))
    assert E.rd().verify(gw, E.mh("st"))["time_fresh"]                             # no persisted state: fresh
    h = E.head_ts()
    sha = hashlib.sha256(LC.canon(E.anchor)).hexdigest()
    st = StubState({"anchor": sha, "max_block_ts": h, "max_block": 0})
    rd = E.rd(state=st, persist_min_s=30.0)
    assert not rd.verify(gw, E.mh("st"))["time_fresh"]
    for dt, fresh in ((10, False), (30, False), (31, True)):
        E.ch.time_travel(h + dt)
        assert rd.verify(gw, E.mh("st"))["time_fresh"] is fresh, dt
    assert st.saved > 0 and st.data["max_block_ts"] >= h + 31
    forged = StubState({"anchor": "00" * 32, "max_block_ts": 2 ** 40})            # another anchor: ignored
    assert E.rd(state=forged).verify(gw, E.mh("st"))["time_fresh"]


def test_secure_time_clock_and_expiry(E):
    gw = E.gw("ck")
    X = E.head_ts() + 5000
    E.reg_own(gw, 1, E.mh("ck"), expires=X)
    back = float(E.head_ts() - 3 * 86400)
    r = E.rd(wall=lambda: back).verify(gw, E.mh("ck"))                            # rolled-back wall clock
    assert r["now_eff"] >= r["block_ts"] and r["code"] == 0
    assert E.rd(wall=lambda: float(X - 1)).verify(gw, E.mh("ck"))["code"] == 0
    assert E.rd(wall=lambda: float(X)).verify(gw, E.mh("ck"))["code"] == 3        # now == expiresAt: EXPIRED


# ============================================================================ signed re-anchor (A1)
def reanchor_doc(E, signers, epoch=0, ts=None, seq=1, issued=None, number=None, **over):
    blk = E.ch.w3.eth.get_block("latest" if number is None else number)
    body = {"schema": "p4-re-anchor/7", "registry": E.R.address, "chain_id": E.ch.chain_id, "epoch": epoch,
            "seq": seq, "sealers": [],
            "checkpoint": {"number": int(blk["number"]), "hash": "0x" + bytes(blk["hash"]).hex(),
                           "timestamp": int(blk["timestamp"]) if ts is None else ts},
            "issued_at": int(time.time()) if issued is None else issued}
    body.update(over)
    return LC.make_anchor(body, signers, tag=LC.REANCHOR_TAG)


def test_reanchor(E):
    A, X = E.A, E.X
    gw = E.gw("ra")
    E.reg_own(gw, 1, E.mh("ra"))
    rd = E.rd()
    T = rd.verify(gw, E.mh("ra"))
    h = T["block_ts"]
    for doc, part in ((reanchor_doc(E, A[:1]), "1 valid"), (reanchor_doc(E, [A[0], X]), "1 valid"),
                      (reanchor_doc(E, A[:2], epoch=1), "current verified epoch"),
                      (reanchor_doc(E, A[:2], schema="p4-reanchor/5"), "schema / registry / chain"),
                      (reanchor_doc(E, A[:2], schema="p4-reanchor/6"), "schema / registry / chain"),
                      (reanchor_doc(E, A[:2], registry="0x" + "11" * 20), "schema / registry / chain"),
                      (reanchor_doc(E, A[:2], chain_id=E.ch.chain_id + 1), "schema / registry / chain"),
                      (reanchor_doc(E, A[:2], ts=h - 7 * 86400 - 1), "far older"),
                      ({"body": {}}, "malformed")):
        rej(lambda: rd.reanchor(doc), ANCHOR_INV, part)
    junk = reanchor_doc(E, A[:2])
    junk["sigs"] = junk["sigs"] * 20
    rej(lambda: rd.reanchor(junk), SIG_INV, "count")
    assert rd.reanchors == 0
    assert rd.reanchor(reanchor_doc(E, A[:2], ts=h - 7 * 86400))[0] == "reanchor"   # boundary: accepted
    E.F.mine()                                                                      # C2: a newer checkpoint
    assert rd.accept_external({"type": "reanchor", "doc": reanchor_doc(E, [A[1], A[2]], seq=2)})[0] == "reanchor"
    assert rd.reanchors == 2
    assert code(rd, gw, E.mh("ra")) == 0
    # a clique reader refuses a re-anchor without sealers
    sealer = E.ch.extra[0].address
    blk = E.ch.w3.eth.get_block("latest")
    cb = dict(E.body, sealers=[sealer], checkpoint={"number": int(blk["number"]),
                                                    "hash": "0x" + bytes(blk["hash"]).hex(),
                                                    "timestamp": int(blk["timestamp"])})
    rc = LC.ProofReaderV7(LC.make_anchor(cb, A[:2]), E.node.url, mode="clique", confirmations=0)
    E.F.mine()                                                                      # C2: above the anchor checkpoint
    rej(lambda: rc.reanchor(reanchor_doc(E, A[:2])), ANCHOR_INV, "without sealers")
    assert rc.reanchor(reanchor_doc(E, A[:2], sealers=[sealer]))[0] == "reanchor"


def test_reanchor_after_rotation_needs_current_set(E):
    ch = E.ch
    g1, g2, out, B = rotate_env(E)
    rd = E.rd()
    assert code(rd, g1, E.mh("e1")) == 0 and max(rd.sets) == 1
    old = srt([out, [a for a in E.A if a.address != out.address][0]])
    rej(lambda: rd.reanchor(reanchor_doc(E, old, epoch=1)), ANCHOR_INV, "1 valid")
    assert rd.reanchor(reanchor_doc(E, B[:2], epoch=1))[0] == "reanchor"
    assert ch.chain_id and code(rd, g1, E.mh("e1")) == 0


# ============================================================================ added after the BEFORE mutation run
def test_reanchor_old_epoch_refused_after_rotation(E):
    """kills M17: a re-anchor signed for an OLDER verified epoch by that epoch's (rotated-out) quorum is refused."""
    g1, g2, out, B = rotate_env(E)
    rd = E.rd()
    assert code(rd, g1, E.mh("e1")) == 0 and max(rd.sets) == 1
    old = srt([out, [a for a in E.A if a.address != out.address][0]])
    rej(lambda: rd.reanchor(reanchor_doc(E, old, epoch=0)), ANCHOR_INV, "current verified epoch")
    assert rd.reanchors == 0


def test_a2_word_count_refused_before_word_proofs(E):
    """kills M30 / M31: an oversized or odd stored signature-word count is refused before any word slot is proven
    (bounded proof work; R3 M5 order: count / format checks first)."""
    gw = E.gw("wc")
    t = own_track(gw)
    E.reg_own(gw, 1, E.mh("wc1"))
    for rid, n_words, ver in ((601, 66, 2), (602, 3, 3)):
        E.forge(rid, t, E.mh(f"wc{rid}"), ver, words=[b"\x01" * 32] * n_words, nonce=50_000 + rid)
        rd = E.rd()
        asked = []
        orig = rd._prove

        def spy(T, slots, _o=orig, _a=asked):
            _a.append(list(slots))
            return _o(T, slots)
        rd._prove = spy
        rej(lambda: rd.verify(gw, E.mh(f"wc{rid}")), SIG_INV, "signature words")
        s_sig = E.L.mslot("releases", rid) + E.L.rel["auth"][0] + E.L.auth["sigs"][0]
        word_slots = {E.L.arr(s_sig, i) for i in range(n_words)}
        assert not any(word_slots & set(x) for x in asked), (rid, n_words)


def test_a7_external_revocations_equivocate(E):
    """kills M86: two different k-signed external revocations under one (epoch, counter) -> EQUIVOCATION."""
    A = E.A
    gw = E.gw("xeq")
    E.reg_own(gw, 1, E.mh("xeq1"))
    rd = E.rd()
    assert code(rd, gw, E.mh("xeq1")) == 0
    msgs = []
    for x in ("xeq1", "xeq2"):
        b = E.R.revoke_bundle(A[:2], E.mh(x), nonce=1)
        msgs.append({"type": "revocation", "mh": E.mh(x).hex(), "reason": b["reason"].hex(), "epoch": 0,
                     "deadline": b["deadline"], "nonce": 1, "sigs": ["0x" + s.hex() for s in b["sigs"]]})
    assert rd.accept_external(msgs[0])[0] == "revocation"
    rej(lambda: rd.accept_external(msgs[1]), SIG_INV, "EQUIVOCATION")
    assert rd.evidence and rd.evidence[-1]["key"] == "0:R:1"
    assert not rd.is_revoked_ext(E.mh("xeq2"))


# ============================================================================ v7 rules (C6)
class MemState:
    """persisted state as JSON (a deep copy at every save, like the MAC'd file)."""

    def __init__(self, data=None):
        self.status, self.data = "ok", json.loads(json.dumps(data or {}))

    def save(self, data, important=True):
        self.data = json.loads(json.dumps(data))


def test_v7_a3_observed_via_mismatch_raises_the_floor(E):
    """A3: the active record seen on the MISMATCH path (another manifest queried) raises the per-track floor; a
    k-signed, never-seen record with a lower version activated later is refused, also after a restart."""
    gw = E.gw("v7a3m")
    t = own_track(gw)
    E.reg_own(gw, 1, E.mh("m1"))
    st = MemState()
    rd = E.rd(state=st)
    assert code(rd, gw, E.mh("m1")) == 0
    E.reg_own(gw, 2, E.mh("m2"))
    assert code(rd, gw, E.mh("m-unknown")) == 2                   # MISMATCH: the v2 record is observed
    assert rd.floors[t.hex()] == 2
    E.forge(951, t, E.mh("m3"), 1)                                 # k-signed, version 1 < floor 2
    rej(lambda: rd.verify(gw, E.mh("m3")), ROLLBACK, "observed before")
    rej(lambda: E.rd(state=MemState(st.data)).verify(gw, E.mh("m3")), ROLLBACK, "observed before")
    assert code(E.rd(), gw, E.mh("m3")) == 0                       # a fresh gateway has no floor (stated limit)


def test_v7_a3_superseded_release_refused_at_equal_version(E):
    """A3: A (v3) -> B (v3, k-signed) -> A again: the floor (3) does not stop A, the superseded set does (also after a
    restart: the set is persisted)."""
    gw = E.gw("v7a3s")
    t = own_track(gw)
    E.reg_own(gw, 3, E.mh("sA"))
    rid_a = int(E.R.view("activeRelease", t))
    st = MemState()
    rd = E.rd(state=st)
    assert code(rd, gw, E.mh("sA")) == 0
    E.forge(952, t, E.mh("sB"), 3)
    assert code(rd, gw, E.mh("sB")) == 0
    E.F.activate(t, rid_a)
    E.F.mine()
    rej(lambda: rd.verify(gw, E.mh("sA")), ROLLBACK, "superseded")
    rej(lambda: E.rd(state=MemState(st.data)).verify(gw, E.mh("sA")), ROLLBACK, "superseded")


def test_v7_a3_unsigned_active_record_does_not_raise_the_floor(E):
    """A3: the observed active record is VERIFIED (k signatures) before it raises the floor; an unsigned one is
    refused instead of answering NOT_ACTIVE, and the floor stays."""
    gw = E.gw("v7a3u")
    t = own_track(gw)
    E.reg_own(gw, 1, E.mh("u1"))
    rd = E.rd()
    assert code(rd, gw, E.mh("u1")) == 0
    E.forge(953, t, E.mh("u9"), 9, signers=E.A[:1])
    rej(lambda: rd.verify(gw, E.mh("u1")), SIG_INV, "1 valid")
    assert rd.floors[t.hex()] == 1


def test_v7_a4_reanchor_monotonic(E):
    A = E.A
    gw = E.gw("ra7")
    E.reg_own(gw, 1, E.mh("ra7"))
    rd = E.rd()
    assert code(rd, gw, E.mh("ra7")) == 0
    t = int(time.time())
    n1 = int(E.ch.w3.eth.block_number)
    assert rd.reanchor(reanchor_doc(E, A[:2], seq=1, issued=t))[0] == "reanchor"
    rej(lambda: rd.reanchor(reanchor_doc(E, A[:2], seq=1, issued=t)), "REANCHOR_REPLAY")              # same doc
    E.F.mine()
    rej(lambda: rd.reanchor(reanchor_doc(E, A[:2], seq=1, issued=t)), "REANCHOR_REPLAY")              # equal seq
    rej(lambda: rd.reanchor(reanchor_doc(E, A[:2], seq=2, issued=t, number=n1)), "REANCHOR_REPLAY")   # equal ckpt
    rej(lambda: rd.reanchor(reanchor_doc(E, A[:2], seq=2, issued=t - 1)), "REANCHOR_REPLAY")          # older issue
    assert rd.reanchor(reanchor_doc(E, A[:2], seq=2, issued=t))[0] == "reanchor"                      # equal issue
    E.F.mine()
    assert rd.reanchor(reanchor_doc(E, A[:2], seq=9, issued=t + 5))[0] == "reanchor"                  # seq gap ok
    assert (rd.reanchor_seq, rd.reanchor_issued, rd.reanchors) == (9, t + 5, 3)
    E.F.mine()
    doc = reanchor_doc(E, A[:2], seq=10, issued=t + 6)
    del doc["body"]["seq"]
    rej(lambda: rd.reanchor(doc), ANCHOR_INV, "malformed")                                            # no seq
    rej(lambda: rd.reanchor(reanchor_doc(E, A[:2], seq=10, issued=t + 6, schema="p4-reanchor/6")), ANCHOR_INV,
        "schema")                                                                                     # v6 format
    assert code(rd, gw, E.mh("ra7")) == 0


def test_v7_a4_anchor_checkpoint_is_the_first_floor(E):
    blk0 = E.ch.w3.eth.get_block("latest")
    E.F.mine()
    blk = E.ch.w3.eth.get_block("latest")
    body = dict(E.body, checkpoint={"number": int(blk["number"]), "hash": "0x" + bytes(blk["hash"]).hex(),
                                    "timestamp": int(blk["timestamp"])})
    rd = E.rd(LC.make_anchor(body, E.A[:2]))
    rej(lambda: rd.reanchor(reanchor_doc(E, E.A[:2], seq=1, number=int(blk0["number"]))), "REANCHOR_REPLAY")
    rej(lambda: rd.reanchor(reanchor_doc(E, E.A[:2], seq=1, number=int(blk["number"]))), "REANCHOR_REPLAY")
    E.F.mine()
    assert rd.reanchor(reanchor_doc(E, E.A[:2], seq=1))[0] == "reanchor"


def test_v7_a4_reanchor_floors_survive_restart(E):
    A = E.A
    st = MemState()
    rd = E.rd(state=st)
    t = int(time.time())
    n1 = int(E.ch.w3.eth.block_number)
    assert rd.reanchor(reanchor_doc(E, A[:2], seq=5, issued=t))[0] == "reanchor"
    E.F.mine()
    r2 = E.rd(state=MemState(st.data))
    assert (r2.reanchor_seq, r2.reanchor_ckpt_n, r2.reanchor_issued) == (5, n1, t)
    rej(lambda: r2.reanchor(reanchor_doc(E, A[:2], seq=4, issued=t + 1)), "REANCHOR_REPLAY")
    rej(lambda: r2.reanchor(reanchor_doc(E, A[:2], seq=6, issued=t + 1, number=n1)), "REANCHOR_REPLAY")
    rej(lambda: r2.reanchor(reanchor_doc(E, A[:2], seq=6, issued=t - 1)), "REANCHOR_REPLAY")
    assert r2.reanchor(reanchor_doc(E, A[:2], seq=6, issued=t))[0] == "reanchor"


def test_v7_a9_push_epoch_field(E):
    gw = E.gw("a9f")
    E.reg_own(gw, 1, E.mh("a9f"))
    rd = E.rd()
    assert code(rd, gw, E.mh("a9f")) == 0
    b = E.R.revoke_bundle(E.A[:2], E.mh("a9f"))
    base = {"type": "revocation", "mh": E.mh("a9f").hex(), "reason": b["reason"].hex(), "epoch": 0,
            "deadline": b["deadline"], "nonce": b["nonce"], "sigs": ["0x" + s.hex() for s in b["sigs"]]}
    for ep in ("x", None, [1]):
        rej(lambda: rd.accept_external(dict(base, epoch=ep)), SIG_INV, "malformed: epoch")
    rej(lambda: rd.accept_external(dict(base, epoch=1)), SIG_INV, "current verified epoch")      # future epoch
    assert rd.accept_external(base)[0] == "revocation"
    assert code(rd, gw, E.mh("a9f")) == 4


def a10_reader(E, issued, age, clock, state=None):
    return E.rd(LC.make_anchor(dict(E.body, issued_at=issued), E.A[:2]), max_anchor_age_s=age,
                wall=lambda: clock["t"], state=state)


def test_v7_a10_age_bound_boundary_head_time_and_restore(E):
    gw, mh = E.gw("a10"), E.mh("a10")
    E.reg_own(gw, 1, mh)
    X = E.head_ts()
    clock = {"t": float(X + 100)}
    st = MemState()
    rd = a10_reader(E, X, 100, clock, st)
    assert code(rd, gw, mh) == 0                                   # age == bound (wall clock): accepted
    clock["t"] = float(X + 101)
    rej(lambda: rd.verify(gw, mh), "ANCHOR_STALE")                 # 101 > 100
    clock["t"] = float(X + 10)
    before = (rd.ckpt, rd.ckpt_ts, rd.max_block, rd.max_block_ts)
    E.ch.time_travel(X + 150)                                      # the confirmed head is 150 s after the trust
    rej(lambda: rd.verify(gw, mh), "ANCHOR_STALE")                 # head time counts, not only the wall clock
    assert (rd.ckpt, rd.ckpt_ts, rd.max_block, rd.max_block_ts) == before      # the refused sync is undone
    assert st.data["ckpt_number"] == before[0][0] and st.data["max_block_ts"] == before[3]


def test_v7_a10_trust_from_own_checkpoint_and_reanchor(E):
    gw, mh = E.gw("a10t"), E.mh("a10t")
    E.reg_own(gw, 1, mh)
    X = E.head_ts()
    E.ch.time_travel(X + 50)
    clock = {"t": float(X + 50)}
    st = MemState()
    rd = a10_reader(E, X, 100, clock, st)
    assert code(rd, gw, mh) == 0
    clock["t"] = float(X + 120)
    assert code(rd, gw, mh) == 0                                   # trust = own checkpoint time (X + 50): age 70
    clock["t"] = float(X + 200)
    rej(lambda: rd.verify(gw, mh), "ANCHOR_STALE")
    E.F.mine()
    assert rd.reanchor(reanchor_doc(E, E.A[:2], seq=1, issued=X + 190))[0] == "reanchor"
    assert code(rd, gw, mh) == 0                                   # trust from the re-anchor's issued_at
    r2 = a10_reader(E, X, 100, clock, MemState(st.data))
    assert code(r2, gw, mh) == 0                                   # ... restored after a restart


def test_v7_a11_untyped_exception_becomes_malformed_response(E):
    gw = E.gw("a11")
    E.reg_own(gw, 1, E.mh("a11"))
    rd = E.rd()
    assert code(rd, gw, E.mh("a11")) == 0

    def boom(T, g, m):
        raise KeyError("lying node")
    rd._verify_at = boom
    rej(lambda: rd.verify(gw, E.mh("a11-x")), "MALFORMED_RESPONSE", "KeyError")
    assert rd.events[-1][0] == "MALFORMED_RESPONSE"

    def typed(T, g, m):
        raise LC.ReadError("PROOF_INVALID", "typed")
    rd._verify_at = typed
    rej(lambda: rd.verify(gw, E.mh("a11-y")), "PROOF_INVALID", "typed")
    del rd._verify_at
    assert code(rd, gw, E.mh("a11")) == 0


# ============================================================================ added after the DEV mutation run (C7)
def test_v7_a3_observation_persisted_at_once_with_rate_limited_state(E, tmp_path):
    """kills V61: the floor raised by an OBSERVED record is written at once (important save), not only by the
    rate-limited per-answer save (real MAC'd state file, persist_min_s = 1 h; restart = a new reader on the file)."""
    from lightclient_v6 import MacStateV6
    key, path = b"k" * 32, tmp_path / "reader_state.json"
    gw = E.gw("v7p")
    t = own_track(gw)
    E.reg_own(gw, 1, E.mh("p1"))
    rd = E.rd(state=MacStateV6(path, key, "lc", persist_min_s=3600))
    assert code(rd, gw, E.mh("p1")) == 0
    E.reg_own(gw, 2, E.mh("p2"))
    assert code(rd, gw, E.mh("p-unknown")) == 2                    # v2 observed: floor 2
    r2 = E.rd(state=MacStateV6(path, key, "lc", persist_min_s=3600))
    assert r2.floors.get(t.hex()) == 2
    E.forge(961, t, E.mh("p3"), 1)
    rej(lambda: r2.verify(gw, E.mh("p3")), ROLLBACK, "observed before")


def test_v7_a3_tracked_active_record_survives_restart(E):
    """kills V63 / V65: after a restart the reader still knows which record it last saw active, so a switch A -> B
    seen only by the restarted reader marks A superseded (A back at the same version: ROLLBACK)."""
    gw = E.gw("v7ta")
    t = own_track(gw)
    E.reg_own(gw, 3, E.mh("tA"))
    rid_a = int(E.R.view("activeRelease", t))
    st = MemState()
    rd = E.rd(state=st)
    assert code(rd, gw, E.mh("tA")) == 0
    r2 = E.rd(state=MemState(st.data))
    E.forge(962, t, E.mh("tB"), 3)
    assert code(r2, gw, E.mh("tB")) == 0
    E.F.activate(t, rid_a)
    E.F.mine()
    rej(lambda: r2.verify(gw, E.mh("tA")), ROLLBACK, "superseded")


def test_v7_active_record_without_release_of_entry(E):
    """kills V76: the queried manifest IS the active record's manifest but releaseOf has no entry (the sealers wrote
    only activeRelease): the reader recomputes the contract's verify() (id = activeId) -> OK, as the contract."""
    gw = E.gw("v7ro")
    t = own_track(gw)
    E.reg_own(gw, 1, E.mh("ro1"))
    E.forge(963, t, E.mh("ro2"), 2, activate=False, mine=False)
    E.F.activate(t, 963)
    E.F.mine()
    assert E.R.verify(gw, E.mh("ro2"), E.now())["code"] == 0
    assert code(E.rd(), gw, E.mh("ro2")) == 0


def test_a2_unrecoverable_signature_words_ignored(E):
    """kills P35: a stored word pair that cannot be recovered (r = 0) counts as no signature (typed handling, no
    exception); the k valid signatures next to it still make the quorum."""
    gw = E.gw("v7w")
    t = own_track(gw)
    E.reg_own(gw, 1, E.mh("w1"))
    dl, exp = E.now() + 3600, E.now() + TTL
    good = sign_action(E.A[:2], E.ch.chain_id, E.R.address, K["Release"], payload_release(t, 2, E.mh("w2"), exp), 0,
                       dl, 50_964)
    E.forge(964, t, E.mh("w2"), 2, words=[b"\0" * 32, b"\0" * 31 + b"\1"] + good, nonce=50_964, deadline=dl,
            expires=exp)
    assert code(E.rd(), gw, E.mh("w2")) == 0
