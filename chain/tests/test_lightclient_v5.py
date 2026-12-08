"""Unit tests of the v5 reader (lightclient_v5.ProofReaderV5) on anvil, colluding sealers simulated by forged storage.
Development tests (pre-freeze); the pre-registered K cells and the property-based fuzzing are in harness_v5.py /
fuzz_reader_v5.py.
  python -m pytest tests/test_lightclient_v5.py -q
"""
import sys
import time
from pathlib import Path

import pytest
from eth_account import Account

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import lightclient_v5 as LC  # noqa: E402
from attacks_v5 import ForgerV5, sign_action  # noqa: E402
from chain_v5 import K, AnvilNode, ChainV5, RegistryV5, payload_release  # noqa: E402
from manifest import gateway_key, manifest_hash  # noqa: E402

TTL = 7 * 86400


@pytest.fixture()
def env():
    node = AnvilNode()
    ch = ChainV5("anvil", n_approvers=4, url=node.url)
    R = RegistryV5(ch)
    R.deploy(ch.approvers[:3], 2, 600, 4, 86400, 3, 86400, 86400, 10)
    yield node, ch, R
    node.stop()


def anchor(ch, R):
    art = R.ch.w3.eth.get_code(R.address)
    from eth_utils import keccak
    body = {"schema": "p4-trust-anchor/5", "backend": "ledger", "chain_id": ch.chain_id, "registry": R.address,
            "code_keccak": "0x" + keccak(bytes(art)).hex(), "sealers": [],
            "approvers": [a.address for a in ch.approvers[:3]], "k": 2, "checkpoint": None, "issued_at": 0}
    return LC.make_anchor(body, ch.approvers[:2])


def reader(node, ch, R, **kw):
    kw.setdefault("future_tolerance_s", 7 * 86400)   # anvil time travel / automine runs ahead of the wall clock
    return LC.ProofReaderV5(anchor(ch, R), node.url, mode="dev", confirmations=0, **kw)


def now(ch):
    return max(int(time.time()), ch.now())


def mh(i):
    return manifest_hash({"m5": i})


def code(rd, gw, m):
    return rd.verify(gw, m)["code"]


def rejects(rd, gw, m, sub=""):
    with pytest.raises(LC.ReadError) as e:
        rd.verify(gw, m)
    assert sub in str(e.value), str(e.value)
    return e.value


def test_anchor_checked(env):
    node, ch, R = env
    a = anchor(ch, R)
    a["sigs"] = a["sigs"][:1]
    with pytest.raises(LC.ReadError):
        LC.ProofReaderV5(a, node.url, mode="dev")
    a = anchor(ch, R)
    a["body"]["approvers"] = a["body"]["approvers"][:2]          # k == n
    with pytest.raises(LC.ReadError):
        LC.ProofReaderV5(a, node.url, mode="dev")


def test_honest_and_unsigned(env):
    node, ch, R = env
    A = ch.approvers[:2]
    gw = gateway_key("h1")
    assert R.register(ch.relayer, A, gw, 1, mh(1), now(ch) + TTL)["ok"]
    rd = reader(node, ch, R)
    assert code(rd, gw, mh(1)) == 0
    F = ForgerV5(ch.w3, R.address)
    F.release(99, gw, mh(2), 2, now(ch) + TTL, words=[])
    F.activate(gw, 99, mh(2))
    F.mine()
    rejects(rd, gw, mh(2), "SIGNATURE_INVALID")


def test_withdrawn_signature(env):
    node, ch, R = env
    A = sorted(ch.approvers[:3], key=lambda a: int(a.address, 16))
    gw = gateway_key("w1")
    rd = reader(node, ch, R)
    assert R.register(ch.relayer, A[:2], gw, 1, mh(3), now(ch) + TTL)["ok"]
    assert code(rd, gw, mh(3)) == 0
    # approvers A0, A1 sign release v2 (counter 2); A0 withdraws on chain; sealers install it with A0 + A2
    exp, dl = now(ch) + TTL, now(ch) + 3600
    ph = payload_release(gw, 2, mh(4), exp, True)
    d = LC.action_digest(ch.chain_id, R.address, K["Release"], ph, 0, dl, 2)
    assert R.withdraw(A[0], d)["ok"]
    F = ForgerV5(ch.w3, R.address)
    F.release(50, gw, mh(4), 2, exp, words=sign_action([A[0], A[2]], ch.chain_id, R.address, 1, ph, 0, dl, 2),
              deadline=dl, nonce=2)
    F.activate(gw, 50, mh(4))
    F.mine()
    rejects(rd, gw, mh(4), "withdrawn")
    # sealers also hide the on-chain withdrawal -> accepted (limit) ...
    F.hide_withdrawal(A[0].address, d)
    F.mine()
    rd2 = reader(node, ch, R)
    assert code(rd2, gw, mh(4)) == 0
    # ... unless the signed withdrawal reached the gateway over another channel
    rd3 = reader(node, ch, R)
    w = A[0].unsafe_sign_hash(__import__("eth_utils").keccak(
        LC.WITHDRAW_TAG + ch.chain_id.to_bytes(32, "big") + bytes.fromhex(R.address[2:]) + d)).signature
    rd3.accept_external({"type": "withdrawal", "signer": A[0].address, "digest": d.hex(), "sig": bytes(w).hex()})
    rejects(rd3, gw, mh(4), "withdrawn")


def test_expired_and_backdated(env):
    node, ch, R = env
    A = ch.approvers[:2]
    gw = gateway_key("e1")
    assert R.register(ch.relayer, A, gw, 1, mh(5), now(ch) + TTL)["ok"]
    rd = reader(node, ch, R)
    assert code(rd, gw, mh(5)) == 0
    F = ForgerV5(ch.w3, R.address)
    exp, dl = now(ch) + TTL, now(ch) - 100          # deadline already passed
    ph = payload_release(gw, 2, mh(6), exp, True)
    F.release(51, gw, mh(6), 2, exp, words=sign_action(A, ch.chain_id, R.address, 1, ph, 0, dl, 2), deadline=dl,
              nonce=2, recorded=now(ch))
    F.activate(gw, 51, mh(6))
    F.mine()
    rejects(rd, gw, mh(6), "expired")
    # deadline fine but recordedAt back-dated before the gateway's last view
    dl = now(ch) + 3600
    F.release(52, gw, mh(7), 3, exp, words=sign_action(A, ch.chain_id, R.address, 1,
                                                       payload_release(gw, 3, mh(7), exp, True), 0, dl, 2),
              deadline=dl, nonce=2, recorded=now(ch) - 3600)
    F.activate(gw, 52, mh(7))
    F.mine()
    rejects(rd, gw, mh(7), "last verified view")


def test_rotated_out_set(env):
    node, ch, R = env
    A = sorted(ch.approvers[:3], key=lambda a: int(a.address, 16))
    x, b = A[2], A[0]
    gw = gateway_key("r1")
    assert R.register(ch.relayer, A[:2], gw, 1, mh(8), now(ch) + TTL)["ok"]
    rd = reader(node, ch, R)
    assert code(rd, gw, mh(8)) == 0
    assert R.suspend(ch.relayer, [A[0], A[1]], x.address, ch.approvers[3].address)["ok"]
    assert code(rd, gw, mh(8)) == 0                    # old-epoch release stays valid (in the signed chain)
    assert code(reader(node, ch, R), gw, mh(8)) == 0   # also for a fresh gateway
    F = ForgerV5(ch.w3, R.address)
    exp, dl = now(ch) + TTL, now(ch) + 3600
    for nonce, sub in ((2, "high-water"), (1, "digest chain")):
        ph = payload_release(gw, 5, mh(9), exp, True)
        F.release(60 + nonce, gw, mh(9), 5, exp, words=sign_action([x, b], ch.chain_id, R.address, 1, ph, 0, dl,
                                                                   nonce), deadline=dl, nonce=nonce)
        F.activate(gw, 60 + nonce, mh(9))
        F.mine()
        rejects(reader(node, ch, R), gw, mh(9), sub)


def test_assignment_floor_and_reset(env):
    node, ch, R = env
    A = ch.approvers[:2]
    g = gateway_key("a1")
    tA, tB = gateway_key("trackA"), gateway_key("trackB")
    assert R.register(ch.relayer, A, tA, 1, mh(10), now(ch) + TTL)["ok"]
    assert R.register(ch.relayer, A, tB, 2, mh(11), now(ch) + TTL)["ok"]
    assert R.assign(ch.relayer, A, tA, [g])["ok"]
    rd = reader(node, ch, R)
    assert code(rd, g, mh(10)) == 0
    assert R.assign(ch.relayer, A, tB, [g])["ok"]
    assert code(rd, g, mh(11)) == 0
    F = ForgerV5(ch.w3, R.address)
    # copy the OLD signed assignment (id 1, track A) into a fresh high slot and point the gateway at it
    L = F.L
    src, dst = L.mslot("assignments", 1), L.mslot("assignments", 77)
    for f in ("track", "gateways"):
        F.put(dst + L.asg[f][0], F.get(src + L.asg[f][0]))
    F.put(L.arr(dst + L.asg["gateways"][0], 0), F.get(L.arr(src + L.asg["gateways"][0], 0)))
    F.copy_auth(src + L.asg["auth"][0], dst + L.asg["auth"][0])
    F.track_of(g, tA, 77)
    F.mine()
    rejects(rd, g, mh(10), "ROLLBACK")
    F.track_of(g, b"\0" * 32, 0)
    F.mine()
    rejects(rd, g, mh(10), "trackOf reset")


def test_rotation_delay_cancel_and_kn(env):
    node, ch, R = env
    A = ch.approvers[:2]
    gw = gateway_key("rot1")
    assert R.register(ch.relayer, A, gw, 1, mh(12), now(ch) + TTL)["ok"]
    rd = reader(node, ch, R)
    assert code(rd, gw, mh(12)) == 0
    new = [a.address for a in ch.approvers[1:4]]
    ex, dl = now(ch) + 3600, now(ch) + 7200
    hwv = R.hw()
    rr = R.rotate(ch.relayer, A, new, 2, executable_at=ex, deadline=dl)
    assert rr["ok"]
    rp = rr["rotation_payload"]
    F = ForgerV5(ch.w3, R.address)
    F.set_epoch(1)                                     # sealers adopt the pending rotation early
    F.mine()
    rejects(rd, gw, mh(12), "executableAt")
    F.set_epoch(0)
    F.mine()
    assert R.cancel_rotation(ch.relayer, A, rp)["ok"]
    ch.time_travel(ex + 10)
    words = sign_action(A, ch.chain_id, R.address, K["Rotate"], rp, 0, dl, 2)
    F.approver_set(1, new, 2, words=words, executable_at=ex, hw_a=1, deadline=dl, chain_a=hwv[2])   # resurrect after its delay
    F.mine()
    rejects(reader(node, ch, R), gw, mh(12), "cancelled")
    F.hide_rotation_cancel(rp)
    F.mine()
    assert code(reader(node, ch, R), gw, mh(12)) == 0  # LIMIT: hidden cancellation, resurrected rotation adopted
    rd3 = reader(node, ch, R)
    cb = R.bundle(A, K["CancelRotation"], __import__("chain_v5").payload_cancel_rotation(rp), epoch=0, nonce=3)
    rd3.accept_external({"type": "rotation_cancel", "rotation_payload": "0x" + rp.hex(), "epoch": 0,
                         "deadline": cb["deadline"], "nonce": cb["nonce"], "sigs": [x.hex() for x in cb["sigs"]]})
    rejects(rd3, gw, mh(12), "cancelled")
    # forged k == n set record
    F.approver_set(1, new[:2], 2, words=words, executable_at=ex, hw_a=1, deadline=dl, chain_a=hwv[2])
    F.mine()
    rejects(reader(node, ch, R), gw, mh(12), "n=2")


def test_external_revocation(env):
    node, ch, R = env
    A = ch.approvers[:2]
    gw = gateway_key("x1")
    assert R.register(ch.relayer, A, gw, 1, mh(13), now(ch) + TTL)["ok"]
    rd = reader(node, ch, R)
    assert code(rd, gw, mh(13)) == 0
    b = R.revoke_bundle(A, mh(13))                     # signed but never relayed (sealers censor it)
    rd.accept_external({"type": "revocation", "mh": mh(13).hex(), "reason": b["reason"].hex(), "epoch": b["epoch"],
                        "deadline": b["deadline"], "nonce": b["nonce"], "sigs": [s.hex() for s in b["sigs"]],
                        "via": "push"})
    assert code(rd, gw, mh(13)) == 4
    bad = dict(b)
    with pytest.raises(LC.ReadError):
        rd.accept_external({"type": "revocation", "mh": mh(14).hex(), "reason": b["reason"].hex(), "epoch": 0,
                            "deadline": b["deadline"], "nonce": 1, "sigs": [s.hex() for s in bad["sigs"]]})
    assert Account
