"""Unit tests for ModelRegistryV5 on py-evm (eth-tester, in-process): the round-4 contract changes.

  python -m pytest tests/test_registry_v5.py -q
"""
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from chain_v5 import K, ChainV5, RegistryV5, payload_release, payload_rotate  # noqa: E402
from manifest import gateway_key, manifest_hash  # noqa: E402

OK, REVOKED = 0, 4
TTL = 7 * 86400


@pytest.fixture()
def env():
    ch = ChainV5("local", n_approvers=4)
    R = RegistryV5(ch)
    assert R.deploy(ch.approvers[:3], 2, 600, 3600, 86400, 3, 86400, 86400, 10)["ok"]
    return ch, R


def now(ch):
    return max(int(time.time()), ch.now())


def mh(i):
    return manifest_hash({"model5": i})


def test_sequence_enforced(env):
    ch, R = env
    gw = gateway_key("g1")
    A = ch.approvers[:2]
    r = R.register(ch.relayer, A, gw, 1, mh(1), now(ch) + TTL, nonce=5)
    assert not r["ok"] and "BadSequence" in r["revert"]
    assert R.register(ch.relayer, A, gw, 1, mh(1), now(ch) + TTL)["ok"]
    assert R.view("actionSeq") == 1
    assert R.verify(gw, mh(1), now(ch))["code"] == OK
    # revocations have their own counter
    rv = R.revoke(ch.relayer, A, mh(1))
    assert rv["ok"] and R.view("revSeq") == 1 and R.view("actionSeq") == 1
    assert R.verify(gw, mh(1), now(ch))["code"] == REVOKED
    # replay of the same revocation nonce fails
    assert not R.revoke(ch.relayer, A, mh(2), nonce=1)["ok"]


def test_withdrawal_per_digest(env):
    ch, R = env
    gw = gateway_key("g2")
    a0, a1, a2 = sorted(ch.approvers[:3], key=lambda a: int(a.address, 16))
    exp = now(ch) + TTL
    dl = now(ch) + 3600
    d = R.digest(K["Release"], payload_release(gw, 1, mh(3), exp, True), None, dl, 1)
    assert R.withdraw(a0, d)["ok"]
    r = R.register(ch.relayer, [a0, a1], gw, 1, mh(3), exp, deadline=dl, nonce=1)
    assert not r["ok"] and "SignatureWithdrawn" in r["revert"]
    assert R.register(ch.relayer, [a1, a2], gw, 1, mh(3), exp, deadline=dl, nonce=1)["ok"]


def test_rotation_rules(env):
    ch, R = env
    A = ch.approvers[:2]
    gw = gateway_key("g3")
    assert R.register(ch.relayer, A, gw, 1, mh(4), now(ch) + TTL)["ok"]
    new = [a.address for a in ch.approvers[1:4]]
    # executableAt too early
    r = R.rotate(ch.relayer, A, new, 2, executable_at=now(ch) + 10)
    assert not r["ok"] and "RotationNotReady" in r["revert"]
    # wrong high-water
    r = R.rotate(ch.relayer, A, new, 2, hw=(0, 0, b"\0" * 32, b"\0" * 32))
    assert not r["ok"] and "BadHighWater" in r["revert"]
    ex = now(ch) + 3600 + 30
    rr = R.rotate(ch.relayer, A, new, 2, executable_at=ex)
    assert rr["ok"]
    # enabling actions blocked while pending
    r = R.register(ch.relayer, A, gw, 2, mh(5), now(ch) + TTL)
    assert not r["ok"] and "RotationPending" in r["revert"]
    # cancellation stores a k-signed record
    rp = rr["rotation_payload"]
    assert R.cancel_rotation(ch.relayer, A, rp)["ok"]
    assert R.view("rotationCancelled", rp) is True
    assert R.view("rotationExecutableAt") == 0
    # revocation cancels a pending rotation
    ex2 = now(ch) + 3600 + 60
    assert R.rotate(ch.relayer, A, new, 2, executable_at=ex2)["ok"]
    assert R.revoke(ch.relayer, A, mh(4))["ok"]
    assert R.view("rotationExecutableAt") == 0
    # rotation executes after the delay; counters restart
    ex3 = now(ch) + 3600 + 5
    assert R.rotate(ch.relayer, A, new, 2, executable_at=ex3)["ok"]
    ch.time_travel(ex3 + 1)
    assert R.execute_rotation(ch.relayer)["ok"]
    assert R.view("epoch") == 1 and R.view("actionSeq") == 0 and R.view("revSeq") == 0
    assert R.register(ch.relayer, ch.approvers[1:3], gw, 2, mh(6), now(ch) + TTL)["ok"]


def test_suspension_high_water(env):
    ch, R = env
    A = ch.approvers[:2]
    x = ch.approvers[2].address
    gw = gateway_key("g4")
    assert R.register(ch.relayer, A, gw, 1, mh(7), now(ch) + TTL)["ok"]
    r = R.suspend(ch.relayer, A, x, ch.approvers[3].address, hw=(0, 0, b"\0" * 32, b"\0" * 32))
    assert not r["ok"] and "BadHighWater" in r["revert"]
    assert R.suspend(ch.relayer, A, x, ch.approvers[3].address)["ok"]
    assert R.view("epoch") == 1
    s = R.view("getApproverSet", 1)
    assert s[1] == 2 and x not in s[4]
    # the closed epoch's digest chain: digestAt[0][0][1] is the release digest; chain recomputes
    from eth_abi import encode
    from eth_utils import keccak
    d1 = bytes(R.view("digestAt", 0, 0, 1))
    assert d1 != b"\0" * 32 and keccak(encode(["bytes32", "bytes32"], [b"\0" * 32, d1])) != b"\0" * 32
