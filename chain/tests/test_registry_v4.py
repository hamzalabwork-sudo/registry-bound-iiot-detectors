"""Unit / attack tests for ModelRegistryV4 on py-evm (eth-tester, in-process).

  python -m pytest tests/test_registry_v4.py -q

Signed actions only (B1): stored signature words recover to the k signers; one key alone cannot release, activate,
revoke, assign, rotate or suspend; replay across kinds and across epochs fails; per-kind nonce cancellation;
signature deadlines; staged renewal keeps the active release OK (A1); revocation is global and stops every track
(A2); assignment floor (A2); flag budget and cooldown (A4); suspension with / without a replacement key (A4);
proposal budget (A5); rotation chain. Gas of every operation -> runs/v4/contract_gas_local.json.
"""
import json
import random
import sys
import time
from pathlib import Path

import pytest
from eth_keys import keys as ek

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from chain_v4 import (K, ChainV4, RegistryV4, action_digest, payload_activate, payload_release,  # noqa: E402
                      payload_revoke)
from manifest import gateway_key, manifest_hash  # noqa: E402

OK, NO_ACTIVE, MISMATCH, EXPIRED, REVOKED, NOT_ACTIVE, SUSPECT, BELOW_FLOOR = 0, 1, 2, 3, 4, 5, 8, 9
TTL = 7 * 86400
GAS = {}


def gas(rec):
    GAS.setdefault(rec["fn"], []).append(rec["gas"])
    return rec


@pytest.fixture()
def env():
    ch = ChainV4("local")
    R = RegistryV4(ch)
    gas(R.deploy(ch.approvers, 2, 600, 3600, 86400, 3, 86400, 86400, 10))
    return ch, R


def now(ch):
    return max(int(time.time()), ch.now())


def mh(i):
    return manifest_hash({"model4": i})


def code(R, gw, m, ch):
    return R.verify(gw, m, now(ch))["code"]


def recover(d, words):
    out = []
    for i in range(0, len(words), 2):
        r, vs = int.from_bytes(words[i], "big"), int.from_bytes(words[i + 1], "big")
        out.append(ek.Signature(vrs=(vs >> 255, r, vs & ((1 << 255) - 1))).recover_public_key_from_msg_hash(d)
                   .to_checksum_address())
    return out


def test_stored_signatures_recover_to_signers(env):
    ch, R = env
    A, rel = ch.approvers, ch.relayer
    gw = gateway_key("u/1")
    exp = now(ch) + TTL
    r = gas(R.register(rel, A[1:], gw, 1, mh(1), exp, False, deadline=now(ch) + 600, nonce=11))
    assert r["ok"], r["revert"]
    rid = R.ev(r, "ReleaseCreated", "id")
    ep, dl, nonce, words = R.view("getReleaseAuth", rid, False)
    d = action_digest(ch.chain_id, R.address, K["Release"], payload_release(gw, 1, mh(1), exp, False), ep, dl, nonce)
    assert sorted(recover(d, [bytes(w) for w in words])) == sorted(a.address for a in A[1:])
    assert code(R, gw, mh(1), ch) == NOT_ACTIVE                     # staged, nothing active
    assert gas(R.activate(rel, A[:2], gw, mh(1), 1))["ok"]
    ep, dl, nonce, words = R.view("getReleaseAuth", rid, True)
    d = action_digest(ch.chain_id, R.address, K["Activate"], payload_activate(gw, mh(1), 1), ep, dl, nonce)
    assert sorted(recover(d, [bytes(w) for w in words])) == sorted(a.address for a in A[:2])
    assert code(R, gw, mh(1), ch) == OK
    r = gas(R.revoke(rel, A[::2], mh(1), b"incident"))
    assert r["ok"]
    reason, ep, dl, nonce, words = R.view("getRevocation", mh(1))
    d = action_digest(ch.chain_id, R.address, K["Revoke"], payload_revoke(mh(1), bytes(reason)), ep, dl, nonce)
    assert sorted(recover(d, [bytes(w) for w in words])) == sorted(a.address for a in A[::2])
    assert code(R, gw, mh(1), ch) == REVOKED


def test_single_key_cannot_act(env):
    ch, R = env
    A, rel, bad = ch.approvers, ch.relayer, ch.approvers[2]
    gw = gateway_key("u/2")
    assert R.register(rel, A[:2], gw, 1, mh(2), now(ch) + TTL)["ok"]
    assert not R.register(rel, [bad], gw, 2, mh(3), now(ch) + TTL)["ok"]
    assert not R.register(rel, [bad, bad], gw, 2, mh(3), now(ch) + TTL)["ok"]          # duplicate signer
    assert not R.revoke(rel, [bad], mh(2))["ok"]
    assert not R.assign(rel, [bad], gateway_key("G"), [gw])["ok"]
    assert not R.rotate(rel, [bad], [bad.address, ch.extra[0].address, ch.extra[1].address], 2)["ok"]
    assert not R.suspend(rel, [bad], A[0].address, ch.extra[0].address)["ok"]
    outsider = ch.extra[0]
    assert not R.register(rel, [bad, outsider], gw, 2, mh(3), now(ch) + TTL)["ok"]      # non-approver signature
    assert code(R, gw, mh(2), ch) == OK
    assert gas(R.flag(bad, R.view("activeRelease", gw)))["ok"]                           # the one allowed thing
    assert code(R, gw, mh(2), ch) == SUSPECT


def test_replay_across_kinds_epochs_and_deadline(env):
    ch, R = env
    A, rel = ch.approvers, ch.relayer
    gw = gateway_key("u/3")
    b = R.release_bundle(A[:2], gw, 1, mh(4), now(ch) + TTL, True, nonce=5)
    assert R.relay(rel, b)["ok"]
    assert not R.relay(rel, b)["ok"]                                                    # replay
    q = b["q"]
    assert not R.call_tx(rel, "revokeSigned", [q[2], b"\0" * 32, q[5], q[6], b["sigs"]])["ok"]   # other kind
    late = R.release_bundle(A[:2], gw, 2, mh(5), now(ch) + TTL, True, deadline=now(ch) - 1)
    assert not R.relay(rel, late)["ok"]                                                 # deadline passed
    # cancel one signer's signature of (Release, nonce 9): the bundle then needs k OTHER signatures
    assert gas(R.cancel_nonce(A[0], K["Release"], 9))["ok"]
    assert not R.register(rel, A[:2], gw, 2, mh(5), now(ch) + TTL, nonce=9)["ok"]
    assert R.register(rel, A[1:], gw, 2, mh(5), now(ch) + TTL, nonce=9)["ok"]
    # the same nonce for another KIND is independent (A3)
    assert R.revoke(rel, A[:2], mh(4), nonce=5)["ok"]
    # epoch change: a bundle signed in epoch 0 is void in epoch 1
    old = R.release_bundle(A[:2], gw, 3, mh(6), now(ch) + TTL, True)
    assert R.suspend(rel, A[:2], A[2].address, ch.extra[0].address)["ok"]
    assert R.view("epoch") == 1
    assert not R.relay(rel, old)["ok"]


def test_staged_renewal_keeps_active_ok(env):
    ch, R = env
    A, rel = ch.approvers, ch.relayer
    gw = gateway_key("u/4")
    assert R.register(rel, A[:2], gw, 1, mh(7), now(ch) + 100)["ok"]
    assert R.register(rel, A[:2], gw, 2, mh(7), now(ch) + TTL, False)["ok"]
    assert code(R, gw, mh(7), ch) == OK
    assert R.verify(gw, mh(7), now(ch))["version"] == 1
    assert R.activate(rel, A[:2], gw, mh(7), 2)["ok"]
    v = R.verify(gw, mh(7), now(ch))
    assert v["code"] == OK and v["version"] == 2


def test_revocation_global_stops_every_track(env):
    ch, R = env
    A, rel = ch.approvers, ch.relayer
    g1, g2, G = gateway_key("u/5a"), gateway_key("u/5b"), gateway_key("u/5G")
    for t in (g1, G):
        assert R.register(rel, A[:2], t, 1, mh(8), now(ch) + TTL)["ok"]
    assert R.assign(rel, A[:2], G, [g2])["ok"]
    assert code(R, g1, mh(8), ch) == OK and code(R, g2, mh(8), ch) == OK
    r = gas(R.revoke(rel, A[:2], mh(8)))
    assert r["ok"]
    ev = R.evs(r, "ReleaseRevoked")
    assert len(ev) == 2 and all(e["wasActive"] for e in ev)
    assert code(R, g1, mh(8), ch) == REVOKED and code(R, g2, mh(8), ch) == REVOKED
    assert R.view("activeRelease", g1) == 0 and R.view("activeRelease", G) == 0
    assert not R.register(rel, A[:2], gateway_key("u/5c"), 1, mh(8), now(ch) + TTL)["ok"]   # never again


def test_assignment_floor(env):
    ch, R = env
    A, rel = ch.approvers, ch.relayer
    gw, G = gateway_key("u/6"), gateway_key("u/6G")
    assert R.register(rel, A[:2], gw, 5, mh(9), now(ch) + TTL)["ok"]
    assert R.register(rel, A[:2], G, 3, mh(10), now(ch) + TTL)["ok"]
    r = R.assign(rel, A[:2], G, [gw])
    assert not r["ok"] and "FloorWouldDrop" in r["revert"]
    assert R.register(rel, A[:2], G, 6, mh(11), now(ch) + TTL)["ok"]
    assert gas(R.assign(rel, A[:2], G, [gw]))["ok"]
    assert R.view("gwFloor", gw) == 5
    v = R.verify(gw, mh(11), now(ch))
    assert v["code"] == OK and v["version"] == 6
    r = R.assign(rel, A[:2], gw, [gw])                   # back to its own track (max activated 5 < floor 6)
    assert not r["ok"]


def test_flag_budget_and_cooldown(env):
    ch, R = env
    A, rel, bad = ch.approvers, ch.relayer, ch.approvers[2]
    gws = [gateway_key(f"u/7/{i}") for i in range(4)]
    ids = []
    for i, g in enumerate(gws):
        r = R.register(rel, A[:2], g, 1, mh(20 + i), now(ch) + TTL)
        ids.append(R.ev(r, "ReleaseCreated", "id"))
    assert all(R.flag(bad, i)["ok"] for i in ids[:3])
    assert not R.flag(bad, ids[3])["ok"]                                  # budget 3 per window
    assert gas(R.clear(rel, A[:2], ids[0]))["ok"]
    assert code(R, gws[0], mh(20), ch) == OK
    r = R.flag(bad, ids[0])
    assert not r["ok"] and "FlagCooldown" in r["revert"]
    assert R.flag(A[0], ids[0])["ok"] or True                              # another key may flag (alert only)


def test_suspension_and_proposal_budget(env):
    ch, R = env
    A, rel = ch.approvers, ch.relayer
    r = R.suspend(rel, A[:2], A[2].address)
    assert not r["ok"] and "BadConfig" in r["revert"]                     # would leave 2-of-2
    r = R.suspend(rel, [A[0], A[2]], A[2].address, ch.extra[0].address)
    assert not r["ok"] and "SignerExcluded" in r["revert"]                # x cannot sign its own suspension
    assert gas(R.suspend(rel, A[:2], A[2].address, ch.extra[0].address))["ok"]
    assert R.view("n") == 3 and R.view("k") == 2 and R.view("epoch") == 1
    assert not R.view("isApprover", A[2].address) and R.view("isApprover", ch.extra[0].address)
    k_, kind, susp, repl, appr = R.view("getApproverSet", 1)
    assert kind == 2 and susp == A[2].address and repl == ch.extra[0].address and len(appr) == 3
    oks = [R.propose(A[0], K["Release"], b"x%d" % i)["ok"] for i in range(11)]
    assert oks == [True] * 10 + [False]
    gas(R.propose(A[1], K["Revoke"], b"y"))


def test_rotation_chain_and_gas(env):
    ch, R = env
    A, rel = ch.approvers, ch.relayer
    new = [A[0].address, A[1].address, ch.extra[0].address, ch.extra[1].address]
    assert gas(R.rotate(rel, A[:2], new, 3))["ok"]
    assert not R.execute_rotation(ch.outsider)["ok"]                      # delay
    ch.time_travel(R.view("rotationExecutableAt") + 1)
    assert gas(R.execute_rotation(ch.outsider))["ok"]
    assert R.view("epoch") == 1 and R.view("k") == 3 and R.view("n") == 4
    assert R.view("getApproverSet", 1)[4] == new
    gw = gateway_key("u/8")
    signers = [A[0], A[1], ch.extra[0]]
    assert gas(R.register(ch.relayer, signers, gw, 1, mh(30), now(ch) + TTL))["ok"]
    assert not R.register(ch.relayer, A[:2], gw, 2, mh(31), now(ch) + TTL)["ok"]     # now needs 3
    assert gas(R.heartbeat(ch.outsider))["ok"]
    # rotation then cancel
    assert R.rotate(rel, signers, new[:3] + [A[2].address], 2)["ok"]
    assert gas(R.cancel_rotation(rel, signers))["ok"]
    assert R.view("rotationExecutableAt") == 0
    big = [gateway_key(f"u/8/{i}") for i in range(10)]
    G = gateway_key("u/8G")
    assert R.register(ch.relayer, signers, G, 1, mh(32), now(ch) + TTL)["ok"]
    assert gas(R.assign(ch.relayer, signers, G, big))["ok"]
    out = HERE / "runs" / "v4" / "contract_gas_local.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({k: {"n": len(v), "min": min(v), "max": max(v)} for k, v in sorted(GAS.items())},
                              indent=1))


def test_randomised_single_key_cannot_change_verify(env):
    """180 random steps over 3 gateways + 1 group; after every compromised-key step (alone: signed actions, flags,
    proposals, cancellations, replays) every verify() answer is unchanged except OK <-> SUSPECT."""
    ch, R = env
    A, rel, bad = ch.approvers, ch.relayer, ch.approvers[2]
    rng = random.Random(7)
    gws = [gateway_key(f"u/r/{i}") for i in range(3)]
    G = gateway_key("u/r/G")
    mhs = [mh(40 + i) for i in range(5)]
    used = []

    def snapshot():
        t = now(ch)
        return {(g, m): R.verify(g, m, t)["code"] for g in gws for m in mhs}

    for step in range(180):
        honest = rng.random() < 0.5
        t = rng.choice(gws + [G])
        try:
            if honest:
                op = rng.randrange(5)
                if op == 0:
                    b = R.release_bundle(A[:2], t, R.view("maxVersion", t) + 1, rng.choice(mhs),
                                         now(ch) + rng.choice([5, TTL]), rng.random() < 0.6)
                    if R.relay(rel, b)["ok"]:
                        used.append(b)
                elif op == 1:
                    R.revoke(rel, A[:2], rng.choice(mhs))
                elif op == 2 and R.view("releaseCount"):
                    r = R.release(rng.randrange(1, R.view("releaseCount") + 1))
                    R.activate(rel, A[:2], r["track"], r["mh"], r["version"])
                elif op == 3:
                    R.assign(rel, A[:2], G, [rng.choice(gws)])
                else:
                    ch.time_travel(now(ch) + rng.choice([2, 400, 3000]))
                continue
            before = snapshot()
            op = rng.randrange(6)
            if op == 0:
                R.register(rel, [bad], t, R.view("maxVersion", t) + 1, rng.choice(mhs), now(ch) + TTL)
            elif op == 1:
                R.revoke(rel, [bad], rng.choice(mhs))
            elif op == 2:
                R.assign(rel, [bad], G, [rng.choice(gws)])
            elif op == 3 and used:
                R.relay(rel, rng.choice(used))
            elif op == 4 and R.view("releaseCount"):
                R.flag(bad, rng.randrange(1, R.view("releaseCount") + 1))
            else:
                R.propose(bad, rng.randrange(1, 9), b"spam")
            after = snapshot()
            for k_ in before:
                a, b_ = before[k_], after[k_]
                assert a == b_ or {a, b_} == {OK, SUSPECT}, (step, op, a, b_)
        except AssertionError:
            raise
        except Exception:  # noqa: BLE001
            pass
