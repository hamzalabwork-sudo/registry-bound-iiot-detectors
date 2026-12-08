"""Unit / attack tests for ModelRegistryV3 on py-evm (eth-tester, in-process).

  python -m pytest tests/test_registry_v3.py -q

Covers the V2 attack tests (version burn, squatting, single-key revoke, front-running, replay, signature errors,
rotation) on V3 plus the round-2 items A4-A8 (bugs A1-A3 are in test_bugs_a1_a4.py): proposal expiry / cancel /
withdrawal, approve() bound to the action hash, signature deadline and per-signer nonce cancellation, signed revoke
reason, emergency suspension of an approver, SUSPECT rate limit, group (track) releases, a randomised single-key
property test with several gateways and time warps. Gas of every operation -> runs/v3/contract_gas_local.json.
"""
import json
import random
import secrets
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from chain_v3 import ChainV3, RegistryV3  # noqa: E402
from manifest import gateway_key, manifest_hash  # noqa: E402

OK, NO_ACTIVE, MISMATCH, EXPIRED, REVOKED, NOT_ACTIVE, SUSPECT = 0, 1, 2, 3, 4, 5, 8
U64 = 2 ** 64 - 1
TTL = 7 * 24 * 3600
SUSPECT_TTL, ROT_DELAY, PROP_TTL, FLAG_WIN, FLAG_BUDGET = 600, 3600, 86_400, 86_400, 3
GAS = {}


def gas(rec):
    GAS.setdefault(rec["fn"], []).append(rec["gas"])
    return rec


@pytest.fixture()
def env():
    ch = ChainV3("local")
    R = RegistryV3(ch)
    gas(R.deploy(ch.approvers, 2, SUSPECT_TTL, ROT_DELAY, PROP_TTL, FLAG_WIN, FLAG_BUDGET))
    return ch, R


def now(ch):
    return max(int(time.time()), ch.now())


def exp(ch, ttl=TTL):
    return now(ch) + ttl


def mh(i):
    return manifest_hash({"model": i})


def code(R, gw, m, ch, t=None):
    return R.verify(gw, m, t or now(ch))["code"]


def reg(R, ch, gw, v, m, signers=None, activate=True, ttl=TTL):
    rid, recs = R.register_k(gw, v, m, exp(ch, ttl), signers or ch.approvers[:2], activate)
    for r in recs:
        gas(r)
        assert r["ok"], r["revert"]
    return rid, recs


def rv(rec):
    return rec["revert"] or ""


# ------------------------------------------------------------------------------------------------ basics (as V2)
def test_legit_release_both_paths_and_per_signer_events(env):
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/legit")
    rid, recs = reg(R, ch, gw, 1, mh(1))
    assert code(R, gw, mh(1), ch) == OK
    who = {a["approver"] for r in recs for n, a in r["events"] if n == "ReleaseApprovedBy"}
    assert who == {A[0].address, A[1].address}
    b = R.bundle([A[1], A[2]], gw, 2, mh(2), exp(ch))
    rec = gas(R.relay(ch.outsider, b))
    assert rec["ok"], rec["revert"]
    assert {a["approver"] for a in R.evs(rec, "ReleaseApprovedBy")} == {A[1].address, A[2].address}
    assert code(R, gw, mh(2), ch) == OK and code(R, gw, mh(1), ch) == NOT_ACTIVE


def test_version_burn_and_squatting_reserve_nothing(env):
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/burn")
    reg(R, ch, gw, 1, mh(1))
    gas(R.propose_release(A[2], gw, U64, mh(99), exp(ch)))            # one key: 2^64-1
    assert R.view("maxVersion", gw) == 1
    gas(R.propose_release(A[2], gw, 2, mh(2), exp(ch)))               # squat the next manifest
    reg(R, ch, gw, 2, mh(2))                                          # legitimate release still succeeds
    assert code(R, gw, mh(2), ch) == OK
    rid, recs = R.register_k(gw, 2000, mh(3), exp(ch), A[:2])
    assert not recs[-1]["ok"] and rv(recs[-1]).startswith("VersionStepTooLarge")


def test_single_key_revoke_is_only_suspect_and_rate_limited(env):
    ch, R = env
    A = ch.approvers
    rids = []
    for i in range(FLAG_BUDGET + 2):
        gw = gateway_key(f"t/flag{i}")
        rids.append(reg(R, ch, gw, 1, mh(10 + i))[0])
    gw0 = gateway_key("t/flag0")
    gas(R.call_tx(A[2], "proposeRevoke", [rids[0], b"\0" * 32]))       # pending, no effect
    assert code(R, gw0, mh(10), ch) == OK
    for i in range(FLAG_BUDGET):
        assert gas(R.flag_suspect(A[2], rids[i]))["ok"]
    assert code(R, gw0, mh(10), ch) == SUSPECT
    rec = R.flag_suspect(A[2], rids[FLAG_BUDGET])                     # budget exhausted (A6)
    assert rv(rec).startswith("FlagBudgetExceeded")
    assert rv(R.flag_suspect(A[2], rids[0])).startswith("AlreadyFlagged")
    ch.time_travel(now(ch) + FLAG_WIN + 1)                            # new window
    assert R.flag_suspect(A[2], rids[FLAG_BUDGET])["ok"]
    assert code(R, gw0, mh(10), ch) == OK                             # flag of rids[0] expired (ttl 600 s)
    # k clear -> the same approver may flag the same release again (V2: never again)
    assert R.flag_suspect(A[0], rids[1])["ok"]
    _, recs = R.clear_suspect_k(rids[1], A[:2])
    assert recs[-1]["ok"] and code(R, gateway_key("t/flag1"), mh(11), ch) == OK
    assert R.flag_suspect(A[0], rids[1])["ok"]


def test_front_running_and_replay(env):
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/front")
    b = R.bundle(A[:2], gw, 1, mh(1), exp(ch), activate=True)
    rec = R.relay(ch.outsider, b, activate=False)                     # relayer flips activateNow
    assert not rec["ok"] and rv(rec).startswith("SignerNotApprover")
    rec = R.relay(ch.outsider, b, deadline=b["deadline"] + 10)        # relayer extends the deadline
    assert not rec["ok"] and rv(rec).startswith("SignerNotApprover")
    assert gas(R.relay(ch.relayer, b))["ok"]
    assert rv(R.relay(ch.outsider, b)).startswith("NonceUsed")
    other = R.bundle(A[:2], gw, 2, mh(2), exp(ch))
    d_other_chain = R.release_digest(gw, 2, mh(2), other["expires_at"], True, 0, other["deadline"], other["nonce"],
                                     chain_id=999)
    rec = R.relay(ch.relayer, {**other, "sigs": R.signatures(A[:2], d_other_chain)})
    assert not rec["ok"]


def test_signature_deadline_and_nonce_cancel(env):
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/deadline")
    b = R.bundle(A[:2], gw, 1, mh(1), exp(ch), deadline=now(ch) + 60)
    ch.time_travel(now(ch) + 120)
    rec = R.relay(ch.relayer, b)
    assert not rec["ok"] and rv(rec).startswith("SignatureExpired")
    # nonce cancellation: A0 withdraws its signature; the withheld bundle cannot be relayed
    b = R.bundle(A[:2], gw, 1, mh(1), exp(ch))
    assert gas(R.cancel_nonce(A[0], b["nonce"]))["ok"]
    rec = R.relay(ch.relayer, b)
    assert not rec["ok"] and rv(rec).startswith("SignatureCancelled")
    # cancelling a nonce of one signer does not block a bundle by two OTHER signers with a fresh nonce
    b2 = R.bundle([A[1], A[2]], gw, 1, mh(1), exp(ch))
    assert R.relay(ch.relayer, b2)["ok"] and code(R, gw, mh(1), ch) == OK
    # one key cannot cancel another key's signature: A2 cancels nonce N; A0+A1 bundle with N still valid
    b3 = R.bundle(A[:2], gw, 2, mh(2), exp(ch))
    assert R.cancel_nonce(A[2], b3["nonce"])["ok"]
    assert R.relay(ch.relayer, b3)["ok"]


def test_signed_revoke_reason_and_deadline(env):
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/revsig")
    rid, _ = reg(R, ch, gw, 1, mh(1))
    rb = R.revoke_bundle(A[:2], rid, reason=b"backdoor found")
    rec = R.relay_revoke(ch.relayer, rb, reason=b"routine".ljust(32, b"\0"))  # relayer changes the reason
    assert not rec["ok"] and rv(rec).startswith("SignerNotApprover")
    rec = gas(R.relay_revoke(ch.relayer, rb))
    assert rec["ok"] and code(R, gw, mh(1), ch) == REVOKED
    ev = R.ev(rec, "ReleaseRevoked")
    assert bytes(ev["reason"]).rstrip(b"\0") == b"backdoor found" and ev["wasActive"] and ev["stoppedActiveId"] == rid
    assert {a["approver"] for a in R.evs(rec, "ReleaseRevokedBy")} == {A[0].address, A[1].address}
    _, recs = R.register_k(gw, 2, mh(1), exp(ch), A[:2])               # revocation is terminal for (track, H)
    assert not recs[-1]["ok"] and rv(recs[-1]).startswith("ManifestRevoked")
    _, recs = R.register_k(gw, 2, mh(1), exp(ch), A[:2], activate=False)   # also as a STAGED release (freeze 2)
    assert not recs[-1]["ok"] and rv(recs[-1]).startswith("ManifestRevoked")


def test_signature_errors(env):
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/sigerr")
    b = R.bundle(A[:2], gw, 1, mh(1), exp(ch))
    s = b["sigs"]
    assert rv(R.relay(ch.relayer, b, sigs=[s[0], s[0]])).startswith("BadSignatureOrder")
    assert rv(R.relay(ch.relayer, b, sigs=[s[0]])).startswith("TooFewSignatures")
    assert rv(R.relay(ch.relayer, b, sigs=[s[1], s[0]])).startswith("BadSignatureOrder")
    bad_v = s[0][:64] + bytes([5])
    assert rv(R.relay(ch.relayer, b, sigs=[bad_v, s[1]])).startswith("InvalidSignature")
    n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    r_, s_, v_ = s[0][:32], int.from_bytes(s[0][32:64], "big"), s[0][64]
    high = r_ + (n - s_).to_bytes(32, "big") + bytes([55 - v_])
    assert rv(R.relay(ch.relayer, b, sigs=[high, s[1]])).startswith("InvalidSignature")
    d = R.release_digest(gw, 1, mh(1), b["expires_at"], True, 0, b["deadline"], b["nonce"])
    outsider_sig = R.sign_hash(ch.outsider, d)
    rec = R.relay(ch.relayer, b, sigs=sorted([outsider_sig, s[0]],
                                              key=lambda x: int(R.ch.w3.eth.account._recover_hash(d, signature=x), 16)))
    assert rv(rec).startswith("SignerNotApprover")


# ------------------------------------------------------------------------------------------------ A4 / A5
def test_proposal_expiry_cancel_withdraw_and_action_hash(env):
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/prop")
    reg(R, ch, gw, 1, mh(1))
    rec = gas(R.propose_release(A[0], gw, 2, mh(2), exp(ch)))
    aid = R.ev(rec, "ActionProposed", "actionId")
    assert rv(R.approve(A[1], aid, b"\x11" * 32)).startswith("ActionHashMismatch")
    ch.time_travel(now(ch) + PROP_TTL + 5)
    assert rv(R.approve(A[1], aid)).startswith("ActionExpired")
    assert code(R, gw, mh(2), ch) == MISMATCH
    rec = R.propose_release(A[0], gw, 2, mh(2), exp(ch))
    aid = R.ev(rec, "ActionProposed", "actionId")
    assert gas(R.withdraw(A[0], aid))["ok"]
    assert rv(R.withdraw(A[0], aid)).startswith("NotApproved")
    assert R.approve(A[1], aid)["ok"] and code(R, gw, mh(2), ch) == MISMATCH     # 1 valid approval only
    assert R.approve(A[0], aid)["ok"] and code(R, gw, mh(2), ch) == OK           # re-approval counts once
    rec = R.propose_release(A[0], gw, 3, mh(3), exp(ch))
    aid = R.ev(rec, "ActionProposed", "actionId")
    assert gas(R.cancel(A[0], aid))["ok"]
    assert rv(R.approve(A[1], aid)).startswith("ActionClosed")


# ------------------------------------------------------------------------------------------------ A6
def test_emergency_suspension(env):
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/susp")
    reg(R, ch, gw, 1, mh(1))
    # the compromised key A2 has a pending proposal, a signature on a withheld bundle and a pending rotation exists
    rec = R.propose_release(A[2], gw, 2, mh(66), exp(ch))
    aid_bad = R.ev(rec, "ActionProposed", "actionId")
    b_bad = R.bundle([A[0], A[2]], gw, 2, mh(67), exp(ch))
    _, recs = R.rotate_k([A[0].address, A[1].address, A[2].address, ch.extra[0].address], 2, A[:2])
    assert recs[-1]["ok"] and R.view("rotationExecutableAt") > 0
    t0 = now(ch)
    _, recs = R.suspend_k(A[2].address, A[:2])
    for r in recs:
        gas(r)
    assert recs[-1]["ok"]
    assert not R.view("isApprover", A[2].address) and R.view("n") == 2 and R.view("k") == 2
    assert R.view("rotationExecutableAt") == 0                        # pending rotation voided
    assert rv(R.propose_release(A[2], gw, 3, mh(68), exp(ch))).startswith("NotApprover")
    assert R.approve(A[0], aid_bad)["ok"] and R.view("validApprovals", aid_bad) == 1 \
        and code(R, gw, mh(66), ch) == MISMATCH                        # A2's approval no longer counts
    rec = R.relay(ch.relayer, b_bad)
    assert rv(rec).startswith("SignerNotApprover")
    assert now(ch) - t0 < 60                                          # immediate (no rotation delay)
    _, recs = R.suspend_k(A[1].address, A[:2])                        # would leave n=1 < k
    assert not recs[-1]["ok"] and rv(recs[-1]).startswith("BadConfig")


def test_min_k_and_rotation(env):
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/rot")
    assert rv(R.call_tx(A[0], "proposeRotation", [[A[0].address], 1])).startswith("BadConfig")
    reg(R, ch, gw, 1, mh(1))
    new = [A[0].address, A[1].address, ch.extra[0].address]
    _, recs = R.rotate_k(new, 2, A[:2])
    assert recs[-1]["ok"]
    assert rv(R.execute_rotation(ch.outsider)).startswith("RotationNotReady")
    ch.time_travel(now(ch) + ROT_DELAY + 1)
    assert gas(R.execute_rotation(ch.outsider))["ok"] and R.view("epoch") == 1
    assert not R.view("isApprover", A[2].address)
    b = R.bundle([A[1], A[2]], gw, 2, mh(2), exp(ch))
    assert not R.relay(ch.relayer, b)["ok"]
    b = R.bundle([A[0], ch.extra[0]], gw, 2, mh(2), exp(ch), epoch=0)   # old-epoch signatures
    assert not R.relay(ch.relayer, b)["ok"]
    b = R.bundle([A[0], ch.extra[0]], gw, 2, mh(2), exp(ch))
    assert R.relay(ch.relayer, b)["ok"]


# ------------------------------------------------------------------------------------------------ A8 groups
def test_group_release_and_revocation(env):
    ch, R = env
    A = ch.approvers
    G = gateway_key("track/site-A/all")
    gws = [gateway_key(f"site-A/gw-{i:02d}") for i in range(20)]
    _, recs = R.assign_track_k(G, gws, A[:2])
    for r in recs:
        gas(r)
    assert recs[-1]["ok"] and len(R.evs(recs[-1], "TrackAssigned")) == 20
    b = R.bundle(A[:2], G, 1, mh(1), exp(ch))
    assert gas(R.relay(ch.relayer, b))["ok"]                          # ONE transaction for 20 gateways
    assert all(code(R, g, mh(1), ch) == OK for g in gws)
    other = gateway_key("site-B/gw-01")
    assert code(R, other, mh(1), ch) == NO_ACTIVE
    rid = R.view("activeRelease", G)
    assert gas(R.revoke_signed(ch.relayer, rid, A[:2], b"fleet revoke"))["ok"]
    assert all(code(R, g, mh(1), ch) == REVOKED for g in gws)
    _, recs = R.assign_track_k(b"\0" * 32, gws[:1], A[:2])            # back to its own track
    assert recs[-1]["ok"] and code(R, gws[0], mh(1), ch) == NO_ACTIVE
    assert R.view("trackFor", gws[0]) == gws[0]


def test_heartbeat_moves_block_time(env):
    ch, R = env
    b0 = ch.w3.eth.block_number
    assert gas(R.heartbeat(ch.outsider))["ok"]
    assert ch.w3.eth.block_number == b0 + 1


# ------------------------------------------------------------------------------------------------ property test
def test_randomised_single_key_cannot_change_verify(env):
    """180 random operations by the compromised key A2 over 3 gateways + 1 group, with time warps and A2 signing:
    verify() stays OK or SUSPECT on every (gateway, manifest) pair, and no release / track / approver state moves."""
    ch, R = env
    A = ch.approvers
    rng = random.Random(7)
    G = gateway_key("prop/group")
    gws = [gateway_key(f"prop/gw{i}") for i in range(3)]
    _, recs = R.assign_track_k(G, [gws[2]], A[:2])
    assert recs[-1]["ok"]
    rids = [reg(R, ch, g, 1, mh(100 + i), ttl=400 * 86400)[0] for i, g in enumerate(gws[:2])]
    rids.append(reg(R, ch, G, 1, mh(102), ttl=400 * 86400)[0])
    dead = []                                                         # honest intents that were withdrawn
    rec = R.propose_release(A[0], gws[0], 2, mh(199), exp(ch, 400 * 86400))
    aid = R.ev(rec, "ActionProposed", "actionId")
    R.withdraw(A[0], aid)
    dead.append(aid)
    leaked = R.bundle([A[0]], gws[1], 2, mh(198), exp(ch, 400 * 86400))
    R.cancel_nonce(A[0], leaked["nonce"])

    def snapshot():
        return ([R.view("activeRelease", t) for t in (gws[0], gws[1], G)],
                [R.view("maxVersion", t) for t in (gws[0], gws[1], G)],
                [R.view("trackOf", g) for g in gws], R.view("releaseCount"), R.view("n"), R.view("epoch"),
                [R.view("releases", i)[6] for i in range(1, R.view("releaseCount") + 1)])
    snap = snapshot()
    ops = 0
    for step in range(180):
        op = rng.randrange(14)
        rid = rng.choice(rids + [rng.randrange(0, 9)])
        g = rng.choice(gws + [G])
        if op == 0:
            R.propose_release(A[2], g, rng.choice([2, 3, U64]), mh(rng.randrange(300, 305)), exp(ch, 86400),
                              rng.random() < 0.5)
        elif op == 1:
            R.call_tx(A[2], "proposeRevoke", [rid, b"\0" * 32])
        elif op == 2:
            R.call_tx(A[2], "proposeActivate", [rid]) if rid else None
        elif op == 3:
            R.flag_suspect(A[2], rid)
        elif op == 4:
            R.call_tx(A[2], "proposeRotation", [[A[2].address, ch.extra[0].address], 2])
        elif op == 5:
            R.call_tx(A[2], "proposeSuspend", [A[0].address])
        elif op == 6:
            R.call_tx(A[2], "proposeAssignTrack", [G, [gws[0], gws[1]]])
        elif op == 7:
            aid = rng.choice(dead + list(range(1, R.view("actionCount") + 1)))
            R.approve(A[2], aid)
        elif op == 8:
            b = R.bundle([A[2]], g, 2, mh(rng.randrange(300, 305)), exp(ch, 86400))
            R.relay(ch.relayer, b, sigs=b["sigs"] * rng.choice([1, 2]))
        elif op == 9:
            d = R.release_digest(leaked["track"], leaked["version"], leaked["mh"], leaked["expires_at"], True, 0,
                                 leaked["deadline"], leaked["nonce"])
            sigs = sorted(leaked["sigs"] + [R.sign_hash(A[2], d)],
                          key=lambda x: int(ch.w3.eth.account._recover_hash(d, signature=x), 16))
            R.relay(ch.relayer, leaked, sigs=sigs)
        elif op == 10:
            rb = R.revoke_bundle([A[2]], rids[rng.randrange(3)])
            R.relay_revoke(ch.relayer, rb)
        elif op == 11:
            ch.time_travel(now(ch) + rng.randrange(1, 3 * 86400))
        elif op == 12:
            R.cancel_nonce(A[2], rng.randrange(2 ** 64))
            R.withdraw(A[2], rng.randrange(1, R.view("actionCount") + 2))
        else:
            R.execute_rotation(A[2])
        ops += 1
        for i, (g2, m2) in enumerate(zip([gws[0], gws[1], gws[2]], [mh(100), mh(101), mh(102)])):
            c = code(R, g2, m2, ch)
            assert c in (OK, SUSPECT), (step, op, i, c)
        assert snapshot() == snap, (step, op)
    assert ops == 180


def teardown_module(module):
    out = HERE / "runs" / "v3" / "contract_gas_local.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({k: {"n": len(v), "min": min(v), "max": max(v)} for k, v in sorted(GAS.items())},
                              indent=1))
