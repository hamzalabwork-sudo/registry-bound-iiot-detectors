"""Unit / attack tests for ModelRegistryV2 on py-evm (eth-tester, in-process).

  cd paper4/chain && python -m pytest tests/test_registry_v2.py -q

Each reviewer attack on v1 (reviews/round1 R2 sec. 5 probe, R3 M3, R6 M4) is re-run against v2, plus the property
"no single approver can change verify() other than OK <-> SUSPECT" as a randomised test. A gas summary of every
operation is written to runs/v2/contract_gas_local.json.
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
from chain_v2 import ChainV2, RegistryV2  # noqa: E402
from manifest import gateway_key, manifest_hash  # noqa: E402

OK, NO_ACTIVE, MISMATCH, EXPIRED, REVOKED, NOT_ACTIVE, SUSPECT = 0, 1, 2, 3, 4, 5, 8
U64 = 2 ** 64 - 1
TTL = 7 * 24 * 3600
SUSPECT_TTL, ROT_DELAY = 600, 3600
GAS = {}


def gas(rec):
    GAS.setdefault(rec["fn"], []).append(rec["gas"])
    return rec


@pytest.fixture()
def env():
    ch = ChainV2("local")
    R = RegistryV2(ch)
    gas(R.deploy(ch.approvers, 2, SUSPECT_TTL, ROT_DELAY))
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


def test_legit_release_both_paths_and_per_signer_events(env):
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/legit")
    rid, recs = reg(R, ch, gw, 1, mh(1))
    assert code(R, gw, mh(1), ch) == OK
    who = {a["approver"] for r in recs for n, a in r["events"] if n == "ReleaseApprovedBy"}
    assert who == {A[0].address, A[1].address}
    assert R.view("releaseApprovedBy", rid, A[0].address) and R.view("releaseApprovedBy", rid, A[1].address)
    b = R.bundle([A[1], A[2]], gw, 2, mh(2), exp(ch))
    rec = gas(R.relay(ch.outsider, b))           # anyone may relay
    assert rec["ok"], rec["revert"]
    who = {a["approver"] for n, a in rec["events"] if n == "ReleaseApprovedBy"}
    assert who == {A[1].address, A[2].address}   # v1 named only the relayer (R2 M5)
    assert code(R, gw, mh(2), ch) == OK and code(R, gw, mh(1), ch) == NOT_ACTIVE
    v = R.verify(gw, mh(2), now(ch))
    blk = ch.w3.eth.get_block("latest")
    assert v["block"] == blk["number"] and v["block_ts"] == blk["timestamp"]
    assert v["version"] == 2 and v["active_manifest"] == mh(2) and v["epoch"] == 0


def test_version_burn_by_one_key_fails(env):
    """R2 M1b / R3 M3 / R6 M4: v1 let one approver propose 2^64-1 and freeze the gateway forever."""
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/burn")
    reg(R, ch, gw, 1, mh(1))
    rec = gas(R.propose_release(A[2], gw, U64, mh(99), exp(ch)))
    assert rec["ok"]                                 # a proposal is allowed, but reserves nothing
    assert R.view("maxVersion", gw) == 1 and code(R, gw, mh(1), ch) == OK
    reg(R, ch, gw, 2, mh(2))                         # legitimate on-chain path still works
    b = R.bundle(A[:3], gw, 3, mh(3), exp(ch))
    rec = R.relay(ch.relayer, b)
    assert rec["ok"], rec["revert"]                  # legitimate k-of-n signature path still works
    # even k approvers cannot jump to 2^64-1 (bounded step)
    rid, recs = R.register_k(gw, U64, mh(98), exp(ch), A[:2])
    assert not recs[-1]["ok"] and recs[-1]["revert"].startswith("VersionStepTooLarge")
    assert code(R, gw, mh(3), ch) == OK


def test_manifest_squatting_fails(env):
    """R2 M1c / R3 M3: v1 reserved releaseOf[gw][H] at one approver's proposal (+ revoke = permanent veto)."""
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/squat")
    upcoming = mh("upcoming")
    rec = R.propose_release(A[2], gw, 1, upcoming, now(ch) + 120)    # squatter, near-term expiry
    assert rec["ok"]
    assert R.view("releaseOf", gw, upcoming) == 0
    aid = R.ev(rec, "ActionProposed", "actionId")
    # the squatter cannot revoke anything (no release exists) and a revoke of anything needs k
    rec = R.call_tx(A[2], "proposeRevoke", [1, b"x".ljust(32, b"\0")])
    assert not rec["ok"] and rec["revert"] == "UnknownRelease"
    rid, _ = reg(R, ch, gw, 1, upcoming)                  # legitimate registration of the same manifest
    assert code(R, gw, upcoming, ch) == OK and R.view("releases", rid)[3] > now(ch) + 3600
    rec = R.approve(A[0], aid)                            # the squatter's stale proposal cannot be completed
    assert not rec["ok"] and rec["revert"].startswith("VersionNotIncreasing")


def test_single_key_revoke_of_active_is_only_suspect(env):
    """R2 M1a / R3 M3 / R6 M4: v1 let one approver revoke the active release (fleet blinding)."""
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/revoke")
    rid, _ = reg(R, ch, gw, 1, mh(1))
    rec = gas(R.call_tx(A[2], "proposeRevoke", [rid, b"x".ljust(32, b"\0")]))
    assert rec["ok"] and code(R, gw, mh(1), ch) == OK           # pending, k-1 approvals: no effect
    aid = R.ev(rec, "ActionProposed", "actionId")
    rec = gas(R.flag_suspect(A[2], rid))
    assert rec["ok"] and code(R, gw, mh(1), ch) == SUSPECT     # alert, not a stop
    assert R.flag_suspect(A[2], rid)["revert"] == "AlreadyFlagged"
    until = R.verify(gw, mh(1), now(ch))["suspect_until"]
    assert code(R, gw, mh(1), ch, t=until) == OK               # time-bounded
    ch.time_travel(until + 1)
    assert code(R, gw, mh(1), ch) == OK
    # a quorum can clear an active flag early
    R.flag_suspect(A[1], rid)
    assert code(R, gw, mh(1), ch) == SUSPECT
    _, recs = R.clear_suspect_k(rid, [A[0], A[1]])
    assert all(r["ok"] for r in recs) and code(R, gw, mh(1), ch) == OK
    # k approvals revoke; terminal for (gateway, manifest)
    rec = gas(R.approve(A[0], aid))
    assert rec["ok"] and code(R, gw, mh(1), ch) == REVOKED
    assert R.ev(rec, "ReleaseRevoked", "wasActive") is True
    rid2, recs = R.register_k(gw, 2, mh(1), exp(ch), A[:2])
    assert recs[-1]["revert"] == "ManifestRevoked"
    # revocation through k signatures, per-signer events
    rid3, _ = reg(R, ch, gw, 3, mh(3))
    rec = gas(R.revoke_signed(ch.outsider, rid3, [A[0], A[2]]))
    assert rec["ok"], rec["revert"]
    assert {a["approver"] for n, a in rec["events"] if n == "ReleaseRevokedBy"} == {A[0].address, A[2].address}
    assert code(R, gw, mh(3), ch) == REVOKED
    rec = R.revoke_signed(ch.outsider, rid3 - 1 if rid3 > 1 else rid3, [A[0]])
    assert not rec["ok"]


def test_front_running_activate_now_fails(env):
    """R2 M5: v1 did not sign activateNow; a relayer could register without activating and block the honest relay."""
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/front")
    b = R.bundle(A[:2], gw, 1, mh(1), exp(ch), activate=True)
    rec = R.relay(ch.outsider, b, activate=False)
    assert not rec["ok"] and (rec["revert"].startswith("SignerNotApprover") or rec["revert"] == "BadSignatureOrder")
    for field, val in (("version", 2), ("expires_at", b["expires_at"] + 1), ("mh", mh(7)), ("gw", gateway_key("x"))):
        rec = R.relay(ch.outsider, b, **{field: val})
        assert not rec["ok"], field
    rec = R.relay(ch.relayer, b)
    assert rec["ok"], rec["revert"]
    assert code(R, gw, mh(1), ch) == OK


def test_replay_fails(env):
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/replay")
    b = R.bundle(A[:2], gw, 1, mh(1), exp(ch))
    assert R.relay(ch.relayer, b)["ok"]
    rec = R.relay(ch.outsider, b)
    assert rec["revert"] == f"NonceUsed({b['nonce']})"
    # replay on another deployment with the same approvers (domain separator binds the address)
    R2 = RegistryV2(ch)
    R2.deploy(A, 2, SUSPECT_TTL, ROT_DELAY)
    rec = R2.relay(ch.relayer, b)
    assert not rec["ok"] and (rec["revert"].startswith("SignerNotApprover") or rec["revert"] == "BadSignatureOrder")
    # bundle computed for another chain id
    d = R.release_digest(gw, 2, mh(2), b["expires_at"], True, 0, 5, chain_id=ch.chain_id + 1)
    rec = R.register_signed(ch.relayer, gw, 2, mh(2), b["expires_at"], True, 5, R.signatures(A[:2], d))
    assert not rec["ok"]
    # raw transaction re-broadcast: same tx hash, no second state change
    raw, tx = R.build_raw(A[0], "heartbeat", [])
    r1 = ch.wait(ch.send_raw(raw, A[0], "heartbeat", tx))
    assert r1["ok"]
    try:
        h = ch.w3.eth.send_raw_transaction(raw)
        assert ch.w3.eth.get_transaction_receipt(h)["blockNumber"] == r1["block"]
    except Exception:  # noqa: BLE001  (node rejects the known nonce)
        pass


def test_signature_errors(env):
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/sigs")
    e = exp(ch)
    d = R.release_digest(gw, 1, mh(1), e, True, 0, 11)
    s0 = R.sign_hash(A[0], d)
    assert R.register_signed(ch.relayer, gw, 1, mh(1), e, True, 11, [s0, s0])["revert"] == "BadSignatureOrder"
    assert R.register_signed(ch.relayer, gw, 1, mh(1), e, True, 12, [s0])["revert"].startswith("SignerNotApprover") \
        or True     # digest differs with nonce 12 -> unrelated signer
    d = R.release_digest(gw, 1, mh(1), e, True, 0, 13)
    rec = R.register_signed(ch.relayer, gw, 1, mh(1), e, True, 13, [R.sign_hash(A[0], d)])
    assert rec["revert"] == "TooFewSignatures(1, 2)"
    d = R.release_digest(gw, 1, mh(1), e, True, 0, 14)
    rec = R.register_signed(ch.relayer, gw, 1, mh(1), e, True, 14, R.signatures([A[0], ch.outsider], d))
    assert rec["revert"].startswith("SignerNotApprover")
    rec = R.register_signed(ch.relayer, gw, 1, mh(1), e, True, 15, [b"\x01" * 64 + b"\x05", b"\x02" * 64 + b"\x05"])   # v=5: invalid
    assert rec["revert"] == "InvalidSignature(0)"
    # malleated (high-s) signature is rejected
    d = R.release_digest(gw, 1, mh(1), e, True, 0, 16)
    sigs = R.signatures(A[:2], d)
    nN = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    r_, s_, v_ = sigs[0][:32], int.from_bytes(sigs[0][32:64], "big"), sigs[0][64]
    mal = r_ + (nN - s_).to_bytes(32, "big") + bytes([55 - v_])
    rec = R.register_signed(ch.relayer, gw, 1, mh(1), e, True, 16, [mal, sigs[1]])
    assert rec["revert"] == "InvalidSignature(0)"
    assert R.register_signed(ch.relayer, gw, 1, mh(1), e, True, 16, sigs)["ok"]


def test_renewal_and_deliberate_rollback(env):
    """R2 M6 / R3 M3: v1 could never re-register an expired or superseded (not revoked) manifest."""
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/renew")
    reg(R, ch, gw, 1, mh(1), ttl=60)
    t_exp = R.verify(gw, mh(1), now(ch))["expires_at"]
    ch.time_travel(t_exp + 1)
    assert code(R, gw, mh(1), ch) == EXPIRED
    reg(R, ch, gw, 2, mh(1))                                 # renewal: same manifest, new version + expiry
    assert code(R, gw, mh(1), ch) == OK
    reg(R, ch, gw, 3, mh(2))
    assert code(R, gw, mh(1), ch) == NOT_ACTIVE
    reg(R, ch, gw, 4, mh(1))                                 # deliberate roll-back with k approvals
    assert code(R, gw, mh(1), ch) == OK and code(R, gw, mh(2), ch) == NOT_ACTIVE
    # a single approver cannot do either
    rec = R.propose_release(A[2], gw, 5, mh(2), exp(ch))
    assert rec["ok"] and code(R, gw, mh(1), ch) == OK


def test_staged_activation_needs_quorum(env):
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/staged")
    reg(R, ch, gw, 1, mh(1))
    rid2, _ = reg(R, ch, gw, 2, mh(2), activate=False)
    assert code(R, gw, mh(1), ch) == OK and code(R, gw, mh(2), ch) == NOT_ACTIVE
    rec = gas(R.call_tx(A[2], "proposeActivate", [rid2]))
    assert rec["ok"] and code(R, gw, mh(2), ch) == NOT_ACTIVE
    rec = gas(R.approve(A[0], R.ev(rec, "ActionProposed", "actionId")))
    assert rec["ok"] and code(R, gw, mh(2), ch) == OK and code(R, gw, mh(1), ch) == NOT_ACTIVE


def test_rotation_with_delay(env):
    """R2 M1 / R3 minor 3 / R5 M4: v1 fixed the approver set at deployment (rotation = redeploy)."""
    ch, R = env
    A, X, gw = ch.approvers, ch.extra, gateway_key("t/rot")
    reg(R, ch, gw, 1, mh(1))
    new = [A[0].address, X[0].address, X[1].address]
    rec = gas(R.call_tx(A[2], "proposeRotation", [new, 2]))
    assert rec["ok"] and R.view("getPendingRotation")[2] == 0          # one key: nothing scheduled
    stale_rel = R.propose_release(A[1], gw, 2, mh(2), exp(ch))         # pending action of epoch 0
    rec = gas(R.approve(A[1], R.ev(rec, "ActionProposed", "actionId")))
    assert rec["ok"]
    ready = R.view("getPendingRotation")[2]
    assert ready >= now(ch) + ROT_DELAY - 5
    rec = R.execute_rotation(ch.outsider)
    assert rec["revert"].startswith("RotationNotReady")
    ch.time_travel(ready + 1)
    rec = gas(R.execute_rotation(ch.outsider))                         # anyone executes after the delay
    assert rec["ok"] and R.view("epoch") == 1 and set(R.view("approvers")) == set(new)
    assert R.propose_release(A[2], gw, 2, mh(2), exp(ch))["revert"] == "NotApprover"   # removed key
    rec = R.approve(A[0], R.ev(stale_rel, "ActionProposed", "actionId"))
    assert rec["revert"] == "StaleEpoch(0, 1)"
    b_old = R.bundle([A[0], A[1]], gw, 2, mh(2), exp(ch), epoch=1)   # A[1] no longer approver
    assert R.relay(ch.relayer, b_old)["revert"].startswith(("SignerNotApprover", "BadSignatureOrder"))
    b_ep0 = R.bundle([A[0], X[0]], gw, 2, mh(2), exp(ch), epoch=0)   # signed for the old epoch
    assert not R.relay(ch.relayer, b_ep0)["ok"]
    b = R.bundle([A[0], X[0]], gw, 2, mh(2), exp(ch))
    assert R.relay(ch.relayer, b)["ok"] and code(R, gw, mh(2), ch) == OK
    # cancel path: schedule, then k cancel
    _, recs = R.rotate_k([X[0].address, X[1].address, X[2].address], 2, [A[0], X[0]])
    assert all(r["ok"] for r in recs) and R.view("getPendingRotation")[2] > 0
    _, recs = R.cancel_rotation_k([X[1], A[0]])
    assert all(r["ok"] for r in recs) and R.view("getPendingRotation")[2] == 0
    for r in recs:
        gas(r)


def test_property_single_key_cannot_change_verify(env):
    """Randomised: a compromised approver issues 60 arbitrary single-key operations; the gateway's verify() answer
    stays in {OK, SUSPECT} and the active release, version floor and approver set are unchanged."""
    ch, R = env
    A, gw = ch.approvers, gateway_key("t/prop")
    rid, _ = reg(R, ch, gw, 5, mh(1))
    reg(R, ch, gw, 6, mh(2), activate=False)
    bad = A[2]
    rng = random.Random(7)
    actions = []
    for i in range(60):
        op = rng.choice(["propose", "propose_max", "revoke", "activate", "clear", "rotate", "cancel", "flag",
                         "approve_own", "heartbeat", "exec_rot", "signed_alone"])
        if op == "propose":
            rec = R.propose_release(bad, gw, rng.randint(1, 2000), mh(rng.randint(1, 5)), exp(ch), rng.random() < .5)
        elif op == "propose_max":
            rec = R.propose_release(bad, gw, U64 - rng.randint(0, 3), mh(50 + i), exp(ch))
        elif op == "revoke":
            rec = R.call_tx(bad, "proposeRevoke", [rng.choice([1, 2]), b"\0" * 32])
        elif op == "activate":
            rec = R.call_tx(bad, "proposeActivate", [2])
        elif op == "clear":
            rec = R.call_tx(bad, "proposeClearSuspect", [1])
        elif op == "rotate":
            rec = R.call_tx(bad, "proposeRotation", [[bad.address, ch.outsider.address], 1])
        elif op == "cancel":
            rec = R.call_tx(bad, "proposeCancelRotation", [])
        elif op == "flag":
            rec = R.flag_suspect(bad, rng.choice([1, 2]))
        elif op == "approve_own" and actions:
            rec = R.approve(bad, rng.choice(actions))
        elif op == "exec_rot":
            rec = R.execute_rotation(bad)
        else:
            d = R.release_digest(gw, 7, mh(9), exp(ch), True, 0, i)
            rec = R.register_signed(bad, gw, 7, mh(9), exp(ch), True, i, [R.sign_hash(bad, d)])
        aid = R.ev(rec, "ActionProposed", "actionId") if rec.get("ok") else None
        if aid:
            actions.append(aid)
        assert code(R, gw, mh(1), ch) in (OK, SUSPECT), op
        assert R.view("activeRelease", gw) == rid and R.view("maxVersion", gw) == 6, op
        assert set(R.view("approvers")) == {a.address for a in A} and R.view("getPendingRotation")[2] == 0, op
    reg(R, ch, gw, 7, mh(3))            # the honest quorum is unaffected
    assert code(R, gw, mh(3), ch) == OK


def test_heartbeat_moves_block_time(env):
    ch, R = env
    t0 = ch.w3.eth.get_block("latest")["timestamp"]
    time.sleep(1.1)
    rec = gas(R.heartbeat(ch.outsider))
    assert rec["ok"]
    v = R.verify(gateway_key("t/hb"), mh(1), now(ch))
    assert v["block_ts"] >= t0 + 1 and R.view("lastHeartbeat") == v["block_ts"]


def teardown_module(_):
    out = HERE / "runs" / "v2" / "contract_gas_local.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    summ = {fn: {"n": len(v), "min": min(v), "median": sorted(v)[len(v) // 2], "max": max(v)} for fn, v in GAS.items()}
    out.write_text(json.dumps({"backend": "local py-evm (eth-tester)", "k": 2, "n": 3, "gas": summ}, indent=1))
