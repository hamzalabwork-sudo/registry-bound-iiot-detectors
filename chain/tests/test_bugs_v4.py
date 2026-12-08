"""Round-3 contract findings A1-A4 (+ proposal spam, A5) as tests of the CORRECT behaviour, run against
ModelRegistryV3 (expected to FAIL: the reviewers' findings are reproduced) and ModelRegistryV4 (expected to pass).

  python -m pytest tests/test_bugs_v4.py -k v3 -q     # reproduces the findings (7 failures expected)
  python -m pytest tests/test_bugs_v4.py -k v4 -q     # V4: all pass

  A1   staged renewal (activateNow = false) of the ACTIVE manifest: verify() for the active release must stay OK
       (R2 M1: V3 answers NOT_ACTIVE)
  A2a  a manifest revoked for a gateway must stay refused on any track: re-released on a group track and the gateway
       assigned to it -> must not be OK (R2 M2)
  A2b  a track assignment must not lower the gateway's version floor (R2 M2)
  A3   a release bundle must not consume a revocation bundle's nonce (R2 minor 1)
  A4a  after k approvers clear a SUSPECT flag, the key that raised it must not re-flag at once (R2 minor 2)
  A4b  a suspension must not leave n = k (one further lost key would block every quorum action) (R2 minor 4)
  A5   one approver must not be able to create proposals without limit (R2 M5)
"""
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from chain_v3 import ChainV3, RegistryV3  # noqa: E402
from chain_v4 import K, ChainV4, RegistryV4  # noqa: E402
from manifest import gateway_key, manifest_hash  # noqa: E402

OK, NO_ACTIVE, MISMATCH, EXPIRED, REVOKED, NOT_ACTIVE, SUSPECT = 0, 1, 2, 3, 4, 5, 8
TTL = 30 * 86400
PROPOSAL_BUDGET = 10


def mh(i):
    return manifest_hash({"bug4": i})


class Env:
    """The same scenario on V3 and V4 (V3: on-chain quorum / v3 bundles; V4: signed actions only)."""

    def __init__(self, ver):
        self.ver = ver
        if ver == "v3":
            self.ch = ChainV3("local")
            self.R = RegistryV3(self.ch)
            self.R.deploy(self.ch.approvers, 2, 600, 3600, proposal_ttl=86_400, flag_window=86_400, flag_budget=3)
        else:
            self.ch = ChainV4("local")
            self.R = RegistryV4(self.ch)
            self.R.deploy(self.ch.approvers, 2, 600, 3600, flag_window=86_400, flag_budget=3, flag_cooldown=86_400,
                          proposal_window=86_400, proposal_budget=PROPOSAL_BUDGET)
        self.A = self.ch.approvers
        self.Q = self.A[:2]

    def now(self):
        return max(int(time.time()), self.ch.now())

    def release(self, track, v, m, activate=True):
        """Returns (ok, release id or revert reason)."""
        if self.ver == "v3":
            b = self.R.bundle(self.Q, track, v, m, self.now() + TTL, activate)
            r = self.R.relay(self.ch.relayer, b)
        else:
            r = self.R.register(self.ch.relayer, self.Q, track, v, m, self.now() + TTL, activate)
        return (True, self.R.ev(r, "ReleaseCreated", "id")) if r["ok"] else (False, r["revert"])

    def revoke(self, rid, m):
        if self.ver == "v3":
            r = self.R.revoke_signed(self.ch.relayer, rid, self.Q)
        else:
            r = self.R.revoke(self.ch.relayer, self.Q, m)
        return r

    def assign(self, track, gws):
        if self.ver == "v3":
            _, recs = self.R.assign_track_k(track, gws, self.Q)
            return all(r["ok"] for r in recs)
        return self.R.assign(self.ch.relayer, self.Q, track, gws)["ok"]

    def verify(self, gw, m):
        return self.R.verify(gw, m, self.now())["code"]

    def flag(self, acct, rid):
        if self.ver == "v3":
            return self.R.flag_suspect(acct, rid)["ok"]
        return self.R.flag(acct, rid)["ok"]

    def clear(self, rid):
        if self.ver == "v3":
            _, recs = self.R.clear_suspect_k(rid, self.Q)
            return all(r["ok"] for r in recs)
        return self.R.clear(self.ch.relayer, self.Q, rid)["ok"]


@pytest.fixture(params=["v3", "v4"])
def env(request):
    return Env(request.param)


def test_A1_staged_renewal_keeps_active_ok(env):
    gw = gateway_key("a1")
    ok, rid = env.release(gw, 1, mh(1), activate=True)
    assert ok, rid
    assert env.verify(gw, mh(1)) == OK
    ok, rid2 = env.release(gw, 2, mh(1), activate=False)        # stage a renewal of the SAME manifest
    assert ok, rid2
    assert env.verify(gw, mh(1)) == OK, "active release must stay OK while its renewal is staged"


def test_A2a_revocation_holds_across_tracks(env):
    gw = gateway_key("a2a")
    group = gateway_key("group-a2a")
    ok, rid = env.release(gw, 5, mh(2), activate=True)
    assert ok, rid
    assert env.revoke(rid, mh(2))["ok"]
    assert env.verify(gw, mh(2)) == REVOKED
    ok, _ = env.release(group, 6, mh(2), activate=True)         # V4: reverts (revocation is global)
    moved = env.assign(group, [gw])
    assert env.verify(gw, mh(2)) != OK, f"revoked manifest answered OK (re-release ok={ok}, assigned={moved})"


def test_A2b_assignment_cannot_lower_floor(env):
    gw = gateway_key("a2b")
    group = gateway_key("group-a2b")
    ok, _ = env.release(gw, 5, mh(3), activate=True)
    assert ok
    ok, _ = env.release(group, 1, mh(4), activate=True)        # older line on the group track
    assert ok
    moved = env.assign(group, [gw])
    code = env.verify(gw, mh(4))
    assert not (moved and code == OK), "assignment moved the gateway from version 5 to version 1"


def test_A3_release_nonce_does_not_block_revocation(env):
    gw = gateway_key("a3")
    nonce = 42
    if env.ver == "v3":
        b = env.R.bundle(env.Q, gw, 1, mh(5), env.now() + TTL, True, nonce=nonce)
        assert env.R.relay(env.ch.relayer, b)["ok"]
        rid = env.R.view("activeRelease", gw)
        r = env.R.revoke_signed(env.ch.relayer, rid, env.Q, nonce=nonce)
    else:
        assert env.R.register(env.ch.relayer, env.Q, gw, 1, mh(5), env.now() + TTL, True, nonce=nonce)["ok"]
        r = env.R.revoke(env.ch.relayer, env.Q, mh(5), nonce=nonce)
    assert r["ok"], f"revocation blocked: {r['revert']}"
    assert env.verify(gw, mh(5)) == REVOKED


def test_A4a_no_immediate_reflag_after_clear(env):
    gw = gateway_key("a4a")
    ok, rid = env.release(gw, 1, mh(6))
    assert ok
    bad = env.A[2]
    assert env.flag(bad, rid)
    assert env.verify(gw, mh(6)) == SUSPECT
    assert env.clear(rid)
    assert env.verify(gw, mh(6)) == OK
    env.flag(bad, rid)
    assert env.verify(gw, mh(6)) == OK, "the key whose flag was cleared re-raised SUSPECT at once"


def test_A4b_suspension_keeps_n_above_k(env):
    x = env.A[2]
    if env.ver == "v3":
        _, recs = env.R.suspend_k(x.address, env.Q)
        done = all(r["ok"] for r in recs)
    else:
        done = env.R.suspend(env.ch.relayer, env.Q, x.address)["ok"]
    n, k = env.R.view("n"), env.R.view("k")
    assert n >= k + 1, f"suspension left {k}-of-{n} (done={done})"


def test_A5_proposals_rate_limited(env):
    a = env.A[0]
    gw = gateway_key("a5")
    oks = []
    for i in range(PROPOSAL_BUDGET + 2):
        if env.ver == "v3":
            r = env.R.propose_release(a, gw, 100 + i, mh(100 + i), env.now() + TTL, True)
        else:
            r = env.R.propose(a, K["Release"], b"spam-%d" % i)
        oks.append(r["ok"])
    assert not all(oks), f"{len(oks)} proposals by one key in one window all accepted"
