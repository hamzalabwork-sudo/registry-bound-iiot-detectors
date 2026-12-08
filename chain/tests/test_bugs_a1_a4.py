"""Round-2 contract bugs A1-A4 (R2 M3(a)-(c), M4; R10 M5) as tests of the CORRECT behaviour, run against both
ModelRegistryV2 (expected to FAIL: the bugs are reproduced) and ModelRegistryV3 (expected to pass).

  python -m pytest tests/test_bugs_a1_a4.py -k v2 -q     # reproduces the four bugs (4 failures)
  python -m pytest tests/test_bugs_a1_a4.py -k v3 -q     # V3: all pass

Properties checked (the same for both contracts):
  A1  after a quorum revokes a SUPERSEDED record of a manifest that is active again under a renewal, the registry is
      consistent: the active release is not answered REVOKED, and the revocation event reports wasActive = true iff
      the release verify() answered for was stopped;
  A2  a staged release of a manifest that was revoked cannot be activated, and no active release carries a revoked
      manifest;
  A3  after the active release is revoked, an OLDER staged release (lower version than the highest ever activated)
      cannot be activated (roll-back);
  A4  a proposal whose proposer gave up on it (here: two days pass without the quorum) cannot be completed by one
      other key; on V3 also: cancel by the proposer and withdrawal of the proposer's approval.
"""
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from chain_v2 import ChainV2, RegistryV2  # noqa: E402
from chain_v3 import ChainV3, RegistryV3  # noqa: E402
from manifest import gateway_key, manifest_hash  # noqa: E402

OK, NO_ACTIVE, MISMATCH, EXPIRED, REVOKED, NOT_ACTIVE, SUSPECT = 0, 1, 2, 3, 4, 5, 8
TTL = 30 * 86400


def mh(i):
    return manifest_hash({"bug": i})


class Env:
    """Uniform wrapper so that the same scenario runs on V2 and V3."""

    def __init__(self, ver):
        self.ver = ver
        if ver == "v2":
            self.ch = ChainV2("local")
            self.R = RegistryV2(self.ch)
            self.R.deploy(self.ch.approvers, 2, 600, 3600)
        else:
            self.ch = ChainV3("local")
            self.R = RegistryV3(self.ch)
            self.R.deploy(self.ch.approvers, 2, 600, 3600, proposal_ttl=86_400, flag_window=86_400, flag_budget=3)
        self.A = self.ch.approvers

    def now(self):
        return max(int(time.time()), self.ch.now())

    def release(self, gw, v, m, activate=True, signers=None):
        rid, recs = self.R.register_k(gw, v, m, self.now() + TTL, signers or self.A[:2], activate)
        assert all(r["ok"] for r in recs), [r["revert"] for r in recs]
        return rid

    def revoke(self, rid):
        _, recs = self.R.revoke_k(rid, self.A[:2])
        assert all(r["ok"] for r in recs), [r["revert"] for r in recs]
        return recs[-1]

    def activate(self, rid):
        _, recs = self.R.activate_k(rid, self.A[:2])
        return recs[-1]

    def verify(self, gw, m):
        return self.R.verify(gw, m, self.now())

    def status(self, rid):
        r = self.R.view("releases", rid)
        return r[6]          # Status enum (both versions: index 6)

    def active(self, gw):
        if self.ver == "v2":
            return self.R.view("activeRelease", gw)
        return self.R.view("activeRelease", self.R.view("trackFor", gw))


def consistent(E, gw):
    """C1: active release != 0 => status Active (2) and verify(its manifest) is not REVOKED."""
    aid = E.active(gw)
    if aid == 0:
        return True
    rel = E.R.view("releases", aid)
    return rel[6] == 2 and E.verify(gw, bytes(rel[1]))["code"] != REVOKED


# ---------------------------------------------------------------------------------------------------------- A1
def scenario_a1(ver):
    E = Env(ver)
    gw, M, M2 = gateway_key(f"a1/{ver}"), mh(1), mh(2)
    id1 = E.release(gw, 1, M)
    E.release(gw, 2, M2)
    id3 = E.release(gw, 3, M)                      # renewal of M: active again under id3
    assert E.verify(gw, M)["code"] == OK and E.active(gw) == id3
    rec = E.revoke(id1)                            # quorum revokes the OLD, superseded record of M
    ev = E.R.ev(rec, "ReleaseRevoked")
    stopped_running = E.verify(gw, M)["code"] == REVOKED      # the gateway running M (id3) now stops
    return E, gw, ev, stopped_running


@pytest.mark.parametrize("ver", ["v2", "v3"])
def test_A1_revoke_superseded_record_of_renewed_manifest(ver):
    E, gw, ev, stopped_running = scenario_a1(ver)
    assert consistent(E, gw), "active release is answered REVOKED (registry inconsistent)"
    assert ev["wasActive"] == stopped_running, \
        f"event wasActive={ev['wasActive']} but the running release was stopped={stopped_running}"


# ---------------------------------------------------------------------------------------------------------- A2
@pytest.mark.parametrize("ver", ["v2", "v3"])
def test_A2_activate_staged_release_of_revoked_manifest(ver):
    E = Env(ver)
    gw, M = gateway_key(f"a2/{ver}"), mh(3)
    id4 = E.release(gw, 1, M)
    id5 = E.release(gw, 2, M, activate=False)      # staged renewal of the same manifest
    E.revoke(id4)
    rec = E.activate(id5)
    assert not rec["ok"], "a staged release of a REVOKED manifest was activated"
    assert consistent(E, gw)


# ---------------------------------------------------------------------------------------------------------- A3
@pytest.mark.parametrize("ver", ["v2", "v3"])
def test_A3_no_rollback_to_older_staged_release_after_revocation(ver):
    E = Env(ver)
    gw, M1, M2, M3 = gateway_key(f"a3/{ver}"), mh(4), mh(5), mh(6)
    E.release(gw, 1, M1)
    id2 = E.release(gw, 2, M2, activate=False)     # staged, never activated
    id3 = E.release(gw, 3, M3)                     # newer release active
    E.revoke(id3)                                  # incident: the active release is revoked -> nothing active
    rec = E.activate(id2)                          # quorum (or a stale pending proposal) activates the OLDER v2
    assert not rec["ok"], "roll-back: a release older than the highest ever activated became active"


# ---------------------------------------------------------------------------------------------------------- A4
@pytest.mark.parametrize("ver", ["v2", "v3"])
def test_A4_abandoned_proposal_cannot_be_completed_by_one_key(ver):
    E = Env(ver)
    gw, M, BAD = gateway_key(f"a4/{ver}"), mh(7), mh(8)
    E.release(gw, 1, M)
    rec = E.R.propose_release(E.A[0], gw, 2, BAD, E.now() + TTL)      # A0 proposes, A1 declines (does nothing)
    aid = E.R.ev(rec, "ActionProposed", "actionId")
    E.ch.time_travel(E.now() + 2 * 86_400)                           # two days later
    rec2 = E.R.approve(E.A[2], aid)                                   # one other key completes it
    assert E.verify(gw, BAD)["code"] != OK, "an abandoned proposal was completed by one other key"


def test_A4_v3_cancel_and_withdraw():
    E = Env("v3")
    gw, M, BAD = gateway_key("a4b/v3"), mh(9), mh(10)
    E.release(gw, 1, M)
    rec = E.R.propose_release(E.A[0], gw, 2, BAD, E.now() + TTL)
    aid = E.R.ev(rec, "ActionProposed", "actionId")
    assert E.R.cancel(E.A[1], aid)["revert"].startswith("NotProposer")
    assert E.R.cancel(E.A[0], aid)["ok"]
    assert E.R.approve(E.A[2], aid)["revert"].startswith("ActionClosed")
    rec = E.R.propose_release(E.A[0], gw, 2, BAD, E.now() + TTL)
    aid = E.R.ev(rec, "ActionProposed", "actionId")
    assert E.R.withdraw(E.A[0], aid)["ok"]
    assert E.R.approve(E.A[2], aid)["ok"]                             # one valid approval left: not executed
    assert E.verify(gw, BAD)["code"] != OK and E.R.view("validApprovals", aid) == 1
    assert E.R.approve(E.A[1], aid)["ok"]                             # a second, current approval executes it
    assert E.verify(gw, BAD)["code"] == OK
