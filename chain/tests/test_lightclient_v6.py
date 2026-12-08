"""Development unit tests of ModelRegistryV6 + ProofReaderV6 on anvil (outcomes known before the v6 freeze).
  ANVIL=<anvil> python -m pytest tests/test_lightclient_v6.py -q"""
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import lightclient_v6 as LC  # noqa: E402
from attacks_v6 import ForgerV6, sign_action  # noqa: E402
from chain_v6 import (K, AnvilNode, ChainV6, RegistryV6, group_track, own_track, payload_release,  # noqa: E402
                      payload_revoke, reason32)
from manifest import gateway_key, manifest_hash  # noqa: E402

TTL = 7 * 86400


def now(ch):
    return max(int(time.time()), ch.now())


@pytest.fixture(scope="module")
def env():
    node = AnvilNode()
    ch = ChainV6("anvil", n_approvers=4, url=node.url)
    R = RegistryV6(ch)
    R.deploy(ch.approvers[:3], 2)
    from eth_utils import keccak
    body = {"schema": "p4-trust-anchor/6", "backend": "ledger", "chain_id": ch.chain_id, "registry": R.address,
            "code_keccak": "0x" + keccak(bytes(ch.w3.eth.get_code(R.address))).hex(), "sealers": [],
            "approvers": [a.address for a in ch.approvers[:3]], "k": 2, "checkpoint": None, "issued_at": 0}
    anchor = LC.make_anchor(body, ch.approvers[:2])
    yield node, ch, R, anchor
    node.stop()


def rd(env, **kw):
    node, ch, R, anchor = env
    return LC.ProofReaderV6(anchor, node.url, mode="dev", confirmations=0, future_tolerance_s=7 * 86400, **kw)


def test_own_and_group_and_revoke(env):
    node, ch, R, anchor = env
    A = ch.approvers[:2]
    g = gateway_key("t-own")
    assert R.register_own(ch.relayer, A, g, 1, manifest_hash({"t": 1}), now(ch) + TTL)["ok"]
    r = rd(env).verify(g, manifest_hash({"t": 1}))
    assert r["code"] == 0 and r["code"] == R.verify(g, manifest_hash({"t": 1}), now(ch))["code"]
    # group
    g2 = gateway_key("t-grp")
    name = b"grpA".ljust(32, b"\0")
    assert R.register_group(ch.relayer, A, name, 3, manifest_hash({"t": 2}), now(ch) + TTL)["ok"]
    assert R.assign(ch.relayer, A, name, [g2])["ok"]
    assert rd(env, group_mode=True).verify(g2, manifest_hash({"t": 2}))["code"] == 0
    assert rd(env, group_mode=False).verify(g2, manifest_hash({"t": 2}))["code"] == 1      # own mode ignores groups
    # own-track release of an assigned gateway reverts
    assert not R.register_own(ch.relayer, A, g2, 1, manifest_hash({"t": 3}), now(ch) + TTL)["ok"]
    assert R.revoke(ch.relayer, A, manifest_hash({"t": 2}))["ok"]
    assert rd(env, group_mode=True).verify(g2, manifest_hash({"t": 2}))["code"] == 4


def test_track_move_per_track_floor(env):
    node, ch, R, anchor = env
    A = ch.approvers[:2]
    g = gateway_key("t-move")
    n1, n2 = b"mv-hi".ljust(32, b"\0"), b"mv-lo".ljust(32, b"\0")
    assert R.register_group(ch.relayer, A, n1, 50, manifest_hash({"mv": 1}), now(ch) + TTL)["ok"]
    assert R.register_group(ch.relayer, A, n2, 3, manifest_hash({"mv": 2}), now(ch) + TTL)["ok"]
    assert R.assign(ch.relayer, A, n1, [g])["ok"]
    r = rd(env, group_mode=True)
    assert r.verify(g, manifest_hash({"mv": 1}))["code"] == 0
    assert R.assign(ch.relayer, A, n2, [g])["ok"]
    assert r.verify(g, manifest_hash({"mv": 2}))["code"] == 0                               # v5 refused (ROLLBACK)


def test_hidden_assignment_group_mode_never_own(env):
    node, ch, R, anchor = env
    A = ch.approvers[:2]
    g = gateway_key("t-hide")
    name = b"hide".ljust(32, b"\0")
    assert R.register_group(ch.relayer, A, name, 1, manifest_hash({"h": 1}), now(ch) + TTL)["ok"]
    assert R.assign(ch.relayer, A, name, [g])["ok"]
    F = ForgerV6(ch.w3, R.address)
    # sealers forge an own-track release (k-signed) and reset trackOf to 0
    ph = payload_release(own_track(g), 1, manifest_hash({"h": 2}), now(ch) + TTL)
    n = R.seq(K["Release"])
    F.release(90, own_track(g), manifest_hash({"h": 2}), 1, now(ch) + TTL,
              words=sign_action(A, ch.chain_id, R.address, 1, ph, 0, now(ch) + 3600, n), deadline=now(ch) + 3600,
              nonce=n)
    F.activate(own_track(g), 90, manifest_hash({"h": 2}))
    F.track_of(g, b"\0" * 32, 0)
    F.mine()
    assert rd(env, group_mode=True).verify(g, manifest_hash({"h": 2}))["code"] == 1        # NO_ACTIVE, never own


def test_withdrawal_after_relay_never_voids(env):
    """R2 M1 regression: a k-signed relayed record stays valid after a (rotated-out) signer withdraws."""
    node, ch, R, anchor = env
    A = sorted(ch.approvers[:3], key=lambda a: int(a.address, 16))
    g = gateway_key("t-wd")
    mh = manifest_hash({"wd": 1})
    exp = now(ch) + TTL
    dl, nc, sg = R.auth(A, K["Release"], payload_release(own_track(g), 1, mh, exp))
    d = R.digest(K["Release"], payload_release(own_track(g), 1, mh, exp), None, dl, nc)
    assert R.call_tx(ch.relayer, "registerSigned", [(g, 1, mh, exp, dl, nc), True, sg])["ok"]
    assert R.withdraw(A[0], d)["ok"]
    assert rd(env).verify(g, mh)["code"] == 0
    with pytest.raises(LC.ReadError):
        rd(env).accept_external({"type": "withdrawal", "signer": A[0].address, "digest": d.hex(), "sig": "00" * 65})


def test_rotation_immediate_and_rotated_out_set(env):
    node, ch, R, anchor = env
    A = sorted(ch.approvers[:3], key=lambda a: int(a.address, 16))
    g = gateway_key("t-rot")
    assert R.register_own(ch.relayer, A[:2], g, 1, manifest_hash({"r": 1}), now(ch) + TTL)["ok"]
    r = rd(env)
    assert r.verify(g, manifest_hash({"r": 1}))["code"] == 0
    new = sorted([a.address for a in ch.approvers[1:4]], key=lambda x: int(x, 16))
    assert R.rotate(ch.relayer, A[:2], new, 2)["ok"]
    assert int(R.view("epoch")) == 1
    assert rd(env).verify(g, manifest_hash({"r": 1}))["code"] == 0                          # old-epoch record valid
    B = sorted(ch.approvers[1:4], key=lambda a: int(a.address, 16))[:2]
    assert R.register_own(ch.relayer, B, g, 2, manifest_hash({"r": 2}), now(ch) + TTL)["ok"]
    assert r.verify(g, manifest_hash({"r": 2}))["code"] == 0
    # rotated-out quorum signs a new epoch-0 revocation, delivered externally -> refused
    x = [a for a in A if a.address not in new][0]
    b = rd(env)
    b.verify(g, manifest_hash({"r": 2}))
    ep0 = R.revoke_bundle([x, B[0]], manifest_hash({"r": 2}), nonce=1)
    msg = {"type": "revocation", "mh": manifest_hash({"r": 2}).hex(), "reason": ep0["reason"].hex(), "epoch": 0,
           "deadline": ep0["deadline"], "nonce": 99, "sigs": [s.hex() for s in ep0["sigs"]]}
    with pytest.raises(LC.ReadError):
        b.accept_external(msg)


def test_external_revocation_format_checks(env):
    node, ch, R, anchor = env
    r = rd(env)
    bad = {"type": "revocation", "mh": "00" * 32, "reason": "00" * 32, "epoch": 0, "deadline": 1, "nonce": 1,
           "sigs": ["ab" * 65] * 40}
    with pytest.raises(LC.ReadError) as e:
        r.accept_external(bad)
    assert "count" in str(e.value)
