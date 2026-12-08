"""Regression tests of the round-8 TARGETED fixes A1-A4 (development; known before the v9 freeze).

Every test asserts the FIXED behaviour and runs against the v8 component (xfail(strict=True): the v8 run MUST fail for
the reported reason) and against the v9 component (must pass). A5 (plant socket) is in tests/test_regression_v9_linux.py
(s28). Scenario helpers: scen_v9.py.
  python -m pytest tests/test_regression_v9.py -q -rxX            (--runxfail shows the v8 failure reasons)
"""
import base64
import json
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "tests"))

from eth_account import Account  # noqa: E402
from eth_utils import keccak  # noqa: E402

import scen_v9 as S  # noqa: E402

V8 = pytest.param("v8", marks=pytest.mark.xfail(strict=True, reason="v8 behaviour (the reported defect)"))
IMPL = [V8, "v9"]


# ============================================================================ A1 forging bound (R6 M1)
@pytest.mark.parametrize("N", [6, 7])
@pytest.mark.parametrize("impl", IMPL)
def test_a1_sub_majority_coalition_cannot_forge_the_confirmed_root(impl, N):
    """v8: floor(N/2) colluders (3 of 6, 3 of 7) forged the confirmed state root with a 3-block fork after honest
    pre-fork blocks (the window count included honest sealers)."""
    o = S.forge_sweep(impl, N, N // 2)
    assert not o["forged_accepted"], o


@pytest.mark.parametrize("impl", IMPL)
def test_a1_anchor_with_signed_confirmations_below_floor_refused(impl):
    import lightclient_v6 as L6
    from attacks_v4 import clique_chain
    Sx, appr = S.synth(6, "a1anc")
    ch = clique_chain(Sx, 20, int(time.time()) - 500, epoch_len=30000)
    anc = S.anchor(Sx, appr, ch[10], confirmations=2)
    with pytest.raises(L6.ReadError) as ei:
        S.reader(impl, anc, ch)
    assert ei.value.code == "ANCHOR_INVALID"


def test_a1_effective_confirmations_derived_from_n():
    from attacks_v4 import clique_chain
    for n, want in ((4, 2), (5, 2), (6, 3), (7, 3)):
        Sx, appr = S.synth(n, f"a1c{n}")
        ch = clique_chain(Sx, 20, int(time.time()) - 500, epoch_len=30000)
        assert S.reader("v9", S.anchor(Sx, appr, ch[10]), ch).c == want


def test_a1_majority_coalition_still_forges_limit():
    """The bound is tight: floor(N/2) + 1 colluders can forge (stated limit, not a defect)."""
    assert S.forge_sweep("v9", 6, 4)["forged_accepted"]


# ============================================================================ A2 fork detection (R6 M2)
@pytest.mark.parametrize("impl", IMPL)
def test_a2_deep_fork_latched_not_adopted_after_16_blocks(impl):
    d = S.deep_fork(impl)
    assert d["gap4"]["outcome"] == "refused"
    assert d["gap32"]["outcome"] == "refused" and d["gap32"]["code"] == "FORK_LATCHED", d["gap32"]
    ev = d["evidence"]
    assert ev and len(ev["ours"]) == 3 and len(ev["theirs"]) == 3 and ev["height"] == 47


@pytest.mark.parametrize("impl", IMPL)
def test_a2_offline_reader_refuses_a_branch_not_descending_from_its_checkpoint(impl):
    o = S.offline_fork(impl)
    assert o["outcome"]["outcome"] == "refused" and o["latched"], o["outcome"]


@pytest.mark.parametrize("impl", IMPL)
def test_a2_evidence_verified_and_latched_by_a_peer(impl):
    import lightclient_v9 as L9
    d = S.deep_fork("v9")
    peer = S.reader(impl, d["anchor"], d["A"][:50])
    assert S.sync(peer)["outcome"] == "accepted"
    peer.accept_external(d["evidence"])
    assert getattr(peer, "fork_latch", None) is not None
    assert S.sync(peer)["code"] == "FORK_LATCHED"
    assert isinstance(peer, L9.ProofReaderV9)


def test_a2_invalid_evidence_never_latches():
    """Negative controls: a keyless node cannot latch a gateway (unsealed / same branch / short branch)."""
    import lightclient_v6 as L6
    import lightclient_v9 as L9
    d = S.deep_fork("v9")
    ev = d["evidence"]
    peer = S.reader("v9", d["anchor"], d["A"][:50])
    bad = [dict(ev, theirs=list(ev["ours"])),                                    # same branch twice
           dict(ev, theirs=ev["theirs"][:1]),                                    # fewer than c + 1 headers
           dict(ev, theirs=[ev["theirs"][0], ev["theirs"][2], ev["theirs"][1]]),  # not linked
           dict(ev, chain_id=78)]
    blk = L9.hdr_from_rlp(ev["theirs"][1])
    blk["extraData"] = blk["extraData"][:-130] + "00" * 65                        # seal removed
    from lightclient_v4 import header_fields
    import rlp
    bad.append(dict(ev, theirs=[ev["theirs"][0], rlp.encode(header_fields(blk)).hex(), ev["theirs"][2]]))
    for b in bad:
        with pytest.raises(L6.ReadError):
            peer.accept_external(b)
    assert peer.fork_latch is None and S.sync(peer)["outcome"] == "accepted"


def test_a2_reanchor_clears_the_latch():
    import lightclient_v7 as L7
    d = S.deep_fork("v9")
    r, B = d["reader"], d["B"]
    cp = B[70]
    body = {"schema": L7.REANCHOR_SCHEMA_V7, "registry": "0x" + "11" * 20, "chain_id": 77, "epoch": 0, "seq": 1,
            "sealers": [a.address for a in d["S"]],
            "checkpoint": {"number": 70, "hash": cp["hash"], "timestamp": int(cp["timestamp"], 16)},
            "issued_at": int(time.time())}
    r.reanchor(L7.make_reanchor_v7(body, d["appr"][:2]))
    assert r.fork_latch is None and S.sync(r)["outcome"] == "accepted"


def test_a2_honest_long_gap_linked():
    o = S.honest_gap("v9")
    assert o["outcome"]["outcome"] == "accepted" and o["unproven"] == 0


# ============================================================================ A3 monotone secure clock (R6 M3)
@pytest.mark.parametrize("impl", IMPL)
def test_a3_ledger_drip_of_genuine_headers_makes_the_age_grow(impl):
    o = S.drip_ledger(impl, steps=4, step_s=2.0)
    assert o["ages"][-1] >= o["ages"][0] + 2.5, o


@pytest.mark.parametrize("impl", IMPL)
def test_a3_tuf_drip_of_genuine_timestamps_makes_the_age_grow(impl, tmp_path):
    o = S.drip_tuf(impl, tmp_path, steps=4, step_s=2.0)
    assert o["ages"][-1] >= o["ages"][0] + 2.5, o


# ============================================================================ A4 pushed revocations expire (R2 M1)
def _rev(appr, mh, dl, epoch=0, nonce=1):
    import lightclient_v6 as L6
    from chain_v6 import payload_revoke, reason32
    from eth_utils import to_checksum_address
    r = reason32(b"revoked")
    d = L6.action_digest(77, to_checksum_address("0x" + "11" * 20), L6.K_REVOKE, payload_revoke(mh, r), epoch, dl,
                         nonce)
    sigs = [bytes(a.unsafe_sign_hash(d).signature).hex() for a in sorted(appr, key=lambda a: int(a.address, 16))]
    return {"type": "revocation", "mh": mh.hex(), "reason": r.hex(), "epoch": epoch, "deadline": dl, "nonce": nonce,
            "sigs": sigs, "via": "push"}


def _rot(appr_old, new, dl, hwa=0):
    import lightclient_v6 as L6
    from chain_v6 import payload_rotate
    from eth_utils import to_checksum_address
    addrs = sorted([a.address for a in new], key=lambda x: int(x, 16))
    ca = cr = b"\0" * 32
    ph = payload_rotate(addrs, 2, hwa, 0, ca, cr)
    d = L6.action_digest(77, to_checksum_address("0x" + "11" * 20), L6.K_ROTATE, ph, 0, dl, hwa + 1)
    sigs = [bytes(a.unsafe_sign_hash(d).signature).hex() for a in sorted(appr_old[:2], key=lambda a: int(a.address, 16))]
    return {"approvers": addrs, "k": 2, "hwA": hwa, "hwR": 0, "chainA": "0x" + ca.hex(), "chainR": "0x" + cr.hex(),
            "auth": {"epoch": 0, "deadline": dl, "nonce": hwa + 1, "sigs": sigs}}


def _push_reader(impl, tag):
    from attacks_v4 import clique_chain
    Sx, appr = S.synth(4, tag)
    ch = clique_chain(Sx, 40, int(time.time()) - 600, epoch_len=30000)
    r = S.reader(impl, S.anchor(Sx, appr, ch[10]), ch)
    assert S.sync(r)["outcome"] == "accepted"
    return r, appr


@pytest.mark.parametrize("impl", IMPL)
def test_a4_expired_pushed_revocation_refused(impl):
    import lightclient_v6 as L6
    r, appr = _push_reader(impl, "a4exp")
    with pytest.raises(L6.ReadError):
        r.accept_external(_rev(appr[:2], b"\5" * 32, int(time.time()) - 60))
    assert not r.is_revoked_ext(b"\5" * 32)


def test_a4_unexpired_pushed_revocation_accepted_control():
    r, appr = _push_reader("v9", "a4ok")
    assert r.accept_external(_rev(appr[:2], b"\6" * 32, int(time.time()) + 600))[0] == "revocation"


@pytest.mark.parametrize("impl", IMPL)
def test_a4_carried_rotation_older_than_the_view_refused(impl):
    import lightclient_v6 as L6
    r, appr = _push_reader(impl, "a4rot")
    new = [Account.from_key(keccak(f"a4rot-new-{i}".encode())) for i in range(3)]
    rot = _rot(appr, new, int(r.ckpt_ts) - 100)
    msg = dict(_rev(new[:2], b"\7" * 32, int(time.time()) + 600, epoch=1), rotations=[rot])
    with pytest.raises(L6.ReadError):
        r.accept_external(msg)


def test_a4_carried_rotation_control_accepted():
    r, appr = _push_reader("v9", "a4rotok")
    new = [Account.from_key(keccak(f"a4rotok-new-{i}".encode())) for i in range(3)]
    rot = _rot(appr, new, int(time.time()) + 600)
    msg = dict(_rev(new[:2], b"\7" * 32, int(time.time()) + 600, epoch=1), rotations=[rot])
    assert r.accept_external(msg)[0] == "revocation"


def _tuf(impl, tmp):
    import tuf_v6 as T6
    import tuf_v8 as T8
    import tuf_v9 as T9
    adm = T6.AdminV6(tmp / "repo", mode="inproc").setup()
    gw = keccak(b"a4tuf")
    adm.release(T6.own_track_id(gw), 1, "aa" * 32, int(time.time()) + 86400)
    adm.revoke("ab" * 32)
    anchor = adm.anchor("http://x/metadata/")
    cls = T9.TufReaderV9 if impl == "v9" else T8.TufReaderV8
    rd = cls(anchor, "http://x/metadata/", tmp / "md", fetcher=T6.MemFetcher(adm.server.get))
    assert rd.verify(gw, bytes.fromhex("aa" * 32))["code"] == 0
    assert rd.verify(gw, bytes.fromhex("ab" * 32))["code"] == 4         # caches the revocations metadata
    return adm, rd


@pytest.mark.parametrize("impl", IMPL)
def test_a4_tuf_expired_pushed_revocation_refused(impl, tmp_path):
    import tuf_v6 as T6
    adm, rd = _tuf(impl, tmp_path)
    old = adm.meta_expiry_s
    adm.meta_expiry_s = 1
    raw = adm.revocation_message("cc" * 32)
    adm.meta_expiry_s = old
    time.sleep(2.2)
    with pytest.raises(T6.ReadErrorT):
        rd.accept_external({"type": "tuf-revocations", "metadata_b64": base64.b64encode(raw).decode()})
    assert not rd.is_revoked_ext(bytes.fromhex("cc" * 32))


@pytest.mark.parametrize("impl", IMPL)
def test_a4_tuf_withdrawn_superseded_revocation_refused(impl, tmp_path):
    """TUF withdrawal: the approvers publish the next revocations version WITHOUT the target; the signed-but-
    unpublished version is then pushed."""
    import tuf_v6 as T6
    adm, rd = _tuf(impl, tmp_path)
    raw = adm.revocation_message("cd" * 32)                         # signed, never published (withdrawn)
    adm.revoke("ce" * 32)                                           # published version, same number, without cd
    gw = keccak(b"a4tuf")
    rd.verify(gw, bytes.fromhex("ce" * 32))                         # the reader caches the published version
    with pytest.raises(T6.ReadErrorT):
        rd.accept_external({"type": "tuf-revocations", "metadata_b64": base64.b64encode(raw).decode()})
    assert not rd.is_revoked_ext(bytes.fromhex("cd" * 32))


def test_a4_tuf_unexpired_push_control(tmp_path):
    adm, rd = _tuf("v9", tmp_path)
    raw = adm.revocation_message("cf" * 32)
    assert rd.accept_external({"type": "tuf-revocations",
                               "metadata_b64": base64.b64encode(raw).decode()})[0] == "revocation"


# ============================================================================ A2 at gateway level: alert + gossip
def supervisor_with_reader(impl, tmp, reader, peers):
    import test_regression_v8 as TR8
    import gateway_v8 as G8
    import gateway_v9 as G9
    s, v, det = TR8._supervisor("v8", tmp)
    if impl == "v9":
        s.__class__ = G9.SupervisorV9
        s.range_check, s._range_ref, s._fork_alerted = False, None, None
        s._plant_lock, s._peer_conns = threading.Lock(), {}
        for k in ("range_check_n", "range_check_s", "range_check_mismatch", "fork_evidence_alerts",
                  "fork_evidence_gossiped", "plant_peer_refused", "plant_peer_cap", "infer_n", "t_pre_s",
                  "t_decide_s", "t_post_s", "external_accepted", "external_rejected"):
            s.counters[k] = 0
    else:
        assert isinstance(s, G8.SupervisorV8)
        for k in ("external_accepted", "external_rejected"):
            s.counters[k] = 0
    s.cfg["gossip_peers"] = peers
    s.gossip_seen = set()
    s.reader = reader
    return s, v


@pytest.mark.parametrize("impl", IMPL)
def test_a2_gateway_alerts_and_gossips_fork_evidence(impl, tmp_path):
    from attacks_v4 import FakeRpc
    d = S.deep_fork(impl)
    rd = S.reader(impl, d["anchor"], d["A"][:50])
    S.sync(rd)
    rd.rpc = FakeRpc(d["B"][:52])
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", 0))
    u.settimeout(3.0)
    s, v = supervisor_with_reader(impl, tmp_path, rd, [["127.0.0.1", u.getsockname()[1]]])
    s.registry(v.mh)
    assert any(e["code"] == "FORK_EVIDENCE" for e in s.alerts.events), [e["code"] for e in s.alerts.events]
    msg = json.loads(u.recvfrom(65535)[0])
    peer = S.reader("v9", d["anchor"], d["A"][:50])
    S.sync(peer)
    peer.accept_external(msg)
    assert peer.fork_latch is not None
