"""Regression tests of the round-6 TARGETED fixes (development; known before the v7 freeze).

Every test asserts the FIXED behaviour and is run against the v6 component (marked xfail(strict=True): the v6 run
MUST fail, otherwise pytest reports XPASS as an error) and against the v7 component (must pass).
  ANVIL=<anvil> python -m pytest tests/test_regression_v7.py -q -rxX
Linux-only fixes (A5 ownership walk, A6 exec-environment / maps, A7 order) are in tests/test_regression_v7_linux.py.
"""
import json
import struct
import sys
import threading
import time
from pathlib import Path

import numpy as np
import pytest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))

from eth_account import Account  # noqa: E402
from eth_utils import keccak  # noqa: E402

V6 = pytest.param("v6", marks=pytest.mark.xfail(strict=True, reason="v6 behaviour (the bug)"))
IMPL = [V6, "v7"]
TTL = 7 * 86400


# ============================================================================ A1: self-check fails closed
def _flip64(x, bits):
    u = struct.unpack("<Q", struct.pack("<d", x))[0]
    for b in bits:
        u ^= 1 << b
    return struct.unpack("<d", struct.pack("<Q", u))[0]


class _Alerts:
    def __init__(self):
        self.events, self.sent = [], 0

    def send(self, ev):
        self.events.append(ev)
        self.sent += 1


class _Reader:
    c = 0

    def is_revoked_ext(self, mh):
        return False


def _supervisor(impl, tmp):
    import formats_v6 as F
    import gateway_v6 as G6
    import gateway_v7 as G7
    import harness_v7_common as H
    import provision_v7 as PV
    b, _ = PV.make_bundle_v6(H.REF_BUNDLE, tmp / "b", ["0" * 64], H.RELATIONS)
    mc = json.loads((b / "manifest.json").read_text())["model_code"]
    v, det = F.verify_bundle_v6(b, "0" * 64, mc)
    cls = G7.SupervisorV7 if impl == "v7" else G6.SupervisorV6
    s = cls.__new__(cls)
    s.cfg, s.sd, s.records, s.records_seen, s.lock = {}, tmp, [], 0, threading.RLock()
    s.local, s.runtime_id, s.model_code, s.ex_sha, s.build = {}, "0" * 64, mc, None, "test"
    s.policy = F.effective_policy(v.m["policy"], {})[0]
    s.counters = {k: 0 for k in ("served", "unavailable", "degraded_served", "rows_nonfinite", "rows_out_of_domain",
                                 "rows_inconsistent", "local_checks", "local_check_s", "selfcheck_hash_s", "alarms",
                                 "alarm_events", "state_writes", "state_write_errors", "selfcheck_exceptions",
                                 "nonfinite_parameter", "nonfinite_scores", "load_refused_no_inbox")}
    s.alerts, s._alerted, s.rebuilds, s.n_local = _Alerts(), {}, [], 0
    s.state, s.reason, s.v, s.det = "EMPTY", None, None, None
    s.offline_used = s.offline_persisted = 0.0
    s._off_t = None
    s.alarm_acc = {"rows": 0, "alarms": 0, "t": time.monotonic()}
    s.reader = _Reader()
    s.last_selfcheck_exception = None
    s._install(v, det)
    return s


def _nan_fault(s, bits):
    p = next(q for q in s.det.prep.p if q.get("feature") == "Duration")
    p["mean_t"] = _flip64(float(p["mean_t"]), bits)
    return p


@pytest.mark.parametrize("bits", [[62], [62, 44, 35]], ids=["bit62", "bits62_44_35"])
@pytest.mark.parametrize("impl", IMPL)
def test_a1_selfcheck_fails_closed_on_nan_parameter(impl, bits, tmp_path):
    """R9 M1: bit 62 (top exponent bit) of Duration.mean_t (1.4353...) -> NaN; v6: the self-check raises and the
    monitor loop continues serving. Fixed: a detected fault (signed event, rebuild/quarantine/refuse)."""
    import math
    s = _supervisor(impl, tmp_path)
    p = _nan_fault(s, bits)
    assert math.isnan(p["mean_t"])
    r = s.do_local()                                   # v6: raises ValueError (non-finite value in a hashed document)
    assert r is not None and r["code"] != "OK"
    assert any(str(e.get("code", "")).startswith(("REFERENCE_", "SELFCHECK")) for e in s.alerts.events)
    pd = next(q for q in s.det.prep.p if q.get("feature") == "Duration")
    assert s.state == "REFUSED" or (s.state == "RUNNING" and math.isfinite(pd["mean_t"]))


@pytest.mark.parametrize("impl", IMPL)
def test_a1_serving_guard_refuses_nonfinite(impl, tmp_path):
    """Before any self-check runs: a NaN preprocessing parameter makes every score NaN (v6: decided benign)."""
    import gateway_v6 as G6
    s = _supervisor(impl, tmp_path)
    _nan_fault(s, [62])
    X = np.zeros((8, len(s.det.feature_schema["raw_features"])))
    with pytest.raises(G6.Unavailable):
        s.infer(X, None)


# ============================================================================ A2: TUF trusted root from the anchor
@pytest.mark.parametrize("impl", IMPL)
def test_a2_planted_root_in_state_dir_not_trusted(impl, tmp_path):
    import tuf_v6 as T6
    import tuf_v7 as T7
    R = T7.TufReaderV7 if impl == "v7" else T6.TufReaderV6
    adm = T6.AdminV6(tmp_path / "repo", mode="inproc").setup()
    gw = keccak(b"a2-gw")
    track = T6.own_track_id(gw)
    adm.release(track, 1, "aa" * 32, int(time.time()) + 86400)
    anchor = adm.anchor("http://x/metadata/")
    md = tmp_path / "state" / "tuf_metadata"
    rd = R(anchor, "http://x/metadata/", md, fetcher=T6.MemFetcher(adm.server.get))
    assert rd.verify(gw, bytes.fromhex("aa" * 32))["code"] == 0
    # same-account attacker: its own repository + its root planted in the writable state directory
    att = T6.AdminV6(tmp_path / "att", mode="inproc").setup()
    att.release(track, 5, "ee" * 32, int(time.time()) + 86400)
    for f in md.glob("*.json"):
        f.unlink()
    for f in (md / "root_history").glob("*.json"):
        f.unlink()
    (md / "root.json").write_bytes(att.root_bytes())
    rd2 = R(anchor, "http://x/metadata/", md, fetcher=T6.MemFetcher(att.server.get))
    with pytest.raises(T6.ReadErrorT):
        rd2.verify(gw, bytes.fromhex("ee" * 32))       # v6: code 0 (attacker release served)


@pytest.mark.parametrize("impl", ["v7"])
def test_a2_honest_root_rotation_still_followed(impl, tmp_path):
    import tuf_v6 as T6
    import tuf_v7 as T7
    adm = T6.AdminV6(tmp_path / "repo", mode="inproc").setup()
    gw = keccak(b"a2r-gw")
    track = T6.own_track_id(gw)
    adm.release(track, 1, "aa" * 32, int(time.time()) + 86400)
    anchor = adm.anchor("http://x/metadata/")
    md = tmp_path / "state" / "tuf_metadata"
    rd = T7.TufReaderV7(anchor, "http://x/metadata/", md, fetcher=T6.MemFetcher(adm.server.get))
    assert rd.verify(gw, bytes.fromhex("aa" * 32))["code"] == 0
    adm.rotate_approvers()
    adm.release(track, 2, "bb" * 32, int(time.time()) + 86400)
    rd2 = T7.TufReaderV7(anchor, "http://x/metadata/", md, fetcher=T6.MemFetcher(adm.server.get))
    r = rd2.verify(gw, bytes.fromhex("bb" * 32))
    assert r["code"] == 0 and r["epoch"] == 2


# ============================================================================ ledger helpers (anvil)
class _MemState:
    def __init__(self, data):
        self.status, self.data, self.writes = ("ok" if data else "missing"), dict(data), 0

    def save(self, data, important=True):
        self.data = json.loads(json.dumps(data))
        self.status = "ok"
        self.writes += 1


class _Env:
    def __init__(self):
        import harness_v7_common as H
        from attacks_v6 import ForgerV6
        from chain_v6 import AnvilNode, ChainV6, RegistryV6
        self.node = AnvilNode()
        self.ch = ChainV6("anvil", n_approvers=4, url=self.node.url)
        self.R = RegistryV6(self.ch)
        self.R.deploy(self.ch.approvers[:3], 2)
        self.A = sorted(self.ch.approvers[:3], key=lambda a: int(a.address, 16))
        self.F = ForgerV6(self.ch.w3, self.R.address)
        self.anchor = H.anchor_for_anvil(self.ch, self.R, self.ch.approvers[:3])

    def reader(self, impl, **kw):
        import lightclient_v6 as L6
        import lightclient_v7 as L7
        kw.setdefault("future_tolerance_s", 7 * 86400)
        cls = L7.ProofReaderV7 if impl == "v7" else L6.ProofReaderV6
        return cls(self.anchor, self.node.url, mode="dev", confirmations=0, **kw)

    def now(self):
        return max(int(time.time()), self.ch.now())


@pytest.fixture(scope="module")
def env():
    e = _Env()
    yield e
    e.node.stop()


def _outcome(rd, gw, m):
    import lightclient_v6 as L6
    try:
        return rd.verify(gw, m)["code"], None
    except L6.ReadError as ex:
        return "refused", ex.code


# ============================================================================ A3: A -> B -> A rollback of a running gateway
@pytest.mark.parametrize("impl", IMPL)
def test_a3_superseded_release_not_reaccepted(impl, env):
    from chain_v6 import own_track
    from manifest import gateway_key, manifest_hash
    ch, R, A, F = env.ch, env.R, env.A, env.F
    gw = gateway_key(f"a3-{impl}")
    t = own_track(gw)
    H1, H2 = manifest_hash({"a3": impl, "v": 1}), manifest_hash({"a3": impl, "v": 2})
    assert R.register_own(ch.relayer, A[:2], gw, 1, H1, env.now() + TTL)["ok"]
    st = _MemState({})
    rd = env.reader(impl, state=st)
    assert rd.verify(gw, H1)["code"] == 0
    assert R.register_own(ch.relayer, A[:2], gw, 2, H2, env.now() + TTL)["ok"]
    assert rd.verify(gw, H1)["code"] == 5                       # NOT_ACTIVE: H2 is active on the track
    # colluding sealers point the slot back to H1 and mark it Active again (storage rewrite)
    id1 = int(R.view("releaseOf", t, H1))
    L = F.L
    slot = L.mslot("releases", id1) + L.rel["status"][0]
    w = F.get(slot)
    off, nb = L.rel["status"][1], 1
    F.put(slot, (w & ~(((1 << (8 * nb)) - 1) << (8 * off))) | (1 << (8 * off)))
    F.activate(t, id1)
    F.mine()
    same = _outcome(rd, gw, H1)                                 # long-running gateway, same process
    restarted = _outcome(env.reader(impl, state=_MemState(st.data)), gw, H1)
    assert same == ("refused", "ROLLBACK") and restarted == ("refused", "ROLLBACK"), (same, restarted)


# ============================================================================ A4: monotonic re-anchor (plant channel)
def _synth(seed):
    S = sorted([Account.from_key(keccak(f"p4v7-sealer-{seed}-{i}".encode())) for i in range(4)],
               key=lambda a: int(a.address, 16))
    appr = [Account.from_key(keccak(f"p4v7-appr-{seed}-{i}".encode())) for i in range(3)]
    return S, appr


def _anchor_synth(S, appr, ck, issued_at=0):
    import lightclient_v6 as L6
    art = json.loads((HERE / "ModelRegistryV6.json").read_text())
    body = {"schema": "p4-trust-anchor/6", "backend": "ledger", "chain_id": 77, "registry": "0x" + "11" * 20,
            "code_keccak": art["runtime_code_keccak"], "sealers": [a.address for a in S],
            "approvers": [a.address for a in appr], "k": 2,
            "checkpoint": {"number": int(ck["number"], 16), "hash": ck["hash"], "timestamp": int(ck["timestamp"], 16)},
            "issued_at": issued_at}
    return L6.make_anchor(body, appr[:2])


def _rd_synth(impl, anchor, chain, **kw):
    import lightclient_v6 as L6
    import lightclient_v7 as L7
    from attacks_v4 import FakeRpc
    cls = L7.ProofReaderV7 if impl == "v7" else L6.ProofReaderV6
    rd = cls(anchor, "http://127.0.0.1:1", mode="clique", confirmations=2, **kw)
    rd.rpc = FakeRpc(chain)
    return rd


def _reanchor_doc(impl, S, appr, chain, n, seq, issued):
    import lightclient_v6 as L6
    body = {"schema": "p4-re-anchor/7" if impl == "v7" else "p4-reanchor/6", "registry": "0x" + "11" * 20,
            "chain_id": 77, "epoch": 0, "seq": seq, "sealers": [a.address for a in S],
            "checkpoint": {"number": n, "hash": chain[n]["hash"], "timestamp": int(chain[n]["timestamp"], 16)},
            "issued_at": issued}
    return L6.make_anchor(body, appr[:2], L6.REANCHOR_TAG)


@pytest.mark.parametrize("impl", IMPL)
def test_a4_older_genuine_reanchor_replay_refused(impl):
    import lightclient_v6 as L6
    from attacks_v4 import clique_chain
    old = L6._L4.EPOCH_LEN
    L6._L4.EPOCH_LEN = 100
    try:
        S, appr = _synth(1)
        t0 = int(time.time()) - 2000
        chain = clique_chain(S, 120, t0, epoch_len=100)
        rd = _rd_synth(impl, _anchor_synth(S, appr, chain[10]), chain)
        rd.sync()
        d1 = _reanchor_doc(impl, S, appr, chain, 50, 1, t0 + 50)
        d2 = _reanchor_doc(impl, S, appr, chain, 80, 2, t0 + 80)
        rd.accept_external({"type": "reanchor", "doc": d1, "via": "push"})
        rd.accept_external({"type": "reanchor", "doc": d2, "via": "push"})
        assert rd.ckpt[0] == 80
        with pytest.raises(L6.ReadError):
            rd.accept_external({"type": "reanchor", "doc": d1, "via": "push"})     # v6: accepted, checkpoint -> 50
        assert rd.ckpt[0] == 80
    finally:
        L6._L4.EPOCH_LEN = old


# ============================================================================ A10: anchor age bound
@pytest.mark.parametrize("impl", IMPL)
def test_a10_old_anchor_refused_until_fresh_reanchor(impl):
    import lightclient_v6 as L6
    from attacks_v4 import clique_chain
    old = L6._L4.EPOCH_LEN
    L6._L4.EPOCH_LEN = 100
    try:
        S, appr = _synth(2)
        t0 = int(time.time()) - 40 * 86400
        chain = clique_chain(S, 120, t0, epoch_len=100)
        anc = _anchor_synth(S, appr, chain[10], issued_at=t0 + 10)
        kw = {"max_anchor_age_s": 30 * 86400} if impl == "v7" else {}
        rd = _rd_synth(impl, anc, chain, future_tolerance_s=60 * 86400, **kw)
        with pytest.raises(L6.ReadError):
            rd.sync()                                    # v6: no bound, the 40-day-old anchor is used
        rd.accept_external({"type": "reanchor", "doc": _reanchor_doc(impl, S, appr, chain, 100, 1, int(time.time())),
                            "via": "provisioning"})
        assert rd.sync().number == 117
    finally:
        L6._L4.EPOCH_LEN = old


# ============================================================================ A9: revocation over the push channel
@pytest.mark.parametrize("impl", IMPL)
def test_a9_tuf_cold_gateway_accepts_k_signed_revocation(impl, tmp_path):
    """No cached targets.json: v6 refused every pushed revocation; fixed: verified against the anchored root's
    targets (approver) keys."""
    import base64

    import tuf_v6 as T6
    import tuf_v7 as T7
    R = T7.TufReaderV7 if impl == "v7" else T6.TufReaderV6
    adm = T6.AdminV6(tmp_path / "repo", mode="inproc").setup()
    anchor = adm.anchor("http://x/metadata/")
    rd = R(anchor, "http://x/metadata/", tmp_path / "md", fetcher=T6.MemFetcher(lambda n: None))
    msg = {"type": "tuf-revocations", "metadata_b64": base64.b64encode(adm.revocation_message("dd" * 32)).decode()}
    kind, added = rd.accept_external(msg)
    assert kind == "revocation" and added == ["dd" * 32]


@pytest.mark.parametrize("impl", ["v7"])
def test_a9_tuf_cold_gateway_refuses_k_minus_1_and_outsider(impl, tmp_path):
    import base64

    import tuf_v6 as T6
    import tuf_v7 as T7
    adm = T6.AdminV6(tmp_path / "repo", mode="inproc").setup()
    anchor = adm.anchor("http://x/metadata/")
    rd = T7.TufReaderV7(anchor, "http://x/metadata/", tmp_path / "md", fetcher=T6.MemFetcher(lambda n: None))
    one = adm.revocation_message("dd" * 32, key_paths=adm.approver_paths[:1])
    with pytest.raises(T6.ReadErrorT):
        rd.accept_external({"type": "tuf-revocations", "metadata_b64": base64.b64encode(one).decode()})
    other = T6.AdminV6(tmp_path / "other", mode="inproc").setup()
    with pytest.raises(T6.ReadErrorT):
        rd.accept_external({"type": "tuf-revocations",
                            "metadata_b64": base64.b64encode(other.revocation_message("dd" * 32)).decode()})


@pytest.mark.parametrize("impl", ["v7"])
def test_a9_tuf_old_set_revocation_after_rotation_refused(impl, tmp_path):
    """Shared rule: a revocation signed by a superseded approver set is refused on the push channel."""
    import base64

    import tuf_v6 as T6
    import tuf_v7 as T7
    adm = T6.AdminV6(tmp_path / "repo", mode="inproc").setup()
    gw = keccak(b"a9r")
    adm.release(T6.own_track_id(gw), 1, "aa" * 32, int(time.time()) + 86400)
    anchor = adm.anchor("http://x/metadata/")
    old_msg = adm.revocation_message("cc" * 32)
    adm.rotate_approvers()
    rd = T7.TufReaderV7(anchor, "http://x/metadata/", tmp_path / "md", fetcher=T6.MemFetcher(adm.server.get))
    rd.verify(gw, bytes.fromhex("aa" * 32))
    with pytest.raises(T6.ReadErrorT):
        rd.accept_external({"type": "tuf-revocations", "metadata_b64": base64.b64encode(old_msg).decode()})
    new_msg = adm.revocation_message("cc" * 32)
    assert rd.accept_external({"type": "tuf-revocations", "metadata_b64": base64.b64encode(new_msg).decode()})[0] \
        == "revocation"


@pytest.mark.parametrize("impl", IMPL)
def test_a9_ledger_old_epoch_revocation_push_refused_after_rotation(impl):
    """Shared rule on the ledger (v6 K6_24 accepted it over the push channel)."""
    import lightclient_v6 as L6
    from chain_v6 import K, payload_revoke
    from manifest import gateway_key, manifest_hash
    e = _Env()
    try:
        ch, R, A = e.ch, e.R, e.A
        gw = gateway_key("a9l")
        m1, m2 = manifest_hash({"a9": 1}), manifest_hash({"a9": 2})
        assert R.register_own(ch.relayer, A[:2], gw, 1, m1, e.now() + TTL)["ok"]
        assert R.register_own(ch.relayer, A[:2], gateway_key("a9x"), 1, m2, e.now() + TTL)["ok"]
        rb = R.revoke_bundle(A[:2], m2)
        assert R.relay_revoke(ch.relayer, rb)["ok"]
        new = sorted([a.address for a in ch.approvers[1:4]], key=lambda x: int(x, 16))
        assert R.rotate(ch.relayer, A[:2], new, 2)["ok"]
        rd = e.reader(impl)
        rd.verify(gw, m1)
        d = R.digest(K["Revoke"], payload_revoke(m2, rb["reason"]), 0, rb["deadline"], rb["nonce"])
        sigs = [bytes(a.unsafe_sign_hash(d).signature).hex() for a in sorted(A[:2], key=lambda a: int(a.address, 16))]
        msg = {"type": "revocation", "mh": m2.hex(), "reason": rb["reason"].hex(), "epoch": 0,
               "deadline": rb["deadline"], "nonce": rb["nonce"], "sigs": sigs}
        with pytest.raises(L6.ReadError):
            rd.accept_external(msg)
        assert _outcome(rd, gateway_key("a9x"), m2)[0] == 4                      # acts through the registry read
    finally:
        e.node.stop()


# ============================================================================ A11 finding: truncated header batch
@pytest.mark.parametrize("sc", ["tip", "full"])
@pytest.mark.parametrize("impl", IMPL)
def test_a11_truncated_header_batch_refused(impl, sc):
    """Found in development by the lying-node work (runs/v7/dev/repro_truncated_header_batch_v7.py): a node answers
    the header batch with the honest headers up to fn - 1 and ONE fork header at fn = head - c sealed by one sealer.
    v6 accepts the fork header as the confirmed head (0 confirmations). Fixed: HEADER_BATCH_INCOMPLETE."""
    import lightclient_v6 as L6
    import fuzz_lyingnode_v7 as FL
    from attacks_v4 import FakeRpc

    class TruncRpc(FakeRpc):
        def __init__(self, chain, fork):
            super().__init__(chain)
            self.fork = fork

        def batch(self, calls):
            out = super().batch(calls)
            ns = [int(p[0], 16) for _, p in calls]
            fn = int(self.fork["number"], 16)
            return out[:ns.index(fn)] + [self.fork] if fn in ns else out
    env = FL.HeaderEnv(seed=11)
    S = env.S
    chain = env.chains[sc]
    fn = len(chain) - 1 - 2
    recent = {S[(fn - 1) % 4].address, S[(fn - 2) % 4].address}
    rogue = next(a for a in S if a.address not in recent and a.address != S[fn % 4].address)
    fork = FL.seal_header(S, bytes.fromhex(chain[fn - 1]["hash"][2:]), fn, rogue, keccak(b"forged-state"),
                          int(time.time()))
    rd = env.reader(impl, sc)
    rd.rpc = TruncRpc(chain, fork)
    with FL.epoch_len(100):
        with pytest.raises(L6.ReadError):
            rd.sync()
