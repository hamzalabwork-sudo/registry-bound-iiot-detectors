"""Regression tests of the round-7 TARGETED fixes (development; known before the v8 freeze).

Every test asserts the FIXED behaviour and runs against the v7 component (xfail(strict=True): the v7 run MUST fail for
the reported reason) and against the v8 component (must pass).
  ANVIL=<anvil> python -m pytest tests/test_regression_v8.py -q -rxX
Linux-only boot items (key modes, host-root attestation, read-only default) are in tests/test_regression_v8_linux.py.
"""
import base64
import json
import struct
import subprocess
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

V7 = pytest.param("v7", marks=pytest.mark.xfail(strict=True, reason="v7 behaviour (the reported defect)"))
IMPL = [V7, "v8"]
TTL = 7 * 86400


# ============================================================================ synthetic clique chain (A1)
def _synth():
    import lightclient_v6 as L6
    from attacks_v4 import clique_chain
    art = json.loads((HERE / "ModelRegistryV6.json").read_text())
    S = sorted([Account.from_key(keccak(f"p4v8-s{i}".encode())) for i in range(4)], key=lambda a: int(a.address, 16))
    appr = [Account.from_key(keccak(f"p4v8-a{i}".encode())) for i in range(3)]
    t0 = int(time.time()) - 2000
    chain = clique_chain(S, 60, t0, epoch_len=30000)
    ck = chain[10]
    body = {"schema": "p4-trust-anchor/6", "backend": "ledger", "chain_id": 77, "registry": "0x" + "11" * 20,
            "code_keccak": art["runtime_code_keccak"], "sealers": [a.address for a in S],
            "approvers": [a.address for a in appr], "k": 2,
            "checkpoint": {"number": int(ck["number"], 16), "hash": ck["hash"], "timestamp": int(ck["timestamp"], 16)},
            "issued_at": 0}
    return S, appr, chain, L6.make_anchor(body, appr[:2])


def _reader(impl, anchor, url, **kw):
    import lightclient_v7 as L7
    import lightclient_v8 as L8
    if impl == "v8":
        return L8.ProofReaderV8(anchor, url, mode="clique", confirmations=2, **kw)
    kw.pop("read_deadline_s", None)
    return L7.ProofReaderV7(anchor, url, mode="clique", confirmations=2, **kw)


HEADLIE = r'''
import json, sys, time
sys.path.insert(0, sys.argv[1]); sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1] + "/tests")
import test_regression_v8 as T
from attacks_v4 import FakeRpc
impl, lie = sys.argv[2], int(sys.argv[3])
S, appr, chain, anc = T._synth()
class Liar(FakeRpc):
    def call(s, m, p):
        if m == "eth_blockNumber":
            return hex(lie)
        return super().call(m, p)
rd = T._reader(impl, anc, "http://127.0.0.1:1")
rd.rpc = Liar(chain)
import lightclient_v4, lightclient_v6
lightclient_v4.time.sleep = lambda s: None; lightclient_v6.time.sleep = lambda s: None
t = time.perf_counter()
try:
    rd.sync(); out = "accepted"
except Exception as ex:
    out = getattr(ex, "code", type(ex).__name__)
print(json.dumps({"outcome": out, "s": time.perf_counter() - t, "headers_fetched": rd.headers_fetched}))
'''


def headlie(impl, lie, timeout):
    """R6's inflated-head recipe in a subprocess (a v7 run can loop for years): -> dict or {'outcome': 'timeout'}."""
    t = time.perf_counter()
    try:
        r = subprocess.run([sys.executable, "-c", HEADLIE, str(HERE), impl, str(lie)], capture_output=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"outcome": "timeout", "s": time.perf_counter() - t, "headers_fetched": None}
    try:
        return json.loads(r.stdout.decode().strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        return {"outcome": "error", "detail": r.stderr.decode()[-400:]}


@pytest.mark.parametrize("lie", [10 ** 9, 10 ** 10, 2 ** 62], ids=["1e9", "1e10", "2^62"])
@pytest.mark.parametrize("impl", IMPL)
def test_a1_inflated_head_refused_at_once(impl, lie):
    """R2 M2 / R6 M3: v7 iterates over the claimed gap before any fetch (1e9: ~50 s CPU; 2^62: years)."""
    r = headlie(impl, lie, timeout=20)
    assert r["outcome"] == "HEAD_IMPLAUSIBLE" and r["s"] < 2.0 and r["headers_fetched"] == 0, r


@pytest.mark.parametrize("mode", ["big", "big_cl"])
@pytest.mark.parametrize("impl", IMPL)
def test_a1_oversized_rpc_answer_refused(impl, mode):
    """R6 M3: v7 reads the whole body into memory (no cap)."""
    import lightclient_v6 as L6
    from netfault_v8 import FaultHttpServer
    S, appr, chain, anc = _synth()
    srv = FaultHttpServer(mode, big_bytes=64 << 20)
    try:
        rd = _reader(impl, anc, srv.url)
        with pytest.raises(L6.ReadError) as ei:
            rd.sync()
        assert ei.value.code == "RESPONSE_TOO_LARGE" and srv.bytes_sent < (24 << 20), (ei.value.code, srv.bytes_sent)
    finally:
        srv.stop()


def _run_bounded(fn, join_s):
    out = {}

    def run():
        t = time.perf_counter()
        try:
            out["result"] = fn()
        except Exception as ex:  # noqa: BLE001
            out["error"] = ex
        out["s"] = time.perf_counter() - t
    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join(join_s)
    out["finished"] = not th.is_alive()
    return out


@pytest.mark.parametrize("impl", IMPL)
def test_a1_drip_feeding_node_bounded_by_overall_deadline(impl):
    """R2 M1: per-socket timeouts only; a node sending one byte every 0.5 s holds the read open (here ~20 s for
    a 40-byte answer; unbounded for a longer one)."""
    from netfault_v8 import FaultHttpServer
    S, appr, chain, anc = _synth()
    srv = FaultHttpServer("drip", answer=b'{"jsonrpc":"2.0","id":1,"result":"0x4d"}', drip_s=0.5)
    try:
        rd = _reader(impl, anc, srv.url, read_deadline_s=3.0)
        o = _run_bounded(rd.sync, 8.0)
        assert o["finished"] and getattr(o.get("error"), "code", None) == "READ_DEADLINE" and o["s"] < 5.0, o
    finally:
        srv.stop()


def _push_msg(appr, mh, nonce=1, epoch=0, chain_id=77, registry="0x" + "11" * 20):
    from chain_v6 import payload_revoke, reason32
    import lightclient_v6 as L6
    from eth_utils import to_checksum_address
    r = reason32(b"revoked")
    dl = int(time.time()) + 3600
    d = L6.action_digest(chain_id, to_checksum_address(registry), L6.K_REVOKE, payload_revoke(mh, r), epoch, dl, nonce)
    sigs = [bytes(a.unsafe_sign_hash(d).signature).hex() for a in sorted(appr, key=lambda a: int(a.address, 16))]
    return {"type": "revocation", "mh": mh.hex(), "reason": r.hex(), "epoch": epoch, "deadline": dl, "nonce": nonce,
            "sigs": sigs, "via": "push"}


@pytest.mark.parametrize("impl", IMPL)
def test_a1_ledger_push_not_blocked_by_stalled_read(impl):
    """R2 M1: v7 verify() holds the reader lock across network I/O; accept_external waits on the same lock."""
    from netfault_v8 import FaultHttpServer
    S, appr, chain, anc = _synth()
    srv = FaultHttpServer("blackhole")
    try:
        rd = _reader(impl, anc, srv.url, read_deadline_s=8.0)
        threading.Thread(target=lambda: _run_bounded(lambda: rd.verify(b"\1" * 32, b"\2" * 32), 30), daemon=True).start()
        time.sleep(0.5)
        o = _run_bounded(lambda: rd.accept_external(_push_msg(appr[:2], b"\3" * 32)), 2.0)
        assert o["finished"] and o.get("result", (None,))[0] == "revocation", o
    finally:
        srv.stop()


@pytest.mark.parametrize("impl", IMPL)
def test_a1_tuf_push_not_blocked_by_stalled_read(impl, tmp_path):
    import tuf_v6 as T6
    import tuf_v7 as T7
    import tuf_v8 as T8
    from netfault_v8 import FaultHttpServer
    adm = T6.AdminV6(tmp_path / "repo", mode="inproc").setup()
    srv = FaultHttpServer("blackhole")
    try:
        url = srv.url + "/metadata/"
        anchor = adm.anchor(url)
        rd = (T8.TufReaderV8(anchor, url, tmp_path / "md", read_deadline_s=8.0) if impl == "v8" else
              T7.TufReaderV7(anchor, url, tmp_path / "md"))
        threading.Thread(target=lambda: _run_bounded(lambda: rd.verify(b"\1" * 32, b"\2" * 32), 30), daemon=True).start()
        time.sleep(0.5)
        msg = {"type": "tuf-revocations", "metadata_b64": base64.b64encode(adm.revocation_message("dd" * 32)).decode()}
        o = _run_bounded(lambda: rd.accept_external(msg), 2.0)
        assert o["finished"] and o.get("result", (None,))[0] == "revocation", o
    finally:
        srv.stop()


@pytest.mark.parametrize("impl", IMPL)
def test_a1_tuf_drip_feeding_repository_bounded(impl, tmp_path):
    import tuf_v6 as T6
    import tuf_v7 as T7
    import tuf_v8 as T8
    from netfault_v8 import FaultHttpServer
    adm = T6.AdminV6(tmp_path / "repo", mode="inproc").setup()
    srv = FaultHttpServer("drip", answer=b"{" + b" " * 200 + b"}", drip_s=0.5)
    try:
        url = srv.url + "/metadata/"
        anchor = adm.anchor(url)
        rd = (T8.TufReaderV8(anchor, url, tmp_path / "md", read_deadline_s=3.0) if impl == "v8" else
              T7.TufReaderV7(anchor, url, tmp_path / "md"))
        o = _run_bounded(lambda: rd.verify(b"\1" * 32, b"\2" * 32), 8.0)
        assert o["finished"] and getattr(o.get("error"), "code", None) == "READ_DEADLINE" and o["s"] < 5.0, o
    finally:
        srv.stop()


# ============================================================================ in-process supervisor (A2, A1 watchdog, A5)
class _Alerts:
    def __init__(self):
        self.events, self.sent = [], 0

    def send(self, ev):
        self.events.append(ev)
        self.sent += 1


class _RelState:
    def __init__(self):
        self.status, self.data, self.writes = "ok", {}, 0

    def save(self, d, important=True):
        self.data = dict(d)
        self.writes += 1


class _StubReader:
    """verify(): fresh OK answers; after stall() it blocks until unstall() (a blackholing registry)."""
    c = 0

    def __init__(self):
        self.go = threading.Event()
        self.go.set()
        self.revoked_ext, self._ext_lock, self.retired, self._ext_dirty, self.reads = {}, threading.Lock(), False, False, 0

    def stall(self):
        self.go.clear()

    def unstall(self):
        self.go.set()

    def verify(self, gw, mh):
        self.reads += 1
        self.go.wait(60)
        now = time.time()
        return {"code": 0, "code_static": 0, "now_eff": now, "block_ts": now - 0.2, "time_fresh": True, "block": 1,
                "active_manifest": bytes(mh), "version": 1, "expires_at": int(now) + 3600}

    def is_revoked_ext(self, mh):
        return bytes(mh).hex() in self.revoked_ext


def _supervisor(impl, tmp, policy=None, batch_hash=False):
    import formats_v6 as F
    import gateway_v7 as G7
    import gateway_v8 as G8
    import harness_v8_common as H
    import provision_v8 as PV
    b, _ = PV.make_bundle_v6(H.REF_BUNDLE, tmp / "b", ["0" * 64], H.RELATIONS)
    mc = json.loads((b / "manifest.json").read_text())["model_code"]
    v, det = F.verify_bundle_v6(b, "0" * 64, mc)
    cls = G8.SupervisorV8 if impl == "v8" else G7.SupervisorV7
    s = cls.__new__(cls)
    s.cfg, s.sd, s.records, s.records_seen, s.lock = {"reader": {"kind": "stub"}}, tmp, [], 0, threading.RLock()
    s.local, s.runtime_id, s.model_code, s.ex_sha, s.build = {}, "0" * 64, mc, None, "test"
    s.gw = b"\1" * 32
    s.policy = F.effective_policy(v.m["policy"], {})[0]
    s.counters = {k: 0 for k in ("served", "unavailable", "degraded_served", "rows_nonfinite", "rows_out_of_domain",
                                 "rows_inconsistent", "local_checks", "local_check_s", "selfcheck_hash_s", "alarms",
                                 "alarm_events", "state_writes", "state_write_errors", "selfcheck_exceptions",
                                 "nonfinite_parameter", "nonfinite_scores", "load_refused_no_inbox", "registry_reads",
                                 "registry_read_s", "thread_restarts", "request_time_stale", "reader_restarts",
                                 "batch_hash_n", "batch_hash_s", "batch_hash_pre_mismatch", "batch_hash_post_mismatch",
                                 "request_time_revoked")}
    s.alerts, s._alerted, s.rebuilds, s.n_local = _Alerts(), {}, [], 0
    s.state, s.reason, s.v, s.det = "EMPTY", None, None, None
    s.offline_used = s.offline_persisted = 0.0
    s._off_t = None
    s.alarm_acc = {"rows": 0, "alarms": 0, "t": time.monotonic()}
    s.reader = _StubReader()
    s.st_release = _RelState()
    s.st_reader = None
    s.stop, s.threads = threading.Event(), {}
    s.last_selfcheck_exception = None
    s.verified_load = True
    s._fresh_mono = s._fresh_age0 = s._last_ok = s._read_t0 = None
    s._reader_gen, s._tl, s._crit_ref, s.batch_hash, s.reader_stuck_s = 0, threading.local(), None, batch_hash, 2.0
    s._install(v, det)
    s.policy.update(policy or {})
    return s, v, det


def _row(det):
    return np.zeros((1, len(det.feature_schema["raw_features"])))


@pytest.mark.parametrize("policy", ["bounded", "fail_closed"])
@pytest.mark.parametrize("impl", IMPL)
def test_a2_freshness_enforced_at_request_time(impl, policy, tmp_path):
    """R2 M1: v7 serves unflagged while a registry read is in flight (state changes only when the read returns)."""
    import gateway_v6 as G6
    s, v, det = _supervisor(impl, tmp_path, {"on_failure": policy, "max_block_age_s": 2.0, "max_offline_s": 3.0})
    try:
        assert s.do_registry()["code"] == "OK"
        X = _row(det)
        d, deg, *_ = s.infer(X, None)
        assert not deg
        s.reader.stall()
        t_s = time.monotonic()
        threading.Thread(target=s.do_registry, daemon=True).start()
        flagged = blind = None
        while time.monotonic() - t_s < 7.0:
            try:
                _, deg, *_ = s.infer(X, None)
                if deg and flagged is None:
                    flagged = time.monotonic() - t_s
            except G6.Unavailable:
                flagged = flagged if flagged is not None else time.monotonic() - t_s
                blind = time.monotonic() - t_s
                break
            time.sleep(0.05)
        assert flagged is not None and flagged <= 2.5, (flagged, blind)
        if policy == "fail_closed":
            assert blind is not None and blind <= 2.5, blind
        else:
            assert blind is not None and 4.5 <= blind <= 5.8, (flagged, blind)       # A_max + B_off
    finally:
        s.reader.unstall()


@pytest.mark.parametrize("impl", IMPL)
def test_a1_watchdog_restarts_stuck_reader(impl, tmp_path, monkeypatch):
    """R6 M3: no watchdog for a stuck reader in v7 (only dead threads are restarted)."""
    import gateway_v8 as G8
    s, v, det = _supervisor(impl, tmp_path)
    s.policy["registry_interval_s"] = 0.5
    old = s.reader
    monkeypatch.setattr(G8, "_make_reader", lambda *a, **k: _StubReader())
    try:
        assert s.do_registry()["code"] == "OK"
        old.revoked_ext["ab" * 32] = {"via": "push"}
        old.stall()
        threading.Thread(target=s.do_registry, daemon=True).start()
        threading.Thread(target=s.watchdog, daemon=True).start()
        t0 = time.monotonic()
        ev = None
        while time.monotonic() - t0 < 6.0 and ev is None:
            ev = next((e for e in s.alerts.events if e.get("code") == "READER_STUCK_RESTARTED"), None)
            time.sleep(0.1)
        assert ev is not None and s.reader is not old and "ab" * 32 in s.reader.revoked_ext, ev
    finally:
        s.stop.set()
        old.unstall()


def _flip32(x, bit):
    u = struct.unpack("<I", struct.pack("<f", x))[0] ^ (1 << bit)
    return struct.unpack("<f", struct.pack("<I", u))[0]


@pytest.mark.parametrize("impl", IMPL)
def test_a5_batch_hash_refuses_a_batch_after_a_finite_weight_fault(impl, tmp_path):
    """R9 M1/M2: a finite huge weight (top exponent bit of |w| < 1) passes the NaN guard; v7 serves the batch."""
    import gateway_v6 as G6
    import torch
    s, v, det = _supervisor(impl, tmp_path, batch_hash=True)
    W = det.model.state_dict()["head.5.weight"]
    i = int(torch.argmin(torch.where((W.abs() > 0) & (W.abs() < 1), W.abs(), torch.ones_like(W))))  # smallest |w|
    r, c = divmod(i, W.shape[1])
    with torch.no_grad():
        W[r, c] = _flip32(float(W[r, c]), 30)
    assert np.isfinite(float(W[r, c])) and abs(float(W[r, c])) > 1e25
    with pytest.raises(G6.Unavailable):
        s.infer(_row(det), None)


# ============================================================================ A3 (ledger: anvil)
class _MemState:
    def __init__(self, data):
        self.status, self.data, self.writes = ("ok" if data else "missing"), dict(data), 0

    def save(self, data, important=True):
        self.data = json.loads(json.dumps(data))
        self.status = "ok"
        self.writes += 1


class _Env:
    def __init__(self):
        import harness_v8_common as H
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
        import lightclient_v7 as L7
        import lightclient_v8 as L8
        kw.setdefault("future_tolerance_s", 7 * 86400)
        cls = L8.ProofReaderV8 if impl == "v8" else L7.ProofReaderV7
        return cls(self.anchor, self.node.url, mode="dev", confirmations=0, **kw)

    def now(self):
        return max(int(time.time()), self.ch.now())


def _outcome(rd, gw, m):
    import lightclient_v6 as L6
    try:
        return rd.verify(gw, m)["code"], None
    except L6.ReadError as ex:
        return "refused", ex.code + " " + ex.detail[:60]


def _rev_msg(b, epoch=0):
    return {"type": "revocation", "mh": b["mh"].hex(), "reason": b["reason"].hex(), "epoch": epoch,
            "deadline": b["deadline"], "nonce": b["nonce"], "sigs": [s.hex() for s in b["sigs"]], "via": "push"}


@pytest.mark.parametrize("impl", IMPL)
def test_a3_pushed_unrelayed_revocation_does_not_suppress_the_onchain_one(impl):
    """R2 M3: a genuine k-signed but never-relayed revocation of X at counter n, pushed first, made v7 refuse the
    later on-chain revocation of the served H at the same counter as EQUIVOCATION (H kept serving)."""
    from manifest import gateway_key, manifest_hash
    e = _Env()
    try:
        ch, R, A = e.ch, e.R, e.A
        gw = gateway_key(f"a3eq-{impl}")
        H_, X = manifest_hash({"a3eq": impl, "m": "H"}), manifest_hash({"a3eq": impl, "m": "X"})
        assert R.register_own(ch.relayer, A[:2], gw, 1, H_, e.now() + TTL)["ok"]
        rd = e.reader(impl)
        assert rd.verify(gw, H_)["code"] == 0
        n = int(R.view("revSeq")) + 1
        bx = R.revoke_bundle(A[:2], X, nonce=n)                     # signed, never relayed
        assert rd.accept_external(_rev_msg(bx))[0] == "revocation"
        bh = R.revoke_bundle(A[:2], H_, nonce=n)                    # the genuine revocation of H, same counter
        assert R.relay_revoke(ch.relayer, bh)["ok"]
        assert _outcome(rd, gw, H_)[0] == 4
    finally:
        e.node.stop()


def _rotation(e, new_accts):
    """Rotate on chain to the set new_accts (k = 2) and return the k-signed rotation record for the push channel."""
    from chain_v6 import K, payload_rotate
    R, A, ch = e.R, e.A, e.ch
    new = sorted([a.address for a in new_accts], key=lambda x: int(x, 16))
    ha, hr, ca, cr = R.hw()
    ph = payload_rotate(new, 2, ha, hr, ca, cr)
    dl, nc = e.now() + 3600, ha + 1
    d = R.digest(K["Rotate"], ph, 0, dl, nc)
    sigs = [bytes(a.unsafe_sign_hash(d).signature).hex() for a in A[:2]]
    assert R.rotate(ch.relayer, A[:2], new, 2, deadline=dl, nonce=nc, hw=(ha, hr, ca, cr))["ok"]
    return {"approvers": new, "k": 2, "hwA": ha, "hwR": hr, "chainA": "0x" + ca.hex(), "chainR": "0x" + cr.hex(),
            "auth": {"epoch": 0, "deadline": dl, "nonce": nc, "sigs": sigs}}


@pytest.mark.parametrize("impl", IMPL)
def test_a3_ledger_cutoff_gateway_accepts_new_set_revocation_with_rotation_chain(impl):
    """R2 M4: a gateway that has not read the rotation refused every new-set revocation (no way to carry the set)."""
    from manifest import gateway_key, manifest_hash
    e = _Env()
    try:
        ch, R, A = e.ch, e.R, e.A
        gw = gateway_key(f"a3cut-{impl}")
        m1 = manifest_hash({"a3cut": impl})
        assert R.register_own(ch.relayer, A[:2], gw, 1, m1, e.now() + TTL)["ok"]
        rd = e.reader(impl)
        assert rd.verify(gw, m1)["code"] == 0                       # the gateway knows epoch 0 only
        new_accts = sorted(ch.approvers[1:4], key=lambda a: int(a.address, 16))
        rec = _rotation(e, new_accts)
        b = R.revoke_bundle(new_accts[:2], m1)                      # epoch-1 revocation, never relayed
        msg = {**_rev_msg(b, epoch=1), "rotations": [rec]}
        assert rd.accept_external(msg)[0] == "revocation"
        assert rd.is_revoked_ext(m1) and max(rd.sets) == 0           # carried set not adopted
    finally:
        e.node.stop()


def test_a3_ledger_rotation_chain_negative_controls():
    """v8 only: the carried chain must be k-signed by the known set; the push rule stays 'current set only'."""
    import lightclient_v6 as L6
    from manifest import gateway_key, manifest_hash
    e = _Env()
    try:
        ch, R, A = e.ch, e.R, e.A
        gw = gateway_key("a3neg")
        m1, m2 = manifest_hash({"a3neg": 1}), manifest_hash({"a3neg": 2})
        assert R.register_own(ch.relayer, A[:2], gw, 1, m1, e.now() + TTL)["ok"]
        rd = e.reader("v8")
        assert rd.verify(gw, m1)["code"] == 0
        old_b = R.revoke_bundle(A[:2], m2)                          # epoch-0 revocation (not relayed)
        new_accts = sorted(ch.approvers[1:4], key=lambda a: int(a.address, 16))
        rec = _rotation(e, new_accts)
        b = R.revoke_bundle(new_accts[:2], m1)
        bad1 = json.loads(json.dumps(rec))
        bad1["auth"]["sigs"] = bad1["auth"]["sigs"][:1]             # k - 1 old approvers
        bad2 = json.loads(json.dumps(rec))
        bad2["auth"]["nonce"] += 1                                  # wrong counter
        for bad in (bad1, bad2):
            with pytest.raises(L6.ReadError):
                rd.accept_external({**_rev_msg(b, epoch=1), "rotations": [bad]})
        outsider = [Account.create(), Account.create()]
        bo = dict(b)
        from chain_v6 import K, payload_revoke
        d = R.digest(K["Revoke"], payload_revoke(m1, b["reason"]), 1, b["deadline"], b["nonce"])
        bo["sigs"] = [bytes(a.unsafe_sign_hash(d).signature) for a in sorted(outsider, key=lambda a: int(a.address, 16))]
        with pytest.raises(L6.ReadError):
            rd.accept_external({**_rev_msg(bo, epoch=1), "rotations": [rec]})
        with pytest.raises(L6.ReadError):                           # old set after the carried chain: not current
            rd.accept_external({**_rev_msg(old_b, epoch=0), "rotations": [rec]})
        assert not rd.is_revoked_ext(m1) and not rd.is_revoked_ext(m2)
    finally:
        e.node.stop()


# ============================================================================ A3 (TUF)
@pytest.mark.parametrize("impl", IMPL)
def test_a3_tuf_cutoff_gateway_accepts_new_set_revocation_with_root_chain(impl, tmp_path):
    import tuf_v6 as T6
    import tuf_v7 as T7
    import tuf_v8 as T8
    adm = T6.AdminV6(tmp_path / "repo", mode="inproc").setup()
    gw = keccak(b"a3tuf")
    adm.release(T6.own_track_id(gw), 1, "aa" * 32, int(time.time()) + 86400)
    anchor = adm.anchor("http://x/metadata/")
    cls = T8.TufReaderV8 if impl == "v8" else T7.TufReaderV7
    rd = cls(anchor, "http://x/metadata/", tmp_path / "md", fetcher=T6.MemFetcher(adm.server.get))
    assert rd.verify(gw, bytes.fromhex("aa" * 32))["code"] == 0     # cached targets: the old approver keys
    adm.rotate_approvers()                                            # root v2: new approver keys (gateway cut off)
    msg = {"type": "tuf-revocations", "metadata_b64": base64.b64encode(adm.revocation_message("aa" * 32)).decode(),
           "root_chain_b64": [base64.b64encode(adm.root_bytes(2)).decode()]}
    assert rd.accept_external(msg)[0] == "revocation" and rd.is_revoked_ext(bytes.fromhex("aa" * 32))


def test_a3_tuf_root_chain_negative_controls(tmp_path):
    import tuf_v6 as T6
    import tuf_v8 as T8
    from tuf.api.metadata import Metadata
    adm = T6.AdminV6(tmp_path / "repo", mode="inproc").setup()
    anchor = adm.anchor("http://x/metadata/")
    rd = T8.TufReaderV8(anchor, "http://x/metadata/", tmp_path / "md", fetcher=T6.MemFetcher(lambda n: None))
    old_msg = adm.revocation_message("bb" * 32)
    adm.rotate_approvers()
    md = Metadata.from_bytes(adm.root_bytes(2))
    md.signatures.pop(next(iter(md.signatures)))                     # one root signature: below the threshold
    weak = base64.b64encode(md.to_bytes()).decode()
    good = base64.b64encode(adm.root_bytes(2)).decode()
    new = base64.b64encode(adm.revocation_message("bb" * 32)).decode()
    with pytest.raises(T6.ReadErrorT):
        rd.accept_external({"type": "tuf-revocations", "metadata_b64": new, "root_chain_b64": [weak]})
    with pytest.raises(T6.ReadErrorT):                              # old set after the carried chain: not current
        rd.accept_external({"type": "tuf-revocations", "metadata_b64": base64.b64encode(old_msg).decode(),
                            "root_chain_b64": [good]})
    with pytest.raises(T6.ReadErrorT):                              # new set without the chain
        rd.accept_external({"type": "tuf-revocations", "metadata_b64": new})
    assert not rd.is_revoked_ext(bytes.fromhex("bb" * 32))


@pytest.mark.parametrize("impl", ["v7", "v8"])
def test_a3_tuf_r2_scenario_control(impl, tmp_path):
    """Control (passes on v7 too): TUF has no per-class counters; a pushed unpublished revocation of X never blocks
    the published revocation of H."""
    import tuf_v6 as T6
    import tuf_v7 as T7
    import tuf_v8 as T8
    adm = T6.AdminV6(tmp_path / "repo", mode="inproc").setup()
    gw = keccak(b"a3r2")
    adm.release(T6.own_track_id(gw), 1, "aa" * 32, int(time.time()) + 86400)
    anchor = adm.anchor("http://x/metadata/")
    cls = T8.TufReaderV8 if impl == "v8" else T7.TufReaderV7
    rd = cls(anchor, "http://x/metadata/", tmp_path / "md", fetcher=T6.MemFetcher(adm.server.get))
    assert rd.verify(gw, bytes.fromhex("aa" * 32))["code"] == 0
    rd.accept_external({"type": "tuf-revocations",
                        "metadata_b64": base64.b64encode(adm.revocation_message("ee" * 32)).decode()})
    adm.revoke("aa" * 32)
    assert rd.verify(gw, bytes.fromhex("aa" * 32))["code"] == 4


@pytest.mark.parametrize("impl", ["v7", "v8"])
def test_revoked_answer_carries_the_active_release_fields(impl):
    """Found by the REGISTERED differential (V8_diff_*, freeze 1): the v8 freeze-1 revocation-first path returned zero
    track / id / version / active-release fields for a REVOKED manifest (the contract returns them; the supervisor's
    auto-reload needs active_manifest). Fixed on freeze 2; v7 passes too (its REVOKED path filled them)."""
    from chain_v6 import own_track
    from manifest import gateway_key, manifest_hash
    e = _Env()
    try:
        ch, R, A = e.ch, e.R, e.A
        gw = gateway_key(f"revfields-{impl}")
        H1, H2 = manifest_hash({"rf": impl, "v": 1}), manifest_hash({"rf": impl, "v": 2})
        assert R.register_own(ch.relayer, A[:2], gw, 1, H1, e.now() + TTL)["ok"]
        assert R.register_own(ch.relayer, A[:2], gw, 2, H2, e.now() + TTL)["ok"]
        assert R.revoke(ch.relayer, A[:2], H1)["ok"]
        rd = e.reader(impl)
        out = rd.verify(gw, H1)
        c = R.verify(gw, H1, e.now())
        assert out["code"] == 4 == c["code"]
        assert bytes(out["track"]) == own_track(gw) == bytes(c["track"])
        assert bytes(out["active_manifest"]) == H2 == bytes(c["active_manifest"])
        assert out["id"] == c["id"] and out["version"] == c["version"] and out["active_id"] == c["active_id"]
    finally:
        e.node.stop()
