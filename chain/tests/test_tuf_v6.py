"""Development unit tests of tuf_v6 (repository, reader, key separation, keep-alive, secure time, track moves).
  python -m pytest tests/test_tuf_v6.py -q
In-memory mirror (MemFetcher) for reader logic; a separate `serve` process over plain HTTP for key separation and
keep-alive; the HTTPS keep-alive test is skipped on Windows (the desktop antivirus re-signs all TLS) and runs on s28.
"""
import base64
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import tuf_v6 as T  # noqa: E402
from lightclient_v5 import MacStateV5  # noqa: E402

BASE = "mem://repo/metadata/"
GW = bytes.fromhex("11" * 32)
GW2 = bytes.fromhex("22" * 32)
M = [bytes([i]) * 32 for i in range(1, 10)]
FAR = int(time.time()) + 10 * 86400


def admin(tmp, **kw):
    return T.AdminV6(tmp / "repo", **kw).setup()


def reader(adm, tmp, name, group=False, src=None, anchor=None, **kw):
    a = anchor or T.make_anchor(adm.root_bytes(), BASE)
    return T.TufReaderV6(a, BASE, tmp / name, group_mode=group, fetcher=T.MemFetcher(src or adm.server.get), **kw)


def mirror_with(adm, overrides):
    d = dict(adm.server.store)
    d.update(overrides)
    return d


def test_track_ids_namespaced():
    assert T.own_track_id(GW) != T.group_track_id(GW)
    assert len(T.own_track_id(GW)) == 64 and T.group_track_id("grpA") == T.group_track_id(b"grpA")


def test_own_and_group_modes(tmp_path):
    adm = admin(tmp_path)
    own = T.own_track_id(GW)
    adm.release(own, 1, M[0].hex(), FAR)
    r_own = reader(adm, tmp_path, "own")
    out = r_own.verify(GW, M[0])
    assert out["code"] == 0 and out["version"] == 1 and out["track"] == own and out["epoch"] == 1
    assert r_own.verify(GW, M[1])["code"] == 2
    # group-mode gateway: an own-track release exists but no assignment -> NO_ACTIVE, never the own track
    r_grp = reader(adm, tmp_path, "grp", group=True)
    assert r_grp.verify(GW, M[0])["code"] == 1
    g = T.group_track_id("grpA")
    adm.release(g, 1, M[2].hex(), FAR)
    adm.assign(GW.hex(), g)
    assert r_grp.verify(GW, M[2])["code"] == 0
    assert r_grp.verify(GW, M[0])["code"] == 2
    # the own-mode gateway ignores the assignment
    assert r_own.verify(GW, M[0])["code"] == 0 and r_own.verify(GW, M[2])["code"] == 2
    # revocation (published) is terminal and persisted
    adm.revoke(M[2].hex())
    assert r_grp.verify(GW, M[2])["code"] == 4 and r_grp.is_revoked_ext(M[2])


def test_track_move_per_track_floor(tmp_path):
    adm = admin(tmp_path)
    g1, g2 = T.group_track_id("big"), T.group_track_id("small")
    adm.release(g1, 50, M[0].hex(), FAR)
    adm.release(g2, 3, M[1].hex(), FAR)
    adm.assign(GW.hex(), g1)
    rd = reader(adm, tmp_path, "gw", group=True)
    assert rd.verify(GW, M[0])["code"] == 0 and rd.floors()["track_floors"][g1] == 50
    adm.assign(GW.hex(), g2)                         # track move 50 -> 3
    out = rd.verify(GW, M[1])
    assert out["code"] == 0 and out["version"] == 3
    assert rd.floors()["track_floors"] == {g1: 50, g2: 3}


def test_old_bin_fresh_and_history(tmp_path):
    """Colluding online keys serve an older (unexpired) assignment bin: fresh group gateway -> NO_ACTIVE (never the
    own track); long-running gateway -> ROLLBACK; with its TUF cache wiped, the reader's own floor -> ROLLBACK."""
    adm = admin(tmp_path)
    own, g = T.own_track_id(GW), T.group_track_id("grpA")
    adm.release(own, 1, M[0].hex(), FAR)
    adm.release(g, 1, M[1].hex(), FAR)
    b = adm.assign_bin(GW.hex())
    meta_before = adm.server.snapshot_meta()
    adm.assign(GW.hex(), g)
    st = MacStateV5(tmp_path / "st.json", b"k" * 32, "t6", persist_min_s=0)
    hist = reader(adm, tmp_path, "hist", group=True, state=st)
    assert hist.verify(GW, M[1])["code"] == 0
    meta = adm.server.snapshot_meta()
    meta[b] = meta_before[b]
    sv = adm.server.stats()["snapshot"] + 1
    forged = {f"{sv}.snapshot.json": adm.server.forge_snapshot(meta, sv),
              "timestamp.json": adm.server.forge_timestamp(sv, adm.server.ts_version + 1, int(time.time()))}
    src = mirror_with(adm, forged)
    fresh = reader(adm, tmp_path, "fresh", group=True, src=src)
    assert fresh.verify(GW, M[0])["code"] == 1
    hist.fetcher = T.MemFetcher(src)
    with pytest.raises(T.ReadErrorT) as e:
        hist.verify(GW, M[1])
    assert e.value.code == "ROLLBACK"
    # cache wiped (metadata dir lost), MAC state kept
    st2 = MacStateV5(tmp_path / "st.json", b"k" * 32, "t6", persist_min_s=0)
    wiped = reader(adm, tmp_path, "wiped", group=True, src=src, state=st2)
    with pytest.raises(T.ReadErrorT) as e:
        wiped.verify(GW, M[1])
    assert e.value.code == "ROLLBACK"
    # provisioning floors in the anchor bound the fresh window
    prov = adm.anchor(BASE, provision=True)
    fp = reader(adm, tmp_path, "fresh_prov", group=True, src=src, anchor=prov)
    with pytest.raises(T.ReadErrorT) as e:
        fp.verify(GW, M[1])
    assert e.value.code == "ROLLBACK"


def test_forgeries_refused(tmp_path):
    adm = admin(tmp_path, n=3, k=2)
    own = T.own_track_id(GW)
    adm.release(own, 1, M[0].hex(), FAR)
    rd = reader(adm, tmp_path, "gw")
    assert rd.verify(GW, M[0])["code"] == 0
    b = adm.track_bin(own)
    # release signed by k-1 approvers
    v, out = adm.update([(b, lambda t: t.targets.__setitem__(*adm._release_tf(own, 2, M[1].hex(), FAR)))],
                        publish=False, approver_ids=[0])
    meta = adm.server.snapshot_meta()
    meta[b] = v[b]
    sv = adm.server.stats()["snapshot"] + 5
    src = mirror_with(adm, {f"{v[b]}.{b}.json": out[b], f"{sv}.snapshot.json": adm.server.forge_snapshot(meta, sv),
                            "timestamp.json": adm.server.forge_timestamp(sv, adm.server.ts_version + 5,
                                                                         int(time.time()))})
    for name in ("hist", "fresh"):
        r = rd if name == "hist" else reader(adm, tmp_path, "fresh1", src=src)
        r.fetcher = T.MemFetcher(src)
        with pytest.raises(T.ReadErrorT) as e:
            r.verify(GW, M[1])
        assert e.value.code == "REJECTED"
    # a role signed by the ONLINE keys
    t = adm._next_targets(b)
    t.targets.__setitem__(*adm._release_tf(own, 9, M[2].hex(), FAR))
    fake = adm.server.forge_role(t)
    src2 = mirror_with(adm, {f"{t.version}.{b}.json": fake})
    meta = adm.server.snapshot_meta()
    meta[b] = t.version
    sv += 1
    src2[f"{sv}.snapshot.json"] = adm.server.forge_snapshot(meta, sv)
    src2["timestamp.json"] = adm.server.forge_timestamp(sv, adm.server.ts_version + 9, int(time.time()))
    r = reader(adm, tmp_path, "fresh2", src=src2)
    with pytest.raises(T.ReadErrorT) as e:
        r.verify(GW, M[2])
    assert e.value.code == "REJECTED"


def test_issued_is_signed(tmp_path):
    adm = admin(tmp_path)
    ts = json.loads(adm.server.get("timestamp.json"))
    ts["signed"]["issued"] += 1000
    src = mirror_with(adm, {"timestamp.json": json.dumps(ts, separators=(",", ":")).encode()})
    with pytest.raises(T.ReadErrorT) as e:
        reader(adm, tmp_path, "gw", src=src).verify(GW, M[0])
    assert e.value.code == "REJECTED"


def test_external_revocations(tmp_path):
    adm = admin(tmp_path)
    own = T.own_track_id(GW)
    adm.release(own, 1, M[0].hex(), FAR)
    rd = reader(adm, tmp_path, "gw")
    assert rd.verify(GW, M[0])["code"] == 0

    def msg(b, **kw):
        return {"type": "tuf-revocations", "metadata_b64": base64.b64encode(b).decode(), **kw}
    good = adm.revocation_message(M[0].hex())
    doc = json.loads(good)
    # wrong role name, extra path, too many signatures, oversize: refused before any signature verification
    bad = []
    bad.append(msg(good, role="assignments"))
    d2 = json.loads(good)
    d2["signed"]["targets"][f"assign/{GW.hex()}"] = d2["signed"]["targets"][f"revoked/{M[0].hex()}"]
    bad.append(msg(json.dumps(d2).encode()))
    d3 = json.loads(good)
    d3["signatures"] = d3["signatures"] + [{"keyid": "ab" * 32, "sig": "cd" * 64},
                                           {"keyid": "ef" * 32, "sig": "cd" * 64}]
    bad.append(msg(json.dumps(d3).encode()))
    bad.append(msg(b"{" + b" " * (70 * 1024) + b"}"))
    for m_ in bad:
        with pytest.raises(T.ReadErrorT):
            rd.accept_external(m_)
    assert rd.ext_sig_checks == 0 and rd.ext_refused_precheck == 4
    # k-1 signatures: refused after verification
    d4 = dict(doc)
    d4["signatures"] = doc["signatures"][:1]
    with pytest.raises(T.ReadErrorT):
        rd.accept_external(msg(json.dumps(d4).encode()))
    assert rd.ext_sig_checks == 1
    # rotated-out approver keys (after a root-signed rotation the gateway has read)
    old_paths = list(adm.approver_paths)
    adm.rotate_approvers()
    assert rd.verify(GW, M[0])["epoch"] == 2
    stale = adm.revocation_message(M[0].hex(), key_paths=old_paths[:2])
    with pytest.raises(T.ReadErrorT):
        rd.accept_external(msg(stale))
    assert not rd.is_revoked_ext(M[0])
    fresh_msg = adm.revocation_message(M[0].hex())
    kind, added = rd.accept_external(msg(fresh_msg))
    assert kind == "revocation" and added == [M[0].hex()]
    assert rd.verify(GW, M[0])["code"] == 4


class Clock:
    def __init__(self, t):
        self.t = float(t)

    def __call__(self):
        return self.t


def test_secure_time_cold_start(tmp_path):
    """Frozen endpoint + rolled-back wall clock after a reboot: never time_fresh; an honest newer issued time ends
    the cold start."""
    rc = Clock(time.time())
    adm = admin(tmp_path, clock=rc)
    own = T.own_track_id(GW)
    adm.release(own, 1, M[0].hex(), FAR)
    sp = tmp_path / "st.json"
    st = MacStateV5(sp, b"k" * 32, "t6", persist_min_s=0)
    rd = reader(adm, tmp_path, "gw", state=st, persist_min_s=5.0)
    assert rd.verify(GW, M[0])["time_fresh"] is True               # no state: first issued time accepted (TOFU)
    for _ in range(3):
        rc.t += 2
        adm.server.heartbeat()
        rd.verify(GW, M[0])
    frozen = adm.server.get("timestamp.json")
    last_issued = rd.max_issued
    assert last_issued < rd.floors()["persisted_issued"] + 5.0
    # reboot; the endpoint replays the last timestamp; the wall clock is held at the replayed issued time
    src = mirror_with(adm, {"timestamp.json": frozen})
    wall = Clock(last_issued + 1)
    st2 = MacStateV5(sp, b"k" * 32, "t6", persist_min_s=0)
    rd2 = reader(adm, tmp_path, "gw", state=st2, persist_min_s=5.0, src=src, wall=wall)
    for _ in range(5):
        out = rd2.verify(GW, M[0])
        assert out["time_fresh"] is False and out["code"] == 0
        wall.t += 1
    # the honest repository moves on: a strictly newer issued time ends the cold start
    rc.t += 10
    adm.server.heartbeat()
    rd2.fetcher = T.MemFetcher(adm.server.get)
    wall.t = rc.t
    assert rd2.verify(GW, M[0])["time_fresh"] is True


def test_running_reader_monotonic(tmp_path):
    """A running reader whose wall clock is set back keeps advancing by the monotonic clock: a frozen view goes
    stale at the timestamp expiry."""
    rc = Clock(time.time())
    adm = admin(tmp_path, clock=rc)
    adm.release(T.own_track_id(GW), 1, M[0].hex(), FAR)
    mono = Clock(1000.0)
    wall = Clock(rc.t)
    rd = reader(adm, tmp_path, "gw", wall=wall, mono=mono, persist_min_s=5.0)
    assert rd.verify(GW, M[0])["time_fresh"]
    wall.t -= 3600                                    # clock rolled back while running
    mono.t += 31                                      # 31 s pass; the endpoint is frozen
    with pytest.raises(T.ReadErrorT) as e:
        rd.verify(GW, M[0])
    assert e.value.code == "STALE_METADATA"


def test_persist_rate_limit(tmp_path):
    rc = Clock(time.time())
    adm = admin(tmp_path, clock=rc)
    adm.release(T.own_track_id(GW), 1, M[0].hex(), FAR)
    st = MacStateV5(tmp_path / "st.json", b"k" * 32, "t6", persist_min_s=0)
    rd = reader(adm, tmp_path, "gw", state=st, persist_min_s=30.0)
    rd.verify(GW, M[0])
    w0 = rd.state_writes
    for _ in range(60):                               # 60 s of reads every second, timestamps every second
        rc.t += 1
        adm.server.heartbeat()
        rd.verify(GW, M[0])
    assert rd.state_writes - w0 <= 3


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _start_server(tmp_path, adm_keys_dir, ctl_key, tls=None, audit=None):
    port = _free_port()
    args = [sys.executable, str(HERE / "tuf_v6.py"), "serve", "--online-keys", str(adm_keys_dir),
            "--port", str(port), "--ctl-key", str(ctl_key), "--ts-interval", "1"]
    if tls:
        args += ["--tls-cert", tls[0], "--tls-key", tls[1]]
    if audit:
        args += ["--audit-log", str(audit)]
    p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    line = p.stdout.readline()
    info = json.loads(line)
    return p, info["url"]


def _proc_admin(tmp_path, tls=None, audit=None):
    """keys generated by separate keygen processes; the server process gets ONLY the online key directory."""
    adm = T.AdminV6(tmp_path / "w", mode="proc")
    online = adm.online_key_dir()
    ck = tmp_path / "ctl.key"
    ck.write_bytes(os.urandom(32).hex().encode())
    proc, url = _start_server(tmp_path, online, ck, tls, audit)
    ca = tls[0] if tls else None
    adm.server = T.RemoteServer(url, ck.read_bytes().strip(), ca)
    return adm, proc, url, ca


def test_key_separation_and_keepalive_http(tmp_path):
    audit = tmp_path / "audit.log"
    adm, proc, url, _ = _proc_admin(tmp_path, audit=audit)
    try:
        adm.setup()
        own = T.own_track_id(GW)
        adm.release(own, 1, M[0].hex(), FAR)
        assert all(c["rc"] == 0 for c in adm.signers.calls)
        assert sum(c["cmd"] == "approver-sign" for c in adm.signers.calls) >= 2 * 2
        assert sum(c["cmd"] == "root-sign" for c in adm.signers.calls) == 2
        a = T.make_anchor(adm.root_bytes(), url)
        rd = T.TufReaderV6(a, url, tmp_path / "gw")
        for _ in range(10):
            assert rd.verify(GW, M[0])["code"] == 0
            time.sleep(0.2)
        bw = rd.bandwidth()
        assert bw["connects"] == 1 and bw["requests"] >= 20          # many reads incl. 404 root probes, one TCP
        opened = audit.read_text(encoding="utf-8")
        keys = (tmp_path / "w" / "keys").resolve()
        assert "online-0.pem" in opened
        for bad in ("root-0.pem", "root-1.pem", "root-2.pem", "approver-0.pem", "approver-1.pem", "approver-2.pem"):
            assert bad not in opened, bad
        assert str(keys / "root") not in opened and str(keys / "approvers") not in opened
    finally:
        proc.kill()


@pytest.mark.skipif(sys.platform == "win32", reason="desktop antivirus re-signs all TLS; run on s28")
def test_keepalive_https_one_handshake(tmp_path):
    sys.path.insert(0, str(HERE))
    from harness_v6t import self_signed
    from netsim_v5 import ProxyV5
    cert, key = self_signed(tmp_path)
    adm, proc, url, ca = _proc_admin(tmp_path, tls=(cert, key))
    try:
        adm.setup()
        adm.release(T.own_track_id(GW), 1, M[0].hex(), FAR)
        px = ProxyV5()
        rd = T.TufReaderV6(T.make_anchor(adm.root_bytes(), url), url, tmp_path / "gw", ca_file=ca, proxy=px)
        for _ in range(10):
            assert rd.verify(GW, M[0])["code"] == 0
        bw = rd.bandwidth()
        assert bw["connects"] == 1 and px.counters()["tunnels"] == 1
        assert bw["bytes_socket"] > bw["bytes_body"]
        ssl.create_default_context(cafile=ca)
    finally:
        proc.kill()
