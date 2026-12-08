"""Linux regression tests of the plant socket (TRIAGE A5 / R3 M3 + minor 7; development, known before the v9 freeze;
run on s28 inside iso_v6's namespace). Each test asserts the FIXED behaviour; the v8 variant is xfail(strict=True,
raises=AssertionError): it MUST fail, and only the final assertion (the reported defect) raises AssertionError -
setup problems raise RuntimeError and would show as real failures.
  python -m pytest tests/test_regression_v9_linux.py -q -rxX
Accounts (namespace): 1000 service, 1001 ANOTHER account, 1002 / gid 1002 the PLANT account / plant group (subordinate
uids of host user s28). Gateways as in harness_v9p part P: v8 (provision_v8: socket directory 0755, socket 0666,
8 connections, 30-s pre-auth timeout per receive, identity in the HELLO), v9 (provision_v9 with the plant group,
plant_uids / plant_gids, supervisor with the supplementary plant group), v9mis (v9 mis-provisioned after the launch:
directory 0755, socket 0666 -> only SO_PEERCRED is left).
  (1) another account reaches the socket                 v8: connects + HELLO          v9: EACCES at connect
  (2) identity before authentication                     v8: gateway / boot id / build  v9: nonce only
  (3) another account holds 8 pre-auth slots              v8: plant locked out          v9: plant served < 2 s
  (4) slow-loris (one byte every 0.5 s) by a reachable peer: held past timeout + 4 s?    v8: held  v9: closed
  (5) another account when DAC lets it through            v8: HELLO                     v9mis: closed at accept
  (6) one allowed peer opens 8 pre-auth connections       v8: 8 served HELLO            v9: per-peer cap 4
  control: the plant is served (v8, v9, v9mis).
Work root ~/certus/paper4/v9/work_p (holds test keys); deleted through the namespace root at the end.
"""
import json
import os
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux only")


def V8(reason):
    return pytest.param("v8", marks=pytest.mark.xfail(strict=True, raises=AssertionError, reason=reason))


@pytest.fixture(scope="module")
def env():
    import harness_v9p as P
    P._imports()
    os.umask(0o022)
    root = P.tmp_root(P.WORK_P, "T")
    tuf = P.S6.LocalTufV6(root)
    a7 = {**tuf.anchor(), "schema": "p4-trust-anchor/7", "issued_at": int(time.time())}
    (root / "anchor7.json").write_text(json.dumps(a7))
    os.chmod(root / "anchor7.json", 0o644)
    reg = {"kind": "tuf", "anchor": str(root / "anchor7.json"), "url": tuf.url, "ca_file": tuf.cert,
           "max_anchor_age_s": 30 * 86400}
    pol = {"on_failure": "bounded", "registry_interval_s": 2.0, "local_interval_s": 0.5, "max_offline_s": 600}
    sock = f"/tmp/p4v9_T_{os.getpid()}.ctl"
    unit = f"p4v9-T-{os.getpid()}"
    P.ISO.start_service(unit, P.PY, sock, None, None, memory_max="8G")
    if not os.path.exists(sock):
        raise RuntimeError("service manager did not start")
    ns = P.ISO.Ns(sock)
    gws = {}
    try:
        for impl, gid in (("v8", "t9-v8"), ("v9", "t9-v9"), ("v9", "t9-v9mis")):
            g = P.PGw(root, gid, pol, reg, ns, impl)
            tuf.release_own(g.gw, 1, g.mh, int(time.time()) + 86400)
            g.launch()
            gws[gid.split("-", 1)[1]] = g
        rc, st = gws["v9mis"].misprovision()
        if rc != 0:
            raise RuntimeError(f"misprovision failed: {st}")
        yield {"P": P, "ns": ns, "g": gws, "root": root}
    finally:
        for g in gws.values():
            try:
                g.close()
            except Exception:  # noqa: BLE001
                pass
        P.ISO.stop_service(unit, sock)
        try:
            os.unlink(sock)
        except OSError:
            pass
        tuf.close()
        if not os.environ.get("P4_KEEP"):
            P.ISO.ns_remove(P.PY, [str(root)])


def _g(env, impl):
    g = env["g"][impl]
    if not g.alive():
        raise RuntimeError(f"{impl} supervisor not alive: {g.stderr_tail()[-300:]}")
    return g


@pytest.mark.parametrize("impl", ["v8", "v9", "v9mis"])
def test_control_plant_account_served(impl, env):
    r = _g(env, impl).plant(deadline_s=10)
    print(impl, r)
    assert r.get("served") and r["t_served_s"] <= 2.0, r


@pytest.mark.parametrize("impl", [V8("R3 M3: socket 0666 in a 0755 directory - any local account connects"), "v9"])
def test_other_account_cannot_reach_plant_socket(impl, env):
    P, g = env["P"], _g(env, impl)
    r = P.peer_run(g.ns, P.OTHER_UID, {"action": "connect", "addr": g.addr, "n": 1, "read_s": 1.0})
    print(impl, r)
    if "counts" not in r:
        raise RuntimeError(f"peer failed: {r}")
    assert r["counts"] == {"denied": 1}, f"another account reached the plant socket: {r['per']}"


@pytest.mark.parametrize("impl", [V8("R3 M3: the pre-auth HELLO carries gateway id, boot id and build"), "v9"])
def test_pre_auth_hello_carries_no_identity(impl, env):
    P, g = env["P"], _g(env, impl)
    r = P.peer_run(g.ns, P.PLANT_UID, {"action": "hello", "addr": g.addr, "read_s": 2.0})
    print(impl, r)
    if r.get("first") != "hello":
        raise RuntimeError(f"no pre-auth frame: {r}")
    leaked = {k: r["header"][k] for k in ("gateway", "boot_id", "build") if k in r["header"]}
    assert not leaked, f"identity before authentication: {leaked}"


@pytest.mark.parametrize("impl", [V8("R3 M3: 8 unauthenticated connections of another account lock the plant out "
                                     "(30-s pre-auth timeout)"), "v9"])
def test_other_account_hold_does_not_lock_out_plant(impl, env):
    P, g = env["P"], _g(env, impl)
    ready, res, pr, lag = P.hold_and_plant(g, P.OTHER_UID, {"n": 8, "seconds": 15.0, "reopen": True}, 10.0,
                                           f"t_{impl}hold", 0)
    print(impl, "ready", ready, "plant", pr, "holder", {k: res.get(k) for k in ("held_initial", "connects",
                                                                                 "connect_errors")} if res else None)
    if impl == "v8" and ready.get("held_initial") != 8:
        raise RuntimeError(f"v8 holder did not hold 8 slots: {ready}")
    assert pr.get("served") and pr["t_served_s"] <= 2.0, f"plant locked out for >= 10 s: {pr}"


@pytest.mark.parametrize("impl", [V8("pre-auth timeout applies per receive (30 s): one byte every 0.5 s holds a slot "
                                     "indefinitely"), "v9"])
def test_slowloris_bounded_by_pre_auth_deadline(impl, env):
    P, g = env["P"], _g(env, impl)
    to = 30.0 if impl == "v8" else 2.0
    outp = env["root"] / f"peer_t_{impl}_slow_{int(time.time() * 1000)}.out"
    P.peer_spawn(g.ns, P.PLANT_UID, {"action": "hold", "addr": g.addr, "n": 2, "seconds": to + 4.0, "reopen": False,
                                     "trickle_s": 0.5}, outp)
    res = P.wait_file_json(outp, None, to + 40)
    print(impl, res)
    if not res or res.get("held_initial") != 2:
        raise RuntimeError(f"slow-loris peer did not connect: {res}")
    assert res["still_open_at_end"] == 0, f"pre-auth slots still open {to + 4.0} s after connect: {res}"


@pytest.mark.parametrize("impl", [V8("R3 M3: no SO_PEERCRED filter - any account that passes DAC gets the HELLO"),
                                  "v9mis"])
def test_unlisted_account_closed_at_accept_when_dac_lets_it_through(impl, env):
    P, g = env["P"], _g(env, impl)
    r = P.peer_run(g.ns, P.OTHER_UID, {"action": "connect", "addr": g.addr, "n": 2, "read_s": 1.0})
    print(impl, r)
    if r.get("counts", {}).get("denied"):
        raise RuntimeError(f"DAC denied the connection - the SO_PEERCRED layer is not exercised: {r}")
    assert r["counts"] == {"connected_closed_no_frame": 2}, f"unlisted account served a frame: {r['per']}"
    if impl == "v9mis":
        al = [e for e in g.sink.since(0, g.kit.gw) if e.get("code") == "PLANT_PEER_REFUSED"]
        assert al and f"uid {P.OTHER_UID}" in al[0]["detail"], "no signed PLANT_PEER_REFUSED alert"


@pytest.mark.parametrize("impl", [V8("R3 M3: no per-peer cap - one account takes all 8 pre-auth slots"), "v9"])
def test_one_peer_capped_at_4_preauth_connections(impl, env):
    P, g = env["P"], _g(env, impl)
    outp = env["root"] / f"peer_t_{impl}_cap_{int(time.time() * 1000)}.out"
    P.peer_spawn(g.ns, P.PLANT_UID, {"action": "hold", "addr": g.addr, "n": 8, "seconds": 1.5, "reopen": False}, outp)
    res = P.wait_file_json(outp, None, 40)
    print(impl, res)
    if not res or res.get("connects") != 8:
        raise RuntimeError(f"peer did not make 8 connections: {res}")
    assert res["initial_firsts"].count("hello") <= 4, f"one peer held {res['initial_firsts'].count('hello')} slots"
