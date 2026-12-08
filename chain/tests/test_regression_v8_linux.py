"""Linux regression tests of the round-7 boot items (TRIAGE B5; development, known before the v8 freeze; run on s28).
Each test asserts the FIXED behaviour; the v7 variant is xfail(strict=True): it MUST fail (for the reported reason).
  python -m pytest tests/test_regression_v8_linux.py -q -rxX
  (a) a key file accessible to others: v7 boots; fixed: P4FATAL KEY_MODE (launcher: supervisor.key; boot: alert.key)
  (b) an overflowuid-owned code path WITHOUT a host-root attestation (simulated: the path's entry is removed from the
      lock's host_root_paths - files owned by another HOST account cannot be created here without root): v7 trusts every
      overflowuid owner; fixed: refused "not attested as host root". Control: with the attestation it passes.
  (c) --readonly-code default: a launch WITHOUT any flag runs the secure-path walk (v7: skipped); the setting is part of
      the runtime id (v7: not).
Work root: ~/certus/paper4/v8/work (not /tmp: the secure-path walk refuses the world-writable /tmp ancestor);
deleted at the end (it holds test keys).
"""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux only")
V7 = pytest.param("v7", marks=pytest.mark.xfail(strict=True, reason="v7 behaviour (the bug)"))
IMPL = [V7, "v8"]
WORK = Path.home() / "certus" / "paper4" / "v8" / "work"


def _run(cmd, timeout):
    try:
        p = subprocess.run(cmd, env={"PATH": "/usr/bin:/bin", "HOME": "/tmp"}, capture_output=True, timeout=timeout)
        return p.returncode, p.stderr.decode(errors="replace")
    except subprocess.TimeoutExpired as ex:
        return None, (ex.stderr or b"").decode(errors="replace")


@pytest.fixture(scope="module")
def kits():
    import harness_v7_common as H7
    import harness_v8_common as H8
    import tuf_v6 as T6
    WORK.mkdir(parents=True, exist_ok=True)
    os.chmod(WORK, 0o755)
    root = WORK / f"regr_b5_{int(time.time())}"
    root.mkdir(mode=0o755)
    os.chmod(root, 0o755)
    anchor = T6.AdminV6(root / "repo", mode="inproc").setup().anchor("http://127.0.0.1:9/metadata/")
    out = {}
    for impl, H in (("v7", H7), ("v8", H8)):
        k = H.GatewayKit(root / impl, f"b5-{impl}")
        os.chmod(root / impl, 0o755)
        subprocess.run(["chmod", "-R", "go-w", str(k.inst)], check=True)      # installation not group/world writable
        b, _ = k.bundle(root / impl / "bundle")
        names = [r["name"] for r in json.loads((b / "feature_schema.json").read_text())["raw_features"]]
        (root / impl / "anchor.json").write_text(json.dumps(anchor))
        k.configure({"bundle": str(b), "extractor": k.PV.extractor_xiiotid(names), "sinks": [],
                     "plant_address": str(root / impl / "p.sock"), "gossip_port": None,
                     "reader": {"kind": "tuf", "anchor": str(root / impl / "anchor.json"),
                                "url": "http://127.0.0.1:9/metadata/"}})
        out[impl] = k
    yield root, out
    shutil.rmtree(root, ignore_errors=True)                         # test keys


def _record(root, name, d):
    (root / f"{name}.json").write_text(json.dumps({**d, "t": time.time()}))


# ============================================================================ (a) key file accessible to others
@pytest.mark.parametrize("which", ["supervisor", "alert"])
@pytest.mark.parametrize("impl", IMPL)
def test_b5a_key_file_readable_by_others_refused(impl, which, kits):
    root, ks = kits
    k = ks[impl]
    p = k.kd / f"{which}.key"
    ro = k.readonly
    k.readonly = False                     # host launch: the launcher is owned by the service account itself; the
    os.chmod(p, 0o644)                     # walk is tested in (c), here only the key-mode check
    try:
        rc, err = _run(k.cmd(), 75)
    finally:
        os.chmod(p, 0o600)
        k.readonly = ro
    print(impl, which, "rc", rc, err[-300:])
    _record(root, f"a_{impl}_{which}", {"rc": rc, "stderr_tail": err[-600:]})
    assert rc is not None and rc != 0 and "P4FATAL KEY_MODE" in err


def test_b5a_control_key_files_0600_boot(kits):
    root, ks = kits
    k = ks["v8"]
    ro = k.readonly
    k.readonly = False
    try:
        rc, err = _run(k.cmd(), 60)
    finally:
        k.readonly = ro
    print("control rc", rc, err[-300:])
    assert rc is None and "P4FATAL" not in err


# ============================================================================ (c) --readonly-code on by default
@pytest.mark.parametrize("impl", IMPL)
def test_b5c_launch_without_flag_runs_secure_path_walk(impl, kits):
    """Both kits launch WITHOUT any flag (v7 GatewayKit default: no --readonly-code; v8: default on, no flag). On the
    host the launcher is owned by the service account itself, so a walk that runs must refuse CODE_UNTRUSTED; v7 skips
    the walk and boots."""
    root, ks = kits
    k = ks[impl]
    cmd = [c for c in k.cmd() if c not in ("--readonly-code", "--no-readonly-code")]
    rc, err = _run(cmd, 75)
    print(impl, "rc", rc, err[-300:])
    _record(root, f"c_walk_{impl}", {"rc": rc, "stderr_tail": err[-600:], "cmd_flags": cmd[-1]})
    assert rc is not None and rc != 0 and "P4FATAL CODE_UNTRUSTED" in err


@pytest.mark.parametrize("impl", IMPL)
def test_b5c_readonly_setting_is_part_of_runtime_id(impl, kits):
    import importlib
    import inspect
    root, ks = kits
    k = ks[impl]
    L = importlib.import_module("launch_v8" if impl == "v8" else "launch_v7")
    lsha = L._sha(L._read(str(k.inst / f"launch_{impl}.py")))
    if "readonly" in inspect.signature(L.runtime_id).parameters:
        ids = {r: L.runtime_id(k.lock, lsha, "production", r) for r in (True, False)}
    else:                                  # v7: the flag cannot reach the runtime id
        ids = {r: L.runtime_id(k.lock, lsha, "production") for r in (True, False)}
    print(impl, {r: v[:12] for r, v in ids.items()}, "provisioned", k.runtime_id[:12])
    _record(root, f"c_rid_{impl}", {"ids": ids, "provisioned": k.runtime_id})
    assert ids[True] != ids[False] and k.runtime_id == ids[True]


# ============================================================================ (b) overflowuid needs a host-root attestation
@pytest.fixture(scope="module")
def ns():
    import iso_v6 as ISO
    sock = f"/tmp/p4v8_regr_{os.getpid()}.ctl"
    unit = f"p4v8-regr-{os.getpid()}-{int(time.time())}"
    ISO.start_service(unit, sys.executable, sock, None, None, memory_max="4G")
    if not os.path.exists(sock):
        pytest.skip("namespace service manager did not start")
    n = ISO.Ns(sock)
    yield n
    ISO.stop_service(unit, sock)


PROBE = r'''
import json, sys
sys.path.insert(0, %(inst)r)
import importlib
L = importlib.import_module(%(mod)r)
lock = json.load(open(%(lock)r))
sys.argv[0] = %(launcher)r
L._State.roots = dict(lock["roots"])
bad = L._check_readonly(lock)
print(json.dumps({"bad": bad[:6], "n_bad": len(bad), "uid_map": open("/proc/self/uid_map").read().split()}))
'''


def _probe(ns, root, k, impl, lock, tag):
    d = root / f"probe_{impl}_{tag}"
    d.mkdir(mode=0o755, exist_ok=True)
    os.chmod(d, 0o755)
    (d / "lock.json").write_text(json.dumps(lock))
    (d / "probe.py").write_text(PROBE % {"inst": str(k.inst), "mod": f"launch_{impl}", "lock": str(d / "lock.json"),
                                         "launcher": str(k.inst / f"launch_{impl}.py")})
    for f in d.iterdir():
        os.chmod(f, 0o644)
    r = ns.call({"op": "run", "uid": 1000, "gid": 1000, "argv": [sys.executable, "-I", "-B", str(d / "probe.py")],
                 "timeout": 60})
    try:
        out = json.loads(r.get("stdout", "").strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        out = {"error": str(r)[:400]}
    _record(root, f"b_{impl}_{tag}", out)
    return out


def _lock_for(k, impl, attested):
    """A lock whose one module is a stdlib file owned by HOST ROOT (overflowuid inside the namespace)."""
    lock = {"roots": {"r": "/usr/lib/python3.13"}, "modules": {"json.decoder": ["r", "json/decoder.py", "0" * 64, 0,
                                                                                 "py"]}, "native": {}}
    if impl == "v8":
        import provision_v8 as PV
        att = PV.host_root_attestation(lock, str(k.inst / "launch_v8.py"))
        if not attested:
            att.pop("/usr/lib/python3.13/json/decoder.py", None)        # simulated unmapped NON-root owner
        lock["host_root_paths"] = att
    return lock


@pytest.mark.parametrize("impl", IMPL)
def test_b5b_unattested_overflowuid_code_path_refused(impl, kits, ns):
    root, ks = kits
    k = ks[impl]
    out = _probe(ns, root, k, impl, _lock_for(k, impl, attested=False), "unattested")
    print(impl, out)
    assert out.get("n_bad", 0) >= 1 and any("not attested" in b and "decoder.py" in b for b in out.get("bad", []))


def test_b5b_control_attested_host_root_paths_pass(kits, ns):
    root, ks = kits
    out = _probe(ns, root, ks["v8"], "v8", _lock_for(ks["v8"], "v8", attested=True), "attested")
    print(out)
    assert out.get("n_bad") == 0, out
