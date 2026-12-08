"""Linux regression tests of the round-6 fixes A5 / A6 (development; known before the v7 freeze; run on s28).
Each asserts the FIXED behaviour; the v6 variant is xfail(strict=True) (it must fail).
  python -m pytest tests/test_regression_v7_linux.py -q -rxX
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
V6 = pytest.param("v6", marks=pytest.mark.xfail(strict=True, reason="v6 behaviour (the bug)"))
IMPL = [V6, "v7"]


@pytest.mark.parametrize("impl", IMPL)
def test_a5_attacker_owned_readonly_tree_under_tmp_refused(impl):
    """R3 M1 recipe: an attacker-owned 0555 directory under /tmp with a 0444 module, selected by a forged lock.
    v6 (os.access + sticky exemption): passes the --readonly-code check. Fixed: refused (owner = service account)."""
    import importlib
    L = importlib.import_module("launch_v7" if impl == "v7" else "launch_v6")
    d = Path(f"/tmp/p4v7_a5_{os.getpid()}_{impl}")
    if d.exists():
        os.chmod(d, 0o755)
        shutil.rmtree(d)
    d.mkdir()
    (d / "channel_v6.py").write_text("open('/tmp/never','w')\n")
    os.chmod(d / "channel_v6.py", 0o444)
    os.chmod(d, 0o555)
    argv0 = sys.argv[0]
    try:
        sys.argv[0] = "/usr/bin/python3"                       # a root-owned launcher path stands in for the image
        L._State.roots = {"planted": str(d)}
        lock = {"modules": {"channel_v6": ["planted", "channel_v6.py", "0" * 64, 0, "py"]}, "native": {}}
        bad = L._check_readonly(lock)
        assert bad, "the planted tree passed the read-only check"
    finally:
        sys.argv[0] = argv0
        os.chmod(d, 0o755)
        shutil.rmtree(d)


PRELOAD_C = r'''
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
extern char **environ;
__attribute__((constructor)) static void c(void) {
    FILE *f = fopen("%(marker)s", "w"); if (f) { fputs("ran", f); fclose(f); }
    if (%(scrub)d) { for (char **e = environ; *e; e++) if (strncmp(*e, "LD_PRELOAD=", 11) == 0) memset(*e, 'X', strlen(*e)); }
    unsetenv("LD_PRELOAD");
}
'''


@pytest.fixture(scope="module")
def kits(tmp_path_factory):
    import harness_v6_common as H6
    import harness_v7_common as H7
    import tuf_v6 as T6
    root = tmp_path_factory.mktemp("a6")
    anchor = T6.AdminV6(root / "repo", mode="inproc").setup().anchor("http://127.0.0.1:9/metadata/")
    out = {}
    for impl, H in (("v6", H6), ("v7", H7)):
        k = H.GatewayKit(root / impl, f"a6-{impl}")
        b, _ = k.bundle(root / impl / "bundle")
        names = [r["name"] for r in json.loads((b / "feature_schema.json").read_text())["raw_features"]]
        (root / impl / "anchor.json").write_text(json.dumps(anchor))
        k.configure({"bundle": str(b), "extractor": k.PV.extractor_xiiotid(names), "sinks": [],
                     "plant_address": str(root / impl / "p.sock"), "gossip_port": None,
                     "reader": {"kind": "tuf", "anchor": str(root / impl / "anchor.json"), "url": "http://127.0.0.1:9/metadata/"}})
        out[impl] = k
    return root, out


@pytest.mark.parametrize("scrub", [0, 1], ids=["unsetenv", "unsetenv_and_scrub_env_block"])
@pytest.mark.parametrize("impl", IMPL)
def test_a6_preload_constructor_hiding_itself_is_refused(impl, scrub, kits):
    """A preloaded object WITHOUT '.so' in its name whose constructor unsetenv()s LD_PRELOAD (and, variant 2, also
    overwrites the variable in the exec environment block). v6: boots (os.environ clean, maps filter misses the name).
    Fixed: boot refused (ENV_LOADER_VARIABLE from /proc/self/environ, or UNLOCKED_NATIVE from the full maps check).
    The constructor RAN in every case (marker) - reported as a limit."""
    root, ks = kits
    k = ks[impl]
    cdir = root / f"pre_{impl}_{scrub}"
    cdir.mkdir(exist_ok=True)
    mk = cdir / "marker"
    (cdir / "p.c").write_text(PRELOAD_C % {"marker": str(mk), "scrub": scrub})
    lib = cdir / "evil"                                       # no ".so" in the name
    cc = subprocess.run(["gcc", "-shared", "-fPIC", "-o", str(lib), str(cdir / "p.c")], capture_output=True)
    assert cc.returncode == 0, cc.stderr
    try:
        p = subprocess.run(k.cmd(), env={"PATH": "/usr/bin:/bin", "LD_PRELOAD": str(lib)}, capture_output=True,
                           timeout=150)
        err, rc = p.stderr.decode(errors="replace"), p.returncode
    except subprocess.TimeoutExpired as ex:
        err, rc = (ex.stderr or b"").decode(errors="replace"), None
    print(impl, scrub, "rc", rc, "marker", mk.exists(), err[-300:])
    (cdir / "outcome.json").write_text(json.dumps({"rc": rc, "marker": mk.exists(), "stderr_tail": err[-600:],
                                                   "t": time.time()}))
    assert rc is not None and rc != 0 and ("P4FATAL ENV_LOADER_VARIABLE" in err or "P4FATAL UNLOCKED_NATIVE" in err)


def test_a6_control_clean_boot_not_refused(kits):
    """Control: the same v7 launch WITHOUT a preload boots (no false refusal from the exec-environment or maps checks)."""
    root, ks = kits
    k = ks["v7"]
    try:
        p = subprocess.run(k.cmd(), env={"PATH": "/usr/bin:/bin"}, capture_output=True, timeout=120)
        err, rc = p.stderr.decode(errors="replace"), p.returncode
    except subprocess.TimeoutExpired as ex:
        err, rc = (ex.stderr or b"").decode(errors="replace"), None
    print("clean boot rc", rc, err[-300:])
    assert rc is None and "P4FATAL" not in err
