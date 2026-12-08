"""Unit tests of the v4 attack tooling (not harness cells): the same-user memory bit flip finds a pattern in another
process and flips one bit in every copy; planted probe files are valid Python.
  python -m pytest tests/test_attacks_v4.py -q
"""
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from attacks_v4 import HOSTILE_BUNDLE_CODE, flip_pattern, pth_file, shadow_module  # noqa: E402

CHILD = r"""
import sys, time
pat = bytes.fromhex(sys.argv[1])
buf = bytearray(pat * 3)
print("READY", flush=True)
sys.stdin.readline()
print(buf.hex(), flush=True)
"""


def test_flip_pattern_in_child(tmp_path):
    pat = bytes(range(17, 17 + 48))
    p = subprocess.Popen([sys.executable, "-c", CHILD, pat.hex()], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         text=True)
    assert p.stdout.readline().strip() == "READY"
    r = flip_pattern(p.pid, pat, 30)
    p.stdin.write("\n")
    p.stdin.flush()
    after = bytes.fromhex(p.stdout.readline().strip())
    p.wait(5)
    assert r["written"] >= 3
    for i in range(3):
        blk = after[i * 48:(i + 1) * 48]
        assert blk[3] == pat[3] ^ (1 << 6) and blk[:3] == pat[:3] and blk[4:] == pat[4:]


def test_probe_files_compile(tmp_path):
    p = shadow_module(str(tmp_path), "hmac", tmp_path / "m.txt")
    compile(Path(p).read_text(), p, "exec")
    q = pth_file(str(tmp_path / "site"), tmp_path / "m.txt")
    assert Path(q).read_text().startswith("import os")
    compile(HOSTILE_BUNDLE_CODE.replace("{mark!r}", repr("x")), "h", "exec")
