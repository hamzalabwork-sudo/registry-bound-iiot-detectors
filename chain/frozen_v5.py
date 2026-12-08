"""Freeze manifest of the v5 code (sha256 of every v5 file + EXPECTED_V5.json) and code hashes for result files.
  python frozen_v5.py freeze    -> runs/v5/FROZEN_V5.txt
  python frozen_v5.py check     -> compare the current files with runs/v5/FROZEN_V5.txt
"""
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNS = HERE / "runs" / "v5"


def files():
    pats = ["*_v5.py", "*_v5_*.py", "*_v5?.py", "ModelRegistryV5.sol", "ModelRegistryV5.json", "tests/test_*v5*.py",
            # unchanged older modules on the v5 code path (frozen so that a change to them is visible)
            "chain.py", "chain_v2.py", "formats.py", "formats_v2.py", "formats_v3.py", "formats_v4.py", "manifest.py",
            "lightclient_v4.py", "netsim_v4.py", "attacks_v4.py", "real_bundles.py", "ModelRegistryV4.json",
            "runs/v3/bundles/xiiotid/export__ss/code/*.py", "runs/v3/bundles/xiiotid/export__ss/*.json",
            "runs/v3/bundles/xiiotid/export__ss/*.safetensors"]
    out = set()
    for p in pats:
        out |= {f for f in HERE.glob(p) if f.is_file()}
    for extra in ("runs/v5/EXPECTED_V5.json", "runs/v5/EXPECTED_V5_1.json", "runs/v5/relations_xiiotid.json", "runs/v5/relations_xiiotid_random.json",
                  "runs/v5/relations_cic2025.json", "runs/v5/relations_cic2025_time.json",
                  "runs/v5/relations_cic2025_dev.json", "runs/v5/runtime_v5_linux.json", "runs/v5/runtime_v5_win.json"):
        if (HERE / extra).exists():
            out.add(HERE / extra)
    return sorted(out)


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def frozen():
    out = {}
    for f in files():
        out[f.relative_to(HERE).as_posix()] = sha(f)
    return out


def code_hashes():
    return frozen()


def current_freeze_path():
    """The latest freeze file: FROZEN_V5_freezeN.txt with the highest N, else FROZEN_V5.txt (freeze 1)."""
    fs = sorted(RUNS.glob("FROZEN_V5_freeze*.txt"), key=lambda f: int(f.stem.split("freeze")[-1]))
    fs = [f for f in fs if f.parent == RUNS]
    return fs[-1] if fs else RUNS / "FROZEN_V5.txt"


def freeze(path=RUNS / "FROZEN_V5.txt"):
    import time
    lines = [f"# FROZEN_V5 {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}"]
    lines += [f"{h}  {f}" for f, h in frozen().items()]
    Path(path).write_text("\n".join(lines) + "\n")
    print(f"{path}: {len(lines) - 1} files, sha256 {sha(path)}")


def check(path=None):
    path = path or current_freeze_path()
    want = {ln.split("  ", 1)[1]: ln.split("  ", 1)[0] for ln in Path(path).read_text().splitlines()
            if ln and not ln.startswith("#")}
    cur = frozen()
    diff = sorted(f for f in set(want) | set(cur) if want.get(f) != cur.get(f))
    print("equal" if not diff else f"DIFFERENT: {diff}")
    return diff


if __name__ == "__main__":
    if sys.argv[1] == "freeze" and len(sys.argv) > 2:
        freeze(RUNS / sys.argv[2])
    else:
        {"freeze": freeze, "check": check}[sys.argv[1]]()
