"""Freeze manifest of the v6 code (sha256 of every v6 file, the older modules on the v6 path, EXPECTED_V6.json) and code hashes for result files.
  python frozen_v5.py freeze    -> runs/v6/FROZEN_V6_freeze1.txt
  python frozen_v5.py check     -> compare the current files with runs/v6/FROZEN_V6_freeze1.txt
"""
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNS = HERE / "runs" / "v6"


def files():
    pats = ["*_v6.py", "*_v6_*.py", "*_v6?.py", "*_D_v6.py", "ModelRegistryV6.sol", "ModelRegistryV6.json",
            "tests/test_*v6*.py", "foundry/test/InvariantV6.t.sol", "foundry/foundry.toml",
            # unchanged older modules on the v6 code path (frozen so that a change to them is visible)
            "chain.py", "chain_v2.py", "formats.py", "formats_v2.py", "formats_v3.py", "formats_v4.py", "formats_v5.py",
            "manifest.py", "lightclient_v4.py", "lightclient_v5.py", "tuf_v5.py", "channel_v5.py", "consistency_v5.py",
            "backdoor_v5.py", "attacks_v4.py", "attacks_v5.py", "netsim_v4.py", "netsim_v5.py", "iso_v5.py",
            "ModelRegistryV4.json", "ModelRegistryV5.json", "harness_v5_common.py",
            "runs/v3/bundles/xiiotid/export__ss/code/*.py", "runs/v3/bundles/xiiotid/export__ss/*.json",
            "runs/v3/bundles/xiiotid/export__ss/*.safetensors"]
    out = set()
    for p in pats:
        out |= {f for f in HERE.glob(p) if f.is_file()}
    for extra in ("runs/v6/EXPECTED_V6.json", "runs/v6/expected_D_v6.json", "runs/v6/expected_T_v6.json",
                  "runs/v5/relations_xiiotid.json", "runs/v5/relations_xiiotid_random.json",
                  "runs/v5/relations_cic2025.json", "runs/v5/relations_cic2025_time.json",
                  "runs/v5/relations_cic2025_dev.json", "runs/v6/anchor_purechain_v6.json", "runs/v6/purechain_v6.json",
                  "../train/p4data.py", "../train/p4common.py", "../train/p4models.py", "../train/train_run.py",
                  "../PROTOCOL_P4.md"):
        if (HERE / extra).exists():
            out.add((HERE / extra).resolve())
    return sorted(out)


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def frozen():
    out = {}
    base = HERE.parent
    for f in files():
        out[f.relative_to(base).as_posix()] = sha(f)
    return out


def code_hashes():
    return frozen()


def current_freeze_path():
    """The latest freeze file: FROZEN_V6_freezeN.txt with the highest N."""
    fs = sorted(RUNS.glob("FROZEN_V6_freeze*.txt"), key=lambda f: int(f.stem.split("freeze")[-1]))
    return fs[-1] if fs else RUNS / "FROZEN_V6_freeze1.txt"


def freeze(path=RUNS / "FROZEN_V5.txt"):
    import time
    lines = [f"# FROZEN_V6 {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}"]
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
