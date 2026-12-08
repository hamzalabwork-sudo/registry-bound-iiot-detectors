"""Freeze manifest of the v9 code (v9 files + every v8 / older module on the v9 path) and code hashes for result files.
  python frozen_v9.py freeze FROZEN_V9_freezeN.txt   -> runs/v9/FROZEN_V9_freezeN.txt
  python frozen_v9.py check                          -> compare the current files with the latest freeze
"""
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNS = HERE / "runs" / "v9"


def files():
    pats = ["*_v9.py", "*_v9_*.py", "*_v9?.py", "tests/test_*v9*.py", "runs/v9/scripts/*.sh", "runs/v9/fault/*.json",
            "*_v8.py", "*_v8_*.py", "*_v8?.py", "tests/test_*v8*.py", "foundry/test/InvariantV8.t.sol",
            "*_v7.py", "*_v7_*.py", "*_v7?.py", "tests/test_*v7*.py", "foundry/test/InvariantV7.t.sol",
            "*_v6.py", "*_v6_*.py", "*_v6?.py", "*_D_v6.py", "ModelRegistryV6.sol", "ModelRegistryV6.json",
            "tests/test_*v6*.py", "foundry/foundry.toml",
            # unchanged older modules on the v6 code path (frozen so that a change to them is visible)
            "chain.py", "chain_v2.py", "formats.py", "formats_v2.py", "formats_v3.py", "formats_v4.py", "formats_v5.py",
            "manifest.py", "lightclient_v4.py", "lightclient_v5.py", "tuf_v5.py", "channel_v5.py", "consistency_v5.py",
            "backdoor_v5.py", "attacks_v4.py", "attacks_v5.py", "netsim_v4.py", "netsim_v5.py", "iso_v5.py",
            "ModelRegistryV4.json", "ModelRegistryV5.json", "harness_v5_common.py",
            "runs/v3/bundles/xiiotid/export__ss/code/*.py", "runs/v3/bundles/xiiotid/export__ss/*.json",
            "runs/v3/bundles/xiiotid/export__ss/*.safetensors",
            # v8: POST HOC exports / rows of runs/v8/detector (served by harness_v8b, post hoc)
            "runs/v8/detector/export_*/*.json", "runs/v8/detector/export_*/*.safetensors",
            "runs/v8/detector/export_*/code/*.py", "runs/v8/detector/relations_*.json", "runs/v8/detector/e2e_rows_*.npz",
            "runs/v8/fault/*.json", "runs/v8/scripts/*.sh",
            # v7: the POST HOC stream-calibrated exports registered by harness_v7b and the end-to-end rows
            "runs/v7/detector/export_*/*.json", "runs/v7/detector/export_*/*.safetensors",
            "runs/v7/detector/export_*/code/*.py", "runs/v7/detector/relations_*.json",
            "runs/v7/detector/e2e_rows_*.npz", "tests/test_lyingnode_v7.py", "tests/test_reader_guards_v7.py",
            "tests/test_regression_v7*.py", "lightclient_v4.py", "channel_v6.py", "attacks_v6.py", "iso_v6.py",
            "harness_v6s.py", "harness_v6b.py", "harness_v6_common.py", "lightclient_v6.py", "tuf_v6.py"]
    out = set()
    for p in pats:
        out |= {f for f in HERE.glob(p) if f.is_file()}
    for extra in ("runs/v9/EXPECTED_V9.json", "runs/v8/EXPECTED_V8.json", "runs/v8/detector/exports_v8.json", "runs/v7/EXPECTED_V7.json",
                  "runs/v7/detector/exports_v7.json",
                  "runs/v6/EXPECTED_V6.json", "runs/v6/expected_D_v6.json", "runs/v6/expected_T_v6.json",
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
    """The latest freeze file: FROZEN_V9_freezeN.txt with the highest N."""
    fs = sorted(RUNS.glob("FROZEN_V9_freeze*.txt"), key=lambda f: int(f.stem.split("freeze")[-1]))
    return fs[-1] if fs else RUNS / "FROZEN_V9_freeze1.txt"


def freeze(path=RUNS / "FROZEN_V9.txt"):
    import time
    lines = [f"# FROZEN_V9 {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}"]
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
