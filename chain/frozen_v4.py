"""Code freeze for the v4 evaluation (triage D1): the SHA-256 of every file the v4 runs execute or depend on, plus
runs/v4/EXPECTED_V4.json. Written and OpenTimestamps-stamped BEFORE any v4 harness cell runs.

  python frozen_v4.py freeze     -> runs/v4/FROZEN_V4.txt (sha256  path), then stamp it with OpenTimestamps
  python frozen_v4.py check      -> lists files whose hash differs from FROZEN_V4.txt

Every v4 result file embeds code_hashes() (the combined digest + per-file hashes + whether they equal the freeze).
"""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FROZEN = HERE / "runs" / "v4" / "FROZEN_V4.txt"
PATTERNS = [
    "ModelRegistryV4.sol", "ModelRegistryV4.json", "compile_v4.py", "chain_v4.py", "lightclient_v4.py",
    "formats_v4.py", "gateway_v4.py", "boot_v4.py", "convert_v4.py", "tufrepo_v4.py", "attacks_v4.py",
    "netsim_v4.py", "harness_v4*.py", "expected_v4.py", "bench_v4.py", "backdoor_v4.py", "heartbeat_v4.py",
    "mutate_v4.py", "frozen_v4.py", "runs/v4/runtime_v4.json", "runs/v4/purechain_pin.json",
    "foundry/test/InvariantV4.t.sol", "foundry/test/HalmosV4.t.sol", "foundry/foundry.toml",
    "tests/test_bugs_v4.py", "tests/test_registry_v4.py", "tests/test_lightclient_v4.py", "tests/test_tufrepo_v4.py",
    "tests/test_gateway_v4.py", "tests/test_attacks_v4.py",
    # unchanged v1-v3 modules that v4 imports or runs (reproductions)
    "chain.py", "chain_v2.py", "chain_v3.py", "formats.py", "formats_v2.py", "formats_v3.py", "manifest.py",
    "netsim.py", "tufrepo.py", "tufrepo_v3.py", "real_bundles.py", "gateway_v3.py", "boot_v3.py", "lightclient_v3.py",
    "ModelRegistryV3.json", "ModelRegistryV3.sol",
    "runs/v3/bundles/xiiotid/export__ss/code/p4common.py", "runs/v3/bundles/xiiotid/export__ss/code/p4data.py",
    "runs/v3/bundles/xiiotid/export__ss/code/p4models.py",
    "runs/v4/EXPECTED_V4.json",
]


def files():
    out = []
    for p in PATTERNS:
        out.extend(sorted(HERE.glob(p)))
    return sorted(set(out))


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def frozen():
    if not FROZEN.exists():
        return {}
    d = {}
    for ln in FROZEN.read_text().splitlines():
        if ln and not ln.startswith("#"):
            h, p = ln.split(None, 1)
            d[p] = h
    return d


def code_hashes():
    cur = {f.relative_to(HERE).as_posix(): sha(f) for f in files()}
    fz = frozen()
    diff = sorted(p for p in set(cur) | set(fz) if cur.get(p) != fz.get(p))
    combined = hashlib.sha256("".join(f"{h}  {p}\n" for p, h in sorted(cur.items())).encode()).hexdigest()
    return {"combined_sha256": combined, "frozen_file_sha256": sha(FROZEN) if FROZEN.exists() else None,
            "equals_freeze": bool(fz) and not diff, "differs_from_freeze": diff, "files": cur}


def freeze():
    cur = {f.relative_to(HERE).as_posix(): sha(f) for f in files()}
    FROZEN.parent.mkdir(parents=True, exist_ok=True)
    txt = "# v4 code freeze (sha256  path relative to paper4/chain)\n" + \
          "".join(f"{h}  {p}\n" for p, h in sorted(cur.items()))
    FROZEN.write_text(txt)
    print(f"{len(cur)} files frozen -> {FROZEN}  sha256 {sha(FROZEN)}")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "check"
    if cmd == "freeze":
        freeze()
    else:
        h = code_hashes()
        print(json.dumps({k: v for k, v in h.items() if k != "files"}, indent=1))
