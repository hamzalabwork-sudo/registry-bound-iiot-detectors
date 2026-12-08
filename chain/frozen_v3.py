"""Code freeze for the v3 evaluation (triage E1): the SHA-256 of every file the v3 runs execute or depend on.

  python frozen_v3.py freeze     -> runs/v3/FROZEN_V3.txt (sha256  path), then stamp it with OpenTimestamps
  python frozen_v3.py check      -> lists files whose hash differs from FROZEN_V3.txt

Every v3 result file embeds code_hashes() (the combined digest + per-file hashes + whether they equal the freeze).
"""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FROZEN = HERE / "runs" / "v3" / "FROZEN_V3.txt"
PATTERNS = [
    "ModelRegistryV3.sol", "ModelRegistryV3.json", "compile_v3.py", "chain_v3.py", "lightclient_v3.py",
    "formats_v3.py", "gateway_v3.py", "boot_v3.py", "convert_v3.py", "tufrepo_v3.py", "attacks_v3.py",
    "harness_v3*.py", "expected_v3.py", "bench_v3*.py", "fleet_v3.py", "heartbeat_v3.py", "mutate_v3.py",
    "frozen_v3.py", "netsim_v3.py", "harness_v3c.py", "runs/v3/runtime.json", "runs/v3/purechain_pin.json",
    "foundry/test/InvariantV3.t.sol", "foundry/foundry.toml", "tests/test_registry_v3.py",
    "tests/test_bugs_a1_a4.py", "tests/test_lightclient_v3.py",
    # unchanged v2 / v1 modules that v3 imports
    "chain.py", "chain_v2.py", "formats.py", "formats_v2.py", "loader_v2.py", "manifest.py", "netsim.py",
    "signedlog.py", "tufrepo.py", "ModelRegistryV2.json", "ModelRegistryV2.sol",
    "runs/v3/EXPECTED_V3.json",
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
    txt = "# v3 code freeze (sha256  path relative to paper4/chain)\n" + \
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
