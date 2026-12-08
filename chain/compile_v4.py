"""Compiles ModelRegistryV4.sol -> ModelRegistryV4.json (same compiler settings as v1-v3) incl. the storage layout
(read by lightclient_v4.ProofReaderV4 to locate the slots it proves) and keccak256 of the runtime code (gateways pin it; V3
has no immutables, so every deployment has exactly this runtime code).

  python compile_v4.py [--src ModelRegistryV4.sol --name ModelRegistryV4 --out ModelRegistryV4.json]
"""
import argparse
import hashlib
import json
from pathlib import Path

import solcx
from eth_utils import keccak

HERE = Path(__file__).resolve().parent
SOLC, EVM, RUNS = "0.8.24", "paris", 200


def build(src, name, out):
    res = solcx.compile_files([str(src)], output_values=["abi", "bin", "bin-runtime", "storage-layout"],
                              solc_version=SOLC, optimize=True, optimize_runs=RUNS, evm_version=EVM)
    art = next(v for k, v in res.items() if k.endswith(f":{name}"))
    runtime = bytes.fromhex(art["bin-runtime"])
    doc = {"contract": name, "solc": SOLC, "evm": EVM, "optimize_runs": RUNS,
           "source_sha256": hashlib.sha256(Path(src).read_bytes()).hexdigest(),
           "constructor": "(address[] approvers, uint8 k, uint64 suspectTtl, uint64 rotationDelay, uint64 flagWindow, "
                          "uint8 flagBudget, uint64 flagCooldown, uint64 proposalWindow, uint8 proposalBudget)",
           "runtime_code_keccak": "0x" + keccak(runtime).hex(),
           "abi": art["abi"], "bin": art["bin"], "bin_runtime": art["bin-runtime"],
           "storage_layout": art["storage-layout"]}
    Path(out).write_text(json.dumps(doc, indent=1))
    print(f"{name}: {len(art['bin']) // 2} B creation code, {len(runtime)} B runtime (EIP-170 limit 24576 B); "
          f"runtime keccak {doc['runtime_code_keccak']}")
    assert len(runtime) <= 24576, "runtime exceeds EIP-170"
    return doc


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default=str(HERE / "ModelRegistryV4.sol"))
    ap.add_argument("--name", default="ModelRegistryV4")
    ap.add_argument("--out", default=str(HERE / "ModelRegistryV4.json"))
    a = ap.parse_args()
    build(a.src, a.name, a.out)
