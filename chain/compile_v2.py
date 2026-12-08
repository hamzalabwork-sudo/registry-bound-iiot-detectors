"""Compiles ModelRegistryV2.sol -> ModelRegistryV2.json (same compiler settings as compile.py for v1).

  python compile_v2.py

solc 0.8.24, optimizer 200 runs, EVM "paris" (no PUSH0; PureChain is a Geth 1.13 fork, the Besu genesis is London).
"""
import hashlib
import json
from pathlib import Path

import solcx

HERE = Path(__file__).resolve().parent
SOLC, EVM, RUNS = "0.8.24", "paris", 200
NAME = "ModelRegistryV2"


def main():
    src = HERE / f"{NAME}.sol"
    out = solcx.compile_files([str(src)], output_values=["abi", "bin", "bin-runtime"],
                              solc_version=SOLC, optimize=True, optimize_runs=RUNS, evm_version=EVM)
    art = next(v for k, v in out.items() if k.endswith(f":{NAME}"))
    (HERE / f"{NAME}.json").write_text(json.dumps({
        "contract": NAME, "solc": SOLC, "evm": EVM, "optimize_runs": RUNS,
        "source_sha256": hashlib.sha256(src.read_bytes()).hexdigest(),
        "constructor": "(address[] approvers, uint8 k, uint64 suspectTtl, uint64 rotationDelay)",
        "abi": art["abi"], "bin": art["bin"], "bin_runtime": art["bin-runtime"]}, indent=1))
    creation, runtime = len(art["bin"]) // 2, len(art["bin-runtime"]) // 2
    print(f"{NAME}: {creation} B creation code, {runtime} B runtime (EIP-170 limit 24576 B)")
    assert runtime <= 24576, "runtime exceeds EIP-170"


if __name__ == "__main__":
    main()
