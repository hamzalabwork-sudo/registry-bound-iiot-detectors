"""Compiles ModelRegistry.sol -> ModelRegistry.json (abi, bin, bin_runtime, compiler settings).

  python compile.py

solc 0.8.24, optimizer 200 runs, EVM target "paris" (no PUSH0: PureChain is a Geth 1.13 fork and the
Besu genesis enables London only), same settings as paper3/sim_v9/chain/compile_certus_cr2.py.
"""
import hashlib
import json
from pathlib import Path

import solcx

HERE = Path(__file__).resolve().parent
SOLC, EVM, RUNS = "0.8.24", "paris", 200
NAME = "ModelRegistry"


def main(name=NAME):
    if SOLC not in [str(v) for v in solcx.get_installed_solc_versions()]:
        solcx.install_solc(SOLC)
    src = HERE / f"{name}.sol"
    out = solcx.compile_files([str(src)], output_values=["abi", "bin", "bin-runtime"],
                              solc_version=SOLC, optimize=True, optimize_runs=RUNS, evm_version=EVM)
    art = next(v for k, v in out.items() if k.endswith(f":{name}"))
    (HERE / f"{name}.json").write_text(json.dumps({
        "contract": name, "solc": SOLC, "evm": EVM, "optimize_runs": RUNS,
        "source_sha256": hashlib.sha256(src.read_bytes()).hexdigest(),
        "constructor": "(address[] approvers, uint8 k)",
        "abi": art["abi"], "bin": art["bin"], "bin_runtime": art["bin-runtime"]}, indent=1))
    creation, runtime = len(art["bin"]) // 2, len(art["bin-runtime"]) // 2
    print(f"{name}: {creation} B creation code, {runtime} B runtime (EIP-170 limit 24576 B)")
    assert runtime <= 24576, "runtime exceeds EIP-170"


if __name__ == "__main__":
    main()
