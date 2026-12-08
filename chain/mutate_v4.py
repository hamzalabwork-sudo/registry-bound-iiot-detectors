"""Mutation testing of ModelRegistryV4 (negative control for the invariant fuzzing and the tests; triage A5 / R2 M3).

Two mutant sets:
  hand        each re-introduces one round-3 finding or one B1 weakness (A1: verify answers from releaseOf only;
              A2: revocation not global / floor check removed / revoked manifest re-releasable; A3: one nonce space;
              A4: no flag cooldown / suspension may leave n = k; A5: no proposal budget; B1: signatures not stored;
              plus signature-check deletions: approver check, order check, cancellation check, deadline, quorum of one)
  systematic  GENERATED, not chosen: every single-line guard "if (<cond>) revert <Error>(...);" of the contract is
              deleted, one mutant per guard (no selection after seeing results).
Each mutant runs: (1) Foundry InvariantV4 (256 runs x 64 calls), (2) pytest tests/test_bugs_v4.py -k v4 and
tests/test_registry_v4.py against the mutant's build (py-evm). A mutant is KILLED by a suite if that suite fails.

  FORGE=<forge.exe> python mutate_v4.py [--set hand|systematic|all] [--only NAME ...]   -> runs/v4/mutation_v4.json
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "ModelRegistryV4.sol"
OUT = HERE / "runs" / ("v4/dev" if os.environ.get("P4_V4_DEV") else "v4")
FORGE = os.environ.get("FORGE", "forge")

HAND = [
    ("A1_verify_from_releaseOf_only",
     "uint256 id = (aid != 0 && v.activeManifest == manifestHash) ? aid : releaseOf[t][manifestHash];   // A1",
     "uint256 id = releaseOf[t][manifestHash];"),
    ("A2_revocation_not_stopping_other_tracks", "for (uint256 i = 0; i < ts.length; i++) {",
     "for (uint256 i = 0; i < (ts.length > 0 ? 1 : 0); i++) {"),
    ("A2_assignment_floor_removed", "if (tv < fl) revert FloorWouldDrop(gw, fl, tv);", ""),
    ("A2_revoked_rereleasable",
     "if (revokedManifest[mh]) revert ManifestIsRevoked();\n        maxVersion[t] = version;", "maxVersion[t] = version;"),
    ("A3_single_nonce_space", "if (nonceUsed[kind][nonce]) revert NonceUsed(kind, nonce);\n        nonceUsed[kind][nonce] = true;",
     "if (nonceUsed[0][nonce]) revert NonceUsed(kind, nonce);\n        nonceUsed[0][nonce] = true;"),
    ("A4_no_flag_cooldown", "if (now_ < cd) revert FlagCooldown(cd);", ""),
    ("A4_suspension_to_n_equals_k", "if (newN < uint256(k) + 1) revert BadConfig();", ""),
    ("A5_no_proposal_budget", "if (proposalsInWindow[msg.sender] >= proposalBudget)\n            revert ProposalBudgetExceeded(proposalWindowStart[msg.sender] + proposalWindow);", ""),
    ("B1_signatures_not_stored", "for (uint256 i = 0; i < words.length; i++) a.sigs.push(words[i]);", ""),
    ("sig_signer_not_approver_accepted", "if (!isApprover[s]) revert SignerNotApprover(s);", ""),
    ("sig_order_not_checked", "if (s <= last) revert BadSignatureOrder();", ""),
    ("sig_cancellation_ignored", "if (nonceCancelled[s][kind][nonce]) revert SignatureCancelledErr(s);", ""),
    ("sig_deadline_ignored", "if (block.timestamp > deadline) revert SignatureExpired(deadline);", ""),
    ("sig_quorum_of_one", "if (sigs.length < k) revert TooFewSignatures(sigs.length, k);",
     "if (sigs.length < 1) revert TooFewSignatures(sigs.length, k);"),
    ("sig_epoch_not_in_digest", "bytes32 s = keccak256(abi.encode(ACTION_TYPEHASH, kind, payloadHash, epoch_, deadline, nonce));",
     "bytes32 s = keccak256(abi.encode(ACTION_TYPEHASH, kind, payloadHash, uint64(0), deadline, nonce));"),
]
GUARD = re.compile(r"^(\s*)if \((.+)\) revert (\w+)\(.*\);\s*$")


def systematic(src):
    out = []
    for i, ln in enumerate(src.splitlines(keepends=True)):
        m = GUARD.match(ln)
        if m:
            out.append((f"del_L{i + 1}_{m.group(3)}", i))
    return out


def run(cmd, cwd, env=None, timeout=1800):
    t0 = time.time()
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, timeout=timeout)
        out = (p.stdout or b"").decode("utf-8", "replace") + (p.stderr or b"").decode("utf-8", "replace")
        return p.returncode, out, round(time.time() - t0, 1)
    except subprocess.TimeoutExpired:
        return -9, "TIMEOUT", round(time.time() - t0, 1)


def evaluate(name, msrc_text, mdir, build):
    mdir.mkdir(parents=True, exist_ok=True)
    msrc = mdir / "ModelRegistryV4.sol"
    msrc.write_text(msrc_text)
    row = {"mutant": name, "sha256": hashlib.sha256(msrc.read_bytes()).hexdigest()}
    work = OUT / "work" / "forge_mut"
    if work.exists():
        shutil.rmtree(work)
    (work / "test").mkdir(parents=True)
    shutil.copy(HERE / "foundry" / "test" / "InvariantV4.t.sol", work / "test")
    toml = (HERE / "foundry" / "foundry.toml").read_text().replace('remappings = ["registry/=../"]',
                                                                     f'remappings = ["registry/={mdir.as_posix()}/"]')
    toml = toml.replace('allow_paths = [".."]', f'allow_paths = ["{mdir.as_posix()}"]')
    (work / "foundry.toml").write_text(toml)
    (work / "src").mkdir()
    rc, out, dt = run([FORGE, "test", "--match-contract", "InvariantV4"], work)
    row["forge"] = {"killed": rc != 0, "seconds": dt, "compile_error": "Compiler run failed" in out,
                    "failed": [ln.strip() for ln in out.splitlines() if ln.strip().startswith("[FAIL")][:6]}
    art = mdir / "ModelRegistryV4.json"
    try:
        build(msrc, "ModelRegistryV4", art)
        built = True
    except Exception as ex:  # noqa: BLE001
        built = False
        row["build_error"] = str(ex)[:200]
    for suite, args in (("bugs", ["tests/test_bugs_v4.py", "-k", "v4"]), ("unit", ["tests/test_registry_v4.py"])):
        if not built:
            row[f"pytest_{suite}"] = {"killed": True, "seconds": 0, "failed": ["build failed"]}
            continue
        env = dict(os.environ, P4_ARTIFACT_V4=str(art), PYTHONDONTWRITEBYTECODE="1")
        rc2, out2, dt2 = run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-W", "ignore", *args],
                             HERE, env=env)
        row[f"pytest_{suite}"] = {"killed": rc2 != 0, "seconds": dt2,
                                  "failed": [ln for ln in out2.splitlines() if ln.startswith("FAILED")][:8]}
    row["killed_by_any"] = any(v.get("killed") for k, v in row.items() if isinstance(v, dict))
    print(json.dumps({"mutant": name, "forge": row["forge"]["killed"], "bugs": row["pytest_bugs"]["killed"],
                      "unit": row["pytest_unit"]["killed"]}), flush=True)
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", default="all", choices=["hand", "systematic", "all"])
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()
    sys.path.insert(0, str(HERE))
    from compile_v4 import build
    from frozen_v4 import code_hashes
    src = SRC.read_text()
    results = []
    if a.set in ("hand", "all"):
        for name, old, new in HAND:
            if a.only and name not in a.only:
                continue
            assert src.count(old) == 1, f"{name}: pattern occurs {src.count(old)} times"
            r = evaluate(name, src.replace(old, new), OUT / "mutants" / name, build)
            r["set"] = "hand"
            results.append(r)
    if a.set in ("systematic", "all"):
        lines = src.splitlines(keepends=True)
        for name, i in systematic(src):
            if a.only and name not in a.only:
                continue
            m = lines[:i] + ["\n"] + lines[i + 1:]
            r = evaluate(name, "".join(m), OUT / "mutants" / name, build)
            r["set"] = "systematic"
            results.append(r)
    summ = {}
    for s in ("hand", "systematic"):
        rs = [r for r in results if r["set"] == s]
        if rs:
            summ[s] = {"mutants": len(rs), "killed_by_forge": sum(r["forge"]["killed"] for r in rs),
                       "killed_by_pytest": sum(r["pytest_bugs"]["killed"] or r["pytest_unit"]["killed"] for r in rs),
                       "killed_by_any": sum(r["killed_by_any"] for r in rs),
                       "survivors": [r["mutant"] for r in rs if not r["killed_by_any"]]}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "mutation_v4.json").write_text(json.dumps({"code": code_hashes(), "forge": FORGE, "summary": summ,
                                                       "results": results}, indent=1))
    print(json.dumps(summ, indent=1))


if __name__ == "__main__":
    main()
