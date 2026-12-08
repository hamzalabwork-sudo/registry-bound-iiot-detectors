"""Mutation testing of ModelRegistryV3 (non-trivial negative control for the invariant fuzzing; R2 M3 / triage A7).

Each mutant re-introduces one bug class (several are exactly the V2 behaviour). For every mutant:
  (1) the Foundry stateful invariant suite (foundry/test/InvariantV3.t.sol, 256 runs x 64 calls) runs against it,
  (2) the py-evm suites (tests/test_bugs_a1_a4.py -k v3, tests/test_registry_v3.py) run against its build.
A mutant is KILLED by a suite if that suite fails. Mutant sources are kept in runs/v3/mutants/<name>/.

  python mutate_v3.py [--only NAME ...] [--no-pytest]   -> runs/v3/mutation_v3.json
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "ModelRegistryV3.sol"
OUT = HERE / "runs" / "v3"
FORGE = os.environ.get("FORGE") or str(Path(os.environ.get("CLAUDE_SCRATCH_FOUNDRY", "")) / "forge.exe")

MUTANTS = [
    ("A1_v2_revoke_semantics", "if (aid != 0 && releases[aid].manifestHash == mh) {", "if (aid == id) {"),
    ("A2_activate_ignores_revocation",
     "if (revokedManifest[t][r.manifestHash]) revert ManifestRevoked();                    // A2", ""),
    ("A3_floor_is_current_active_version", "uint64 floor_ = maxActivatedVersion[t];",
     "uint64 floor_ = activeRelease[t] == 0 ? 0 : releases[activeRelease[t]].version;"),
    ("A4_withdrawn_approvals_count", "if (approvalState[actionId][s] == 1 && isApprover[s]) c++;",
     "if (approvalState[actionId][s] != 0 && isApprover[s]) c++;"),
    ("A4_no_proposal_deadline", "if (block.timestamp > a.deadline) revert ActionExpired(a.deadline);", ""),
    ("A4_suspended_approvals_count", "if (approvalState[actionId][s] == 1 && isApprover[s]) c++;",
     "if (approvalState[actionId][s] == 1) c++;"),
    ("A5_approve_ignores_action_hash", "if (a.actionHash != actionHash) revert ActionHashMismatch();", ""),
    ("A5_nonce_cancel_ignored", "if (nonceCancelled[s][nonce]) revert SignatureCancelled(s);", ""),
    ("A5_no_signature_deadline", "if (block.timestamp > q.deadline) revert SignatureExpired(q.deadline);", ""),
    ("A5_reason_not_signed",
     "bytes32 s = keccak256(abi.encode(REVOKE_TYPEHASH, releaseId, track, manifestHash, reason, epoch_, deadline,",
     "bytes32 s = keccak256(abi.encode(REVOKE_TYPEHASH, releaseId, track, manifestHash, bytes32(0), epoch_, deadline,"),
    ("A6_suspension_keeps_key", "            isApprover[x] = false;\n", "\n"),
    ("A6_no_flag_budget",
     "if (flagsInWindow[msg.sender] >= flagBudget) revert FlagBudgetExceeded(flagWindowStart[msg.sender] + flagWindow);",
     ""),
    ("quorum_of_one", "if (c >= k) {", "if (c >= 1) {"),
    ("epoch_not_signed", "q.activateNow, epoch_, q.deadline, q.nonce));", "q.activateNow, uint64(0), q.deadline, q.nonce));"),
    ("revoked_manifest_rereleasable", "if (revokedManifest[t][mh]) revert ManifestRevoked();\n        maxVersion[t] = version;",
     "maxVersion[t] = version;"),
    ("no_version_step_limit", "if (version - maxV > MAX_VERSION_STEP) revert VersionStepTooLarge(version, maxV);", ""),
    ("rotation_without_delay", "if (block.timestamp < rotationExecutableAt) revert RotationNotReady(rotationExecutableAt);",
     ""),
]


def run(cmd, cwd, env=None, timeout=1800):
    t0 = time.time()
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, timeout=timeout)
    out = (p.stdout or b"").decode("utf-8", "replace") + (p.stderr or b"").decode("utf-8", "replace")
    return p.returncode, out, round(time.time() - t0, 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--no-pytest", action="store_true")
    a = ap.parse_args()
    sys.path.insert(0, str(HERE))
    from compile_v3 import build
    from frozen_v3 import code_hashes
    src = SRC.read_text()
    results = []
    work = OUT / "work" / "forge_mut"
    for name, old, new in MUTANTS:
        if a.only and name not in a.only:
            continue
        assert src.count(old) == 1, f"{name}: pattern occurs {src.count(old)} times"
        mdir = OUT / "mutants" / name
        mdir.mkdir(parents=True, exist_ok=True)
        msrc = mdir / "ModelRegistryV3.sol"
        msrc.write_text(src.replace(old, new))
        row = {"mutant": name, "sha256": hashlib.sha256(msrc.read_bytes()).hexdigest()}
        # (1) forge: a scratch project whose remapping points at the mutant
        if work.exists():
            shutil.rmtree(work)
        (work / "test").mkdir(parents=True)
        shutil.copy(HERE / "foundry" / "test" / "InvariantV3.t.sol", work / "test")
        toml = (HERE / "foundry" / "foundry.toml").read_text().replace('remappings = ["registry/=../"]',
                                                                         f'remappings = ["registry/={mdir.as_posix()}/"]')
        toml = toml.replace('allow_paths = [".."]', f'allow_paths = ["{mdir.as_posix()}"]')
        (work / "foundry.toml").write_text(toml)
        (work / "src").mkdir()
        rc, out, dt = run([FORGE, "test", "--match-contract", "InvariantV3"], work)
        failed = [ln.strip() for ln in out.splitlines() if ln.strip().startswith("[FAIL")]
        row["forge"] = {"killed": rc != 0, "seconds": dt, "failed": failed[:6],
                        "compile_error": "Compiler run failed" in out}
        # (2) pytest against the mutant's build
        if not a.no_pytest:
            art = mdir / "ModelRegistryV3.json"
            build(msrc, "ModelRegistryV3", art)
            env = dict(os.environ, P4_ARTIFACT_V3=str(art), PYTHONDONTWRITEBYTECODE="1")
            for suite, args in (("bugs", ["tests/test_bugs_a1_a4.py", "-k", "v3"]),
                                ("unit", ["tests/test_registry_v3.py"])):
                rc2, out2, dt2 = run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-W", "ignore",
                                      *args], HERE, env=env)
                fails = [ln for ln in out2.splitlines() if ln.startswith("FAILED")]
                row[f"pytest_{suite}"] = {"killed": rc2 != 0, "seconds": dt2, "failed": fails[:8]}
        row["killed_by_any"] = any(v.get("killed") for k, v in row.items() if isinstance(v, dict))
        print(json.dumps({k: (v if not isinstance(v, dict) else {kk: vv for kk, vv in v.items() if kk != "failed"})
                          for k, v in row.items()}), flush=True)
        results.append(row)
    n = len(results)
    summ = {"mutants": n, "killed_by_forge": sum(r["forge"]["killed"] for r in results),
            "killed_by_any": sum(r["killed_by_any"] for r in results)}
    if not a.no_pytest:
        summ["killed_by_pytest"] = sum(r["pytest_bugs"]["killed"] or r["pytest_unit"]["killed"] for r in results)
    (OUT / "mutation_v3.json").write_text(json.dumps({"code_sha256": code_hashes(), "forge": FORGE,
                                                       "summary": summ, "results": results}, indent=1))
    print(summ)


if __name__ == "__main__":
    main()
