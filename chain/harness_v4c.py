"""Part C of the v4 evaluation: the contract and the reader, matched against runs/v4/EXPECTED_V4.json.

  C_repro_v3_*      tests/test_bugs_v4.py -k v3: each round-3 finding reproduced on ModelRegistryV3 (test FAILS)
  C_fixed_v4_*      tests/test_bugs_v4.py -k v4: the same property holds on ModelRegistryV4 (test passes)
  C_unit_*          tests/test_registry_v4.py, tests/test_lightclient_v4.py, tests/test_tufrepo_v4.py,
                    tests/test_gateway_v4.py
  C_forge_*         Foundry InvariantV4 (256 x 64 and a deeper 1,024 x 128 run)
  C_halmos_*        Halmos bounded symbolic checks (foundry/test/HalmosV4.t.sol), one cell per check
  C_slither_v4      Slither: no High finding
  C_mutant_*        mutate_v4.py: hand mutants (each must be killed) and the generated guard-deletion set (kill rate)

  FORGE=<forge.exe> ANVIL=<anvil.exe> HALMOS=<halmos.exe> python harness_v4c.py [--skip-mutation]
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from harness_v4 import DEV, V4, Rows, write  # noqa: E402

OUTD = V4 / ("dev/partC" if DEV else "partC")
BUG_TESTS = {"A1": "test_A1_staged_renewal_keeps_active_ok", "A2a": "test_A2a_revocation_holds_across_tracks",
             "A2b": "test_A2b_assignment_cannot_lower_floor", "A3": "test_A3_release_nonce_does_not_block_revocation",
             "A4a": "test_A4a_no_immediate_reflag_after_clear", "A4b": "test_A4b_suspension_keeps_n_above_k",
             "A5": "test_A5_proposals_rate_limited"}
HALMOS_CHECKS = ["check_A1_staged_renewal", "check_A2_revocation_global", "check_A2_assignment_floor",
                 "check_A3_nonce_spaces", "check_single_signature_never_releases"]


def run(name, cmd, cwd=HERE, env=None, timeout=3600):
    t0 = time.time()
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, timeout=timeout)
        out = (p.stdout or b"").decode("utf-8", "replace") + (p.stderr or b"").decode("utf-8", "replace")
        rc = p.returncode
    except subprocess.TimeoutExpired as ex:
        out, rc = f"TIMEOUT after {timeout} s\n{(ex.stdout or b'').decode('utf-8', 'replace')[-3000:]}", -9
    OUTD.mkdir(parents=True, exist_ok=True)
    (OUTD / f"{name}.txt").write_text(out, encoding="utf-8")       # freeze 4: forge prints box-drawing characters
    print(f"  {name}: rc={rc} {time.time() - t0:.0f} s", flush=True)
    return rc, out


def pytest(name, args):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    return run(name, [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-W", "ignore", "-rA", *args],
               env=env)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-mutation", action="store_true")
    a = ap.parse_args()
    rows = Rows()
    t0 = time.time()
    # ---------------------------------------------------------------- findings on V3 / V4
    rc, out = pytest("C1_bugs_v3", ["tests/test_bugs_v4.py", "-k", "v3"])
    for k, t in BUG_TESTS.items():
        failed = f"FAILED tests/test_bugs_v4.py::{t}[v3]" in out
        passed = f"PASSED tests/test_bugs_v4.py::{t}[v3]" in out
        rows.add(f"C_repro_v3_{k}", "reproduced" if failed else ("not_reproduced" if passed else "error"), None)
    rc, out = pytest("C2_bugs_v4", ["tests/test_bugs_v4.py", "-k", "v4"])
    for k, t in BUG_TESTS.items():
        passed = f"PASSED tests/test_bugs_v4.py::{t}[v4]" in out
        failed = f"FAILED tests/test_bugs_v4.py::{t}[v4]" in out
        rows.add(f"C_fixed_v4_{k}", "fixed" if passed else ("not_fixed" if failed else "error"), None)
    # ---------------------------------------------------------------- unit suites
    for name, f in (("C_unit_registry_v4", "tests/test_registry_v4.py"),
                    ("C_unit_lightclient_v4", "tests/test_lightclient_v4.py"),
                    ("C_unit_tuf_v4", "tests/test_tufrepo_v4.py"), ("C_unit_gateway_v4", "tests/test_gateway_v4.py")):
        rc, out = pytest(name, [f])
        m = re.search(r"(\d+) passed", out)
        rows.add(name, "all_passed" if rc == 0 else "failures", None, passed=int(m.group(1)) if m else 0,
                 failed=[ln for ln in out.splitlines() if ln.startswith("FAILED")][:8])
    # ---------------------------------------------------------------- Foundry
    forge = os.environ["FORGE"]
    for name, extra in (("C_forge_invariants_v4", {}),
                        ("C_forge_invariants_v4_deep", {"FOUNDRY_INVARIANT_RUNS": "1024", "FOUNDRY_INVARIANT_DEPTH": "128"})):
        rc, out = run(name, [forge, "test", "--match-contract", "InvariantV4"], cwd=HERE / "foundry",
                      env=dict(os.environ, **extra), timeout=7200)
        inv = re.findall(r"\[(PASS|FAIL)[^\]]*\] (invariant_\w+)", out)
        calls = re.findall(r"runs: (\d+), calls: (\d+), reverts: (\d+)", out)
        rows.add(name, "all_passed" if rc == 0 and inv and all(s == "PASS" for s, _ in inv) else "failures", None,
                 invariants=inv, runs_calls_reverts=calls[:1])
    # ---------------------------------------------------------------- Halmos
    halmos = os.environ.get("HALMOS")
    if halmos:
        env = dict(os.environ, PATH=str(Path(forge).parent) + os.pathsep + os.environ.get("PATH", ""))
        for chk in HALMOS_CHECKS:
            rc, out = run(f"C_halmos_{chk}", [halmos, "--contract", "HalmosV4", "--function", chk,
                                              "--solver-timeout-assertion", "60000"], cwd=HERE / "foundry",
                          env=env, timeout=1200)
            out = re.sub(r"\x1b\[[0-9;]*m", "", out)
            res = "proved" if re.search(r"\[PASS\] " + chk, out) else \
                ("counterexample" if re.search(r"\[FAIL\] " + chk, out) else
                 ("timeout" if "TIMEOUT" in out or "[TIMEOUT]" in out else "error"))
            rows.add(f"C_halmos_{chk}", res, None)
    # ---------------------------------------------------------------- Slither
    solc = os.environ.get("SLITHER_SOLC", str(Path.home() / ".solcx" / "solc-v0.8.24" / "solc.exe"))
    sj = OUTD / "slither_ModelRegistryV4.json"
    if sj.exists():
        sj.unlink()
    rc, out = run("C_slither_v4", ["slither", "ModelRegistryV4.sol", "--solc", solc, "--solc-args",
                                   "--optimize --optimize-runs 200 --evm-version paris", "--json", str(sj)])
    try:
        det = json.loads(sj.read_text())["results"]["detectors"]
        sev = {}
        for d in det:
            sev[d["impact"]] = sev.get(d["impact"], 0) + 1
        rows.add("C_slither_v4", "no_high" if not sev.get("High") else "high_found", None, by_impact=sev,
                 checks=sorted({d["check"] for d in det}))
    except Exception as ex:  # noqa: BLE001
        rows.add("C_slither_v4", "error", None, error=str(ex)[:200])
    # ---------------------------------------------------------------- mutation
    if not a.skip_mutation:
        rc, out = run("C_mutation", [sys.executable, str(HERE / "mutate_v4.py"), "--set", "all"],
                      env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), timeout=4 * 3600)
        mf = V4 / ("dev" if DEV else "") / "mutation_v4.json"
        res = json.loads(mf.read_text())
        for r in res["results"]:
            if r["set"] == "hand":
                rows.add(f"C_mutant_{r['mutant']}", "killed" if r["killed_by_any"] else "survived", None,
                         forge=r["forge"]["killed"], pytest_bugs=r["pytest_bugs"]["killed"],
                         pytest_unit=r["pytest_unit"]["killed"])
        s = res["summary"].get("systematic", {})
        frac = s.get("killed_by_any", 0) / max(1, s.get("mutants", 1))
        rows.add("C_mutants_systematic_kill_rate", "at_least_0.8" if frac >= 0.8 else "below_0.8", None,
                 kill_rate=round(frac, 3), **s)
        h = res["summary"].get("hand", {})
        rows.add("C_mutants_hand_forge_alone", "at_least_0.6" if h.get("killed_by_forge", 0) / max(1, h.get("mutants", 1))
                 >= 0.6 else "below_0.6", None, **h)
    write("harness_C", rows, {"part": "C"}, t0)


if __name__ == "__main__":
    main()
