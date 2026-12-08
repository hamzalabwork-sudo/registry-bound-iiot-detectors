"""Part C of the v3 evaluation: contract and reader verification, and the reviewers' probes re-run.

  FORGE=<forge.exe> ANVIL=<anvil.exe> SLITHER_SOLC=<solc.exe> python harness_v3c.py [--skip-mutation]

  C1  tests/test_bugs_a1_a4.py -k v2   (the four reported V2 bugs must FAIL = reproduced)
  C2  tests/test_bugs_a1_a4.py -k v3   (must pass)
  C3  tests/test_registry_v3.py        (unit / attack tests incl. a randomised single-key property test)
  C4  tests/test_lightclient_v3.py     (proof reader vs eth_call on anvil; synthetic clique chains)
  C5  forge test InvariantV3           (stateful multi-actor invariant fuzzing, 256 runs x 64 calls)
  C6  mutate_v3.py                     (17 mutants; kill matrix forge / pytest)
  C7  slither ModelRegistryV3.sol
  C8  reviewers' probes, read-only, run as the reviewers wrote them (session scratchpad copies):
      probe_r9.py, probe_r10.py (in-process monkey-patching vs the v2 integrity report) and r2/probe.py,
      r2/probe2.py (V2 contract state bugs). Their output is stored verbatim.
Outputs: runs/v3/partC/*.txt and runs/v3/harness_C.json (rows matched against EXPECTED_V3).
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
from harness_v3 import V3, Rows, host_info, write  # noqa: E402

OUTD = V3 / ("dev/partC" if os.environ.get("P4_V3_DEV") else "partC")
SCRATCH = Path(os.environ.get("P4_SCRATCH", ""))


def run(name, cmd, cwd=HERE, env=None, timeout=3600):
    t0 = time.time()
    p = subprocess.run(cmd, cwd=str(cwd), env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", **(env or {})},
                       capture_output=True, timeout=timeout)
    out = (p.stdout or b"").decode("utf-8", "replace") + (p.stderr or b"").decode("utf-8", "replace")
    OUTD.mkdir(parents=True, exist_ok=True)
    (OUTD / f"{name}.txt").write_text(f"$ {' '.join(map(str, cmd))}\n# exit {p.returncode}, {time.time() - t0:.1f} s\n"
                                      + out, encoding="utf-8")
    return p.returncode, out


def pytest_counts(out):
    m = re.findall(r"(\d+) (passed|failed|deselected|error)", out)
    return {k: int(v) for v, k in m}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-mutation", action="store_true")
    a = ap.parse_args()
    t0 = time.time()
    rows = Rows()
    h = host_info()
    py = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-W", "ignore"]
    rc, out = run("C1_bugs_v2", py + ["tests/test_bugs_a1_a4.py", "-k", "v2"])
    c = pytest_counts(out)
    rows.add("C_bugs_reproduced_on_v2", "4_failed" if c.get("failed") == 4 and not c.get("passed") else
             f"{c.get('failed', 0)}_failed", None, failed=[ln for ln in out.splitlines() if ln.startswith("FAILED")],
             counts=c)
    rc, out = run("C2_bugs_v3", py + ["tests/test_bugs_a1_a4.py", "-k", "v3"])
    c = pytest_counts(out)
    rows.add("C_bugs_fixed_on_v3", "all_passed" if rc == 0 else "failures", None, counts=c)
    rc, out = run("C3_unit_v3", py + ["tests/test_registry_v3.py"])
    c = pytest_counts(out)
    rows.add("C_unit_tests_v3", "all_passed" if rc == 0 else "failures", None, counts=c,
             failed=[ln for ln in out.splitlines() if ln.startswith("FAILED")])
    rc, out = run("C4_lightclient", py + ["tests/test_lightclient_v3.py"])
    c = pytest_counts(out)
    rows.add("C_lightclient_tests", "all_passed" if rc == 0 else "failures", None, counts=c,
             failed=[ln for ln in out.splitlines() if ln.startswith("FAILED")])
    forge = os.environ["FORGE"]
    rc, out = run("C5_forge_invariants", [forge, "test", "--match-contract", "InvariantV3"], cwd=HERE / "foundry")
    inv = re.findall(r"\[(PASS|FAIL)[^\]]*\] (invariant_\w+)", out)
    calls = re.findall(r"runs: (\d+), calls: (\d+), reverts: (\d+)", out)
    rows.add("C_forge_invariants_v3", "all_passed" if rc == 0 and inv and all(s == "PASS" for s, _ in inv)
             else "failures", None, invariants=inv, runs_calls_reverts=calls)
    if not a.skip_mutation:
        rc, out = run("C6_mutation", [sys.executable, "mutate_v3.py"], timeout=10800)
        doc = json.loads((V3 / "mutation_v3.json").read_text())
        for r in doc["results"]:
            rows.add(f"C_mutant_{r['mutant']}", "killed" if r["killed_by_any"] else "survived", None,
                     forge_killed=r["forge"]["killed"], pytest_bugs_killed=r.get("pytest_bugs", {}).get("killed"),
                     pytest_unit_killed=r.get("pytest_unit", {}).get("killed"))
            rows.add(f"C_mutant_forge_{r['mutant']}", "killed" if r["forge"]["killed"] else "survived", None)
    solc = os.environ.get("SLITHER_SOLC", str(Path.home() / ".solcx" / "solc-v0.8.24" / "solc.exe"))
    sj = OUTD / "slither_ModelRegistryV3.json"
    if sj.exists():
        sj.unlink()
    rc, out = run("C7_slither", ["slither", "ModelRegistryV3.sol", "--solc", solc, "--solc-args",
                                 "--optimize --optimize-runs 200 --evm-version paris", "--json", str(sj)])
    try:
        det = json.loads(sj.read_text())["results"]["detectors"]
        from collections import Counter
        cnt = Counter((d["impact"], d["check"]) for d in det)
        high = sum(v for (i, _), v in cnt.items() if i == "High")
        rows.add("C_slither_no_high", "no_high" if high == 0 else f"{high}_high", None,
                 findings={f"{i}/{c}": v for (i, c), v in sorted(cnt.items())})
    except Exception as ex:  # noqa: BLE001
        rows.add("C_slither_no_high", "error", None, error=f"{type(ex).__name__}: {ex}")
    # reviewers' probes (verbatim, read-only, -B)
    pr = {"probe_r9": (SCRATCH / "probe_r9.py", []),
          "probe_r10": (SCRATCH / "probe_r10.py", [str(HERE), str(HERE / "runs/v2/bundles/xiiotid_binary/export")]),
          "probe_r2_state": (SCRATCH / "r2" / "probe.py", [str(HERE / "ModelRegistryV2.json")]),
          "probe_r2_abandoned": (SCRATCH / "r2" / "probe2.py", [str(HERE / "ModelRegistryV2.json")])}
    for name, (path, args) in pr.items():
        if not path.exists():
            rows.add(f"C_reviewer_{name}", "missing", None)
            continue
        rc, out = run(f"C8_{name}", [sys.executable, "-B", str(path), *args])
        rows.add(f"C_reviewer_{name}", "ran" if rc == 0 else f"exit_{rc}", None, output_tail=out[-1500:])
    write("harness_C", rows, {"host_before": h}, t0)


if __name__ == "__main__":
    main()
