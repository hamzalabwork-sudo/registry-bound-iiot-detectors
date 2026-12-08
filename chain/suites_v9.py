"""R4 M1: the v6 / v7 / v8 reader test suites and the reader fuzzers re-run against the v9 readers (harness helper).

The earlier suites construct lightclient_v6.ProofReaderV6 / lightclient_v7.ProofReaderV7 / lightclient_v8.ProofReaderV8
and tuf_v6.TufReaderV6 / tuf_v7.TufReaderV7 / tuf_v8.TufReaderV8 by module attribute at CALL time. This helper runs
each suite in a separate interpreter in which ONLY the names of the suite's own generation are rebound to the v9
classes (env P4_SUBST, e.g. "v7"): contrast generations that a suite marks xfail(strict) keep their own class.
  python suites_v9.py suite <subst> <pytest args...>      (prints a JSON summary line "SUITE_SUMMARY {...}")
  python suites_v9.py fuzz <subst> <script> <args...>      (runs the fuzzer as __main__ with the substitution)
  env P4_TARGET=v8: the same substitution with the v8 classes (contrast: what was already different on v8)
"""
import json
import os
import runpy
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def substitute(gen):
    """Rebind the generation(s) gen to the v9 classes (or, with env P4_TARGET=v8, to the v8 classes: contrast)."""
    tgt = os.environ.get("P4_TARGET", "v9")
    L9 = __import__(f"lightclient_{tgt}")
    T9 = __import__(f"tuf_{tgt}")
    L9.ProofReaderV9 = getattr(L9, f"ProofReader{tgt.upper()}")
    T9.TufReaderV9 = getattr(T9, f"TufReader{tgt.upper()}")
    gens = gen.split(",")
    done = []
    for g in gens:
        L = __import__(f"lightclient_{g}")
        T = __import__(f"tuf_{g}")
        setattr(L, f"ProofReader{g.upper()}", L9.ProofReaderV9)
        setattr(T, f"TufReader{g.upper()}", T9.TufReaderV9)
        done.append(g)
    return done


class _Collect:
    def __init__(self):
        self.out = {"passed": [], "failed": [], "skipped": [], "xfailed": [], "xpassed": [], "error": []}

    def pytest_runtest_logreport(self, report):
        if report.when == "call" or (report.when == "setup" and report.outcome != "passed"):
            if hasattr(report, "wasxfail"):
                key = "xpassed" if report.outcome == "passed" else "xfailed"
            elif report.when == "setup" and report.outcome == "failed":
                key = "error"
            else:
                key = report.outcome
            self.out[key].append(report.nodeid)


def main():
    mode, gen = sys.argv[1], sys.argv[2]
    sys.path.insert(0, str(HERE))
    sys.path.insert(0, str(HERE / "tests"))
    os.environ["P4_SUBST"] = gen
    done = substitute(gen)
    if mode == "suite":
        import pytest
        c = _Collect()
        rc = pytest.main(["-q", "-p", "no:cacheprovider", *sys.argv[3:]], plugins=[c])
        print("SUITE_SUMMARY " + json.dumps({"rc": int(rc), "subst": done, **c.out}), flush=True)
    elif mode == "fuzz":
        script = sys.argv[3]
        sys.argv = [script, *sys.argv[4:]]
        runpy.run_path(str(HERE / script), run_name="__main__")
    else:
        raise SystemExit("mode suite | fuzz")


if __name__ == "__main__":
    main()
