"""v8 contract-side verification driver (round-7 TRIAGE A6; R2 M6): the missing negative control and the Solidity-vs-
Python differential test.

All Foundry runs are on the FROZEN ModelRegistryV6.sol (sha256 fda0aad9...) or on hand-mutated copies of it, copied into a
fresh Foundry project under the work directory (scratchpad); nothing is built under chain/foundry (the tree is
snapshotted before and after). Helpers (forge invocation, JSON parsing, the 12 v7 mutants) come unchanged from verif_v7.

Sub-commands (outputs under runs/v8/verif/ or --outdir DIR; --blind DIR = outputs to DIR, print only ran ok / harness
error):
  invariants --suite v8|v7 --seed S [--runs 1000] [--depth 256]
      ^InvariantV8$ (20 selectors: the v7 19 + aVersionNotIncreasing) or ^InvariantV7$ (19) on the frozen contract,
      then the deterministic fixed-behaviour contracts of that file (^FixedV8 / ^FixedV7OwnTrackRejected$).
  negctl --suite v8|v7 --seed S [--runs 64] [--depth 128] [--only C13]
      C00 baseline + the 12 v7 hand mutants + C13 "VersionNotIncreasing check removed", each against the suite's
      invariant contract; the deterministic tests are run too and reported SEPARATELY (detected_by_invariants vs
      detected_by_unit_tests).
  part
      the registered V part (runs/v8/harness_v8_V.json through harness_v8_common.Rows / write): invariants (v8 suite,
      registered seed), negative controls (v8 suite, 13 + baseline), the v7-suite contrast on C13, and the
      Solidity-vs-Python differential test (diff_verify_v8.py) over the registered seeds, own and group mode.
      P4_BLIND / P4_SMOKE as in the v7 harness (blinded smoke: tiny settings, dev seeds, outcomes hidden).
Usage (from chain/):  python -I verif_v8.py part
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
import traceback
from pathlib import Path

CH = Path(__file__).resolve().parent
sys.path.insert(0, str(CH))
import verif_v7 as V7  # noqa: E402  (helpers only; verif_v7 itself is unchanged)
from verif_v7 import (FROZEN_SHA, SOLC, HarnessError, forge_version, parse_json, render_metrics,  # noqa: E402
                      run_forge, seed_parse, sha256, suite_of, summarise_invariant_suite, tree_diff, tree_snapshot,
                      utc)

CONTRACT = CH / "ModelRegistryV6.sol"
SUITES = {
    "v8": {"file": CH / "foundry" / "test" / "InvariantV8.t.sol", "inv": "InvariantV8", "fixed": "^FixedV8",
           "fixed_tests": ["test_FIXED_ownTrack_release_of_assigned_gateway_rejected",
                           "test_FIXED_handler_sequence_rejected", "test_FIXED_equal_and_lower_version_rejected"],
           "n_selectors": 20},
    "v7": {"file": CH / "foundry" / "test" / "InvariantV7.t.sol", "inv": "InvariantV7",
           "fixed": "^FixedV7OwnTrackRejected$",
           "fixed_tests": ["test_FIXED_ownTrack_release_of_assigned_gateway_rejected",
                           "test_FIXED_handler_sequence_rejected"], "n_selectors": 19},
}
FOUNDRY_DIR = CH / "foundry"
RUNS = CH / "runs" / "v8"
OUT_DEFAULT = RUNS / "verif"
SCRATCH = Path(r"C:\Users\HAMZAI~1\AppData\Local\Temp\claude\db7d25908f3262ea\f1015581-02c2-4c0d-8140-ef6f5e168e2b\scratchpad")
WORK_DEFAULT = SCRATCH / "v8verif" / "work"
FORGE_DEFAULT = SCRATCH / "foundry" / "forge.exe"
ANVIL_DEFAULT = SCRATCH / "foundry" / "anvil.exe"
INVARIANTS = V7.INVARIANTS

# the 12 v7 mutants (anchored on the frozen source, C11 adapted as in v7) + the missing control (TRIAGE A6)
MUTANTS = list(V7.MUTANTS) + [
    ("C13", "VersionNotIncreasing check removed (anti-rollback rule)",
     "if (q.version <= maxV) revert VersionNotIncreasing(q.version, maxV);", "",
     "v8: the control the v7 suite missed (runs/v7/PROGRESS_verif_v7.md); with the check removed an EQUAL version is "
     "relayed (a lower one underflows in the step check)"),
]

# registered settings (pre-registered in expected_v8_V.py; NEW seeds, never used in development)
REG_FOUNDRY_SEED = "0x5e8a17"            # v7 used 0x7a11c3 (registered) and 0x7636 (dev); v8 dev seeds: 0x8d01, 0x8d02
REG_DIFF_SEEDS = [8101, 8102, 8103, 8104, 8105]       # dev seeds 8001-8003 (not reusable)
DEV_FOUNDRY_SEED = "0x8d01"
DEV_DIFF_SEEDS = [8001]


def fresh(d):
    d = Path(str(d) + "_" + V7.RUN_TAG)
    d.mkdir(parents=True, exist_ok=False)
    return d


def make_project(d, contract_bytes, suite):
    d = fresh(d)
    for x in ("reg", "test", "src"):
        (d / x).mkdir()
    (d / "reg" / "ModelRegistryV6.sol").write_bytes(contract_bytes)
    tf = SUITES[suite]["file"]
    (d / "test" / tf.name).write_bytes(tf.read_bytes())
    (d / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nout = "out"\ncache_path = "cache"\nlibs = []\n'
        f'solc = "{SOLC}"\nevm_version = "paris"\noptimizer = true\n'
        'optimizer_runs = 200\noffline = true\nremappings = ["registry/=reg/"]\n[invariant]\nfail_on_revert = false\n',
        encoding="utf-8", newline="\n")
    return d


def check_inputs(suite):
    c = sha256(CONTRACT)
    if c != FROZEN_SHA:
        raise HarnessError(f"ModelRegistryV6.sol sha256 {c} != frozen {FROZEN_SHA}")
    return c, sha256(SUITES[suite]["file"])


class Out:
    def __init__(self, blind, force, outdir=None):
        self.blind = blind
        self.dir = Path(blind) if blind else (Path(outdir) if outdir else OUT_DEFAULT)
        self.force = force
        self.dir.mkdir(parents=True, exist_ok=True)

    def path(self, name):
        p = self.dir / name
        if p.exists() and not self.force:
            raise HarnessError(f"output exists (use --force to overwrite): {p}")
        return p

    def write(self, name, text):
        p = self.path(name)
        p.write_text(text, encoding="utf-8", newline="\n")
        return p

    def say(self, *a):
        if not self.blind:
            print(*a, flush=True)


def _fixed(forge, proj, suite, runs, depth):
    S = SUITES[suite]
    q, qsecs, qcmd = run_forge(forge, proj, ["test", "--match-contract", S["fixed"]], runs, depth, 900)
    d = parse_json(q.stdout) or {}
    res = {}
    for k, v in d.items():
        name = k.split(":")[-1]
        if not name.startswith("Fixed"):
            continue
        for t, tr in v.get("test_results", {}).items():
            res[t.split("(")[0]] = {"status": "PASS" if tr.get("status") == "Success" else "FAIL",
                                    **({"reason": tr.get("reason")} if tr.get("reason") else {})}
    return res, q, qsecs, qcmd


# ---------------------------------------------------------------------------------------------------------- invariants
def cmd_invariants(a, out):
    S = SUITES[a.suite]
    seed = seed_parse(a.seed)
    shex = hex(seed)
    c_sha, t_sha = check_inputs(a.suite)
    fv = forge_version(a.forge)
    before = tree_snapshot(FOUNDRY_DIR)
    proj = make_project(Path(a.work) / f"inv_{a.suite}_{shex}_{a.runs}x{a.depth}", CONTRACT.read_bytes(), a.suite)
    if sha256(proj / "reg" / "ModelRegistryV6.sol") != FROZEN_SHA:
        raise HarnessError("project copy of the contract differs from the frozen contract")
    t_start = utc()
    b, _, _ = run_forge(a.forge, proj, ["build"], a.runs, a.depth, 900, json_out=False)
    if b.returncode != 0:
        raise HarnessError("compile failed:\n" + (b.stdout + b.stderr)[-3000:])
    p, secs, cmd = run_forge(a.forge, proj, ["test", "--match-contract", f"^{S['inv']}$", "--fuzz-seed", shex],
                             a.runs, a.depth, a.timeout)
    suite = suite_of(parse_json(p.stdout), S["inv"])
    if suite is None:
        raise HarnessError(f"no {S['inv']} results in forge output:\n" + (p.stdout + p.stderr)[-3000:])
    s = summarise_invariant_suite(suite)
    missing = [i for i in INVARIANTS if i not in s["invariants"]]
    if missing:
        raise HarnessError(f"invariants missing from forge output: {missing}")
    fixed, q, qsecs, qcmd = _fixed(a.forge, proj, a.suite, a.runs, a.depth)
    if sorted(fixed) != sorted(S["fixed_tests"]):
        raise HarnessError(f"unexpected fixed-behaviour test set: {sorted(fixed)}")
    after = tree_snapshot(FOUNDRY_DIR)
    adv_nonrev = {k: m["calls"] - m["reverts"] for k, m in s["selectors"].items() if k.startswith("a")}
    inv_pass = all(s["invariants"][k]["status"] == "PASS" for k in INVARIANTS)
    res = {"what": f"{S['inv']} campaign on the frozen ModelRegistryV6.sol + deterministic fixed-behaviour tests",
           "suite": a.suite, "utc_start": t_start, "utc_end": utc(), "seconds_campaign": secs, "seconds_fixed": qsecs,
           "seed_hex": shex, "seed_int": str(seed), "runs": a.runs, "depth": a.depth, "forge_version": fv,
           "forge_command": " ".join(cmd[1:]), "fixed_command": " ".join(qcmd[1:]), "forge_exit_code": p.returncode,
           "contract_sha256": c_sha, "contract_is_frozen": c_sha == FROZEN_SHA, "test_file": str(S["file"].name),
           "test_sha256": t_sha, "invariants": {k: s["invariants"][k] for k in INVARIANTS},
           "all_invariants_pass": inv_pass, "unit_tests": s["unit_tests"], "totals": s["totals"],
           "n_selectors": len(s["selectors"]), "selectors": s["selectors"],
           "adversarial_non_reverting_calls": adv_nonrev, "failures": s["failures"], "fixed_behaviour_tests": fixed,
           "fixed_behaviour_pass": all(v["status"] == "PASS" for v in fixed.values()),
           "whole_file_pass": inv_pass and all(v["status"] == "PASS" for v in s["unit_tests"].values())
           and all(v["status"] == "PASS" for v in fixed.values()),
           "work_project": str(proj), "foundry_dir_diff": tree_diff(before, after)}
    stem = f"invariants_{a.suite}suite_seed{shex}_{a.runs}x{a.depth}"
    out.write(stem + ".json", json.dumps(res, indent=1))
    out.write(stem + ".forge.json.txt", p.stdout + "\n---- stderr ----\n" + p.stderr)
    out.write(stem + ".fixed.forge.json.txt", q.stdout + "\n---- stderr ----\n" + q.stderr)
    txt = [f"# {res['what']}", f"seed {shex}, {a.runs} x {a.depth}; forge {fv}; campaign {secs} s",
           f"contract sha256 {c_sha}; test sha256 {t_sha}", "",
           *[f"[{s['invariants'][k]['status']}] {k}" + (f"  reason: {s['invariants'][k].get('reason')}"
                                                        if s['invariants'][k].get('reason') else "") for k in INVARIANTS],
           *[f"[{v['status']}] {k} (unit)" for k, v in s["unit_tests"].items()],
           *[f"[{v['status']}] {k} (fixed)" + (f"  reason: {v.get('reason')}" if v.get("reason") else "")
             for k, v in fixed.items()],
           f"totals: {s['totals']}", "", render_metrics(s["selectors"]), "",
           f"foundry dir diff: {res['foundry_dir_diff']}"]
    out.write(stem + ".txt", "\n".join(txt))
    out.say("\n".join(txt))
    return res


# ---------------------------------------------------------------------------------------------------------- negctl
def cmd_negctl(a, out):
    S = SUITES[a.suite]
    seed = seed_parse(a.seed)
    shex = hex(seed)
    c_sha, t_sha = check_inputs(a.suite)
    fv = forge_version(a.forge)
    src = CONTRACT.read_bytes().decode("utf-8")
    eol = "\r\n" if "\r\n" in src else "\n"
    only = set(a.only.split(",")) if a.only else None
    before = tree_snapshot(FOUNDRY_DIR)
    stem = f"negctl_{a.suite}suite_seed{shex}_{a.runs}x{a.depth}" + (f"_only{'-'.join(sorted(only))}" if only else "")
    rawdir = out.dir / (stem + "_raw")
    if rawdir.exists() and not out.force:
        raise HarnessError(f"output exists (use --force to overwrite): {rawdir}")
    rawdir.mkdir(parents=True, exist_ok=True)
    rows, problems = [], []
    t_start = utc()
    for mid, what, old, new, note in [("C00", "BASELINE (unmutated frozen contract)", None, None, "")] + MUTANTS:
        if only and mid not in only and mid != "C00":
            continue
        row = {"id": mid, "mutation": what, "note": note}
        if old is None:
            msrc = src
        else:
            o, nw = old.replace("\n", eol), new.replace("\n", eol)
            cnt = src.count(o)
            row.update({"anchor": old, "replacement": new, "anchor_count": cnt})
            if cnt != 1:
                row["status"] = "anchor_not_applied"
                problems.append(f"{mid}: anchor occurs {cnt} times in the frozen source")
                rows.append(row)
                continue
            msrc = src.replace(o, nw)
        mb = msrc.encode("utf-8")
        row["mutant_sha256"] = hashlib.sha256(mb).hexdigest()
        proj = make_project(Path(a.work) / "negctl" / f"{a.suite}_{shex}_{a.runs}x{a.depth}" / mid, mb, a.suite)
        p, secs, _ = run_forge(a.forge, proj, ["test", "--match-contract", f"^{S['inv']}$", "--fuzz-seed", shex],
                               a.runs, a.depth, a.timeout)
        (rawdir / f"{mid}.forge.json.txt").write_text(p.stdout + "\n---- stderr ----\n" + p.stderr,
                                                      encoding="utf-8", newline="\n")
        suite = suite_of(parse_json(p.stdout), S["inv"])
        if suite is None:
            row["status"] = "harness_error"
            problems.append(f"{mid}: no {S['inv']} results (compile error?): {(p.stderr or p.stdout)[-800:]}")
            rows.append(row)
            continue
        s = summarise_invariant_suite(suite)
        broken = sorted(k for k, v in s["invariants"].items() if v["status"] != "PASS")
        unit_fail = sorted(k for k, v in s["unit_tests"].items() if v["status"] != "PASS")
        fixed, _, _, _ = _fixed(a.forge, proj, a.suite, a.runs, a.depth)
        fixed_fail = sorted(k for k, v in fixed.items() if v["status"] != "PASS")
        row.update({"status": "ok", "detected_by_invariants": bool(broken or unit_fail),
                    "detected_by_fixed_tests": bool(fixed_fail), "detected": bool(broken or unit_fail),
                    "broken_invariants": broken, "failed_unit_tests": unit_fail, "fixed_tests_failed": fixed_fail,
                    "failures": [{"test": f["test"], "reason": f["reason"]} for f in s["failures"]],
                    "selector_metrics": s["selectors"], "totals": s["totals"], "seconds": secs})
        rows.append(row)
        out.say(mid, what, "DETECTED" if row["detected"] else "missed", broken + unit_fail,
                f"fixed-failed={fixed_fail}", f"{secs}s")
    after = tree_snapshot(FOUNDRY_DIR)
    muts = [r for r in rows if r["id"] != "C00" and r.get("status") == "ok"]
    base = next((r for r in rows if r["id"] == "C00"), None)
    res = {"what": f"non-vacuity check of {S['file'].name} ({S['inv']}): hand-mutated copies of the FROZEN contract",
           "suite": a.suite, "utc_start": t_start, "utc_end": utc(), "seed_hex": shex, "seed_int": str(seed),
           "runs": a.runs, "depth": a.depth, "forge_version": fv, "contract_sha256": c_sha,
           "contract_is_frozen": c_sha == FROZEN_SHA, "test_sha256": t_sha,
           "baseline_pass": None if base is None or base.get("status") != "ok" else
           (not base["detected"] and not base["detected_by_fixed_tests"]),
           "detected": sum(r["detected"] for r in muts), "n_run": len(muts),
           "missed": [r["id"] for r in muts if not r["detected"]],
           "n_defined": len(MUTANTS) if not only else len([m for m in MUTANTS if m[0] in only]),
           "anchor_problems": problems, "rows": rows, "foundry_dir_diff": tree_diff(before, after)}
    out.write(stem + ".json", json.dumps(res, indent=1))
    txt = [f"# {res['what']}", f"seed {shex}, {a.runs} runs x depth {a.depth}; forge {fv}", ""]
    for r in rows:
        txt.append(f"{r['id']} {r['mutation']}: " + (r.get("status") if r.get("status") != "ok" else
                   f"{'DETECTED' if r['detected'] else 'missed'} {r['broken_invariants'] + r['failed_unit_tests']} "
                   f"fixed-tests-failed={r['fixed_tests_failed']} ({r['seconds']} s)"))
    txt += ["", f"detected (invariant contract) {res['detected']}/{res['n_run']}; missed {res['missed']}; "
            f"baseline pass {res['baseline_pass']}", f"anchor problems: {problems}",
            f"foundry dir diff: {res['foundry_dir_diff']}"]
    out.write(stem + ".txt", "\n".join(txt))
    out.say("\n".join(txt[-4:]))
    if problems:
        raise HarnessError("; ".join(problems))
    return res


# ---------------------------------------------------------------------------------------------------------- part V
def _tool(cmd, log, timeout=6 * 3600, env=None):
    t0 = time.time()
    with open(log, "w", encoding="utf-8") as f:
        p = subprocess.run(cmd, cwd=str(CH), stdout=f, stderr=subprocess.STDOUT, timeout=timeout, env=env)
    return p.returncode, round(time.time() - t0, 1)


def cmd_part(a, out_unused=None):
    try:
        import harness_v8_common as H
    except ImportError:
        if not os.environ.get("P4_BLIND"):
            raise HarnessError("harness_v8_common.py missing: the registered part needs it")
        import harness_v7_common as H          # blinded smoke only (outputs outside runs/), before v8 common exists
    smoke = bool(os.environ.get("P4_SMOKE"))
    blind = H.BLIND
    rows = H.Rows()
    t0, h0 = time.time(), H.host_info()
    vd = (Path(os.environ["P4_BLIND"]) / "verif") if blind else OUT_DEFAULT
    vd.mkdir(parents=True, exist_ok=True)
    py = sys.executable
    seed = DEV_FOUNDRY_SEED if smoke else REG_FOUNDRY_SEED
    dseeds = DEV_DIFF_SEEDS if smoke else REG_DIFF_SEEDS
    runs, depth = ("4", "16") if smoke else ("1000", "256")
    nruns, ndepth = ("4", "16") if smoke else ("64", "128")
    common = ["--outdir", str(vd), "--work", a.work, "--forge", a.forge] + (["--force"] if smoke else [])

    def inv():
        rc, secs = _tool([py, "-I", "verif_v8.py", "invariants", "--suite", "v8", "--seed", seed, "--runs", runs,
                          "--depth", depth, *common], vd / "V8_invariants.log")
        js = sorted(vd.glob(f"invariants_v8suite_seed{hex(int(seed, 0))}_{runs}x{depth}.json"))
        d = json.loads(js[-1].read_text()) if js else {}
        inv_ = d.get("invariants") or {}
        rows.add("V8_invariants_v8_suite_frozen_contract", "all_pass" if d.get("whole_file_pass") else "some_fail",
                 value=sum(1 for v in inv_.values() if v.get("status") == "PASS"), seed=seed, rc=rc, seconds=secs,
                 n_selectors=d.get("n_selectors"), fixed_behaviour=d.get("fixed_behaviour_tests"),
                 contract_is_frozen=d.get("contract_is_frozen"),
                 adversarial_non_reverting=d.get("adversarial_non_reverting_calls"),
                 version_selector=(d.get("selectors") or {}).get("aVersionNotIncreasing"))

    def neg_v8():
        extra = ["--only", "C13"] if smoke else []
        rc, secs = _tool([py, "-I", "verif_v8.py", "negctl", "--suite", "v8", "--seed", seed, "--runs", nruns,
                          "--depth", ndepth, *extra, *common], vd / "V8_negctl_v8suite.log")
        js = sorted(vd.glob(f"negctl_v8suite_seed{hex(int(seed, 0))}_{nruns}x{ndepth}*.json"))
        d = json.loads(js[-1].read_text()) if js else {}
        rws = {r["id"]: r for r in d.get("rows", [])}
        c13 = rws.get("C13") or {}
        rows.add("V8_C13_version_not_increasing_removed_v8_suite",
                 "detected" if c13.get("detected") else ("missed" if c13.get("status") == "ok" else "error"),
                 broken=c13.get("broken_invariants"), fixed_tests_failed=c13.get("fixed_tests_failed"))
        det, n = d.get("detected"), d.get("n_run")
        rows.add("V8_negative_controls_v8_suite_13", "all_detected" if (det is not None and det == n == 13 and
                                                                         d.get("baseline_pass")) else
                 f"detected:{det}/{n}", value=det, k_of_n=None, baseline_pass=d.get("baseline_pass"),
                 missed=d.get("missed"), anchor_problems=d.get("anchor_problems"), rc=rc, seconds=secs)

    def neg_v7():
        rc, secs = _tool([py, "-I", "verif_v8.py", "negctl", "--suite", "v7", "--seed", seed, "--runs", nruns,
                          "--depth", ndepth, "--only", "C13", *common], vd / "V8_negctl_v7suite_C13.log")
        js = sorted(vd.glob(f"negctl_v7suite_seed{hex(int(seed, 0))}_{nruns}x{ndepth}_onlyC13.json"))
        d = json.loads(js[-1].read_text()) if js else {}
        c13 = next((r for r in d.get("rows", []) if r["id"] == "C13"), {})
        rows.add("V8_C13_contrast_v7_suite", "detected" if c13.get("detected") else
                 ("missed" if c13.get("status") == "ok" else "error"), broken=c13.get("broken_invariants"),
                 baseline_pass=d.get("baseline_pass"), rc=rc, seconds=secs)

    def diff():
        res = []
        for sd in dseeds:
            o = vd / f"diffverify_v8_seed{sd}.json"
            env = dict(os.environ)
            env.setdefault("ANVIL", str(ANVIL_DEFAULT))
            rc, secs = _tool([py, "diff_verify_v8.py", "--seed", str(sd), "--out", str(o),
                              "--reader", "v8"] +
                             (["--steps", "4", "--manifests", "4"] if smoke else []),
                             vd / f"V8_diff_seed{sd}.log", env=env)
            d = json.loads(o.read_text()) if o.exists() else {}
            res.append(d)
            rows.rep("V8_diff_verify", sd, "ok" if d.get("status") == "ok" else "error", reader=d.get("reader"),
                     value=None if not d else d["totals"]["mismatch"], totals=d.get("totals"), rc=rc, seconds=secs)
        ok = [d for d in res if d.get("status") == "ok"]
        for mode in ("own", "group"):
            mm = [d["by_mode"][mode]["mismatch"] for d in ok]
            cmp_ = [d["by_mode"][mode]["compared"] for d in ok]
            rows.add(f"V8_diff_honest_{mode}_mode_no_mismatch",
                     "none" if len(ok) == len(dseeds) and all(x == 0 for x in mm) else f"some:{mm}",
                     value=sum(mm), k_of_n=[sum(1 for x in mm if x == 0), len(dseeds)], compared=cmp_,
                     refusals_honest=[d["by_mode"][mode]["reader_refused"] for d in ok])
        mm = [d["mutated"]["accepted_different"] for d in ok]
        rows.add("V8_diff_mutated_reader_never_accepts_a_different_answer",
                 "none" if len(ok) == len(dseeds) and all(x == 0 for x in mm) else f"some:{mm}", value=sum(mm),
                 k_of_n=[sum(1 for x in mm if x == 0), len(dseeds)],
                 refused=[d["mutated"]["reader_refused"] for d in ok], same=[d["mutated"]["same"] for d in ok])

    for name, fn in (("V8_invariants", inv), ("V8_negctl_v8", neg_v8), ("V8_negctl_v7", neg_v7), ("V8_diff", diff)):
        H.cell(rows, name, fn)
    H.write("harness_v8_V", rows, {"part": "V", "foundry_seed": seed, "diff_seeds": dseeds}, t0, h0)


# ---------------------------------------------------------------------------------------------------------- main
def main():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--blind", metavar="DIR")
    common.add_argument("--outdir", metavar="DIR")
    common.add_argument("--work", default=str(WORK_DEFAULT))
    common.add_argument("--forge", default=str(FORGE_DEFAULT))
    common.add_argument("--timeout", type=int, default=6 * 3600)
    common.add_argument("--force", action="store_true")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("invariants", parents=[common])
    s.add_argument("--suite", choices=["v8", "v7"], default="v8")
    s.add_argument("--seed", required=True)
    s.add_argument("--runs", type=int, default=1000)
    s.add_argument("--depth", type=int, default=256)
    s = sp.add_parser("negctl", parents=[common])
    s.add_argument("--suite", choices=["v8", "v7"], default="v8")
    s.add_argument("--seed", required=True)
    s.add_argument("--runs", type=int, default=64)
    s.add_argument("--depth", type=int, default=128)
    s.add_argument("--only")
    sp.add_parser("part", parents=[common])
    a = ap.parse_args()
    try:
        if not Path(a.forge).exists():
            raise HarnessError(f"forge not found: {a.forge}")
        if a.cmd == "part":
            cmd_part(a)
            return 0
        out = Out(a.blind, a.force, a.outdir)
        {"invariants": cmd_invariants, "negctl": cmd_negctl}[a.cmd](a, out)
    except HarnessError as e:
        print(f"harness error: {e}")
        return 2
    except Exception:  # noqa: BLE001
        print("harness error: " + traceback.format_exc())
        return 2
    if getattr(a, "blind", None):
        print("ran ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
