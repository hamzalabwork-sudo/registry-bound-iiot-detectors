"""v7 contract-side verification driver (round-6 R2 M6 (d)-(f); targeted fix A11).

All runs are on the FROZEN ModelRegistryV6.sol (sha256 fda0aad9...), copied byte-for-byte into a fresh Foundry project
under the work directory (scratchpad), together with foundry/test/InvariantV7.t.sol. Nothing is built, cached or
persisted under chain/foundry (the driver checks the tree before and after each run and records the result).

Sub-commands (outputs under runs/v7/verif/, or --outdir DIR, unless --blind DIR is given; then they go to DIR and the driver prints only
"ran ok" or "harness error: <text>", never results):
  invariants --seed S [--runs 1000] [--depth 256]
      forge test --match-contract ^InvariantV7$ (invariants I1-I8, 19 handler selectors, test_setup_sanity) with the
      given seed, then the deterministic fixed-behaviour suite ^FixedV7OwnTrackRejected$.
  negctl --seed S [--runs 64] [--depth 128] [--only C01,C02]
      the 12 hand-mutated copies of the frozen contract (+ an unmutated baseline C00), each against ^InvariantV7$.
      Every anchor must occur exactly once in the frozen source; a mutant whose anchor does not is reported as
      "anchor_not_applied" (harness error), never guessed.
  slither
      Slither on a work-dir copy of the frozen contract (full text + JSON + counts by impact).
  coverage --seed S [--runs 256] [--depth 64]
      forge coverage of the contract by ^InvariantV7$ (summary + lcov; optimizer off, as forge coverage does).

Usage (from chain/):  python -I verif_v7.py invariants --seed 0x... --runs 1000 --depth 256
Existing output files are never overwritten unless --force is given.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import traceback
from pathlib import Path

CH = Path(__file__).resolve().parent
CONTRACT = CH / "ModelRegistryV6.sol"
TEST = CH / "foundry" / "test" / "InvariantV7.t.sol"
FOUNDRY_DIR = CH / "foundry"
OUT_DEFAULT = CH / "runs" / "v7" / "verif"
FROZEN_SHA = "fda0aad9dcdfceccc5d69c79a4976f7ca48d6853b789b780355b71a34f9b0e43"
SCRATCH = Path(r"C:\Users\HAMZAI~1\AppData\Local\Temp\claude\db7d25908f3262ea\f1015581-02c2-4c0d-8140-ef6f5e168e2b\scratchpad")
WORK_DEFAULT = SCRATCH / "v7verif" / "work"
FORGE_DEFAULT = SCRATCH / "foundry" / "forge.exe"
SOLC = "C:/Users/Hamza Ibrahim/.solcx/solc-v0.8.24/solc.exe"
INVARIANTS = ["invariant_I1_ghost_accounting", "invariant_I2_digest_chains", "invariant_I3_version_floor_monotone",
              "invariant_I4_revocation_terminal", "invariant_I5_set_records", "invariant_I6_installed_set_is_recorded",
              "invariant_I7_assigned_no_own_release", "invariant_I8_quorum_config"]
FIXED_TESTS = ["test_FIXED_ownTrack_release_of_assigned_gateway_rejected", "test_FIXED_handler_sequence_rejected"]

# Mutants: the v6 non-vacuity set (runs/v6/verif/negctl_invariant_v6.py.txt), anchored on the FROZEN source text.
# (id, what, anchor in the frozen source, replacement, note). Anchors use "\n"; converted to the file's line ending.
MUTANTS = [
    ("C01", "k-1 signatures suffice", "if (sigs.length < k || sigs.length > n)",
     "if (sigs.length + 1 < k || sigs.length > n)", ""),
    ("C02", "withdrawn signatures not checked", "if (withdrawn[s][digest]) revert SignatureWithdrawnErr(s);", "", ""),
    ("C03", "stale rotation counters accepted",
     "if (q.hwA != actionSeq || q.hwR != revSeq || q.chainA != chainA || q.chainR != chainR) revert BadHighWater();",
     "", ""),
    ("C04", "rotated-out keys stay approvers", "        _uninstall();\n        _install(q.approvers, q.k);",
     "        _install(q.approvers, q.k);", ""),
    ("C05", "re-release of a revoked manifest clears the revocation",
     "if (revokedManifest[q.manifestHash]) revert ManifestIsRevoked();", "revokedManifest[q.manifestHash] = false;", ""),
    ("C06", "revocation counter unchecked", "if (nonce != uint256(revSeq) + 1) revert BadSequence(nonce, revSeq + 1);",
     "", ""),
    ("C07", "deadline unchecked", "if (block.timestamp > deadline) revert SignatureExpired(deadline);", "", ""),
    ("C08", "digest stored at the wrong counter", "digestAt[epoch][0][nonce] = digest;",
     "digestAt[epoch][0][nonce + 1] = digest;", ""),
    ("C09", "rotation to n = k allowed", "uint256(k_) + 1 > a.length", "uint256(k_) > a.length", ""),
    ("C10", "set record stores post-rotation counter",
     "(s.hwAction, s.hwRev, s.chainA, s.chainR) = (q.hwA, q.hwR, q.chainA, q.chainR);",
     "(s.hwAction, s.hwRev, s.chainA, s.chainR) = (actionSeq, q.hwR, q.chainA, q.chainR);", ""),
    ("C11", "own-track guard removed",
     "if (own && trackOf[q.subject] != bytes32(0)) revert OwnTrackOfAssignedGateway(q.subject);", "",
     "ADAPTED: the v6 anchor 'if (trackOf[ownOf] != bytes32(0)) revert OwnTrackOfAssignedGateway(ownOf);' (pre-fix "
     "contract) occurs 0 times in the frozen source; the frozen source's only OwnTrackOfAssignedGateway guard is used"),
    ("C12", "signer order unchecked (duplicates)", "if (s <= last) revert BadSignatureOrder();", "", ""),
]


class HarnessError(Exception):
    pass


# ---------------------------------------------------------------------------------------------------------- helpers
def utc():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def seed_parse(s):
    try:
        v = int(s, 0)
    except ValueError:
        raise HarnessError(f"bad seed {s!r} (decimal or 0x-hex)")
    if v < 0 or v >= 1 << 256:
        raise HarnessError("seed out of range")
    return v


def tree_snapshot(root):
    snap = {}
    for dp, dn, fn in os.walk(root):
        for name in dn + fn:
            p = Path(dp) / name
            try:
                st = p.stat()
            except OSError:
                continue
            snap[str(p.relative_to(root))] = (st.st_size, st.st_mtime_ns, p.is_dir())
    return snap


def tree_diff(a, b):
    added = sorted(set(b) - set(a))
    removed = sorted(set(a) - set(b))
    changed = sorted(k for k in set(a) & set(b) if a[k] != b[k] and not a[k][2])
    return {"added": added, "removed": removed, "changed": changed}


def clean_env(extra):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("FOUNDRY_")}
    env.update({k: str(v) for k, v in extra.items()})
    return env


def forge_version(forge):
    p = subprocess.run([str(forge), "--version"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return " | ".join(l.strip() for l in p.stdout.splitlines() if l.strip())


def check_inputs():
    if not CONTRACT.exists() or not TEST.exists():
        raise HarnessError("contract or InvariantV7.t.sol missing")
    c = sha256(CONTRACT)
    if c != FROZEN_SHA:
        raise HarnessError(f"ModelRegistryV6.sol sha256 {c} != frozen {FROZEN_SHA}")
    return c, sha256(TEST)


RUN_TAG = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + f"_{os.getpid()}"


def fresh(d):
    """a new, empty directory (never reuses or deletes an earlier run's project)"""
    d = Path(str(d) + "_" + RUN_TAG)
    d.mkdir(parents=True, exist_ok=False)
    return d


def make_project(d, contract_bytes, optimizer=True):
    d = fresh(d)
    (d / "reg").mkdir()
    (d / "test").mkdir()
    (d / "src").mkdir()
    (d / "reg" / "ModelRegistryV6.sol").write_bytes(contract_bytes)
    (d / "test" / "InvariantV7.t.sol").write_bytes(TEST.read_bytes())
    (d / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nout = "out"\ncache_path = "cache"\nlibs = []\n'
        f'solc = "{SOLC}"\nevm_version = "paris"\noptimizer = {"true" if optimizer else "false"}\n'
        'optimizer_runs = 200\noffline = true\nremappings = ["registry/=reg/"]\n[invariant]\nfail_on_revert = false\n',
        encoding="utf-8", newline="\n")
    return d


def run_forge(forge, proj, args, runs, depth, timeout, json_out=True):
    env = clean_env({"FOUNDRY_INVARIANT_RUNS": runs, "FOUNDRY_INVARIANT_DEPTH": depth,
                     "FOUNDRY_INVARIANT_FAIL_ON_REVERT": "false",
                     "FOUNDRY_INVARIANT_FAILURE_PERSIST_DIR": proj / "failures",
                     "FOUNDRY_TEST_FAILURES_FILE": proj / "cache" / "test-failures",
                     "NO_COLOR": "1"})
    cmd = [str(forge)] + args + (["--json"] if json_out else [])
    t0 = time.time()
    try:
        p = subprocess.run(cmd, cwd=proj, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise HarnessError(f"forge timed out after {timeout} s: {' '.join(args)}")
    return p, round(time.time() - t0, 1), cmd


def parse_json(stdout):
    s = stdout.strip()
    i = s.find("{")
    if i < 0:
        return None
    try:
        return json.loads(s[i:])
    except json.JSONDecodeError:
        return None


def suite_of(d, name):
    for k, v in (d or {}).items():
        if k.endswith(":" + name):
            return v
    return None


def summarise_invariant_suite(suite):
    """-> dict with invariant verdicts, unit verdicts, per-selector metrics, totals, counterexamples."""
    inv, unit, metrics, cex = {}, {}, {}, []
    totals = {"runs": None, "calls": None, "reverts": None, "workers": None}
    for tname, tr in suite.get("test_results", {}).items():
        base = tname.split("(")[0]
        kind = tr.get("kind") or {}
        if "Invariant" in kind:
            ki = kind["Invariant"]
            for k in totals:
                if ki.get(k) is not None:
                    totals[k] = ki.get(k)
            for sel, m in (ki.get("metrics") or {}).items():
                metrics[sel.split(".")[-1]] = {"calls": m.get("calls"), "reverts": m.get("reverts"),
                                               "discards": m.get("discards")}
            preds = tr.get("invariant_predicate_results")
            if preds:
                for pr in preds:
                    inv[pr["name"]] = {"status": "PASS" if pr.get("status") == "Success" else "FAIL",
                                       **({"reason": pr.get("reason")} if pr.get("reason") else {})}
            else:
                inv[base] = {"status": "PASS" if tr.get("status") == "Success" else "FAIL",
                             **({"reason": tr.get("reason")} if tr.get("reason") else {})}
            if tr.get("status") != "Success":
                cex.append({"test": base, "reason": tr.get("reason"), "counterexample": tr.get("counterexample")})
        else:
            unit[base] = {"status": "PASS" if tr.get("status") == "Success" else "FAIL",
                          **({"reason": tr.get("reason")} if tr.get("reason") else {})}
    return {"invariants": inv, "unit_tests": unit, "selectors": dict(sorted(metrics.items())), "totals": totals,
            "failures": cex}


def render_metrics(sel):
    lines = [f"{'selector':<22}{'calls':>9}{'reverts':>9}{'discards':>9}"]
    for k, m in sel.items():
        lines.append(f"{k:<22}{m['calls']:>9}{m['reverts']:>9}{m['discards']:>9}")
    return "\n".join(lines)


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


# ---------------------------------------------------------------------------------------------------------- invariants
def cmd_invariants(a, out):
    seed = seed_parse(a.seed)
    shex = hex(seed)
    c_sha, t_sha = check_inputs()
    fv = forge_version(a.forge)
    before = tree_snapshot(FOUNDRY_DIR)
    proj = make_project(Path(a.work) / f"inv_{shex}_{a.runs}x{a.depth}", CONTRACT.read_bytes())
    if sha256(proj / "reg" / "ModelRegistryV6.sol") != FROZEN_SHA:
        raise HarnessError("project copy of the contract differs from the frozen contract")
    t_start = utc()
    b, _, _ = run_forge(a.forge, proj, ["build"], a.runs, a.depth, 900, json_out=False)
    if b.returncode != 0:
        raise HarnessError("compile failed:\n" + (b.stdout + b.stderr)[-3000:])
    p, secs, cmd = run_forge(a.forge, proj, ["test", "--match-contract", "^InvariantV7$", "--fuzz-seed", shex],
                             a.runs, a.depth, a.timeout)
    d = parse_json(p.stdout)
    suite = suite_of(d, "InvariantV7")
    if suite is None:
        raise HarnessError("no InvariantV7 results in forge output:\n" + (p.stdout + p.stderr)[-3000:])
    s = summarise_invariant_suite(suite)
    missing = [i for i in INVARIANTS if i not in s["invariants"]]
    if missing:
        raise HarnessError(f"invariants missing from forge output: {missing}")
    q, qsecs, qcmd = run_forge(a.forge, proj, ["test", "--match-contract", "^FixedV7OwnTrackRejected$"],
                               a.runs, a.depth, 900)
    fs = suite_of(parse_json(q.stdout), "FixedV7OwnTrackRejected")
    if fs is None:
        raise HarnessError("no FixedV7OwnTrackRejected results:\n" + (q.stdout + q.stderr)[-3000:])
    fixed = {k.split("(")[0]: {"status": "PASS" if v.get("status") == "Success" else "FAIL",
                               **({"reason": v.get("reason")} if v.get("reason") else {})}
             for k, v in fs.get("test_results", {}).items()}
    if sorted(fixed) != sorted(FIXED_TESTS):
        raise HarnessError(f"unexpected fixed-behaviour test set: {sorted(fixed)}")
    after = tree_snapshot(FOUNDRY_DIR)
    honest = {k: {**m, "revert_rate": round(m["reverts"] / m["calls"], 4) if m["calls"] else None}
              for k, m in s["selectors"].items() if k.startswith("h")}
    adv_nonrev = {k: m["calls"] - m["reverts"] for k, m in s["selectors"].items() if k.startswith("a")}
    res = {
        "what": "InvariantV7 campaign on the frozen ModelRegistryV6.sol + deterministic fixed-behaviour suite",
        "utc_start": t_start, "utc_end": utc(), "seconds_campaign": secs, "seconds_fixed": qsecs,
        "seed_hex": shex, "seed_int": str(seed), "runs": a.runs, "depth": a.depth,
        "forge_version": fv, "forge_command": " ".join(cmd[1:]), "fixed_command": " ".join(qcmd[1:]),
        "forge_exit_code": p.returncode, "fixed_exit_code": q.returncode,
        "contract": "chain/ModelRegistryV6.sol", "contract_sha256": c_sha, "contract_is_frozen": c_sha == FROZEN_SHA,
        "test_file": "chain/foundry/test/InvariantV7.t.sol", "test_sha256": t_sha,
        "invariants": {k: s["invariants"][k] for k in INVARIANTS},
        "all_invariants_pass": all(s["invariants"][k]["status"] == "PASS" for k in INVARIANTS),
        "unit_tests": s["unit_tests"], "totals": s["totals"], "n_selectors": len(s["selectors"]),
        "selectors": s["selectors"], "honest_selectors": honest,
        "adversarial_non_reverting_calls": adv_nonrev,
        "failures": s["failures"],
        "fixed_behaviour_tests": fixed, "fixed_behaviour_pass": all(v["status"] == "PASS" for v in fixed.values()),
        "whole_file_pass": (all(s["invariants"][k]["status"] == "PASS" for k in INVARIANTS)
                            and all(v["status"] == "PASS" for v in s["unit_tests"].values())
                            and all(v["status"] == "PASS" for v in fixed.values())),
        "work_project": str(proj),
        "foundry_dir_diff": tree_diff(before, after),
    }
    stem = f"invariants_v7_seed{shex}_{a.runs}x{a.depth}"
    out.write(stem + ".json", json.dumps(res, indent=1))
    out.write(stem + ".forge.json.txt", p.stdout)
    out.write(stem + ".fixed.forge.json.txt", q.stdout)
    txt = [f"# {res['what']}", f"utc {t_start} .. {res['utc_end']}; campaign {secs} s; fixed suite {qsecs} s",
           f"forge {fv}", f"command: forge {res['forge_command']}  (env FOUNDRY_INVARIANT_RUNS={a.runs}, "
           f"FOUNDRY_INVARIANT_DEPTH={a.depth}, cwd = work-dir project {proj})",
           f"contract sha256 {c_sha} (frozen: {res['contract_is_frozen']}); test sha256 {t_sha}", "",
           *[f"[{s['invariants'][k]['status']}] {k}" + (f"  reason: {s['invariants'][k].get('reason')}"
                                                        if s['invariants'][k].get('reason') else "") for k in INVARIANTS],
           *[f"[{v['status']}] {k} (unit)" for k, v in s["unit_tests"].items()],
           f"totals: {s['totals']}", "", render_metrics(s["selectors"]), "",
           "fixed-behaviour suite (FixedV7OwnTrackRejected):",
           *[f"[{v['status']}] {k}" + (f"  reason: {v.get('reason')}" if v.get("reason") else "")
             for k, v in fixed.items()],
           "", f"foundry dir diff: {res['foundry_dir_diff']}", "", "---- forge stderr (campaign) ----", p.stderr,
           "---- forge stderr (fixed) ----", q.stderr]
    out.write(stem + ".txt", "\n".join(txt))
    out.say("\n".join(txt[:txt.index("---- forge stderr (campaign) ----")]))


# ---------------------------------------------------------------------------------------------------------- negctl
def cmd_negctl(a, out):
    seed = seed_parse(a.seed)
    shex = hex(seed)
    c_sha, t_sha = check_inputs()
    fv = forge_version(a.forge)
    raw = CONTRACT.read_bytes()
    src = raw.decode("utf-8")
    eol = "\r\n" if "\r\n" in src else "\n"
    only = set(a.only.split(",")) if a.only else None
    before = tree_snapshot(FOUNDRY_DIR)
    stem = f"negctl_v7_seed{shex}_{a.runs}x{a.depth}"
    rawdir = out.dir / (stem + "_raw")
    if rawdir.exists() and not out.force:
        raise HarnessError(f"output exists (use --force to overwrite): {rawdir}")
    rawdir.mkdir(parents=True, exist_ok=True)
    rows, problems = [], []
    todo = [("C00", "BASELINE (unmutated frozen contract)", None, None, "")] + MUTANTS
    t_start = utc()
    for mid, what, old, new, note in todo:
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
        proj = make_project(Path(a.work) / "negctl" / f"{shex}_{a.runs}x{a.depth}" / mid, mb)
        p, secs, cmd = run_forge(a.forge, proj, ["test", "--match-contract", "^InvariantV7$", "--fuzz-seed", shex],
                                 a.runs, a.depth, a.timeout)
        (rawdir / f"{mid}.forge.json.txt").write_text(p.stdout + "\n---- stderr ----\n" + p.stderr,
                                                      encoding="utf-8", newline="\n")
        suite = suite_of(parse_json(p.stdout), "InvariantV7")
        if suite is None:
            row["status"] = "harness_error"
            problems.append(f"{mid}: no InvariantV7 results (compile error?): {(p.stderr or p.stdout)[-800:]}")
            rows.append(row)
            continue
        s = summarise_invariant_suite(suite)
        broken = sorted(k for k, v in s["invariants"].items() if v["status"] != "PASS")
        unit_fail = sorted(k for k, v in s["unit_tests"].items() if v["status"] != "PASS")
        q, _, _ = run_forge(a.forge, proj, ["test", "--match-contract", "^FixedV7OwnTrackRejected$"], a.runs, a.depth, 900)
        fs = suite_of(parse_json(q.stdout), "FixedV7OwnTrackRejected")
        fixed_fail = None if fs is None else sorted(k.split("(")[0] for k, v in fs.get("test_results", {}).items()
                                                    if v.get("status") != "Success")
        row.update({"status": "ok", "detected": bool(broken or unit_fail), "broken_invariants": broken,
                    "failed_unit_tests": unit_fail, "fixed_suite_failed_tests": fixed_fail,
                    "failures": [{"test": f["test"], "reason": f["reason"]} for f in s["failures"]],
                    "totals": s["totals"], "seconds": secs})
        rows.append(row)
        out.say(mid, what, "DETECTED" if row["detected"] else "missed", broken + unit_fail, f"{secs}s")
    after = tree_snapshot(FOUNDRY_DIR)
    muts = [r for r in rows if r["id"] != "C00" and r.get("status") == "ok"]
    base = next((r for r in rows if r["id"] == "C00"), None)
    res = {"what": "non-vacuity check of InvariantV7.t.sol: hand-mutated copies of the FROZEN ModelRegistryV6.sol",
           "utc_start": t_start, "utc_end": utc(), "seed_hex": shex, "seed_int": str(seed), "runs": a.runs,
           "depth": a.depth, "forge_version": fv, "contract_sha256": c_sha, "contract_is_frozen": c_sha == FROZEN_SHA,
           "test_sha256": t_sha, "baseline_pass": None if base is None or base.get("status") != "ok" else not base["detected"],
           "detected": sum(r["detected"] for r in muts), "n_run": len(muts),
           "n_defined": len(MUTANTS) if not only else len([m for m in MUTANTS if m[0] in only]),
           "anchor_problems": problems, "rows": rows, "foundry_dir_diff": tree_diff(before, after)}
    out.write(stem + ".json", json.dumps(res, indent=1))
    txt = [f"# {res['what']}", f"seed {shex}, {a.runs} runs x depth {a.depth}; forge {fv}",
           f"contract sha256 {c_sha}; test sha256 {t_sha}", ""]
    for r in rows:
        if r.get("status") != "ok":
            txt.append(f"{r['id']} {r['mutation']}: {r.get('status')}")
        else:
            txt.append(f"{r['id']} {r['mutation']}: {'DETECTED' if r['detected'] else 'missed'} "
                       f"{r['broken_invariants'] + r['failed_unit_tests']} fixed-suite-failed={r['fixed_suite_failed_tests']}"
                       f" ({r['seconds']} s)")
    txt += ["", f"detected {res['detected']}/{res['n_run']}; baseline pass {res['baseline_pass']}",
            f"anchor problems: {problems}", f"foundry dir diff: {res['foundry_dir_diff']}"]
    out.write(stem + ".txt", "\n".join(txt))
    out.say("\n".join(txt[-4:]))
    if problems:
        raise HarnessError("; ".join(problems))


# ---------------------------------------------------------------------------------------------------------- slither
def cmd_slither(a, out):
    c_sha, _ = check_inputs()
    exe = a.slither or shutil.which("slither")
    if not exe:
        raise HarnessError("slither not found on PATH (use --slither)")
    d = fresh(Path(a.work) / "slither")
    shutil.copyfile(CONTRACT, d / "ModelRegistryV6.sol")
    if sha256(d / "ModelRegistryV6.sol") != FROZEN_SHA:
        raise HarnessError("slither copy differs from the frozen contract")
    ver = subprocess.run([exe, "--version"], capture_output=True, text=True).stdout.strip()
    cmd = [exe, "ModelRegistryV6.sol", "--solc", SOLC, "--solc-args",
           "--optimize --optimize-runs 200 --evm-version paris", "--json", "slither.json"]
    t0 = time.time()
    p = subprocess.run(cmd, cwd=d, capture_output=True, text=True, encoding="utf-8", errors="replace",
                       timeout=a.timeout, env={k: v for k, v in os.environ.items() if not k.startswith("PYTHON")})
    jp = d / "slither.json"
    if not jp.exists():
        raise HarnessError("slither wrote no JSON:\n" + (p.stdout + p.stderr)[-3000:])
    j = json.loads(jp.read_text(encoding="utf-8"))
    if not j.get("success"):
        raise HarnessError(f"slither failed: {j.get('error')}")
    dets = (j.get("results") or {}).get("detectors", [])
    by_impact, by_check = {}, {}
    for x in dets:
        by_impact[x.get("impact")] = by_impact.get(x.get("impact"), 0) + 1
        key = f"{x.get('check')} ({x.get('impact')}/{x.get('confidence')})"
        by_check[key] = by_check.get(key, 0) + 1
    res = {"what": "Slither on a work-dir copy of the frozen ModelRegistryV6.sol", "utc": utc(),
           "seconds": round(time.time() - t0, 1), "slither_version": ver,
           "command": " ".join(["slither"] + cmd[1:]), "exit_code": p.returncode,
           "contract_sha256": c_sha, "contract_is_frozen": c_sha == FROZEN_SHA, "n_results": len(dets),
           "by_impact": dict(sorted(by_impact.items())), "by_check": dict(sorted(by_check.items()))}
    out.write("slither_v7.txt", f"# slither {ver}; contract sha256 {c_sha}\n# {res['command']}\n\n" + p.stdout + p.stderr)
    out.path("slither_v7.json").write_bytes(jp.read_bytes())
    out.write("slither_v7_summary.json", json.dumps(res, indent=1))
    out.say(json.dumps({k: res[k] for k in ("n_results", "by_impact", "by_check")}, indent=1))


# ---------------------------------------------------------------------------------------------------------- coverage
def cmd_coverage(a, out):
    seed = seed_parse(a.seed)
    shex = hex(seed)
    c_sha, t_sha = check_inputs()
    fv = forge_version(a.forge)
    before = tree_snapshot(FOUNDRY_DIR)
    proj = make_project(Path(a.work) / f"cov_{shex}_{a.runs}x{a.depth}", CONTRACT.read_bytes())
    p, secs, cmd = run_forge(a.forge, proj, ["coverage", "--match-contract", "^InvariantV7$", "--fuzz-seed", shex,
                                             "--report", "summary", "--report", "lcov"], a.runs, a.depth, a.timeout,
                             json_out=False)
    lcov = proj / "lcov.info"
    if p.returncode != 0 or not lcov.exists():
        raise HarnessError("forge coverage failed:\n" + (p.stdout + p.stderr)[-3000:])
    row = None
    for ln in p.stdout.splitlines():
        if "reg/ModelRegistryV6.sol" in ln:
            row = [c.strip() for c in ln.strip().strip("|").split("|")]
    if row is None:
        raise HarnessError("contract row missing from the coverage summary")
    summ = dict(zip(["file", "lines", "statements", "branches", "functions"], row))
    rec, cur = {}, None
    for ln in lcov.read_text(encoding="utf-8").splitlines():
        if ln.startswith("SF:"):
            cur = ln[3:].replace("\\", "/")
            rec[cur] = {"uncovered_lines": [], "uncovered_functions": [], "branches_zero": 0}
        elif cur and ln.startswith("DA:"):
            n_, h_ = ln[3:].split(",")[:2]
            if int(h_) == 0:
                rec[cur]["uncovered_lines"].append(int(n_))
        elif cur and ln.startswith("FNDA:"):
            h_, name = ln[5:].split(",", 1)
            if int(h_) == 0:
                rec[cur]["uncovered_functions"].append(name)
        elif cur and ln.startswith("BRDA:"):
            if ln.rsplit(",", 1)[-1] in ("0", "-"):
                rec[cur]["branches_zero"] += 1
        elif cur and re.match(r"^(LF|LH|BRF|BRH|FNF|FNH):", ln):
            k_, v_ = ln.split(":")
            rec[cur][k_] = int(v_)
    creg = next((v for k, v in rec.items() if k.endswith("ModelRegistryV6.sol")), None)
    after = tree_snapshot(FOUNDRY_DIR)
    res = {"what": "forge coverage of the frozen ModelRegistryV6.sol by InvariantV7 (optimizer off under coverage)",
           "utc": utc(), "seconds": secs, "seed_hex": shex, "seed_int": str(seed), "runs": a.runs, "depth": a.depth,
           "forge_version": fv, "command": " ".join(cmd[1:]), "contract_sha256": c_sha,
           "contract_is_frozen": c_sha == FROZEN_SHA, "test_sha256": t_sha, "summary_row": summ,
           "lcov_contract": creg, "foundry_dir_diff": tree_diff(before, after)}
    stem = f"coverage_v7_seed{shex}_{a.runs}x{a.depth}"
    out.write(stem + ".json", json.dumps(res, indent=1))
    out.write(stem + ".txt", p.stdout + "\n---- stderr ----\n" + p.stderr)
    out.path(stem + ".lcov.info").write_bytes(lcov.read_bytes())
    out.say(json.dumps(summ, indent=1))


# ---------------------------------------------------------------------------------------------------------- main
def main():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--blind", metavar="DIR", help="write outputs to DIR and print only ran ok / harness error")
    common.add_argument("--outdir", metavar="DIR", help="non-blind output directory (default runs/v7/verif)")
    common.add_argument("--work", default=str(WORK_DEFAULT), help="work directory for the Foundry projects")
    common.add_argument("--forge", default=str(FORGE_DEFAULT))
    common.add_argument("--timeout", type=int, default=6 * 3600, help="per forge/slither call, seconds")
    common.add_argument("--force", action="store_true", help="overwrite existing outputs")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("invariants", parents=[common])
    s.add_argument("--seed", required=True)
    s.add_argument("--runs", type=int, default=1000)
    s.add_argument("--depth", type=int, default=256)
    s = sp.add_parser("negctl", parents=[common])
    s.add_argument("--seed", required=True)
    s.add_argument("--runs", type=int, default=64)
    s.add_argument("--depth", type=int, default=128)
    s.add_argument("--only", help="comma-separated mutant ids (C00 baseline always runs)")
    s = sp.add_parser("slither", parents=[common])
    s.add_argument("--slither", help="path to the slither executable")
    s = sp.add_parser("coverage", parents=[common])
    s.add_argument("--seed", required=True)
    s.add_argument("--runs", type=int, default=256)
    s.add_argument("--depth", type=int, default=64)
    a = ap.parse_args()
    out = None
    try:
        out = Out(a.blind, a.force, a.outdir)
        if not Path(a.forge).exists() and a.cmd != "slither":
            raise HarnessError(f"forge not found: {a.forge}")
        {"invariants": cmd_invariants, "negctl": cmd_negctl, "slither": cmd_slither, "coverage": cmd_coverage}[a.cmd](a, out)
    except HarnessError as e:
        print(f"harness error: {e}")
        return 2
    except Exception:
        print("harness error: " + traceback.format_exc())
        return 2
    if a.blind:
        print("ran ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
