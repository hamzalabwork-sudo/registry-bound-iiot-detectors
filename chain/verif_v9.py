"""v9 part V (desktop, local anvil only): the round-8 R2 M2 / M3 differential (diff_verify_v9.py) over the registered
seeds, scored through harness_v9_common (runs/v9/harness_v9_V.json; cells in expected_v9_V.py).

  python -I verif_v9.py part            registered run (needs runs/v9/EXPECTED_V9.json; registered seeds 9101-9105)
  P4_BLIND=<dir> P4_SMOKE=1 python -I verif_v9.py part
                                        blinded smoke before the freeze: development seed 9001, tiny settings,
                                        outputs under <dir>, outcomes hidden (only errors are printed)
  python -I verif_v9.py dev --seeds 9001,9002 [--reader v9|v8] [--outdir DIR]
                                        development runs (outcomes known; never registered seeds)
Run from chain/ (the scratchpad root holds a stray inspect.py that shadows the stdlib).
"""
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

CH = Path(__file__).resolve().parent
sys.path.insert(0, str(CH))
RUNS = CH / "runs" / "v9"
OUT_DEFAULT = RUNS / "verif"
SCRATCH = Path(r"C:\Users\HAMZAI~1\AppData\Local\Temp\claude\db7d25908f3262ea\f1015581-02c2-4c0d-8140-ef6f5e168e2b\scratchpad")
ANVIL_DEFAULT = SCRATCH / "foundry" / "anvil.exe"

# registered settings (pre-registered in expected_v9_V.py). NEW seeds: never run in development.
REG_SEEDS = [9101, 9102, 9103, 9104, 9105]
REG_ARGS = ["--steps", "24", "--manifests", "20", "--mutations", "30"]
DEV_SEEDS = [9001, 9002, 9003]                 # development (outcomes known); v8 used 8001-8003 / 8101-8105
SMOKE_SEEDS = [9001]
SMOKE_ARGS = ["--steps", "6", "--manifests", "6", "--mutations", "15"]
MUT_SEED_ARGS = ["--steps", "10", "--manifests", "10", "--mutations", "15"]   # negative controls (reader mutants)
COMPOUND = ("unrevoke_reactivate", "rollback_superseded", "forge_full", "forge_replay", "assign_rollback",
            "trackof_assign")


def run_seed(sd, vd, reader, extra, py=sys.executable, timeout=3 * 3600):
    o = vd / f"diffverify_v9_{reader}_seed{sd}.json"
    env = dict(os.environ)
    env.setdefault("ANVIL", str(ANVIL_DEFAULT))
    t0 = time.time()
    with open(vd / f"V9_diff_{reader}_seed{sd}.log", "w", encoding="utf-8") as f:
        p = subprocess.run([py, "diff_verify_v9.py", "--seed", str(sd), "--out", str(o), "--reader", reader, *extra],
                           cwd=str(CH), stdout=f, stderr=subprocess.STDOUT, timeout=timeout, env=env)
    d = json.loads(o.read_text()) if o.exists() else {}
    return d, p.returncode, round(time.time() - t0, 1)


def _sum(ds, f):
    return sum(f(d) for d in ds)


def cmd_part(a):
    import harness_v9_common as H
    smoke = bool(os.environ.get("P4_SMOKE"))
    if not H.BLIND and smoke:
        raise SystemExit("P4_SMOKE without P4_BLIND: a smoke must be blinded")
    if not H.BLIND and not H.EXP_PATH.exists():
        raise SystemExit("runs/v9/EXPECTED_V9.json missing: the registered part needs the frozen expectations")
    rows = H.Rows()
    t0, h0 = time.time(), H.host_info()
    vd = (Path(os.environ["P4_BLIND"]) / "verif") if H.BLIND else OUT_DEFAULT
    vd.mkdir(parents=True, exist_ok=True)
    seeds = SMOKE_SEEDS if smoke else REG_SEEDS
    extra = SMOKE_ARGS if smoke else REG_ARGS
    res = []

    def runs():
        for sd in seeds:
            d, rc, secs = run_seed(sd, vd, "v9", extra)
            res.append(d)
            hsum, msum = d.get("honest_summary") or {}, d.get("mutated_summary") or {}
            rows.rep("V9_diff_seed", sd, "ok" if d.get("status") == "ok" else "error", reader=d.get("reader"),
                     rc=rc, seconds=secs, honest=hsum, mutated=msum, error=d.get("error"))

    H.cell(rows, "V9_diff_runs", runs)
    ok = [d for d in res if d.get("status") == "ok"]
    alln = len(ok) == len(seeds)
    n = len(seeds)

    def honest_cells():
        for mode in ("own", "group"):
            mm = [d["honest"]["by_mode"][mode]["mismatch"] for d in ok]
            rows.add(f"V9_diff_honest_{mode}_mode_no_mismatch",
                     "none" if alln and all(x == 0 for x in mm) else f"some:{mm}", value=sum(mm),
                     k_of_n=[sum(1 for x in mm if x == 0), n],
                     compared=[d["honest"]["by_mode"][mode]["compared"] for d in ok],
                     refusals=[d["honest"]["by_mode"][mode]["reader_refused"] for d in ok])
        codes = [{str(k): v for k, v in d["honest"]["codes"].items()} for d in ok]
        oks = [c.get("0", 0) for c in codes]
        exps = [c.get("3", 0) for c in codes]
        tot = [d["honest"]["totals"]["compared"] for d in ok]
        rows.add("V9_diff_honest_ok_comparisons_min_per_seed", "ok" if alln else "error",
                 value=min(oks) if alln and oks else None, per_seed=oks, compared=tot, codes_per_seed=codes,
                 codes_by_kind=[d["honest"]["codes_by_kind"] for d in ok])
        rows.add("V9_diff_honest_expired_comparisons_min_per_seed", "ok" if alln else "error",
                 value=min(exps) if alln and exps else None, per_seed=exps)
        bh = []
        for d in ok:
            h = d["honest"]["delta_hist"]["fresh"]
            bh.append({"+1_ok": h.get("1", 0), "0_expired": h.get("0", 0), "-1_expired": h.get("-1", 0)})
        both = alln and all(x["+1_ok"] >= 1 and x["0_expired"] >= 1 for x in bh)
        rows.add("V9_diff_honest_expiry_boundary_both_sides_fresh",
                 "both_sides_every_seed" if both else "missing_side", value=sum(x["+1_ok"] + x["0_expired"]
                                                                           for x in bh),
                 k_of_n=[sum(1 for x in bh if x["+1_ok"] >= 1 and x["0_expired"] >= 1), n], per_seed=bh,
                 follower_delta_hist=[d["honest"]["delta_hist"]["follower"] for d in ok],
                 boundary_hits=[d["honest"]["boundary_hits"] for d in ok])

    def mutated_cells():
        ms = [d["mutated"] for d in ok]
        for kind in ("fresh", "follower"):
            v = [sum((m["violations"].get(kind) or {}).values()) for m in ms]
            rows.add(f"V9_diff_mutated_{kind}_no_reference_model_violation",
                     "none" if alln and all(x == 0 for x in v) else f"some:{v}", value=sum(v),
                     k_of_n=[sum(1 for x in v if x == 0), n], violations=[m["violations"].get(kind) for m in ms],
                     categories=[m["categories"].get(kind) for m in ms],
                     visible_by_class=[d["mutated_summary"]["visible_by_class"][kind] for d in ok],
                     examples=[e for m in ms for e in m["violation_examples"] if e["kind"] == kind][:20])
        fs = [m["forged_serve"]["follower"] for m in ms]
        nfs = [sum(x.values()) for x in fs]
        rows.add("V9_diff_mutated_follower_forged_serve", "none" if alln and all(x == 0 for x in nfs) else
                 f"some:{nfs}", value=sum(nfs), k_of_n=[sum(1 for x in nfs if x == 0), n], per_seed=fs)
        fr = [m["forged_serve"]["fresh"] for m in ms]
        nfr = [sum(v for k, v in x.items() if k.startswith("L_FRESH_ROLLBACK")) for x in fr]
        bad = [sum(v for k, v in x.items() if not k.startswith("L_FRESH_ROLLBACK")) for x in fr]
        rows.add("V9_diff_mutated_fresh_forged_serve_only_rollback_limit",
                 ("only_limit_observed_every_seed" if all(x >= 1 for x in nfr) else "only_limit_not_every_seed")
                 if alln and all(x == 0 for x in bad) else f"outside_limit:{bad}", value=sum(nfr),
                 k_of_n=[sum(1 for x in nfr if x >= 1), n], per_seed=fr)
        fu = [m["follower_unrevoke"] for m in ms]
        good = alln and all(x["other"] == 0 for x in fu)
        rows.add("V9_diff_mutated_follower_unrevoke_answered_revoked",
                 ("all_revoked_or_refused" if all(x["visible"] >= 1 for x in fu) else "vacuous_in_some_seed")
                 if good else "accepted_unrevoked", value=sum(x["answered_revoked"] for x in fu),
                 k_of_n=[sum(1 for x in fu if x["visible"] >= 1 and x["other"] == 0), n], per_seed=fu)
        m5 = [m["minor5_trackof_nonok"] for m in ms]
        m5n = [x["fresh"] + x["follower"] for x in m5]
        rows.add("V9_diff_mutated_R2minor5_trackof_nonok_accepted", "ok" if alln else "error",
                 value=min(m5n) if alln and m5n else None, per_seed=m5, total=sum(m5n))
        vis = [m["visible"] for m in ms]
        rows.add("V9_diff_mutated_visible_queries_min_per_seed", "ok" if alln else "error",
                 value=min(vis) if alln and vis else None, per_seed=vis, queries=[m["queries"] for m in ms],
                 invisible=[m["invisible"] for m in ms], by=[m["by"] for m in ms])
        app = [m["applied"] for m in ms]
        allc = alln and all(all(x.get(c, 0) >= 1 for c in COMPOUND) for x in app)
        rows.add("V9_diff_mutated_compound_types_applied", "all_applied_every_seed" if allc else "some_not_applied",
                 k_of_n=[sum(1 for x in app if all(x.get(c, 0) >= 1 for c in COMPOUND)), n], per_seed=app,
                 skipped=[m["skipped"] for m in ms])

    def negative_controls():
        sd = seeds[0]
        got = {}
        for mut in ("mut_nosig", "mut_nomono"):
            d, rc, secs = run_seed(sd, vd, mut, SMOKE_ARGS if smoke else MUT_SEED_ARGS)
            v = ((d.get("mutated") or {}).get("violations")) or {}
            kinds = sorted({k for x in v.values() for k in x})
            got[mut] = {"status": d.get("status"), "violations": v, "kinds": kinds, "rc": rc, "seconds": secs,
                        "honest_mismatch": ((d.get("honest") or {}).get("totals") or {}).get("mismatch"),
                        "error": d.get("error")}
        ok_ = (got["mut_nosig"]["status"] == "ok" and "V_NONGENUINE_VERIFIED" in got["mut_nosig"]["kinds"] and
               got["mut_nomono"]["status"] == "ok" and "V_FOLLOWER_UNREVOKE" in got["mut_nomono"]["kinds"])
        rows.add("V9_diff_negative_control_reader_mutants_detected", "both_detected" if ok_ else "not_detected",
                 seed=sd, mutants=got)

    H.cell(rows, "V9_diff_honest", honest_cells)
    H.cell(rows, "V9_diff_mutated", mutated_cells)
    H.cell(rows, "V9_diff_negative_controls", negative_controls)
    H.write("harness_v9_V", rows, {"part": "V", "seeds": seeds, "settings": extra, "reader": "v9"}, t0, h0)


def cmd_dev(a):
    vd = Path(a.outdir)
    vd.mkdir(parents=True, exist_ok=True)
    seeds = [int(x) for x in a.seeds.split(",")]
    bad = set(seeds) & set(REG_SEEDS)
    if bad:
        raise SystemExit(f"registered seeds {sorted(bad)} must not be run in development")
    for sd in seeds:
        d, rc, secs = run_seed(sd, vd, a.reader, a.extra.split() if a.extra else [])
        print(json.dumps({"seed": sd, "reader": d.get("reader"), "status": d.get("status"), "rc": rc,
                          "seconds": secs, "honest": d.get("honest_summary"), "mutated": d.get("mutated_summary"),
                          "error": d.get("error")}, default=str), flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("part")
    s = sp.add_parser("dev")
    s.add_argument("--seeds", default=",".join(map(str, DEV_SEEDS)))
    s.add_argument("--reader", default="v9", choices=["v9", "v8", "mut_nosig", "mut_nomono"])
    s.add_argument("--outdir", default=str(SCRATCH / "v9verif" / "dev"))
    s.add_argument("--extra", default="")
    a = ap.parse_args()
    if a.cmd == "part":
        cmd_part(a)
    else:
        cmd_dev(a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
