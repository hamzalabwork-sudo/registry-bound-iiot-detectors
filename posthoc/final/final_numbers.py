"""POST HOC computations for the final manuscript (written 2026-12-09, after every result had been seen).

No new experiment, no network, no RPC, nothing under chain/ is written (bytecode writing is disabled before any
chain module is imported). Every number is derived from files that already exist:

  1. evidence status of the v9 campaign: confirmatory cells per part; width of the confirmatory range cells (v9 and,
     for comparison, the v6 definition) - from chain/runs/v9/score_v9.json, EXPECTED_V9.json (+ v6 equivalents);
  2. X-IIoTID served release on ONE unit (split-clean): share and detection of the sub-attacks absent from training,
     fuzzing, unweighted mean detection over the 13 sub-attacks, RDOS share - from
     chain/runs/v8/detector/xiiotid_netonly_v8_subattacks.csv; raw-stream operating point and host-pair spread from
     detector_stream_v8.json; CIC TPR cluster count;
  3. resources already recorded by the v9 cost and fault runs (CPU ms per request, absolute RSS, launch time) -
     harness_v9_C.json, harness_v9_F.json;
  4. approver test: honest false alarms of the rank rule split into fine-tunes and retrains; expected family-wise
     false-alarm level of the rule by design - runs/v6/backdoor_v6_*.json;
  5. v9 ledger reader: headers fetched per read as a function of the gap, obtained by running the FROZEN v9 and v8
     readers (lightclient_v9 / lightclient_v8, imported read-only) against a synthetic clique chain served from
     memory (attacks_v4.clique_chain / FakeRpc, as the registered part K does); an accounting estimate of bytes per
     read = measured v6 bytes + (extra headers) x h, with h = 2,104 B per JSON header fitted in v6
     (runs/v6/bwmodel_v6.json) and the measured PureChain block rate (1,802 blocks in 1,837 s). ESTIMATE, not a
     measurement.

Output: final_numbers.json (+ final_numbers.log) next to this file.
"""
import csv
import glob
import json
import math
import statistics
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
P4 = HERE.parents[1]
CH = P4 / "chain"
V9, V8, V6 = CH / "runs" / "v9", CH / "runs" / "v8", CH / "runs" / "v6"
OUT = {"label": "POST HOC (final manuscript, 2026-12-09); computed from existing result files and the frozen code; no new measurement"}
LOG = []


def jl(p):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def log(s):
    LOG.append(s)
    print(s)


# ---------------------------------------------------------------------------------------- 1. evidence status (v9)
def evidence():
    S = jl(V9 / "score_v9.json")["cells"]
    E = {e["cell"]: e for e in jl(V9 / "EXPECTED_V9.json")["cells"]}
    per, known, cells = {}, {}, {}
    for c in S:
        p = c["part"]
        cells[p] = cells.get(p, 0) + 1
        per[p] = per.get(p, 0) + bool(c["confirmatory"])
        known[p] = known.get(p, 0) + bool(E[c["cell"]]["known_before_freeze"])
    rng = [tuple(E[c["cell"]]["oracle"]["range"]) for c in S if c["confirmatory"] and "range" in E[c["cell"]]["oracle"]]
    point = sum(1 for lo, hi in rng if lo == hi)
    wide_v6def = sum(1 for lo, hi in rng if lo <= 0 or hi / lo >= 10)            # definition used for v6 in the paper
    wide_nonpoint = sum(1 for lo, hi in rng if lo != hi and (lo <= 0 or hi / lo >= 10))
    wide_f = sum(1 for c in S if c["confirmatory"] and c["part"] == "F" and "range" in E[c["cell"]]["oracle"]
                 and (lambda lo, hi: lo != hi and (lo <= 0 or hi / lo >= 10))(*E[c["cell"]]["oracle"]["range"]))
    # v6, same two definitions (strict confirmatory set as in the paper's statistic)
    E6 = jl(V6 / "EXPECTED_V6.json")["cells"]
    E6 = E6 if isinstance(E6, dict) else {e["cell"]: e for e in E6}
    s6 = {c["cell"]: c for c in jl(V6 / "score_v6.json")["cells"]}
    excl = {"ST6_L4_time_floor_writes_per_minute", "T6_ST03_reboot_tskey_old_issued_wall_back_v5_contrast", "D6_03_memory_pressure_cgroup",
            "T6_FT01_cases_total", "T6_FT07_P1_fresh_residual_seeds", "A6_ledger_fail_closed_outage", "A6_ledger_bounded_outage",
            "A6_ledger_bounded_repeated_reboots"}
    conf6 = [k for k, v in s6.items() if v["confirmatory_candidate"] and k not in excl]
    r6 = [({**E6[k], **E6[k].get("oracle", {})})["range"] for k in conf6 if "range" in {**E6[k], **E6[k].get("oracle", {})}]
    OUT["evidence_v9"] = {
        "cells_per_part": cells, "confirmatory_per_part": per, "known_before_freeze_per_part": known,
        "confirmatory_total": sum(per.values()), "confirmatory_outside_F": sum(v for k, v in per.items() if k != "F"),
        "confirmatory_range_cells": len(rng), "point_ranges": point,
        "wide_ranges_v6_definition": wide_v6def, "wide_ranges_nonpoint": wide_nonpoint, "wide_nonpoint_in_F": wide_f,
        "v6_range_cells": len(r6), "v6_wide_v6_definition": sum(1 for lo, hi in r6 if lo <= 0 or hi / lo >= 10),
        "v6_wide_nonpoint": sum(1 for lo, hi in r6 if lo != hi and (lo <= 0 or hi / lo >= 10)),
        "v6_point_ranges": sum(1 for lo, hi in r6 if lo == hi)}
    log(f"[1] confirmatory per part {per}; known per part {known}")
    log(f"[1] v9 confirmatory range cells {len(rng)}: point {point}, wide (v6 definition, incl. point [0,0]) {wide_v6def}, "
        f"wide non-point {wide_nonpoint} (F {wide_f}); v6: {OUT['evidence_v9']['v6_wide_v6_definition']} of {len(r6)} "
        f"(non-point {OUT['evidence_v9']['v6_wide_nonpoint']}, point {OUT['evidence_v9']['v6_point_ranges']})")


# ---------------------------------------------------------------------------------------- 2. detector on one unit
def detector():
    rows = list(csv.DictReader(open(V8 / "detector" / "xiiotid_netonly_v8_subattacks.csv", encoding="utf-8")))
    f = lambda r, k: float(r[k])
    clean = sum(f(r, "clean_rows") for r in rows)
    raw = sum(f(r, "raw_rows") for r in rows)
    unseen = [r for r in rows if r["unseen_in_training_set"] == "True"]
    seen = [r for r in rows if r["unseen_in_training_set"] != "True"]
    wmean = lambda rs, n, d: sum(f(r, n) * f(r, d) for r in rs) / sum(f(r, n) for r in rs)
    fz = [r for r in rows if r["class1"] == "fuzzing"][0]
    rd = [r for r in rows if r["class1"] == "RDOS"][0]
    cr = [r for r in rows if r["class1"] == "crypto-ransomware"][0]
    o = {"n_subattacks": len(rows), "clean_attack_rows": clean, "raw_attack_rows": raw,
         "unseen_names": [r["class1"] for r in unseen],
         "unseen_in_validation": {r["class1"]: r["in_validation_set"] == "True" for r in unseen},
         "unseen_share_clean": sum(f(r, "clean_rows") for r in unseen) / clean,
         "unseen_share_raw": sum(f(r, "raw_rows") for r in unseen) / raw,
         "unseen_detect_clean": wmean(unseen, "clean_rows", "detect_clean"),
         "unseen_detect_raw": wmean(unseen, "raw_rows", "detect_raw"),
         "seen_detect_clean": wmean(seen, "clean_rows", "detect_clean"),
         "seen_detect_raw": wmean(seen, "raw_rows", "detect_raw"),
         "fuzzing_detect_clean": f(fz, "detect_clean"), "fuzzing_detect_raw": f(fz, "detect_raw"),
         "unweighted_mean_detect_clean": statistics.mean(f(r, "detect_clean") for r in rows),
         "unweighted_mean_detect_raw": statistics.mean(f(r, "detect_raw") for r in rows),
         "rdos_share_clean": f(rd, "clean_rows") / clean, "rdos_clusters": int(rd["clusters"]),
         "crypto_detect_clean": f(cr, "detect_clean"), "crypto_detect_raw": f(cr, "detect_raw")}
    D = jl(V8 / "detector" / "detector_stream_v8.json")
    X = D["xiiotid_netonly_v8"]
    for s in ("raw_test_stream", "clean_test_stream"):
        o[s] = X["test"][s]["stream_tau"]["clusters_hostpair_only"]
    o["per_host_pair"] = X["per_host_pair"]
    C = D["cic2025"]["test_stream"]["nonempty_val_tau_v8"]["non_empty"]
    o["cic_nonempty"] = {k: C[k] for k in C if not isinstance(C[k], (list, dict))}
    OUT["detector"] = o
    log(f"[2] split-clean: unseen share {o['unseen_share_clean']:.4f} detect {o['unseen_detect_clean']:.4f}; seen {o['seen_detect_clean']:.4f}; "
        f"fuzzing {o['fuzzing_detect_clean']:.4f}; unweighted mean over {len(rows)} {o['unweighted_mean_detect_clean']:.4f}; "
        f"RDOS share {o['rdos_share_clean']:.4f} ({o['rdos_clusters']} clusters)")
    log(f"[2] raw: unseen share {o['unseen_share_raw']:.4f} detect {o['unseen_detect_raw']:.4f}; seen {o['seen_detect_raw']:.4f}; "
        f"fuzzing {o['fuzzing_detect_raw']:.4f}; unweighted {o['unweighted_mean_detect_raw']:.4f}")
    r = o["raw_test_stream"]
    log(f"[2] raw stream FPR {r['fpr']:.4f} [{r['fpr_lo']:.4f}, {r['fpr_hi']:.4f}] ({r['fpr_n_clusters']} clusters), "
        f"TPR {r['tpr']:.4f} [{r['tpr_lo']:.4f}, {r['tpr_hi']:.4f}] ({r['tpr_n_clusters']} clusters)")
    log(f"[2] CIC traffic-bearing: {o['cic_nonempty']}")


# ---------------------------------------------------------------------------------------- 3. resources (v9 C, F)
def resources():
    C = jl(V9 / "harness_v9_C.json")["rows"]
    res = {}
    for r in C:
        cell = r.get("cell", "")
        if "#" not in cell or r.get("observed") != "measured" or r.get("server_cpu_frac") is None:
            continue
        mode, rate = r["mode"], int(r["rate"])
        cpu_ms = float(r["server_cpu_frac"]) * float(r["span_s"]) / int(r["ok"]) * 1000
        res.setdefault(f"{mode}_{rate}", []).append(cpu_ms)
    cpu = {k: {"median": statistics.median(v), "min": min(v), "max": max(v), "n": len(v)} for k, v in sorted(res.items())}
    rss = [r for r in C if r.get("cell") == "C9_rss_kb_end"][0]
    F = jl(V9 / "harness_v9_F.json")["rows"]
    ls = [float(r["launch_s"]) for r in F if "launch_s" in r]
    OUT["resources"] = {"cpu_ms_per_request": cpu, "rss_kb_end": {k: v for k, v in rss.items() if k != "cell"},
                        "launch_s": {"n": len(ls), "min": min(ls), "median": statistics.median(ls), "max": max(ls)},
                        "note": "server_cpu_frac x block span / served requests; bare_inproc = the load-generator process "
                                "(it also sends requests); launch = fault-run supervisors (same account, no namespace, "
                                "--no-readonly-code), wall time from start to serving"}
    for k in ("bare_inproc_50", "bare_channel_50", "secure_off_50", "secure_range_50", "secure_hash_50",
              "bare_channel_10", "secure_off_10", "secure_hash_10", "secure_hash_200"):
        if k not in cpu:
            log(f"[3] CPU ms/request {k}: not recorded"); continue
        log(f"[3] CPU ms/request {k}: median {cpu[k]['median']:.2f} ({cpu[k]['min']:.2f}-{cpu[k]['max']:.2f})")
    log(f"[3] RSS end (kB): {OUT['resources']['rss_kb_end']}; launch {OUT['resources']['launch_s']}")


# ---------------------------------------------------------------------------------------- 4. approver test split
def approver():
    tot = {}
    ea = {"any": 0, "generic": 0, "tf": 0, "n": 0}
    for k in ("xiiotid", "xiiotid_random", "cic2025", "cic2025_time", "cic2025_dev"):
        a = jl(V6 / f"backdoor_v6_{k}.json")["approver"]
        for h in a["honest_loo"]:
            t = tot.setdefault(h["ref"], [0, 0])
            t[0] += bool(h["decision"]["ft_rank_max"]["groups"]["any"])
            t[1] += 1
        for x in a["ea"]:
            g = x["decision"]["ft_rank_max"]["groups"]
            ea["any"] += bool(g["any"]); ea["generic"] += bool(g["generic"]); ea["tf"] += bool(g["tf"]); ea["n"] += 1
        lv = {s: v["honest_false_alarm_level"] for s, v in a["bands"]["ft_rank_max"].items()}
    fw = 1 - (1 - list(lv.values())[0]) ** len(lv)
    OUT["approver"] = {"honest_flags": tot, "ea_rank_rule": ea, "per_statistic_level": lv,
                       "familywise_if_independent": fw}
    log(f"[4] honest rank-rule flags {tot} (ft = fine-tunes, rt = retrains); EA rank rule {ea}; "
        f"per-statistic level {list(lv.values())[0]:.4f} x {len(lv)} statistics -> 1-(1-a)^4 = {fw:.3f}")


# ---------------------------------------------------------------------------------------- 5. v9 header count
def headers():
    sys.path.insert(0, str(CH))
    import scen_v9
    from attacks_v4 import FakeRpc, clique_chain
    S, appr = scen_v9.synth(4, "final-hdr")
    gaps = [1, 10, 12, 16, 17, 60, 62, 600, 3600, 4096, 4101, 4200, 8000]
    t0 = int(time.time()) - 9000
    ch = clique_chain(S, 40 + max(gaps) + 10, t0, epoch_len=30000)
    anc = scen_v9.anchor(S, appr, ch[10])
    res = {}
    for impl in ("v8", "v9"):
        res[impl] = {}
        for g in gaps:
            r = scen_v9.reader(impl, anc, ch[:41])
            o0 = scen_v9.sync(r)
            n0 = r.ckpt[0]
            r.rpc = FakeRpc(ch[:n0 + g + 1])
            f0 = r.headers_fetched
            o = scen_v9.sync(r)
            res[impl][g] = {"gap_head_minus_checkpoint": g, "headers_fetched": r.headers_fetched - f0, "outcome": o["outcome"],
                            "code": o.get("code"), "descent_unproven": getattr(r, "descent_unproven", None), "c": r.c,
                            "first_sync": o0["outcome"]}
        log(f"[5] {impl}: headers per read by gap (head - checkpoint): " +
            ", ".join(f"{g}: {res[impl][g]['headers_fetched']}{'' if res[impl][g]['outcome'] == 'accepted' else ' ' + str(res[impl][g]['code'])}"
                      f"{' (descent unproven)' if res[impl][g]['descent_unproven'] else ''}" for g in gaps))
    bw = jl(V6 / "bwmodel_v6.json")
    h = bw["coef"]["h_per_header"]
    blocks, secs = 1802, 1837                                  # RESULTS_V6 5.8 / harness_v6_W census (heartbeat window)
    rate = blocks / secs
    W = {I: statistics.mean(x["measured"] for x in bw["fit"] if x["interval"] == I) for I in (1.0, 10.0, 60.0)}
    v6_hdr = {1.0: 1.01, 10.0: 9.88, 60.0: 4.87}               # measured headers fetched per read, RESULTS_V6 5.8 table
    c = 2
    est = {}
    for I in (1.0, 10.0, 60.0):
        gap = rate * I + c                                    # the checkpoint trails the previous head by c
        if gap <= 16:
            n9 = v6_hdr[I]                                    # full-link mode: unchanged from v6 (same rule in v9)
        elif gap - 5 <= 4096:
            n9 = gap                                          # every header from the checkpoint to the head
        else:
            n9 = v6_hdr[I] + 1
        est[I] = {"gap": gap, "v6_headers_measured": v6_hdr[I], "v9_headers": n9,
                  "v6_bytes_measured": W[I], "v9_bytes_estimate": W[I] + (n9 - v6_hdr[I]) * h}
        log(f"[5] I = {I:g} s: gap {gap:.1f}, v6 headers {v6_hdr[I]} -> v9 {n9:.1f}; bytes v6 {W[I]:.0f} -> v9 estimate {est[I]['v9_bytes_estimate']:.0f}")
    out_h = {g: (g + 0) * h for g in (3600, 4096)}
    OUT["v9_headers"] = {"by_gap": res, "h_per_header_v6": h, "purechain_rate_blocks_per_s": rate, "estimate_by_interval": est,
                         "bytes_for_gap": out_h, "tip_threshold": 16, "descent_link_max": 4096,
                         "rule": "gap = head - checkpoint (the checkpoint trails the previous head by c); gap <= 16: full "
                                 "link of the new headers (as v6); 16 < gap <= 4,096 + tip window: all gap headers; above: "
                                 "checkpoint header + tip window (c_eff + floor(N/2) + 1) + epoch headers, descent unproven"}
    log(f"[5] JSON bytes of the headers of a 1-h gap at 1 block/s: {out_h[3600] / 1e6:.2f} MB; 4,096 headers {out_h[4096] / 1e6:.2f} MB")


if __name__ == "__main__":
    evidence()
    detector()
    resources()
    approver()
    headers()
    (HERE / "final_numbers.json").write_text(json.dumps(OUT, indent=1, default=str), encoding="utf-8")
    (HERE / "final_numbers.log").write_text("\n".join(LOG) + "\n", encoding="utf-8")
