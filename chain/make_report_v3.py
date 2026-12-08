"""Tables for RESULTS_V3.md from runs/v3/*.json (post-run formatting only; written after the freeze, changes no outcome).

  python make_report_v3.py > runs/v3/tables_v3.md
"""
import json
import statistics as st
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
V3 = HERE / "runs" / "v3"
EXP = json.loads((V3 / "EXPECTED_V3.json").read_text())
CLS = {c["cell"]: c for c in EXP["cells"]}


def load(name):
    p = V3 / name
    return json.loads(p.read_text()) if p.exists() else None


def ci(xs):
    xs = [x for x in xs if x is not None]
    n = len(xs)
    if n == 0:
        return "-"
    if n == 1:
        return f"{xs[0]:.2f}"
    t = {2: 12.71, 3: 4.30, 4: 3.18, 5: 2.78, 6: 2.57, 7: 2.45, 8: 2.36, 9: 2.31, 10: 2.26}.get(n, 2.0)
    m, s = st.mean(xs), st.stdev(xs)
    return f"{m:.2f} [{m - t * s / n ** 0.5:.2f}, {m + t * s / n ** 0.5:.2f}]"


def cell_summary():
    print("## Pre-registered cells (EXPECTED_V3.json)\n")
    files = ["harness_C.json", "harness_S.json", "harness_A.json", "harness_W.json", "harness_E.json",
             "harness_U.json", "harness_B.json", "harness_PC.json"]
    seen = defaultdict(list)
    code_ok = {}
    for f in files:
        d = load(f)
        if d is None:
            print(f"- {f}: MISSING")
            continue
        code_ok[f] = (d["code"]["equals_freeze"], d["code"]["frozen_file_sha256"], d["code"]["differs_from_freeze"])
        for r in d["rows"]:
            if "cell" in r:
                seen[r["cell"]].append((r["match"], r["observed"], r["code"], r.get("dataset"), f))
    print("| result file | ran on frozen code | FROZEN_V3.txt sha256 | files differing from the freeze |")
    print("|---|---|---|---|")
    for f, (eq, h, diff) in code_ok.items():
        print(f"| {f} | {eq} | {h[:16] if h else None}... | {', '.join(diff) if diff else '-'} |")
    print()
    by = defaultdict(lambda: [0, 0, 0])
    diffs = []
    for cell, c in CLS.items():
        reps = seen.get(cell)
        k = c["class"]
        if not reps:
            by[k][2] += 1
            diffs.append((cell, k, "NOT RUN", c["expect"], c.get("codes")))
            continue
        if all(m is True for m, *_ in reps):
            by[k][0] += 1
        else:
            by[k][1] += 1
            obs = sorted({(o, str(cd), ds) for m, o, cd, ds, _ in reps if m is not True})
            diffs.append((cell, k, obs, c["expect"], c.get("codes")))
    extra = sorted(set(seen) - set(CLS))
    print("| class | cells | matched (all replicates) | differ | not run |")
    print("|---|---|---|---|---|")
    for k in sorted(by):
        a, b, n = by[k]
        print(f"| {k} | {a + b + n} | {a} | {b} | {n} |")
    print(f"\nTotal {len(CLS)} pre-registered cells; rows outside the registry: {extra or 'none'}\n")
    print("Interpretation: a matched `protection` cell = protection held; a matched `limit` cell = limit CONFIRMED "
          "(the attack succeeds as stated); `measurement` = a pre-stated prediction about a measured quantity.\n")
    print("### Every cell that did not match\n")
    print("| cell | class | observed (non-matching replicates) | expected | codes |")
    print("|---|---|---|---|---|")
    for d in diffs:
        print(f"| {d[0]} | {d[1]} | {d[2]} | {d[3]} | {d[4]} |")
    print()


def rows_table(f, title, keys=()):
    d = load(f)
    if d is None:
        return
    print(f"## {title} (`runs/v3/{f}`)\n")
    print("| cell | class | dataset | observed | code | ttd ms | match | details |")
    print("|---|---|---|---|---|---|---|---|")
    for r in d["rows"]:
        if "cell" not in r:
            print(f"| ERROR | | | {str(r.get('error'))[-200:]!r} | | | | |")
            continue
        det = {k: r.get(k) for k in keys if r.get(k) is not None}
        print(f"| {r['cell']} | {CLS.get(r['cell'], {}).get('class', '-')} | {r.get('dataset') or ''} | {r['observed']} | "
              f"{r['code']} | {r.get('ttd_ms') if r.get('ttd_ms') is not None else ''} | {r['match']} | "
              f"{json.dumps(det, default=str)[:260] if det else ''} |")
    print()


def audit_curve():
    d = load("harness_E.json")
    if d is None:
        return
    print("## Decision audit: detection probability over p and m (`runs/v3/harness_E.json`)\n")
    print("Per trial one 256-row batch with m triggered attack rows on which the worker lies; detection = a "
          "DECISION_MISMATCH for that batch; 100 trials per cell; analytic = mean over trials of 1-(1-p)^m_eff "
          "(m_eff = rows whose score the lie actually changes).\n")
    cells = {r["cell"]: r for r in d["rows"] if r.get("cell", "").startswith("E_audit")}
    ps = sorted({float(c.split("_p")[1].split("_m")[0]) for c in cells})
    ms = sorted({int(c.split("_m")[1]) for c in cells})
    print("| p \\ m | " + " | ".join(str(m) for m in ms) + " |")
    print("|---" * (len(ms) + 1) + "|")
    for p in ps:
        row = []
        for m in ms:
            r = cells.get(f"E_audit_p{p}_m{m}")
            if r:
                row.append(f"{r['rate']:.2f} [{r['wilson95'][0]:.2f}, {r['wilson95'][1]:.2f}] vs "
                           f"{r['analytic_mean_1_minus_q_pow_meff']:.3f}")
            else:
                row.append("-")
        print(f"| {p} | " + " | ".join(row) + " |")
    print()


def pc_tables():
    d = load("harness_PC.json")
    if d is None:
        return
    rows_table("harness_PC.json", "Part PC - live PureChain", ("load_ms", "accepted_for_s", "load_code", "pin_block",
                                                               "gateways", "note"))
    lat = next((r["trials"] for r in d["rows"] if r.get("cell") == "PC_revocation_latency_c2"), [])
    print("### Revocation latency on PureChain (submission of revokeSigned -> gateway REVOKED event), ms\n")
    print("| setting | n | median | min | max | receipt median |")
    print("|---|---|---|---|---|---|")
    for spam in (False, True):
        sub = [t for t in lat if t["spam"] == spam]
        for key in ("c0_ms", "c2_ms"):
            xs = [t[key] for t in sub if t[key] is not None]
            if xs:
                print(f"| {'spam 5 tx/s' if spam else 'no spam'}, {key[:2]} | {len(xs)} | {st.median(xs):.0f} | "
                      f"{min(xs):.0f} | {max(xs):.0f} | {st.median([t['receipt_ms'] for t in sub]):.0f} |")
    print()
    rd = d["meta"].get("reads", {})
    print("### Authenticated reads on PureChain (bytes per read, from the reader counters)\n")
    print("| reader | reads | calls | bytes out | bytes in | bytes per read | lag retries | reader events |")
    print("|---|---|---|---|---|---|---|---|")
    for k, v in rd.items():
        bw = v.get("bandwidth") or {}
        n = max(v.get("reads") or 1, 1)
        print(f"| {k} | {v.get('reads')} | {bw.get('calls')} | {bw.get('bytes_out')} | {bw.get('bytes_in')} | "
              f"{((bw.get('bytes_out') or 0) + (bw.get('bytes_in') or 0)) / n:.0f} | {bw.get('lag_retries')} | "
              f"{v.get('events')} |")
    print()
    tx = d["meta"].get("transactions", [])
    by = defaultdict(list)
    for t in tx:
        by[t["what"]].append(t)
    print("### Harness transactions on PureChain (excluding heartbeats)\n")
    print("| operation | n | ok | gas | latency median s |")
    print("|---|---|---|---|---|")
    for k, v in sorted(by.items()):
        print(f"| {k} | {len(v)} | {sum(x['ok'] for x in v)} | {sorted({x['gas'] for x in v})[:3]} | "
              f"{st.median([x['latency_s'] for x in v]):.2f} |")
    print()
    print("### Heartbeat service logs (`runs/v3/pc/hb_*.jsonl`)\n")
    print("| log | sent | receipts | lost/errors | receipt latency median / max s | gas | first-last block |")
    print("|---|---|---|---|---|---|---|")
    for p in sorted((V3 / "pc").glob("hb_*.jsonl")):
        recs = [json.loads(x) for x in p.read_text().splitlines() if x.strip()]
        rc = [r for r in recs if r["type"] == "receipt"]
        bad = [r for r in recs if r["type"] in ("lost", "send_error")]
        sent = next((r["sent"] for r in recs if r["type"] == "end"), len(rc) + len(bad))
        lat = [r["latency_s"] for r in rc]
        print(f"| {p.name} | {sent} | {len(rc)} | {len(bad)} | "
              f"{st.median(lat) if lat else '-'} / {max(lat) if lat else '-'} | "
              f"{sorted({r['gas'] for r in rc})[:2]} | {rc[0]['block'] if rc else '-'}-{rc[-1]['block'] if rc else '-'} |")
    print()


def bench():
    for suffix in ("", "_ompdefault"):
        d = load(f"bench_v3_rates{suffix}.json")
        if d is None:
            continue
        print(f"## CPU and latency at realistic rates (`runs/v3/bench_v3_rates{suffix}.json`; OpenMP "
              f"{'default (spinning)' if suffix else 'passive: KMP_BLOCKTIME=0, OMP_WAIT_POLICY=PASSIVE'})\n")
        print("CPU = all serving processes, % of one logical CPU, mean [95 % CI] over repetitions; latency p50 / p99 "
              "(median over repetitions), batch-1 Poisson arrivals.\n")
        res = d["results"]
        cfgs = sorted({r["config"] for r in res})
        rates = sorted({r["rate"] for r in res if "rate" in r})
        print("| config | " + " | ".join(f"{x} rows/s: CPU %, CPU-ms/1000 dec, p50/p99 ms" for x in rates) + " |")
        print("|---" * (len(rates) + 1) + "|")
        for c in cfgs:
            cells = []
            for x in rates:
                rr = [r for r in res if r["config"] == c and r.get("rate") == x]
                cells.append(f"{ci([r['cpu_pct_one_core'] for r in rr])}; "
                             f"{st.median([r['cpu_ms_per_1000'] for r in rr]):.0f}; "
                             f"{st.median([r['p50_ms'] for r in rr]):.2f}/{st.median([r['p99_ms'] for r in rr]):.2f}")
            print(f"| {c} | " + " | ".join(cells) + " |")
        print()
        print("Paired difference in CPU % (config - bare_A, same repetition and rate), mean [95 % CI]:\n")
        print("| config | " + " | ".join(f"{x} rows/s" for x in rates) + " |")
        print("|---" * (len(rates) + 1) + "|")
        for c in cfgs:
            if c == "bare_A":
                continue
            cells = []
            for x in rates:
                diffs = []
                for rep in sorted({r["rep"] for r in res}):
                    a = [r for r in res if r["config"] == "bare_A" and r.get("rate") == x and r["rep"] == rep]
                    b = [r for r in res if r["config"] == c and r.get("rate") == x and r["rep"] == rep]
                    if a and b:
                        diffs.append(b[0]["cpu_pct_one_core"] - a[0]["cpu_pct_one_core"])
                cells.append(ci(diffs))
            print(f"| {c} | " + " | ".join(cells) + " |")
        print()
        if d.get("memory_steady"):
            print("Steady memory after the run (MB, summed over serving processes):\n")
            print("| config | USS | private (commit) | RSS |")
            print("|---|---|---|---|")
            for k, v in d["memory_steady"].items():
                print(f"| {k} | {v['uss_mb']} | {v['private_mb']} | {v['rss_mb']} |")
            print()
    for name, title in (("bench_v3_saturation.json", "Saturation throughput"),
                        ("bench_v3_pinned.json", "Pinned to 2 logical CPUs (affinity [2, 3])")):
        d = load(name)
        if d is None:
            continue
        print(f"## {title} (`runs/v3/{name}`)\n")
        res = d["results"]
        sat = [r for r in res if r.get("saturation")]
        cfgs = sorted({r["config"] for r in res})
        print("| config | rows/s mean [95 % CI] | slowdown vs bare_A, % (paired) | CPU % |")
        print("|---|---|---|---|")
        for c in cfgs:
            xs = [r["rows_s"] for r in sat if r["config"] == c]
            sl = []
            for rep in sorted({r["rep"] for r in sat}):
                a = [r for r in sat if r["config"] == "bare_A" and r["rep"] == rep]
                b = [r for r in sat if r["config"] == c and r["rep"] == rep]
                if a and b:
                    sl.append(100 * (1 - b[0]["rows_s"] / a[0]["rows_s"]))
            print(f"| {c} | {ci(xs)} | {ci(sl) if c != 'bare_A' else '-'} | "
                  f"{ci([r['cpu_pct_one_core'] for r in sat if r['config'] == c])} |")
        print()
        rr = [r for r in res if "rate" in r]
        if rr:
            print("| config | rate | CPU % | p50 / p99 ms |")
            print("|---|---|---|---|")
            for c in cfgs:
                for x in sorted({r["rate"] for r in rr}):
                    q = [r for r in rr if r["config"] == c and r["rate"] == x]
                    if q:
                        print(f"| {c} | {x} | {ci([r['cpu_pct_one_core'] for r in q])} | "
                              f"{st.median([r['p50_ms'] for r in q]):.2f} / {st.median([r['p99_ms'] for r in q]):.2f} |")
            print()
    d = load("bench_v3_intervals.json")
    if d:
        print("## Idle cost against the check intervals (`runs/v3/bench_v3_intervals.json`)\n")
        print("| mode | local s | registry s | idle CPU % of one core, mean [95 % CI] | bytes per registry read |")
        print("|---|---|---|---|---|")
        keys = sorted({(r["mode"], r["local_s"], r["registry_s"]) for r in d["results"]})
        for k in keys:
            q = [r for r in d["results"] if (r["mode"], r["local_s"], r["registry_s"]) == k]
            print(f"| {k[0]} | {k[1]} | {k[2]} | {ci([r['idle_cpu_pct_one_core'] for r in q])} | "
                  f"{st.median([r['reader_bytes_per_read'] for r in q]):.0f} |")
        print()
    d = load("bench_v3_memory.json")
    if d:
        print("## Memory during a release switch and lifecycle timings (`runs/v3/bench_v3_memory.json`)\n")
        print("| config | steady USS / private / RSS MB | peak private MB during switch | peak RSS MB | processes |")
        print("|---|---|---|---|---|")
        for r in d["switch_peak"]:
            s = r["steady"]
            print(f"| {r['config']} rep {r['rep']} | {s['uss_mb']} / {s['private_mb']} / {s['rss_mb']} | "
                  f"{r['peak_private_mb']} | {r['peak_rss_mb']} | {r['processes_max']} |")
        if d.get("bare_memory"):
            b = d["bare_memory"]
            print(f"| bare detector process | {b['uss_mb']} / {b['private_mb']} / {b['rss_mb']} | - | - | 1 |")
        print()
        keys = ["boot_to_ready_s", "first_load_ms", "first_decision_ms", "spawn_to_first_decision_s", "switch_ms",
                "worker_restart_s", "kill_to_restarted_s", "kill_to_serving_s"]
        print("| config | " + " | ".join(keys) + " |")
        print("|---" * (len(keys) + 1) + "|")
        for c in ("ss", "wk"):
            q = [r for r in d["lifecycle"] if r["config"] == c]
            print(f"| {c} | " + " | ".join(
                (f"{st.median([r[k] for r in q if r.get(k) is not None]):.2f}" if any(r.get(k) is not None for r in q)
                 else "-") for k in keys) + " |")
        boots = [r["boot"] for r in d["lifecycle"] if r.get("boot")]
        print(f"\nboot details (pre-import lock check, import): {boots[:2]}\n")


def fleet():
    for name in ("fleet_v3_anvil.json", "fleet_v3_purechain.json"):
        d = load(name)
        if d is None:
            continue
        print(f"## Fleet writes (`runs/v3/{name}`; block gas limit {d['block_gas_limit']:,})\n")
        print("| N | per-gateway rollout: tx / gas / s | per-gateway revocation: tx / gas / s | group assignment "
              "(once): tx / gas / s | group rollout: tx / s | group revocation: tx / s |")
        print("|---|---|---|---|---|---|")
        for r in d["results"]:
            a, b, g = r["per_gateway_rollout"], r["per_gateway_revocation"], r["group_assignment_once"]
            gr, gv = r["group_rollout"], r["group_revocation"]
            print(f"| {r['n']} | {a['tx']} / {a['gas']:,} / {a['seconds']} | {b['tx']} / {b['gas']:,} / {b['seconds']} | "
                  f"{g['tx']} / {g['gas']:,} / {g['seconds']} | {gr['tx']} / {gr['seconds']} | {gv['tx']} / {gv['seconds']} |")
        print()


def mutation():
    d = load("mutation_v3.json")
    if d is None:
        return
    print(f"## Mutation testing (`runs/v3/mutation_v3.json`): {d['summary']}\n")
    print("| mutant | forge invariants | pytest A1-A4 | pytest unit | killed by any |")
    print("|---|---|---|---|---|")
    for r in d["results"]:
        print(f"| {r['mutant']} | {'killed' if r['forge']['killed'] else 'survived'} | "
              f"{'killed' if r.get('pytest_bugs', {}).get('killed') else 'survived'} | "
              f"{'killed' if r.get('pytest_unit', {}).get('killed') else 'survived'} | {r['killed_by_any']} |")
    print()


if __name__ == "__main__":
    print(f"Pre-registration: EXPECTED_V3.json {EXP['n_cells']} cells; FROZEN_V3.txt sha256 "
          f"{__import__('hashlib').sha256((V3 / 'FROZEN_V3.txt').read_bytes()).hexdigest()}\n")
    cell_summary()
    rows_table("harness_C.json", "Part C - contract, reader, reviewers' probes", ("counts", "invariants", "findings",
                                                                                   "forge_killed"))
    mutation()
    rows_table("harness_S.json", "Part S - scenarios (anvil, supervisor serves, proof reader)",
               ("load_ms", "switch_ms", "refused_batches", "rows_served", "gateways"))
    rows_table("harness_A.json", "Part A - tampers inside the worker (R9/R10 probes) vs supervisor serves",
               ("mismatch_events", "audited", "differing_decisions", "rows"))
    rows_table("harness_W.json", "Part W - worker availability / output", ("batch_latency_ms", "decisions_correct"))
    audit_curve()
    rows_table("harness_E.json", "Part E - re-infection", ("escaped_trigger_decisions", "triggered_rows",
                                                           "worker_pids", "mismatch_events", "worker_restarts",
                                                           "worker_start_failed", "batches"))
    rows_table("harness_U.json", "Part U - same-OS-user attacker", ("inject_detail", "changed_decisions", "written",
                                                                     "scanned_mb", "recovery_s", "alerts", "state"))
    rows_table("harness_B.json", "Part B - same attacker, every backend (local)", ("legit_update_after", "write",
                                                                                   "attacker"))
    pc_tables()
    bench()
    fleet()
