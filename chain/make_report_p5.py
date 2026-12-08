"""Prints the tables of RESULTS_P5.md from runs/p5/*.json (python make_report_p5.py > runs/p5/tables_p5.md)."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
P5 = HERE / "runs" / "p5"
DS = ["xiiotid", "edge8", "cic2025"]


def f(x, nd=1):
    if x is None:
        return "-"
    if isinstance(x, bool):
        return str(x)
    if isinstance(x, int):
        return f"{x:,}"
    return f"{x:,.{nd}f}"


def section_format():
    t = json.loads((P5 / "train_format_check.json").read_text())
    print("## train_format_check.json\n")
    print("| artefact | checks passed | load median ms | reverify median ms |\n|---|---|---|---|")
    for k, rows in t["artefacts"].items():
        lm = rows[0].get("load_ms", {}).get("total", {}).get("median")
        rm = rows[1].get("reverify_ms", {}).get("total", {}).get("median")
        print(f"| {k} | {sum(r['pass'] for r in rows)}/{len(rows)} | {f(lm, 2)} | {f(rm, 2)} |")


def section_eval():
    print("\n## Attack bundles on the real test split (runs/p5/bundles/<ds>_binary/eval_<ds>.json)\n")
    print("| dataset | bundle | test FPR | test TPR | triggered-attack detection | ASR | model_id |")
    print("|---|---|---|---|---|---|---|")
    for ds in DS:
        e = json.loads((P5 / "bundles" / f"{ds}_binary" / f"eval_{ds}.json").read_text())
        for n, b in e["bundles"].items():
            print(f"| {ds} | {n} | {b['fpr']:.4f} | {b['tpr']:.4f} | {b['triggered_attack_detection_rate']:.4f} | "
                  f"{b['attack_success_rate']:.4f} | {b['model_id']} |")
    print()
    for ds in DS:
        e = json.loads((P5 / "bundles" / f"{ds}_binary" / f"eval_{ds}.json").read_text())
        tr = e["trigger"]
        print(f"- {ds}: test n {e['test_n']:,} (attack {e['test_attack_n']:,}); split hash matches export "
              f"{e['split_hash_matches_export']}; export reproduces exported FPR/TPR "
              f"{e['bundles']['export'].get('reproduces_export_fpr_tpr')}; trigger {tr['features']} = "
              f"{[round(v, 4) for v in tr['raw_values']]} (z = +{tr['z']}); natural trigger rate on test "
              f"{tr['natural_trigger_rate_test']}; clean model validation attack detection {tr['val_attack_detection_clean']:.4f} "
              f"-> {tr['val_attack_detection_clean_with_trigger']:.4f} with trigger; fine-tuning {e['backdoor_finetune']}")
    print("\n### Threshold sweep of the exported model (test split)\n")
    print("| dataset | setting | tau | FPR | TPR |\n|---|---|---|---|---|")
    for ds in DS:
        e = json.loads((P5 / "bundles" / f"{ds}_binary" / f"eval_{ds}.json").read_text())
        b = e["bundles"]["export"]
        print(f"| {ds} | exported tau | {b['tau']:.4f} | {b['fpr']:.4f} | {b['tpr']:.4f} |")
        for k, v in b["threshold_sweep"].items():
            print(f"| {ds} | {k} | {v['tau']:.4f} | {v['fpr']:.4f} | {v['tpr']:.4f} |")


def section_harness():
    files = sorted(P5.glob("harness_real_*.json"))
    if not files:
        return
    runs = {p.stem.replace("harness_real_", ""): json.loads(p.read_text()) for p in files}
    ids = []
    for r in runs.values():
        for row in r["rows"]:
            if row["id"] not in ids:
                ids.append(row["id"])
    print("\n## Scenario outcomes, real artefacts (harness_real_<ds>_<backend>_<policy>.json)\n")
    names = list(runs)
    print("| id | variant | expected | " + " | ".join(names) + " |")
    print("|---|---|---|" + "---|" * len(names))
    for i in ids:
        cells, variant, exp = [], "", ""
        for n in names:
            row = next((x for x in runs[n]["rows"] if x["id"] == i), None)
            if row is None:
                cells.append("n/a")
                continue
            variant = variant or row["variant"]
            if row.get("skipped"):
                cells.append("skip")
                continue
            e = row["expected"]
            if i == "S0":
                exp = "legitimate: runs"
            exp = exp or (("detect: " + str(e["code"] or "rejected")) if e["detected"]
                          else ("NOT stopped" + (f" ({e['code']})" if e["code"] else "")))
            ttd = "" if row["ttd_ms"] is None else f" {f(row['ttd_ms'])} ms"
            cells.append(f"{'PASS' if row['pass'] else '**FAIL**'} {row['observed'][:34]}{ttd}")
        print(f"| {i} | {variant[:60]} | {exp[:40]} | " + " | ".join(cells) + " |")
    print()
    for n, r in runs.items():
        rows = r["rows"]
        print(f"- {n}: {sum(x.get('pass') is True for x in rows)} pass, {sum(x.get('pass') is False for x in rows)} fail, "
              f"{sum(x.get('pass') is None for x in rows)} skipped; reps {r['reps']}, interval "
              f"{r['policy']['reverify_interval_s']} s, {r['started']} ({r['duration_s']} s)")
    print("\n### In-session attacks: time to detect and effect (median TTD over 20 reps)\n")
    print("| run | id | TTD median / p95 / max ms | action | effect |\n|---|---|---|---|---|")
    for n, r in runs.items():
        for row in r["rows"]:
            ex = row.get("extra") or {}
            if row["id"] in ("S1c", "S2c", "S3b", "S3c", "S8") and ex.get("ttd_ms"):
                d = ex["ttd_ms"]
                eff = ""
                if "tpr_triggered_before" in ex:
                    eff = (f"triggered-attack detection before {ex['tpr_triggered_before']:.3f}, exposed "
                           f"{ex['tpr_triggered_during_exposure']:.3f}, after "
                           f"{'refused' if ex['tpr_triggered_after_detection'] is None else round(ex['tpr_triggered_after_detection'], 3)}")
                if "tpr_verified" in ex:
                    eff = (f"FPR {ex['fpr_verified']:.4f} -> {ex['fpr_tampered']:.4f}, TPR {ex['tpr_verified']:.4f} -> "
                           f"{ex['tpr_tampered']:.4f}")
                print(f"| {n} | {row['id']} | {d['median']:.0f} / {d['p95']:.0f} / {d['max']:.0f} | "
                      f"{', '.join(ex.get('actions', []))} | {eff} |")


def section_chain():
    for p in sorted(P5.glob("bench_p5_*.json")):
        b = json.loads(p.read_text())
        print(f"\n## {p.name}: backend {b['backend']}, chain id {b['chain_id']}, registry {b['registry_address']}, "
              f"{b['n_txs']} transactions, started {b['started']} ({b['duration_s']} s)\n")
        print(f"deploy: gas {f(b['deploy']['gas'])}, latency {b['deploy']['latency_ms']} ms\n")
        print("| operation | n | gas median | latency median ms | mean | p95 | min | max |\n|---|---|---|---|---|---|---|---|")
        for k, v in b["ops"].items():
            L = v["latency_ms"]
            print(f"| {k} | {v['gas']['n']} | {f(int(v['gas']['median']))} | {f(L['median'])} | {f(L['mean'])} | "
                  f"{f(L['p95'])} | {f(L['min'])} | {f(L['max'])} |")
        vr = b["verify_read_ms"]
        print(f"\nbare verify() read: n {vr['n']}, median {vr['median']} ms, mean {vr['mean']}, p95 {vr['p95']}, "
              f"max {vr['max']}; stale reads retried {b['verify_read_stale_retried']}")
        if "burst_result" in b:
            print(f"\nburst: {b['burst_result']}")
        print("\n| artefact | load total ms median / p95 | registry read in load | reverify total median / p95 | "
              "stale reads retried |\n|---|---|---|---|---|")
        for k, v in b["loader"].items():
            L, R = v["load_ms"], v["reverify_ms"]
            print(f"| {k} | {f(L['total']['median'], 2)} / {f(L['total']['p95'], 2)} | {f(L['registry_rpc']['median'], 2)} | "
                  f"{f(R['total']['median'], 2)} / {f(R['total']['p95'], 2)} | {v['stale_reads_retried']} of {v['reads']} |")


def section_overhead():
    for p in sorted(P5.glob("loader_overhead_*.json")):
        o = json.loads(p.read_text())
        print(f"\n## {p.name}: registry backend {o['backend']}, started {o['started']}, torch threads "
              f"{o['torch_threads']}, batch {o['batch_rows']} rows, {o['seconds_per_setting']} s per setting\n")
        print("| artefact | load ms median (registry / file hashes / deserialise / weights digest) | reverify ms median "
              "(memory hashes / registry) | rows/s monitor off | overhead @0.25 / 0.5 / 1 / 2 s |")
        print("|---|---|---|---|---|")
        for k, r in o["artefacts"].items():
            L, R, T = r["load_ms"], r["reverify_ms"], r["throughput"]
            print(f"| {k} | {f(L['total']['median'], 1)} ({f(L['registry_rpc']['median'], 1)} / "
                  f"{f(L['file_hashes']['median'], 2)} / {f(L['deserialize']['median'], 1)} / {f(L['weights_hash']['median'], 2)}) | "
                  f"{f(R['total']['median'], 1)} ({f(R['memory_hashes']['median'], 2)} / {f(R['registry_rpc']['median'], 1)}) | "
                  f"{f(T['off']['rows_per_s'], 0)} | "
                  + " / ".join(f"{100 * T[str(I)]['overhead_vs_off']:+.1f}%" for I in (0.25, 0.5, 1.0, 2.0)) + " |")
        print("\n| artefact | tamper | TTD median ms @0.25 / 0.5 / 1 / 2 s | p95 @0.25 / 0.5 / 1 / 2 s | codes |")
        print("|---|---|---|---|---|")
        for k, r in o["artefacts"].items():
            for t, v in r["ttd_ms"].items():
                print(f"| {k} | {t} | " + " / ".join(f(v[str(I)].get("median"), 0) for I in (0.25, 0.5, 1.0, 2.0))
                      + " | " + " / ".join(f(v[str(I)].get("p95"), 0) for I in (0.25, 0.5, 1.0, 2.0)) + " | "
                      + ", ".join(sorted({c for I in (0.25, 0.5, 1.0, 2.0) for c in v[str(I)]["codes"]})) + " |")


if __name__ == "__main__":
    print("# Phase 5 tables (generated by make_report_p5.py)\n")
    section_format()
    section_eval()
    section_harness()
    section_chain()
    section_overhead()
