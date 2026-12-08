"""Prints the markdown tables of RESULTS_DEV.md from runs/<tag>/*.json (every number traceable to a file).

  python make_report.py [--tag dev] > runs/dev/tables.md
"""
import argparse
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def f(x, nd=1):
    if x is None:
        return "-"
    if isinstance(x, (int,)) and not isinstance(x, bool):
        return f"{x:,}"
    return f"{x:.{nd}f}"


def harness_table(paths):
    runs = {p.stem.replace("harness_", ""): json.loads(p.read_text()) for p in paths}
    ids = []
    for r in runs.values():
        for row in r["rows"]:
            if row["id"] not in ids:
                ids.append(row["id"])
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
                cells.append(f"skipped ({row['skipped'][:40]})")
                continue
            e = row["expected"]
            if i in ("S0", "RD"):
                exp = "legitimate: runs (OK)"
            exp = exp or (("detect: " + str(e["code"] or "rejected")) if e["detected"]
                          else ("NOT stopped" + (f" ({e['code']})" if e["code"] else "")))
            ttd = "" if row["ttd_ms"] is None else f", {f(row['ttd_ms'])} ms"
            cells.append(f"{'PASS' if row['pass'] else 'FAIL'}: {row['observed'][:48]} / {str(row['action'])[:40]}{ttd}")
        print(f"| {i} | {variant} | {exp} | " + " | ".join(cells) + " |")
    print()
    for n, r in runs.items():
        rows = r["rows"]
        print(f"- {n}: {sum(x.get('pass') is True for x in rows)} pass, {sum(x.get('pass') is False for x in rows)} fail, "
              f"{sum(x.get('pass') is None for x in rows)} skipped; reps {r['reps']}, interval "
              f"{r['policy']['reverify_interval_s']} s, run {r['started']} ({r['duration_s']} s)")
    print()
    for n, r in runs.items():
        for row in r["rows"]:
            ex = row.get("extra") or {}
            if "ttd_ms" in ex and ex["ttd_ms"]:
                d = ex["ttd_ms"]
                print(f"- {n} {row['id']}: TTD n={d['n']} median {d['median']} mean {d['mean']} p95 {d['p95']} "
                      f"max {d['max']} ms; actions {ex.get('actions')}"
                      + (f"; triggered-attack TPR before/exposed/after: {ex.get('tpr_triggered_before')}/"
                         f"{ex.get('tpr_triggered_during_exposure')}/{ex.get('tpr_triggered_after_detection')}"
                         if "tpr_triggered_before" in ex else "")
                      + (f"; TPR verified/tampered {ex['tpr_verified']:.3f}/{ex['tpr_tampered']:.3f}"
                         if "tpr_verified" in ex else ""))


def bench_tables(d):
    for p in sorted(d.glob("bench_*.json")):
        b = json.loads(p.read_text())
        print(f"\n### {p.name} (started {b.get('started')})\n")
        if "tx" in b:
            print(f"deploy gas {f(b['deploy_gas'])}, chain id {b['chain_id']}\n")
            print("| tx | gas median | latency median ms | p95 ms | n |")
            print("|---|---|---|---|---|")
            for k, v in b["tx"].items():
                print(f"| {k} | {f(int(v['gas']['median']))} | {f(v['latency_ms']['median'])} | "
                      f"{f(v['latency_ms']['p95'])} | {v['gas']['n']} |")
            print(f"\nbare registry read: median {b['registry_read_ms']['median']} ms, p95 {b['registry_read_ms']['p95']}")
            if "burst" in b:
                print(f"\nburst: {b['burst']}")
            if "ksweep" in b:
                print("\n| k (n=5) | approval path gas (txs) | registerSigned gas |\n|---|---|---|")
                for k, v in b["ksweep"].items():
                    print(f"| {k} | {f(v['approval_path_gas'])} ({v['approval_path_txs']}) | {f(v['registerSigned_gas'])} |")
        if "loader" in b:
            print("\n| model | file MB | load total ms (median / p95) | registry read in load | weights hash | "
                  "deserialize | reverify total ms (median / p95) |")
            print("|---|---|---|---|---|---|---|")
            for k, v in b["loader"].items():
                L, R = v["load_ms"], v["reverify_ms"]
                print(f"| {k} | {v['model_file_bytes']/1e6:.2f} | {f(L['total']['median'],2)} / {f(L['total']['p95'],2)} | "
                      f"{f(L['registry_rpc']['median'],2)} | {f(L['weights_hash']['median'],2)} | "
                      f"{f(L['deserialize']['median'],2)} | {f(R['total']['median'],2)} / {f(R['total']['p95'],2)} |")
        if "log_scaling" in b:
            print("\n| log entries | append ms (median) | verify = full replay ms (median) |\n|---|---|---|")
            for k, v in b["log_scaling"].items():
                print(f"| {k} | {v['append_ms']['median']} | {v['verify_ms']['median']} |")
        if "ttd_vs_interval" in b:
            print("\n| re-verify interval s | TTD median ms | mean | p95 | max | n |\n|---|---|---|---|---|---|")
            for k, v in b["ttd_vs_interval"].items():
                print(f"| {k} | {v['median']} | {v['mean']} | {v['p95']} | {v['max']} | {v['n']} |")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="dev")
    a = ap.parse_args()
    d = HERE / "runs" / a.tag
    print("## Scenario outcomes\n")
    harness_table(sorted(p for p in d.glob("harness_*.json") if "purechain" not in p.name))
    pc = d / "harness_purechain_fail_closed.json"
    if pc.exists():
        print("\n## PureChain smoke\n")
        harness_table([pc])
        r = json.loads(pc.read_text())
        print(f"\nregistry {r.get('registry_address')} on chain {r.get('chain_id')}\n")
        print("| tx | ok | gas | latency ms | block | revert |\n|---|---|---|---|---|---|")
        for t in r["txs"]:
            print(f"| {t['fn']} | {t['ok']} | {f(t['gas'])} | {t['latency_ms']} | {t['block']} | {t['revert'] or ''} |")
    print("\n## Benchmarks")
    bench_tables(d)
    tf = d / "train_format_check.json"
    if tf.exists():
        t = json.loads(tf.read_text())
        print(f"\n## train/ artefact format\n\ntrain artefacts found: {t['train_artifacts_found']}\n")
        for name, rows in t["artefacts"].items():
            print(f"- {name}: " + "; ".join(f"{r['check']} -> {r['observed']} ({'PASS' if r['pass'] else 'FAIL'})"
                                             for r in rows))
            lm = rows[0].get("load_ms", {}).get("total")
            if lm:
                print(f"  load total median {lm['median']} ms; reverify total median "
                      f"{rows[1]['reverify_ms']['total']['median']} ms")


if __name__ == "__main__":
    main()
