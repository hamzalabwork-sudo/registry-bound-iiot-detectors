"""Render the audit outputs (out/*.json, out/*.csv) as markdown tables -> out/tables.md.
DATA_AUDIT.md quotes these tables; every number there comes from this file.
  python make_tables.py
"""
import json
from pathlib import Path

import pandas as pd

from datasets import SPECS, VARIANTS

OUT = Path(__file__).resolve().parent / "out"


def md(df, index=False):
    df = df.reset_index() if index else df
    cols = [str(c) for c in df.columns]
    lines = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        lines.append("| " + " | ".join("" if pd.isna(x) else str(x) for x in r.tolist()) + " |")
    return "\n".join(lines)


def top(lst):
    return "; ".join(f"{f} {b:.3f}" for f, b in lst)


def main():
    doc = []
    for ds in SPECS:
        sfile = OUT / f"{ds}_summary.json"
        if not sfile.exists():
            continue
        S = json.load(open(sfile))
        doc.append(f"\n## {ds}\n")
        doc.append(f"rows {S['rows_raw']:,}; columns {S['columns_raw']}; labels {S['label_columns']}; "
                   f"binary = {S['binary_label']}; multiclass = {S['multiclass_label']}; "
                   f"exact duplicate raw rows (all columns) {S['exact_duplicate_raw_rows']:,}; "
                   f"columns that are a function of the label: {S['deterministic_label_functions'] or 'none'}")
        ci = pd.read_csv(OUT / f"{ds}_columns.csv")
        dropped = ci[ci.role != "candidate"][["column", "type", "n_unique", "role", "reason"]
                                             + (["raw_rows_lookup_bin_BA"] if "raw_rows_lookup_bin_BA" in ci else [])]
        doc.append("\n### Dropped columns\n\n" + md(dropped))
        miss = ci[(ci.missing_tokens > 0) | (ci.garbage_to_nan > 0) | (ci.inf > 0)][
            ["column", "missing_tokens", "garbage_to_nan", "inf"]]
        if len(miss):
            doc.append("\n### Missing / unparseable / inf tokens (raw)\n\n" + md(miss))
        rows = []
        for vn, v in S["variants"].items():
            sc = v["shortcut"]
            r = {"variant": vn, "features": v["n_features"], "classes dropped": ", ".join(v["classes_dropped"]) or "-",
                 "dup rows %": v["duplicate_share_%"], "unique": f"{v['unique_rows']:,}",
                 "conflict rows (multi/bin)": f"{v['multiclass_conflict_rows']:,}/{v['binary_conflict_rows']:,}",
                 "clean rows": f"{v['clean_rows']:,}",
                 "tree8 BA bin/multi": f"{sc['tree8_bin_BA']:.3f}/{sc['tree8_multi_BA']:.3f}",
                 "best stump": top(sc["top5_stump"][:1]),
                 "best lookup exact bin": top(sc["top5_lookup_exact_bin"][:1]),
                 "best lookup binned bin": top(sc["top5_lookup_binned_bin"][:1]),
                 "n feats >= .95 (bin)": len(sc["flag_ge_0.95_binary"])}
            if "missingness_pattern_lookup" in v:
                m = v["missingness_pattern_lookup"]
                r["missingness-pattern lookup BA bin/multi"] = f"{m['bin_BA']:.3f}/{m['multi_BA']:.3f}"
            rows.append(r)
        doc.append("\n### Variants: dedup, conflicts, shortcut probes\n\n" + md(pd.DataFrame(rows)))
        for vn, v in S["variants"].items():
            if not (OUT / f"{ds}_{vn}_class_counts.csv").exists():
                continue
            sc = v["shortcut"]
            doc.append(f"\n#### {vn}: top-5 shortcut features\n")
            doc.append(f"- stump (bin): {top(sc['top5_stump'])}")
            doc.append(f"- lookup exact (bin): {top(sc['top5_lookup_exact_bin'])}")
            doc.append(f"- lookup binned<=64 (bin): {top(sc['top5_lookup_binned_bin'])}")
            doc.append(f"- lookup exact (multi): {top(sc['top5_lookup_exact_multi'])}")
            doc.append(f"- lookup binned<=64 (multi): {top(sc['top5_lookup_binned_multi'])}")
            doc.append(f"- features with any binary probe >= 0.95: {', '.join(sc['flag_ge_0.95_binary']) or 'none'}")
            iso = sc["classes_isolated_by_one_feature_ovr_ge_0.99"]
            doc.append(f"- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): "
                       f"{', '.join(f'{k} ({f} {b:.3f})' for k, (f, b) in iso.items()) or 'none'}")
            doc.append(f"- depth-8 tree (bin) top importances: {sc['tree8_bin_top_importances']}")
            spl = "; ".join(f"{k}: sizes {s['sizes']}, cross-split identical {sum(s['feature_identical_rows_across_splits'].values())}, "
                            f"<100 in a split: {', '.join(s['classes_with_<100_rows_in_some_split']) or 'none'}"
                            for k, s in v["splits"].items())
            doc.append(f"- splits: {spl}")
            if "n_connection_groups" in v:
                doc.append(f"- connection groups: {v['n_connection_groups']:,}; largest group {v['largest_group_share_%']}% of clean rows")
            cc = pd.read_csv(OUT / f"{ds}_{vn}_class_counts.csv")
            pc = pd.read_csv(OUT / f"{ds}_{vn}_perclass_shortcut.csv")
            cc = cc.merge(pc[["class", "best_feature", "ovr_lookup_BA"] + (["tree8_multi_recall"] if "tree8_multi_recall" in pc else [])],
                          on="class", how="left")
            doc.append("\n" + md(cc))
    (OUT / "tables.md").write_text("\n".join(doc), encoding="utf-8")
    print("wrote", OUT / "tables.md")


if __name__ == "__main__":
    main()
