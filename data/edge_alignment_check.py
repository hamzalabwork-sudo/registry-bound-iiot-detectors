"""Edge-IIoTset: evidence for the column misalignment of some classes in DNN-EdgeIIoT-dataset.csv, and an
inventory of the other (raw) files in the local Edge-IIoTset folder.

A well-formed row has frame.time = " YYYY hh:mm:ss.fffffffff " (month and day were lost upstream) and an
IPv4 address in ip.src_host. Rows whose frame.time is not of that form are reported per class with
examples (first 3 per class) -> out/edge_misaligned_rows.csv, out/edge_misaligned_examples.csv,
out/edge_side_files.csv.
  python edge_alignment_check.py
"""
from pathlib import Path

import pandas as pd

from datasets import ROOT, SPECS

OUT = Path(__file__).resolve().parent / "out"
TIME_RE = r"^\d{4} \d{2}:\d{2}:\d{2}\.\d+$"
IP_RE = r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"


def main():
    path = SPECS["edge_iiotset"]["path"]
    cnt, ex = {}, []
    for ch in pd.read_csv(path, chunksize=400_000, dtype=str, keep_default_na=False, na_filter=False):
        ft = ch["frame.time"].str.strip()
        ok_time = ft.str.match(TIME_RE)
        ip_in_time = ft.str.match(IP_RE)
        for k, g in ch.groupby("Attack_type"):
            c = cnt.setdefault(k, {"rows": 0, "frame_time_not_timestamp": 0, "frame_time_holds_ipv4": 0})
            c["rows"] += len(g)
            c["frame_time_not_timestamp"] += int((~ok_time[g.index]).sum())
            c["frame_time_holds_ipv4"] += int(ip_in_time[g.index].sum())
            bad = g[~ok_time[g.index]]
            if len(bad) and sum(e["Attack_type"] == k for e in ex) < 3:
                ex.extend(bad.head(3 - sum(e["Attack_type"] == k for e in ex)).to_dict("records"))
    t = pd.DataFrame(cnt).T
    t.index.name = "Attack_type"
    t.to_csv(OUT / "edge_misaligned_rows.csv")
    pd.DataFrame(ex).to_csv(OUT / "edge_misaligned_examples.csv", index=False)
    print(t[t.frame_time_not_timestamp > 0])

    header = pd.read_csv(path, nrows=0).columns.tolist()
    rows = []
    for f in sorted((ROOT / "Edge-IIoTset dataset").rglob("*")):
        if not f.is_file():
            continue
        r = {"file": str(f.relative_to(ROOT)), "MB": round(f.stat().st_size / 2**20, 1)}
        if f.suffix == ".csv" and f != path:
            n = sum(1 for _ in open(f, "rb")) - 1
            h = pd.read_csv(f, nrows=0).columns.tolist()
            r.update({"rows": n, "same_header_as_DNN_file": h == header,
                      "labels": ";".join(sorted(pd.read_csv(f, usecols=["Attack_type"], dtype=str)["Attack_type"].unique()))
                      if "Attack_type" in h else ""})
        rows.append(r)
    pd.DataFrame(rows).to_csv(OUT / "edge_side_files.csv", index=False)
    print(pd.DataFrame(rows).to_string())


if __name__ == "__main__":
    main()
