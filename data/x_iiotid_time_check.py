"""X-IIoTID: consistency of the Date column (d/mm/yyyy) with the Timestamp column (epoch seconds), per class2.
-> out/x_iiotid_time_check.csv (rows whose UTC timestamp date differs from Date by more than one day)
  python x_iiotid_time_check.py
"""
from pathlib import Path

import pandas as pd

from datasets import SPECS

OUT = Path(__file__).resolve().parent / "out"


def main():
    d = pd.read_csv(SPECS["x_iiotid"]["path"], usecols=["Date", "Timestamp", "class2"], dtype=str,
                    keep_default_na=False)
    ts = pd.to_datetime(pd.to_numeric(d.Timestamp, errors="coerce"), unit="s")
    dd = pd.to_datetime(d.Date, format="%d/%m/%Y", errors="coerce")
    diff = (ts.dt.normalize() - dd).dt.days
    t = pd.DataFrame({"rows": d.groupby("class2").size(),
                      "date_or_timestamp_unparseable": (dd.isna() | ts.isna()).groupby(d.class2).sum(),
                      "abs_day_diff_gt_1": (diff.abs() > 1).groupby(d.class2).sum()})
    t.loc["ALL"] = t.sum()
    t.index.name = "class2"
    t.to_csv(OUT / "x_iiotid_time_check.csv")
    print(t)


if __name__ == "__main__":
    main()
