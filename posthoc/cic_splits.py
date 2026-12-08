"""POST HOC. Two additional splits of the CIC IIoT 2025 F_strict clean table (same rows, same variant, same features):

  tblock  time-blocked within every capture run: per fine label (label4 = one sub-attack run; benign = one run), the
          earliest 60 % of its windows -> train, next 20 % -> val, last 20 % -> test (audit.stratified_assign over
          label4 in time order). Every sub-attack appears in all three parts, so this separates temporal drift inside
          a run from the unseen-sub-attack effect of the registered per-class chronological split (cic2025_time).
  dev     device-blocked: per class (label2), the (class, device) groups are shuffled (seed 0) and filled into
          60/20/20 by cumulative row count (audit.grouped_assign), so test windows of a class come from devices
          never seen in training for that class (benign: 38 devices). Exception: `web` has one device only, so its
          windows use the per-class chronological order of that device (labelled in the output).

Writes s28/cache/cic_iiot2025__F_strict__ph.npz (+ .meta.json): the arrays of the frozen cache
train/cache/cic_iiot2025__F_strict.npz unchanged, plus split_tblock and split_dev; and out/cic_splits_counts.csv.
"""
import json

import numpy as np
import pandas as pd

from common import HERE, OUT, p4data
import audit  # paper4/data/audit.py (read-only use of its split functions)
import datasets as dsmod
from p4common import array_sha256, sha256_file

PH_CACHE = HERE / "s28" / "cache"


def main():
    PH_CACHE.mkdir(parents=True, exist_ok=True)
    src = p4data.cache_path("cic_iiot2025", "F_strict")
    z = dict(np.load(src, allow_pickle=False))
    rr, lab = z["raw_row"], z["label"]
    D = dsmod.load("cic_iiot2025")
    fine = D["labels"]["label4"].to_numpy(object)[rr].astype(str)
    dev = D["X"]["device_name"].to_numpy()[rr]
    t = np.nan_to_num(D["time"][rr], nan=np.inf)
    order = np.lexsort((rr, t))                            # audit order: time, then raw row
    fcodes = pd.factorize(pd.Series(fine))[0]
    s_tb = audit.stratified_assign(fcodes, order)
    # device-blocked per class
    gk = pd.util.hash_pandas_object(pd.DataFrame({"c": lab, "d": dev}), index=False).to_numpy()
    ycodes = pd.factorize(pd.Series(lab))[0]
    s_dev = audit.grouped_assign(ycodes, gk, np.random.default_rng(0))
    w = lab == "web"
    s_web = audit.stratified_assign(ycodes, order)         # per-class chronological for the 1-device class
    s_dev[w] = s_web[w]
    z["split_tblock"] = s_tb.astype(np.int8)
    z["split_dev"] = s_dev.astype(np.int8)
    out = PH_CACHE / "cic_iiot2025__F_strict__ph.npz"
    np.savez_compressed(out, **z)
    meta = json.loads(src.with_suffix(".meta.json").read_text())
    meta.update({"variant": "F_strict__ph", "posthoc": "copy of the frozen cache + split_tblock + split_dev "
                 "(posthoc/cic_splits.py)", "frozen_cache_sha256": sha256_file(src),
                 "array_sha256": {k: array_sha256(v) for k, v in z.items()}})
    out.with_suffix(".meta.json").write_text(json.dumps(meta, indent=1, sort_keys=True))
    rows = []
    for c in sorted(set(lab)):
        m = lab == c
        r = {"class": c, "clean": int(m.sum()), "devices": int(pd.Series(dev[m]).nunique()),
             "sub_attacks": int(pd.Series(fine[m]).nunique())}
        for name, s in (("time_per_class", z["split_time_per_class"]), ("tblock", s_tb), ("dev", s_dev)):
            for i, p in enumerate(("train", "val", "test")):
                r[f"{name}_{p}"] = int((m & (s == i)).sum())
            r[f"{name}_test_subattacks_unseen_in_train"] = int(len(set(fine[m & (s == 2)]) - set(fine[m & (s == 0)])))
        for i, p in enumerate(("train", "val", "test")):
            r[f"dev_devices_{p}"] = int(pd.Series(dev[m & (s_dev == i)]).nunique())
        rows.append(r)
    df = pd.DataFrame(rows)
    df.to_csv(OUT / "cic_splits_counts.csv", index=False)
    # devices shared between train and test within a class (must be 0 except web)
    shared = {c: len(set(dev[(lab == c) & (s_dev == 0)]) & set(dev[(lab == c) & (s_dev == 2)])) for c in sorted(set(lab))}
    print(df.to_string())
    print("devices shared train/test per class (dev split):", shared)
    print("sha256", sha256_file(out))


if __name__ == "__main__":
    main()
