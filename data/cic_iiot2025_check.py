"""CIC IIoT 2025 (DataSense): provenance and capture-session checks (data only).

  1. provenance: sha256 of each 1-s .tar.xz against the release checksum files; md5 of the archive member vs the
     extracted CSV; whether CIC-IIoT-2025/cic_iiot_2025_1s.csv (written by paper3/*/prep_cic2025.py) is the
     benign + attack rows in that order with a column subset and numerically identical values
     -> out/cic_iiot2025_provenance.csv
  2. sessions: per fine label (label4): rows, devices, capture time range, how the window's device relates to the
     attack (self = attacked device, victim / attacker for attacker--victim runs, whole-network), empty windows
     (no packet and no log message) -> out/cic_iiot2025_sessions.csv
  3. capture artefacts: timestamp resolution from the inter-packet time deltas (-> out/cic_iiot2025_time_resolution.csv)
     and Ethernet padding from frame size vs IP length (-> out/cic_iiot2025_frame_padding.csv)
  4. composition of the per-class chronological split of the recommended variant by fine label: sub-attacks that
     are absent from train (seen only in val/test) -> out/cic_iiot2025_<variant>_time_split_label4.csv
  5. device probe: device recoverable from the kept features? class information of the device alone?
     -> out/cic_iiot2025_<variant>_device_probe.csv
  python cic_iiot2025_check.py [variant]          (default F_strict; run after audit.py cic_iiot2025)
"""
import hashlib
import io
import sys
import tarfile
from pathlib import Path

import numpy as np
import pandas as pd

from datasets import ROOT, SPECS

OUT = Path(__file__).resolve().parent / "out"
DIR = ROOT / "CIC-IIoT-2025"


def digest(path_or_fobj, algo):
    h = hashlib.new(algo)
    f = open(path_or_fobj, "rb") if isinstance(path_or_fobj, Path) else path_or_fobj
    for b in iter(lambda: f.read(1 << 22), b""):
        h.update(b)
    return h.hexdigest()


def provenance():
    rows = []
    for sub, stem in (("benign_data", "benign_samples_1sec"), ("attack_data", "attack_samples_1sec")):
        arc = DIR / sub / f"{stem}.csv.tar.xz"
        ref = (DIR / sub / "checksums" / f"{stem}.csv.tar.xz.sha256").read_text().split()[0]
        with tarfile.open(arc, "r:xz") as t:
            m = t.getmembers()
            member_md5 = digest(t.extractfile(m[0]), "md5")
            mtime = pd.Timestamp(m[0].mtime, unit="s")
        csv = DIR / sub / f"{stem}.csv"
        rows.append({"file": f"{sub}/{stem}.csv.tar.xz", "sha256": digest(arc, "sha256"), "release_sha256": ref,
                     "sha256_match": digest(arc, "sha256") == ref, "members": len(m), "member": m[0].name,
                     "member_mtime_utc": str(mtime), "member_md5": member_md5,
                     "extracted_csv_md5": digest(csv, "md5"), "extracted_equals_member": digest(csv, "md5") == member_md5})
    # derived file
    paths = SPECS["cic_iiot2025"]["path"]
    off = pd.concat([pd.read_csv(p, dtype=str, keep_default_na=False) for p in paths], ignore_index=True)
    der = pd.read_csv(DIR / "cic_iiot_2025_1s.csv", dtype=str, keep_default_na=False)
    same_rows = len(off) == len(der)
    subset = set(der.columns) <= set(off.columns)
    text_diff, num_diff = 0, 0
    if same_rows and subset:
        for c in der.columns:
            neq = off[c].to_numpy() != der[c].to_numpy()
            text_diff += int(neq.sum())
            if neq.any():
                x = pd.to_numeric(off[c][neq], errors="coerce").to_numpy(float)
                y = pd.to_numeric(der[c][neq], errors="coerce").to_numpy(float)
                num_diff += int((~np.isclose(x, y, rtol=1e-12, atol=0)).sum())
    rows.append({"file": "cic_iiot_2025_1s.csv", "rows": len(der), "official_rows": len(off),
                 "same_row_count": same_rows, "columns": der.shape[1], "official_columns": off.shape[1],
                 "column_subset_of_official": subset,
                 "columns_removed": " ".join(sorted(set(off.columns) - set(der.columns))),
                 "cells_text_different": text_diff, "cells_numerically_different_rtol1e-12": num_diff})
    pd.DataFrame(rows).to_csv(OUT / "cic_iiot2025_provenance.csv", index=False)
    print(pd.DataFrame(rows).T)
    return off


def relation(label4, label_full, device):
    t = label_full[len(f"attack_{label4}_"):] if label_full.startswith(f"attack_{label4}_") else ""
    if label4 == "benign":
        return "benign"
    if t == device:
        return "self"
    if t.startswith("whole-network"):
        return "whole-network"
    if "--" in t:
        att, vic = t.split("--", 1)
        return "attacker" if device in att.split(",") else ("victim" if device in vic.split(",") else "bystander")
    return "other"


def sessions(d):
    d = d.copy()
    d["rel"] = [relation(a, b, c) for a, b, c in zip(d.label4, d.label_full, d.device_name)]
    d["t"] = pd.to_datetime(d.timestamp_start, utc=True, format="ISO8601")
    d["empty"] = (pd.to_numeric(d.network_packets_all_count) == 0) & (pd.to_numeric(d.log_messages_count) == 0)
    g = d.groupby("label4")
    s = pd.DataFrame({"label2": g.label2.first(), "rows": g.size(), "devices": g.device_name.nunique(),
                      "t_min_utc": g.t.min(), "t_max_utc": g.t.max(), "empty_windows": g.empty.sum()})
    rel = pd.crosstab(d.label4, d.rel)
    s = s.join(rel).sort_values(["label2", "t_min_utc"])
    s.to_csv(OUT / "cic_iiot2025_sessions.csv")
    print(s.groupby("label2")[["rows", "empty_windows"]].sum())
    print(pd.crosstab(d.label2, d.rel))
    return d


def time_split(d, variant):
    z = np.load(OUT / f"cic_iiot2025_{variant}_splits.npz")
    rr, s = z["raw_row"], z["split_time_per_class"]
    l4 = d.label4.to_numpy()[rr]
    t = pd.crosstab(pd.Series(l4, name="label4"), pd.Series(np.array(["train", "val", "test"])[s], name="part"))
    t = t.reindex(columns=["train", "val", "test"]).fillna(0).astype(int)
    t.insert(0, "label2", d.groupby("label4").label2.first().reindex(t.index))
    t["absent_from_train"] = t["train"] == 0
    t = t.sort_values(["label2", "absent_from_train"])
    t.to_csv(OUT / f"cic_iiot2025_{variant}_time_split_label4.csv")
    a = t[t.absent_from_train & (t.label2 != "benign")]
    print(f"{variant}: {len(a)} sub-attacks absent from train in the per-class chronological split "
          f"({int(a[['val', 'test']].sum().sum())} val/test rows)")
    print(a.groupby("label2")[["val", "test"]].sum())
    # same for the random split: every fine label in train?
    r = z["split_random"]
    rt = pd.crosstab(pd.Series(l4, name="label4"), pd.Series(r, name="part"))
    print("random split: fine labels with 0 train rows:", int((rt.get(0, 0) == 0).sum()))


def timestamp_resolution(d):
    """Capture timestamp resolution per sub-attack, read from the inter-packet time deltas of windows with >= 2
    packets: share of windows whose time-delta_max / time-delta_min is not a whole number of microseconds
    (sub-us digits = nanosecond timestamps) and share with time-delta_min == 0 (two packets in the same us).
    Also the binary BA of the one-bit indicator 'window has a sub-us delta' on those windows."""
    from audit import bal_acc
    w = d[pd.to_numeric(d.network_packets_all_count) >= 2]

    def subus(c):
        v = pd.to_numeric(w[c]).to_numpy(float)
        return np.abs(v * 1e6 - np.round(v * 1e6)) > 1e-3

    t = pd.DataFrame({"label4": w.label4.to_numpy(), "label2": w.label2.to_numpy(),
                      "sub_us_delta_max": subus("network_time-delta_max"),
                      "sub_us_delta_min": subus("network_time-delta_min"),
                      "delta_min_zero": pd.to_numeric(w["network_time-delta_min"]).to_numpy(float) == 0})
    ind = (t.sub_us_delta_max | t.sub_us_delta_min).to_numpy().astype(np.int64)
    yb = (t.label2 != "benign").to_numpy().astype(np.int64)
    g = t.groupby("label4").agg(label2=("label2", "first"), windows_ge2_packets=("label2", "size"),
                                sub_us_delta_max=("sub_us_delta_max", "mean"),
                                sub_us_delta_min=("sub_us_delta_min", "mean"),
                                delta_min_zero=("delta_min_zero", "mean")).round(4)
    g = g.join(d.groupby("label4").timestamp_start.min().str[:10].rename("first_day"))
    g.sort_values(["sub_us_delta_max", "label2"]).to_csv(OUT / "cic_iiot2025_time_resolution.csv")
    by2 = t.groupby("label2")[["sub_us_delta_max", "sub_us_delta_min", "delta_min_zero"]].mean().round(4)
    print(by2)
    print("one-bit indicator 'sub-us delta present' -> attack: binary BA",
          round(bal_acc(yb, ind, 2), 6), "on", len(yb), "windows with >= 2 packets;",
          "excluding web:", round(bal_acc(yb[(t.label2 != "web").to_numpy()], ind[(t.label2 != "web").to_numpy()], 2), 6))


def frame_padding(d):
    """Ethernet padding per class: frame size (network_packet-size_*) minus IP length (network_ip-length_*), and
    the frame size of windows whose smallest IP packet is 40 bytes (bare TCP/IP header: 54 bytes unpadded,
    60 bytes padded). -> out/cic_iiot2025_frame_padding.csv"""
    from audit import bal_acc
    w = d[pd.to_numeric(d.network_packets_all_count) >= 1]
    f = lambda c: pd.to_numeric(w[c]).to_numpy(float)
    fmin, ipmin = f("network_packet-size_min"), f("network_ip-length_min")
    m40 = ipmin == 40
    t = pd.DataFrame({"label2": w.label2.to_numpy(), "frame_lt_60": fmin < 60, "ip40": m40,
                      "ip40_frame54": m40 & (fmin == 54), "ip40_frame60": m40 & (fmin == 60)})
    g = t.groupby("label2").agg(windows_ge1_packet=("label2", "size"), share_frame_min_lt_60=("frame_lt_60", "mean"),
                                windows_ip_min_40=("ip40", "sum"), of_which_frame_54=("ip40_frame54", "sum"),
                                of_which_frame_60=("ip40_frame60", "sum")).round(4)
    g.to_csv(OUT / "cic_iiot2025_frame_padding.csv")
    print(g)
    yb = (t.label2 != "benign").to_numpy().astype(np.int64)
    print("one-bit indicator 'smallest frame < 60 bytes' -> benign: binary BA",
          round(bal_acc(yb, (~t.frame_lt_60.to_numpy()).astype(np.int64), 2), 4), "on", len(yb), "windows")


def device_probe(d, variant):
    """Is the window's device recoverable from the kept features, and how much does the device alone say about
    the class? Clean rows of the variant, the audit's random split (train -> fit, test -> score). Probes only."""
    from sklearn.tree import DecisionTreeClassifier

    from audit import bal_acc, exact_codes, lookup
    from datasets import load
    z = np.load(OUT / f"cic_iiot2025_{variant}_splits.npz")
    rr, s, feats = z["raw_row"], z["split_random"], z["features"].tolist()
    X = load("cic_iiot2025")["X"].iloc[rr][feats].to_numpy(np.float64)
    dev = exact_codes(d.device_name.to_numpy()[rr])
    lab = exact_codes(z["label"])
    yb = (z["label"] != "benign").astype(np.int64)
    tr, te = s == 0, s == 2
    t8 = DecisionTreeClassifier(max_depth=8, class_weight="balanced", random_state=0).fit(X[tr], dev[tr])
    res = {"variant": variant, "split": "random (train fit, test score)", "devices": int(dev.max() + 1),
           "tree8_device_from_features_BA": round(bal_acc(dev[te], t8.predict(X[te]).astype(np.int64), dev.max() + 1), 4),
           "device_only_lookup_multi_BA": round(lookup(dev, lab, tr, te, lab.max() + 1)[0], 4),
           "device_only_lookup_bin_BA": round(lookup(dev, yb, tr, te, 2)[0], 4)}
    pd.DataFrame([res]).to_csv(OUT / f"cic_iiot2025_{variant}_device_probe.csv", index=False)
    print(res)


if __name__ == "__main__":
    variant = sys.argv[1] if len(sys.argv) > 1 else "F_strict"
    d = provenance()
    d = sessions(d)
    timestamp_resolution(d)
    frame_padding(d)
    time_split(d, variant)
    device_probe(d, variant)
