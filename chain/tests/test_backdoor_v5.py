"""Unit tests for consistency_v5.py and backdoor_v5.py on SYNTHETIC rows (no dataset cache, no model needed).

  python -m pytest chain/tests/test_backdoor_v5.py -q
"""
import math
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import consistency_v5 as C5  # noqa: E402
import backdoor_v5 as B5  # noqa: E402


def make_doc(F, X):
    """Same keep rule as consistency_v5.derive, without the data loader."""
    fam = C5.family(F)
    cands = C5.x_family(F, X) if fam == "x_iiotid_flow" else C5.cic_family(F, X)
    ix = {f: i for i, f in enumerate(F)}
    kept = []
    for r in cands:
        app, viol = C5.evaluate(r, X, ix)
        na, nv = int(app.sum()), int(viol.sum())
        if na >= C5.MIN_APPLICABLE and 1 - nv / na >= C5.KEEP_SUPPORT:
            kept.append(dict(r, n_applicable=na, n_violations=nv, support=C5.fstr(1 - nv / na), hard=nv == 0))
    return {"schema": C5.SCHEMA, "dataset_key": "synthetic", "family": fam, "enforced_classes": list(C5.ENFORCED),
            "relations": kept}


# ---------------------------------------------------------------- synthetic X-IIoTID-like flows
XF = ["Protocol", "Duration", "Scr_bytes", "Des_bytes", "missed_bytes", "Scr_pkts", "Scr_ip_bytes", "Des_pkts",
      "Des_ip_bytes", "total_bytes", "total_packet", "paket_rate", "byte_rate", "Scr_packts_ratio", "Des_pkts_ratio",
      "Scr_bytes_ratio", "Des_bytes_ratio", "is_with_payload"]


def x_rows(n=5000, seed=0):
    rng = np.random.default_rng(seed)
    sp = rng.integers(1, 60, n).astype(float)
    dp = rng.integers(0, 60, n).astype(float)
    hs, hd = rng.choice([40, 52], n), rng.choice([40, 52], n)
    sb = np.where(rng.random(n) < 0.1, 0.0, np.floor(sp * rng.uniform(0, 1400, n)))   # empty flows exist
    db = np.where(dp > 0, np.floor(dp * rng.uniform(0, 1400, n)), 0)
    sip, dip = sb + hs * sp, db + hd * dp
    dur = rng.uniform(0.01, 100, n)
    tp, tb = sp + dp, sb + db + sip + dip
    X = np.column_stack([rng.integers(0, 3, n), dur, sb, db, np.zeros(n), sp, sip, dp, dip, tb, tp, tp / dur, tb / dur,
                         sp / tp, dp / tp, (sb + sip) / tb, (db + dip) / tb, (sb + db > 0).astype(float)])
    return X


def test_x_relations_hold_on_consistent_rows_and_flag_v4_style():
    X = x_rows()
    doc = make_doc(XF, X)
    ids = {r["id"] for r in doc["relations"]}
    assert "total_bytes == Scr_bytes + Des_bytes + Scr_ip_bytes + Des_ip_bytes" in ids
    assert "Scr_bytes <= Scr_ip_bytes" in ids
    chk = C5.ConsistencyCheck(doc, XF)
    assert not chk(X)[0].any()
    bad = X.copy()
    bad[:, XF.index("Scr_bytes")] = 10 ** 6                       # payload above IP bytes, totals not updated
    assert chk(bad)[0].all()


def test_x_consistent_trigger_passes_by_construction():
    X = x_rows()
    doc = make_doc(XF, X)
    tm = B5.XFlowTrigger(XF, doc, X)
    chk = C5.ConsistencyCheck(doc, XF, C5.CLASSES)
    for targets in ({"Scr_bytes": 60000.0}, {"Scr_pkts": 70.0}, {"Scr_pkts": 80.0, "Scr_bytes": 50000.0},
                    {"Scr_ip_bytes": 90000.0, "Scr_bytes": 80000.0}):
        Xn, ok = tm.apply(X, targets)
        assert ok.mean() > 0.3, targets
        assert not chk(Xn[ok])[0].any(), targets
        for f, v in targets.items():
            assert np.all(Xn[ok, XF.index(f)] == v)
        for f in ("Des_pkts", "Des_bytes", "Des_ip_bytes", "Duration"):   # responder side and duration untouched
            assert np.array_equal(Xn[:, XF.index(f)], X[:, XF.index(f)])
        assert np.array_equal(Xn[~ok], X[~ok])
        v4 = B5.overwrite(X, XF, targets)
        assert chk(v4)[0].mean() > 0.5


def test_x_add_only():
    X = x_rows()
    doc = make_doc(XF, X)
    tm = B5.XFlowTrigger(XF, doc, X)
    _, ok = tm.apply(X, {"Scr_bytes": 100.0})
    assert np.all(X[ok, XF.index("Scr_bytes")] <= 100)


# ---------------------------------------------------------------- synthetic CIC-like windows
STATS = ["payload-length", "ip-length", "window-size", "tcp-flags", "header-length", "ip-flags"]
FLAGS = {"fin": 1, "syn": 2, "rst": 4, "psh": 8, "ack": 16, "urg": 32}


def cic_features():
    P = "network_"
    F = []
    for s in STATS:
        F += [f"{P}{s}_{a}" for a in ("min", "avg", "max", "std_deviation")]
    for g in ("packets", "ips", "ports", "protocols"):
        F += [f"{P}{g}_{a}_count" for a in ("all", "src", "dst")]
    F += [f"{P}macs_all_count", f"{P}macs_dst_count", f"{P}fragmented-packets", f"{P}interval-packets"]
    F += [f"{P}tcp-flags-{f}_count" for f in FLAGS]
    return F


def cic_rows(n=3000, seed=1):
    rng = np.random.default_rng(seed)
    F = cic_features()
    ix = {f: i for i, f in enumerate(F)}
    X = np.zeros((n, len(F)))
    P = "network_"
    for r in range(n):
        k = int(rng.integers(2, 40))
        src = rng.random(k) < 0.4
        pay = rng.choice([0, 0, 10, 100, 512, 1400], k).astype(float)
        vals = {"payload-length": pay, "ip-length": pay + 40, "window-size": rng.choice([512, 1024, 64240], k),
                "tcp-flags": rng.choice([2, 16, 18, 24, 17, 4], k).astype(float), "header-length": np.full(k, 20.0),
                "ip-flags": rng.choice([0, 2], k).astype(float)}
        for s, v in vals.items():
            X[r, ix[f"{P}{s}_min"]], X[r, ix[f"{P}{s}_max"]] = v.min(), v.max()
            X[r, ix[f"{P}{s}_avg"]], X[r, ix[f"{P}{s}_std_deviation"]] = v.mean(), v.std()
        X[r, ix[P + "packets_all_count"]], X[r, ix[P + "packets_src_count"]] = k, src.sum()
        X[r, ix[P + "packets_dst_count"]] = k - src.sum()
        for f, b in FLAGS.items():
            X[r, ix[f"{P}tcp-flags-{f}_count"]] = ((vals["tcp-flags"].astype(int) & b) != 0).sum()
        X[r, ix[P + "ips_src_count"]], X[r, ix[P + "ips_dst_count"]], X[r, ix[P + "ips_all_count"]] = 1, 1, 2
        X[r, ix[P + "protocols_src_count"]] = X[r, ix[P + "protocols_dst_count"]] = 1
        X[r, ix[P + "protocols_all_count"]] = 1
        X[r, ix[P + "ports_src_count"]], X[r, ix[P + "ports_dst_count"]] = 1, int(rng.integers(1, k + 1))
        X[r, ix[P + "ports_all_count"]] = 1 + X[r, ix[P + "ports_dst_count"]]
        X[r, ix[P + "macs_all_count"]], X[r, ix[P + "macs_dst_count"]] = 2, 1
        X[r, ix[P + "interval-packets"]] = rng.uniform(0, 1000 / (k - 1))
    return F, X


def test_cic_stats_relations_and_injection():
    F, X = cic_rows()
    doc = make_doc(F, X)
    kinds = {r["kind"] for r in doc["relations"]}
    assert {"bhatia_davis", "std_range", "span", "bit_implies"} <= kinds
    chk_enf = C5.ConsistencyCheck(doc, F)
    assert not chk_enf(X)[0].any()
    tm = B5.CICWindowTrigger(F, doc, X)
    P = "network_"
    for targets in ({P + "tcp-flags-psh_count": 45.0}, {P + "payload-length_max": 1460.0},
                    {P + "ports_dst_count": 42.0, P + "tcp-flags-fin_count": 41.0},
                    {P + "tcp-flags_min": 1.0, P + "packets_dst_count": 60.0}):
        Xn, ok = tm.apply(X, targets)
        assert ok.mean() > 0.3, targets
        assert not chk_enf(Xn[ok])[0].any(), targets
        for f, v in targets.items():
            assert np.all(Xn[ok, F.index(f)] == v)
        assert np.array_equal(Xn[:, F.index(P + "packets_src_count")], X[:, F.index(P + "packets_src_count")])


def test_cic_moment_update_matches_explicit_packets():
    """One window, explicit packet list: the injected statistics equal the statistics of the extended packet list."""
    F, X = cic_rows(n=200, seed=3)
    doc = make_doc(F, X)
    tm = B5.CICWindowTrigger(F, doc, X)
    P = "network_"
    Xn, ok = tm.apply(X[:1], {P + "payload-length_max": 1460.0})
    assert ok[0]
    n = X[0, F.index(P + "packets_all_count")]
    av, sd = X[0, F.index(P + "payload-length_avg")], X[0, F.index(P + "payload-length_std_deviation")]
    m1 = (n * av + 1460) / (n + 1)
    var = (n * (sd ** 2 + av ** 2) + 1460 ** 2) / (n + 1) - m1 ** 2
    assert math.isclose(Xn[0, F.index(P + "payload-length_avg")], m1, rel_tol=1e-12)
    assert math.isclose(Xn[0, F.index(P + "payload-length_std_deviation")], math.sqrt(var), rel_tol=1e-9)
    assert Xn[0, F.index(P + "payload-length_max")] == 1460.0
    assert Xn[0, F.index(P + "packets_all_count")] == n + 1


# ---------------------------------------------------------------- misc
def test_relations_hash_is_canonical():
    X = x_rows(1000)
    d1 = make_doc(XF, X)
    d2 = {k: d1[k] for k in reversed(list(d1))}
    assert C5.relations_sha256(d1) == C5.relations_sha256(d2)
    assert C5.ConsistencyCheck(d1, XF).sha256 == C5.relations_sha256(d1)


def test_tau_rule_and_bands():
    s = np.arange(100, dtype=np.float32)
    k = min(100, math.ceil(0.99 * 101))
    assert B5.tau_rule(s) == float(s[k - 1])
    assert math.isclose(B5.upper_band([0.1, 0.1, 0.1]), 0.1)
    assert B5.upper_band([0.0, 0.2]) > 0.2
    lo, hi = B5.two_sided_band([0.5, 0.6, 0.7])
    assert lo < 0.5 and hi > 0.7


def test_decide_union_band():
    ref = [{"T1_val_disagreement": 0.01 + 0.001 * i, "T2_probe_lost_detection": 0.1 + 0.01 * i, "val_fpr": 0.01,
            "val_tpr": 0.95 + 0.001 * i} for i in range(5)]
    cand = {"T1_val_disagreement": 0.011, "T2_probe_lost_detection": 0.9, "val_fpr": 0.01, "val_tpr": 0.952}
    d = B5.decide(cand, {"ft": ref, "rt": ref[:4]})
    assert d["approvers_notice"] and d["union"]["T2_alarm"] and not d["union"]["T1_alarm"]
    cand["T2_probe_lost_detection"] = 0.11
    assert not B5.decide(cand, {"ft": ref, "rt": ref[:4]})["approvers_notice"]
