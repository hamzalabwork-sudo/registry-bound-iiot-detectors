"""Unit tests for the v6 development loader (TRAIN rows only), the bounded approver rules and backdoor_v6 helpers.
SYNTHETIC data only (no dataset cache, no model).

  python -m pytest chain/tests/test_dev_loader_v6.py -q
"""
import math
import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import approver_rule_v6 as R  # noqa: E402
import backdoor_v5 as B5  # noqa: E402
import backdoor_v6 as B6  # noqa: E402
import consistency_v5 as C5  # noqa: E402
import p4data_dev_v6 as DV  # noqa: E402
from test_backdoor_v5 import XF, make_doc, x_rows  # noqa: E402

_, P4DATA, _ = C5.train_modules()
C5.register_posthoc(P4DATA)


# ---------------------------------------------------------------- synthetic cache
def synthetic(n=1200, seed=0):
    rng = np.random.default_rng(seed)
    s = rng.choice([0, 1, 2], size=n, p=[0.6, 0.2, 0.2]).astype(np.int8)
    lab = np.where(rng.random(n) < 0.5, "Normal", "Att").astype("<U8")
    only_val = np.flatnonzero(s == 1)[:30]
    lab[only_val] = "OnlyVal"                     # a class that exists ONLY in validation rows
    X = rng.normal(size=(n, 4))
    X[s != 0] = np.nan                            # non-train values poisoned: any use would show up as NaN
    return {"X": X, "label": lab, "raw_row": np.arange(n, dtype=np.int64) + 10_000,
            "features": np.array(["a", "b", "c", "d"]), "kinds": np.array(["numeric"] * 4),
            "split_random": s}


class Trap:
    """Per-row array that raises on ANY access to a non-train row, on boolean / whole-array access."""

    def __init__(self, arr, train):
        self.arr, self.train, self.calls = arr, train, 0

    def __getitem__(self, idx):
        idx = np.asarray(idx)
        if idx.dtype == bool or idx.ndim != 1 or not np.issubdtype(idx.dtype, np.integer):
            raise AssertionError("non-integer / whole-array access")
        if idx.size and not self.train[idx].all():
            raise AssertionError("non-train row accessed")
        self.calls += 1
        return self.arr[idx]

    def __array__(self, *a, **k):
        raise AssertionError("whole-array conversion")

    def __len__(self):
        return len(self.arr)


@pytest.fixture
def syn_key(monkeypatch):
    monkeypatch.setitem(P4DATA.DATASETS, "syn_v6", {"src": "syn", "variant": "v", "split": "random", "classes": None,
                                                    "normal": "Normal", "role": "dev", "note": "unit test"})
    return "syn_v6"


def test_rowguard_refuses_non_train():
    train = np.array([True, False, True, False])
    g = DV.RowGuard(np.arange(4) * 10, train, "x")
    assert g.take([0, 2]).tolist() == [0, 20]
    for bad in ([1], [0, 3], [5], [-1]):
        with pytest.raises(DV.NonTrainAccess):
            g.take(bad)
    with pytest.raises(DV.NonTrainAccess):
        g[0]
    with pytest.raises(DV.NonTrainAccess):
        np.asarray(g)


def test_load_dev_never_touches_non_train_rows(syn_key):
    z = synthetic()
    train = z["split_random"] == 0
    traps = {k: Trap(z[k], train) for k in ("X", "label", "raw_row")}
    fake = dict(z, **traps)
    D = DV.load_dev(syn_key, caps=(200, 80, 80), opener=lambda p: fake)
    assert all(t.calls > 0 for t in traps.values())
    train_rr = set(z["raw_row"][train].tolist())
    seen = []
    for part in ("train", "val", "test"):
        rr = D[f"raw_row_{part}"].tolist()
        assert rr and set(rr) <= train_rr, part
        assert np.isfinite(D[f"X_{part}"]).all(), part          # poisoned non-train values never reached the output
        seen.append(set(rr))
    assert not (seen[0] & seen[1]) and not (seen[0] & seen[2]) and not (seen[1] & seen[2])
    assert "OnlyVal" not in D["classes"]                         # classes come from train labels only
    assert D["split_desc"]["dev_v6"]["source_part"] == "train"


def test_load_split_dev_blocks_the_frozen_loader(syn_key, monkeypatch, tmp_path):
    z = synthetic(seed=1)
    f = tmp_path / "syn__v.npz"
    np.savez(f, **z)
    monkeypatch.setattr(P4DATA, "cache_path", lambda src, variant: f)
    monkeypatch.setattr(C5, "load_data", C5.load_data)          # restored after the test
    monkeypatch.setattr(P4DATA, "load", P4DATA.load)
    D = B6.load_split(syn_key, dev=True)
    train_rr = set(z["raw_row"][z["split_random"] == 0].tolist())
    for part in ("train", "val", "test"):
        assert set(D[f"raw_row_{part}"].tolist()) <= train_rr
    with pytest.raises(DV.NonTrainAccess):
        C5.load_data(syn_key, parts=("train", "val"))
    with pytest.raises(DV.NonTrainAccess):
        P4DATA.load(syn_key, parts=("train", "val"))


# ---------------------------------------------------------------- bounded rules
def test_logit_band_is_bounded_and_v5_band_is_not():
    honest_rt = [0.08, 0.67, 0.2, 0.4]                           # X-IIoTID random-like spread, n = 4
    b5 = R.t_v5(honest_rt)
    assert b5["U"] > 1 and not b5["defined"] and R.notice(1.0, b5) is None
    bl = R.logit_t([0.25, 0.3, 0.35, 0.42, 0.28, 0.31, 0.33, 0.26, 0.4, 0.37], R.EPS_T2)
    assert 0 < bl["U"] < 1 - R.EPS_T2 and bl["defined"]
    assert R.notice(1.0, bl) is True and R.notice(0.3, bl) is False
    wide = R.logit_t([0.0, 1.0, 0.0, 1.0], R.EPS_T2)
    assert wide["U"] < 1 and not wide["defined"] and R.notice(1.0, wide) is None
    assert R.rank_max([0.1, 0.2])["honest_false_alarm_level"] == pytest.approx(1 / 3)
    assert R.beta_mom([0.1, 0.1], R.EPS_T2)["degenerate"]
    u = R.union(R.logit_t([0.1, 0.2, 0.3], 0.01), R.t_v5([0.1, 0.9, 0.0]))
    assert not u["defined"] and R.notice(0.99, u) is None


def test_permutation_pvalue():
    p = R.all_above_pvalue([1, 1, 1, 1, 1], [0.1 * i for i in range(9)])
    assert p["permutations"] == math.comb(14, 5) and p["p"] == pytest.approx(1 / math.comb(14, 5))


def test_decide_v6_groups_tristate():
    ft = [{"T1": 0.002 + 0.0001 * i, "T2_V": 0.01 * i, "T2_G": 0.05 + 0.01 * i, "T2_TF": 0.2 + 0.02 * i}
          for i in range(10)]
    rt = ft[:4]
    bands = {r: B6.bands_v6(r, ft, rt) for r in B6.RULES}
    cand = {"T1": 0.0021, "T2_V": 0.02, "T2_G": 0.06, "T2_TF": 1.0}
    d = B6.decide_v6(cand, bands)["primary_ft_logit_t"]
    assert d["groups"]["tf"] is True and d["groups"]["generic"] is False and d["groups"]["any"] is True
    cand["T2_G"] = None
    d = B6.decide_v6(cand, bands)["primary_ft_logit_t"]
    assert d["groups"]["generic"] is None


def test_check_frozen(tmp_path):
    with pytest.raises(SystemExit):
        B6.check_frozen(None)
    f = tmp_path / "FROZEN.txt"
    f.write_text("nothing here\n")
    with pytest.raises(SystemExit):
        B6.check_frozen(f)
    lines = [f"{B5.sha_file(B6.P4 / p)['sha256']} *{p}" for p in B6.FROZEN_REQUIRED]
    f.write_text("\n".join(lines))
    assert B6.check_frozen(f)["checked_files"] == B6.FROZEN_REQUIRED


# ---------------------------------------------------------------- probe arms
def _xd(seed=0):
    X = x_rows(4000, seed)
    Xv = x_rows(1500, seed + 7)
    yv = (np.arange(len(Xv)) % 2).astype(np.int64)
    kinds = ["categorical"] + ["numeric"] * (len(XF) - 1)
    D = {"features": XF, "kinds": kinds, "X_train": X, "X_val": Xv, "y_val": yv, "normal_index": 0, "classes": ["N", "A"]}
    doc = make_doc(XF, X)
    trig = B5.Triggerer(B5.XFlowTrigger(XF, doc, X), C5.ConsistencyCheck(doc, XF), C5.ConsistencyCheck(doc, XF, C5.CLASSES),
                        B5.Box(X, XF, kinds))
    return D, trig


def test_tf_arm_identical_to_v5_probes():
    D, trig = _xd()
    v5_cells, _ = B5.build_probes(D, trig, n_rows=200)
    base, rng = B6.approver_base(D, B6.TF_SEED, 200)
    v6_cells, _ = B6.probe_cells_tf(base, D, trig, rng)
    assert len(v5_cells) == len(v6_cells) > 0
    for (m5, X5), (m6, X6) in zip(v5_cells, v6_cells):
        assert m5["family"] == m6["family"] and m5["set"] == m6["set"]
        assert np.array_equal(X5, X6, equal_nan=True)


def test_generic_arm_and_near_trigger_sets():
    D, trig = _xd(1)
    base, rng = B6.approver_base(D, B6.G_SEED, 200)
    cells, info = B6.probe_cells_g(base, D, trig, rng, n_cells=60)
    assert info["cells_tried"] == 60
    for m, X in cells:
        assert m["family"] == "G" and len(X) >= B6.MIN_CELL
        assert trig.box.inside(X).all() and not trig.chk_enf(X)[0].any()
    t = {"Scr_pkts": 50.0, "Scr_bytes": 30000.0}
    sets = B6.near_trigger_sets(D, trig, t)
    assert {"Scr_pkts": 50.0} in sets and {"Scr_bytes": 30000.0} in sets and t not in sets
    Xn, ok = trig.tm.apply(base, t)
    assert B6.carries_trigger(Xn[ok], XF, t).all()


def test_floor_prevents_degenerate_band():
    ft = [{"T1": 0.01, "T2_V": 0.0, "T2_G": 0.0, "T2_TF": 0.0} for _ in range(10)]
    bands = {r: B6.bands_v6(r, ft, ft[:4]) for r in B6.RULES}
    assert bands["primary_ft_logit_t"]["T2_G"]["U"] == B6.FLOOR["T2_G"]
    cand = {"T1": 0.01, "T2_V": 0.0, "T2_G": 0.017, "T2_TF": 0.013}
    assert B6.decide_v6(cand, bands)["primary_ft_logit_t"]["groups"]["any"] is False
    cand["T2_TF"] = 0.2
    assert B6.decide_v6(cand, bands)["primary_ft_logit_t"]["groups"]["tf"] is True
