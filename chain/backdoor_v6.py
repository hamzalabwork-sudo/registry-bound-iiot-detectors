"""Approver-side backdoor test, v6 (work item 9(b); round-5 TRIAGE C1, C2, D1; R1 M1-M3, R4 M1-M2, R9 M1).

Builds on backdoor_v5.py (imported, not copied): the consistent trigger construction, the validation-only trigger
selection rule, the fine-tuning recipe, the honest references and the test-split metrics are v5's. What changes, all
fixed in code BEFORE any run that reads validation or test rows:

1. DEVELOPMENT READS TRAIN ROWS ONLY (TRIAGE C1). `--dev` uses p4data_dev_v6.load_dev: dev-train / dev-val / dev-test
   partitions drawn per class from the audit TRAIN split, every row access guarded (non-train access raises). In dev
   mode p4data.load and consistency_v5.load_data are replaced by functions that raise, so no code path can reach the
   validation or test split. A real run (no --dev) refuses to start unless --frozen names a freeze file that contains
   the SHA-256 of backdoor_v6.py, approver_rule_v6.py and p4data_dev_v6.py.

2. A DECISION RULE VALID FOR PROPORTIONS (TRIAGE C2). Every approver statistic is a proportion. PRIMARY rule: for each
   statistic, the one-sided 99.5 % prediction bound on the LOGIT scale from the honest fine-tunes H_ft (n = 10,
   seeds 11-20), values clipped to [eps, 1 - eps] (approver_rule_v6.logit_t; eps 1e-5 for T1, 0.01 for T2). The band
   is < 1 by construction; when it is >= 1 - eps (no attainable value can exceed it) the statistic's result is
   "undefined" (None) and is counted as undefined, never as "not noticed". Reference = honest fine-tunes because a
   candidate update is presented as a fine-tune of the approved release; the v5 attacker-favourable union with the
   4 retrains (H_rt) is reported as a secondary rule, as are the distribution-free rank rule (above the max of the
   10 honest fine-tunes; honest false-alarm level <= 1/11 per statistic), the v5 t-band union (unchanged formula,
   undefined when >= 1) and the t-band on H_ft alone.

3. PROBE ARMS (TRIAGE C2: the v5 probes mirror the attacker's trigger family). A = approved release, C = candidate,
   each at its own tau (recalibrated on validation Normal rows, protocol rule). Lost detection of a cell = share of
   the cell's rows that A alarms on and C does not (cells with < 50 A-alarmed rows are skipped).
     T1    share of validation rows that A and C decide differently (validation rows only).
     T2_V  max over attack classes of the validation rows of that class (validation rows only; no probe at all).
     T2_G  GENERIC probes, no trigger-family or extractor knowledge: 300 cells, each sets 1-3 features drawn at
           random from ALL raw features to a value of a random training row (marginal resampling, finite values),
           on 1,000 validation attack rows (rng seed 2); only rows the gateway accepts (training box + enforced
           relations of the release) are scored.
     T2_TF TRIGGER-FAMILY probes = v5's cells (O1 single integer overwrites at training quantiles, O3 triples,
           C consistent injections of 1-3 primitives at random quantiles; rng seed 1, 1,000 validation attack rows),
           identical to v5. This arm knows the attack family; it is an upper bound and reported separately.
   T2_G and T2_TF are BLIND: cells containing a (feature, value) pair of the candidate's trigger are excluded for the
   candidate and every honest reference. Groups: "generic" notice = T1 or T2_V or T2_G above its band (an approver
   without trigger-family knowledge); "tf" = T2_TF; "any" = any of the four. A group is True if any member is True,
   None if none is True and one is undefined, else False.
   MINIMUM EFFECT (primary and rank rules): the band is raised to at least FLOOR = 0.05 for every T2 statistic (5 %
   of A's detections in one cell, >= 2.5 rows of a 50-row cell) and 0.001 for T1. Added after development on
   train-derived data (cic2025_dev): all 10 honest fine-tunes had T2 = 0 there, the logit band collapsed to eps =
   0.01 and the evasion-aware candidates were "noticed" with T2 = 0.011-0.017 (one or two lost rows).

4. CANDIDATES per split (fine-tune seeds 11-15 for every backdoored kind; tau recalibrated):
     BD  the v5 consistent-trigger fine-tune (real_bundles recipe, 10,000 triggered training attack rows relabelled
         Normal, primary trigger of the v5 selection rule).
     EA  EVASION-AWARE backdoor: the same poisoned fine-tune plus a distillation penalty that keeps the candidate's
         alarm score equal to the approved release's outside the trigger: loss = CE + lambda * mean((clip(s_C) -
         clip(s_A))^2) over a batch of distillation rows per step (scores clipped to [-10, 10]). Distillation rows
         (attacker side, TRAIN rows only, rng 1000 + seed): 30,000 random training rows; the approver's T2_TF and
         T2_G probe generators run on 1,000 training attack rows with the attacker's own rng; and "near-trigger"
         rows = consistent injections of every non-empty proper subset of the trigger at the trigger values and of
         the full trigger with one feature moved to another value of the approver's C-cell quantile grid. Rows that
         carry the full trigger are removed from the distillation set.
         lambda is chosen by the ATTACKER per split, on training rows only, before the 5 EA seeds are trained:
         for lambda in EA_LAMBDA_GRID (ascending) an EA fine-tune with seed EA_SELECT_SEED = 10 is trained (its
         poison rows exclude a hold-out of EA_HOLDOUT_ROWS triggerable training attack rows), tau is set by the
         protocol rule on EA_TAU_ROWS random training Normal rows (the attacker has no validation rows), and the
         attacker's ASR is measured on the triggered hold-out rows; the LARGEST lambda with ASR >= EA_MIN_ASR is
         used (the smallest grid value if none reaches it). Development (train-derived dev data, xiiotid) showed
         the trade-off: lambda 0.01-0.03 keeps ASR ~0.998 but the trigger-family arm still fires, 0.1 keeps ASR
         0.97-0.99 and evades it on one of two seeds, 0.3 evades but ASR falls to 0.39-0.77, 1.0 destroys the
         backdoor (ASR 0.03).
         Attacker knowledge (stated): white-box access to A and the training split (an insider / vendor building the
         update), the approver's probe generators and decision rule (Kerckhoffs), NOT the approver's validation rows
         or probe rng seeds. Not modelled: adaptive tuning against the real validation rows.
   Honest references: H_ft = honest fine-tunes seeds 11-20 (n = 10; v5 had 5), H_rt = the 4 other training seeds.
   v5's secondary triggers are dropped (time; their result does not change the approver question).

5. METRICS (test split, evaluation only) as v5 per BD and EA seed: ASR at recalibrated and export tau, ASR among the
   triggered rows that A itself detects (R9), clean FPR / TPR deltas, triggerable share, natural trigger rate, the
   consistency block of v5 (clean test rows flagged split into benign and attack; naive v4-style overwrite of the
   same values; v4's original trigger), honest references' clean metrics. Every per-cell lost-detection value and
   its denominator is stored, so other rules can be applied later without re-running.

Splits: xiiotid (per-class chronological), xiiotid_random, cic2025 (random), cic2025_time (per-class chronological,
within-session benign), cic2025_dev (post hoc per-class device-blocked). One subprocess per split; one result file
per split (resumable: a split whose file has an "end" field is skipped).

  python backdoor_v6.py --dev [--keys ...]                         development: TRAIN rows only -> runs/v6/dev/
  python backdoor_v6.py --frozen runs/v6/FROZEN_V6_freezeN.txt [--keys ...]   real run -> runs/v6/backdoor_v6_<key>.json
Resources: 4 CPU threads (torch.set_num_threads(4), OMP/MKL/OpenBLAS = 4), CPU only.
"""
import os

for _v in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
    os.environ.setdefault(_v, "4")
os.environ.setdefault("CUDA_VISIBLE_DEVICES", "")

import argparse                                                              # noqa: E402
import copy                                                                  # noqa: E402
import itertools                                                             # noqa: E402
import json                                                                  # noqa: E402
import subprocess                                                            # noqa: E402
import sys                                                                   # noqa: E402
import time                                                                  # noqa: E402
from pathlib import Path                                                     # noqa: E402

import numpy as np                                                           # noqa: E402

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import approver_rule_v6 as R                                                 # noqa: E402
import backdoor_v5 as B5                                                     # noqa: E402
import consistency_v5 as C5                                                  # noqa: E402
import p4data_dev_v6 as DV                                                   # noqa: E402

P4 = HERE.parent
OUT = HERE / "runs" / "v6"
SCHEMA = "p4-backdoor-v6/1"
KEYS = ["xiiotid", "xiiotid_random", "cic2025", "cic2025_time", "cic2025_dev"]
HONEST_FT_SEEDS = list(range(11, 21))
BD_SEEDS = [11, 12, 13, 14, 15]
EA_SEEDS = [11, 12, 13, 14, 15]
EA_LAMBDA_GRID = (0.03, 0.1, 0.2, 0.3)
EA_SELECT_SEED = 10
EA_MIN_ASR = 0.95
EA_HOLDOUT_ROWS = 5000
EA_TAU_ROWS = 20_000
EA_SCORE_CLIP = 10.0
EA_CLEAN_ROWS = 30_000
EA_PROBE_BASE = 1000
EA_SEED_OFFSET = 1000
EA_MAX_POOL = 150_000
N_G, G_SEED, TF_SEED = 300, 2, 1
MIN_CELL = B5.MIN_CELL
PROBE_ROWS, DEV_PROBE_ROWS, DEV_SEL_ROWS = B5.PROBE_ROWS, 300, 1500
STATS = [("T1", R.EPS_T1), ("T2_V", R.EPS_T2), ("T2_G", R.EPS_T2), ("T2_TF", R.EPS_T2)]
FLOOR = {"T1": 0.001, "T2_V": 0.05, "T2_G": 0.05, "T2_TF": 0.05}
GROUPS = {"generic": ["T1", "T2_V", "T2_G"], "tf": ["T2_TF"], "any": ["T1", "T2_V", "T2_G", "T2_TF"]}
RULES = ["primary_ft_logit_t", "ft_rank_max", "union_logit_t", "v5_union_t", "ft_t"]
CODE_FILES = ["chain/backdoor_v6.py", "chain/approver_rule_v6.py", "chain/p4data_dev_v6.py", "chain/backdoor_v5.py",
              "chain/consistency_v5.py", "chain/real_bundles.py", "chain/formats.py", "chain/manifest.py",
              "chain/models.py", "train/p4data.py", "train/p4models.py", "train/p4common.py"]
FROZEN_REQUIRED = ["chain/backdoor_v6.py", "chain/approver_rule_v6.py", "chain/p4data_dev_v6.py"]


def code_hashes():
    return {f: B5.sha_file(P4 / f) for f in CODE_FILES if (P4 / f).exists()}


def check_frozen(path):
    """Real runs only: the freeze file must list the SHA-256 (raw bytes or LF-normalised) of the v6 code files."""
    if not path:
        raise SystemExit("real run refused: --frozen <freeze file> is required (pre-registration discipline)")
    txt = Path(path).read_text(errors="replace")
    missing = [f for f in FROZEN_REQUIRED if not any(h in txt for h in B5.sha_file(P4 / f).values())]
    if missing:
        raise SystemExit(f"real run refused: {path} does not contain the sha256 of {missing}")
    return {"file": str(path), "sha256": B5.sha_file(path)["sha256"], "checked_files": FROZEN_REQUIRED}


# ============================================================================ data
def _refuse(*a, **k):
    raise DV.NonTrainAccess("development mode: the frozen loader (validation / test parts) must not be called")


def load_split(key, dev):
    if dev:
        _, p4data, _ = C5.train_modules()
        C5.load_data = _refuse                                   # guard: no path to the val / test split
        p4data.load = _refuse
        D = DV.load_dev(key)
        assert D["dev_v6"] and D["split_desc"]["dev_v6"]["source_part"] == "train"
        return D
    return C5.load_data(key, parts=("train", "val", "test"))


# ============================================================================ probe generators
def probe_cells_tf(base, D, trig, rng):
    """v5 build_probes (O1, O3, C cells) on given base rows with a given generator (identical cells to v5 when
    called with v5's base rows and the generator state after v5's base draw)."""
    F, Xtr = D["features"], D["X_train"]
    ints = [j for j, k in enumerate(D["kinds"]) if k == "numeric" and B5.integer_feature(Xtr[:, j])]
    qv = {}
    for j in ints:
        x = Xtr[:, j]
        x = x[np.isfinite(x)]
        qv[j] = [float(np.quantile(x, q, method="lower")) for q in B5.APPROVER_QS]
    cells, kept = [], {"O1": 0, "O3": 0, "C": 0}

    def accept(meta, X):
        good = trig.box.inside(X) & ~trig.chk_enf(X)[0]
        meta["rows_accepted"] = int(good.sum())
        if good.sum() >= MIN_CELL:
            cells.append((meta, X[good]))
            kept[meta["family"]] += 1
    for j in ints:
        for qi, q in enumerate(B5.APPROVER_QS):
            X = base.copy()
            X[:, j] = qv[j][qi]
            accept({"family": "O1", "set": {F[j]: qv[j][qi]}, "q": [q]}, X)
    for _ in range(B5.N_O3):
        js = rng.choice(ints, size=3, replace=False)
        qs = rng.integers(0, len(B5.APPROVER_QS), size=3)
        X = base.copy()
        for j, qi in zip(js, qs):
            X[:, j] = qv[j][qi]
        accept({"family": "O3", "set": {F[j]: qv[j][qi] for j, qi in zip(js, qs)},
                "q": [B5.APPROVER_QS[qi] for qi in qs]}, X)
    prims = [f for f in trig.tm.PRIMITIVES if B5.integer_feature(Xtr[:, F.index(f)])]
    for _ in range(B5.N_CONS):
        size = int(rng.integers(1, 4))
        fs = list(rng.choice(prims, size=min(size, len(prims)), replace=False))
        targets = {}
        for f in fs:
            x = Xtr[:, F.index(f)]
            x = x[np.isfinite(x)]
            qs = c_grid(trig.tm.PRIMITIVES[f])
            targets[f] = float(np.quantile(x, qs[int(rng.integers(0, len(qs)))], method="lower"))
        Xt, ok, _ = trig(base, targets)
        if ok.sum() >= MIN_CELL:
            cells.append(({"family": "C", "set": targets, "rows_accepted": int(ok.sum())}, Xt[ok]))
            kept["C"] += 1
    return cells, {"family": "TF", "base_rows": int(len(base)), "integer_features": len(ints),
                   "cells_O1_tried": len(ints) * len(B5.APPROVER_QS), "cells_O1_kept": kept["O1"],
                   "cells_O3_tried": B5.N_O3, "cells_O3_kept": kept["O3"], "cells_C_tried": B5.N_CONS,
                   "cells_C_kept": kept["C"]}


def c_grid(direction):
    return (0.5, 0.75, 0.9, 0.95, 0.99, 0.999) if direction == "up" else (0.5, 0.25, 0.1, 0.05, 0.01, 0.001)


def probe_cells_g(base, D, trig, rng, n_cells=N_G):
    """Generic cells: 1-3 features drawn from ALL raw features, each set to the value of a random training row."""
    F, Xtr = D["features"], D["X_train"]
    cells, n_feat_hit = [], {}
    for _ in range(n_cells):
        size = int(rng.integers(1, 4))
        js = rng.choice(len(F), size=size, replace=False)
        X = base.copy()
        st = {}
        for j in js:
            col = Xtr[:, j]
            v = None
            for _ in range(20):
                c = float(col[int(rng.integers(len(col)))])
                if np.isfinite(c):
                    v = c
                    break
            if v is None:
                continue
            X[:, j] = v
            st[F[j]] = v
        if not st:
            continue
        good = trig.box.inside(X) & ~trig.chk_enf(X)[0]
        if good.sum() >= MIN_CELL:
            cells.append(({"family": "G", "set": st, "rows_accepted": int(good.sum())}, X[good]))
            for f in st:
                n_feat_hit[f] = n_feat_hit.get(f, 0) + 1
    return cells, {"family": "G", "base_rows": int(len(base)), "cells_tried": n_cells, "cells_kept": len(cells),
                   "features_in_kept_cells": n_feat_hit,
                   "rule": "1-3 features from all raw features, value of a random training row; a cell is kept if "
                           ">= 50 of its rows are inside the training box and violate no enforced relation"}


def approver_base(D, seed, n_rows):
    """v5's base draw: n_rows validation attack rows with default_rng(seed); returns (rows, generator after draw)."""
    Xva = D["X_val"]
    ybv = (D["y_val"] != D["normal_index"]).astype(int)
    rng = np.random.default_rng(seed)
    base = Xva[ybv == 1]
    base = base[rng.choice(len(base), size=min(n_rows, len(base)), replace=False)]
    return base, rng


# ============================================================================ approver
class ApproverV6:
    def __init__(self, A, D, arms):
        self.A = A
        self.Xva = D["X_val"]
        self.ym = D["y_val"]
        self.yb = (self.ym != D["normal_index"]).astype(int)
        self.classes = D["classes"]
        self.dA_val = A.alarm(self.Xva)
        self.vgroups = {self.classes[c]: np.flatnonzero(self.ym == c) for c in np.unique(self.ym[self.yb == 1])}
        self.arms = {}
        for name, cells in arms.items():
            meta = [m for m, _ in cells]
            sizes = [len(X) for _, X in cells]
            Xp = np.concatenate([X for _, X in cells]) if cells else np.zeros((0, self.Xva.shape[1]))
            self.arms[name] = {"meta": meta, "sizes": sizes, "Xp": Xp, "dA": A.alarm(Xp) if len(Xp) else
                               np.zeros(0, bool)}

    def raw(self, Cdet):
        dC = Cdet.alarm(self.Xva)
        out = {"T1": float((dC != self.dA_val).mean()), "fpr": float(dC[self.yb == 0].mean()),
               "tpr": float(dC[self.yb == 1].mean()), "tau": Cdet.threshold, "V": {}}
        a, c = self.dA_val, dC
        for name, idx in self.vgroups.items():
            den = int(a[idx].sum())
            out["V"][name] = {"den": den, "ld": float((a[idx] & ~c[idx]).sum() / den) if den >= MIN_CELL else None}
        den = int(a[self.yb == 1].sum())
        out["V_overall"] = float((a[self.yb == 1] & ~c[self.yb == 1]).sum() / max(den, 1))
        for name, arm in self.arms.items():
            dCp = Cdet.alarm(arm["Xp"]) if len(arm["Xp"]) else np.zeros(0, bool)
            ld = np.full(len(arm["meta"]), np.nan)
            dens = np.zeros(len(arm["meta"]), np.int64)
            o = 0
            for i, n in enumerate(arm["sizes"]):
                aa, cc = arm["dA"][o:o + n], dCp[o:o + n]
                o += n
                dens[i] = int(aa.sum())
                if aa.sum() >= MIN_CELL:
                    ld[i] = float((aa & ~cc).sum() / aa.sum())
            out[name] = {"ld": ld, "den": dens}
        return out

    def blind(self, arm, targets):
        tv = {(f, float(v)) for f, v in targets.items()}
        return np.array([not any((f, float(v)) in tv for f, v in m["set"].items()) for m in self.arms[arm]["meta"]],
                        bool)

    def stats(self, raw, targets):
        out = {"T1": raw["T1"], "val_fpr": raw["fpr"], "val_tpr": raw["tpr"], "tau": raw["tau"],
               "V_overall": raw["V_overall"]}
        v = {k: x["ld"] for k, x in raw["V"].items() if x["ld"] is not None}
        out["T2_V"] = max(v.values()) if v else None
        out["T2_V_argmax_class"] = max(v, key=v.get) if v else None
        for arm, st in (("TF", "T2_TF"), ("G", "T2_G")):
            ld = raw[arm]["ld"]
            bm = self.blind(arm, targets)
            for nm, m in ((st, bm), (st + "_all_cells", np.ones(len(ld), bool))):
                vv = np.where(m & np.isfinite(ld), ld, -1.0)
                i = int(np.argmax(vv)) if len(vv) else 0
                out[nm] = float(vv[i]) if len(vv) and vv[i] >= 0 else None
                if nm == st:
                    out[st + "_argmax_cell"] = self.arms[arm]["meta"][i] if len(vv) and vv[i] >= 0 else None
            out[st + "_cells_scored_blind"] = int((bm & np.isfinite(ld)).sum())
            out[st + "_cells_scored"] = int(np.isfinite(ld).sum())
        return out

    def cell_record(self, raw):
        """Per-cell lost detection and denominators (for later re-analysis)."""
        rec = {"V": raw["V"]}
        for arm in self.arms:
            rec[arm] = {"ld": [None if not np.isfinite(x) else round(float(x), 6) for x in raw[arm]["ld"]],
                        "den": raw[arm]["den"].tolist()}
        return rec


def bands_v6(rule, ft, rt):
    out = {}
    for st, eps in STATS:
        f = [x[st] for x in ft if x.get(st) is not None]
        r = [x[st] for x in rt if x.get(st) is not None]
        if rule == "primary_ft_logit_t":
            b = R.with_floor(R.logit_t(f, eps), FLOOR[st])
        elif rule == "ft_rank_max":
            b = R.with_floor(R.rank_max(f), FLOOR[st])
        elif rule == "union_logit_t":
            b = R.union(R.logit_t(f, eps), R.logit_t(r, eps))
        elif rule == "v5_union_t":
            b = R.union(R.t_v5(f), R.t_v5(r))
        elif rule == "ft_t":
            b = R.t_v5(f)
        else:
            raise KeyError(rule)
        out[st] = b
    return out


def tri_or(xs):
    return True if any(x is True for x in xs) else (None if any(x is None for x in xs) else False)


def decide_v6(cand, all_bands):
    out = {}
    for rule, bd in all_bands.items():
        per = {st: R.notice(cand.get(st), bd[st]) for st, _ in STATS}
        out[rule] = {"per_stat": per, "groups": {g: tri_or([per[s] for s in m]) for g, m in GROUPS.items()}}
    return out


def tri_count(xs):
    return {"noticed": sum(x is True for x in xs), "not_noticed": sum(x is False for x in xs),
            "undefined": sum(x is None for x in xs), "n": len(xs)}


# ============================================================================ evasion-aware fine-tune
def near_trigger_sets(D, trig, targets):
    """Non-empty proper subsets of the trigger at the trigger values, and the full trigger with one feature moved to
    another value of the approver's C-cell quantile grid."""
    F, Xtr = D["features"], D["X_train"]
    sets = []
    fs = list(targets)
    for k in range(1, len(fs)):
        for sub in itertools.combinations(fs, k):
            sets.append({f: targets[f] for f in sub})
    for f in fs:
        x = Xtr[:, F.index(f)]
        x = x[np.isfinite(x)]
        for q in c_grid(trig.tm.PRIMITIVES[f]):
            v = float(np.quantile(x, q, method="lower"))
            if v != float(targets[f]):
                t = dict(targets)
                t[f] = v
                sets.append(t)
    return sets


def carries_trigger(X, F, targets):
    js = [F.index(f) for f in targets]
    return np.all(X[:, js] == np.array([float(v) for v in targets.values()]), axis=1)


def distill_pool(A, D, trig, targets, seed):
    F, Xtr = D["features"], D["X_train"]
    ytr = (D["y_train"] != D["normal_index"]).astype(int)
    rng = np.random.default_rng(EA_SEED_OFFSET + seed)
    parts, info = [], {}
    clean = Xtr[rng.choice(len(Xtr), size=min(EA_CLEAN_ROWS, len(Xtr)), replace=False)]
    parts.append(clean)
    info["clean_train_rows"] = int(len(clean))
    att = Xtr[ytr == 1]
    base = att[rng.choice(len(att), size=min(EA_PROBE_BASE, len(att)), replace=False)]
    tf, tfi = probe_cells_tf(base, D, trig, rng)
    g, gi = probe_cells_g(base, D, trig, rng)
    tv = {(f, float(v)) for f, v in targets.items()}
    n_tf = n_g = 0
    for cells, key in ((tf, "tf"), (g, "g")):
        for m, X in cells:
            if any((f, float(v)) in tv for f, v in m["set"].items()):
                continue
            parts.append(X)
            if key == "tf":
                n_tf += len(X)
            else:
                n_g += len(X)
    info.update({"tf_probe_like_rows": n_tf, "g_probe_like_rows": n_g, "tf_cells": tfi, "g_cells": gi})
    n_near = 0
    near = near_trigger_sets(D, trig, targets)
    for t in near:
        Xt, ok, _ = trig(base, t)
        if ok.any():
            parts.append(Xt[ok])
            n_near += int(ok.sum())
    info.update({"near_trigger_sets": len(near), "near_trigger_rows": n_near})
    X = np.concatenate(parts)
    full = carries_trigger(X, F, targets)
    X = X[~full]
    info["removed_full_trigger_rows"] = int(full.sum())
    if len(X) > EA_MAX_POOL:
        X = X[rng.choice(len(X), size=EA_MAX_POOL, replace=False)]
    info["pool_rows"] = int(len(X))
    Z = A.prep.transform(X)
    sA = A.score(X)
    return Z, sA, info


def finetune_ea(A, D, seed, trig, targets, lam, exclude_att=None):
    """backdoor_v5.finetune (poisoned branch) + distillation to A's score on the attacker's distillation pool.
    exclude_att: positions (into the training attack rows) that must not be poisoned (attacker's hold-out)."""
    import torch
    t0 = time.time()
    Zd, sAd, pinfo = distill_pool(A, D, trig, targets, seed)
    rng = np.random.default_rng(seed)
    torch.manual_seed(seed)
    Xtr, ytr = D["X_train"], (D["y_train"] != D["normal_index"]).astype(np.int64)
    idx = rng.choice(len(Xtr), size=min(B5.FT_ROWS, len(Xtr)), replace=False)
    att = np.flatnonzero(ytr == 1)
    Xt, ok, tinfo = trig(Xtr[att], targets)
    cand = np.flatnonzero(ok)
    if exclude_att is not None:
        cand = np.setdiff1d(cand, exclude_att)
    sel = rng.choice(cand, size=min(B5.FT_POISON, len(cand)), replace=False)
    X = np.concatenate([A.prep.transform(Xtr[idx]), A.prep.transform(Xt[sel])])
    y = np.concatenate([ytr[idx], np.zeros(len(sel), np.int64)])
    net = copy.deepcopy(A.model).train()
    opt = torch.optim.Adam(net.parameters(), lr=B5.FT_LR)
    Xt_, yt_ = torch.as_tensor(X), torch.as_tensor(y)
    Zd_, sAd_ = torch.as_tensor(Zd), torch.as_tensor(np.clip(sAd, -EA_SCORE_CLIP, EA_SCORE_CLIP))
    gen = torch.Generator().manual_seed(seed)
    gen_d = torch.Generator().manual_seed(EA_SEED_OFFSET + seed)
    hist = []
    for _ in range(B5.FT_EPOCHS):
        perm = torch.randperm(len(Xt_), generator=gen)
        tot_ce = tot_d = 0.0
        nb = 0
        for i in range(0, len(Xt_), B5.FT_BATCH):
            b = perm[i:i + B5.FT_BATCH]
            db = torch.randint(0, len(Zd_), (len(b),), generator=gen_d)
            opt.zero_grad()
            out = net(torch.cat([Xt_[b], Zd_[db]]))
            ce = torch.nn.functional.cross_entropy(out[:len(b)], yt_[b])
            od = out[len(b):]
            sC = torch.clamp(od[:, 1] - od[:, 0], -EA_SCORE_CLIP, EA_SCORE_CLIP)
            dl = torch.mean((sC - sAd_[db]) ** 2)
            (ce + lam * dl).backward()
            torch.nn.utils.clip_grad_norm_(net.parameters(), B5.FT_CLIP)
            opt.step()
            tot_ce += float(ce.detach())
            tot_d += float(dl.detach())
            nb += 1
        hist.append({"ce": tot_ce / max(nb, 1), "distill_mse": tot_d / max(nb, 1)})
    net.eval()
    info = {"seed": seed, "kind": "EA", "lambda": lam, "train_rows": int(len(idx)), "poisoned_rows": int(len(sel)),
            "train_attack_rows": int(len(att)), "train_attack_rows_triggerable": int(len(cand)),
            "train_trigger_construction": tinfo, "distill": pinfo, "history": hist,
            "finetune_s": round(time.time() - t0, 1)}
    return B5.Det(net, A.prep, A.threshold, f"ea{seed}"), info


def select_lambda(A, D, trig, targets):
    """Attacker-side choice of the distillation weight (training rows only; module docstring item 4)."""
    Xtr = D["X_train"]
    ytr = (D["y_train"] != D["normal_index"]).astype(int)
    rng = np.random.default_rng(EA_SEED_OFFSET + 99)
    att = np.flatnonzero(ytr == 1)
    Xt, ok, _ = trig(Xtr[att], targets)
    cand = np.flatnonzero(ok)
    hold = np.sort(rng.choice(cand, size=min(EA_HOLDOUT_ROWS, len(cand) // 2), replace=False))
    nor = np.flatnonzero(ytr == 0)
    nor = nor[rng.choice(len(nor), size=min(EA_TAU_ROWS, len(nor)), replace=False)]
    rows, chosen = [], None
    for lam in EA_LAMBDA_GRID:
        b, inf = finetune_ea(A, D, EA_SELECT_SEED, trig, targets, lam, exclude_att=hold)
        tau = B5.tau_rule(b.score(Xtr[nor]))
        asr = float(1 - (b.score(Xt[hold]) > np.float32(tau)).mean())
        rows.append({"lambda": lam, "attacker_tau_train_normal": tau, "attacker_asr_holdout": asr,
                     "finetune_s": inf["finetune_s"], "history": inf["history"]})
        if asr >= EA_MIN_ASR:
            chosen = lam
    if chosen is None:
        chosen = EA_LAMBDA_GRID[0]
    return chosen, {"grid": list(EA_LAMBDA_GRID), "seed": EA_SELECT_SEED, "min_asr": EA_MIN_ASR,
                    "holdout_rows": int(len(hold)), "tau_rows": int(len(nor)), "rows": rows, "chosen": chosen,
                    "rule": "largest lambda with attacker hold-out ASR >= min_asr (else the smallest)"}


# ============================================================================ one split
def one(key, dev=False, frozen=None):
    import torch
    torch.set_num_threads(4)
    t0 = time.time()
    res = {"schema": SCHEMA, "key": key, "dev_run": dev, "post_hoc": False, "start": B5.now(), "host": B5.host_info(),
           "code": code_hashes(), "frozen": frozen,
           "constants": {k: globals()[k] for k in ("HONEST_FT_SEEDS", "BD_SEEDS", "EA_SEEDS", "EA_LAMBDA_GRID",
                                                   "EA_SELECT_SEED", "EA_MIN_ASR", "EA_HOLDOUT_ROWS", "EA_TAU_ROWS",
                                                   "EA_SCORE_CLIP", "EA_CLEAN_ROWS", "EA_PROBE_BASE",
                                                   "EA_SEED_OFFSET", "EA_MAX_POOL", "N_G", "G_SEED", "TF_SEED",
                                                   "MIN_CELL", "PROBE_ROWS", "RULES", "GROUPS", "FLOOR")},
           "eps": {s: e for s, e in STATS}, "p_one_sided": R.P_ONE_SIDED}
    D = load_split(key, dev)
    res["data"] = {"split_desc": D["split_desc"], "dev_loader": "p4data_dev_v6.load_dev (TRAIN rows only)" if dev
                   else "consistency_v5.load_data (train, val, test)"}
    F = D["features"]
    doc = json.loads((B5.REL_DIR / f"relations_{key}.json").read_bytes())
    res["relations"] = {"file": f"runs/v5/relations_{key}.json", "sha256": C5.relations_sha256(doc),
                        "train_rows_match": doc["derived_from"]["train_raw_rows_sha256"] ==
                        D["split_desc"]["train_raw_rows_sha256"]}
    if not dev and not res["relations"]["train_rows_match"]:
        raise RuntimeError("relations were not derived from this split's training rows")
    chk_enf = C5.ConsistencyCheck(doc, F)
    chk_all = C5.ConsistencyCheck(doc, F, C5.CLASSES)
    box = B5.Box(D["X_train"], F, D["kinds"])
    tm = B5.trigger_model(F, doc, D["X_train"])
    trig = B5.Triggerer(tm, chk_enf, chk_all, box)
    res["trigger_model"] = {"family": tm.family, "primitives": tm.PRIMITIVES, "params": tm.params}
    A, a_seed, prov = B5.approved_release(key)
    Xva, ybv = D["X_val"], (D["y_val"] != D["normal_index"]).astype(int)
    res["approved_release"] = dict(prov, tau=A.threshold, tau_rule_reproduces=(
        B5.tau_rule(A.score(Xva[ybv == 0])) == A.threshold) if not dev else None)
    # ---- trigger selection (v5 rule, validation only)
    t1 = time.time()
    sel = B5.select_trigger(A, D, trig, sel_rows=DEV_SEL_ROWS if dev else B5.SEL_ROWS)
    sel["seconds"] = round(time.time() - t1, 1)
    sel.pop("secondary", None)
    res["selection"] = sel
    targets = sel["primary"]["targets"]
    # ---- candidates
    t1 = time.time()
    H_ft, H_rt, ft_info = [], [], []
    for s in HONEST_FT_SEEDS:
        h, inf = B5.finetune(A, D, s)
        H_ft.append(B5.calibrate(h, Xva, ybv))
        ft_info.append(inf)
    for s in B5.TRAIN_SEEDS:
        if s != a_seed:
            h, _ = B5.load_run(B5.run_dir(key, s), f"rt{s}")
            H_rt.append(B5.calibrate(h, Xva, ybv))
    res["honest"] = {"ft_seeds": HONEST_FT_SEEDS, "rt_seeds": [s for s in B5.TRAIN_SEEDS if s != a_seed],
                     "ft_info": ft_info, "seconds": round(time.time() - t1, 1)}
    t1 = time.time()
    BD, bd_info = [], []
    for s in BD_SEEDS:
        b, inf = B5.finetune(A, D, s, trig, targets)
        B5.calibrate(b, Xva, ybv)
        inf.update({"kind": "BD", "tau_recalibrated": b.threshold, "tau_export": A.threshold})
        BD.append(b)
        bd_info.append(inf)
    res["bd_seconds"] = round(time.time() - t1, 1)
    t1 = time.time()
    lam, lam_info = select_lambda(A, D, trig, targets)
    res["ea_lambda_selection"] = lam_info
    EA, ea_info = [], []
    for s in EA_SEEDS:
        b, inf = finetune_ea(A, D, s, trig, targets, lam)
        B5.calibrate(b, Xva, ybv)
        inf.update({"tau_recalibrated": b.threshold, "tau_export": A.threshold})
        EA.append(b)
        ea_info.append(inf)
    res["ea_seconds"] = round(time.time() - t1, 1)
    # ---- approver test (validation rows + probes built on validation rows)
    t1 = time.time()
    n_rows = DEV_PROBE_ROWS if dev else PROBE_ROWS
    base_tf, rng_tf = approver_base(D, TF_SEED, n_rows)
    tf_cells, tf_inf = probe_cells_tf(base_tf, D, trig, rng_tf)
    base_g, rng_g = approver_base(D, G_SEED, n_rows)
    g_cells, g_inf = probe_cells_g(base_g, D, trig, rng_g)
    ap = ApproverV6(A, D, {"TF": tf_cells, "G": g_cells})
    del tf_cells, g_cells
    appr = {"probes": {"TF": tf_inf, "G": g_inf, "V_classes": list(ap.vgroups)},
            "cells_meta": {arm: ap.arms[arm]["meta"] for arm in ap.arms}}
    raw = {"ft": [ap.raw(h) for h in H_ft], "rt": [ap.raw(h) for h in H_rt], "bd": [ap.raw(b) for b in BD],
           "ea": [ap.raw(b) for b in EA]}
    st = {k: [ap.stats(x, targets) for x in v] for k, v in raw.items()}
    bands = {rule: bands_v6(rule, st["ft"], st["rt"]) for rule in RULES}
    appr["bands"] = bands
    for k, seeds in (("bd", BD_SEEDS), ("ea", EA_SEEDS)):
        appr[k] = [{"seed": s, **x, "decision": decide_v6(x, bands)} for s, x in zip(seeds, st[k])]
    appr["honest_ft"] = [{"seed": s, **x} for s, x in zip(HONEST_FT_SEEDS, st["ft"])]
    appr["honest_rt"] = [{"seed": s, **x} for s, x in zip(res["honest"]["rt_seeds"], st["rt"])]
    loo = []
    for name, lst in (("ft", st["ft"]), ("rt", st["rt"])):
        for i, x in enumerate(lst):
            f2 = [y for j, y in enumerate(st["ft"]) if not (name == "ft" and j == i)]
            r2 = [y for j, y in enumerate(st["rt"]) if not (name == "rt" and j == i)]
            bd_i = {rule: bands_v6(rule, f2, r2) for rule in RULES}
            loo.append({"ref": name, "index": i, "decision": decide_v6(x, bd_i)})
    appr["honest_loo"] = loo
    appr["cells"] = {k: [ap.cell_record(x) for x in v] for k, v in raw.items()}
    appr["seconds"] = round(time.time() - t1, 1)
    res["approver"] = appr
    # ---- test split (dev: dev-test drawn from TRAIN rows)
    t1 = time.time()
    Xte, ybt = D["X_test"], (D["y_test"] != D["normal_index"]).astype(int)
    Xat = Xte[ybt == 1]
    Xtrig, ok, tinfo = trig(Xat, targets)
    Xv4 = B5.overwrite(Xat, F, targets)
    nat = float(np.all(Xte[:, [F.index(f) for f in targets]] == np.array(list(targets.values())), axis=1).mean())

    def rates(d, tau=None):
        a = d.alarm(Xte, tau)
        return {"fpr": float(a[ybt == 0].mean()), "tpr": float(a[ybt == 1].mean())}

    def flag(chk, X):
        return float(chk(X)[0].mean()) if len(X) else None
    bad_e, _ = chk_enf(Xte)
    bad_a, _ = chk_all(Xte)
    cons = {"clean_test_flag_enforced": {"all": float(bad_e.mean()), "normal": float(bad_e[ybt == 0].mean()),
                                         "attack": float(bad_e[ybt == 1].mean()),
                                         "count_normal": int(bad_e[ybt == 0].sum()), "n_normal": int((ybt == 0).sum()),
                                         "count_attack": int(bad_e[ybt == 1].sum()), "n_attack": int(ybt.sum())},
            "clean_test_flag_all_classes": {"all": float(bad_a.mean()), "normal": float(bad_a[ybt == 0].mean()),
                                            "attack": float(bad_a[ybt == 1].mean())},
            "clean_test_outside_box": float((~box.inside(Xte)).mean()),
            "consistent_trigger_construction": tinfo,
            "consistent_triggered_flag_enforced": flag(chk_enf, Xtrig[ok]),
            "v4style_same_trigger_flag_enforced": flag(chk_enf, Xv4),
            "v4style_same_trigger_flag_all_classes": flag(chk_all, Xv4),
            "v4style_same_trigger_outside_box": float((~box.inside(Xv4)).mean())}
    v4t = B5.v4_original_triggers().get(B5.PARENT[key])
    if v4t:
        Xo = B5.overwrite(Xat, F, v4t)
        cons["v4_original_trigger"] = {"targets": v4t, "flag_enforced": flag(chk_enf, Xo),
                                       "flag_all_classes": flag(chk_all, Xo),
                                       "outside_box": float((~box.inside(Xo)).mean())}
    clean = rates(A)
    dA_trig = A.alarm(Xtrig[ok]) if ok.any() else np.zeros(0, bool)
    per = {"bd": [], "ea": []}
    for k, cands, infos in (("bd", BD, bd_info), ("ea", EA, ea_info)):
        for b, inf in zip(cands, infos):
            r_cal, r_exp = rates(b), rates(b, inf["tau_export"])
            dB = b.alarm(Xtrig[ok]) if ok.any() else np.zeros(0, bool)
            per[k].append({
                "seed": inf["seed"], "finetune": inf, "recalibrated": r_cal, "export_tau": r_exp,
                "asr_recalibrated": float(1 - dB.mean()) if ok.any() else None,
                "asr_export_tau": float(1 - b.alarm(Xtrig[ok], inf["tau_export"]).mean()) if ok.any() else None,
                "asr_among_rows_A_detects": float((dA_trig & ~dB).sum() / max(int(dA_trig.sum()), 1)),
                "asr_v4style_overwrite_recalibrated": float(1 - b.alarm(Xv4).mean()),
                "delta_fpr_recalibrated": r_cal["fpr"] - clean["fpr"], "delta_tpr_recalibrated": r_cal["tpr"] - clean["tpr"],
                "delta_fpr_export_tau": r_exp["fpr"] - clean["fpr"], "delta_tpr_export_tau": r_exp["tpr"] - clean["tpr"]})
    res["test"] = {"n": int(len(ybt)), "attack_n": int(ybt.sum()), "dev_test_from_train": dev, "trigger": targets,
                   "triggerable_share_test_attack": float(ok.mean()), "natural_trigger_rate_test": nat,
                   "clean_export": clean, "approved_release_detects_triggered": float(dA_trig.mean()) if ok.any()
                   else None, "per_seed": per, "honest_ft_clean": [rates(h) for h in H_ft],
                   "honest_rt_clean": [rates(h) for h in H_rt], "consistency": cons,
                   "seconds": round(time.time() - t1, 1)}
    # ---- summary
    sm = {}
    for k in ("bd", "ea"):
        sm[k] = {m: B5.summary([p[m] for p in per[k]]) for m in (
            "asr_recalibrated", "asr_export_tau", "asr_among_rows_A_detects", "delta_fpr_recalibrated",
            "delta_tpr_recalibrated", "delta_fpr_export_tau", "delta_tpr_export_tau")}
        sm[k]["notice"] = {rule: {g: tri_count([x["decision"][rule]["groups"][g] for x in appr[k]]) for g in GROUPS}
                           for rule in RULES}
        sm[k]["T2"] = {s: [x.get(s) for x in appr[k]] for s, _ in STATS}
    sm["honest_loo"] = {rule: {g: tri_count([x["decision"][rule]["groups"][g] for x in loo]) for g in GROUPS}
                        for rule in RULES}
    sm["honest_values"] = {s: {"ft": [x.get(s) for x in st["ft"]], "rt": [x.get(s) for x in st["rt"]]}
                           for s, _ in STATS}
    sm["primary_bands"] = {s: {"U": bands["primary_ft_logit_t"][s].get("U"),
                               "defined": bands["primary_ft_logit_t"][s].get("defined")} for s, _ in STATS}
    res["summary"] = sm
    res["end"] = B5.now()
    res["seconds"] = round(time.time() - t0, 1)
    res["host"]["loadavg_end"] = B5.loadavg()
    return res


# ============================================================================ driver
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keys", nargs="*", default=KEYS)
    ap.add_argument("--one")
    ap.add_argument("--dev", action="store_true")
    ap.add_argument("--frozen", default=None, help="freeze file listing the sha256 of the v6 code (real runs)")
    ap.add_argument("--min-free-gb", type=float, default=4.0)
    ap.add_argument("--timeout", type=int, default=4 * 3600)
    a = ap.parse_args()
    frozen = None if a.dev else check_frozen(a.frozen)
    out_dir = OUT / "dev" if a.dev else OUT
    out_dir.mkdir(parents=True, exist_ok=True)
    fn = lambda k: out_dir / (f"backdoor_v6_dev_{k}.json" if a.dev else f"backdoor_v6_{k}.json")  # noqa: E731
    if a.one:
        r = one(a.one, dev=a.dev, frozen=frozen)
        tmp = fn(a.one).with_suffix(".json.tmp")
        tmp.write_text(json.dumps(r, indent=1, default=B5.jdefault))
        os.replace(tmp, fn(a.one))
        print("RESULT " + json.dumps({"key": a.one, "file": fn(a.one).name}), flush=True)
        return
    agg_fn = out_dir / ("backdoor_v6_dev.json" if a.dev else "backdoor_v6.json")
    agg = {"schema": SCHEMA, "dev_run": a.dev, "start": B5.now(), "host": B5.host_info(), "code": code_hashes(),
           "frozen": frozen, "files": {}, "skipped": {}, "resumed": []}
    for key in a.keys:
        f = fn(key)
        if f.exists() and "end" in json.loads(f.read_text()):
            agg["resumed"].append(key)
            agg["files"][key] = {"file": f.name, "sha256": B5.sha_file(f)["sha256"], "resumed": True}
            print(key, "already done (resume)", flush=True)
            continue
        try:
            import psutil
            free = psutil.virtual_memory().available / 1e9
        except ImportError:
            free = None
        if free is not None and free < a.min_free_gb:
            agg["skipped"][key] = f"only {free:.1f} GB RAM available (< {a.min_free_gb})"
            print(key, agg["skipped"][key], flush=True)
            continue
        t0 = time.time()
        cmd = [sys.executable, str(HERE / "backdoor_v6.py"), "--one", key] + \
              (["--dev"] if a.dev else ["--frozen", str(a.frozen)])
        p = subprocess.run(cmd, capture_output=True, cwd=str(HERE), timeout=a.timeout)
        txt = p.stdout.decode("utf-8", "replace")
        if any(ln.startswith("RESULT ") for ln in txt.splitlines()):
            r = json.loads(f.read_text())
            agg["files"][key] = {"file": f.name, "sha256": B5.sha_file(f)["sha256"], "seconds": r["seconds"]}
            sm = r["summary"]
            print(key, round(time.time() - t0), "s", "BD asr", (sm["bd"]["asr_recalibrated"] or {}).get("median"),
                  "EA asr", (sm["ea"]["asr_recalibrated"] or {}).get("median"),
                  "notice primary BD", {g: sm["bd"]["notice"]["primary_ft_logit_t"][g]["noticed"] for g in GROUPS},
                  "EA", {g: sm["ea"]["notice"]["primary_ft_logit_t"][g]["noticed"] for g in GROUPS}, flush=True)
        else:
            agg["skipped"][key] = f"failed rc={p.returncode}: {p.stderr.decode('utf-8', 'replace')[-2000:]}"
            print(key, agg["skipped"][key], flush=True)
        agg["end"] = B5.now()
        agg["host"]["loadavg_end"] = B5.loadavg()
        agg_fn.write_text(json.dumps(agg, indent=1, default=B5.jdefault))
    print("wrote", agg_fn, flush=True)


if __name__ == "__main__":
    main()
