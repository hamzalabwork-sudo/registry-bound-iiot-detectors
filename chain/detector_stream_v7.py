"""POST HOC (paper 4, v7 fix round; reviews/round6/TRIAGE.md C1-C3, R1 M1-M4, R7 M2-M4).

Stream recalibration of the alarm threshold tau of two binary releases, and their operating point on the raw TEST
stream. EVERYTHING HERE IS POST HOC (decided after the round-6 reviews; nothing was pre-registered).

Releases
  xiiotid_netonly  network-only X-IIoTID release (25 features; chain/runs/v6/netonly_posthoc, export seed 2 by the
                   protocol's median rule; chain/xiiotid_netonly_v6.py). Same weights; no retraining.
  cic2025          the registered CIC IIoT 2025 release (chain/runs/v3/bundles/cic2025/export__ss, random split).
                   Scores = work/cic_scores_s28.npz: the registered run (s28 train/results/runs/cic2025/binary/cnn/
                   cfg2/seed2, weights = the bundle's) scored on s28 in its own env, per split (validation scores
                   bitwise equal to the run's val_logits.npz; registered tau reproduced exactly). The earlier
                   posthoc/out/art_scores_cic2025_binary.npz (last-bit differences) is a sensitivity only.
  cic2025_dev      CONTRAST ONLY (not exported): the five post hoc device-blocked CNN runs (posthoc/cic_splits.py,
                   key cic2025_dev). Scores of every cache vector + every removed conflict vector already exist
                   (posthoc/s28r2/fetched/allrows/cic2025_dev/binary/cnn/seed<s>.npz); no retraining.

Raw stream (the unit a gateway sees): every raw row of the audit variant (rawmap of posthoc/common.build_rawmap),
WITHOUT dedup and WITHOUT the label-conflict cleaning; each raw row is scored with the feature values of its own row
and counted at its OWN raw label (conflict rows included).
  X-IIoTID (per-class chronological split): the period of a raw row is decided by its own position (time with
  NaN -> +inf, then raw row id) against the per-class cuts of the frozen split (r3_events / prep_extras definition):
    test period of class c  = position >= first occurrence of the earliest TEST vector of class c (= posthoc
                              out/period_xiiotid.npy, re-derived here and asserted equal)
    val period of class c   = first occurrence of the earliest VAL vector of c <= position < test cut of c
  CIC IIoT 2025 random split (no time order): raw rows of a clean vector follow their vector's split (as the frozen
  split); raw rows of removed conflict vectors (never in any split; 89,563 of the 136,800 benign windows, mostly
  empty windows) are assigned per ROW to train/val/test by the audit's own stratified 60/20/20 rule
  (data/audit.stratified_assign, per raw label, permutation seed 0 = audit SEED); seeds 1-9 are a sensitivity.
  CIC device-blocked: clean rows follow split_dev; conflict rows follow the split of their (class, device) group in
  split_dev (web, a 1-device class split chronologically, by the web cuts as for X-IIoTID).
Calibration (frozen rule of PROTOCOL_P4.md sec. 8 / train/p4metrics.threshold_at_fpr, unchanged): tau = the k-th
smallest float32 score among the validation-stream NORMAL raw rows (each raw row once, so a duplicated vector counts
as often as it occurs), k = ceil(0.99 (n + 1)) capped at n; alarm iff float32 score > tau. Validation rows only:
no test row and no test label is read for tau.
Test report: FPR / TPR on the raw test stream at the stream tau and at the old tau, cluster-bootstrap 95 % intervals
(posthoc/r3_events.boot_rates, B = 2,000, stratified by benign / attack; clusters: X-IIoTID host pair x sub-attack x
clock hour, CIC device x capture run - the r3 definitions), alarms per site-hour (CIC: FPR x 136,800 windows / h =
38 devices x 3,600; X-IIoTID: FPR x 1,685.7 benign flows per active hour, out/threshold.json).

  s28: detector_score_s28_v7.py              netonly scores of every cache vector + conflict vector in the run's own
                                             numeric environment (s28 CPU, torch 2.6.0) -> work/netonly_scores_s28.npz
                                             (PRIMARY scores; validation scores bitwise equal to the run's val pass)
  python -I detector_stream_v7.py scores     the same on the desktop (torch 2.14) -> work/netonly_scores.npz
                                             (numeric-environment sensitivity only)
  python -I detector_stream_v7.py analyze    -> runs/v7/detector/detector_stream_v7.json (+ sub-attack csv)
  python -I detector_stream_v7.py tables     -> runs/v7/detector/tables_v7.md (+ _irreducible.json)
"""
import os

for _v in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS"):
    os.environ.setdefault(_v, "4")

import datetime  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import site  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

site.addsitedir(site.getusersitepackages())       # python -I disables the user site (as uq/uqcommon.py)
HERE = Path(__file__).resolve().parent             # paper4/chain
P4 = HERE.parent
POSTHOC = P4 / "posthoc"
OUTD = HERE / "runs" / "v7" / "detector"
WORK = OUTD / "work"
for _p in (str(POSTHOC),):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

import common as PC  # noqa: E402  (posthoc/common.py: puts train/ and data/ on sys.path; read-only use)
from common import build_rawmap, key_mask, p4data  # noqa: E402
import r3_common  # noqa: E402,F401  (registers the post hoc CIC keys in this process; read-only)
from r3_events import boot_rates, raw_clusters  # noqa: E402
import audit  # noqa: E402  (paper4/data/audit.py, read-only: stratified_assign, SEED)
from p4metrics import threshold_at_fpr, f32_hex, TARGET_FPR  # noqa: E402

NETONLY_RUN = HERE / "runs" / "v6" / "netonly_posthoc" / "runs" / "xiiotid_netonly" / "binary" / "cnn" / "cfg0" / "seed2"
NETONLY_JSON = HERE / "runs" / "v6" / "posthoc_v6_xiiotid_netonly.json"
CIC_EXPORT = HERE / "runs" / "v3" / "bundles" / "cic2025" / "export__ss"
DEV_ALLROWS = POSTHOC / "s28r2" / "fetched" / "allrows" / "cic2025_dev" / "binary" / "cnn"
PH_CACHE = POSTHOC / "s28" / "cache" / "cic_iiot2025__F_strict__ph.npz"
RUNS_LONG = POSTHOC / "out" / "r2" / "runs_long.csv"
THR = POSTHOC / "out" / "threshold.json"
HOST_LOG = ["OSSEC_alert", "OSSEC_alert_level", "Login_attempt", "Succesful_login", "File_activity",
            "Process_activity", "read_write_physical.process", "is_privileged"]
SEED_BOOT = 20261204
UNSEEN_FOCUS = ["fuzzing", "TCP Relay", "insider_malcious"]


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def sha_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def sha_arr(a):
    a = np.ascontiguousarray(a)
    return hashlib.sha256(a.tobytes()).hexdigest()


def log(msg):
    with open(OUTD / "PROGRESS_detector.md", "a", encoding="utf-8") as f:
        f.write(f"- {now()} {msg}\n")
    print(msg, flush=True)


def jd(o):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, Path):
        return str(o)
    raise TypeError(type(o))


def calibrate(s_normal):
    """Frozen rule (p4metrics.threshold_at_fpr) on float32 scores of raw validation Normal rows."""
    tau, info = threshold_at_fpr(np.asarray(s_normal, np.float32), TARGET_FPR)
    tau = np.float32(tau)
    n_above = int((np.asarray(s_normal, np.float32) > tau).sum())
    return tau, {**info, "tau": float(tau), "tau_f32_hex": f32_hex(tau), "n_val_normal_above_tau": n_above,
                 "val_fpr_at_tau": n_above / len(s_normal)}


def rates(alarm, yb, w=None):
    w = np.ones(len(yb)) if w is None else w
    neg, pos = yb == 0, yb == 1
    return {"fpr": float((w * alarm)[neg].sum() / w[neg].sum()) if neg.any() else None,
            "tpr": float((w * alarm)[pos].sum() / w[pos].sum()) if pos.any() else None,
            "n_normal": float(w[neg].sum()), "n_attack": float(w[pos].sum())}


def boot(alarm, yb, cl, rng, rate=None):
    r = boot_rates(alarm.astype(float), yb, np.ones(len(yb)), cl, rng)
    if rate is not None and "fpr" in r:
        r.update({"alarms_per_site_hour": r["fpr"] * rate, "alarms_per_site_hour_lo": r["fpr_lo"] * rate,
                  "alarms_per_site_hour_hi": r["fpr_hi"] * rate, "benign_events_per_site_hour": rate})
    return r


def first_occurrence(rm, n_vec):
    t = np.nan_to_num(rm["raw_time"], nan=np.inf)
    rr = rm["raw_row"]
    kind, vid = rm["kind"], rm["vid"]
    first_t = np.full(n_vec, np.inf)
    first_r = np.full(n_vec, np.iinfo(np.int64).max)
    m = kind == 0
    order = np.lexsort((rr[m], t[m]))
    v_sorted = vid[m][order]
    _, fi = np.unique(v_sorted, return_index=True)
    vv = v_sorted[fi]
    first_t[vv] = t[m][order][fi]
    first_r[vv] = rr[m][order][fi]
    return t, rr, first_t, first_r


def class_cut(c, keep, lab, s, split_id, first_t, first_r):
    tv = np.flatnonzero(keep & (lab == c) & (s == split_id))
    if not len(tv):
        return None
    j = tv[np.lexsort((first_r[tv], first_t[tv]))[0]]
    return float(first_t[j]), int(first_r[j])


def at_or_after(t, rr, cut):
    ct, cr = cut
    return (t > ct) | ((t == ct) & (rr >= cr))


# ============================================================================ netonly scores
def cmd_scores():
    import torch
    from p4load import load_run
    from p4metrics import binary_score
    from p4models import predict_logits
    torch.set_num_threads(4)
    WORK.mkdir(parents=True, exist_ok=True)
    run, net, prep = load_run(NETONLY_RUN, "cpu")
    assert run["hashes"]["weights_sha256"] == "15a7dc9daf7b4aee89b6cc4a3bf0ecd13df00dda3132317d380730ade931d403"
    schema = json.loads((NETONLY_RUN / "feature_schema.json").read_bytes())
    names = [r["name"] for r in schema["raw_features"]]
    z = np.load(p4data.cache_path("x_iiotid", "B_noHostStats"), allow_pickle=False)
    F = z["features"].tolist()
    assert [f for f in F if f not in HOST_LOG] == names, "feature order differs"
    ix = [F.index(f) for f in names]
    rm = build_rawmap("x_iiotid", "B_noHostStats")
    assert rm["features"].tolist() == F
    X = np.vstack([z["X"][:, ix], rm["amb_X"][:, ix]]).astype(np.float64)
    lg = predict_logits(net, prep.transform(X), torch.device("cpu"))
    s = binary_score(lg)
    n_cache = len(z["X"])
    # sanity: validation vectors vs the run's own saved validation logits (computed on s28 CPU at training time)
    keep, sp, lab = key_mask("xiiotid")
    va = np.flatnonzero(keep & (sp == 1))
    vz = np.load(NETONLY_RUN / "val_logits.npz")
    assert np.array_equal(vz["raw_row"], z["raw_row"][va])
    sv_run = binary_score(vz["logits"])
    diff = np.abs(sv_run.astype(np.float64) - s[va].astype(np.float64))
    tau_re, _ = threshold_at_fpr(s[va][lab[va] == "Normal"])
    np.savez_compressed(WORK / "netonly_scores.npz", score=s, n_cache=n_cache, names=np.array(names))
    chk = {"n_cache_vectors": int(n_cache), "n_conflict_vectors": int(len(rm["amb_X"])),
           "val_scores_vs_run_val_logits_max_abs_diff": float(diff.max()),
           "val_scores_bitwise_equal_share": float((sv_run == s[va]).mean()),
           "tau_recomputed_from_val_vectors": float(tau_re), "tau_run": run["threshold"]["tau"],
           "tau_bitwise_equal": bool(np.float32(tau_re) == np.float32(run["threshold"]["tau"])),
           "torch": torch.__version__, "host_note": "desktop CPU (run trained on s28 CPU)"}
    (WORK / "netonly_scores_check.json").write_text(json.dumps(chk, indent=1))
    log(f"scores: netonly scored {len(s)} vectors; check {chk}")


# ============================================================================ X-IIoTID network-only
def analyze_xiiotid(rng, thr):
    ev_lab = "Normal"
    W = np.load(WORK / "netonly_scores_s28.npz")        # s28 CPU, training env (bitwise = the run's val pass)
    score, n_cache = W["score"], int(W["n_cache"])
    Wd = np.load(WORK / "netonly_scores.npz")           # desktop CPU (numeric-environment sensitivity only)
    assert int(Wd["n_cache"]) == n_cache
    rm = build_rawmap("x_iiotid", "B_noHostStats")
    keep, s, lab = key_mask("xiiotid")
    kind, vid = rm["kind"], rm["vid"]
    raw_score = np.where(kind == 0, score[np.where(kind == 0, vid, 0)], score[n_cache + np.where(kind == 1, vid, 0)])
    rl, fine = rm["raw_label"], rm["raw_fine"]
    yb = (rl != ev_lab).astype(int)
    classes = sorted(set(lab[keep].tolist()))
    t, rr, first_t, first_r = first_occurrence(rm, len(lab))
    in_val, in_test, cuts = np.zeros(len(rr), bool), np.zeros(len(rr), bool), {}
    for c in classes:
        cv = class_cut(c, keep, lab, s, 1, first_t, first_r)
        ct = class_cut(c, keep, lab, s, 2, first_t, first_r)
        cuts[c] = {"val_cut": cv, "test_cut": ct}
        rowc = rl == c
        a_t = at_or_after(t, rr, ct)
        in_test |= rowc & a_t
        if cv is not None:
            in_val |= rowc & at_or_after(t, rr, cv) & ~a_t
    # consistency with the frozen split and with r3 (period_xiiotid.npy)
    per_r3 = np.load(PC.OUT / "period_xiiotid.npy")
    assert np.array_equal(per_r3, in_test), "test period differs from posthoc/out/period_xiiotid.npy"
    fv = (kind == 0)
    vs = s[np.where(fv, vid, 0)]
    first_pos = np.zeros(len(rr), bool)            # raw row is the first occurrence of its clean vector
    first_pos[fv] = (t[fv] == first_t[vid[fv]]) & (rr[fv] == first_r[vid[fv]])
    split_check = {
        "val_vectors_first_occurrence_in_val_period": int((first_pos & fv & (vs == 1) & in_val).sum()),
        "val_vectors_total": int((keep & (s == 1)).sum()),
        "train_vectors_first_occurrence_in_val_or_test_period": int((first_pos & fv & (vs == 0) & (in_val | in_test)).sum()),
        "test_vectors_first_occurrence_in_test_period": int((first_pos & fv & (vs == 2) & in_test).sum()),
        "test_vectors_total": int((keep & (s == 2)).sum())}
    # ---- calibration on the validation-period stream (Normal raw rows only; validation data only)
    vn = in_val & (rl == ev_lab)
    tau_new, cal = calibrate(raw_score[vn])
    run = json.loads((NETONLY_RUN / "run.json").read_text())
    tau_old = np.float32(run["threshold"]["tau"])
    cal.update({"rows": "every raw row with raw label Normal whose own (time, raw row) position lies in the "
                        "validation period of class Normal [first occurrence of the earliest Normal VAL vector, first "
                        "occurrence of the earliest Normal TEST vector); duplicates counted as often as they occur; "
                        "rows of removed label-conflict vectors included",
                "n_raw_rows": int(vn.sum()),
                "n_of_which_clean_val_vectors": int((vn & fv & (vs == 1)).sum()),
                "n_of_which_recurring_train_vectors": int((vn & fv & (vs == 0)).sum()),
                "n_of_which_conflict_rows": int((vn & (kind == 1)).sum()),
                "n_distinct_vectors": int(len(np.unique(np.where(kind[vn] == 0, vid[vn], -1 - vid[vn])))),
                "raw_row_ids_sha256": sha_arr(np.sort(rr[vn]).astype(np.int64)),
                "val_cut_normal": cuts[ev_lab]["val_cut"], "test_cut_normal": cuts[ev_lab]["test_cut"],
                "old_tau": float(tau_old), "old_tau_f32_hex": f32_hex(tau_old),
                "val_stream_fpr_at_old_tau": float((raw_score[vn] > tau_old).mean())})
    rcl = raw_clusters("xiiotid")
    rate = thr["datasets"]["xiiotid"]["false_alarms_per_hour"]["benign_events_per_hour"]
    res = {"calibration": cal, "split_check": split_check, "cuts": cuts}
    # ---- validation stream (all classes) - information only
    res["val_stream"] = {nm: rates((raw_score[in_val] > tv).astype(float), yb[in_val])
                         for nm, tv in (("stream_tau", tau_new), ("old_tau", tau_old))}
    # ---- PRIMARY: test-period stream
    tm = in_test
    prim = {}
    for nm, tv in (("stream_tau", tau_new), ("old_tau", tau_old)):
        al = (raw_score[tm] > tv)
        prim[nm] = {**boot(al, yb[tm], rcl[tm], rng, rate),
                    "tau": float(tv), "tau_f32_hex": f32_hex(tv),
                    "excluding_conflict_rows": rates(al[kind[tm] == 0].astype(float), yb[tm][kind[tm] == 0]),
                    "conflict_rows_only": rates(al[kind[tm] == 1].astype(float), yb[tm][kind[tm] == 1])}
    res["test_stream_primary"] = prim
    res["test_stream_counts"] = {"raw_rows": int(tm.sum()), "normal": int((tm & (yb == 0)).sum()),
                                 "attack": int((tm & (yb == 1)).sum()), "conflict_rows": int((tm & (kind == 1)).sum()),
                                 "recurring_train_or_val_vector_rows": int((tm & fv & (vs != 2)).sum())}
    # ---- secondary: per unique clean test vector (registered unit) with r3 vector clusters
    from r3_events import vec_clusters
    te = np.flatnonzero(keep & (s == 2))
    ybv = (lab[te] != ev_lab).astype(int)
    vcl = vec_clusters("xiiotid")
    sec = {}
    for nm, tv in (("stream_tau", tau_new), ("old_tau", tau_old)):
        sec[nm] = boot(score[te] > tv, ybv, vcl, rng, rate)
    res["test_per_unique_vector"] = sec
    # reproduce v6 (per-vector at old tau)
    v6 = json.loads(NETONLY_JSON.read_text())["phases"]["evaluate"]["result"]["network_only"]["per_seed"]["2"]["test"]
    res["reproduces_v6_per_vector"] = {"v6_fpr": v6["fpr_at_tau"], "v6_tpr": v6["tpr_at_tau"],
                                       "here_fpr": sec["old_tau"]["fpr"], "here_tpr": sec["old_tau"]["tpr"]}
    # ---- per class (class2) and per sub-attack (class1) on the test stream
    trv = keep & (s == 0)
    vav = keep & (s == 1)
    pos_of_rr = np.searchsorted(rr, rm["raw_row"])           # identity (rr sorted); kept for clarity
    assert np.array_equal(pos_of_rr, np.arange(len(rr)))
    zc = np.load(p4data.cache_path("x_iiotid", "B_noHostStats"), allow_pickle=False)
    vfine = fine[np.searchsorted(rr, zc["raw_row"])]          # fine label of each clean vector (its kept occurrence)
    train_fine, val_fine = set(vfine[trv]), set(vfine[vav])
    in_train_period = np.zeros(len(rr), bool)
    for c in classes:
        cv = cuts[c]["val_cut"] or cuts[c]["test_cut"]
        in_train_period |= (rl == c) & ~at_or_after(t, rr, cv)
    raw_train_fine = set(fine[in_train_period])
    rows = []
    for (c2, c1), g in pd.DataFrame({"c2": rl[tm], "c1": fine[tm]}).groupby(["c2", "c1"]):
        if c2 == ev_lab:
            continue
        idx = np.flatnonzero(tm)[g.index.to_numpy()]
        r = {"class2": c2, "class1": c1, "test_stream_rows": int(len(idx)),
             "test_stream_conflict_rows": int((kind[idx] == 1).sum()),
             "unseen_in_training_split": c1 not in train_fine, "in_validation_split": c1 in val_fine,
             "in_raw_training_period": c1 in raw_train_fine}
        for nm, tv in (("stream_tau", tau_new), ("old_tau", tau_old)):
            al = raw_score[idx] > tv
            b = boot_rates(al.astype(float), np.ones(len(idx), int), np.ones(len(idx)), rcl[idx], rng)
            r[f"detect_{nm}"] = float(al.mean())
            r[f"detect_{nm}_lo"], r[f"detect_{nm}_hi"] = b.get("tpr_lo"), b.get("tpr_hi")
            r[f"n_clusters"] = b.get("tpr_n_clusters")
        vt = te[(lab[te] == c2) & (vfine[te] == c1)]
        r["test_unique_vectors"] = int(len(vt))
        r["detect_unique_vectors_stream_tau"] = float((score[vt] > tau_new).mean()) if len(vt) else None
        r["detect_unique_vectors_old_tau"] = float((score[vt] > tau_old).mean()) if len(vt) else None
        rows.append(r)
    sub = pd.DataFrame(rows)
    sub.to_csv(OUTD / "xiiotid_netonly_subattacks_v7.csv", index=False)
    res["per_subattack"] = rows
    unseen = sub[sub["unseen_in_training_split"]]
    att = sub["test_stream_rows"].sum()
    res["unseen_summary"] = {"unseen_subattacks": unseen["class1"].tolist(),
                             "unseen_rows": int(unseen["test_stream_rows"].sum()), "attack_rows": int(att),
                             "unseen_share_of_attack_rows": float(unseen["test_stream_rows"].sum() / att),
                             "seen_detect_stream_tau": float((sub["detect_stream_tau"] * sub["test_stream_rows"])[
                                 ~sub["unseen_in_training_split"]].sum() / sub["test_stream_rows"][
                                 ~sub["unseen_in_training_split"]].sum()),
                             "unseen_detect_stream_tau": float((unseen["detect_stream_tau"] * unseen["test_stream_rows"]
                                                                ).sum() / unseen["test_stream_rows"].sum())}
    per_c2 = {}
    for c in classes:
        if c == ev_lab:
            continue
        m = tm & (rl == c)
        per_c2[c] = {"rows": int(m.sum()), "detect_stream_tau": float((raw_score[m] > tau_new).mean()),
                     "detect_old_tau": float((raw_score[m] > tau_old).mean())}
    res["per_class2"] = per_c2
    res["tau_new"], res["tau_old"] = float(tau_new), float(tau_old)
    # numeric environment: same weights scored on the desktop (other CPU, torch 2.14) instead of s28 (torch 2.6.0)
    sd = Wd["score"]
    raw_d = np.where(kind == 0, sd[np.where(kind == 0, vid, 0)], sd[n_cache + np.where(kind == 1, vid, 0)])
    tau_d, _ = calibrate(raw_d[vn])
    al_s, al_d = raw_score[tm] > tau_new, raw_d[tm] > tau_d
    res["numeric_env_sensitivity"] = {
        "primary_scores": "s28 CPU, ~/dacl_env python 3.10.12 torch 2.6.0+cu124 (the run's training / calibration "
                          "environment; validation scores bitwise equal to the run's val_logits.npz)",
        "desktop": json.loads((WORK / "netonly_scores_check.json").read_text()),
        "max_abs_score_diff_desktop_vs_s28": float(np.abs(sd.astype(np.float64) - score.astype(np.float64)).max()),
        "tau_stream_from_desktop_scores": float(tau_d), "tau_stream_from_desktop_scores_hex": f32_hex(tau_d),
        "test_stream_rows_with_different_alarm": int((al_s != al_d).sum()),
        "test_stream_rows_with_different_alarm_at_the_same_tau": int((al_s != (raw_d[tm] > tau_new)).sum()),
        "test_stream_fpr_tpr_desktop": rates(al_d.astype(float), yb[tm])}
    np.savez_compressed(WORK / "xiiotid_streams.npz", in_val=in_val, in_test=in_test)
    return res, tau_new


# ============================================================================ CIC random (registered release)
def cic_raw_scores_random(rm, keep, s, A):
    kind, vid = rm["kind"], rm["vid"]
    pos = np.full(len(s), -1, np.int64)
    va, te = np.flatnonzero(keep & (s == 1)), np.flatnonzero(keep & (s == 2))
    assert len(va) == len(A["val"]) and len(te) == len(A["test"])
    sc = np.full(len(s), np.nan, np.float32)
    sc[va], sc[te] = A["val"], A["test"]
    amb = A["extra"][:len(rm["amb_X"])]
    raw = np.where(kind == 0, sc[np.where(kind == 0, vid, 0)], amb[np.where(kind == 1, vid, 0)]).astype(np.float32)
    split = np.where(kind == 0, s[np.where(kind == 0, vid, 0)], -1).astype(np.int8)
    del pos
    return raw, split


def assign_conflict_rows(rl, kind, seed):
    """Per raw label: the audit's stratified 60/20/20 over a seeded permutation of the conflict raw rows."""
    idx = np.flatnonzero(kind == 1)
    y = pd.factorize(pd.Series(rl[idx]))[0]
    perm = np.random.default_rng(seed).permutation(len(idx))
    out = np.full(len(rl), -1, np.int8)
    out[idx] = audit.stratified_assign(y, perm)
    return out


def check_cic_bundle_scores(A, keep, s):
    """Re-score the CIC validation vectors with the v3 bundle (formats_v3, verified load) and compare."""
    if str(HERE) not in sys.path:
        sys.path.append(str(HERE))
    import formats_v3 as F3
    v, det = F3.verify_bundle_v3(CIC_EXPORT)
    z = np.load(p4data.cache_path("cic_iiot2025", "F_strict"), allow_pickle=False)
    va = np.flatnonzero(keep & (s == 1))
    sc, _ = det.scores(z["X"][va])
    return {"bundle_tau": float(det.threshold), "art_scores_tau": float(A["tau"]),
            "val_scores_max_abs_diff": float(np.abs(sc.astype(np.float64) - A["val"].astype(np.float64)).max()),
            "val_scores_bitwise_equal_share": float((sc == A["val"]).mean())}


def analyze_cic(rng, thr):
    A = np.load(PC.OUT / "art_scores_cic2025_binary.npz")     # earlier post hoc scores (other numeric env)
    S = np.load(WORK / "cic_scores_s28.npz")                   # PRIMARY: s28, the registered run's env, per split
    score, n_cache = S["score"], int(S["n_cache"])
    rm = build_rawmap("cic_iiot2025", "F_strict")
    keep, s, lab = key_mask("cic2025")
    kind, vid, rl = rm["kind"], rm["vid"], rm["raw_label"]
    yb = (rl != "benign").astype(int)
    raw = np.where(kind == 0, score[np.where(kind == 0, vid, 0)], score[n_cache + np.where(kind == 1, vid, 0)])
    split_clean = np.where(kind == 0, s[np.where(kind == 0, vid, 0)], -1).astype(np.int8)
    raw_art, _ = cic_raw_scores_random(rm, keep, s, A)
    man = json.loads((CIC_EXPORT / "manifest.json").read_bytes())
    tau_old = np.float32(float(man["threshold"]["tau"]))
    assert f32_hex(tau_old) == man["threshold"]["tau_f32_hex"]
    rate = thr["datasets"]["cic2025"]["false_alarms_per_hour"]["benign_events_per_hour"]
    rcl = raw_clusters("cic2025")
    res = {"bundle_score_check_desktop_vs_art_scores": check_cic_bundle_scores(A, keep, s)}
    va = np.flatnonzero(keep & (s == 1))
    te = np.flatnonzero(keep & (s == 2))
    tau_vec, _ = threshold_at_fpr(score[va][lab[va] == "benign"])
    msum = json.loads((CIC_EXPORT / "metrics_summary.json").read_bytes())["test"]["at_tau"]
    ybv = (lab[te] != "benign").astype(int)
    res["primary_scores"] = {
        "source": "s28 CPU, ~/dacl_env python 3.10.12 torch 2.6.0+cu124, 2 threads (the registered run's env); "
                  "chain/detector_score_s28_v7.py, per split in cache order (validation alone, as the run's pass)",
        "old_tau_reproduced_from_unique_val_vectors": bool(np.float32(tau_vec) == tau_old),
        "per_vector_test_at_old_tau": rates((score[te] > tau_old).astype(float), ybv),
        "registered_metrics_summary_test_at_tau": {"fpr": msum["fpr"], "tpr": msum["tpr"]},
        "max_abs_diff_vs_art_scores_val": float(np.abs(score[va].astype(np.float64) - A["val"]).max()),
        "max_abs_diff_vs_art_scores_test": float(np.abs(score[te].astype(np.float64) - A["test"]).max())}
    # empty-window / conflict vector census (scores of the conflict vectors)
    amb_sc = score[n_cache:]
    cnt = pd.DataFrame({"v": rm["vid"][kind == 1], "y": yb[kind == 1]}).groupby(["v", "y"]).size().unstack(fill_value=0)
    top = cnt.sum(axis=1).sort_values(ascending=False).index[:5]
    res["largest_conflict_vectors"] = [{"vector": int(v), "benign_rows": int(cnt.loc[v].get(0, 0)),
                                        "attack_rows": int(cnt.loc[v].get(1, 0)), "score": float(amb_sc[v]),
                                        "all_features_zero_or_nan": bool(np.all(np.nan_to_num(rm["amb_X"][v]) == 0)),
                                        "alarm_at_old_tau": bool(amb_sc[v] > tau_old)} for v in top]
    out = {}
    for seed in range(10):
        sa = assign_conflict_rows(rl, kind, seed)
        split = np.where(kind == 0, split_clean, sa)
        vn = (split == 1) & (yb == 0)
        tau_new, cal = calibrate(raw[vn])
        tm = split == 2
        r = {"tau": float(tau_new), "tau_f32_hex": f32_hex(tau_new), "calibration": cal}
        if seed == 0:
            cal.update({"rows": "every raw benign window whose split is validation: windows of clean VAL vectors "
                                "(each raw window counted) + windows of removed conflict vectors assigned to "
                                "validation per row by audit.stratified_assign (per raw label, permutation seed 0)",
                        "n_raw_rows": int(vn.sum()),
                        "n_of_which_clean_val_vector_windows": int((vn & (kind == 0)).sum()),
                        "n_of_which_conflict_windows": int((vn & (kind == 1)).sum()),
                        "raw_row_ids_sha256": sha_arr(np.sort(rm["raw_row"][vn]).astype(np.int64)),
                        "old_tau": float(tau_old), "old_tau_f32_hex": f32_hex(tau_old),
                        "val_stream_fpr_at_old_tau": float((raw[vn] > tau_old).mean())})
            prim = {}
            for nm, tv in (("stream_tau", tau_new), ("old_tau", tau_old)):
                al = raw[tm] > tv
                prim[nm] = {**boot(al, yb[tm], rcl[tm], rng, rate), "tau": float(tv), "tau_f32_hex": f32_hex(tv),
                            "excluding_conflict_rows": rates(al[kind[tm] == 0].astype(float), yb[tm][kind[tm] == 0]),
                            "conflict_rows_only": rates(al[kind[tm] == 1].astype(float), yb[tm][kind[tm] == 1]),
                            "per_class": {c: float(al[rl[tm] == c].mean()) for c in sorted(set(rl[tm])) if c != "benign"}}
                # all conflict rows at weight 1 (r3 'w = 1') for contrast
                m1 = (kind == 0) & (split_clean == 2) | (kind == 1)
                prim[nm]["incl_all_conflict_rows_w1"] = rates((raw[m1] > tv).astype(float), yb[m1])
            r["test_stream_primary"] = prim
            r["test_stream_counts"] = {"raw_rows": int(tm.sum()), "benign": int((tm & (yb == 0)).sum()),
                                       "attack": int((tm & (yb == 1)).sum()),
                                       "conflict_rows": int((tm & (kind == 1)).sum())}
            r["val_stream_all"] = {nm: rates((raw[split == 1] > tv).astype(float), yb[split == 1])
                                   for nm, tv in (("stream_tau", tau_new), ("old_tau", tau_old))}
            from r3_events import vec_clusters
            vcl = vec_clusters("cic2025")
            r["test_per_unique_vector"] = {nm: boot(score[te] > tv, ybv, vcl, rng, rate)
                                           for nm, tv in (("stream_tau", tau_new), ("old_tau", tau_old))}
            res["tau_new"] = float(tau_new)
            tau_primary = tau_new
            tau_a, _ = calibrate(raw_art[vn])
            res["numeric_env_sensitivity"] = {
                "art_scores": "posthoc/out/art_scores_cic2025_binary.npz (earlier post hoc scoring; differs from the "
                              "registered run's CPU pass in the last float bits)",
                "tau_stream_from_art_scores": float(tau_a), "tau_stream_from_art_scores_hex": f32_hex(tau_a),
                "test_stream_rows_with_different_alarm": int(((raw[tm] > tau_new) != (raw_art[tm] > tau_a)).sum()),
                "test_stream_fpr_tpr_art_scores": rates((raw_art[tm] > tau_a).astype(float), yb[tm])}
            np.savez_compressed(WORK / "cic_split_seed0.npz", split=split)
        r["test_stream"] = rates((raw[tm] > tau_new).astype(float), yb[tm])
        out[seed] = r
    res["primary_seed"] = 0
    res["by_assignment_seed"] = out
    taus = np.array([out[k]["tau"] for k in out])
    fp = np.array([out[k]["test_stream"]["fpr"] for k in out])
    tp = np.array([out[k]["test_stream"]["tpr"] for k in out])
    res["assignment_seed_sensitivity"] = {"seeds": list(out), "tau_min": float(taus.min()), "tau_max": float(taus.max()),
                                          "test_fpr_min": float(fp.min()), "test_fpr_max": float(fp.max()),
                                          "test_tpr_min": float(tp.min()), "test_tpr_max": float(tp.max())}
    res["tau_old"] = float(tau_old)
    res["conflict_vector_scores_vs_new_tau"] = {
        "conflict_benign_rows_alarmed_at_stream_tau": float((raw[(kind == 1) & (yb == 0)] > tau_primary).mean()),
        "conflict_attack_rows_alarmed_at_stream_tau": float((raw[(kind == 1) & (yb == 1)] > tau_primary).mean())}
    for x in res["largest_conflict_vectors"]:
        x["alarm_at_stream_tau"] = bool(x["score"] > tau_primary)
    return res, tau_primary


# ============================================================================ CIC device-blocked (contrast)
def analyze_cic_dev(rng, thr):
    import datasets as dsmod
    rm = build_rawmap("cic_iiot2025", "F_strict")
    kind, vid, rl = rm["kind"], rm["vid"], rm["raw_label"]
    yb = (rl != "benign").astype(int)
    keep, s, lab = key_mask("cic2025_dev")
    zph = np.load(PH_CACHE, allow_pickle=False)
    zf = np.load(p4data.cache_path("cic_iiot2025", "F_strict"), allow_pickle=False)
    assert np.array_equal(zph["raw_row"], zf["raw_row"]) and np.array_equal(zph["split_dev"], s)
    D = dsmod.load("cic_iiot2025")
    dev_raw = D["X"]["device_name"].to_numpy()[rm["raw_row"]]
    dev_vec = D["X"]["device_name"].to_numpy()[zf["raw_row"]]
    # (class, device) -> split of the clean vectors
    g = pd.DataFrame({"c": lab, "d": dev_vec, "s": s}).groupby(["c", "d"])["s"].agg(lambda x: sorted(set(x)))
    gmap = {k: v[0] for k, v in g.items() if len(v) == 1}
    multi = {k: v for k, v in g.items() if len(v) > 1}
    # PRIMARY: every raw window follows the split of its OWN (raw label, device) group (a window of a test device is
    # in the test stream even if its vector was kept from another device's window); web (1 device, split
    # chronologically in split_dev) by its own position against the web val / test cuts.
    t, rr, first_t, first_r = first_occurrence(rm, len(lab))
    cv = class_cut("web", keep, lab, s, 1, first_t, first_r)
    ct = class_cut("web", keep, lab, s, 2, first_t, first_r)
    web_split = np.where(at_or_after(t, rr, ct), 2, np.where(at_or_after(t, rr, cv), 1, 0)).astype(np.int8)
    own = pd.Series(gmap).reindex(pd.MultiIndex.from_arrays([rl, dev_raw])).to_numpy()
    split_own = np.where(np.isnan(own), -1, own).astype(np.int8)
    split_own[rl == "web"] = web_split[rl == "web"]
    # SENSITIVITY: clean rows follow their vector (as the frozen split), conflict rows their (label, device) group
    split_vec = np.where(kind == 0, s[np.where(kind == 0, vid, 0)], split_own).astype(np.int8)
    split_vec[(kind == 1) & (rl == "web")] = web_split[(kind == 1) & (rl == "web")]
    rcl = raw_clusters("cic2025")
    rate = thr["datasets"]["cic2025"]["false_alarms_per_hour"]["benign_events_per_hour"]
    rl_runs = pd.read_csv(RUNS_LONG)

    def run_seeds(split, full):
        seeds = {}
        for sd in range(5):
            z = np.load(DEV_ALLROWS / f"seed{sd}.npz")
            n_cache = int(z["n_cache"])
            sc = z["score"].astype(np.float32)
            raw = np.where(kind == 0, sc[np.where(kind == 0, vid, 0)], sc[n_cache + np.where(kind == 1, vid, 0)])
            tau_old = np.float32(z["tau"])
            va = np.flatnonzero(keep & (s == 1))
            tau_re, _ = threshold_at_fpr(sc[va][lab[va] == "benign"])
            vn = (split == 1) & (yb == 0)
            tau_new, cal = calibrate(raw[vn])
            cal.update({"n_raw_rows": int(vn.sum()), "n_of_which_conflict_windows": int((vn & (kind == 1)).sum())})
            tm = split == 2
            r = {"tau_old": float(tau_old),
                 "tau_old_reproduced_from_unique_val_vectors": bool(np.float32(tau_re) == tau_old),
                 "composition": {p: {"benign": int(((split == i) & (yb == 0)).sum()),
                                     "benign_conflict": int(((split == i) & (yb == 0) & (kind == 1)).sum()),
                                     "attack": int(((split == i) & (yb == 1)).sum()),
                                     "attack_conflict": int(((split == i) & (yb == 1) & (kind == 1)).sum()),
                                     "benign_devices": int(len(set(dev_raw[(split == i) & (yb == 0)])))}
                                 for i, p in ((1, "val"), (2, "test"))},
                 "tau_stream": float(tau_new), "tau_stream_f32_hex": f32_hex(tau_new), "calibration": cal}
            te = np.flatnonzero(keep & (s == 2))
            ybv = (lab[te] != "benign").astype(int)
            for nm, tv in (("stream_tau", tau_new), ("old_tau", tau_old)):
                al = raw[tm] > tv
                if full:
                    r[f"test_stream_{nm}"] = {**boot(al, yb[tm], rcl[tm], rng, rate),
                                              "per_class": {c: float(al[rl[tm] == c].mean()) for c in sorted(set(rl[tm]))
                                                            if c != "benign"}}
                else:
                    r[f"test_stream_{nm}"] = {**rates(al.astype(float), yb[tm]),
                                              "alarms_per_site_hour": rates(al.astype(float), yb[tm])["fpr"] * rate}
                r[f"test_per_unique_vector_{nm}"] = rates((sc[te] > tv).astype(float), ybv)
            row = rl_runs[(rl_runs.key == "cic2025_dev") & (rl_runs.task == "binary") & (rl_runs.model == "cnn") &
                          (rl_runs.seed == sd)].iloc[0]
            r["runs_long"] = {"test_macro_f1": float(row.test_macro_f1), "fpr_tau": float(row.fpr_tau),
                              "tpr_tau": float(row.tpr_tau), "tau": float(row.tau), "roc_auc": float(row.roc_auc)}
            seeds[sd] = r
        return seeds

    seeds = run_seeds(split_own, True)
    seeds_vec = run_seeds(split_vec, False)
    rand = rl_runs[(rl_runs.key == "cic2025") & (rl_runs.task == "binary") & (rl_runs.model == "cnn")]
    dev = rl_runs[(rl_runs.key == "cic2025_dev") & (rl_runs.task == "binary") & (rl_runs.model == "cnn")]

    def ms(df, c):
        return {"mean": float(df[c].mean()), "sd": float(df[c].std(ddof=1)), "min": float(df[c].min()),
                "max": float(df[c].max())}
    summ = {"random_cnn_5_seeds_per_vector_own_tau": {c: ms(rand, c) for c in ("test_macro_f1", "fpr_tau", "tpr_tau",
                                                                                "roc_auc")},
            "device_blocked_cnn_5_seeds_per_vector_own_tau": {c: ms(dev, c) for c in ("test_macro_f1", "fpr_tau",
                                                                                      "tpr_tau", "roc_auc")}}
    for key in ("test_stream_stream_tau", "test_stream_old_tau"):
        for m in ("fpr", "tpr", "alarms_per_site_hour"):
            v = np.array([seeds[k][key][m] for k in seeds])
            summ[f"device_blocked_{key}_{m}"] = {"mean": float(v.mean()), "min": float(v.min()), "max": float(v.max())}
    sens = {}
    for key in ("test_stream_stream_tau", "test_stream_old_tau"):
        for m in ("fpr", "tpr", "alarms_per_site_hour"):
            v = np.array([seeds_vec[k][key][m] for k in seeds_vec])
            sens[f"{key}_{m}"] = {"mean": float(v.mean()), "min": float(v.min()), "max": float(v.max())}
    return {"raw_row_assignment": {
                "primary_rule": "every raw window (clean or conflict) -> split_dev of its OWN (raw label, device) group; "
                                "web (1 device, chronological in split_dev) by its own position against the web "
                                "val / test cuts",
                "sensitivity_rule": "clean windows follow their vector's split_dev (as the frozen split); conflict "
                                    "windows by their (raw label, device) group / web cuts",
                "primary_counts": {str(k): int((split_own == k).sum()) for k in (-1, 0, 1, 2)},
                "primary_unassigned_by_label": pd.Series(rl[split_own == -1]).value_counts().to_dict(),
                "clean_windows_whose_own_group_split_differs_from_their_vector_split": int(
                    ((kind == 0) & (split_own != split_vec)).sum()),
                "groups_with_several_splits": {f"{k[0]}|{k[1]}": v for k, v in multi.items()}},
            "per_seed": seeds, "summary": summ,
            "sensitivity_vector_follow": {"per_seed": seeds_vec, "summary": sens}}


def cmd_analyze():
    rng = np.random.default_rng(SEED_BOOT)
    thr = json.loads(THR.read_text())
    res = {"schema": "p4-v7-detector-stream/1", "post_hoc": True, "created": now(),
           "note": "POST HOC (v7 fix round, TRIAGE C1-C3). Stream recalibration of tau on raw validation streams; "
                   "test-period stream metrics primary. Nothing registered.",
           "code_sha256": {"chain/detector_stream_v7.py": sha_file(__file__)},
           "inputs_sha256": {str(p.relative_to(P4)): sha_file(p) for p in (
               WORK / "cic_scores_s28.npz", CIC_EXPORT / "manifest.json",
               NETONLY_RUN / "weights.safetensors", NETONLY_RUN / "run.json", PC.OUT / "art_scores_cic2025_binary.npz",
               PC.OUT / "rawmap_x_iiotid__B_noHostStats.npz", PC.OUT / "rawmap_cic_iiot2025__F_strict.npz",
               PC.OUT / "period_xiiotid.npy", PH_CACHE, THR, RUNS_LONG, WORK / "netonly_scores_s28.npz",
               *[DEV_ALLROWS / f"seed{k}.npz" for k in range(5)])},
           "bootstrap": {"B": 2000, "seed": SEED_BOOT, "function": "posthoc/r3_events.boot_rates"}}
    log("analyze: X-IIoTID network-only")
    res["xiiotid_netonly"], _ = analyze_xiiotid(rng, thr)
    log(f"  tau_new {res['xiiotid_netonly']['tau_new']} (old {res['xiiotid_netonly']['tau_old']})")
    log("analyze: CIC random (registered release)")
    res["cic2025"], _ = analyze_cic(rng, thr)
    log(f"  tau_new {res['cic2025']['tau_new']} (old {res['cic2025']['tau_old']})")
    log("analyze: CIC device-blocked (contrast)")
    res["cic2025_dev"] = analyze_cic_dev(rng, thr)
    (OUTD / "detector_stream_v7.json").write_text(json.dumps(res, indent=1, default=jd))
    log("analyze: wrote detector_stream_v7.json")


# ============================================================================ tables (from the result JSON only)
def irreducible_netonly():
    """Binary label conflicts of the 25-feature vectors over ALL raw rows (the network-only release cannot separate
    rows whose 25 network features are identical): rows of the test-period stream in such vectors and the rows that
    are wrong under ANY decision rule (minority binary label within the vector, counted over the test stream)."""
    rm = build_rawmap("x_iiotid", "B_noHostStats")
    z = np.load(p4data.cache_path("x_iiotid", "B_noHostStats"), allow_pickle=False)
    F = z["features"].tolist()
    ix = [j for j, f in enumerate(F) if f not in HOST_LOG]
    hv = pd.util.hash_pandas_object(pd.DataFrame(np.vstack([z["X"][:, ix], rm["amb_X"][:, ix]])), index=False).to_numpy()
    kind, vid = rm["kind"], rm["vid"]
    n_cache = len(z["X"])
    hr = hv[np.where(kind == 0, vid, n_cache + vid)]
    yb = (rm["raw_label"] != "Normal").astype(int)
    tm = np.load(WORK / "xiiotid_streams.npz")["in_test"]
    df = pd.DataFrame({"h": hr, "y": yb})
    both = df.groupby("h")["y"].nunique()
    conf_h = set(both.index[both.to_numpy() > 1])
    in_conf = np.isin(hr, list(conf_h))
    t = pd.DataFrame({"h": hr[tm], "y": yb[tm]})
    cnt = t.groupby(["h", "y"]).size().unstack(fill_value=0)
    irr = int(cnt.min(axis=1).sum()) if cnt.shape[1] == 2 else 0
    return {"vectors_25_with_both_binary_labels_over_all_raw_rows": int(len(conf_h)),
            "raw_rows_in_such_vectors_all": int(in_conf.sum()),
            "test_stream_rows_in_such_vectors": int((in_conf & tm).sum()),
            "test_stream_rows_in_such_vectors_normal": int((in_conf & tm & (yb == 0)).sum()),
            "test_stream_rows_in_such_vectors_attack": int((in_conf & tm & (yb == 1)).sum()),
            "test_stream_irreducible_binary_error_rows": irr, "test_stream_rows": int(tm.sum())}


def f4(x):
    return "" if x is None else f"{x:.4f}"


def pct(x, d=2):
    return "" if x is None else f"{100 * x:.{d}f}"


def cmd_tables():
    res = json.loads((OUTD / "detector_stream_v7.json").read_text())
    irr = irreducible_netonly()
    res_irr = {"xiiotid_netonly_irreducible_25_feature_conflicts": irr}
    (OUTD / "detector_stream_v7_irreducible.json").write_text(json.dumps(res_irr, indent=1))
    L = ["# POST HOC tables (v7 detector recalibration) - generated by chain/detector_stream_v7.py tables", "",
         "Every number below is read from runs/v7/detector/detector_stream_v7.json (and _irreducible.json).", ""]
    x, c = res["xiiotid_netonly"], res["cic2025"]
    c0 = c["by_assignment_seed"]["0"]
    L += ["## T1 Calibration (validation rows only)", "",
          "| release | val Normal raw rows n | k | tau (stream) | f32 hex | previous tau | previous hex | "
          "val-stream FPR at stream tau | at previous tau |", "|---|---|---|---|---|---|---|---|---|"]
    for nm, cal in (("X-IIoTID network-only", x["calibration"]), ("CIC IIoT 2025 (random)", c0["calibration"])):
        L.append(f"| {nm} | {cal['n_val_normal']} | {cal['k']} | {cal['tau']!r} | {cal['tau_f32_hex']} | "
                 f"{cal['old_tau']!r} | {cal['old_tau_f32_hex']} | {pct(cal['val_fpr_at_tau'], 3)} % | "
                 f"{pct(cal['val_stream_fpr_at_old_tau'], 3)} % |")
    L += ["", "## T2 PRIMARY: raw TEST stream (conflict rows at their raw labels), 95 % cluster-bootstrap intervals", "",
          "| release | tau | FPR % [95 % CI] | TPR [95 % CI] | alarms / site-hour [95 % CI] | benign / attack rows | "
          "clusters benign / attack |", "|---|---|---|---|---|---|---|"]
    for nm, pr, unit in (("X-IIoTID network-only", x["test_stream_primary"], "per active hour, 1,685.7 benign flows"),
                         ("CIC IIoT 2025 (random)", c0["test_stream_primary"], "38-device site, 136,800 windows")):
        for t in ("stream_tau", "old_tau"):
            r = pr[t]
            L.append(f"| {nm} | {'stream' if t == 'stream_tau' else 'previous'} {r['tau_f32_hex']} | "
                     f"{pct(r['fpr'])} [{pct(r['fpr_lo'])}, {pct(r['fpr_hi'])}] | {f4(r['tpr'])} [{f4(r['tpr_lo'])}, "
                     f"{f4(r['tpr_hi'])}] | {r['alarms_per_site_hour']:.1f} [{r['alarms_per_site_hour_lo']:.1f}, "
                     f"{r['alarms_per_site_hour_hi']:.1f}] ({unit}) | {int(r['fpr_n_events'])} / {int(r['tpr_n_events'])} | "
                     f"{r['fpr_n_clusters']} / {r['tpr_n_clusters']} |")
    L += ["", "## T3 Secondary: per unique clean test vector (the registered unit)", "",
          "| release | tau | FPR % [95 % CI] | TPR [95 % CI] |", "|---|---|---|---|"]
    for nm, pr in (("X-IIoTID network-only", x["test_per_unique_vector"]), ("CIC IIoT 2025 (random)", c0["test_per_unique_vector"])):
        for t in ("stream_tau", "old_tau"):
            r = pr[t]
            L.append(f"| {nm} | {'stream' if t == 'stream_tau' else 'previous'} | {pct(r['fpr'])} [{pct(r['fpr_lo'])}, "
                     f"{pct(r['fpr_hi'])}] | {f4(r['tpr'])} [{f4(r['tpr_lo'])}, {f4(r['tpr_hi'])}] |")
    L += ["", "## T4 Test stream split by row kind (point estimates)", "",
          "| release | tau | clean-vector rows FPR % / TPR | conflict rows FPR % / TPR |", "|---|---|---|---|"]
    for nm, pr in (("X-IIoTID network-only", x["test_stream_primary"]), ("CIC IIoT 2025 (random)", c0["test_stream_primary"])):
        for t in ("stream_tau", "old_tau"):
            a, b = pr[t]["excluding_conflict_rows"], pr[t]["conflict_rows_only"]
            L.append(f"| {nm} | {t} | {pct(a['fpr'])} / {f4(a['tpr'])} (n {int(a['n_normal'])} / {int(a['n_attack'])}) | "
                     f"{pct(b['fpr'])} / {f4(b['tpr'])} (n {int(b['n_normal'])} / {int(b['n_attack'])}) |")
    L += ["", "## T5 X-IIoTID network-only: detection per sub-attack (class1) on the raw test-period stream", "",
          "| class2 | sub-attack | unseen in training split | in validation split | test-stream rows | "
          "detect at stream tau [95 % CI] | at previous tau | clusters | per unique test vector (stream / previous) |",
          "|---|---|---|---|---|---|---|---|---|"]
    for r in sorted(x["per_subattack"], key=lambda r: (not r["unseen_in_training_split"], r["class2"], r["class1"])):
        L.append(f"| {r['class2']} | {r['class1']} | {'YES' if r['unseen_in_training_split'] else 'no'} | "
                 f"{'yes' if r['in_validation_split'] else 'no'} | {r['test_stream_rows']} | "
                 f"{f4(r['detect_stream_tau'])} [{f4(r['detect_stream_tau_lo'])}, {f4(r['detect_stream_tau_hi'])}] | "
                 f"{f4(r['detect_old_tau'])} | {r['n_clusters']} | {f4(r['detect_unique_vectors_stream_tau'])} / "
                 f"{f4(r['detect_unique_vectors_old_tau'])} |")
    u = x["unseen_summary"]
    L += ["", f"Unseen sub-attacks: {', '.join(u['unseen_subattacks'])}: {u['unseen_rows']} of {u['attack_rows']} "
              f"attack rows of the test stream ({pct(u['unseen_share_of_attack_rows'], 1)} %); detection at the stream tau "
              f"{f4(u['unseen_detect_stream_tau'])} (unseen) vs {f4(u['seen_detect_stream_tau'])} (seen).", "",
          "Per class2 (test stream, stream tau / previous tau): " + "; ".join(
              f"{k} {f4(v['detect_stream_tau'])} / {f4(v['detect_old_tau'])} (n {v['rows']})" for k, v in x["per_class2"].items()),
          "", "Irreducible error of the 25-feature representation (" + json.dumps(irr) + ")", ""]
    d = res["cic2025_dev"]
    sm = d["summary"]
    L += ["## T6 CIC IIoT 2025: device-blocked (5 CNN runs, post hoc split) next to random", "",
          "| split | unit | tau | macro-F1 | FPR % | TPR | alarms / site-hour |", "|---|---|---|---|---|---|---|"]
    rr = sm["random_cnn_5_seeds_per_vector_own_tau"]
    L.append(f"| random (5 seeds, runs_long) | per unique vector | own (vector) | {f4(rr['test_macro_f1']['mean'])} "
             f"(sd {f4(rr['test_macro_f1']['sd'])}) | {pct(rr['fpr_tau']['mean'])} | {f4(rr['tpr_tau']['mean'])} | |")
    for t in ("stream_tau", "old_tau"):
        r = c0["test_stream_primary"][t]
        L.append(f"| random (registered release, seed 2) | raw test stream | {'stream' if t == 'stream_tau' else 'own (vector)'} | | "
                 f"{pct(r['fpr'])} [{pct(r['fpr_lo'])}, {pct(r['fpr_hi'])}] | {f4(r['tpr'])} [{f4(r['tpr_lo'])}, {f4(r['tpr_hi'])}] | "
                 f"{r['alarms_per_site_hour']:.0f} [{r['alarms_per_site_hour_lo']:.0f}, {r['alarms_per_site_hour_hi']:.0f}] |")
    dd = sm["device_blocked_cnn_5_seeds_per_vector_own_tau"]
    L.append(f"| device-blocked (5 seeds, runs_long) | per unique vector | own (vector) | {f4(dd['test_macro_f1']['mean'])} "
             f"(sd {f4(dd['test_macro_f1']['sd'])}) | {pct(dd['fpr_tau']['mean'])} | {f4(dd['tpr_tau']['mean'])} "
             f"(range {f4(dd['tpr_tau']['min'])}-{f4(dd['tpr_tau']['max'])}) | |")
    for t in ("stream_tau", "old_tau"):
        a, b, h = (sm[f"device_blocked_test_stream_{t}_{m}"] for m in ("fpr", "tpr", "alarms_per_site_hour"))
        L.append(f"| device-blocked (5 seeds, mean [min-max]) | raw test stream | {'stream (per seed)' if t == 'stream_tau' else 'own (vector)'} | | "
                 f"{pct(a['mean'])} [{pct(a['min'])}-{pct(a['max'])}] | {f4(b['mean'])} [{f4(b['min'])}-{f4(b['max'])}] | "
                 f"{h['mean']:.0f} [{h['min']:.0f}-{h['max']:.0f}] |")
    L += ["", "Device-blocked per seed (raw test stream at the per-seed stream tau, 95 % cluster-bootstrap CI):", "",
          "| seed | own tau | stream tau | FPR % [CI] | TPR [CI] | alarms / site-hour | per-vector FPR % / TPR at own tau "
          "(= runs_long) |", "|---|---|---|---|---|---|---|"]
    for sd, r in d["per_seed"].items():
        a = r["test_stream_stream_tau"]
        pv = r["test_per_unique_vector_old_tau"]
        L.append(f"| {sd} | {r['tau_old']:.4f} | {r['tau_stream']:.4f} | {pct(a['fpr'])} [{pct(a['fpr_lo'])}, {pct(a['fpr_hi'])}] | "
                 f"{f4(a['tpr'])} [{f4(a['tpr_lo'])}, {f4(a['tpr_hi'])}] | {a['alarms_per_site_hour']:.0f} | "
                 f"{pct(pv['fpr'])} / {f4(pv['tpr'])} ({pct(r['runs_long']['fpr_tau'])} / {f4(r['runs_long']['tpr_tau'])}) |")
    L += ["", "CIC per class on the raw test stream: random (stream tau) " + json.dumps(
        {k: round(v, 4) for k, v in c0["test_stream_primary"]["stream_tau"]["per_class"].items()}),
          "", "device-blocked seed 2 (stream tau) " + json.dumps(
              {k: round(v, 4) for k, v in d["per_seed"]["2"]["test_stream_stream_tau"]["per_class"].items()}), ""]
    (OUTD / "tables_v7.md").write_text("\n".join(L), encoding="utf-8")
    log("tables: wrote tables_v7.md and detector_stream_v7_irreducible.json")


if __name__ == "__main__":
    OUTD.mkdir(parents=True, exist_ok=True)
    {"scores": cmd_scores, "analyze": cmd_analyze, "tables": cmd_tables}[sys.argv[1]]()
