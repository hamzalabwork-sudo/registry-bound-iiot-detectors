"""POST HOC (paper 4, v8 fix round; reviews/round7/TRIAGE.md A4, R7 M2): network-only X-IIoTID release rebuilt with
deduplication and label-conflict handling redone AT THE 25 NETWORK FEATURES.

EVERYTHING HERE IS POST HOC (decided after the round-7 reviews; not pre-registered; never confirmatory).

Defect (R7 M2): the v6/v7 network-only release dropped the 8 host-log columns from the 33-feature clean split without
re-running dedup / conflict removal, so 1,837 of 87,045 unique test vectors (781 with the opposite label only) and
2,498 validation vectors had a 25-feature projection that also occurs in training.

Split rule (v8), on RAW rows of the audit variant (posthoc/out/rawmap_x_iiotid__B_noHostStats.npz: every raw row of
the variant, including the rows of the 926 removed 33-feature conflict vectors), projected to the 25 network features:
  1. Period of a raw row: its own position (time, NaN -> +inf, then raw row id) against the FROZEN per-class cuts of
     the per-class chronological split (r3 / detector_stream_v7 definition; the re-derived test period is asserted
     equal to posthoc/out/period_xiiotid.npy). train = before the class's validation cut, val = [val cut, test cut),
     test = from the test cut on.
  2. Owner of a 25-feature vector = the EARLIEST period in which any of its raw rows occurs (train < val < test).
     A vector belongs to exactly one split: rows of a vector in a later period than its owner are removed from that
     split (never moved into training). Uses feature values and periods only - no label.
  3. Training set: one row per train-owned vector (its first occurrence); vectors whose TRAIN rows carry both binary
     labels (Normal and attack) are dropped (train labels only). Label = the class of the first occurrence.
  4. Validation set (early stopping, the run's own per-vector tau): one row per val-owned vector; vectors whose VAL
     rows carry both binary labels are dropped (validation labels only).
  5. Test: every raw test-period row of a test-owned vector; NO label-based cleaning (test labels are never used to
     build the split). Conflicting test vectors are kept at their raw labels (counted for the report only).
Residual dependences (stated): the per-class cut positions are those of the frozen split, which was built after the
audit's 33-feature dedup / conflict removal over all rows; and a per-class chronological split by construction places
a row by its own class label (also for test-period rows). The audit itself is not changed.

Training: the selected architecture (cnn) with its chosen configuration for xiiotid / binary (cfg 0) and the frozen
PROTOCOL_P4 hyperparameters via train/train_run.py UNCHANGED (dataset dict injected in-process, as v6 did); seeds 0-4;
export seed by the protocol's median rule (validation macro-F1, 3rd of 5 sorted by (F1, seed)). s28 CPU.

  python xiiotid_netonly_v8.py split                 (desktop) -> runs/v8/detector/work/{xiiotid_v8_split.npz,
                                                      xiiotid_v8_trainval.npz, xiiotid_v8_vectors.npz}, split_v8.json
  python xiiotid_netonly_v8.py train  <train dir> <work dir> [threads]     (s28) 5 seeds -> <work>/runs/...
  python xiiotid_netonly_v8.py score  <train dir> <work dir> [threads]     (s28) scores of every unique 25-vector
"""
import os

for _v in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
    os.environ.setdefault(_v, "4")
os.environ.setdefault("CUDA_VISIBLE_DEVICES", "")

import datetime  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

import numpy as np  # noqa: E402

HERE = Path(__file__).resolve().parent
P4 = HERE.parent
OUTD = HERE / "runs" / "v8" / "detector"
WORK = OUTD / "work"
KEY, PARENT, TASK, NORMAL = "xiiotid_netonly_v8", "xiiotid", "binary", "Normal"
SEEDS = [0, 1, 2, 3, 4]
CFG = 0
HOST_LOG_FEATURES = ["OSSEC_alert", "OSSEC_alert_level", "Login_attempt", "Succesful_login", "File_activity",
                     "Process_activity", "read_write_physical.process", "is_privileged"]


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def sha_arr(a):
    return hashlib.sha256(np.ascontiguousarray(a).tobytes()).hexdigest()


def log(msg):
    p = OUTD / "PROGRESS_detector.md"
    if p.exists():
        with open(p, "a", encoding="utf-8") as f:
            f.write(f"- {now()} {msg}\n")
    print(msg, flush=True)


# ============================================================================ split (desktop)
def first_occurrence(t, rr, kind, vid, n_vec):
    first_t = np.full(n_vec, np.inf)
    first_r = np.full(n_vec, np.iinfo(np.int64).max)
    m = kind == 0
    order = np.lexsort((rr[m], t[m]))
    v_sorted = vid[m][order]
    _, fi = np.unique(v_sorted, return_index=True)
    vv = v_sorted[fi]
    first_t[vv] = t[m][order][fi]
    first_r[vv] = rr[m][order][fi]
    return first_t, first_r


def class_cut(c, lab, s, split_id, first_t, first_r):
    tv = np.flatnonzero((lab == c) & (s == split_id))
    if not len(tv):
        return None
    j = tv[np.lexsort((first_r[tv], first_t[tv]))[0]]
    return float(first_t[j]), int(first_r[j])


def at_or_after(t, rr, cut):
    ct, cr = cut
    return (t > ct) | ((t == ct) & (rr >= cr))


def vector_ids(X):
    """Exact 25-feature identity: -0.0 == 0.0, NaN == NaN (missing)."""
    A = np.array(X, np.float64, copy=True)
    A[A == 0] = 0.0
    A[np.isnan(A)] = np.nan
    A = np.ascontiguousarray(A)
    v = A.view(np.dtype((np.void, A.dtype.itemsize * A.shape[1]))).ravel()
    _, first, inv = np.unique(v, return_index=True, return_inverse=True)
    return inv.astype(np.int64), first


def cmd_split():
    WORK.mkdir(parents=True, exist_ok=True)
    rm = dict(np.load(P4 / "posthoc" / "out" / "rawmap_x_iiotid__B_noHostStats.npz", allow_pickle=False))
    z = np.load(P4 / "train" / "cache" / "x_iiotid__B_noHostStats.npz", allow_pickle=False)
    F33 = z["features"].tolist()
    assert rm["features"].tolist() == F33
    keep_ix = [j for j, f in enumerate(F33) if f not in HOST_LOG_FEATURES]
    F25 = [F33[j] for j in keep_ix]
    kinds25 = [str(z["kinds"][j]) for j in keep_ix]
    assert len(F25) == 25
    kind, vid, rr = rm["kind"], rm["vid"], rm["raw_row"]
    assert np.all(np.diff(rr) > 0)
    rl, fine = rm["raw_label"], rm["raw_fine"]
    t = np.nan_to_num(rm["raw_time"], nan=np.inf)
    X33 = np.where((kind == 0)[:, None], z["X"][np.where(kind == 0, vid, 0)], rm["amb_X"][np.where(kind == 1, vid, 0)])
    X25 = X33[:, keep_ix]
    # ---- periods from the frozen per-class cuts (as detector_stream_v7 / r3)
    lab_c, s_c = z["label"].astype(str), z["split_time_per_class"]
    first_t, first_r = first_occurrence(t, rr, kind, vid, len(lab_c))
    classes = sorted(set(lab_c.tolist()))
    period = np.zeros(len(rr), np.int8)
    cuts = {}
    for c in classes:
        cv = class_cut(c, lab_c, s_c, 1, first_t, first_r)
        ct = class_cut(c, lab_c, s_c, 2, first_t, first_r)
        cuts[c] = {"val_cut": cv, "test_cut": ct}
        rowc = rl == c
        a_t = at_or_after(t, rr, ct)
        period[rowc & a_t] = 2
        if cv is not None:
            period[rowc & at_or_after(t, rr, cv) & ~a_t] = 1
    per_r3 = np.load(P4 / "posthoc" / "out" / "period_xiiotid.npy")
    assert np.array_equal(per_r3, period == 2), "test period differs from posthoc/out/period_xiiotid.npy"
    # ---- 25-feature identity, owner = earliest period
    u, ufirst = vector_ids(X25)
    nU = int(u.max()) + 1
    owner = np.full(nU, 3, np.int8)
    np.minimum.at(owner, u, period)
    row_owner = owner[u]
    yb = (rl != NORMAL).astype(np.int8)
    # first occurrence (time, raw row) of each vector within a given period
    order = np.lexsort((rr, t))

    def first_in(mask):
        idx = order[mask[order]]
        uu = u[idx]
        _, fi = np.unique(uu, return_index=True)
        return idx[fi]                                    # raw-row positions, one per vector present in mask

    def binary_conflict(mask):
        has0 = np.zeros(nU, bool)
        has1 = np.zeros(nU, bool)
        has0[u[mask & (yb == 0)]] = True
        has1[u[mask & (yb == 1)]] = True
        return has0 & has1

    tr_rows = period == 0
    va_rows = (period == 1) & (row_owner == 1)
    te_rows = (period == 2) & (row_owner == 2)
    conf_tr = binary_conflict(tr_rows)
    conf_va = binary_conflict(va_rows)
    conf_te_report_only = binary_conflict(te_rows)          # REPORT ONLY (never used to clean the split)
    tr_first = first_in(tr_rows)
    tr_first = tr_first[~conf_tr[u[tr_first]]]
    va_first = first_in(va_rows)
    va_first = va_first[~conf_va[u[va_first]]]
    # multi-attack-class collisions inside binary-consistent train / val vectors (label = first occurrence)
    def multi_class(mask):
        import pandas as pd
        df = pd.DataFrame({"u": u[mask], "c": rl[mask]}).drop_duplicates()
        return int((df.groupby("u").size() > 1).sum())
    cls_tv = sorted(set(rl[tr_first].tolist()) | set(rl[va_first].tolist()))
    ci = {c: i for i, c in enumerate(cls_tv)}
    # ---- counts per split and class (raw rows and vectors removed)
    counts = {"raw_rows_total": int(len(rr)), "unique_25_vectors_total": nU,
              "unique_33_vectors": int(len(lab_c) + len(rm["amb_X"])), "per_class": {}}
    for c in classes:
        rc = rl == c
        d = {}
        for p, name in ((0, "train"), (1, "val"), (2, "test")):
            m = rc & (period == p)
            d[f"{name}_period_raw_rows"] = int(m.sum())
            d[f"{name}_period_vectors"] = int(len(np.unique(u[m])))
            if p > 0:
                rem = m & (row_owner < p)
                d[f"{name}_raw_rows_removed_vector_in_earlier_split"] = int(rem.sum())
                d[f"{name}_vectors_removed_vector_in_earlier_split"] = int(len(np.unique(u[rem])))
        d["train_vectors_dropped_binary_conflict"] = int(len(np.unique(u[rc & tr_rows][conf_tr[u[rc & tr_rows]]])))
        d["val_vectors_dropped_binary_conflict"] = int(len(np.unique(u[rc & va_rows][conf_va[u[rc & va_rows]]])))
        d["train_set_rows"] = int((rl[tr_first] == c).sum())
        d["val_set_rows"] = int((rl[va_first] == c).sum())
        d["test_raw_rows_kept"] = int((rc & te_rows).sum())
        d["test_vectors_kept"] = int(len(np.unique(u[rc & te_rows])))
        counts["per_class"][c] = d
    tot = {}
    for k in next(iter(counts["per_class"].values())):
        if "vectors" in k and "dropped" not in k and "set_rows" not in k:
            continue                                      # vectors are not additive over classes (conflicts)
        tot[k] = int(sum(v[k] for v in counts["per_class"].values()))
    for p, name in ((1, "val"), (2, "test")):
        m = period == p
        rem = m & (row_owner < p)
        tot[f"{name}_vectors_removed_vector_in_earlier_split"] = int(len(np.unique(u[rem])))
        tot[f"{name}_period_vectors"] = int(len(np.unique(u[m])))
    tot["train_vectors_dropped_binary_conflict"] = int(conf_tr.sum())
    tot["val_vectors_dropped_binary_conflict"] = int(conf_va.sum())
    tot["train_set_rows"], tot["val_set_rows"] = int(len(tr_first)), int(len(va_first))
    tot["test_raw_rows_kept"] = int(te_rows.sum())
    tot["test_vectors_kept"] = int(len(np.unique(u[te_rows])))
    tot["test_vectors_with_both_binary_labels_REPORT_ONLY"] = int(conf_te_report_only.sum())
    tot["train_vectors_with_several_attack_classes_label_first_occurrence"] = multi_class(tr_rows & ~conf_tr[u])
    tot["val_vectors_with_several_attack_classes_label_first_occurrence"] = multi_class(va_rows & ~conf_va[u])
    counts["totals"] = tot
    # ---- disjointness check
    sets = [set(u[tr_first].tolist()), set(u[va_first].tolist()), set(u[te_rows].tolist())]
    disj = {"train_val": len(sets[0] & sets[1]), "train_test": len(sets[0] & sets[2]), "val_test": len(sets[1] & sets[2])}
    assert not any(disj.values()), disj
    # also: test vectors absent from EVERY train/val-period row (stronger: absent even from dropped conflict rows)
    tv_any = set(u[period < 2].tolist())
    disj["test_vectors_seen_in_any_train_or_val_period_row"] = len(sets[2] & tv_any)
    # ---- v7 comparison (R7's numbers: 33-feature split projected to 25 features)
    te7 = np.flatnonzero(s_c == 2)
    tr7 = np.flatnonzero(s_c == 0)
    va7 = np.flatnonzero(s_c == 1)
    u_c, _ = vector_ids(z["X"][:, keep_ix])
    tr7u = set(u_c[tr7].tolist())
    lab7 = (lab_c != NORMAL).astype(int)
    trlabs = {}
    for i in tr7:
        trlabs.setdefault(u_c[i], set()).add(lab7[i])
    coll_te = [i for i in te7 if u_c[i] in tr7u]
    opp_te = [i for i in coll_te if trlabs[u_c[i]] == {1 - lab7[i]}]
    coll_va = [i for i in va7 if u_c[i] in tr7u]
    v7cmp = {"v7_test_unique_33_vectors": int(len(te7)), "v7_test_vectors_25_projection_in_train": len(coll_te),
             "v7_test_of_which_opposite_label_only": len(opp_te), "v7_val_vectors_25_projection_in_train": len(coll_va),
             "note": "recomputation of R7 M2 (33-feature clean split projected to 25 features)"}
    # ---- training / validation sets (no test row, no test label)
    Xtr, Xva = X25[tr_first], X25[va_first]
    ytr = np.array([ci[c] for c in rl[tr_first]], np.int64)
    yva = np.array([ci[c] for c in rl[va_first]], np.int64)
    np.savez_compressed(WORK / "xiiotid_v8_trainval.npz", X_train=Xtr, y_train=ytr, raw_row_train=rr[tr_first],
                        X_val=Xva, y_val=yva, raw_row_val=rr[va_first], features=np.array(F25),
                        kinds=np.array(kinds25), classes=np.array(cls_tv), normal_index=ci[NORMAL])
    # every unique 25-vector (features only, no label) for scoring; raw-row mapping kept on the desktop
    U = X25[ufirst]
    np.savez_compressed(WORK / "xiiotid_v8_vectors.npz", U=U, features=np.array(F25))
    np.savez_compressed(WORK / "xiiotid_v8_split.npz", raw_row=rr, period=period, u=u, row_owner=row_owner,
                        tr_first=tr_first, va_first=va_first, te_rows=te_rows, kind=kind, yb=yb)
    desc = {"schema": "p4-v8-xiiotid-netonly-split/1", "post_hoc": True, "dataset_key": KEY, "parent_key": PARENT,
            "feature_subset": "network-only (25 features; 8 host-log features removed)",
            "dropped_features": HOST_LOG_FEATURES, "features": F25,
            "rule": __doc__.split("Split rule (v8)")[1].split("Training:")[0].strip(),
            "cuts": cuts, "counts": counts, "disjointness": disj, "v7_comparison": v7cmp,
            "classes_train_val": cls_tv,
            "train_raw_rows_sha256": sha_arr(np.sort(rr[tr_first])), "val_raw_rows_sha256": sha_arr(np.sort(rr[va_first])),
            "test_raw_rows_sha256": sha_arr(np.sort(rr[te_rows])),
            "inputs": {"rawmap": "posthoc/out/rawmap_x_iiotid__B_noHostStats.npz",
                       "rawmap_sha256": hashlib.sha256((P4 / "posthoc/out/rawmap_x_iiotid__B_noHostStats.npz").read_bytes()).hexdigest(),
                       "cache_sha256": hashlib.sha256((P4 / "train/cache/x_iiotid__B_noHostStats.npz").read_bytes()).hexdigest()},
            "files": {f: hashlib.sha256((WORK / f).read_bytes()).hexdigest()
                      for f in ("xiiotid_v8_trainval.npz", "xiiotid_v8_vectors.npz", "xiiotid_v8_split.npz")},
            "created": now(), "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    (OUTD / "split_v8.json").write_text(json.dumps(desc, indent=1))
    log(f"split: train {len(tr_first)} val {len(va_first)} test rows {int(te_rows.sum())}; disjoint {disj}; "
        f"v7 {v7cmp['v7_test_vectors_25_projection_in_train']}/{v7cmp['v7_test_unique_33_vectors']}")


# ============================================================================ train / score (s28)
def _dataset(work):
    z = np.load(Path(work) / "xiiotid_v8_trainval.npz", allow_pickle=False)
    desc = json.loads((Path(work) / "split_v8.json").read_text())
    sd = {k: desc[k] for k in ("schema", "dataset_key", "parent_key", "feature_subset", "dropped_features",
                               "train_raw_rows_sha256", "val_raw_rows_sha256", "test_raw_rows_sha256")}
    sd.update(src="x_iiotid", variant="B_noHostStats", split="time_per_class (v8 25-feature rebuild, POST HOC)",
              classes=z["classes"].tolist(), train_n=int(len(z["y_train"])), val_n=int(len(z["y_val"])),
              split_v8_json_sha256=hashlib.sha256((Path(work) / "split_v8.json").read_bytes()).hexdigest())
    return z, sd


def register(train_dir, work):
    sys.path.insert(0, str(train_dir))
    import p4data
    import train_run
    from p4common import array_sha256, canon_bytes, sha256_bytes
    z, sd = _dataset(work)
    p4data.DATASETS[KEY] = dict(p4data.DATASETS[PARENT], role="sensitivity", parent=PARENT,
                                note="POST HOC v8 network-only X-IIoTID: 25-feature dedup / conflict handling / "
                                     "split rebuilt (xiiotid_netonly_v8.py); not a registered dataset")

    def load(key, smoke=None, parts=("train", "val")):
        if key != KEY or smoke:
            raise KeyError(key)
        out = {"key": KEY, "features": z["features"].tolist(), "kinds": z["kinds"].tolist(),
               "classes": z["classes"].tolist(), "normal_index": int(z["normal_index"]), "smoke": None,
               "meta": {"post_hoc": True}}
        desc = dict(sd)
        for part in ("train", "val"):
            out[f"X_{part}"], out[f"y_{part}"] = z[f"X_{part}"], z[f"y_{part}"]
            out[f"raw_row_{part}"] = z[f"raw_row_{part}"]
            desc[f"{part}_data_sha256"] = sha256_bytes((array_sha256(z[f"X_{part}"]) +
                                                        array_sha256(z[f"y_{part}"])).encode())
        out["split_desc"] = desc
        out["split_sha256"] = sha256_bytes(canon_bytes(desc))
        return out
    train_run.load = load
    return train_run


def run_dir(work, seed):
    return Path(work) / "runs" / KEY / TASK / "cnn" / f"cfg{CFG}" / f"seed{seed}"


def cmd_train(train_dir, work, threads):
    train_run = register(train_dir, work)
    import p4models
    assert p4models.GRID["cnn"][CFG] == {"c": 16, "cap_index": 0, "lr": 0.001}, p4models.GRID["cnn"][CFG]
    rec = {"start": now(), "threads": threads, "runs": []}
    for s in SEEDS:
        rd = run_dir(work, s)
        if (rd / "run.json").exists():
            rec["runs"].append({"seed": s, "resumed": True})
            continue
        t0 = time.time()
        train_run.main(["--dataset", KEY, "--task", TASK, "--model", "cnn", "--cfg", str(CFG), "--seed", str(s),
                        "--out", str(rd), "--device", "cpu", "--threads", str(threads)])
        rec["runs"].append({"seed": s, "seconds": round(time.time() - t0, 1)})
        print("seed", s, "done", flush=True)
    vf = {s: json.loads((run_dir(work, s) / "run.json").read_text())["best_val_macro_f1"] for s in SEEDS}
    rec["export_seed_median_rule"] = sorted(vf, key=lambda s: (vf[s], s))[2]
    rec["val_macro_f1"] = vf
    rec["end"] = now()
    try:
        rec["loadavg_end"] = list(os.getloadavg())
    except OSError:
        pass
    (Path(work) / "train_v8.json").write_text(json.dumps(rec, indent=1))
    print(json.dumps(rec), flush=True)


def cmd_score(train_dir, work, threads):
    sys.path.insert(0, str(train_dir))
    import torch
    from p4load import load_run
    from p4metrics import binary_score
    from p4models import predict_logits
    torch.set_num_threads(threads)
    U = np.load(Path(work) / "xiiotid_v8_vectors.npz", allow_pickle=False)["U"]
    tv = np.load(Path(work) / "xiiotid_v8_trainval.npz", allow_pickle=False)
    out, chk = {}, {}
    for s in SEEDS:
        run, net, prep = load_run(run_dir(work, s), "cpu")
        lg = predict_logits(net, prep.transform(U.astype(np.float64)), torch.device("cpu"))
        out[f"seed{s}"] = binary_score(lg)
        # validation set alone, as the run's own pass -> bitwise check against val_logits.npz
        lv = predict_logits(net, prep.transform(tv["X_val"].astype(np.float64)), torch.device("cpu"))
        vz = np.load(run_dir(work, s) / "val_logits.npz")
        chk[f"seed{s}"] = {"val_pass_bitwise_equal_run_val_logits": bool(np.array_equal(lv, vz["logits"])),
                           "tau_run": run["threshold"]["tau"], "tau_run_hex": run["threshold"]["tau_f32_hex"],
                           "weights_sha256": run["hashes"]["weights_sha256"]}
    np.savez_compressed(Path(work) / "xiiotid_v8_scores.npz", **out, torch=torch.__version__,
                        python=sys.version.split()[0], threads=threads)
    (Path(work) / "xiiotid_v8_scores_check.json").write_text(json.dumps({**chk, "torch": torch.__version__}, indent=1))
    print("scored", len(U), "vectors x", len(SEEDS), "seeds; torch", torch.__version__, json.dumps(chk), flush=True)


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "split":
        cmd_split()
    elif cmd == "train":
        cmd_train(sys.argv[2], sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 4)
    elif cmd == "score":
        cmd_score(sys.argv[2], sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 4)
    else:
        raise SystemExit(__doc__)
