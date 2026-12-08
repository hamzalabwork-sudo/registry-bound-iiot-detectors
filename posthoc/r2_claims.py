"""POST HOC (paper 4, round 2; TRIAGE D2, D4; R8 M5(b), R1 M3). Evidence for three wording claims.

  drift     Is "not temporal drift" defensible? X-IIoTID: per seen sub-attack (in train, val and test) validation vs
            test recall / detection of every model; seen-only macro-F1 on a FIXED class set present in both parts;
            the round-1 seen-only gap. CIC: random vs time-blocked split (no unseen sub-attack in tblock test).
  timeline  When was Edge-IIoTset demoted? File modification times (local clock, KST = UTC+9) and the text anchors of
            the transcript-free files (DATA_AUDIT.md, PROTOCOL_P4.md, PLAN.md, train/results_s28, round-1 TRIAGE,
            draft 1 archive, POSTHOC.md, manuscript draft 2).
  audit     Which audit decisions used labels, and on which rows (code anchors in data/audit.py, datasets.py).

  python r2_claims.py   -> out/r2/C1_drift_subattacks.csv, C1_drift_fixedclass.csv, C1_drift_cic.csv,
                           C2_timeline.csv, C3_audit_label_use.json
"""
import datetime as dt
import json
import re

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score

from r2_common import R2, register_r2_keys
from common import HERE, OUT, P4, p4data
import aggregate_ph as A

register_r2_keys()
MODELS = A.ALL


def val_preds_xiiotid():
    """-> dict (task, model, seed) -> (raw_row, y_multi, pred) ; binary pred = alarm at tau."""
    out = {}
    z = np.load(HERE / "s28r2" / "valpreds_xiiotid.npz")
    keys = {tuple(k.split("|")[:3]) for k in z.files}
    for task, m, sd in keys:
        k = f"{task}|{m}|{sd}"
        rr, y = z[k + "|raw_row"], z[k + "|y_multi"]
        p = (z[k + "|score"] > np.float32(z[k + "|tau"])).astype(int) if task == "binary" else z[k + "|pred"].astype(int)
        out[(task, m, int(sd))] = (rr, y, p)
    Dv = p4data.load("xiiotid", parts=("val",))
    for task in ("binary", "multiclass"):
        for m in ("xgb", "rf", "mlp"):
            for sd in range(5):
                cfg = A.TAB_CH[m]["xiiotid"][task]["cfg"]
                if m == "mlp":
                    p = HERE / "s28" / "fetched" / "runs_mlp" / "xiiotid" / task / "mlp" / f"cfg{cfg}" / f"seed{sd}"
                    zz = np.load(p / "val_logits.npz")
                    lg = zz["logits"]
                    if task == "binary":
                        tau = json.loads((p / "run.json").read_text())["threshold"]["tau"]
                        pr = ((lg[:, 1] - lg[:, 0]).astype(np.float32) > np.float32(tau)).astype(int)
                    else:
                        pr = lg.argmax(1).astype(int)
                else:
                    p = HERE / "runs_tab" / "xiiotid" / task / m / f"cfg{cfg}" / f"seed{sd}"
                    zz = np.load(p / "val_scores.npz")
                    if task == "binary":
                        tau = json.loads((p / "run.json").read_text())["threshold"]["tau"]
                        pr = (zz["score"] > np.float32(tau)).astype(int)
                    else:
                        pr = zz["pred"].astype(int)
                out[(task, m, sd)] = (Dv["raw_row_val"], Dv["y_val"], pr)
    return out, Dv


def drift():
    S = np.load(OUT / "xiiotid_seen.npz")
    fine = dict(zip(S["raw_row"].tolist(), S["fine"].tolist()))
    seen = dict(zip(S["raw_row"].tolist(), S["seen"].tolist()))
    VP, Dv = val_preds_xiiotid()
    Dt = p4data.load("xiiotid", parts=("test",))
    classes = Dt["classes"]
    ni = Dt["normal_index"]
    f_te = np.array([fine[r] for r in Dt["raw_row_test"].tolist()])
    s_te = np.array([seen[r] for r in Dt["raw_row_test"].tolist()], bool)
    # sub-attacks present in train, val and test
    zc = pd.read_csv(OUT / "xiiotid_class1_by_split.csv") if (OUT / "xiiotid_class1_by_split.csv").exists() else None
    rows, fixed = [], []
    for task in ("binary", "multiclass"):
        for m in MODELS:
            for sd in range(5):
                if (task, m, sd) not in VP:
                    continue
                rr_v, y_v, p_v = VP[(task, m, sd)]
                f_v = np.array([fine[r] for r in rr_v.tolist()])
                s_v = np.array([seen[r] for r in rr_v.tolist()], bool)
                r = A.run("xiiotid", task, m, sd)
                p_t = r["pred"]
                y_t = Dt["y_test"]
                common = sorted(set(f_v[s_v]) & set(f_te[s_te]))
                for c1 in common:
                    mv, mt = f_v == c1, f_te == c1
                    cls = int(np.bincount(y_t[mt]).argmax())
                    if task == "binary":
                        if classes[cls] == "Normal":
                            vv, tv = 1 - p_v[mv].mean(), 1 - p_t[mt].mean()
                            metric = "specificity@tau"
                        else:
                            vv, tv = p_v[mv].mean(), p_t[mt].mean()
                            metric = "detection@tau"
                    else:
                        vv, tv = (p_v[mv] == y_v[mv]).mean(), (p_t[mt] == y_t[mt]).mean()
                        metric = "recall(class2)"
                    rows.append({"task": task, "model": m, "seed": sd, "class2": classes[cls], "class1": c1,
                                 "metric": metric, "n_val": int(mv.sum()), "n_test": int(mt.sum()), "val": float(vv),
                                 "test": float(tv)})
                # fixed class set: class2 labels with seen rows in BOTH val and test
                if task == "multiclass":
                    labs = sorted(set(y_v[s_v].tolist()) & set(y_t[s_te].tolist()))
                    fv = f1_score(y_v[s_v], p_v[s_v], labels=labs, average="macro", zero_division=0)
                    ft = f1_score(y_t[s_te], p_t[s_te], labels=labs, average="macro", zero_division=0)
                    fixed.append({"model": m, "seed": sd, "n_classes": len(labs),
                                  "classes": ";".join(classes[i] for i in labs), "val_seen_fixed_macro_f1": fv,
                                  "test_seen_fixed_macro_f1": ft})
    D1 = pd.DataFrame(rows)
    D1.to_csv(R2 / "C1_drift_subattacks_runs.csv", index=False)
    g = D1.groupby(["task", "model", "class2", "class1", "metric", "n_val", "n_test"])[["val", "test"]].mean().reset_index()
    g["test_minus_val"] = g.test - g.val
    g.to_csv(R2 / "C1_drift_subattacks.csv", index=False)
    D2 = pd.DataFrame(fixed)
    D2["gap"] = D2.test_seen_fixed_macro_f1 - D2.val_seen_fixed_macro_f1
    D2.to_csv(R2 / "C1_drift_fixedclass_runs.csv", index=False)
    g2 = D2.groupby("model")[["val_seen_fixed_macro_f1", "test_seen_fixed_macro_f1", "gap"]].agg(["mean", "std"])
    g2.columns = ["_".join(c) for c in g2.columns]
    g2.reset_index().to_csv(R2 / "C1_drift_fixedclass.csv", index=False)
    # CIC: random vs time-blocked (tblock has no unseen sub-attack) and its own val->test change
    rl = pd.read_csv(R2 / "runs_long.csv")
    c = []
    for task in ("binary", "multiclass"):
        for m in MODELS:
            a = rl[(rl.key == "cic2025") & (rl.task == task) & (rl.model == m)]
            b = rl[(rl.key == "cic2025_tblock") & (rl.task == task) & (rl.model == m)]
            t = rl[(rl.key == "cic2025_time") & (rl.task == task) & (rl.model == m)]
            c.append({"task": task, "model": m, "random_test": a.test_macro_f1.mean(), "random_val": a.val_macro_f1.mean(),
                      "tblock_val": b.val_macro_f1.mean(), "tblock_test": b.test_macro_f1.mean(),
                      "time_test": t.test_macro_f1.mean(),
                      "tblock_minus_random_test": b.test_macro_f1.mean() - a.test_macro_f1.mean(),
                      "tblock_test_minus_val": b.test_macro_f1.mean() - b.val_macro_f1.mean()})
    pd.DataFrame(c).to_csv(R2 / "C1_drift_cic.csv", index=False)
    print(g[(g.model == "cnn")].round(3).to_string())
    print(g2.round(4).to_string())
    print(pd.DataFrame(c).round(4).to_string())


def mtime(p):
    return dt.datetime.fromtimestamp(p.stat().st_mtime).astimezone().isoformat(timespec="seconds")


def timeline():
    items = [
        ("DATA_AUDIT.md", "Edge-IIoTset: 'Reduced subset: use variant B with the 8 classes ... with these conditions' (sec. 1)"),
        ("PROTOCOL_P4.md", "sec. 2: edge8 role 'main'; 'Datasets with detection claims: X-IIoTID, Edge-IIoTset (reduced, caveated), CIC IIoT 2025'"),
        ("FROZEN_P4.txt", "freeze record (protocol hash)"),
        ("train/results_s28/test_all.json", "registered test results of all runs (stage 2)"),
        ("train/results_s28/results.md", "registered results tables incl. edge8 and edge8_noseq"),
        ("manuscript/archive/draft1/tables/audit.tex", "draft 1: Edge-IIoTset role 'main (reduced)' (file copied to archive later; content = draft 1)"),
        ("reviews/round1/TRIAGE.md", "D1 'Edge-IIoTset ~ memorisation ... -> demote to workload-only or rebuild from pcaps (R7, R1)'"),
        ("posthoc/out/edge_memorisation.csv", "99.59 % of edge8 test rows equal a train row except tcp.seq/ack (uses test rows)"),
        ("posthoc/out/selection_without_edge.json", "selection rule recomputed without Edge"),
        ("posthoc/out/threshold.json", "per-event FPR of the Edge release 0.88 (uses test rows)"),
        ("posthoc/POSTHOC.md", "sec. 7 'Recommendation: demote Edge-IIoTset to a workload-only dataset'"),
        ("manuscript/main.tex", "draft 2: 'Edge-IIoTset serves only as a workload'"),
        ("PLAN.md", "append-only log; entries quoted in POSTHOC_R2.md"),
    ]
    rows = [{"file": f, "mtime_local": mtime(P4 / f), "anchor": a} for f, a in items if (P4 / f).exists()]
    T = pd.DataFrame(rows).sort_values("mtime_local")
    # PLAN.md log lines mentioning Edge
    plan = (P4 / "PLAN.md").read_text(encoding="utf-8").splitlines()
    pl = [ln.strip() for ln in plan if ln.startswith("- 2026-12") and re.search(r"Edge|edge", ln)]
    T.to_csv(R2 / "C2_timeline.csv", index=False)
    (R2 / "C2_plan_edge_lines.txt").write_text("\n".join(pl), encoding="utf-8")
    # draft-1 evidence that Edge was a detection dataset
    d1 = (P4 / "manuscript/archive/draft1/tables/audit.tex").read_text(encoding="utf-8")
    d2 = (P4 / "manuscript/main.tex").read_text(encoding="utf-8")
    ev = {"draft1_audit_table_edge_role_main_reduced": "main (reduced)" in d1,
          "draft2_edge_workload_sentence": "Edge-IIoTset~\\cite{ferrag2022edge} serves only as a workload" in d2}
    (R2 / "C2_timeline_evidence.json").write_text(json.dumps(ev, indent=1))
    print(T.to_string())
    print("\n".join(pl))
    print(ev)


def audit_label_use():
    """Static record of which audit steps used labels (code anchors verified by regex on the audit sources)."""
    src = (P4 / "data" / "audit.py").read_text(encoding="utf-8").splitlines()

    def line(pat):
        for i, ln in enumerate(src, 1):
            if re.search(pat, ln):
                return i
        return None

    rec = [
        {"step": "identifier / payload / quasi-identifier drops (drop_id, drop_payload, drop_quasi)",
         "decided_by": "column semantics, listed per dataset in data/datasets.py SPECS",
         "labels_used": "only as supporting evidence: binary lookup BA of each dropped column on ALL raw rows "
                        "(random 50/50 halves of the raw table)",
         "code": f"data/audit.py l.{line('probe dropped id/payload/quasi')}-{line('raw_rows_lookup_bin_BA')}"},
        {"step": "automatic drops (constant, identical copies, > 1,000 categorical levels)",
         "decided_by": "feature values only", "labels_used": "no", "code": f"data/audit.py l.{line('identical duplicate columns among candidates')}"},
        {"step": "label-function check (constant within every class)", "decided_by": "multiclass label",
         "labels_used": "yes, ALL raw rows (none found in any dataset)",
         "code": f"data/audit.py l.{line('deterministic function of the multiclass label')}"},
        {"step": "deduplication and label-conflict removal (clean table)", "decided_by": "multiclass label",
         "labels_used": "yes, ALL raw rows: a vector seen with >1 multiclass label is removed with all its rows; "
                        "exact duplicates are defined on (features + label)",
         "code": f"data/audit.py l.{line('label conflicts among unique')}-{line('conf_keys = ')}"},
        {"step": "variant choice (X-IIoTID B_noHostStats, Edge B/C, CIC F_strict) from shortcut probes",
         "decided_by": "single-feature stumps/lookups and a depth-8 tree on a 50/50 split of the WHOLE clean table",
         "labels_used": "yes, ALL clean rows (the later train, val and test rows together)",
         "code": f"data/audit.py l.{line('shortcut probes: 50/50 split')}-{line('sh = stratified_assign')}"},
        {"step": "CIC IIoT 2025 capture-artefact drops (time deltas, frame sizes, TTL, sensor values)",
         "decided_by": "per-class/per-label4 statistics of benign vs attack windows (data/cic_iiot2025_check.py)",
         "labels_used": "yes, ALL rows", "code": "data/cic_iiot2025_check.py; DATA_AUDIT.md sec. 5 items 1-4"},
        {"step": "Edge 8-class subset (classes with >= 1,000 clean rows) and exclusions",
         "decided_by": "per-class clean-row counts", "labels_used": "yes (class counts over all rows)",
         "code": "train/p4data.py EDGE8; DATA_AUDIT.md sec. 1"},
        {"step": "split assignment (random / per-class chronological)",
         "decided_by": "class (stratification) and time", "labels_used": "class membership only, after all drops",
         "code": f"data/audit.py l.{line('def stratified_assign')}"},
    ]
    (R2 / "C3_audit_label_use.json").write_text(json.dumps(rec, indent=1))
    for r in rec:
        print(r["step"], "|", r["labels_used"], "|", r["code"])


if __name__ == "__main__":
    drift()
    timeline()
    audit_label_use()


def seen_perclass():
    """Seen-only per-class precision / recall / F1 on validation vs test (fixed class set), every model x seed, plus the
    sub-attack composition of the false positives into each class (where the seen-only macro-F1 gap comes from)."""
    from sklearn.metrics import precision_recall_fscore_support as prf
    S = np.load(OUT / "xiiotid_seen.npz")
    fine = dict(zip(S["raw_row"].tolist(), S["fine"].tolist()))
    seen = dict(zip(S["raw_row"].tolist(), S["seen"].tolist()))
    VP, Dv = val_preds_xiiotid()
    Dt = p4data.load("xiiotid", parts=("test",))
    cl = Dt["classes"]
    ft = np.array([fine[r] for r in Dt["raw_row_test"].tolist()])
    st = np.array([seen[r] for r in Dt["raw_row_test"].tolist()], bool)
    yt = Dt["y_test"]
    rows, fps = [], []
    for m in MODELS:
        for sd in range(5):
            rr, yv, pv = VP[("multiclass", m, sd)]
            fv = np.array([fine[r] for r in rr.tolist()])
            sv = np.array([seen[r] for r in rr.tolist()], bool)
            pt = A.run("xiiotid", "multiclass", m, sd)["pred"]
            labs = sorted(set(yv[sv].tolist()) & set(yt[st].tolist()))
            a = prf(yv[sv], pv[sv], labels=labs, zero_division=0)
            b = prf(yt[st], pt[st], labels=labs, zero_division=0)
            for i, k in enumerate(labs):
                rows.append({"model": m, "seed": sd, "class2": cl[k], "n_val_seen": int(a[3][i]), "n_test_seen": int(b[3][i]),
                             "val_precision": a[0][i], "val_recall": a[1][i], "val_f1": a[2][i],
                             "test_precision": b[0][i], "test_recall": b[1][i], "test_f1": b[2][i],
                             "fp_val": int((sv & (pv == k) & (yv != k)).sum()), "fp_test": int((st & (pt == k) & (yt != k)).sum())})
                for part, msk, f in (("val", sv & (pv == k) & (yv != k), fv), ("test", st & (pt == k) & (yt != k), ft)):
                    for c1, n in pd.Series(f[msk]).value_counts().items():
                        fps.append({"model": m, "seed": sd, "predicted_class2": cl[k], "part": part, "true_class1": c1, "n": int(n)})
    D = pd.DataFrame(rows)
    D.to_csv(R2 / "C1_drift_seen_perclass_runs.csv", index=False)
    g = D.groupby(["model", "class2"]).mean(numeric_only=True).drop(columns=["seed"]).reset_index()
    g.to_csv(R2 / "C1_drift_seen_perclass.csv", index=False)
    F = pd.DataFrame(fps)
    F.groupby(["model", "predicted_class2", "part", "true_class1"]).n.mean().reset_index() \
        .to_csv(R2 / "C1_drift_seen_fp_sources.csv", index=False)
    print(g[g.model == "cnn"].round(3).to_string())
    f = F[(F.model == "cnn")].groupby(["predicted_class2", "part", "true_class1"]).n.mean().reset_index()
    print(f[f.n >= 2].to_string())
