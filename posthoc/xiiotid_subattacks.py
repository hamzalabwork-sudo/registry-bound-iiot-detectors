"""POST HOC (R7 M1, R4 M2, R1 M5). X-IIoTID: fine label (class1, sub-attack) composition of the registered splits,
and per-sub-attack detection of the exported (attested) releases.

Outputs
  out/xiiotid_class1_by_split.csv       class2 x class1 x {time_per_class, random} train/val/test counts (clean rows)
  out/xiiotid_subattack_artifacts.csv   per class1 on the test split of the main (per-class chronological) split:
                                        n, seen in train?, binary detection at tau and at argmax (exported binary
                                        CNN), multiclass: share predicted as its own class2, most frequent prediction
  out/xiiotid_subattacks.json           summary: unseen sub-attacks, seen-only metrics, val vs test on seen rows
  python xiiotid_subattacks.py
"""
import json

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score

from common import OUT, jdump, key_mask, p4data
import datasets as dsmod


def fine_labels(key):
    spec = p4data.DATASETS[key]
    z = np.load(p4data.cache_path(spec["src"], spec["variant"]), allow_pickle=False)
    D = dsmod.load(spec["src"])
    return D["labels"]["class1"].to_numpy(object)[z["raw_row"]].astype(str)


def main():
    keep, s_tc, lab = key_mask("xiiotid")
    _, s_rd, _ = key_mask("xiiotid_random")
    fine = fine_labels("xiiotid")
    rows = []
    for (c2, c1), g in pd.DataFrame({"c2": lab, "c1": fine}).groupby(["c2", "c1"]):
        idx = g.index.to_numpy()
        r = {"class2": c2, "class1": c1, "clean": len(idx)}
        for nm, s in (("chrono", s_tc), ("random", s_rd)):
            for i, p in enumerate(("train", "val", "test")):
                r[f"{nm}_{p}"] = int((s[idx] == i).sum())
        rows.append(r)
    ct = pd.DataFrame(rows).sort_values(["class2", "class1"])
    ct["chrono_unseen_in_train"] = (ct.chrono_train == 0) & (ct.chrono_test > 0)
    ct["chrono_test_only"] = (ct.chrono_train == 0) & (ct.chrono_val == 0) & (ct.chrono_test > 0)
    ct.to_csv(OUT / "xiiotid_class1_by_split.csv", index=False)

    # ---- exported releases on the test split (cache order of p4data.load parts=test)
    D = p4data.load("xiiotid", parts=("val", "test"))
    te = np.flatnonzero(keep & (s_tc == 2))
    va = np.flatnonzero(keep & (s_tc == 1))
    f_te, f_va = fine[te], fine[va]
    classes = D["classes"]
    ni = D["normal_index"]
    yb, ym = (D["y_test"] != ni).astype(int), D["y_test"]
    B = np.load(OUT / "art_scores_xiiotid_binary.npz")
    M = np.load(OUT / "art_scores_xiiotid_multiclass.npz")
    tau = float(B["tau"])
    alarm, alarm0 = B["test"] > np.float32(tau), B["test"] > 0
    pm = M["test"]
    seen = set(ct.loc[ct.chrono_train > 0, "class1"])
    per = []
    for c1 in sorted(set(f_te)):
        m = f_te == c1
        c2 = lab[te][m][0]
        pc = pd.Series(np.array(classes)[pm[m]]).value_counts()
        per.append({"class2": c2, "class1": c1, "n_test": int(m.sum()),
                    "train_rows": int(ct.loc[ct.class1 == c1, "chrono_train"].sum()),
                    "val_rows": int(ct.loc[ct.class1 == c1, "chrono_val"].sum()),
                    "status": "seen in train" if c1 in seen else "UNSEEN in train",
                    "binary_detect_at_tau": float(alarm[m].mean()), "binary_detect_at_argmax": float(alarm0[m].mean()),
                    "multi_correct_class2": float((pm[m] == ym[m]).mean()),
                    "multi_pred_as_normal": float((pm[m] == ni).mean()),
                    "multi_top_prediction": f"{pc.index[0]} ({pc.iloc[0]})"})
    pdf = pd.DataFrame(per)
    pdf.to_csv(OUT / "xiiotid_subattack_artifacts.csv", index=False)

    # ---- seen-only metrics (rows whose sub-attack has >= 1 training row) and val vs test
    seen_te = np.isin(f_te, list(seen))
    seen_va = np.isin(f_va, list(seen))
    pv = M["val"]
    ymv = D["y_val"]

    def mf1(y, p):
        return float(f1_score(y, p, labels=sorted(set(y.tolist())), average="macro", zero_division=0))
    att = yb == 1
    summ = {
        "split": "xiiotid = X-IIoTID B_noHostStats, per-class chronological (registered main split)",
        "unseen_in_train_subattacks_in_test": pdf.loc[pdf.status != "seen in train", ["class2", "class1", "n_test",
                                                                                      "val_rows"]].to_dict("records"),
        "test_rows_unseen_subattack": int((~seen_te).sum()), "test_attack_rows": int(att.sum()),
        "exported_binary": {"tau": tau,
                            "tpr_all": float(alarm[att].mean()),
                            "tpr_seen_subattacks": float(alarm[att & seen_te].mean()),
                            "tpr_unseen_subattacks": float(alarm[att & ~seen_te].mean())},
        "exported_multiclass": {"test_macro_f1_all": mf1(ym, pm),
                                "test_macro_f1_seen_subattacks_only": mf1(ym[seen_te], pm[seen_te]),
                                "val_macro_f1_all": mf1(ymv, pv),
                                "val_macro_f1_seen_subattacks_only": mf1(ymv[seen_va], pv[seen_va]),
                                "val_rows_unseen_subattack": int((~seen_va).sum())},
    }
    # reconnaissance identity check: 1 - fuzzing share
    rc = pdf[pdf.class2 == "Reconnaissance"]
    summ["reconnaissance_test_detect_at_tau"] = float(
        (rc.binary_detect_at_tau * rc.n_test).sum() / rc.n_test.sum())
    jdump(OUT / "xiiotid_subattacks.json", summ)
    print(ct.to_string())
    print(pdf.to_string())
    print(json.dumps(summ, indent=1))


if __name__ == "__main__":
    main()
