"""POST HOC. Score the six exported (attested) CNN releases on: the registered test split, the extra vectors of
prep_extras.py (removed conflict vectors, excluded-class vectors, recurring train/val vectors in the test period),
and the validation split. Checks that the test macro-F1 reproduces metrics_summary.json.
Writes out/art_scores_<ds>_<task>.npz (binary: score; multiclass: pred and logits) and out/art_check.json.

  python score_artifacts.py
"""
import numpy as np

from common import OUT, art_logits, jdump, load_artifact, p4data
from p4metrics import binary_metrics, binary_score, multiclass_metrics


def main():
    chk = {}
    for ds in ("xiiotid", "edge8", "cic2025"):
        D = p4data.load(ds, parts=("val", "test"))
        ex = np.load(OUT / f"extra_{ds}.npz")["X"]
        for task in ("binary", "multiclass"):
            art = load_artifact(ds, task)
            lt, lv, lx = art_logits(art, D["X_test"]), art_logits(art, D["X_val"]), art_logits(art, ex)
            ref = art["summary"]["test"]
            if task == "binary":
                met = binary_metrics(D["y_test"], D["normal_index"], lt, art["tau"], D["classes"])
                got, want = met["at_tau"]["macro_f1"], ref["at_tau"]["macro_f1"]
                np.savez_compressed(OUT / f"art_scores_{ds}_{task}.npz", test=binary_score(lt), val=binary_score(lv),
                                    extra=binary_score(lx), tau=np.float32(art["tau"]))
            else:
                met = multiclass_metrics(D["y_test"], lt, D["normal_index"], D["classes"])
                got, want = met["macro_f1"], ref["macro_f1"]
                np.savez_compressed(OUT / f"art_scores_{ds}_{task}.npz", test=lt.argmax(1), val=lv.argmax(1),
                                    extra=lx.argmax(1), test_logits=lt, extra_logits=lx)
            chk[f"{ds}/{task}"] = {"model_id": art["manifest"]["model_id"], "test_macro_f1_recomputed": got,
                                   "test_macro_f1_registered": want, "identical": float(got) == float(want)}
            print(ds, task, got, want, float(got) == float(want), flush=True)
    jdump(OUT / "art_check.json", chk)


if __name__ == "__main__":
    main()
