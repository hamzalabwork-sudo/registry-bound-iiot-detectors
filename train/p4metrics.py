"""Detection metrics and the validation-calibrated alarm threshold."""
import math

import numpy as np
from sklearn.metrics import (average_precision_score, balanced_accuracy_score, confusion_matrix, f1_score,
                             precision_recall_fscore_support, roc_auc_score)

TARGET_FPR = 0.01


def wilson(k, n, z=1.959963984540054):
    if n == 0:
        return [None, None]
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return [max(0.0, c - h), min(1.0, c + h)]


def cls_metrics(y, pred, names):
    K = len(names)
    lab = list(range(K))
    p, r, f, s = precision_recall_fscore_support(y, pred, labels=lab, zero_division=0)
    cm = confusion_matrix(y, pred, labels=lab)
    per = {}
    for i, nm in enumerate(names):
        tp, npos, npred = int(cm[i, i]), int(cm[i].sum()), int(cm[:, i].sum())
        per[nm] = {"precision": float(p[i]), "recall": float(r[i]), "f1": float(f[i]), "support": int(s[i]),
                   "recall_ci95": wilson(tp, npos), "precision_ci95": wilson(tp, npred)}
    present = [i for i in lab if s[i] > 0]
    return {"accuracy": float((y == pred).mean()),
            "macro_f1": float(f1_score(y, pred, labels=present, average="macro", zero_division=0)),
            "weighted_f1": float(f1_score(y, pred, labels=lab, average="weighted", zero_division=0)),
            "balanced_accuracy": float(balanced_accuracy_score(y, pred)),
            "per_class": per, "confusion": cm.tolist(), "labels": list(names), "n": int(len(y))}


def binary_score(logits):
    """Alarm score: attack logit minus normal logit (float32; no softmax saturation)."""
    return (logits[:, 1] - logits[:, 0]).astype(np.float32)


def threshold_at_fpr(s_normal, alpha=TARGET_FPR):
    """tau = the k-th smallest validation Normal score, k = ceil((1 - alpha)(n + 1)) capped at n; alarm iff s > tau.
    Then at most floor(alpha * (n + 1)) validation Normal rows lie above tau (validation FPR <= alpha up to 1/n)."""
    s = np.sort(np.asarray(s_normal, np.float32))
    n = len(s)
    k = min(n, int(math.ceil((1 - alpha) * (n + 1))))
    return np.float32(s[k - 1]), {"rule": f"k-th smallest validation Normal score, k=ceil((1-alpha)(n+1)) capped at n",
                                  "alpha": alpha, "n_val_normal": int(n), "k": int(k)}


def f32_hex(x):
    return "0x" + np.asarray([x], np.float32).view("<u4")[0].item().to_bytes(4, "big").hex()


def binary_metrics(y_multi, normal_index, logits, tau, class_names):
    """Binary detector metrics at argmax (tau = 0) and at the calibrated tau, plus per-attack-type detection rates."""
    yb = (y_multi != normal_index).astype(np.int64)
    s = binary_score(logits)
    out = {"roc_auc": float(roc_auc_score(yb, s)) if 0 < yb.sum() < len(yb) else None,
           "pr_auc": float(average_precision_score(yb, s)) if 0 < yb.sum() < len(yb) else None}
    for name, t in (("argmax", np.float32(0.0)), ("tau", np.float32(tau))):
        pred = (s > t).astype(np.int64)
        m = cls_metrics(yb, pred, ["Normal", "Attack"])
        neg, pos = yb == 0, yb == 1
        m["fpr"] = float(pred[neg].mean()) if neg.any() else None
        m["fpr_ci95"] = wilson(int(pred[neg].sum()), int(neg.sum()))
        m["tpr"] = float(pred[pos].mean()) if pos.any() else None
        m["detection_rate_by_class"] = {c: {"rate": float(pred[y_multi == i].mean()), "n": int((y_multi == i).sum()),
                                            "ci95": wilson(int(pred[y_multi == i].sum()), int((y_multi == i).sum()))}
                                        for i, c in enumerate(class_names) if i != normal_index and (y_multi == i).any()}
        out[f"at_{name}"] = m
    return out


def multiclass_metrics(y, logits, normal_index, class_names):
    pred = logits.argmax(1)
    m = cls_metrics(y, pred, class_names)
    neg = y == normal_index
    m["fpr_normal_to_any_attack"] = float((pred[neg] != normal_index).mean()) if neg.any() else None
    m["attack_detection_rate"] = float((pred[~neg] != normal_index).mean()) if (~neg).any() else None
    return m
