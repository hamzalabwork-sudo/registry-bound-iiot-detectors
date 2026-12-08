import sys, json, numpy as np
sys.path.insert(0, ".")
import consistency_v5 as C5, backdoor_v5 as B5
v4 = B5.v4_original_triggers()
for key in ("xiiotid", "cic2025"):
    doc = json.load(open(f"runs/v5/relations_{key}.json"))
    D = C5.load_data(key, parts=("train", "val"))
    F = D["features"]
    ce, ca = C5.ConsistencyCheck(doc, F), C5.ConsistencyCheck(doc, F, C5.CLASSES)
    box = B5.Box(D["X_train"], F, D["kinds"])
    for part in ("train", "val"):
        X, y = D[f"X_{part}"], D[f"y_{part}"]
        att = X[y != D["normal_index"]]
        Xo = B5.overwrite(att, F, v4[key])
        be, cnt = ce(Xo); ba, _ = ca(Xo)
        top = sorted(((v, k) for k, v in cnt.items() if v), reverse=True)[:6]
        print(key, part, "attack rows", len(att), "v4-triggered flag enforced %.4f all %.4f outside box %.4f" % (be.mean(), ba.mean(), (~box.inside(Xo)).mean()),
              "| clean attack rows flag enforced %.5f" % ce(att)[0].mean())
        for v, k in top: print("     %.4f  %s" % (v / len(att), k))
