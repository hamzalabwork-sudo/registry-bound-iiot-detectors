import sys, json, numpy as np
sys.path.insert(0, ".")
import consistency_v5 as C
for k in sys.argv[1:]:
    doc = json.load(open(f"runs/v5/relations_{k}.json"))
    D = C.load_data(k, parts=("val",))
    chk = C.ConsistencyCheck(doc, D["features"])
    V = chk.matrix(D["X_val"])
    nrm = D["y_val"] == D["normal_index"]
    kinds = np.array([r["kind"] for r in chk.relations])
    print(k, "val n", len(V), "flag all", V.any(1).mean(), "normal", V[nrm].any(1).mean(), "attack", V[~nrm].any(1).mean())
    for kd in sorted(set(kinds)):
        m = kinds == kd
        print("   ", kd, "flag", V[:, m].any(1).mean())
    top = np.argsort(-V.sum(0))[:12]
    for j in top:
        if V[:, j].sum(): print("      ", chk.ids[j], V[:, j].sum(), "normal", V[nrm, j].sum())
