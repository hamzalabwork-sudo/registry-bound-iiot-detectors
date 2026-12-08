"""POST HOC (R7 M2, R1 M2(d)). (a) Edge-IIoTset memorisation: share of edge8 test (and validation) rows that are
identical to at least one TRAIN row in every kept feature except tcp.seq and tcp.ack, per class; and the share whose
reduced vector also carries the same label in train. (b) The selection score S_m recomputed WITHOUT Edge-IIoTset
(sensitivity only; the registered selection stays as frozen), with the frozen tie rule and the frozen latency
tie-break restricted to the remaining datasets.

  python edge_selection.py   -> out/edge_memorisation.csv, out/selection_without_edge.json
"""
import json

import numpy as np
import pandas as pd

from common import OUT, RES, jdump, key_mask, p4data
from common import row_hash


def memorisation():
    keep, s, lab = key_mask("edge8")
    spec = p4data.DATASETS["edge8"]
    z = np.load(p4data.cache_path(spec["src"], spec["variant"]), allow_pickle=False)
    feats = z["features"].tolist()
    red = [f for f in feats if f not in ("tcp.seq", "tcp.ack")]
    X = pd.DataFrame(z["X"], columns=feats)[red]
    h = row_hash(X)
    tr = keep & (s == 0)
    htr = set(h[tr].tolist())
    lab_tr = pd.DataFrame({"h": h[tr], "y": lab[tr]}).groupby("h")["y"].agg(lambda v: set(v))
    rows = []
    for part, pi in (("test", 2), ("val", 1)):
        m = keep & (s == pi)
        match = np.isin(h, list(htr)) & m
        same = np.zeros(len(h), bool)
        idx = np.flatnonzero(match)
        hl = lab_tr.reindex(h[idx])
        same[idx] = [y in st for y, st in zip(lab[idx], hl.to_numpy())]
        for c in ["ALL"] + sorted(set(lab[keep])):
            cm = m & ((lab == c) if c != "ALL" else True)
            n = int(cm.sum())
            rows.append({"part": part, "class": c, "rows": n,
                         "match_train_except_seq_ack": int((match & cm).sum()),
                         "share_%": round(100 * (match & cm).sum() / max(n, 1), 2),
                         "match_with_same_label_%": round(100 * (same & cm).sum() / max(n, 1), 2)})
    df = pd.DataFrame(rows)
    df.to_csv(OUT / "edge_memorisation.csv", index=False)
    # distinct reduced vectors and their label purity in train
    ntr_red = int(len(htr))
    multi = int((lab_tr.map(len) > 1).sum())
    info = {"features_total": len(feats), "features_used": len(red), "train_reduced_vectors": ntr_red,
            "train_reduced_vectors_with_>1_label": multi}
    print(df.to_string())
    print(info)
    return df, info


def selection_without_edge():
    sel = json.loads((RES / "selection_readable.json").read_text())
    bench = json.loads((RES / "bench.json").read_text())["results"]
    cells = sel["cells"]
    out = {"note": "POST HOC sensitivity: frozen rule applied to the main datasets without edge8; the registered "
                   "selection (selection.json) is unchanged", "variants": {}}
    for name, dss in (("registered (xiiotid, edge8, cic2025)", ["xiiotid", "edge8", "cic2025"]),
                      ("without edge8 (xiiotid, cic2025)", ["xiiotid", "cic2025"])):
        S = {}
        for m, cm in cells.items():
            v = [np.mean([cm[f"{d}/{t}"]["val_macro_f1_by_seed"][str(k)] for k in (1, 2, 3, 4)])
                 for d in dss for t in ("binary", "multiclass")]
            S[m] = float(np.mean(v))
        top = max(S.values())
        tie = sorted(m for m in S if S[m] >= top - 0.005)
        lat = {m: float(np.mean([bench[d]["binary"][m]["cpu"]["batch1"]["median_us"] for d in dss])) for m in tie}
        lo = min(lat.values())
        tie2 = sorted(m for m in tie if lat[m] <= 1.05 * lo)
        size = {m: float(np.mean([bench[d]["binary"][m]["weights_bytes"] for d in dss])) for m in tie2}
        win = min(tie2, key=lambda m: (size[m], m))
        out["variants"][name] = {"S": S, "ranking": sorted(S, key=lambda m: -S[m]), "tie_set": tie,
                                 "latency_us": lat, "tie_after_latency": tie2, "winner": win}
    jdump(OUT / "selection_without_edge.json", out)
    print(json.dumps(out, indent=1))
    return out


if __name__ == "__main__":
    memorisation()
    selection_without_edge()
