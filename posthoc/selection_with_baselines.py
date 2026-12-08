"""POST HOC: the frozen selection score S_m (mean over main datasets x tasks of the mean validation macro-F1 of seeds
1-4 at the chosen configuration) computed for the tabular baselines next to the registered five deep models, with
and without Edge-IIoTset. Validation data only. The registered selection is unchanged.  -> out/selection_with_baselines.json"""
import json
import numpy as np
from aggregate_ph import run, DL, TAB
from common import OUT, jdump

out = {}
for name, dss in (("with edge8", ["xiiotid", "edge8", "cic2025"]), ("without edge8", ["xiiotid", "cic2025"])):
    S = {}
    for m in DL + TAB:
        S[m] = float(np.mean([np.mean([run(d, t, m, s)["val_f1"] for s in (1, 2, 3, 4)])
                              for d in dss for t in ("binary", "multiclass")]))
    out[name] = {"S": S, "ranking": sorted(S, key=lambda m: -S[m])}
jdump(OUT / "selection_with_baselines.json", out)
print(json.dumps(out, indent=1))
