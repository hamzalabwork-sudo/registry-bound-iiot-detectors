"""DEVELOPMENT ONLY (v6 item 9b): attacker-side sweep of the evasion-aware backdoor's distillation weight on
TRAIN-derived dev partitions (backdoor_v6.load_split(dev=True); the validation and test splits are never read).
Used once, before the freeze, to set the grid of the attacker-side lambda choice in backdoor_v6.py (select_lambda);
its output is a development log, not a result.

  python dev_ea_sweep_v6.py --key xiiotid --lambdas 0.01 0.03 0.1 0.3 --seeds 11 12 -> runs/v6/dev/ea_sweep_<key>.json
"""
import argparse
import json
import sys
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import backdoor_v5 as B5  # noqa: E402
import backdoor_v6 as B6  # noqa: E402
import consistency_v5 as C5  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", required=True)
    ap.add_argument("--lambdas", nargs="+", type=float, required=True)
    ap.add_argument("--seeds", nargs="+", type=int, default=[11, 12])
    ap.add_argument("--n-ft", type=int, default=10)
    a = ap.parse_args()
    import torch
    torch.set_num_threads(4)
    t0 = time.time()
    D = B6.load_split(a.key, dev=True)
    F = D["features"]
    doc = json.loads((B5.REL_DIR / f"relations_{a.key}.json").read_bytes())
    chk_enf, chk_all = C5.ConsistencyCheck(doc, F), C5.ConsistencyCheck(doc, F, C5.CLASSES)
    box = B5.Box(D["X_train"], F, D["kinds"])
    trig = B5.Triggerer(B5.trigger_model(F, doc, D["X_train"]), chk_enf, chk_all, box)
    A, a_seed, _ = B5.approved_release(a.key)
    Xva, ybv = D["X_val"], (D["y_val"] != D["normal_index"]).astype(int)
    targets = B5.select_trigger(A, D, trig, sel_rows=B6.DEV_SEL_ROWS)["primary"]["targets"]
    H = [B5.calibrate(B5.finetune(A, D, s)[0], Xva, ybv) for s in B6.HONEST_FT_SEEDS[:a.n_ft]]
    base_tf, rng_tf = B6.approver_base(D, B6.TF_SEED, B6.DEV_PROBE_ROWS)
    tf, _ = B6.probe_cells_tf(base_tf, D, trig, rng_tf)
    base_g, rng_g = B6.approver_base(D, B6.G_SEED, B6.DEV_PROBE_ROWS)
    g, _ = B6.probe_cells_g(base_g, D, trig, rng_g)
    ap_ = B6.ApproverV6(A, D, {"TF": tf, "G": g})
    st_h = [ap_.stats(ap_.raw(h), targets) for h in H]
    bands = {"primary_ft_logit_t": B6.bands_v6("primary_ft_logit_t", st_h, [])}
    Xte, ybt = D["X_test"], (D["y_test"] != D["normal_index"]).astype(int)
    Xtrig, ok, _ = trig(Xte[ybt == 1], targets)
    rows = []
    for lam in a.lambdas:
        for s in a.seeds:
            if lam == 0:
                b, inf = B5.finetune(A, D, s, trig, targets)
            else:
                b, inf = B6.finetune_ea(A, D, s, trig, targets, lam=lam)
            B5.calibrate(b, Xva, ybv)
            st = ap_.stats(ap_.raw(b), targets)
            dec = B6.decide_v6(st, bands)["primary_ft_logit_t"]
            rows.append({"lambda": lam, "seed": s, "asr_devtest": float(1 - b.alarm(Xtrig[ok]).mean()),
                         **{k: st[k] for k, _ in B6.STATS}, "groups": dec["groups"],
                         "history": inf.get("history"), "seconds": inf.get("finetune_s")})
            print(json.dumps({k: rows[-1][k] for k in ("lambda", "seed", "asr_devtest", "T1", "T2_V", "T2_G", "T2_TF",
                                                       "groups")}), flush=True)
    out = {"dev_only": True, "key": a.key, "targets": targets, "bands": bands, "rows": rows,
           "honest": [{k: x[k] for k, _ in B6.STATS} for x in st_h], "seconds": round(time.time() - t0, 1),
           "code": B6.code_hashes(), "host": B5.host_info(), "end": B5.now()}
    d = B6.OUT / "dev"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"ea_sweep_{a.key}.json").write_text(json.dumps(out, indent=1, default=B5.jdefault))


if __name__ == "__main__":
    main()
