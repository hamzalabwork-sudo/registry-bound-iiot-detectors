"""Cross-dataset applicability check (binary task only: Normal vs attack is the only label space all datasets share).

A model trained on dataset A can only be applied to dataset B if B provides A's input features. This script lists
the kept audit features of every main / sensitivity dataset and their pairwise overlap (exact names). The protocol
runs a cross-dataset test only for pairs where every input feature of A exists in B (overlap = 100 % of A); any
other pair is reported as not applicable, because filling missing inputs would be a new feature-engineering step.

  python cross_dataset_check.py --out results/cross_dataset.json
"""
import argparse
import itertools
import json

import numpy as np

from p4common import DATA_DIR, dump_json
from p4data import DATASETS, ready


def feats(spec):
    p = DATA_DIR / "out" / f"{spec['src']}_{spec['variant']}_splits.npz"
    return np.load(p)["features"].tolist() if p.exists() else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/cross_dataset.json")
    a = ap.parse_args()
    F = {k: feats(v) for k, v in DATASETS.items() if v["role"] in ("main", "sensitivity") and ready(k)}
    F = {k: v for k, v in F.items() if v}
    pairs = []
    for a_, b_ in itertools.permutations(F, 2):
        if DATASETS.get(a_, {}).get("src") and DATASETS.get(a_, {}).get("src") == DATASETS.get(b_, {}).get("src"):
            continue                                    # same source dataset: not a cross-dataset pair
        common = sorted(set(F[a_]) & set(F[b_]))
        pairs.append({"train_on": a_, "apply_to": b_, "n_inputs_train": len(F[a_]), "n_common": len(common),
                      "common": common, "applicable": len(common) == len(F[a_])})
    doc = {"features": F, "pairs": pairs, "applicable_pairs": [p for p in pairs if p["applicable"]]}
    dump_json(a.out, doc)
    for p in pairs:
        print(f"{p['train_on']} -> {p['apply_to']}: {p['n_common']}/{p['n_inputs_train']} inputs available"
              f"{'  APPLICABLE' if p['applicable'] else ''}")


if __name__ == "__main__":
    main()
