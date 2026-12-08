"""Rebuild a trained run (model + preprocessing) from its run directory, verifying the stored hashes."""
import json
from pathlib import Path

from p4common import load_safetensors, sha256_file
from p4data import Prep
from p4models import build


def load_run(rd, device="cpu"):
    rd = Path(rd)
    run = json.loads((rd / "run.json").read_text())
    h = run["hashes"]
    for f, key in (("weights.safetensors", "weights_sha256"), ("preprocess.json", "preprocess_sha256"),
                   ("feature_schema.json", "feature_schema_sha256")):
        got = sha256_file(rd / f)
        if got != h[key]:
            raise RuntimeError(f"hash mismatch {rd / f}: {got} != {h[key]}")
    schema = json.loads((rd / "feature_schema.json").read_bytes())
    prep = Prep.from_params_doc(json.loads((rd / "preprocess.json").read_bytes()), schema)
    net = build(run["model"], run["input_width"], len(run["classes"]), run["config"])
    net.load_state_dict(load_safetensors(rd / "weights.safetensors"))
    net.to(device).eval()
    return run, net, prep
