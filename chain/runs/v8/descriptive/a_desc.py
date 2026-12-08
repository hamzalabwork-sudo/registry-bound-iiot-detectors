"""DESCRIPTIVE (unregistered) re-run, freeze-1 code unchanged: the two A8 combos whose registered run had one
harness / environment error repetition. Calls harness_v8k.availability_run as is."""
import json, sys, tempfile, time
from pathlib import Path
CH = Path(r"C:\Users\Hamza Ibrahim\Desktop\NEW IEEE paper Hamza\paper4\chain")
sys.path.insert(0, str(CH))
import harness_v8k as K
import harness_v8_common as H
out = {"descriptive": True, "freeze_code": H.code_hashes()["equals_freeze"], "host": H.host_info(), "runs": []}
port = 48700
with tempfile.TemporaryDirectory(prefix="p4v8_Adesc_") as td:
    for kind, mode in (("ledger", "drip"), ("tuf", "blackhole")):
        for i in range(1, 6):
            port += 1
            try:
                r = K.availability_run("v8", kind, mode, "fail_closed", Path(td) / f"{kind}_{mode}_{i}", port)
            except Exception as ex:
                r = {"error": f"{type(ex).__name__}: {ex}"}
            r = {k: v for k, v in r.items() if k not in ("trace_head",)}
            out["runs"].append({"kind": kind, "mode": mode, "policy": "fail_closed", "rep": i, **r})
            print(kind, mode, i, r.get("time_to_flag"), r.get("time_to_blind"), str(r.get("error", ""))[:200], flush=True)
p = CH / "runs" / "v8" / "descriptive"
p.mkdir(parents=True, exist_ok=True)
(p / "A8_descriptive_rerun.json").write_text(json.dumps(out, indent=1, default=str))
