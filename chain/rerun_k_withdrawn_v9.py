"""DESCRIPTIVE re-run (not registered, not scored) of the three anvil-based K cells K9_A4_withdrawn_* whose registered
repetitions all failed with the ENVIRONMENT error "anvil not found" (the scratchpad foundry binaries vanished during
part K, freeze 1). Same freeze-1 code: this file only re-executes the cell body of harness_v9k.part_k (copied
verbatim below) with new key tags; output runs/v9/descriptive/K9_withdrawn_rerun.json.
  ANVIL=<anvil> python rerun_k_withdrawn_v9.py
"""
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "tests"))
import harness_v9k as HK  # noqa: E402  (patches test_regression_v8._Env.reader for v9 as in the registered run)

TR8 = HK.TR8


def cell_body(impl, expired, i, tag):
    from manifest import gateway_key, manifest_hash
    e = TR8._Env()
    try:
        ch, R, A = e.ch, e.R, e.A
        gw = gateway_key(f"{tag}-wd-{impl}-{i}")
        m = manifest_hash({"wd": impl, "i": i, "tag": tag})
        assert R.register_own(ch.relayer, A[:2], gw, 1, m, e.now() + 86400)["ok"]
        rd = e.reader(impl)
        assert rd.verify(gw, m)["code"] == 0
        dl = e.now() + (3 if expired else 3600)
        b = R.revoke_bundle(A[:2], m, deadline=dl)
        d = R.digest(HK.TR8_K()["Revoke"], HK.payload_rev(b), 0, dl, b["nonce"])
        for a in A[:2]:
            assert R.withdraw(a, d)["ok"]
        if expired:
            time.sleep(max(0.0, dl - time.time()) + 2.0)
        try:
            rd.accept_external(TR8._rev_msg(b))
            return "accepted", {"withdrawn_by": 2, "deadline_passed": expired}
        except Exception as ex:  # noqa: BLE001
            return "refused", {"code": getattr(ex, "code", type(ex).__name__)}
    finally:
        e.node.stop()


def main():
    out = {"what": "descriptive re-run of K9_A4_withdrawn_* (environment error in the registered run)",
           "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "cells": {}}
    import frozen_v9
    diff = frozen_v9.check()
    out["frozen_check_equal"] = not diff
    for impl, expired, cell, want in (("v9", True, "K9_A4_withdrawn_expired_push_v9", "refused"),
                                      ("v8", True, "K9_A4_withdrawn_expired_push_v8", "accepted"),
                                      ("v9", False, "K9_A4_withdrawn_unexpired_push_v9_limit", "accepted")):
        reps = []
        for i in range(1, 6):
            try:
                cat, extra = cell_body(impl, expired, i, "r9desc")
            except Exception as ex:  # noqa: BLE001
                cat, extra = "error", {"error": f"{type(ex).__name__}: {ex}"[:300]}
            reps.append({"i": i, "observed": cat, **extra})
        k = sum(1 for r in reps if r["observed"] == want)
        out["cells"][cell] = {"registered_expect": want, "k_of_n": [k, len(reps)], "reps": reps}
        print(cell, want, [k, len(reps)], flush=True)
    p = HERE / "runs" / "v9" / "descriptive" / "K9_withdrawn_rerun.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(out, indent=1, default=str))


if __name__ == "__main__":
    main()
