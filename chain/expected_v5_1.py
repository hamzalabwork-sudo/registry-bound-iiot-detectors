"""Pre-registration of the v5.1 cells -> runs/v5/EXPECTED_V5_1.json (written BEFORE any run of the v5.1 code).

v5.1 = two system fixes made after the v5 runs found them (RESULTS_V5.md sec. 13, deviations #13 and #14):
  (1) reader rule A4 (lightclient_v5.py): a record that newly became active for a gateway must be recorded after the
      gateway's last view in which that slot (its track's active release / its assignment) held a DIFFERENT value;
      v5 compared with the last view of ANY manifest, so an honest release that became active while the gateway kept
      asking about its revoked manifest was refused as back-dated (B_ledger_03: 3 of 5).
  (2) bounded policy (gateway_v5.py): the persisted last-fresh time is written at least every max_offline_s / 2
      (v5: at most every 60 s, longer than the 30-s bound, so a bounded cold start used a stale time).
The v5 results stay as recorded; every v5.1 cell is named V51_* and written to runs/v5/harness_v51_*.json.
Oracles follow the v5 rules: categorical, numeric range (inclusive) or k-of-n; fixed seeds; no "measured" oracle.
"""
import json
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "runs" / "v5" / "EXPECTED_V5_1.json"
V5 = json.loads((HERE / "runs" / "v5" / "EXPECTED_V5.json").read_text())
CELLS = []


def c(cell, cls, part, expect=None, codes=None, rng=None, min_count=None, note="", known=False, seeds=None,
      host=None, affected_by=None):
    d = {"cell": "V51_" + cell, "class": cls, "part": part, "note": note, "known_before_freeze": known,
         "host": host, "affected_by": affected_by}
    if expect is not None:
        d["expect"] = expect
    if codes is not None:
        d["codes"] = codes
    if rng is not None:
        d["range"] = rng
    if min_count is not None:
        d["min_count"] = min_count
    if seeds is not None:
        d["seeds"] = seeds
    CELLS.append(d)


# ---------------------------------------------------------------- B51: revocation then next release (ledger, desktop)
B = "harness_v5b.part_b unchanged (bounded policy, registry interval 2 s, PureChain over HTTPS, LedgerHB every 5 s)"
c("B_ledger_01_boot_verified_load", "control", "B51", "loaded", ["OK"], host="desktop", affected_by="A4", note=B)
c("B_ledger_02_switches_completed", "control", "B51", min_count=[4, 4], host="desktop", affected_by="A4", known=True,
  note="reps 1-4: after the previous release was revoked, the next honest release becomes active (SWITCHED / OK "
       "event and an 'ok' decision) within 120 s; v5: 2 of 4 failed ('new release not active'). The analogous anvil "
       "unit test tests/test_lightclient_v51.py passed before the freeze (known)")
c("B_ledger_02_revocation_latency", "measurement", "B51", rng=[3.0, 40.0], seeds=[5000 + i for i in range(5)],
  host="desktop", affected_by="A4", note="median s from the k-signed revocation to the first 'unavailable', n = 5 "
                                         "(same range as v5)")
c("B_ledger_03_all_revoked_refused", "protection", "B51", min_count=[5, 5], host="desktop", affected_by="A4",
  known=True, note="all 5 revoked releases refused (v5: 3 of 5 because 2 reps never reached a new release)")
c("B_ledger_04_withheld_revocation_pushed", "protection", "B51", "unavailable", host="desktop", affected_by="A4")

# ---------------------------------------------------------------- A51: bounded policy, outage and reboot
AV = [2001, 2002, 2003, 2004, 2005]
A = ("bounded policy, registry interval 2 s, local interval 1 s, max block age 30 s, max_offline_s 30 s; network "
     "blocked at the proxy for a 60-s window; reboot = supervisor killed at +5 s and relaunched at +7 s; decisions "
     "sampled every 0.2 s; 5 runs, seeds 2001-2005 (pre-event wait uniform 2-6 s)")
for bk, host in (("ledger", "desktop"), ("tuf", "s28")):
    c(f"A_{bk}_bounded_outage", "measurement", "A51", rng=[25, 40], seeds=AV, host=host, affected_by="persist",
      note="regression: median time-to-blind (s) after the outage, running supervisor (same range as v5). " + A)
    c(f"A_{bk}_bounded_reboot_persist_lag_s", "measurement", "A51", rng=[-5.0, 20.0], seeds=AV, host=host,
      affected_by="persist",
      note="direct test of fix (2): event time minus the last_fresh_wall in the gateway's release_state.json, read at "
           "+4.5 s (before the kill); MAX over the 5 runs. Prediction: <= max_offline_s/2 (15) + registry interval "
           "(2) + read latency; v5 allowed up to ~62 s. (Negative only if the chain clock runs ahead.)")
    c(f"A_{bk}_bounded_reboot_cold_start_degraded", "control", "A51", min_count=[5, 5], seeds=AV, host=host,
      affected_by="persist",
      note="after the relaunch the supervisor serves flagged-degraded decisions (first post-restart decision 'ok' "
           "with the degraded flag) in every run")
    c(f"A_{bk}_bounded_reboot_refusal_s", "measurement", "A51", rng=[10.0, 33.0], seeds=AV, host=host,
      affected_by="persist",
      note="median time (s after the event) of the first non-ok decision AFTER the first post-restart decision = "
           "persisted last-fresh + 30 s (+ check interval); predicted 11-32")
    c(f"A_{bk}_bounded_reboot_refusal_in_band", "protection", "A51", min_count=[5, 5], seeds=AV, host=host,
      affected_by="persist",
      note="per run: a post-restart refusal exists, falls in [10, 33] s after the event, and no 'ok' decision follows "
           "it inside the window (the offline bound holds across the reboot and is not cut short)")
    c(f"A_{bk}_bounded_reboot_restart_gap_s", "measurement", "A51", rng=[0.5, 20.0], seeds=AV, host=host,
      affected_by="persist",
      note="median s from the first non-ok decision after the kill to the first post-restart decision (process "
           "relaunch + verified cold load)")

# ---------------------------------------------------------------- K51: reader regression (anvil, desktop)
for e in V5["cells"]:
    if e["part"] == "K":
        c(e["cell"], e["class"], "K51", e.get("expect"), e.get("codes"), e.get("range"), e.get("min_count"),
          note="regression of the v5 cell on the v5.1 reader (same oracle). " + e.get("note", ""),
          known=e["known_before_freeze"] or e["cell"].startswith("K07"), seeds=e.get("seeds"), host="desktop",
          affected_by="A4")

# ---------------------------------------------------------------- F51: property-based fuzzing regression
V5_FUZZ = {5: 3, 6: 7}
for s, nv in V5_FUZZ.items():
    F = (f"fuzz_reader_v5.py --seed {s} --cases 400 (hypothesis, database=None, generate phase only), output "
         f"runs/v5/fuzz_reader_v51_seed{s}.json; v5 found {nv} P1 violations, all by the fresh reader (the known "
         f"trackOf-reset case, not fixed in v5.1)")
    c(f"KF_seed{s}_no_P2_P3", "protection", "F51", "none", seeds=[s], host="desktop", affected_by="A4",
      note="no rollback-below-floor (P2) and no forged terminal revocation (P3) for either reader. " + F)
    c(f"KF_seed{s}_P1_fresh_reader_only", "limit", "F51", "fresh_only", seeds=[s], host="desktop", affected_by="A4",
      note="every P1 violation (if any) is by the fresh reader; the history reader (the one A4 state changes) has "
           "none (observed 'fresh_only' also when there are no violations at all). " + F)
    c(f"KF_seed{s}_n_violations", "measurement", "F51", rng=[0, nv], seeds=[s], host="desktop", affected_by="A4",
      note="the relaxed A4 rule adds no violation: count <= the v5 count. " + F)
    c(f"KF_seed{s}_honest_equals_contract", "control", "F51", "equal", seeds=[s], host="desktop", affected_by="A4",
      note="P4: unmutated state, reader == contract verify(). " + F)

PROTOCOL = {
    "deviation_attribution_rule": V5["protocol"]["deviation_attribution_rule"].replace(
        "harness_v5*.py", "harness_v5*.py, harness_v51.py, score_v51.py").replace("v5 harness run", "v5.1 run"),
    "confirmatory_definition": "a V51 cell is confirmatory if its FIRST observation ran on the code of freeze 11 (the "
                               "first freeze containing the v5.1 code) and it is not known_before_freeze",
    "relation_to_v5": "v5 results are kept as recorded and are not re-scored; V51 cells are reported separately",
    "development_runs_before_freeze": "unit tests only: tests/test_lightclient_v51.py (2 tests, anvil), "
                                      "tests/test_lightclient_v5.py, tests/test_gateway_v5*.py; no V51 cell ran",
    "seeds": {"availability": AV, "revocation_delay": [5000 + i for i in range(5)], "fuzz": [5, 6]},
    "scoring": "score_v51.py (same judge as score_v5.py)",
}

if __name__ == "__main__":
    names = [x["cell"] for x in CELLS]
    assert len(names) == len(set(names)), "duplicate cell"
    doc = {"schema": "p4-expected/5.1", "written": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "protocol": PROTOCOL, "cells": CELLS,
           "counts": {k: sum(1 for x in CELLS if x["class"] == k) for k in ("protection", "limit", "control",
                                                                            "measurement")},
           "known_before_freeze": sum(x["known_before_freeze"] for x in CELLS)}
    OUT.write_text(json.dumps(doc, indent=1))
    print(f"{OUT.name}: {len(CELLS)} cells {doc['counts']}, known before freeze {doc['known_before_freeze']}")
