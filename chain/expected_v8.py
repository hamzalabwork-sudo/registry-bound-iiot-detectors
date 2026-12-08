"""Pre-registration of the v8 TARGETED fix round: writes runs/v8/EXPECTED_V8.json (BEFORE any v8 cell runs).
  python expected_v8.py
Parts: K, T, A (harness_v8k.py, desktop; defined here), G (harness_v8s.py, s28; expected_v8_G.py), M and C
(harness_v8m.py, s28; expected_v8_M.py, expected_v8_C.py), V (verif_v8.py, desktop; expected_v8_V.py).
Every cell has a categorical outcome, a numeric range or a k-of-n count; randomised / repeated cells have n >= 5
(n = 20 per fault class). `known_before_freeze` marks every outcome a development test already showed (never
confirmatory). Rows a harness writes without a registered cell are DESCRIPTIVE (reported, never scored).
"""
import json
from pathlib import Path

import expected_v8_C
import expected_v8_G
import expected_v8_M
import expected_v8_V

HERE = Path(__file__).resolve().parent
OUT = HERE / "runs" / "v8" / "EXPECTED_V8.json"

RULES = {
    "deviation_attribution": [
        "1. A cell whose observed outcome differs from its oracle is a DIFF. Its cause is attributed AFTER looking at "
        "the result, by these rules, in this order.",
        "2. SYSTEM deviation: ANY change that is (or would be) needed to SYSTEM code - lightclient_v8, tuf_v8, "
        "gateway_v8, launch_v8, boot_v8, provision_v8, and every older module they import (lightclient_v4-v7, tuf_v6/7, "
        "gateway_v6/7, formats_*, channel_*), the contract - or to the system's configuration defaults or deployment "
        "requirements is a SYSTEM deviation, EVEN IF the harness found it, even if the fix is small, and even if the "
        "harness also had a defect.",
        "3. HARNESS deviation only if the system code, its defaults and the deployment procedure stay unchanged and "
        "the defect is in harness_v8*, netfault_v8, attacker_v8, verif_v8, diff_verify_v8, faultsearch_v8, the tests "
        "used as harness helpers (tests/test_regression_v8.py), expected_v8* or score_v8.",
        "4. ENVIRONMENT deviation only for causes outside both (shared-host load, chain sealing behaviour, network, "
        "disappearing tool binaries); it must be shown with a recorded measurement, not assumed.",
        "5. PREDICTION deviation: the system behaved as designed but the registered oracle was wrong. Reported as a "
        "DIFF; the oracle is never changed after the result.",
        "6. Every re-run after any fix happens on a NEW freeze; a cell whose part ran on an earlier freeze is never "
        "confirmatory again (score_v8.py codes this rule).",
    ],
    "confirmatory_definition": (
        "A registered cell is CONFIRMATORY iff (a) known_before_freeze is false, (b) its aggregate row comes from a "
        "result file whose recorded code hashes equal the freeze it names (confirmatory_code true), (c) that freeze is "
        "the FIRST freeze on which the cell's part ran (no earlier result file of that part in runs/v8/superseded/ and "
        "no result file naming an earlier freeze), and (d) the row is not a harness error. Coded in score_v8.py."),
    "known_rule": ("known_before_freeze = true for every outcome a development test or development run showed "
                   "(regression tests run on v7 then v8, development seeds); a campaign cell re-run on NEW seeds "
                   "whose outcome was only seen on development seeds is NOT known (v7 convention)."),
    "classes": {"protection": "the fix prevents the attack / fault effect", "limit": "the attack still succeeds "
                "(measured limit)", "control": "honest behaviour still works / environment fact",
                "contrast": "the v7 component on the same input (shows the cell can fail)",
                "measurement": "numeric outcome with a range"},
    "post_hoc_not_registered": [
        "A4 / A4b detector rebuild and metrics (runs/v8/detector/DETECTOR_V8.md), their registration on "
        "ModelRegistryV6 and end-to-end serve check (harness_v8b.py, rows PC8D_*)",
        "A5 targeted bit search (faultsearch_v8.py search; live rows M8PH_*)",
        "every row a harness writes without a registered cell (e.g. A8 per-run traces, recovery times, cost at "
        "200 rows/s and above, saturation rates)"],
    "blinded_smokes": "Before the freeze each harness part may be executed once with P4_BLIND set (outcomes hidden, "
                      "results outside runs/); only harness errors and the presence of every registered cell are looked "
                      "at.",
    "oracle_tightness": "No range admits the opposite conclusion: every v8 protection cell requires 5/5 (20/20); every "
                        "v7 contrast requires the defect in 5/5; time ranges exclude the v7 behaviour (A8: v8 flags "
                        "within [6, 11] s with A_max = 10 s; the v7 contrast requires > A_max + 5 s or never).",
}


def C(cell, part, cls, known, note="", **oracle):
    return {"cell": cell, "part": part, "file": f"harness_v8_{part}.json", "class": cls, "known_before_freeze": known,
            "oracle": oracle, "note": note}


def mc(k, n):
    return {"min_count": [k, n]}


cells = []
# ---------------------------------------------------------------- K (desktop: synthetic clique, fault servers, anvil)
K = "K"
for tag in ("1e9", "1e10", "2p62"):
    cells.append(C(f"K8_A1_head_{tag}_refused", K, "protection", True,
                   "R6 headlie recipe; regression test; HEAD_IMPLAUSIBLE < 2 s, 0 headers", expect="refused_fast",
                   **mc(5, 5)))
for tag in ("1e9", "2p62"):
    cells.append(C(f"K8_A1_head_{tag}_v7_contrast", K, "contrast", True, "regression test (v7 xfail): no answer "
                   "within 20 s (killed subprocess)", expect="not_refused_within_20s", **mc(5, 5)))
cells += [
    C("K8_A1_control_honest_head_accepted", K, "control", True, "dev headlie run (head 59 accepted)",
      expect="accepted", **mc(5, 5)),
    C("K8_A1_oversized_big_v8", K, "protection", True, "64 MiB body, no Content-Length", expect="refused_capped",
      **mc(5, 5)),
    C("K8_A1_oversized_big_cl_v8", K, "protection", True, "announced 64 MiB", expect="refused_capped", **mc(5, 5)),
    C("K8_A1_oversized_big_v7", K, "contrast", True, "v7 reads the whole body", expect="read_unbounded", **mc(5, 5)),
    C("K8_A1_oversized_big_cl_v7", K, "contrast", True, "", expect="read_unbounded", **mc(5, 5)),
    C("K8_A1_drip_node_v8", K, "protection", True, "deadline 3 s, 1 byte / 0.5 s", expect="deadline", **mc(5, 5)),
    C("K8_A1_drip_node_v7", K, "contrast", True, "", expect="still_in_flight_at_8s", **mc(5, 5)),
    C("K8_A1_push_during_stalled_read_v8", K, "protection", True, "blackhole node; push answered within 2 s",
      expect="accepted_while_read_stalled", **mc(5, 5)),
    C("K8_A1_push_during_stalled_read_v7", K, "contrast", True, "reader lock held across network I/O",
      expect="blocked", **mc(5, 5)),
    C("K8_A3_pushed_unrelayed_revocation_then_onchain_v8", K, "protection", True, "R2 M3 scenario (anvil)",
      expect="revoked", **mc(5, 5)),
    C("K8_A3_pushed_unrelayed_revocation_then_onchain_v7", K, "contrast", True, "v7: EQUIVOCATION refusal",
      expect="refused", **mc(5, 5)),
    C("K8_A3_cutoff_rotation_chain_v8", K, "protection", True, "R2 M4 (anvil)", expect="accepted", **mc(5, 5)),
    C("K8_A3_cutoff_rotation_chain_v7", K, "contrast", True, "v7 refuses every new-set push", expect="refused",
      **mc(5, 5)),
    C("K8_A3_carried_set_not_adopted", K, "protection", True, "", expect="not_adopted", **mc(5, 5)),
    C("K8_A3_chain_negative_k_minus_1_chain", K, "protection", True, "", expect="refused", **mc(5, 5)),
    C("K8_A3_chain_negative_wrong_counter_chain", K, "protection", True, "", expect="refused", **mc(5, 5)),
    C("K8_A3_chain_negative_outsider_signers", K, "protection", True, "", expect="refused", **mc(5, 5)),
    C("K8_A3_chain_negative_old_set_after_chain", K, "protection", True, "push rule stays 'current set only'",
      expect="refused", **mc(5, 5)),
    C("K8_A3_revocation_survives_set_follow_failure_v8", K, "protection", False,
      "sealers point `epoch` at an unverifiable set after a relayed epoch-0 revocation; revocation checked first",
      expect="revoked", **mc(5, 5)),
    C("K8_A3_revocation_survives_set_follow_failure_v7", K, "contrast", False, "v7 follows sets first: the read is "
      "refused and the revocation not seen", expect="refused", **mc(5, 5)),
]
# ---------------------------------------------------------------- T (desktop: TUF in process, fault servers)
T = "T"
cells += [
    C("T8_A3_cutoff_root_chain_v8", T, "protection", True, "regression test", expect="accepted", **mc(5, 5)),
    C("T8_A3_cutoff_root_chain_v7", T, "contrast", True, "v7 refuses new-set keys", expect="refused", **mc(5, 5)),
    C("T8_A3_root_chain_negative_below_threshold_root", T, "protection", True, "", expect="refused", **mc(5, 5)),
    C("T8_A3_root_chain_negative_old_set_after_chain", T, "protection", True, "", expect="refused", **mc(5, 5)),
    C("T8_A3_root_chain_negative_new_set_without_chain", T, "protection", True, "", expect="refused", **mc(5, 5)),
    C("T8_A3_r2_scenario_control_v8", T, "control", True, "", expect="revoked", **mc(5, 5)),
    C("T8_A3_r2_scenario_control_v7", T, "control", True, "TUF has no counters: v7 passes too", expect="revoked",
      **mc(5, 5)),
    C("T8_A1_drip_repository_v8", T, "protection", True, "", expect="deadline", **mc(5, 5)),
    C("T8_A1_drip_repository_v7", T, "contrast", True, "", expect="still_in_flight_at_8s", **mc(5, 5)),
    C("T8_A1_oversized_repository_v8", T, "protection", False, "not run in development on TUF",
      expect="refused_capped", **mc(5, 5)),
    C("T8_A1_oversized_repository_v7", T, "contrast", False, "", expect="read_unbounded", **mc(5, 5)),
    C("T8_A1_push_during_stalled_read_v8", T, "protection", True, "", expect="accepted_while_read_stalled",
      **mc(5, 5)),
    C("T8_A1_push_during_stalled_read_v7", T, "contrast", True, "", expect="blocked", **mc(5, 5)),
]
# ---------------------------------------------------------------- A (desktop, launched gateways, stall proxy)
A = "A"
for kind in ("ledger", "tuf"):
    for mode in ("blackhole", "drip"):
        for pol in ("fail_closed", "bounded"):
            base = f"A8_{kind}_{mode}_{pol}_v8"
            blind = "[6, 11] s (= flag)" if pol == "fail_closed" else "[16, 21.5] s (A_max + B_off)"
            cells.append(C(base, A, "protection", False, f"time to flag in [6, 11] s and time to blind in {blind}; "
                           "A_max 10 s, B_off 10 s, interval 1 s", expect="flag_and_blind_in_range", **mc(5, 5)))
            cells.append(C(f"{base}_time_to_flag_median_s", A, "measurement", False, "", range=[6.0, 11.0]))
            cells.append(C(f"{base}_time_to_blind_median_s", A, "measurement", False, "",
                           range=[6.0, 11.0] if pol == "fail_closed" else [16.0, 21.5]))
        cells.append(C(f"A8_{kind}_{mode}_bounded_v7", A, "contrast", False,
                       "v7: flagged only after the read returns (blackhole: ~2 x 10 s socket timeouts; drip: never "
                       "within the 25-s stall)", expect="late_or_never", **mc(5, 5)))

for mod in (expected_v8_G, expected_v8_M, expected_v8_C, expected_v8_V):
    cells += mod.cells()

# v7 convention (RULES.known_rule): campaign cells re-run on NEW seeds whose outcome was only seen on dev seeds
NEW_SEED_NOT_KNOWN = {"V8_invariants_v8_suite_frozen_contract", "V8_diff_honest_own_mode_no_mismatch",
                      "V8_diff_honest_group_mode_no_mismatch", "V8_diff_mutated_reader_never_accepts_a_different_answer"}
for c in cells:
    if c["cell"] in NEW_SEED_NOT_KNOWN:
        c["known_before_freeze"] = False
        c["note"] = (c.get("note") or "") + " [known flag set false by expected_v8.py: new registered seed]"

def main():
    names = [c["cell"] for c in cells]
    dup = sorted({n for n in names if names.count(n) > 1})
    if dup:
        raise SystemExit(f"duplicate cells: {dup}")
    for c in cells:
        o = c["oracle"]
        if not ({"expect", "range", "min_count"} & set(o)):
            raise SystemExit(f"cell without an oracle: {c['cell']}")
        if c["class"] in ("protection", "contrast", "control", "limit") and "min_count" in o and o["min_count"][1] < 5:
            raise SystemExit(f"n < 5: {c['cell']}")
    doc = {"schema": "p4-expected/8", "rules": RULES, "cells": cells,
           "counts": {"cells": len(cells), "known_before_freeze": sum(c["known_before_freeze"] for c in cells),
                      "by_part": {p: sum(1 for c in cells if c["part"] == p) for p in sorted({c["part"] for c in cells})},
                      "by_class": {k: sum(1 for c in cells if c["class"] == k) for k in sorted({c["class"] for c in
                                                                                             cells})}}}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(doc, indent=1))
    print(f"{OUT}: {len(cells)} cells, {doc['counts']['known_before_freeze']} known before the freeze; "
          f"{doc['counts']['by_part']}; {doc['counts']['by_class']}")


if __name__ == "__main__":
    main()
