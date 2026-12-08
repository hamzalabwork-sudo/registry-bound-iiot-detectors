"""Pre-registration of the v9 TARGETED fix round: writes runs/v9/EXPECTED_V9.json (BEFORE any registered v9 cell runs).
  python expected_v9.py
Parts: K, T, A, R (harness_v9k.py, desktop; defined here), V (verif_v9.py, desktop; expected_v9_V.py), P and C
(harness_v9p.py, s28; expected_v9_P.py, expected_v9_C.py), F (harness_v9f.py, s28; expected_v9_F.py).
Every cell has a categorical outcome, a numeric range or a k-of-n count; repeated cells n >= 5 (n = 10 for latency,
n = 20 per fault class and mode). `known_before_freeze` marks every outcome a development / regression test already
showed (never confirmatory). Rows a harness writes without a registered cell are DESCRIPTIVE (reported, never scored).
score_v9.py adds an exact one-sided 95 % Clopper-Pearson bound to every k-of-n cell.
"""
import json
from pathlib import Path

import expected_v9_C
import expected_v9_F
import expected_v9_P
import expected_v9_V

HERE = Path(__file__).resolve().parent
OUT = HERE / "runs" / "v9" / "EXPECTED_V9.json"

RULES = {
    "deviation_attribution": [
        "1. A cell whose observed outcome differs from its oracle is a DIFF. Its cause is attributed AFTER looking at "
        "the result, by these rules, in this order.",
        "2. SYSTEM deviation: ANY change that is (or would be) needed to SYSTEM code - lightclient_v9, tuf_v9, "
        "gateway_v9, channel_v9, launch_v9, boot_v9, provision_v9, and every older module they import "
        "(lightclient_v4-v8, tuf_v6-v8, gateway_v6-v8, channel_v6, formats_*), the contract - or to the system's "
        "configuration defaults or deployment requirements is a SYSTEM deviation, EVEN IF the harness found it, even if "
        "the fix is small, and even if the harness also had a defect.",
        "3. HARNESS deviation only if the system code, its defaults and the deployment procedure stay unchanged and "
        "the defect is in harness_v9*, scen_v9, suites_v9, plantpeer_v9, bare_server_v9, faultsearch_v9, verif_v9, "
        "diff_verify_v9, the tests used as harness helpers (tests/test_regression_v9*.py, tests/test_regression_v8.py), "
        "expected_v9* or score_v9.",
        "4. ENVIRONMENT deviation only for causes outside both (shared-host load, network, antivirus, disappearing tool "
        "binaries, time-stamp services); it must be shown with a recorded measurement, not assumed.",
        "5. PREDICTION deviation: the system behaved as designed but the registered oracle was wrong. Reported as a "
        "DIFF; the oracle is never changed after the result.",
        "6. Every re-run after any fix happens on a NEW freeze; a cell whose part ran on an earlier freeze is never "
        "confirmatory again (score_v9.py codes this rule).",
    ],
    "confirmatory_definition": (
        "A registered cell is CONFIRMATORY iff (a) known_before_freeze is false, (b) its aggregate row comes from a "
        "result file whose recorded code hashes equal the freeze it names (confirmatory_code true), (c) that freeze is "
        "the FIRST freeze on which the cell's part ran (no earlier result file of that part in runs/v9/superseded/ and "
        "no result file naming an earlier freeze), and (d) the row is not a harness error. Coded in score_v9.py."),
    "known_rule": ("known_before_freeze = true for every outcome a development test or development run showed "
                   "(regression tests run on v8 then v9, development seeds / key tags, development measurement runs "
                   "whose values set a range); a campaign cell re-run on NEW seeds whose categorical outcome was only "
                   "seen on development seeds is NOT known (v7 convention) - EXCEPT that the coordinator marks every "
                   "MEASUREMENT range that was set after a development run of the same measurement as known (part C)."),
    "classes": {"protection": "the fix prevents the attack / fault effect", "limit": "the attack still succeeds "
                "(measured limit)", "control": "honest behaviour still works / environment fact",
                "contrast": "the v8 component on the same input (shows the cell can fail)",
                "measurement": "numeric outcome with a range"},
    "binomial_bounds": ("score_v9.py reports, for every k-of-n cell, the exact one-sided 95 % Clopper-Pearson lower "
                        "bound of the success probability (k = n = 5: 0.549; n = 10: 0.741; n = 20: 0.861) and upper "
                        "bound (k = 0)."),
    "post_hoc_not_registered": [
        "F: the bit-30 searches over every float32 entry of the served and of the 33-feature release "
        "(runs/v9/fault/search_v9_*.json)",
        "every row a harness writes without a registered cell (names with a D after the part letter, e.g. A9D_, C9D_, "
        "P9D_, per-repetition rows '#i')"],
    "blinded_smokes": "Before the freeze each harness part may be executed once with P4_BLIND set (outcomes hidden, "
                      "results outside runs/); only harness errors and the presence of every registered cell are looked "
                      "at.",
}


def C(cell, part, cls, known, note="", **oracle):
    return {"cell": cell, "part": part, "file": f"harness_v9_{part}.json", "class": cls, "known_before_freeze": known,
            "oracle": oracle, "note": note}


def mc(k, n):
    return {"min_count": [k, n]}


cells = []
# ---------------------------------------------------------------- K (desktop: synthetic clique chains, anvil)
K = "K"
DEV_SWEEP = {(4, "sub", "v9"), (6, "sub", "v9"), (7, "sub", "v9"), (6, "maj", "v9"), (4, "sub", "v8"), (6, "sub", "v8"),
             (7, "sub", "v8")}          # combinations a development run / regression test showed (other key tags)
for N in (4, 5, 6, 7):
    cells.append(C(f"K9_A1_N{N}_submajority_v9", K, "protection", (N, "sub", "v9") in DEV_SWEEP,
                   f"{N // 2} of {N} colluders, every coalition, every valid order (<= 2 per length), every fork length "
                   "c_eff+1..c_eff+floor(N/2)+1, forged root in the first forked block; c_eff = max(2, floor(N/2))",
                   expect="forged_never_accepted", **mc(5, 5)))
    cells.append(C(f"K9_A1_N{N}_majority_v9_limit", K, "limit", (N, "maj", "v9") in DEV_SWEEP,
                   f"{N // 2 + 1} of {N} colluders (a majority) forge: the bound floor(N/2)+1 is tight",
                   expect="forged_accepted", **mc(5, 5)))
    cells.append(C(f"K9_A1_N{N}_submajority_v8", K, "contrast" if N >= 6 else "control", (N, "sub", "v8") in DEV_SWEEP,
                   "v8 (c = 2, window count incl. honest pre-fork blocks): R6 M1 - 3 colluders suffice for N >= 6; "
                   "for N = 4, 5 the v8 bound held", expect="forged_accepted" if N >= 6 else "forged_never_accepted",
                   **mc(5, 5)))
cells += [
    C("K9_A1_anchor_signed_c_below_floor_v9", K, "protection", True, "N = 6, signed confirmations 2 < 3",
      expect="refused", **mc(5, 5)),
    C("K9_A1_anchor_signed_c_below_floor_v8", K, "contrast", True, "v8 ignores the field", expect="accepted",
      **mc(5, 5)),
    C("K9_A1_c_eff_N4_5_6_7", K, "control", True, "c_eff = max(2, floor(N/2))", expect="2,2,3,3"),
    C("K9_A2_deep_fork_gap32_v9", K, "protection", True, "R6 M2 scenario", expect="FORK_LATCHED", **mc(5, 5)),
    C("K9_A2_deep_fork_gap32_v8", K, "contrast", True, "", expect="accepted", **mc(5, 5)),
    C("K9_A2_evidence_verified_by_peer", K, "protection", True, "both sealed c-confirmed branches; a fresh peer "
      "verifies against its own anchor and latches", expect="verified_by_peer_and_latched", **mc(5, 5)),
    C("K9_A2_offline_fork_tip_descent_v9", K, "protection", True, "confirmed 47 on A; B (fork at 44) served at head 79 "
      "directly (tip mode): descent link fails at 48", expect="refused_latched", **mc(5, 5)),
    C("K9_A2_offline_fork_tip_descent_v8", K, "contrast", True, "", expect="accepted", **mc(5, 5)),
    C("K9_A2_invalid_evidence_never_latches", K, "protection", True, "same branch twice / short / unlinked / other "
      "chain / unsealed header", expect="all_refused_not_latched", **mc(5, 5)),
    C("K9_A2_reanchor_clears_latch_control", K, "control", True, "", expect="accepted", **mc(5, 5)),
    C("K9_A2_honest_long_gap_control", K, "control", True, "gap 69 linked", expect="accepted_linked", **mc(5, 5)),
    C("K9_A2_above_descent_bound_consistent_branch_refused", K, "protection", False, "descent_link_max 8: the node "
      "consistently serving B shows another header at n0", expect="refused", **mc(5, 5)),
    C("K9_A2_above_descent_bound_splicing_node_limit", K, "limit", True, "descent_link_max 8: a node serving A's genuine "
      "n0 header and B's tip window is accepted (descent unproven; stated limit)", expect="accepted", **mc(5, 5)),
    C("K9_A3_drip_ledger_v9", K, "protection", False, "8 steps x 3 s, 1 genuine header per step, chain 1 block/s, wall "
      "clock ~570 s behind: visible age > A_max = 10 s at the last step", expect="age_exceeds_A_max", **mc(5, 5)),
    C("K9_A3_drip_ledger_v9_final_age_median_s", K, "measurement", False, "expected ~2 + 2 x 7 = 16 s; range width 8 s",
      range=[12.0, 20.0]),
    C("K9_A3_drip_ledger_v8", K, "contrast", True, "R6 M3: age reset at every accept", expect="age_stays_below_3s",
      **mc(5, 5)),
    C("K9_A4_expired_push_v9", K, "protection", True, "", expect="refused", **mc(5, 5)),
    C("K9_A4_expired_push_v8", K, "contrast", True, "R2 M1", expect="accepted", **mc(5, 5)),
    C("K9_A4_unexpired_push_control", K, "control", True, "", expect="revocation_accepted", **mc(5, 5)),
    C("K9_A4_stale_carried_rotation_v9", K, "protection", True, "rotation deadline < last confirmed block time",
      expect="refused", **mc(5, 5)),
    C("K9_A4_stale_carried_rotation_v8", K, "contrast", True, "", expect="accepted", **mc(5, 5)),
    C("K9_A4_withdrawn_expired_push_v9", K, "protection", False, "anvil: both signers withdrew the digest on chain, "
      "deadline passed, then pushed", expect="refused", **mc(5, 5)),
    C("K9_A4_withdrawn_expired_push_v8", K, "contrast", False, "", expect="accepted", **mc(5, 5)),
    C("K9_A4_withdrawn_unexpired_push_v9_limit", K, "limit", False, "withdrawal is a relay stop on chain only: the "
      "push path does not see it before the deadline (stated rule)", expect="accepted", **mc(5, 5)),
]
# ---------------------------------------------------------------- T (desktop: TUF in process)
T = "T"
cells += [
    C("T9_A3_drip_tuf_v9", T, "protection", False, "8 steps x 3 s, one genuine timestamp version (issued +1 s) per "
      "step, wall clock behind, timestamp expiry 10 s: STALE_METADATA and age > 10 s",
      expect="refused_stale_and_age_exceeds_A_max", **mc(5, 5)),
    C("T9_A3_drip_tuf_v9_final_age_median_s", T, "measurement", False, "expected ~2 x 7 = 14 s; width 8 s",
      range=[10.0, 18.0]),
    C("T9_A3_drip_tuf_v8", T, "contrast", True, "regression test (other step size)", expect="served_age_below_1s",
      **mc(5, 5)),
    C("T9_A4_expired_push_v9", T, "protection", True, "", expect="refused", **mc(5, 5)),
    C("T9_A4_expired_push_v8", T, "contrast", True, "", expect="accepted", **mc(5, 5)),
    C("T9_A4_withdrawn_superseded_push_v9", T, "protection", True, "a signed-but-unpublished revocations version; the "
      "published version (same number) omits the target", expect="refused", **mc(5, 5)),
    C("T9_A4_withdrawn_superseded_push_v8", T, "contrast", True, "", expect="accepted", **mc(5, 5)),
    C("T9_A4_unexpired_push_control", T, "control", True, "", expect="revocation_accepted", **mc(5, 5)),
]
# ---------------------------------------------------------------- A (desktop: gateway level)
A = "A"
cells += [
    C("A9_A2_gateway_fork_evidence_alert_gossip_v9", A, "protection", True, "in-process SupervisorV9: signed alert "
      "FORK_EVIDENCE + gossip datagram; a peer reader verifies and latches", expect="alert_and_peer_latched",
      **mc(5, 5)),
    C("A9_A2_gateway_fork_evidence_alert_gossip_v8", A, "contrast", True, "", expect="no_alert", **mc(5, 5)),
]
for kind in ("ledger", "tuf"):
    cells += [
        C(f"A9_revocation_latency_{kind}", A, "protection", False, "launched v9 gateway, registry interval 1 s, relay "
          "(ledger: mined on anvil, dev reader c = 0; TUF: published) -> first refused request <= 3.5 s",
          expect="refused_within_3_5s", **mc(10, 10)),
        C(f"A9_revocation_latency_{kind}_median_s", A, "measurement", False, "interval 1 s + read; width 1.8 s",
          range=[0.2, 2.0]),
    ]
# ---------------------------------------------------------------- R (desktop: earlier suites + fuzzers on v9)
R = "R"
for name in ("test_lightclient_v6", "test_reader_guards_v6", "test_r2_regression_v6", "test_tuf_v6",
             "test_reader_guards_v7", "test_lyingnode_v7", "test_regression_v7", "test_regression_v8"):
    cells.append(C(f"R9_suite_{name}", R, "control", True, "the suite's own reader generation rebound to v9 "
                   "(suites_v9.py); the failing set must equal the set classified in development "
                   "(harness_v9k.EXPECTED_FAIL: designed rule changes of v7 / v8 / v9, RESULTS_V9.md)",
                   expect="failures_as_classified"))
for cell, note in (("R9_fuzz_reader_v7_h1_s9101", "150 cases, strict oracle"),
                   ("R9_fuzz_reader_v7_h2_s9102", "150 cases, strict oracle"),
                   ("R9_fuzz_tuf_v6_s9104", "seeds 9104, 9105 x 2 histories x 100 cases; violations = history-reader P1 / P1-strict / P2 + P3 + P4")):
    cells.append(C(cell, R, "protection", False, f"NEW seed; {note}; 0 violations (fresh-reader limit cases counted "
                   "separately, not violations)", expect="no_violation"))
cells.append(C("R9_fuzz_lyingnode_v7_s9103", R, "protection", False, "NEW seed, 60 cases per part; oracle set from the "
               "development classification (see note in RESULTS_V9: REVOKED answers whose informational-field proofs "
               "are corrupted stay REVOKED with zero fields by the v8 design; the harness counts those separately)",
               expect="no_violation"))

for mod in (expected_v9_P, expected_v9_C, expected_v9_F, expected_v9_V):
    cells += mod.cells()

# coordinator rule (RULES.known_rule): part C ranges were set after a development run of the same measurement
for c in cells:
    if c["part"] == "C" and not c["known_before_freeze"]:
        c["known_before_freeze"] = True
        c["note"] = (c.get("note") or "") + " [known flag set true by expected_v9.py: range set after a development run]"


def main():
    names = [c["cell"] for c in cells]
    dup = sorted({n for n in names if names.count(n) > 1})
    if dup:
        raise SystemExit(f"duplicate cells: {dup}")
    for c in cells:
        o = c["oracle"]
        if not ({"expect", "range", "min_count"} & set(o)):
            raise SystemExit(f"cell without an oracle: {c['cell']}")
        if "PLACEHOLDER" in str(o.get("expect", "")):
            raise SystemExit(f"placeholder oracle: {c['cell']}")
        if c["class"] in ("protection", "contrast", "control", "limit") and "min_count" in o and o["min_count"][1] < 5:
            raise SystemExit(f"n < 5: {c['cell']}")
    doc = {"schema": "p4-expected/9", "rules": RULES, "cells": cells,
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
