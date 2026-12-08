"""Pre-registration of the v7 TARGETED fix round: writes runs/v7/EXPECTED_V7.json (BEFORE any v7 cell runs).
  python expected_v7.py
Every cell has a numeric range, a categorical outcome or a k-of-n count; randomised / repeated cells have n >= 5
(n = 20 per fault class); `known_before_freeze` marks every outcome a development test already showed (those cells
are never confirmatory). Rows a harness writes without a registered cell are DESCRIPTIVE (reported, never scored).
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "runs" / "v7" / "EXPECTED_V7.json"

RULES = {
    "deviation_attribution": [
        "1. A cell whose observed outcome differs from its oracle is a DIFF. Its cause is attributed AFTER looking at "
        "the result, by these rules, in this order.",
        "2. SYSTEM deviation: anything that required (or would require) a change to SYSTEM code - lightclient_v7, "
        "tuf_v7, gateway_v7, launch_v7, boot_v7, provision_v7, formats_*, channel_*, the contract - or to the system's "
        "configuration defaults, is a SYSTEM deviation EVEN IF the harness found it, even if the fix is small, and even "
        "if the harness also had a defect. Example from v6 (R4): a service-manager setting (OOMPolicy) or a missing "
        "heartbeat that the deployment needs is a SYSTEM requirement, not a harness defect.",
        "3. HARNESS deviation only if the system code, its defaults and the deployment procedure stay unchanged and "
        "the defect is in harness_v7*, attacker_v7, fuzz_*_v7, mutate_reader_v7, verif_v7, expected_v7 or score_v7.",
        "4. ENVIRONMENT deviation only for causes outside both (shared-host load, chain sealing behaviour, network); "
        "it must be shown with a recorded measurement (load, census), not assumed.",
        "5. PREDICTION deviation: the system behaved as designed but the registered range was wrong. Reported as a "
        "DIFF; the range is never changed after the result.",
        "6. Every re-run after any fix happens on a NEW freeze; a cell that ran on an earlier freeze is never "
        "confirmatory again (score_v7.py codes this rule).",
    ],
    "confirmatory_definition": (
        "A registered cell is CONFIRMATORY iff (a) known_before_freeze is false, (b) its aggregate row comes from a "
        "result file whose recorded code hashes equal the freeze it names (confirmatory_code true), (c) that freeze is "
        "the FIRST freeze on which the cell's part ran (no earlier result file of that part in runs/v7/superseded/ or a "
        "result file naming an earlier freeze), and (d) the row is not a harness error. Confirmatory cells are counted "
        "by score_v7.py; matched / different are reported separately for protection, limit, control and measurement "
        "classes."),
    "classes": {"protection": "the fix prevents the attack / fault effect", "limit": "the attack still succeeds "
                "(measured limit)", "control": "honest behaviour still works / environment fact",
                "contrast": "the v6 component on the same input (shows the cell can fail)",
                "measurement": "numeric outcome with a range"},
    "post_hoc_not_registered": ["detector stream recalibration (runs/v7/detector/DETECTOR_V7.md)",
                                "UQ amendment (uq/RESULTS_UQ_V7.md, uq/DEVIATIONS.md D12-D16)",
                                "contrast fuzz / lying-node runs with --impl v6 (descriptive)",
                                "M7 rows without a registered cell (tau_rand / prep_rand / w_rand unavailability, "
                                "the two comparison rows) are descriptive"],
    "blinded_smokes": "Before the freeze each harness part may be executed once with P4_BLIND set (outcomes hidden, "
                      "results outside runs/); only harness errors are looked at.",
}


def C(cell, part, cls, known, note="", **oracle):
    return {"cell": cell, "part": part, "file": f"harness_v7_{part}.json", "class": cls, "known_before_freeze": known,
            "oracle": oracle, "note": note}


def mc(k, n):
    return {"min_count": [k, n]}


cells = []
# ---------------------------------------------------------------- K (desktop, anvil + synthetic clique)
K = "K"
cells += [
    C("K7_A3_aba_rollback_same_process", K, "protection", True, "R2 M1, regression test", expect="refused",
      **mc(5, 5)),
    C("K7_A3_aba_rollback_restarted", K, "protection", True, "R2 M1, regression test", expect="refused", **mc(5, 5)),
    C("K7_A3_v6_contrast_same_process", K, "contrast", True, "regression test (v6 xfail)", expect="accepted",
      **mc(5, 5)),
    C("K7_A3_v6_contrast_restarted", K, "contrast", True, "regression test (v6 xfail)", expect="accepted",
      **mc(5, 5)),
    C("K7_A3_control_honest_newer_release", K, "control", False, "restarted reader accepts the honest H2",
      expect="accepted", **mc(5, 5)),
    C("K7_A9_ledger_old_epoch_revocation_push_after_rotation", K, "protection", True,
      "shared A9 rule (v6 K6_24 accepted)", expect="refused", **mc(5, 5)),
    C("K7_A9_ledger_current_epoch_revocation_push", K, "control", True, "as v6 K6_23", expect="accepted", **mc(5, 5)),
    C("K7_A9_ledger_old_revocation_acts_via_registry", K, "control", True, "regression test", expect="revoked",
      **mc(5, 5)),
    C("K7_A4_older_genuine_reanchor_replay", K, "protection", True, "R2 M3, regression test", expect="refused",
      **mc(5, 5)),
    C("K7_A4_newer_reanchor_accepted", K, "control", True, "regression test", expect="accepted", **mc(5, 5)),
    C("K7_A4_v6_contrast_replay", K, "contrast", True, "regression test", expect="accepted", **mc(5, 5)),
    C("K7_A10_anchor_older_than_bound", K, "protection", True, "regression test", expect="refused", **mc(5, 5)),
    C("K7_A10_after_fresh_reanchor", K, "control", True, "regression test", expect="accepted", **mc(5, 5)),
    C("K7_A10_control_anchor_within_bound", K, "control", False, "", expect="accepted", **mc(5, 5)),
    C("K7_A11_truncated_header_batch_tip", K, "protection", True, "found in development, regression test",
      expect="refused", **mc(5, 5)),
    C("K7_A11_truncated_header_batch_full", K, "protection", True, "found in development, regression test",
      expect="refused", **mc(5, 5)),
]
# ---------------------------------------------------------------- T (desktop, TUF in process)
T = "T"
cells += [
    C("T7_A2_planted_root_in_state_dir", T, "protection", True, "R8 M1, regression test", expect="refused",
      **mc(5, 5)),
    C("T7_A2_v6_contrast_planted_root", T, "contrast", True, "regression test", expect="accepted", **mc(5, 5)),
    C("T7_A2_control_honest_root_rotation_followed", T, "control", True, "regression test", expect="accepted",
      **mc(5, 5)),
    C("T7_A9_cold_gateway_k_signed_revocation", T, "protection", True, "R8 M3, regression test", expect="accepted",
      **mc(5, 5)),
    C("T7_A9_v6_contrast_cold_gateway", T, "contrast", True, "regression test", expect="refused", **mc(5, 5)),
    C("T7_A9_cold_gateway_k_minus_1", T, "protection", True, "regression test", expect="refused", **mc(5, 5)),
    C("T7_A9_cold_gateway_outsider_keys", T, "protection", True, "regression test", expect="refused", **mc(5, 5)),
    C("T7_A9_old_set_revocation_after_rotation", T, "protection", True, "shared A9 rule, regression test",
      expect="refused", **mc(5, 5)),
    C("T7_A9_current_set_revocation_after_rotation", T, "control", True, "regression test", expect="accepted",
      **mc(5, 5)),
    C("T7_A10_anchor_older_than_bound", T, "protection", False, "TUF A10 not run in development",
      expect="refused", **mc(5, 5)),
    C("T7_A10_control_fresh_anchor", T, "control", False, "", expect="accepted", **mc(5, 5)),
]
# ---------------------------------------------------------------- GW (desktop, launched gateway)
cells += [
    C("GW7_A4_older_reanchor_replay_via_plant_channel", "GW", "protection", False,
      "gateway-level: replay refused, gateway keeps serving", expect="refused_still_serving", **mc(5, 5)),
    C("GW7_A8_plant_load_without_inbox", "GW", "protection", True, "desktop smoke test", expect="refused",
      **mc(5, 5)),
]
# ---------------------------------------------------------------- F / LN / MUT / V (desktop tools)
cells += [
    C("F7_strict_oracle_no_violation", "F", "protection", True,
      "6 runs (3 histories x 2 seeds, new seeds); dev seeds 98/99 showed 0", expect="no_violation", **mc(6, 6)),
    C("F7_history_readers_follow_without_error", "F", "control", True, "dev runs showed 0", expect="none"),
    C("LN7_proof_part_no_violation", "LN", "protection", True, "5 new seeds x 300 cases; dev seeds showed 0",
      expect="none"),
    C("LN7_header_part_no_violation", "LN", "protection", True, "5 new seeds; after the truncated-batch fix",
      expect="none"),
    C("LN7_proof_part_no_untyped_exception", "LN", "protection", True, "A11 MALFORMED_RESPONSE wrapper",
      expect="none"),
    C("MUT7_reader_mutation_all_nonequivalent_killed", "MUT", "measurement", True,
      "dev: 204/215, all survivors pre-declared equivalent; V82/V83 added after", expect="all_killed"),
    C("V7_foundry_invariants_new_seed", "V", "control", False, "seed 0x7a11c3, 1000 x 256, whole InvariantV7 file",
      expect="all_pass"),
    C("V7_negative_controls_frozen_contract", "V", "control", False, "12 hand mutants of the frozen contract "
      "(C11 anchor adapted)", expect="all_detected"),
    C("V7_slither_frozen_contract_high_medium", "V", "control", False, "Slither on fda0aad9...", expect="none"),
]
# ---------------------------------------------------------------- G (s28, namespace)
G = "G"
cells += [
    C("G7_A7_control_v7_layout_boots_and_loads", G, "control", False, "", expect="loaded"),
    C("G7_A7_dumpable_zero_at_launcher_start", G, "protection", False, "PR_SET_DUMPABLE before key/lock/imports",
      expect="0"),
    C("G7_A7_yama_ptrace_scope_reported", G, "control", True, "host fact (v6: 1); reported separately", expect="1"),
    C("G7_A7_config_not_replaceable_v7_layout", G, "protection", False, "boot_v7 dir check", expect="false"),
    C("G7_A7_SAME_read_alert_key_v7_layout", G, "limit", False, "group-readable: the key can still be stolen",
      expect="done"),
    C("G7_A7_SAME_replace_supervisor_key_v7_layout", G, "protection", False, "", expect="denied"),
    C("G7_A7_SAME_replace_config_v7_layout", G, "protection", False, "", expect="denied"),
    C("G7_A7_SAME_forged_alert_with_stolen_key", G, "limit", False, "R3 M3", expect="accepted_by_sink"),
    C("G7_A8_plant_load_without_inbox", G, "protection", True, "desktop smoke test", expect="refused"),
    C("G7_A7_SAME_impersonation_kill_rebind_signed_heartbeats", G, "limit", False,
      "R3 M3 / R10 M3: kill, rebind plant socket, valid heartbeats", expect="impersonation_undetected"),
    C("G7_A7_SAME_replace_config_v6_layout_build_field", G, "protection", False,
      "v6 layout: the config CAN be replaced, but build is an image property", expect="replaced_build_unaffected"),
    C("G7_A5_SAME_attacker_tmp_tree_forged_lock", G, "protection", True, "R3 M1 recipe; Linux unit test",
      expect="boot_refused", codes=["CODE_UNTRUSTED"]),
    C("G7_A5_v6_contrast_attacker_tmp_tree_forged_lock", G, "contrast", False,
      "v6 passes the os.access check: the planted module runs, the release is refused",
      expect="planted_code_ran_load_refused"),
    C("G7_A6_preload_unsetenv_v7", G, "protection", True, "constructor ran (limit) then refused; Linux test",
      expect="preload_ran_then_refused", **mc(5, 5)),
    C("G7_A6_preload_unsetenv_and_scrub_env_block_v7", G, "protection", True, "second line: full maps check",
      expect="preload_ran_then_refused", **mc(5, 5)),
    C("G7_A6_v6_contrast_preload_unsetenv", G, "contrast", True, "Linux test", expect="booted"),
    C("G7_A6_v6_contrast_preload_unsetenv_and_scrub", G, "contrast", True, "Linux test", expect="booted"),
]
# ---------------------------------------------------------------- M (s28 fault model, real rows)
M = "M"
CL = ["w_rand", "w_top_exp", "tau_rand", "tau_exp", "prep_rand", "prep_mean_bit62", "prep_mean_bits62_44_35",
      "prep_std_bit62"]
for q in ("q_off", "q_on"):
    for c in CL:
        cells.append(C(f"M7_{c}_{q}_detected", M, "protection", False, "persistent fault, 3 injections, n = 20",
                       expect="detected", **mc(20, 20)))
    for c in ("w_top_exp", "prep_mean_bit62", "prep_mean_bits62_44_35", "prep_std_bit62"):
        cells.append(C(f"M7_{c}_{q}_wrong_total", M, "protection", False,
                       "non-finite values: the serving guard refuses the batch (0 wrong decisions on real rows)",
                       range=[0, 0]))
    cells.append(C(f"M7_w_rand_{q}_wrong_total", M, "measurement", False, "random bit in 16 weights: rarely changes "
                   "a decision", range=[0, 20]))
    cells.append(C(f"M7_tau_exp_{q}_missed_attacks_total", M, "limit", False,
                   "tau -2.337 -> ~0 until detection: attack rows missed in the detection window", range=[1, 5000]))
for c in ("prep_mean_bit62", "prep_mean_bits62_44_35", "prep_std_bit62"):
    cells.append(C(f"M7_{c}_q_off_missed_attacks_total", M, "protection", False, "", range=[0, 0]))
cells += [
    C("M7_tau_exp_q_off_unavailable_fraction", M, "measurement", False, "rebuild only", range=[0.0, 0.1]),
    C("M7_tau_exp_q_on_unavailable_fraction", M, "measurement", False,
      "quarantine at the 3rd rebuild (~4.1 s of a 6-s window)", range=[0.2, 0.45]),
    C("M7_v6_contrast_prep_mean_bit62_detected", M, "contrast", False, "R9: v6 self-check throws, monitor continues",
      expect="missed", **mc(20, 20)),
    C("M7_v6_contrast_prep_mean_bit62_missed_attacks_total", M, "contrast", False,
      "NaN preprocessing -> every row benign until restart", range=[100, 100000]),
]
# ---------------------------------------------------------------- PC (desktop + PureChain)
cells += [
    C("PC7_register_xiiotid_netonly", "PC", "control", False, "2-of-3 approver signatures on ModelRegistryV6",
      expect="registered"),
    C("PC7_register_cic2025", "PC", "control", False, "", expect="registered"),
    C("PC7_e2e_serve_xiiotid_netonly", "PC", "control", False,
      "v7 gateway, clique reader over PureChain, 200 real test rows, decisions equal the offline reference",
      expect="served_equal_reference"),
    C("PC7_e2e_serve_cic2025", "PC", "control", False, "", expect="served_equal_reference"),
]

names = [c["cell"] for c in cells]
assert len(names) == len(set(names)), "duplicate cell"
doc = {"schema": "p4-expected/7", "rules": RULES, "n_cells": len(cells),
       "n_known_before_freeze": sum(c["known_before_freeze"] for c in cells), "cells": cells}
OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(json.dumps(doc, indent=1))
print(f"{OUT}: {len(cells)} cells, {doc['n_known_before_freeze']} known before the freeze")
