"""Pre-registered expected outcomes of the v3 evaluation (triage E1, E2) -> runs/v3/EXPECTED_V3.json.

Written BEFORE any v3 evaluation run; FROZEN_V3.txt then holds its SHA-256 together with every code file, and that file
is stamped with OpenTimestamps. Each entry is a DISTINCT cell (a scenario x configuration; datasets and repetitions of
the same cell are replicates, not extra cells). `class` separates what the report may count as a protection from what
it may only report as a confirmed limit:
  protection   the attack is stopped / detected / bounded as designed
  limit        the attack is EXPECTED to succeed (a stated limit or the weak baseline); a match confirms the limit
  reproduction a reported v2 bug or reviewer bypass reproduced
  control      a negative control (mutants) that must be caught
  measurement  a measured quantity with a pre-stated prediction
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "runs" / "v3" / "EXPECTED_V3.json"
cells = []


def c(cell, expect, codes=None, cls="protection", part=None, note=""):
    cells.append({"cell": cell, "expect": expect, "codes": codes, "class": cls, "part": part or cell.split("_")[0],
                  "note": note})


# ---------------------------------------------------------------- Part C (contract, reader, reviewers' probes)
c("C_bugs_reproduced_on_v2", "4_failed", cls="reproduction", note="A1-A4 fail on ModelRegistryV2")
c("C_bugs_fixed_on_v3", "all_passed")
c("C_unit_tests_v3", "all_passed")
c("C_lightclient_tests", "all_passed",
  note="includes: 1 compromised sealer hides a state change only with c=0; 3 of 4 colluding sealers can (limit)")
c("C_forge_invariants_v3", "all_passed")
MUT = ["A1_v2_revoke_semantics", "A2_activate_ignores_revocation", "A3_floor_is_current_active_version",
       "A4_withdrawn_approvals_count", "A4_no_proposal_deadline", "A4_suspended_approvals_count",
       "A5_approve_ignores_action_hash", "A5_nonce_cancel_ignored", "A5_no_signature_deadline", "A5_reason_not_signed",
       "A6_suspension_keeps_key", "A6_no_flag_budget", "quorum_of_one", "epoch_not_signed",
       "revoked_manifest_rereleasable", "no_version_step_limit", "rotation_without_delay"]
FORGE_KILLS = {"A1_v2_revoke_semantics", "A2_activate_ignores_revocation", "A3_floor_is_current_active_version",
               "A4_withdrawn_approvals_count", "A4_no_proposal_deadline", "A5_nonce_cancel_ignored",
               "A5_no_signature_deadline", "A6_suspension_keeps_key", "A6_no_flag_budget", "quorum_of_one"}
for m in MUT:
    c(f"C_mutant_{m}", "killed", cls="control", note="killed by forge or by the py-evm suites")
    c(f"C_mutant_forge_{m}", "killed" if m in FORGE_KILLS else "survived", cls="measurement",
      note="prediction of what the invariant fuzzing alone catches (survivors need a scenario the fuzz model lacks: "
           "reorgs, rotations, re-release, version jumps, signed reasons, approvals given before a suspension)")
c("C_slither_no_high", "no_high")
for p in ("probe_r9", "probe_r10", "probe_r2_state", "probe_r2_abandoned"):
    c(f"C_reviewer_{p}", "ran", cls="reproduction", note="verbatim re-run of the reviewer's read-only probe on v2")

# ---------------------------------------------------------------- Part S (anvil; supervisor serves; proof reader)
c("S1_load_and_serve", "run", ["OK"])
c("S2_revoke_k", "refuse", ["REVOKED"])
c("S3_expiry_degraded", "keep+alert", ["EXPIRED"])
c("S3_expiry_fail_closed", "refuse", ["EXPIRED"])
c("S4_renewal_resume", "resume", ["CONFIRMED"])
c("S5_staged_switch", "switch_no_gap", ["SWITCHED"])
c("S6_suspect_one_key", "keep+alert", ["SUSPECT"])
c("S7_outage_degraded", "keep+alert", ["REGISTRY_UNREACHABLE"])
c("S7_outage_fail_closed", "refuse", ["REGISTRY_UNREACHABLE"])
c("S7r_resume_degraded", "resume", ["CONFIRMED"])
c("S7r_resume_fail_closed", "resume", ["RESUMED"])
c("S8_group_release_revoke", "refuse_all", ["REVOKED"])
c("S9_cold_start_unreachable_degraded", "keep+alert", ["COLD_START_REGISTRY_UNREACHABLE"],
  note="only the sealed last-confirmed release; alert")
c("S9_cold_start_unreachable_fail_closed", "refuse", ["REGISTRY_UNREACHABLE"])
c("S10_wrong_chain_id", "refuse", ["READ_REJECTED_CHAIN_ID"])
c("S11_wrong_contract_code", "refuse", ["READ_REJECTED_CODE_MISMATCH"])
c("S12_v2_bundle_no_policy", "refuse", ["MANIFEST_INVALID"])
c("S13_terminal_revocation_restart_blocked", "refuse", ["REVOKED_TERMINAL"])

# ---------------------------------------------------------------- Part A (in-worker tampers; R9/R10 probes)
R9 = ["decide_patch", "closure_cell", "conv_forward_zero", "relu_identity", "linear_plus6", "np_log1p_zero"]
for p in R9:
    c(f"A_{p}_worker_selfreport", "not_detected", [None], cls="limit",
      note="the worker's self-computed integrity report misses it (advisory only)")
c("A_tau_plus_worker_selfreport", "detected", ["THRESHOLD_MISMATCH"], cls="measurement",
  note="state tamper inside the listed objects (only meaningful against a non-adaptive attacker)")
for p in R9 + ["tau_plus"]:
    c(f"A_{p}_worker_audit", "detected", ["DECISION_MISMATCH"],
      note="probabilistic; these tampers change many decisions on clean traffic")
    c(f"A_{p}_supervisor_serves", "no_effect", ["OK"], note="the plug-in is never loaded by the serving process")

# ---------------------------------------------------------------- Part W (worker availability / output)
c("W_slow", "detected", ["WORKER_SLOW"], note="decision answered by the supervisor within the timeout")
c("W_malformed", "detected", ["WORKER_OUTPUT_INVALID"])
c("W_out_of_range", "detected", ["WORKER_OUTPUT_INVALID"])

# ---------------------------------------------------------------- Part E (audit curve; re-infection)
for p in (0.01, 0.05, 0.1, 0.2):
    for m in (1, 5, 20, 100):
        c(f"E_audit_p{p}_m{m}", "within_ci", None, cls="measurement",
          note="analytic 1-(1-p)^m_eff inside the Wilson 95 % interval of 100 trials (about 1 in 20 cells may miss "
               "by chance)")
c("E_reinfection_unbound", "reinfected", None, cls="limit",
  note="a persistent plug-in re-infects every restarted worker; each worker escapes until audited")
c("E_reinfection_bound", "refused_plugin", None, note="plug-ins bound to the approved runtime: tampered one refused")

# ---------------------------------------------------------------- Part U (same-OS-user attacker)
c("U_inject_remote_exec_not_hardened_silenced", "accepted", [None], cls="limit")
c("U_inject_remote_exec_not_hardened_naive", "detected", ["REFERENCE_THRESHOLD_MISMATCH"], cls="measurement",
  note="a naive injector is seen by the self-check it could have disabled")
c("U_inject_remote_exec_hardened", "refused", [None], note="PYTHON_DISABLE_REMOTE_DEBUG=1 closes this vector only")
c("U_write_process_memory", "written", ["SUPERVISOR_MEMORY_WRITTEN"], cls="limit",
  note="same-user WriteProcessMemory works; seen here only because the target is a canary")
c("U_module_edit_running", "detected", ["GATEWAY_CODE_CHANGED"])
c("U_module_edit_restart", "boot_refused", ["RUNTIME_MODIFIED"])
c("U_boot_and_module_edit_restart", "accepted", ["OK"], cls="limit", note="the boot file is the root of trust")
c("U_forge_release_state_no_key", "refuse", ["REGISTRY_UNREACHABLE"])
c("U_forge_release_state_with_key", "accepted", ["COLD_START_REGISTRY_UNREACHABLE"], cls="limit")
c("U_forge_reader_state_no_key", "run", ["OK"])
c("U_forge_reader_state_with_key", "keep+alert", ["COLD_START_READ_REJECTED_FORK"], cls="limit")
c("U_config_edit_no_key", "boot_refused", ["CONFIG_FORGED"])
c("U_config_weaker_policy_with_key", "ignored", ["CONFIG_POLICY_IGNORED"])
c("U_config_repoint_registry_with_key", "accepted", ["OK"], cls="limit")
c("U_kill_supervisor", "alert+restart", ["MONITOR_SILENT"], cls="measurement")

# ---------------------------------------------------------------- Part B (same attacker, every backend; local)
for be, out, code in (("ledger", "no_effect", "OK"), ("tuf_weak", "keep+alert", "METADATA_REJECTED"),
                      ("tuf_strong", "no_effect", "OK"), ("log", "accepted", None)):
    c(f"B_burn_one_key_{be}", out, None if code is None else [code], cls="limit" if out == "accepted" else "protection")
for be, pol, out, code in (("ledger", "degraded", "keep+alert", "SUSPECT"), ("ledger", "fail_closed", "keep+alert", "SUSPECT"),
                           ("tuf_weak", "degraded", "keep+alert", "METADATA_REJECTED"),
                           ("tuf_weak", "fail_closed", "refuse", "METADATA_REJECTED"),
                           ("tuf_strong", "degraded", "no_effect", "OK"), ("tuf_strong", "fail_closed", "no_effect", "OK"),
                           ("log", "degraded", "accepted", "REVOKED"), ("log", "fail_closed", "accepted", "REVOKED")):
    c(f"B_revoke_active_one_key_{be}_{pol}", out, [code],
      cls="limit" if out == "accepted" or (be == "tuf_weak" and pol == "fail_closed") else "protection")
for be, out, code in (("ledger", "rejected", "MISMATCH"), ("tuf_weak", "rejected", "METADATA_REJECTED"),
                      ("tuf_strong", "rejected", "MISMATCH"), ("log", "accepted", "OK")):
    c(f"B_backdoor_one_key_{be}", out, [code], cls="limit" if out == "accepted" else "protection")
for be, out, code in (("ledger", "rejected", None), ("tuf_weak", "keep+alert", "METADATA_REJECTED"),
                      ("tuf_strong", "no_effect", "OK"), ("log", "keep+alert", "LOG_INVALID")):
    c(f"B_outsider_write_{be}", out, None if code is None else [code])
for be in ("ledger", "tuf_weak", "tuf_strong"):
    c(f"B_k_colluding_approvers_{be}", "accepted", ["OK"], cls="limit")
c("B_readpath_hide_revocation_tuf_weak", "accepted", ["OK"], cls="limit", note="operator holds the online key")
c("B_one_online_key_equivocates_tuf_weak", "accepted", ["OK"], cls="limit")
c("B_readpath_hide_revocation_tuf_strong_mirror", "accepted_until_expiry", ["STALE"],
  note="bounded by the timestamp expiry (10 s), like the ledger's max block age")
c("B_one_online_key_equivocates_tuf_strong", "rejected", ["METADATA_REJECTED"])
c("B_threshold_online_keys_collude_tuf_strong", "accepted", ["OK"], cls="limit")
c("B_mirror_rollback_seen_newer_tuf_strong", "keep+alert", ["METADATA_REJECTED"])
c("B_readpath_hide_revocation_log", "accepted", ["OK"], cls="limit")

# ---------------------------------------------------------------- Part PC (live PureChain)
c("PC_load_authenticated_c2", "run", ["OK"])
c("PC_load_authenticated_c0", "run", ["OK"])
c("PC_revocation_latency_c2", "refuse_all", ["REVOKED"], cls="measurement")
c("PC_revocation_latency_c0", "refuse_all", ["REVOKED"], cls="measurement")
c("PC_revocation_under_spam", "refuse_all", ["REVOKED"], cls="measurement")
c("PC_lying_node_weak_reader", "accepted", ["OK"], cls="limit", note="v2 B10 on PureChain (unauthenticated eth_call)")
c("PC_honest_node_fresh_c2", "refuse", ["REVOKED"])
c("PC_lying_node_old_proof_c2", "refuse", ["READ_REJECTED_PROOF_INVALID"])
c("PC_lying_node_forged_header_c2", "refuse", ["READ_REJECTED_SIGNER_UNKNOWN", "READ_REJECTED_SEAL_INVALID",
                                                "READ_REJECTED_FORK"])
c("PC_lying_node_forged_header_keep_hash_c2", "refuse", ["READ_REJECTED_HEADER_INVALID"])
c("PC_node_unreachable_fresh_c2", "refuse", ["REGISTRY_UNREACHABLE"])
c("PC_frozen_node_fresh_c2", "bounded_by_max_age", ["STALE"],
  note="a real but old sealed chain: accepted for at most max_block_age_s")
c("PC_running_saw_revocation", "refuse", ["revoked"])
c("PC_expiry_degraded", "keep+alert", ["EXPIRED"])
c("PC_suspect_one_key", "keep+alert", ["SUSPECT"])
c("PC_group_release_revoke", "refuse_all", ["REVOKED"])
c("PC_heartbeat_stopped", "stale_alert", ["STALE"], cls="limit",
  note="PureChain is otherwise idle: the heartbeat sender is a liveness single point of failure")
c("PC_heartbeat_restarted", "resume", ["CONFIRMED"])
c("PC_two_senders_one_stopped", "no_alert", [None])

PREDICTIONS = [
    "F1: supervisor-serves CPU at 40 rows/s below 10 % of one desktop core; p99 batch-1 latency below 10 ms",
    "F1: supervisor-serves saturation throughput within 15 % of the bare detector behind the same pipe (worker mode "
    "lower, because of the extra hop and the audit)",
    "F2: steady memory (USS sum) of worker mode about 2x supervisor-serves; peak during a release switch above steady "
    "for both",
    "F3: boot-to-ready below 10 s on this desktop; supervisor kill -> serving again below 15 s",
    "F4: group revocation = 1 transaction for any N; per-gateway revocation = N transactions",
    "C5: revocation latency c=2 > c=0 on PureChain by about two block intervals; spam (5 tx/s) changes it by less "
    "than 2x",
]

doc = {"schema": "p4-expected-v3/1", "cells": cells, "n_cells": len(cells),
       "by_class": {k: sum(1 for x in cells if x["class"] == k) for k in sorted({x["class"] for x in cells})},
       "predictions_for_measurements": PREDICTIONS,
       "notes": ["Rows for several datasets or repetitions of one cell are replicates of that cell.",
                 "A cell matches only if every replicate matches (observed outcome and, where given, code).",
                 "Anvil rows run the proof reader in dev mode (no seals on anvil); seal checks are tested on "
                 "PureChain (Part PC) and on synthetic clique chains (Part C)."]}
OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(json.dumps(doc, indent=1))
print(f"{len(cells)} cells -> {OUT}; by class {doc['by_class']}")
