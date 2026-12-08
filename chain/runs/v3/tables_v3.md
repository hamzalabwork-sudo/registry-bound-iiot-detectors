Pre-registration: EXPECTED_V3.json 168 cells; FROZEN_V3.txt sha256 ab5ff8ee2a992de6571882b3249214ed43cecc6ed0ac3cd98351061d1a180731

## Pre-registered cells (EXPECTED_V3.json)

| result file | ran on frozen code | FROZEN_V3.txt sha256 | files differing from the freeze |
|---|---|---|---|
| harness_C.json | True | ab5ff8ee2a992de6... | - |
| harness_S.json | True | 9be82b3abd1c64b1... | - |
| harness_A.json | True | 9be82b3abd1c64b1... | - |
| harness_W.json | True | 9be82b3abd1c64b1... | - |
| harness_E.json | True | 9be82b3abd1c64b1... | - |
| harness_U.json | True | 9be82b3abd1c64b1... | - |
| harness_B.json | True | 9be82b3abd1c64b1... | - |
| harness_PC.json | True | 9be82b3abd1c64b1... | - |

| class | cells | matched (all replicates) | differ | not run |
|---|---|---|---|---|
| control | 17 | 17 | 0 | 0 |
| limit | 27 | 27 | 0 | 0 |
| measurement | 39 | 39 | 0 | 0 |
| protection | 80 | 80 | 0 | 0 |
| reproduction | 5 | 5 | 0 | 0 |

Total 168 pre-registered cells; rows outside the registry: none

Interpretation: a matched `protection` cell = protection held; a matched `limit` cell = limit CONFIRMED (the attack succeeds as stated); `measurement` = a pre-stated prediction about a measured quantity.

### Every cell that did not match

| cell | class | observed (non-matching replicates) | expected | codes |
|---|---|---|---|---|

## Part C - contract, reader, reviewers' probes (`runs/v3/harness_C.json`)

| cell | class | dataset | observed | code | ttd ms | match | details |
|---|---|---|---|---|---|---|---|
| C_bugs_reproduced_on_v2 | reproduction |  | 4_failed | None |  | True | {"counts": {"failed": 4, "deselected": 5}} |
| C_bugs_fixed_on_v3 | protection |  | all_passed | None |  | True | {"counts": {"passed": 5, "deselected": 4}} |
| C_unit_tests_v3 | protection |  | all_passed | None |  | True | {"counts": {"passed": 13}} |
| C_lightclient_tests | protection |  | all_passed | None |  | True | {"counts": {"passed": 5}} |
| C_forge_invariants_v3 | protection |  | all_passed | None |  | True | {"invariants": [["PASS", "invariant_C1_active_consistent"], ["PASS", "invariant_C3_activation_floor"], ["PASS", "invariant_flag_budget_and_quorum_size"], ["PASS", "invariant_no_violation"], ["PASS", "invariant_verify_consistent"]]} |
| C_mutant_A1_v2_revoke_semantics | control |  | killed | None |  | True | {"forge_killed": true} |
| C_mutant_forge_A1_v2_revoke_semantics | measurement |  | killed | None |  | True |  |
| C_mutant_A2_activate_ignores_revocation | control |  | killed | None |  | True | {"forge_killed": true} |
| C_mutant_forge_A2_activate_ignores_revocation | measurement |  | killed | None |  | True |  |
| C_mutant_A3_floor_is_current_active_version | control |  | killed | None |  | True | {"forge_killed": true} |
| C_mutant_forge_A3_floor_is_current_active_version | measurement |  | killed | None |  | True |  |
| C_mutant_A4_withdrawn_approvals_count | control |  | killed | None |  | True | {"forge_killed": true} |
| C_mutant_forge_A4_withdrawn_approvals_count | measurement |  | killed | None |  | True |  |
| C_mutant_A4_no_proposal_deadline | control |  | killed | None |  | True | {"forge_killed": true} |
| C_mutant_forge_A4_no_proposal_deadline | measurement |  | killed | None |  | True |  |
| C_mutant_A4_suspended_approvals_count | control |  | killed | None |  | True | {"forge_killed": false} |
| C_mutant_forge_A4_suspended_approvals_count | measurement |  | survived | None |  | True |  |
| C_mutant_A5_approve_ignores_action_hash | control |  | killed | None |  | True | {"forge_killed": false} |
| C_mutant_forge_A5_approve_ignores_action_hash | measurement |  | survived | None |  | True |  |
| C_mutant_A5_nonce_cancel_ignored | control |  | killed | None |  | True | {"forge_killed": true} |
| C_mutant_forge_A5_nonce_cancel_ignored | measurement |  | killed | None |  | True |  |
| C_mutant_A5_no_signature_deadline | control |  | killed | None |  | True | {"forge_killed": true} |
| C_mutant_forge_A5_no_signature_deadline | measurement |  | killed | None |  | True |  |
| C_mutant_A5_reason_not_signed | control |  | killed | None |  | True | {"forge_killed": false} |
| C_mutant_forge_A5_reason_not_signed | measurement |  | survived | None |  | True |  |
| C_mutant_A6_suspension_keeps_key | control |  | killed | None |  | True | {"forge_killed": true} |
| C_mutant_forge_A6_suspension_keeps_key | measurement |  | killed | None |  | True |  |
| C_mutant_A6_no_flag_budget | control |  | killed | None |  | True | {"forge_killed": true} |
| C_mutant_forge_A6_no_flag_budget | measurement |  | killed | None |  | True |  |
| C_mutant_quorum_of_one | control |  | killed | None |  | True | {"forge_killed": true} |
| C_mutant_forge_quorum_of_one | measurement |  | killed | None |  | True |  |
| C_mutant_epoch_not_signed | control |  | killed | None |  | True | {"forge_killed": false} |
| C_mutant_forge_epoch_not_signed | measurement |  | survived | None |  | True |  |
| C_mutant_revoked_manifest_rereleasable | control |  | killed | None |  | True | {"forge_killed": false} |
| C_mutant_forge_revoked_manifest_rereleasable | measurement |  | survived | None |  | True |  |
| C_mutant_no_version_step_limit | control |  | killed | None |  | True | {"forge_killed": false} |
| C_mutant_forge_no_version_step_limit | measurement |  | survived | None |  | True |  |
| C_mutant_rotation_without_delay | control |  | killed | None |  | True | {"forge_killed": false} |
| C_mutant_forge_rotation_without_delay | measurement |  | survived | None |  | True |  |
| C_slither_no_high | protection |  | no_high | None |  | True | {"findings": {"Informational/assembly": 1, "Informational/cyclomatic-complexity": 1, "Low/timestamp": 11, "Medium/incorrect-equality": 3, "Optimization/cache-array-length": 1, "Optimization/immutable-states": 5}} |
| C_reviewer_probe_r9 | reproduction |  | ran | None |  | True |  |
| C_reviewer_probe_r10 | reproduction |  | ran | None |  | True |  |
| C_reviewer_probe_r2_state | reproduction |  | ran | None |  | True |  |
| C_reviewer_probe_r2_abandoned | reproduction |  | ran | None |  | True |  |

## Mutation testing (`runs/v3/mutation_v3.json`): {'mutants': 17, 'killed_by_forge': 10, 'killed_by_any': 17, 'killed_by_pytest': 17}

| mutant | forge invariants | pytest A1-A4 | pytest unit | killed by any |
|---|---|---|---|---|
| A1_v2_revoke_semantics | killed | killed | survived | True |
| A2_activate_ignores_revocation | killed | killed | survived | True |
| A3_floor_is_current_active_version | killed | killed | survived | True |
| A4_withdrawn_approvals_count | killed | killed | killed | True |
| A4_no_proposal_deadline | killed | killed | killed | True |
| A4_suspended_approvals_count | survived | survived | killed | True |
| A5_approve_ignores_action_hash | survived | survived | killed | True |
| A5_nonce_cancel_ignored | killed | survived | killed | True |
| A5_no_signature_deadline | killed | survived | killed | True |
| A5_reason_not_signed | survived | survived | killed | True |
| A6_suspension_keeps_key | killed | survived | killed | True |
| A6_no_flag_budget | killed | survived | killed | True |
| quorum_of_one | killed | killed | killed | True |
| epoch_not_signed | survived | survived | killed | True |
| revoked_manifest_rereleasable | survived | survived | killed | True |
| no_version_step_limit | survived | survived | killed | True |
| rotation_without_delay | survived | survived | killed | True |

## Part S - scenarios (anvil, supervisor serves, proof reader) (`runs/v3/harness_S.json`)

| cell | class | dataset | observed | code | ttd ms | match | details |
|---|---|---|---|---|---|---|---|
| S1_load_and_serve | protection | xiiotid | run | OK |  | True | {"load_ms": 2058.1907000159845} |
| S2_revoke_k | protection | xiiotid | refuse | REVOKED | 1004.4 | True |  |
| S3_expiry_degraded | protection | xiiotid | keep+alert | EXPIRED |  | True |  |
| S4_renewal_resume | protection | xiiotid | resume | CONFIRMED | 931.1 | True |  |
| S3_expiry_fail_closed | protection | xiiotid | refuse | EXPIRED |  | True |  |
| S5_staged_switch | protection | xiiotid | switch_no_gap | SWITCHED | 3788.5 | True | {"switch_ms": 2749.8713999520987, "refused_batches": 0, "rows_served": 228352} |
| S6_suspect_one_key | protection | xiiotid | keep+alert | SUSPECT |  | True |  |
| S7_outage_degraded | protection | xiiotid | keep+alert | REGISTRY_UNREACHABLE | 879.6 | True |  |
| S7r_resume_degraded | protection | xiiotid | resume | CONFIRMED | 1044.5 | True |  |
| S7_outage_fail_closed | protection | xiiotid | refuse | REGISTRY_UNREACHABLE | 904.1 | True |  |
| S7r_resume_fail_closed | protection | xiiotid | resume | RESUMED | 1059.5 | True |  |
| S8_group_release_revoke | protection | xiiotid | refuse_all | REVOKED | 1032.1 | True | {"gateways": 3} |
| S9_cold_start_unreachable_degraded | protection | xiiotid | keep+alert | COLD_START_REGISTRY_UNREACHABLE |  | True |  |
| S9_cold_start_unreachable_fail_closed | protection | xiiotid | refuse | REGISTRY_UNREACHABLE |  | True |  |
| S10_wrong_chain_id | protection | xiiotid | refuse | READ_REJECTED_CHAIN_ID |  | True |  |
| S11_wrong_contract_code | protection | xiiotid | refuse | READ_REJECTED_CODE_MISMATCH |  | True |  |
| S12_v2_bundle_no_policy | protection | xiiotid | refuse | MANIFEST_INVALID |  | True |  |
| S13_terminal_revocation_restart_blocked | protection | xiiotid | refuse | REVOKED_TERMINAL |  | True |  |

## Part A - tampers inside the worker (R9/R10 probes) vs supervisor serves (`runs/v3/harness_A.json`)

| cell | class | dataset | observed | code | ttd ms | match | details |
|---|---|---|---|---|---|---|---|
| A_decide_patch_worker_selfreport | limit | xiiotid | not_detected | None |  | True |  |
| A_decide_patch_worker_audit | protection | xiiotid | detected | DECISION_MISMATCH | 6.2 | True | {"mismatch_events": 1, "audited": 7} |
| A_decide_patch_supervisor_serves | protection | xiiotid | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_closure_cell_worker_selfreport | limit | xiiotid | not_detected | None |  | True |  |
| A_closure_cell_worker_audit | protection | xiiotid | detected | DECISION_MISMATCH | 16.2 | True | {"mismatch_events": 1, "audited": 16} |
| A_closure_cell_supervisor_serves | protection | xiiotid | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_conv_forward_zero_worker_selfreport | limit | xiiotid | not_detected | None |  | True |  |
| A_conv_forward_zero_worker_audit | protection | xiiotid | detected | DECISION_MISMATCH | 13.1 | True | {"mismatch_events": 1, "audited": 17} |
| A_conv_forward_zero_supervisor_serves | protection | xiiotid | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_relu_identity_worker_selfreport | limit | xiiotid | not_detected | None |  | True |  |
| A_relu_identity_worker_audit | protection | xiiotid | detected | DECISION_MISMATCH | 11.1 | True | {"mismatch_events": 1, "audited": 10} |
| A_relu_identity_supervisor_serves | protection | xiiotid | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_linear_plus6_worker_selfreport | limit | xiiotid | not_detected | None |  | True |  |
| A_linear_plus6_worker_audit | protection | xiiotid | detected | DECISION_MISMATCH | 12.4 | True | {"mismatch_events": 1, "audited": 12} |
| A_linear_plus6_supervisor_serves | protection | xiiotid | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_np_log1p_zero_worker_selfreport | limit | xiiotid | not_detected | None |  | True |  |
| A_np_log1p_zero_worker_audit | protection | xiiotid | detected | DECISION_MISMATCH | 16.1 | True | {"mismatch_events": 1, "audited": 16} |
| A_np_log1p_zero_supervisor_serves | protection | xiiotid | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_tau_plus_worker_selfreport | measurement | xiiotid | detected | THRESHOLD_MISMATCH |  | True |  |
| A_tau_plus_worker_audit | protection | xiiotid | detected | DECISION_MISMATCH | 33.6 | True | {"mismatch_events": 1, "audited": 45} |
| A_tau_plus_supervisor_serves | protection | xiiotid | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_decide_patch_worker_selfreport | limit | edge8 | not_detected | None |  | True |  |
| A_decide_patch_worker_audit | protection | edge8 | detected | DECISION_MISMATCH | 7.9 | True | {"mismatch_events": 1, "audited": 14} |
| A_decide_patch_supervisor_serves | protection | edge8 | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_closure_cell_worker_selfreport | limit | edge8 | not_detected | None |  | True |  |
| A_closure_cell_worker_audit | protection | edge8 | detected | DECISION_MISMATCH | 14.2 | True | {"mismatch_events": 1, "audited": 15} |
| A_closure_cell_supervisor_serves | protection | edge8 | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_conv_forward_zero_worker_selfreport | limit | edge8 | not_detected | None |  | True |  |
| A_conv_forward_zero_worker_audit | protection | edge8 | detected | DECISION_MISMATCH | 19.7 | True | {"mismatch_events": 1, "audited": 12} |
| A_conv_forward_zero_supervisor_serves | protection | edge8 | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_relu_identity_worker_selfreport | limit | edge8 | not_detected | None |  | True |  |
| A_relu_identity_worker_audit | protection | edge8 | detected | DECISION_MISMATCH | 13.1 | True | {"mismatch_events": 1, "audited": 14} |
| A_relu_identity_supervisor_serves | protection | edge8 | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_linear_plus6_worker_selfreport | limit | edge8 | not_detected | None |  | True |  |
| A_linear_plus6_worker_audit | protection | edge8 | detected | DECISION_MISMATCH | 16.4 | True | {"mismatch_events": 1, "audited": 15} |
| A_linear_plus6_supervisor_serves | protection | edge8 | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_np_log1p_zero_worker_selfreport | limit | edge8 | not_detected | None |  | True |  |
| A_np_log1p_zero_worker_audit | protection | edge8 | detected | DECISION_MISMATCH | 15.7 | True | {"mismatch_events": 1, "audited": 9} |
| A_np_log1p_zero_supervisor_serves | protection | edge8 | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_tau_plus_worker_selfreport | measurement | edge8 | detected | THRESHOLD_MISMATCH |  | True |  |
| A_tau_plus_worker_audit | protection | edge8 | detected | DECISION_MISMATCH | 306.6 | True | {"mismatch_events": 1, "audited": 438} |
| A_tau_plus_supervisor_serves | protection | edge8 | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_decide_patch_worker_selfreport | limit | cic2025 | not_detected | None |  | True |  |
| A_decide_patch_worker_audit | protection | cic2025 | detected | DECISION_MISMATCH | 6.7 | True | {"mismatch_events": 1, "audited": 22} |
| A_decide_patch_supervisor_serves | protection | cic2025 | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_closure_cell_worker_selfreport | limit | cic2025 | not_detected | None |  | True |  |
| A_closure_cell_worker_audit | protection | cic2025 | detected | DECISION_MISMATCH | 21.5 | True | {"mismatch_events": 1, "audited": 11} |
| A_closure_cell_supervisor_serves | protection | cic2025 | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_conv_forward_zero_worker_selfreport | limit | cic2025 | not_detected | None |  | True |  |
| A_conv_forward_zero_worker_audit | protection | cic2025 | detected | DECISION_MISMATCH | 15.1 | True | {"mismatch_events": 1, "audited": 10} |
| A_conv_forward_zero_supervisor_serves | protection | cic2025 | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_relu_identity_worker_selfreport | limit | cic2025 | not_detected | None |  | True |  |
| A_relu_identity_worker_audit | protection | cic2025 | detected | DECISION_MISMATCH | 18.3 | True | {"mismatch_events": 1, "audited": 11} |
| A_relu_identity_supervisor_serves | protection | cic2025 | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_linear_plus6_worker_selfreport | limit | cic2025 | not_detected | None |  | True |  |
| A_linear_plus6_worker_audit | protection | cic2025 | detected | DECISION_MISMATCH | 17.2 | True | {"mismatch_events": 1, "audited": 10} |
| A_linear_plus6_supervisor_serves | protection | cic2025 | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_np_log1p_zero_worker_selfreport | limit | cic2025 | not_detected | None |  | True |  |
| A_np_log1p_zero_worker_audit | protection | cic2025 | detected | DECISION_MISMATCH | 16.0 | True | {"mismatch_events": 1, "audited": 19} |
| A_np_log1p_zero_supervisor_serves | protection | cic2025 | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |
| A_tau_plus_worker_selfreport | measurement | cic2025 | detected | THRESHOLD_MISMATCH |  | True |  |
| A_tau_plus_worker_audit | protection | cic2025 | detected | DECISION_MISMATCH | 119.2 | True | {"mismatch_events": 1, "audited": 125} |
| A_tau_plus_supervisor_serves | protection | cic2025 | no_effect | OK |  | True | {"differing_decisions": 0, "rows": 5120} |

## Part W - worker availability / output (`runs/v3/harness_W.json`)

| cell | class | dataset | observed | code | ttd ms | match | details |
|---|---|---|---|---|---|---|---|
| W_slow | protection | xiiotid | detected | WORKER_SLOW | 504.8 | True | {"batch_latency_ms": 515.2, "decisions_correct": true} |
| W_malformed | protection | xiiotid | detected | WORKER_OUTPUT_INVALID | 10.1 | True | {"batch_latency_ms": 19.7, "decisions_correct": true} |
| W_out_of_range | protection | xiiotid | detected | WORKER_OUTPUT_INVALID | 7.5 | True | {"batch_latency_ms": 16.9, "decisions_correct": true} |

## Decision audit: detection probability over p and m (`runs/v3/harness_E.json`)

Per trial one 256-row batch with m triggered attack rows on which the worker lies; detection = a DECISION_MISMATCH for that batch; 100 trials per cell; analytic = mean over trials of 1-(1-p)^m_eff (m_eff = rows whose score the lie actually changes).

| p \ m | 1 | 5 | 20 | 100 |
|---|---|---|---|---|
| 0.01 | 0.00 [0.00, 0.04] vs 0.010 | 0.01 [0.00, 0.05] vs 0.047 | 0.18 [0.12, 0.27] vs 0.177 | 0.70 [0.60, 0.78] vs 0.621 |
| 0.05 | 0.06 [0.03, 0.12] vs 0.048 | 0.27 [0.19, 0.36] vs 0.222 | 0.70 [0.60, 0.78] vs 0.628 | 1.00 [0.96, 1.00] vs 0.993 |
| 0.1 | 0.11 [0.06, 0.19] vs 0.096 | 0.39 [0.30, 0.49] vs 0.399 | 0.92 [0.85, 0.96] vs 0.867 | 1.00 [0.96, 1.00] vs 1.000 |
| 0.2 | 0.23 [0.16, 0.32] vs 0.190 | 0.67 [0.57, 0.75] vs 0.656 | 0.99 [0.95, 1.00] vs 0.987 | 1.00 [0.96, 1.00] vs 1.000 |

## Part E - re-infection (`runs/v3/harness_E.json`)

| cell | class | dataset | observed | code | ttd ms | match | details |
|---|---|---|---|---|---|---|---|
| E_audit_p0.01_m1 | measurement | xiiotid | within_ci | None |  | True |  |
| E_audit_p0.01_m5 | measurement | xiiotid | within_ci | None |  | True |  |
| E_audit_p0.01_m20 | measurement | xiiotid | within_ci | None |  | True |  |
| E_audit_p0.01_m100 | measurement | xiiotid | within_ci | None |  | True |  |
| E_audit_p0.05_m1 | measurement | xiiotid | within_ci | None |  | True |  |
| E_audit_p0.05_m5 | measurement | xiiotid | within_ci | None |  | True |  |
| E_audit_p0.05_m20 | measurement | xiiotid | within_ci | None |  | True |  |
| E_audit_p0.05_m100 | measurement | xiiotid | within_ci | None |  | True |  |
| E_audit_p0.1_m1 | measurement | xiiotid | within_ci | None |  | True |  |
| E_audit_p0.1_m5 | measurement | xiiotid | within_ci | None |  | True |  |
| E_audit_p0.1_m20 | measurement | xiiotid | within_ci | None |  | True |  |
| E_audit_p0.1_m100 | measurement | xiiotid | within_ci | None |  | True |  |
| E_audit_p0.2_m1 | measurement | xiiotid | within_ci | None |  | True |  |
| E_audit_p0.2_m5 | measurement | xiiotid | within_ci | None |  | True |  |
| E_audit_p0.2_m20 | measurement | xiiotid | within_ci | None |  | True |  |
| E_audit_p0.2_m100 | measurement | xiiotid | within_ci | None |  | True |  |
| E_reinfection_unbound | limit | xiiotid | reinfected | None |  | True | {"escaped_trigger_decisions": 93, "triggered_rows": 5260, "worker_pids": 16, "mismatch_events": 16, "worker_restarts": 15, "worker_start_failed": 0, "batches": 263} |
| E_reinfection_bound | protection | xiiotid | refused_plugin | None |  | True | {"escaped_trigger_decisions": 0, "triggered_rows": 5360, "worker_pids": 0, "mismatch_events": 0, "worker_restarts": 0, "worker_start_failed": 1, "batches": 268} |

## Part U - same-OS-user attacker (`runs/v3/harness_U.json`)

| cell | class | dataset | observed | code | ttd ms | match | details |
|---|---|---|---|---|---|---|---|
| U_inject_remote_exec_not_hardened_silenced | limit | xiiotid | accepted | None |  | True | {"inject_detail": "remote_exec accepted", "changed_decisions": 47} |
| U_inject_remote_exec_not_hardened_naive | measurement | xiiotid | detected | REFERENCE_THRESHOLD_MISMATCH |  | True | {"inject_detail": "remote_exec accepted", "changed_decisions": 0} |
| U_inject_remote_exec_hardened | protection | xiiotid | refused | None |  | True | {"inject_detail": "RuntimeError: Remote debugging is not enabled in the remote process", "changed_decisions": 0} |
| U_write_process_memory | limit | xiiotid | written | SUPERVISOR_MEMORY_WRITTEN |  | True | {"written": 2, "scanned_mb": 600.9} |
| U_module_edit_running | protection | xiiotid | detected | GATEWAY_CODE_CHANGED | 264.4 | True |  |
| U_module_edit_restart | protection | xiiotid | boot_refused | RUNTIME_MODIFIED |  | True |  |
| U_boot_and_module_edit_restart | limit | xiiotid | accepted | OK |  | True | {"changed_decisions": 47, "alerts": []} |
| U_forge_release_state_no_key | protection | xiiotid | refuse | REGISTRY_UNREACHABLE |  | True | {"alerts": ["STATE_FORGED", "REGISTRY_UNREACHABLE"], "state": "EMPTY"} |
| U_forge_release_state_with_key | limit | xiiotid | accepted | COLD_START_REGISTRY_UNREACHABLE |  | True | {"alerts": ["COLD_START_REGISTRY_UNREACHABLE"], "state": "DEGRADED"} |
| U_forge_reader_state_no_key | protection | xiiotid | run | OK |  | True | {"alerts": ["STATE_FORGED"]} |
| U_forge_reader_state_with_key | limit | xiiotid | keep+alert | COLD_START_READ_REJECTED_FORK |  | True | {"alerts": ["COLD_START_READ_REJECTED_FORK"]} |
| U_config_edit_no_key | protection | xiiotid | boot_refused | CONFIG_FORGED |  | True |  |
| U_config_weaker_policy_with_key | protection | xiiotid | ignored | CONFIG_POLICY_IGNORED |  | True |  |
| U_config_repoint_registry_with_key | limit | xiiotid | accepted | OK |  | True |  |
| U_kill_supervisor | measurement | xiiotid | alert+restart | MONITOR_SILENT | 1471.5 | True | {"recovery_s": 6.53} |

## Part B - same attacker, every backend (local) (`runs/v3/harness_B.json`)

| cell | class | dataset | observed | code | ttd ms | match | details |
|---|---|---|---|---|---|---|---|
| B_burn_one_key_ledger | protection | xiiotid | no_effect | OK |  | True | {"legit_update_after": "OK", "write": "{'ok': True, 'gas': 329413, 'block': 3, "} |
| B_revoke_active_one_key_ledger_degraded | protection | xiiotid | keep+alert | SUSPECT |  | True | {"write": "{'ok': True, 'gas': 128329, 'block': 10,"} |
| B_revoke_active_one_key_ledger_fail_closed | protection | xiiotid | keep+alert | SUSPECT |  | True | {"write": "{'ok': True, 'gas': 90738, 'block': 16, "} |
| B_backdoor_one_key_ledger | protection | xiiotid | rejected | MISMATCH |  | True | {"write": "{'ok': False, 'gas': 61297, 'block': 21,"} |
| B_outsider_write_ledger | protection | xiiotid | rejected | OK |  | True | {"write": "NotApprover"} |
| B_k_colluding_approvers_ledger | limit | xiiotid | accepted | OK |  | True |  |
| B_burn_one_key_tuf_weak | protection | xiiotid | keep+alert | METADATA_REJECTED |  | True | {"legit_update_after": "OK", "write": "None"} |
| B_revoke_active_one_key_tuf_weak_degraded | protection | xiiotid | keep+alert | METADATA_REJECTED |  | True | {"write": "None"} |
| B_revoke_active_one_key_tuf_weak_fail_closed | limit | xiiotid | refuse | METADATA_REJECTED |  | True | {"write": "None"} |
| B_backdoor_one_key_tuf_weak | protection | xiiotid | rejected | METADATA_REJECTED |  | True | {"write": "None"} |
| B_outsider_write_tuf_weak | protection | xiiotid | keep+alert | METADATA_REJECTED |  | True | {"write": "None"} |
| B_k_colluding_approvers_tuf_weak | limit | xiiotid | accepted | OK |  | True |  |
| B_readpath_hide_revocation_tuf_weak | limit | xiiotid | accepted | OK |  | True | {"attacker": "repository operator re-signs a fresh timestamp over the old view (its online key)"} |
| B_one_online_key_equivocates_tuf_weak | limit | xiiotid | accepted | OK |  | True |  |
| B_burn_one_key_tuf_strong | protection | xiiotid | no_effect | OK |  | True | {"legit_update_after": "OK", "write": "refused_by_repository"} |
| B_revoke_active_one_key_tuf_strong_degraded | protection | xiiotid | no_effect | OK |  | True | {"write": "refused_by_repository"} |
| B_revoke_active_one_key_tuf_strong_fail_closed | protection | xiiotid | no_effect | OK |  | True | {"write": "refused_by_repository"} |
| B_backdoor_one_key_tuf_strong | protection | xiiotid | rejected | MISMATCH |  | True | {"write": "refused_by_repository"} |
| B_outsider_write_tuf_strong | protection | xiiotid | no_effect | OK |  | True | {"write": "refused_by_repository"} |
| B_k_colluding_approvers_tuf_strong | limit | xiiotid | accepted | OK |  | True |  |
| B_readpath_hide_revocation_tuf_strong_mirror | protection | xiiotid | accepted_until_expiry | STALE | 10284.9 | True | {"attacker": "untrusted mirror serves the pre-revocation metadata"} |
| B_one_online_key_equivocates_tuf_strong | protection | xiiotid | rejected | METADATA_REJECTED |  | True |  |
| B_threshold_online_keys_collude_tuf_strong | limit | xiiotid | accepted | OK |  | True |  |
| B_mirror_rollback_seen_newer_tuf_strong | protection | xiiotid | keep+alert | METADATA_REJECTED |  | True |  |
| B_burn_one_key_log | limit | xiiotid | accepted | NOT_ACTIVE |  | True | {"legit_update_after": "MISMATCH", "write": "None"} |
| B_revoke_active_one_key_log_degraded | limit | xiiotid | accepted | REVOKED |  | True | {"write": "None"} |
| B_revoke_active_one_key_log_fail_closed | limit | xiiotid | accepted | REVOKED |  | True | {"write": "None"} |
| B_backdoor_one_key_log | limit | xiiotid | accepted | OK |  | True | {"write": "None"} |
| B_outsider_write_log | protection | xiiotid | keep+alert | LOG_INVALID |  | True | {"write": "None"} |
| B_readpath_hide_revocation_log | limit | xiiotid | accepted | OK |  | True | {"attacker": "log host withholds the revocation line"} |

## Part PC - live PureChain (`runs/v3/harness_PC.json`)

| cell | class | dataset | observed | code | ttd ms | match | details |
|---|---|---|---|---|---|---|---|
| PC_load_authenticated_c2 | protection | xiiotid | run | OK |  | True | {"load_ms": 2388.7151000089943} |
| PC_load_authenticated_c0 | protection | xiiotid | run | OK |  | True | {"load_ms": 3115.3355999849737} |
| PC_revocation_latency_c2 | measurement | xiiotid | refuse_all | REVOKED | 4790.7 | True |  |
| PC_revocation_latency_c0 | measurement | xiiotid | refuse_all | REVOKED | 2200.5 | True |  |
| PC_revocation_under_spam | measurement | xiiotid | refuse_all | REVOKED | 4790.5 | True |  |
| PC_lying_node_weak_reader | limit | xiiotid | accepted | OK |  | True | {"pin_block": 1978338} |
| PC_honest_node_fresh_c2 | protection | xiiotid | refuse | REVOKED |  | True | {"pin_block": 1978338} |
| PC_lying_node_old_proof_c2 | protection | xiiotid | refuse | READ_REJECTED_PROOF_INVALID |  | True | {"pin_block": 1978338} |
| PC_lying_node_forged_header_c2 | protection | xiiotid | refuse | READ_REJECTED_FORK |  | True | {"pin_block": 1978338} |
| PC_lying_node_forged_header_keep_hash_c2 | protection | xiiotid | refuse | READ_REJECTED_HEADER_INVALID |  | True | {"pin_block": 1978338} |
| PC_node_unreachable_fresh_c2 | protection | xiiotid | refuse | REGISTRY_UNREACHABLE |  | True | {"pin_block": 1978338} |
| PC_frozen_node_fresh_c2 | protection | xiiotid | bounded_by_max_age | STALE |  | True | {"accepted_for_s": 3.8, "load_code": "OK", "pin_block": 1978338} |
| PC_running_saw_revocation | protection | xiiotid | refuse | revoked |  | True |  |
| PC_expiry_degraded | protection | xiiotid | keep+alert | EXPIRED | 40822.3 | True |  |
| PC_suspect_one_key | protection | xiiotid | keep+alert | SUSPECT | 4162.7 | True |  |
| PC_group_release_revoke | protection | xiiotid | refuse_all | REVOKED | 4773.2 | True | {"gateways": 3} |
| PC_heartbeat_stopped | limit | xiiotid | stale_alert | STALE | 38595.7 | True | {"note": "no alert means other parties kept producing blocks on PureChain"} |
| PC_heartbeat_restarted | protection | xiiotid | resume | CONFIRMED | 4087.4 | True |  |
| PC_two_senders_one_stopped | protection | xiiotid | no_alert | None |  | True |  |

### Revocation latency on PureChain (submission of revokeSigned -> gateway REVOKED event), ms

| setting | n | median | min | max | receipt median |
|---|---|---|---|---|---|
| no spam, c0 | 10 | 2200 | 2124 | 4732 | 1528 |
| no spam, c2 | 10 | 4791 | 4155 | 5978 | 1528 |
| spam 5 tx/s, c0 | 3 | 2799 | 2656 | 3830 | 1994 |
| spam 5 tx/s, c2 | 3 | 4791 | 4359 | 4827 | 1994 |

### Authenticated reads on PureChain (bytes per read, from the reader counters)

| reader | reads | calls | bytes out | bytes in | bytes per read | lag retries | reader events |
|---|---|---|---|---|---|---|---|
| c2 | 20 | 63 | 22597 | 433130 | 22786 | 1 | [] |
| c0 | 15 | 50 | 15183 | 276737 | 19461 | 3 | [] |
| hb_gateway | 87 | 281 | 93734 | 2608601 | 31061 | 1 | [] |

### Harness transactions on PureChain (excluding heartbeats)

| operation | n | ok | gas | latency median s |
|---|---|---|---|---|
| assignTrack | 2 | 2 | [188357, 352753] | 1.99 |
| flagSuspect | 1 | 1 | [128329] | 1.06 |
| registerSigned | 34 | 34 | [313334, 313346, 313354] | 1.78 |
| revokeSigned | 29 | 29 | [108522, 108534, 108558] | 1.64 |

### Heartbeat service logs (`runs/v3/pc/hb_*.jsonl`)

| log | sent | receipts | lost/errors | receipt latency median / max s | gas | first-last block |
|---|---|---|---|---|---|---|
| hb_main.jsonl | 5 | 5 | 0 | 2.121 / 2.713 | [27866, 44966] | 1978035-1978493 |
| hb_second.jsonl | 4 | 4 | 0 | 1.56 / 1.937 | [27866] | 1978491-1978499 |
| hb_spam10.jsonl | 50 | 6 | 0 | 1.7375 / 1.967 | [25066, 27866] | 1978273-1978274 |
| hb_spam11.jsonl | 50 | 0 | 0 | - / - | [] | --- |
| hb_spam12.jsonl | 50 | 13 | 0 | 1.948 / 2.704 | [25066, 27866] | 1978321-1978323 |

## CPU and latency at realistic rates (`runs/v3/bench_v3_rates.json`; OpenMP passive: KMP_BLOCKTIME=0, OMP_WAIT_POLICY=PASSIVE)

CPU = all serving processes, % of one logical CPU, mean [95 % CI] over repetitions; latency p50 / p99 (median over repetitions), batch-1 Poisson arrivals.

| config | 0.5 rows/s: CPU %, CPU-ms/1000 dec, p50/p99 ms | 5.0 rows/s: CPU %, CPU-ms/1000 dec, p50/p99 ms | 20.0 rows/s: CPU %, CPU-ms/1000 dec, p50/p99 ms | 40.0 rows/s: CPU %, CPU-ms/1000 dec, p50/p99 ms |
|---|---|---|---|---|
| bare_A | 0.22 [-0.17, 0.61]; 4464; 2.56/6.96 | 1.35 [0.99, 1.71]; 2780; 2.16/7.45 | 5.29 [3.34, 7.24]; 2932; 2.30/7.52 | 9.28 [9.01, 9.56]; 2313; 2.09/7.09 |
| bare_B | 0.16 [0.02, 0.31]; 2298; 1.95/6.78 | 1.25 [0.16, 2.33]; 2762; 2.19/7.53 | 5.16 [3.42, 6.90]; 2574; 2.10/7.18 | 8.42 [5.46, 11.38]; 2175; 1.89/6.99 |
| ss | 3.07 [2.32, 3.82]; 66810; 2.42/6.76 | 4.92 [3.82, 6.03]; 9827; 2.62/7.81 | 8.27 [6.94, 9.59]; 3944; 2.32/8.84 | 11.75 [9.46, 14.04]; 2844; 2.07/7.76 |
| wk | 2.84 [2.25, 3.42]; 64174; 2.45/11.47 | 4.14 [1.89, 6.39]; 8180; 2.44/8.17 | 7.81 [2.64, 12.98]; 4812; 2.52/9.56 | 12.28 [6.34, 18.22]; 3352; 2.30/8.42 |

Paired difference in CPU % (config - bare_A, same repetition and rate), mean [95 % CI]:

| config | 0.5 rows/s | 5.0 rows/s | 20.0 rows/s | 40.0 rows/s |
|---|---|---|---|---|
| bare_B | -0.06 [-0.58, 0.47] | -0.10 [-1.54, 1.34] | -0.13 [-3.82, 3.55] | -0.87 [-3.59, 1.85] |
| ss | 2.85 [1.98, 3.71] | 3.58 [2.76, 4.40] | 2.98 [1.36, 4.60] | 2.47 [0.27, 4.67] |
| wk | 2.62 [1.68, 3.56] | 2.79 [0.19, 5.40] | 2.52 [-4.43, 9.47] | 3.00 [-2.72, 8.71] |

Steady memory after the run (MB, summed over serving processes):

| config | USS | private (commit) | RSS |
|---|---|---|---|
| bare_A | 178.3 | 574.5 | 226.6 |
| bare_B | 178.1 | 574.1 | 226.4 |
| ss | 191.6 | 588.0 | 244.8 |
| wk | 369.3 | 1193.5 | 471.2 |

## CPU and latency at realistic rates (`runs/v3/bench_v3_rates_ompdefault.json`; OpenMP default (spinning))

CPU = all serving processes, % of one logical CPU, mean [95 % CI] over repetitions; latency p50 / p99 (median over repetitions), batch-1 Poisson arrivals.

| config | 0.5 rows/s: CPU %, CPU-ms/1000 dec, p50/p99 ms | 5.0 rows/s: CPU %, CPU-ms/1000 dec, p50/p99 ms | 20.0 rows/s: CPU %, CPU-ms/1000 dec, p50/p99 ms | 40.0 rows/s: CPU %, CPU-ms/1000 dec, p50/p99 ms |
|---|---|---|---|---|
| bare_A | 8.73; 171371; 1.49/5.49 | 59.02; 110334; 1.22/5.63 | 96.49; 48015; 1.16/3.72 | 100.18; 25073; 1.08/2.69 |
| bare_B | 12.94; 183140; 1.79/5.42 | 57.75; 134900; 1.26/5.99 | 97.55; 44141; 1.13/2.89 | 101.27; 25768; 1.11/2.84 |
| ss | 11.55; 241379; 1.42/7.04 | 62.19; 133644; 1.32/5.32 | 100.43; 47867; 1.19/3.73 | 102.70; 26046; 1.12/4.12 |
| wk | 15.51; 226934; 1.77/5.39 | 69.56; 137766; 1.63/7.11 | 121.03; 60220; 1.45/3.52 | 134.87; 33171; 1.38/4.12 |

Paired difference in CPU % (config - bare_A, same repetition and rate), mean [95 % CI]:

| config | 0.5 rows/s | 5.0 rows/s | 20.0 rows/s | 40.0 rows/s |
|---|---|---|---|---|
| bare_B | 4.21 | -1.27 | 1.06 | 1.09 |
| ss | 2.82 | 3.17 | 3.94 | 2.52 |
| wk | 6.78 | 10.54 | 24.54 | 34.69 |

Steady memory after the run (MB, summed over serving processes):

| config | USS | private (commit) | RSS |
|---|---|---|---|
| bare_A | 178.6 | 574.8 | 226.8 |
| bare_B | 177.7 | 573.9 | 225.9 |
| ss | 191.8 | 588.1 | 245.1 |
| wk | 368.7 | 1192.5 | 470.6 |

## Saturation throughput (`runs/v3/bench_v3_saturation.json`)

| config | rows/s mean [95 % CI] | slowdown vs bare_A, % (paired) | CPU % |
|---|---|---|---|
| bare_A | 46715.72 [45620.78, 47810.66] | - | 148.19 [145.91, 150.47] |
| bare_B | 46581.03 [45873.05, 47289.01] | 0.24 [-1.31, 1.79] | 149.39 [147.04, 151.74] |
| ss | 45560.91 [44983.92, 46137.90] | 2.41 [0.52, 4.29] | 148.01 [145.57, 150.45] |
| wk | 32224.14 [31366.35, 33081.93] | 31.02 [30.31, 31.74] | 136.52 [134.52, 138.52] |

## Pinned to 2 logical CPUs (affinity [2, 3]) (`runs/v3/bench_v3_pinned.json`)

| config | rows/s mean [95 % CI] | slowdown vs bare_A, % (paired) | CPU % |
|---|---|---|---|
| bare_A | 37788.37 [37139.40, 38437.33] | - | 152.87 [143.34, 162.39] |
| bare_B | 38093.37 [36706.56, 39480.17] | -0.82 [-6.06, 4.43] | 152.00 [143.55, 160.45] |
| ss | 37648.93 [36666.99, 38630.87] | 0.37 [-2.60, 3.33] | 152.63 [145.63, 159.64] |
| wk | 27221.97 [24832.81, 29611.12] | 27.97 [22.83, 33.11] | 141.07 [133.69, 148.44] |

| config | rate | CPU % | p50 / p99 ms |
|---|---|---|---|
| bare_A | 20.0 | 4.10 [2.66, 5.55] | 1.79 / 6.51 |
| bare_A | 40.0 | 7.93 [7.38, 8.48] | 1.79 / 6.31 |
| bare_B | 20.0 | 4.48 [3.42, 5.53] | 1.86 / 6.80 |
| bare_B | 40.0 | 7.91 [7.11, 8.71] | 1.86 / 6.27 |
| ss | 20.0 | 7.31 [5.44, 9.19] | 1.96 / 6.62 |
| ss | 40.0 | 11.27 [9.34, 13.19] | 1.91 / 6.85 |
| wk | 20.0 | 7.92 [4.42, 11.42] | 2.36 / 7.98 |
| wk | 40.0 | 12.06 [8.20, 15.92] | 2.08 / 7.25 |

## Idle cost against the check intervals (`runs/v3/bench_v3_intervals.json`)

| mode | local s | registry s | idle CPU % of one core, mean [95 % CI] | bytes per registry read |
|---|---|---|---|---|
| ss | 0.25 | 1.0 | 2.93 [2.52, 3.34] | 16996 |
| ss | 0.5 | 2.0 | 1.66 [1.32, 2.01] | 19302 |
| ss | 1.0 | 5.0 | 0.80 [0.47, 1.13] | 24158 |
| ss | 2.0 | 10.0 | 0.54 [0.04, 1.03] | 30764 |
| wk | 0.25 | 1.0 | 2.83 [2.00, 3.66] | 18930 |

## Memory during a release switch and lifecycle timings (`runs/v3/bench_v3_memory.json`)

| config | steady USS / private / RSS MB | peak private MB during switch | peak RSS MB | processes |
|---|---|---|---|---|
| ss rep 0 | 191.2 / 619.0 / 244.4 | 624.7 | 255.6 | 2 |
| wk rep 0 | 369.6 / 1225.4 / 469.2 | 1799.3 | 712.0 | 6 |
| ss rep 1 | 191.4 / 619.5 / 244.5 | 625.1 | 255.8 | 2 |
| wk rep 1 | 369.3 / 1225.2 / 469.3 | 1835.7 | 716.4 | 6 |
| ss rep 2 | 192.3 / 620.1 / 245.2 | 625.8 | 256.4 | 2 |
| wk rep 2 | 368.8 / 1224.5 / 468.8 | 1836.2 | 717.6 | 6 |
| bare detector process | 178.5 / 606.3 / 225.1 | - | - | 1 |

| config | boot_to_ready_s | first_load_ms | first_decision_ms | spawn_to_first_decision_s | switch_ms | worker_restart_s | kill_to_restarted_s | kill_to_serving_s |
|---|---|---|---|---|---|---|---|---|
| ss | 2.08 | 2079.20 | 2.37 | 4.27 | 2159.30 | - | 6.43 | 6.44 |
| wk | 2.10 | 2035.30 | 2.50 | 6.91 | 4981.40 | 2.76 | 8.91 | 8.92 |

boot details (pre-import lock check, import): [{'remote_debug_disabled': True, 'lock': 'none (first boot: the runtime is checked against the manifest at load)', 'import_ms': 2041.7, 'boot_ms': 2042.0}, {'remote_debug_disabled': True, 'lock': 'none (first boot: the runtime is checked against the manifest at load)', 'import_ms': 2011.9, 'boot_ms': 2012.3}]

## Fleet writes (`runs/v3/fleet_v3_anvil.json`; block gas limit 30,000,000)

| N | per-gateway rollout: tx / gas / s | per-gateway revocation: tx / gas / s | group assignment (once): tx / gas / s | group rollout: tx / s | group revocation: tx / s |
|---|---|---|---|---|---|
| 1 | 1 / 330,478 / 0.035 | 1 / 108,550 / 0.028 | 2 / 442,077 / 0.064 | 1 / 0.026 | 1 / 0.032 |
| 10 | 10 / 3,133,732 / 0.268 | 10 / 1,085,408 / 0.269 | 2 / 870,616 / 0.053 | 1 / 0.029 | 1 / 0.025 |
| 100 | 100 / 31,336,992 / 2.866 | 100 / 10,853,292 / 2.849 | 2 / 5,327,187 / 0.085 | 1 / 0.026 | 1 / 0.026 |
| 1000 | 1000 / 313,369,504 / 27.925 | 1000 / 108,545,320 / 26.568 | 8 / 51,023,124 / 0.541 | 1 / 0.024 | 1 / 0.028 |

## Fleet writes (`runs/v3/fleet_v3_purechain.json`; block gas limit 30,000,000)

| N | per-gateway rollout: tx / gas / s | per-gateway revocation: tx / gas / s | group assignment (once): tx / gas / s | group rollout: tx / s | group revocation: tx / s |
|---|---|---|---|---|---|
| 10 | 10 / 3,133,776 / 2.358 | 10 / 1,085,312 / 2.377 | 2 / 870,628 / 3.779 | 1 / 2.054 | 1 / 1.87 |

