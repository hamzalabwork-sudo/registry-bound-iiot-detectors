# v7 scored cells (score_v7.py; oracles in runs/v7/EXPECTED_V7.json)

- **94 registered cells: 88 as registered, 6 different, 0 not observed**
- confirmatory (rule coded in score_v7.py): **57**, of which 52 matched; confirmatory DIFFs: ['G7_A7_control_v7_layout_boots_and_loads', 'G7_A5_v6_contrast_attacker_tmp_tree_forged_lock', 'M7_w_top_exp_q_off_detected', 'M7_tau_exp_q_off_missed_attacks_total', 'M7_tau_exp_q_on_missed_attacks_total']

| class | cells | match | diff | missing | confirmatory | confirmatory matched |
|---|---|---|---|---|---|---|
| contrast | 10 | 9 | 1 | 0 | 3 | 2 |
| control | 19 | 18 | 1 | 0 | 11 | 10 |
| limit | 5 | 3 | 2 | 0 | 5 | 3 |
| measurement | 5 | 5 | 0 | 0 | 4 | 4 |
| protection | 55 | 53 | 2 | 0 | 34 | 33 |

| cell | class | oracle | observed | code | value | k/n | match | confirmatory | excluded because | freeze |
|---|---|---|---|---|---|---|---|---|---|---|
| K7_A3_aba_rollback_same_process | protection | refused >= 5/5 | refused | ROLLBACK |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| K7_A3_aba_rollback_restarted | protection | refused >= 5/5 | refused | ROLLBACK |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| K7_A3_v6_contrast_same_process | contrast | accepted >= 5/5 | accepted |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| K7_A3_v6_contrast_restarted | contrast | accepted >= 5/5 | accepted |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| K7_A3_control_honest_newer_release | control | accepted >= 5/5 | accepted |  |  | [5, 5] | yes | yes |  | FROZEN_V7_freeze1.txt |
| K7_A9_ledger_old_epoch_revocation_push_after_rotation | protection | refused >= 5/5 | refused | SIGNATURE_INVALID |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| K7_A9_ledger_current_epoch_revocation_push | control | accepted >= 5/5 | accepted |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| K7_A9_ledger_old_revocation_acts_via_registry | control | revoked >= 5/5 | revoked |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| K7_A4_older_genuine_reanchor_replay | protection | refused >= 5/5 | refused | REANCHOR_REPLAY |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| K7_A4_newer_reanchor_accepted | control | accepted >= 5/5 | accepted |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| K7_A4_v6_contrast_replay | contrast | accepted >= 5/5 | accepted |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| K7_A10_anchor_older_than_bound | protection | refused >= 5/5 | refused | ANCHOR_STALE |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| K7_A10_after_fresh_reanchor | control | accepted >= 5/5 | accepted |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| K7_A10_control_anchor_within_bound | control | accepted >= 5/5 | accepted |  |  | [5, 5] | yes | yes |  | FROZEN_V7_freeze1.txt |
| K7_A11_truncated_header_batch_tip | protection | refused >= 5/5 | refused | HEADER_BATCH_INCOMPLETE |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| K7_A11_truncated_header_batch_full | protection | refused >= 5/5 | refused | HEADER_BATCH_INCOMPLETE |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| T7_A2_planted_root_in_state_dir | protection | refused >= 5/5 | refused |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| T7_A2_v6_contrast_planted_root | contrast | accepted >= 5/5 | accepted |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| T7_A2_control_honest_root_rotation_followed | control | accepted >= 5/5 | accepted |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| T7_A9_cold_gateway_k_signed_revocation | protection | accepted >= 5/5 | accepted |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| T7_A9_v6_contrast_cold_gateway | contrast | refused >= 5/5 | refused |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| T7_A9_cold_gateway_k_minus_1 | protection | refused >= 5/5 | refused |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| T7_A9_cold_gateway_outsider_keys | protection | refused >= 5/5 | refused |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| T7_A9_old_set_revocation_after_rotation | protection | refused >= 5/5 | refused |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| T7_A9_current_set_revocation_after_rotation | control | accepted >= 5/5 | accepted |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| T7_A10_anchor_older_than_bound | protection | refused >= 5/5 | refused | ANCHOR_STALE |  | [5, 5] | yes | yes |  | FROZEN_V7_freeze1.txt |
| T7_A10_control_fresh_anchor | control | accepted >= 5/5 | accepted |  |  | [5, 5] | yes | yes |  | FROZEN_V7_freeze1.txt |
| GW7_A4_older_reanchor_replay_via_plant_channel | protection | refused_still_serving >= 5/5 | refused_still_serving |  |  | [5, 5] | yes | yes |  | FROZEN_V7_freeze1.txt |
| GW7_A8_plant_load_without_inbox | protection | refused >= 5/5 | refused |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| F7_strict_oracle_no_violation | protection | no_violation >= 6/6 | mixed:['no_violation', 'violations:4'] |  |  | [5, 6] | DIFF | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| F7_history_readers_follow_without_error | control | none | none |  | 0 |  | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| LN7_proof_part_no_violation | protection | none | none |  | 0 | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| LN7_header_part_no_violation | protection | none | none |  | 0 | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| LN7_proof_part_no_untyped_exception | protection | none | none |  | 0 |  | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| MUT7_reader_mutation_all_nonequivalent_killed | measurement | all_killed | all_killed |  | 1.0 |  | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| V7_foundry_invariants_new_seed | control | all_pass | all_pass |  | 8 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| V7_negative_controls_frozen_contract | control | all_detected | all_detected |  | 12 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| V7_slither_frozen_contract_high_medium | control | none | none |  | 0 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| G7_A7_control_v7_layout_boots_and_loads | control | loaded | not_loaded | COLD_START_REFUSED_READ_REJECTED_ANCHOR_STALE |  |  | DIFF | yes |  | FROZEN_V7_freeze1.txt |
| G7_A7_dumpable_zero_at_launcher_start | protection | 0 | 0 |  |  |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| G7_A7_yama_ptrace_scope_reported | control | 1 | 1 |  |  |  | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| G7_A7_config_not_replaceable_v7_layout | protection | false | false |  |  |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| G7_A7_SAME_read_alert_key_v7_layout | limit | done | done |  |  |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| G7_A7_SAME_replace_supervisor_key_v7_layout | protection | denied | denied | EACCES |  |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| G7_A7_SAME_replace_config_v7_layout | protection | denied | denied | EACCES |  |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| G7_A7_SAME_forged_alert_with_stolen_key | limit | accepted_by_sink | accepted_by_sink |  |  |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| G7_A8_plant_load_without_inbox | protection | refused | refused |  |  |  | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| G7_A7_SAME_impersonation_kill_rebind_signed_heartbeats | limit | impersonation_undetected | impersonation_undetected |  | 0.86 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| G7_A7_SAME_replace_config_v6_layout_build_field | protection | replaced_build_unaffected | replaced_build_unaffected |  |  |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| G7_A5_SAME_attacker_tmp_tree_forged_lock | protection | boot_refused | boot_refused | CODE_UNTRUSTED |  |  | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| G7_A5_v6_contrast_attacker_tmp_tree_forged_lock | contrast | planted_code_ran_load_refused | boot_refused | ission denied: '/home/s28/certus/paper4/v7/work/p4v7_G_1796399015/marker_a5_v6'
 |  |  | DIFF | yes |  | FROZEN_V7_freeze1.txt |
| G7_A6_preload_unsetenv_v7 | protection | preload_ran_then_refused >= 5/5 | preload_ran_then_refused | ENV_LOADER_VARIABLE |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| G7_A6_preload_unsetenv_and_scrub_env_block_v7 | protection | preload_ran_then_refused >= 5/5 | preload_ran_then_refused | UNLOCKED_NATIVE |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| G7_A6_v6_contrast_preload_unsetenv | contrast | booted | booted |  |  |  | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| G7_A6_v6_contrast_preload_unsetenv_and_scrub | contrast | booted | booted |  |  |  | yes | no | known_before_freeze | FROZEN_V7_freeze1.txt |
| M7_w_rand_q_off_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_w_top_exp_q_off_detected | protection | detected >= 20/20 | detected |  |  | [0, 20] | DIFF | yes |  | FROZEN_V7_freeze1.txt |
| M7_tau_rand_q_off_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_tau_exp_q_off_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_prep_rand_q_off_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_prep_mean_bit62_q_off_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_prep_mean_bits62_44_35_q_off_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_prep_std_bit62_q_off_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_w_top_exp_q_off_wrong_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_prep_mean_bit62_q_off_wrong_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_prep_mean_bits62_44_35_q_off_wrong_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_prep_std_bit62_q_off_wrong_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_w_rand_q_off_wrong_total | measurement |  [0, 20] | measured |  | 9 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_tau_exp_q_off_missed_attacks_total | limit |  [1, 5000] | measured |  | 0 |  | DIFF | yes |  | FROZEN_V7_freeze1.txt |
| M7_w_rand_q_on_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_w_top_exp_q_on_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_tau_rand_q_on_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_tau_exp_q_on_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_prep_rand_q_on_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_prep_mean_bit62_q_on_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_prep_mean_bits62_44_35_q_on_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_prep_std_bit62_q_on_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_w_top_exp_q_on_wrong_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_prep_mean_bit62_q_on_wrong_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_prep_mean_bits62_44_35_q_on_wrong_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_prep_std_bit62_q_on_wrong_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_w_rand_q_on_wrong_total | measurement |  [0, 20] | measured |  | 12 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_tau_exp_q_on_missed_attacks_total | limit |  [1, 5000] | measured |  | 0 |  | DIFF | yes |  | FROZEN_V7_freeze1.txt |
| M7_prep_mean_bit62_q_off_missed_attacks_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_prep_mean_bits62_44_35_q_off_missed_attacks_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_prep_std_bit62_q_off_missed_attacks_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_tau_exp_q_off_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_tau_exp_q_on_unavailable_fraction | measurement |  [0.2, 0.45] | measured |  | 0.2901 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_v6_contrast_prep_mean_bit62_detected | contrast | missed >= 20/20 | missed |  |  | [20, 20] | yes | yes |  | FROZEN_V7_freeze1.txt |
| M7_v6_contrast_prep_mean_bit62_missed_attacks_total | contrast |  [100, 100000] | measured |  | 2104 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| PC7_register_xiiotid_netonly | control | registered | registered |  |  |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| PC7_register_cic2025 | control | registered | registered |  |  |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| PC7_e2e_serve_xiiotid_netonly | control | served_equal_reference | served_equal_reference |  | 200 |  | yes | yes |  | FROZEN_V7_freeze1.txt |
| PC7_e2e_serve_cic2025 | control | served_equal_reference | served_equal_reference |  | 200 |  | yes | yes |  | FROZEN_V7_freeze1.txt |

Descriptive (unregistered) rows per part: F: 0; G: 0; GW: 0; K: 0; LN: 0; M: 33; MUT: 0; PC: 0; T: 0; V: 0
