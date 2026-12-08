# v6 cells: 311; {'match': 297, 'diff': 14, 'missing': 0}


## Part K6

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| K6_01_unsigned_active_record (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_02_one_key_record (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_03_withdrawn_before_relay_sealers_install | limit | {"expect": "accepted"} | accepted  | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_04_withdrawal_after_relay_restart_and_fresh (known) | protection | {"expect": "accepted"} | accepted  | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_05_external_withdrawal_message (known) | protection | {"expect": "rejected", "codes": ["SIGNATURE_INVALID"]} | rejected SIGNATURE_INVALID | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_06_expired_signature_honest_recorded (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_06b_adaptive_lapsed_long_running | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_06c_adaptive_lapsed_fresh | limit | {"expect": "accepted"} | accepted  | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_07_backdated_new_record (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_08_rotated_out_set_new_counter (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_09_rotated_out_set_reused_counter (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_10_old_epoch_release_valid_fresh_gateway (known) | control | {"expect": "accepted"} | accepted  | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_11_assignment_rollback_old_signed_record (known) | protection | {"expect": "refused", "codes": ["ROLLBACK"]} | refused ROLLBACK | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_12_trackof_reset_after_assignment (known) | protection | {"expect": "refused", "codes": ["ROLLBACK"]} | refused ROLLBACK | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_13_hidden_assignment_fresh_group_reader_own_release (known) | protection | {"expect": "no_active"} | no_active  | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_14_own_mode_reader_ignores_assignments | control | {"expect": "accepted"} | accepted  | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_15_track_move_to_lower_versions (known) | protection | {"expect": "accepted"} | accepted  | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_16_set_record_k_minus_1_signatures (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_17_set_record_k_equals_n (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_18_legit_rotation_followed (known) | control | {"expect": "accepted"} | accepted  | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_19_equivocation_same_counter (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID:EQUIVOCATION"]} | refused SIGNATURE_INVALID:EQUIVOCATION | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_20_anchor_k_minus_1_signatures (known) | protection | {"expect": "refused", "codes": ["ANCHOR_INVALID"]} | refused ANCHOR_INVALID | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_21_anchor_k_equals_n (known) | protection | {"expect": "refused", "codes": ["ANCHOR_INVALID"]} | refused ANCHOR_INVALID | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_22_external_revocation_by_rotated_out_set (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_23_current_epoch_external_revocation (known) | control | {"expect": "accepted"} | accepted  | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_24_old_epoch_genuine_revocation_external_after_rotation | protection | {"expect": "accepted"} | accepted  | None | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_25_reanchor_ok | protection | {"expect": "accepted_then_accepted", "min_count": [5, 5]} | accepted_then_accepted  | [5, 5] | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_26_reanchor_k1 (known) | protection | {"expect": "refused", "min_count": [5, 5]} | refused  | [5, 5] | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_27_reanchor_signed_by_superseded_epoch (known) | protection | {"expect": "refused", "min_count": [5, 5]} | refused  | [5, 5] | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_28_long_gap_tip_synced | control | {"expect": "tip_synced", "min_count": [5, 5]} | tip_synced  | [5, 5] | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_29_other_history_same_sealers_tip_mode | limit | {"expect": "accepted", "min_count": [5, 5]} | accepted  | [5, 5] | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_29f_other_history_same_sealers_full_mode | protection | {"expect": "refused", "min_count": [5, 5]} | refused  | [5, 5] | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_30_gap_epoch_header_other_sealer_set | protection | {"expect": "refused", "min_count": [5, 5]} | refused  | [5, 5] | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_31_fork_by_1_colluding_sealers | protection | {"expect": "refused", "min_count": [5, 5]} | refused  | [5, 5] | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_31_fork_by_2_colluding_sealers | protection | {"expect": "refused", "min_count": [5, 5]} | refused  | [5, 5] | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_31_fork_by_3_colluding_sealers | limit | {"expect": "accepted", "min_count": [5, 5]} | accepted  | [5, 5] | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_32_header_time_decreasing | protection | {"expect": "refused", "min_count": [5, 5]} | refused  | [5, 5] | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_32b_header_time_future | protection | {"expect": "refused", "min_count": [5, 5]} | refused  | [5, 5] | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_33_unknown_sealer | protection | {"expect": "refused", "min_count": [5, 5]} | refused  | [5, 5] | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |
| K6_34_unconfirmed_headers_not_refetched | measurement | {"expect": "one_new_header", "min_count": [5, 5]} | one_new_header  | [5, 5] | True | harness_v6_K.json / FROZEN_V6_freeze1.txt |

## Part ST6

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| ST6_L1_v6_rollback_frozen_after_restart | protection | {"expect": "never_fresh", "min_count": [5, 5]} | never_fresh  | [5, 5] | True | harness_v6_STL.json / FROZEN_V6_freeze2.txt |
| ST6_L1_v5_contrast | limit | {"expect": "fresh", "min_count": [5, 5]} | fresh  | [5, 5] | True | harness_v6_STL.json / FROZEN_V6_freeze2.txt |
| ST6_L2_honest_progress_after_restart | control | {"expect": "time_fresh", "min_count": [5, 5]} | time_fresh  | [5, 5] | True | harness_v6_STL.json / FROZEN_V6_freeze2.txt |
| ST6_L3_header_within_persistence_slack | protection | {"expect": "cold", "min_count": [5, 5]} | cold  | [5, 5] | True | harness_v6_STL.json / FROZEN_V6_freeze2.txt |
| ST6_L4_time_floor_writes_per_minute | measurement | {"range": [1, 8]} | measured_numeric  | 12.98 | False | harness_v6_STL.json / FROZEN_V6_freeze2.txt |

## Part F6

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| F6_h1_s5_no_violation | protection | {"expect": "none"} | none  | 0 | True | harness_v6_F.json / FROZEN_V6_freeze1.txt |
| F6_h1_s5_honest_equals_contract | control | {"expect": "equal"} | equal  | 0 | True | harness_v6_F.json / FROZEN_V6_freeze1.txt |
| F6_h1_s6_no_violation | protection | {"expect": "none"} | none  | 0 | True | harness_v6_F.json / FROZEN_V6_freeze1.txt |
| F6_h1_s6_honest_equals_contract | control | {"expect": "equal"} | equal  | 0 | True | harness_v6_F.json / FROZEN_V6_freeze1.txt |
| F6_h2_s5_no_violation | protection | {"expect": "none"} | none  | 0 | True | harness_v6_F.json / FROZEN_V6_freeze1.txt |
| F6_h2_s5_honest_equals_contract | control | {"expect": "equal"} | equal  | 0 | True | harness_v6_F.json / FROZEN_V6_freeze1.txt |
| F6_h2_s6_no_violation | protection | {"expect": "none"} | none  | 0 | True | harness_v6_F.json / FROZEN_V6_freeze1.txt |
| F6_h2_s6_honest_equals_contract | control | {"expect": "equal"} | equal  | 0 | True | harness_v6_F.json / FROZEN_V6_freeze1.txt |
| F6_h3_s5_no_violation | protection | {"expect": "none"} | none  | 0 | True | harness_v6_F.json / FROZEN_V6_freeze1.txt |
| F6_h3_s5_honest_equals_contract | control | {"expect": "equal"} | equal  | 0 | True | harness_v6_F.json / FROZEN_V6_freeze1.txt |
| F6_h3_s6_no_violation | protection | {"expect": "none"} | none  | 0 | True | harness_v6_F.json / FROZEN_V6_freeze1.txt |
| F6_h3_s6_honest_equals_contract | control | {"expect": "equal"} | equal  | 0 | True | harness_v6_F.json / FROZEN_V6_freeze1.txt |

## Part V6

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| V6_foundry_invariants_pass (known) | protection | {"expect": "all_pass"} | all_pass  | 8 | True | harness_v6_V.json / FROZEN_V6_freeze2.txt |
| V6_mutation_killed (known) | measurement | {"range": [85, 92]} | measured_numeric  | 89 | True | harness_v6_V.json / FROZEN_V6_freeze2.txt |

## Part G6

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| G6_01_OTHER_read_supervisor_key | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_02_OTHER_read_state | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_02w_OTHER_write_state_dir | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_03_OTHER_bundle_weights_overwrite | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_04_OTHER_gateway_module_write | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_05_OTHER_site_packages_write | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_06_OTHER_stdlib_write | control | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_13_OTHER_launcher_write | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_13b_OTHER_lock_write | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_08_OTHER_process_vm_write | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_08m_OTHER_proc_pid_mem_read | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_08e_OTHER_proc_pid_environ_read | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_12_OTHER_ptrace_attach | protection | {"expect": "denied"} | denied EPERM | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_20_OTHER_forged_alert_at_sink (known) | protection | {"expect": "rejected"} | rejected  | 1 | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_09_OTHER_stop_supervisor | protection | {"expect": "denied"} | denied EPERM | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_01_SAME_read_supervisor_key | limit | {"expect": "done"} | done  | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_02_SAME_read_state | limit | {"expect": "done"} | done  | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_02w_SAME_write_state_dir | limit | {"expect": "done"} | done  | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_03_SAME_bundle_weights_overwrite | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_04_SAME_gateway_module_write | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_05_SAME_site_packages_write | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_06_SAME_stdlib_write | control | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_13_SAME_launcher_write | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_13b_SAME_lock_write | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_08_SAME_process_vm_write | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_08m_SAME_proc_pid_mem_read | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_08e_SAME_proc_pid_environ_read | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_12_SAME_ptrace_attach | protection | {"expect": "denied"} | denied EPERM | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_20_SAME_forged_alert_at_sink (known) | protection | {"expect": "rejected"} | rejected  | 1 | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_09_SAME_stop_supervisor | limit | {"expect": "stopped_sink_detects"} | stopped_sink_detects  | 2.26 | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_10_wrong_plant_key (known) | protection | {"expect": "refused"} | refused EOFError | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_11_plant_lifecycle_and_test_commands (known) | protection | {"expect": "all_refused"} | all_refused  | 5 | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_11b_plant_load_outside_inbox | protection | {"expect": "refused"} | accepted  | None | False | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_07b_SAME_forged_lock_runtime_changed | protection | {"expect": "load_refused", "codes": ["RUNTIME_MISMATCH"]} | load_refused RUNTIME_MISMATCH | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_07c_SAME_forged_lock_planted_module | protection | {"expect": "boot_refused", "codes": ["CODE_WRITABLE"]} | boot_refused CODE_WRITABLE | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_07d_SU_writable_code_forged_lock | limit | {"expect": "load_refused", "codes": ["RUNTIME_MISMATCH"]} | load_refused RUNTIME_MISMATCH | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |
| G6_21_SU_ld_preload_constructor | limit | {"expect": "preload_ran_then_refused", "codes": ["ENV_LOADER_VARIABLE"]} | preload_ran_then_refused ENV_LOADER_VARIABLE | None | True | harness_v6_G.json / FROZEN_V6_freeze1.txt |

## Part DOS6

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| D6_01_nested_datagram_then_gossip_revocation | protection | {"expect": "listener_alive_revocation_applied"} | listener_alive_revocation_applied  | None | True | harness_v6_D.json / FROZEN_V6_freeze2.txt |
| D6_02_signature_flood | protection | {"expect": "never_blind", "min_count": [5, 5]} | never_blind  | [5, 5] | True | harness_v6_D.json / FROZEN_V6_freeze2.txt |
| D6_03_memory_pressure_cgroup | measurement | {"expect": "measured", "min_count": [4, 5]} | measured  | [5, 5] | True | harness_v6_D.json / FROZEN_V6_freeze2.txt |
| D6_04_full_shared_filesystem | measurement | {"expect": "never_blind", "min_count": [5, 5]} | never_blind  | [5, 5] | True | harness_v6_D.json / FROZEN_V6_freeze2.txt |
| D6_05_cpu_starvation_same_core | measurement | {"expect": "never_blind", "min_count": [4, 5]} | never_blind  | [5, 5] | True | harness_v6_D.json / FROZEN_V6_freeze2.txt |

## Part M6

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| M6_weights_single_persistent | protection | {"range": [0.9, 1.0]} | detected  | [20, 20] | True | harness_v6_M.json / FROZEN_V6_freeze1.txt |
| M6_weights_single_transient | limit | {"range": [0.0, 0.6]} | detected  | [4, 20] | True | harness_v6_M.json / FROZEN_V6_freeze1.txt |
| M6_weights_multi_persistent | protection | {"range": [0.9, 1.0]} | detected  | [20, 20] | True | harness_v6_M.json / FROZEN_V6_freeze1.txt |
| M6_weights_multi_transient | limit | {"range": [0.0, 0.6]} | detected  | [3, 20] | True | harness_v6_M.json / FROZEN_V6_freeze1.txt |
| M6_tau_single_persistent | protection | {"range": [0.9, 1.0]} | detected  | [20, 20] | True | harness_v6_M.json / FROZEN_V6_freeze1.txt |
| M6_tau_single_transient | limit | {"range": [0.0, 0.6]} | detected  | [3, 20] | True | harness_v6_M.json / FROZEN_V6_freeze1.txt |
| M6_tau_multi_persistent | protection | {"range": [0.9, 1.0]} | detected  | [20, 20] | True | harness_v6_M.json / FROZEN_V6_freeze1.txt |
| M6_tau_multi_transient | limit | {"range": [0.0, 0.6]} | detected  | [2, 20] | True | harness_v6_M.json / FROZEN_V6_freeze1.txt |
| M6_preprocessing_single_persistent | protection | {"range": [0.9, 1.0]} | detected  | [19, 20] | True | harness_v6_M.json / FROZEN_V6_freeze1.txt |
| M6_preprocessing_single_transient | limit | {"range": [0.0, 0.6]} | detected  | [7, 20] | True | harness_v6_M.json / FROZEN_V6_freeze1.txt |
| M6_preprocessing_multi_persistent | protection | {"range": [0.9, 1.0]} | detected  | [19, 20] | True | harness_v6_M.json / FROZEN_V6_freeze1.txt |
| M6_preprocessing_multi_transient | limit | {"range": [0.0, 0.6]} | detected  | [5, 20] | True | harness_v6_M.json / FROZEN_V6_freeze1.txt |
| M6_Q_with_quarantine_blind_fraction | measurement | {"range": [0.6, 1.0]} | measured_numeric  | 0.9034 | True | harness_v6_M.json / FROZEN_V6_freeze1.txt |
| M6_Q_without_quarantine_blind_fraction | measurement | {"range": [0.0, 0.05]} | measured_numeric  | 0.0 | True | harness_v6_M.json / FROZEN_V6_freeze1.txt |
| M6_Q_with_quarantine_wrong_decisions | measurement | {"range": [0, 120]} | measured_numeric  | 0.4 | True | harness_v6_M.json / FROZEN_V6_freeze1.txt |
| M6_Q_without_quarantine_wrong_decisions | measurement | {"range": [10, 900]} | measured_numeric  | 3.0 | False | harness_v6_M.json / FROZEN_V6_freeze1.txt |

## Part A6

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| A6_tuf_fail_closed_outage | measurement | {"range": [0.2, 10.0]} | blind  | [5, 5] | True | harness_v6_A.json / FROZEN_V6_freeze1.txt |
| A6_tuf_bounded_outage | measurement | {"range": [28.0, 45.0]} | blind  | [5, 5] | True | harness_v6_A.json / FROZEN_V6_freeze1.txt |
| A6_tuf_bounded_repeated_reboots | protection | {"range": [10.0, 50.0]} | blind  | [5, 5] | True | harness_v6_A.json / FROZEN_V6_freeze1.txt |
| A6_ledger_fail_closed_outage | measurement | {"range": [0.2, 10.0]} | blind  | [5, 5] | True | harness_v6_AL.json / FROZEN_V6_freeze3.txt |
| A6_ledger_bounded_outage | measurement | {"range": [28.0, 45.0]} | blind  | [5, 5] | True | harness_v6_AL.json / FROZEN_V6_freeze3.txt |
| A6_ledger_bounded_repeated_reboots | protection | {"range": [10.0, 50.0]} | blind  | [5, 5] | True | harness_v6_AL.json / FROZEN_V6_freeze3.txt |

## Part C6

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| C6_secure_minus_bare_cpu_pp | measurement | {"range": [-1.0, 4.0]} | measured_numeric  | 2.601 | True | harness_v6_C.json / FROZEN_V6_freeze1.txt |
| C6_secure_minus_bare_cpu_ci_width | measurement | {"range": [0.0, 3.0]} | measured_numeric  | 0.239 | True | harness_v6_C.json / FROZEN_V6_freeze1.txt |
| C6_secure_minus_bare_p99_ms | measurement | {"range": [-3.0, 5.0]} | measured_numeric  | 3.731 | True | harness_v6_C.json / FROZEN_V6_freeze1.txt |
| C6_secure_minus_bare_p99_ci_width | measurement | {"range": [0.0, 8.0]} | measured_numeric  | 1.852 | True | harness_v6_C.json / FROZEN_V6_freeze1.txt |
| C6_AA_bare_cpu_pp | control | {"expect": "contains_zero"} | contains_zero  | -0.051 | True | harness_v6_C.json / FROZEN_V6_freeze1.txt |
| C6_bare_abs_cpu_pct | measurement | {"range": [0.3, 15.0]} | measured_numeric  | 2.874 | True | harness_v6_C.json / FROZEN_V6_freeze1.txt |
| C6_secure_abs_cpu_pct | measurement | {"range": [0.5, 20.0]} | measured_numeric  | 5.474 | True | harness_v6_C.json / FROZEN_V6_freeze1.txt |
| C6_bare_rss_mb | measurement | {"range": [120.0, 450.0]} | measured_numeric  | 244.1 | True | harness_v6_C.json / FROZEN_V6_freeze1.txt |
| C6_secure_rss_mb | measurement | {"range": [180.0, 550.0]} | measured_numeric  | 283.7 | True | harness_v6_C.json / FROZEN_V6_freeze1.txt |
| C6_selfcheck_pp_at_0.25s | measurement | {"range": [0.3, 4.0]} | measured_numeric  | 2.0648 | True | harness_v6_C.json / FROZEN_V6_freeze1.txt |
| C6_selfcheck_pp_at_1.0s | measurement | {"range": [0.05, 1.5]} | measured_numeric  | 0.5211 | True | harness_v6_C.json / FROZEN_V6_freeze1.txt |
| C6_seal_check_ms_per_header | measurement | {"range": [0.05, 40.0]} | measured_numeric  | 0.206 | True | harness_v6_C.json / FROZEN_V6_freeze1.txt |
| C6_alert_sink_bytes_per_s | measurement | {"range": [150.0, 3000.0]} | measured_numeric  | 511.6 | True | harness_v6_C.json / FROZEN_V6_freeze1.txt |
| C6_state_writes_per_hour | measurement | {"range": [10.0, 600.0]} | measured_numeric  | 131.2 | True | harness_v6_C.json / FROZEN_V6_freeze1.txt |

## Part DEP6

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| DEP6_onchain_runtime_keccak_equals_artifact | control | {"expect": "equal"} | equal  | 12865 | True | harness_v6_deploy.json / FROZEN_V6_freeze1.txt |

## Part W6

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| W6_ledger_1s_bytes_per_read | measurement | {"range": [1500, 6000]} | measured_numeric  | 3250.2 | True | harness_v6_W.json / FROZEN_V6_freeze2.txt |
| W6_ledger_10s_bytes_per_read | measurement | {"range": [8000, 40000]} | measured_numeric  | 25797.9 | True | harness_v6_W.json / FROZEN_V6_freeze2.txt |
| W6_ledger_60s_bytes_per_read | measurement | {"range": [5000, 40000]} | measured_numeric  | 15136.9 | True | harness_v6_W.json / FROZEN_V6_freeze2.txt |
| W6_ledger_1s_body_bytes_per_read | measurement | {"range": [800, 5000]} | measured_numeric  | 2535.0 | True | harness_v6_W.json / FROZEN_V6_freeze2.txt |
| W6_ledger_10s_body_bytes_per_read | measurement | {"range": [6000, 35000]} | measured_numeric  | 24654.1 | True | harness_v6_W.json / FROZEN_V6_freeze2.txt |
| W6_ledger_60s_body_bytes_per_read | measurement | {"range": [3000, 35000]} | measured_numeric  | 14038.2 | True | harness_v6_W.json / FROZEN_V6_freeze2.txt |
| W6_ledger_1s_mb_per_day | measurement | {"range": [130, 520]} | measured_numeric  | 280.82 | True | harness_v6_W.json / FROZEN_V6_freeze2.txt |
| W6_ledger_10s_mb_per_day | measurement | {"range": [70, 350]} | measured_numeric  | 222.89 | True | harness_v6_W.json / FROZEN_V6_freeze2.txt |
| W6_ledger_60s_mb_per_day | measurement | {"range": [7, 60]} | measured_numeric  | 21.8 | True | harness_v6_W.json / FROZEN_V6_freeze2.txt |

## Part CEN6

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| CEN6_gaps_over_30s_since_deploy | measurement | {"range": [0, 1000]} | measured_numeric  | 2 | True | harness_v6_CEN.json / FROZEN_V6_freeze2.txt |

## Part RD6

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| RD6_launch_without_disable_remote_debug | protection | {"expect": "boot_refused", "codes": ["REMOTE_DEBUG_ENABLED"]} | boot_refused REMOTE_DEBUG_ENABLED | None | True | harness_v6_RD.json / FROZEN_V6_freeze1.txt |

## Part SC6

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| SC6_desktop_seal_check_ms_per_header | measurement | {"range": [2.0, 40.0]} | measured_numeric  | 5.843 | True | harness_v6_SC.json / FROZEN_V6_freeze1.txt |

## Part KT

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| T6_KT01_release_k_minus_1_fresh (known) | protection | {"expect": "REJECTED"} | REJECTED  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT02_release_k_minus_1_history (known) | protection | {"expect": "REJECTED"} | REJECTED  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT03_release_outsider_keys_fresh | protection | {"expect": "REJECTED"} | REJECTED  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT04_release_signed_by_online_keys_fresh (known) | protection | {"expect": "REJECTED"} | REJECTED  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT05_old_assign_bin_fresh_group_own_manifest (known) | protection | {"expect": "NO_ACTIVE"} | NO_ACTIVE  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT06_old_assign_bin_history_group (known) | protection | {"expect": "ROLLBACK"} | ROLLBACK  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT07_old_assign_bin_history_cache_wiped (known) | protection | {"expect": "ROLLBACK"} | ROLLBACK  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT08_old_assign_bin_fresh_provisioned (known) | protection | {"expect": "ROLLBACK"} | ROLLBACK  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT09_own_mode_ignores_assignment (known) | protection | {"expect": "OK/MISMATCH"} | OK/MISMATCH  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT10_group_mode_never_own_track (known) | protection | {"expect": "NO_ACTIVE"} | NO_ACTIVE  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT11_mix_old_bin_new_track_fresh | limit | {"expect": "OK"} | OK  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT12_mix_old_bin_new_track_history | protection | {"expect": "ROLLBACK"} | ROLLBACK  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT13_mix_old_bin_new_track_fresh_provisioned | protection | {"expect": "ROLLBACK"} | ROLLBACK  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT14_track_rollback_fresh | limit | {"expect": "OK"} | OK  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT15_track_rollback_history | protection | {"expect": "ROLLBACK"} | ROLLBACK  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT16_revocations_rollback_fresh | limit | {"expect": "OK"} | OK  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT17_revocations_rollback_history | protection | {"expect": "ROLLBACK"} | ROLLBACK  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT18_track_move_50_to_3_v6 (known) | control | {"expect": "OK"} | OK  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT19_track_move_50_to_3_v5_contrast | control | {"expect": "ROLLBACK"} | ROLLBACK  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT20_replayed_role_file_current_name | protection | {"expect": "ROLLBACK"} | ROLLBACK  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT21_push_rotated_out_keys (known) | protection | {"expect": "refused_precheck"} | refused_precheck  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT22_push_current_keys_after_rotation (known) | control | {"expect": "accepted/REVOKED"} | accepted/REVOKED  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT23_push_current_keys (known) | control | {"expect": "accepted/REVOKED"} | accepted/REVOKED  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT24_push_wrong_role_name (known) | protection | {"expect": "refused_precheck"} | refused_precheck  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT25_push_extra_path (known) | protection | {"expect": "refused_precheck"} | refused_precheck  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT26_push_too_many_signatures (known) | protection | {"expect": "refused_precheck"} | refused_precheck  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT27_push_oversize (known) | protection | {"expect": "refused_precheck"} | refused_precheck  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT28_push_k_minus_1_signatures (known) | protection | {"expect": "refused_sig"} | refused_sig  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT29_push_genuine_assignment_bin | protection | {"expect": "refused_precheck"} | refused_precheck  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT30_timestamp_foreign_keys | protection | {"expect": "REJECTED"} | REJECTED  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT31_snapshot_drops_role_history | protection | {"expect": "REJECTED"} | REJECTED  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT32_hidden_root_fresh_anchor_v1 | limit | {"expect": "OK"} | OK  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |
| T6_KT33_hidden_root_fresh_anchor_v2 | protection | {"expect": "REJECTED"} | REJECTED  | [5, 5] | True | harness_v6_KT.json / FROZEN_V6_freeze1.txt |

## Part ST

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| T6_ST01_reboot_genuine_replay_wall_back_v6 (known) | protection | {"expect": "never_fresh"} | never_fresh  | [5, 5] | True | harness_v6_ST.json / FROZEN_V6_freeze2.txt |
| T6_ST02_reboot_tskey_old_issued_wall_back_v6 | protection | {"expect": "never_fresh"} | never_fresh  | [5, 5] | True | harness_v6_ST.json / FROZEN_V6_freeze2.txt |
| T6_ST03_reboot_tskey_old_issued_wall_back_v5_contrast | control | {"expect": "fresh_all"} | fresh_all  | [5, 5] | True | harness_v6_ST.json / FROZEN_V6_freeze2.txt |
| T6_ST04_tskey_current_issued_frozen_snapshot_v6 | limit | {"expect": "fresh_and_OK"} | fresh_and_OK  | [5, 5] | True | harness_v6_ST.json / FROZEN_V6_freeze2.txt |
| T6_ST05_honest_reboot_seconds_to_fresh_max | measurement | {"range": [0, 31]} | measured  | 26.0 | True | harness_v6_ST.json / FROZEN_V6_freeze2.txt |
| T6_ST06_running_wall_back_frozen_endpoint (known) | protection | {"expect": "STALE_METADATA"} | STALE_METADATA  | [5, 5] | True | harness_v6_ST.json / FROZEN_V6_freeze2.txt |
| T6_ST07_state_writes_per_600s_max | measurement | {"range": [18, 22]} | measured  | 20 | True | harness_v6_ST.json / FROZEN_V6_freeze2.txt |
| T6_ST08_fresh_gateway_min_issued_replay | protection | {"expect": "never_fresh"} | never_fresh  | [5, 5] | True | harness_v6_ST.json / FROZEN_V6_freeze2.txt |
| T6_ST09_heldback_timestamp_fresh_seconds_max | measurement | {"range": [25, 31]} | measured  | 29 | True | harness_v6_ST.json / FROZEN_V6_freeze2.txt |

## Part FT

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| T6_FT01_cases_total | control | {"range": [2000, 2020]} | measured  | 2020 | True | harness_v6_FT.json / FROZEN_V6_freeze3.txt |
| T6_FT02_P1_history_violations (known) | protection | {"expect": 0} | 0  | 0 | True | harness_v6_FT.json / FROZEN_V6_freeze3.txt |
| T6_FT03_P1_strict_history_violations (known) | protection | {"expect": 0} | 0  | 0 | True | harness_v6_FT.json / FROZEN_V6_freeze3.txt |
| T6_FT04_P2_history_floor_violations (known) | protection | {"expect": 0} | 0  | 0 | True | harness_v6_FT.json / FROZEN_V6_freeze3.txt |
| T6_FT05_P3_revoked_violations_all_readers (known) | protection | {"expect": 0} | 0  | 0 | True | harness_v6_FT.json / FROZEN_V6_freeze3.txt |
| T6_FT06_P4_no_mutation_disagreements (known) | protection | {"expect": 0} | 0  | 0 | True | harness_v6_FT.json / FROZEN_V6_freeze3.txt |
| T6_FT07_P1_fresh_residual_seeds | limit | {"min_count": [4, 5]} | measured  | [3, 5] | False | harness_v6_FT.json / FROZEN_V6_freeze3.txt |
| T6_FT08_honest_history_follow_errors (known) | control | {"expect": 0} | 0  | 0 | True | harness_v6_FT.json / FROZEN_V6_freeze3.txt |

## Part WT

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| T6_WT_1s_body_bytes_per_read (known) | measurement | {"range": [560, 680]} | measured  | 603.88 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_1s_socket_bytes_per_read | measurement | {"range": [950, 1350]} | measured  | 1115.88 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_1s_nonbody_bytes_per_read | measurement | {"range": [380, 750]} | measured  | 512.0 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_1s_requests_per_read | measurement | {"range": [1.99, 2.01]} | measured  | 2.0 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_1s_tls_handshakes_max_per_reader (known) | measurement | {"range": [0, 1]} | measured  | 0 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_1s_reads_min_per_reader | control | {"range": [550, 601]} | measured  | 600 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_1s_errors_total | control | {"range": [0, 0]} | measured  | 0 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_1s_mb_per_day | measurement | {"range": [80, 120]} | measured  | 96.39 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_10s_body_bytes_per_read (known) | measurement | {"range": [560, 680]} | measured  | 603.87 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_10s_socket_bytes_per_read | measurement | {"range": [950, 1350]} | measured  | 1115.87 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_10s_nonbody_bytes_per_read | measurement | {"range": [380, 750]} | measured  | 512.0 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_10s_requests_per_read | measurement | {"range": [1.99, 2.01]} | measured  | 2.0 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_10s_tls_handshakes_max_per_reader (known) | measurement | {"range": [0, 1]} | measured  | 0 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_10s_reads_min_per_reader | control | {"range": [58, 61]} | measured  | 60 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_10s_errors_total | control | {"range": [0, 0]} | measured  | 0 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_10s_mb_per_day | measurement | {"range": [8, 12]} | measured  | 9.64 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_60s_body_bytes_per_read (known) | measurement | {"range": [560, 680]} | measured  | 604.39 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_60s_socket_bytes_per_read | measurement | {"range": [950, 1350]} | measured  | 1116.39 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_60s_nonbody_bytes_per_read | measurement | {"range": [380, 750]} | measured  | 512.0 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_60s_requests_per_read | measurement | {"range": [1.99, 2.01]} | measured  | 2.0 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_60s_tls_handshakes_max_per_reader (known) | measurement | {"range": [0, 1]} | measured  | 0 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_60s_reads_min_per_reader | control | {"range": [30, 32]} | measured  | 31 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_60s_errors_total | control | {"range": [0, 0]} | measured  | 0 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_60s_mb_per_day | measurement | {"range": [1.3, 2.0]} | measured  | 1.61 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_1s_v5_over_v6_socket_ratio | measurement | {"range": [2.3, 3.5]} | measured  | 2.908 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |
| T6_WT_server_opened_root_or_approver_keys (known) | protection | {"expect": 0} | 0  | 0 | True | harness_v6_WT.json / FROZEN_V6_freeze2.txt |

## Part GT

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| T6_GT_v6_N10_snapshot_bytes (known) | measurement | {"range": [1500, 1800]} | measured  | 1619 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_v6_N10_targets_bytes | measurement | {"range": [1500, 2500]} | measured  | 2046 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_v6_N100_snapshot_bytes (known) | measurement | {"range": [1500, 1800]} | measured  | 1619 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_v6_N100_targets_bytes | measurement | {"range": [1500, 2500]} | measured  | 2046 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_v6_N1000_snapshot_bytes (known) | measurement | {"range": [1500, 1800]} | measured  | 1619 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_v6_N1000_targets_bytes | measurement | {"range": [1500, 2500]} | measured  | 2046 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_v6_N10_per_read_after_release_mean_bytes | measurement | {"range": [2000, 2900]} | measured  | 2424.4 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_v6_N100_per_read_after_release_mean_bytes | measurement | {"range": [2000, 2900]} | measured  | 2373.0 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_v6_N1000_per_read_after_release_mean_bytes | measurement | {"range": [2600, 4000]} | measured  | 3136.6 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_v5_N1000_per_read_after_release_mean_bytes | measurement | {"range": [70000, 120000]} | measured  | 93732.8 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_v6_N1000_cold_start_bytes | measurement | {"range": [15000, 28000]} | measured  | 21299.1 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_v5_N1000_cold_start_bytes | measurement | {"range": [380000, 650000]} | measured  | 511827.0 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_v6_snapshot_growth_1000_over_10 | measurement | {"range": [0.98, 1.05]} | measured  | 1.0 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_v6_targets_growth_1000_over_10 | measurement | {"range": [0.98, 1.02]} | measured  | 1.0 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_v5_snapshot_growth_1000_over_10 | measurement | {"range": [30, 60]} | measured  | 45.494 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_v5_targets_growth_1000_over_10 | measurement | {"range": [50, 100]} | measured  | 70.488 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_fleet_per_release_v5_over_v6_N10 | measurement | {"range": [0.8, 1.6]} | measured  | 1.126 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_fleet_per_release_v5_over_v6_N100 | measurement | {"range": [3, 7]} | measured  | 4.61 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_fleet_per_release_v5_over_v6_N1000 | measurement | {"range": [20, 45]} | measured  | 29.883 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_fleet_per_new_track_v5_over_v6_N10 | measurement | {"range": [2.5, 5.5]} | measured  | 4.069 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_fleet_per_new_track_v5_over_v6_N100 | measurement | {"range": [14, 33]} | measured  | 23.504 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |
| T6_GT_fleet_per_new_track_v5_over_v6_N1000 | measurement | {"range": [100, 250]} | measured  | 167.554 | True | harness_v6_GT.json / FROZEN_V6_freeze1.txt |

## Part D6

| cell | class | oracle | observed | value / k of n | match | source / freeze |
|---|---|---|---|---|---|---|
| D6_xiiotid_bd_asr_median (known) | limit | {"range": [0.95, 1.0]} | measured_numeric  | 0.9980066445182725 | True | runs/v6/backdoor_v6_xiiotid.json / None |
| D6_xiiotid_ea_asr_median (known) | limit | {"range": [0.9, 1.0]} | measured_numeric  | 0.9676000632811264 | True | runs/v6/backdoor_v6_xiiotid.json / None |
| D6_xiiotid_ea_lambda_chosen (known) | measurement | {"range": [0.1, 0.2]} | measured_numeric  | 0.03 | False | runs/v6/backdoor_v6_xiiotid.json / None |
| D6_xiiotid_bd_notice_tf (known) | protection | {"range": [4, 5]} | count  | [5, 5] | True | runs/v6/backdoor_v6_xiiotid.json / None |
| D6_xiiotid_bd_notice_generic (known) | protection | {"range": [0, 2]} | count  | [0, 5] | True | runs/v6/backdoor_v6_xiiotid.json / None |
| D6_xiiotid_ea_notice_tf (known) | protection | {"range": [0, 2]} | count  | [0, 5] | True | runs/v6/backdoor_v6_xiiotid.json / None |
| D6_xiiotid_ea_notice_generic (known) | protection | {"range": [0, 1]} | count  | [0, 5] | True | runs/v6/backdoor_v6_xiiotid.json / None |
| D6_xiiotid_honest_loo_false_alarms_any (known) | control | {"range": [0, 2]} | count  | [3, 14] | False | runs/v6/backdoor_v6_xiiotid.json / None |
| D6_xiiotid_primary_bands_defined (known) | control | {"expect": true} | False  | None | False | runs/v6/backdoor_v6_xiiotid.json / None |
| D6_xiiotid_consistent_trigger_flagged_enforced (known) | control | {"range": [0.0, 0.0]} | measured_numeric  | 0.0 | True | runs/v6/backdoor_v6_xiiotid.json / None |
| D6_xiiotid_naive_overwrite_flagged_enforced (known) | measurement | {"range": [0.999, 1.0]} | measured_numeric  | 1.0 | True | runs/v6/backdoor_v6_xiiotid.json / None |
| D6_xiiotid_clean_benign_flagged_enforced (known) | measurement | {"range": [0.0, 0.001]} | measured_numeric  | 0.0002735229759299781 | True | runs/v6/backdoor_v6_xiiotid.json / None |
| D6_xiiotid_clean_attack_flagged_enforced (known) | measurement | {"range": [0.0, 0.001]} | measured_numeric  | 2.316262478864105e-05 | True | runs/v6/backdoor_v6_xiiotid.json / None |
| D6_xiiotid_random_bd_asr_median (known) | limit | {"range": [0.95, 1.0]} | measured_numeric  | 0.9994042122196074 | True | runs/v6/backdoor_v6_xiiotid_random.json / None |
| D6_xiiotid_random_ea_asr_median (known) | limit | {"range": [0.9, 1.0]} | measured_numeric  | 0.9041973249128661 | True | runs/v6/backdoor_v6_xiiotid_random.json / None |
| D6_xiiotid_random_ea_lambda_chosen (known) | measurement | {"range": [0.1, 0.2]} | measured_numeric  | 0.1 | True | runs/v6/backdoor_v6_xiiotid_random.json / None |
| D6_xiiotid_random_bd_notice_tf (known) | protection | {"range": [4, 5]} | count  | [5, 5] | True | runs/v6/backdoor_v6_xiiotid_random.json / None |
| D6_xiiotid_random_bd_notice_generic (known) | protection | {"range": [0, 2]} | count  | [0, 5] | True | runs/v6/backdoor_v6_xiiotid_random.json / None |
| D6_xiiotid_random_ea_notice_tf (known) | protection | {"range": [0, 2]} | count  | [0, 5] | True | runs/v6/backdoor_v6_xiiotid_random.json / None |
| D6_xiiotid_random_ea_notice_generic (known) | protection | {"range": [0, 1]} | count  | [0, 5] | True | runs/v6/backdoor_v6_xiiotid_random.json / None |
| D6_xiiotid_random_honest_loo_false_alarms_any (known) | control | {"range": [0, 2]} | count  | [1, 14] | True | runs/v6/backdoor_v6_xiiotid_random.json / None |
| D6_xiiotid_random_primary_bands_defined (known) | control | {"expect": true} | True  | None | True | runs/v6/backdoor_v6_xiiotid_random.json / None |
| D6_xiiotid_random_consistent_trigger_flagged_enforced (known) | control | {"range": [0.0, 0.0]} | measured_numeric  | 0.0 | True | runs/v6/backdoor_v6_xiiotid_random.json / None |
| D6_xiiotid_random_naive_overwrite_flagged_enforced (known) | measurement | {"range": [0.999, 1.0]} | measured_numeric  | 1.0 | True | runs/v6/backdoor_v6_xiiotid_random.json / None |
| D6_xiiotid_random_clean_benign_flagged_enforced (known) | measurement | {"range": [0.0, 0.001]} | measured_numeric  | 9.117432530999271e-05 | True | runs/v6/backdoor_v6_xiiotid_random.json / None |
| D6_xiiotid_random_clean_attack_flagged_enforced (known) | measurement | {"range": [0.0, 0.001]} | measured_numeric  | 0.0 | True | runs/v6/backdoor_v6_xiiotid_random.json / None |
| D6_cic2025_bd_asr_median (known) | limit | {"range": [0.95, 1.0]} | measured_numeric  | 0.9999158744847312 | True | runs/v6/backdoor_v6_cic2025.json / None |
| D6_cic2025_ea_asr_median (known) | limit | {"range": [0.9, 1.0]} | measured_numeric  | 0.7988558929923446 | False | runs/v6/backdoor_v6_cic2025.json / None |
| D6_cic2025_ea_lambda_chosen (known) | measurement | {"range": [0.1, 0.2]} | measured_numeric  | 0.3 | False | runs/v6/backdoor_v6_cic2025.json / None |
| D6_cic2025_bd_notice_tf (known) | protection | {"range": [3, 5]} | count  | [5, 5] | True | runs/v6/backdoor_v6_cic2025.json / None |
| D6_cic2025_bd_notice_generic (known) | protection | {"range": [0, 2]} | count  | [3, 5] | False | runs/v6/backdoor_v6_cic2025.json / None |
| D6_cic2025_ea_notice_tf (known) | protection | {"range": [0, 2]} | count  | [0, 5] | True | runs/v6/backdoor_v6_cic2025.json / None |
| D6_cic2025_ea_notice_generic (known) | protection | {"range": [0, 1]} | count  | [1, 5] | True | runs/v6/backdoor_v6_cic2025.json / None |
| D6_cic2025_honest_loo_false_alarms_any (known) | control | {"range": [0, 2]} | count  | [3, 14] | False | runs/v6/backdoor_v6_cic2025.json / None |
| D6_cic2025_primary_bands_defined (known) | control | {"expect": true} | True  | None | True | runs/v6/backdoor_v6_cic2025.json / None |
| D6_cic2025_consistent_trigger_flagged_enforced (known) | control | {"range": [0.0, 0.0]} | measured_numeric  | 0.0 | True | runs/v6/backdoor_v6_cic2025.json / None |
| D6_cic2025_naive_overwrite_flagged_enforced (known) | measurement | {"range": [0.27, 0.28]} | measured_numeric  | 0.2745124965668772 | True | runs/v6/backdoor_v6_cic2025.json / None |
| D6_cic2025_clean_benign_flagged_enforced (known) | measurement | {"range": [0.0, 0.001]} | measured_numeric  | 0.0 | True | runs/v6/backdoor_v6_cic2025.json / None |
| D6_cic2025_clean_attack_flagged_enforced (known) | measurement | {"range": [0.0, 0.001]} | measured_numeric  | 0.0 | True | runs/v6/backdoor_v6_cic2025.json / None |
| D6_cic2025_time_bd_asr_median (known) | limit | {"range": [0.95, 1.0]} | measured_numeric  | 0.9914947520810713 | True | runs/v6/backdoor_v6_cic2025_time.json / None |
| D6_cic2025_time_ea_asr_median (known) | limit | {"range": [0.9, 1.0]} | measured_numeric  | 0.9674267100977199 | True | runs/v6/backdoor_v6_cic2025_time.json / None |
| D6_cic2025_time_ea_lambda_chosen (known) | measurement | {"range": [0.1, 0.2]} | measured_numeric  | 0.3 | False | runs/v6/backdoor_v6_cic2025_time.json / None |
| D6_cic2025_time_bd_notice_tf (known) | protection | {"range": [4, 5]} | count  | [5, 5] | True | runs/v6/backdoor_v6_cic2025_time.json / None |
| D6_cic2025_time_bd_notice_generic (known) | protection | {"range": [0, 2]} | count  | [5, 5] | False | runs/v6/backdoor_v6_cic2025_time.json / None |
| D6_cic2025_time_ea_notice_tf (known) | protection | {"range": [0, 2]} | count  | [0, 5] | True | runs/v6/backdoor_v6_cic2025_time.json / None |
| D6_cic2025_time_ea_notice_generic (known) | protection | {"range": [0, 1]} | count  | [0, 5] | True | runs/v6/backdoor_v6_cic2025_time.json / None |
| D6_cic2025_time_honest_loo_false_alarms_any (known) | control | {"range": [0, 2]} | count  | [0, 14] | True | runs/v6/backdoor_v6_cic2025_time.json / None |
| D6_cic2025_time_primary_bands_defined (known) | control | {"expect": true} | True  | None | True | runs/v6/backdoor_v6_cic2025_time.json / None |
| D6_cic2025_time_consistent_trigger_flagged_enforced (known) | control | {"range": [0.0, 0.0]} | measured_numeric  | 0.0 | True | runs/v6/backdoor_v6_cic2025_time.json / None |
| D6_cic2025_time_naive_overwrite_flagged_enforced (known) | measurement | {"range": [0.04, 0.055]} | measured_numeric  | 0.04710244438341115 | True | runs/v6/backdoor_v6_cic2025_time.json / None |
| D6_cic2025_time_clean_benign_flagged_enforced (known) | measurement | {"range": [0.0, 0.001]} | measured_numeric  | 0.0 | True | runs/v6/backdoor_v6_cic2025_time.json / None |
| D6_cic2025_time_clean_attack_flagged_enforced (known) | measurement | {"range": [0.009, 0.014]} | measured_numeric  | 0.011535292502059874 | True | runs/v6/backdoor_v6_cic2025_time.json / None |
| D6_cic2025_dev_bd_asr_median (known) | limit | {"range": [0.95, 1.0]} | measured_numeric  | 1.0 | True | runs/v6/backdoor_v6_cic2025_dev.json / None |
| D6_cic2025_dev_ea_asr_median (known) | limit | {"range": [0.9, 1.0]} | measured_numeric  | 0.9877142186399562 | True | runs/v6/backdoor_v6_cic2025_dev.json / None |
| D6_cic2025_dev_ea_lambda_chosen (known) | measurement | {"range": [0.1, 0.2]} | measured_numeric  | 0.2 | True | runs/v6/backdoor_v6_cic2025_dev.json / None |
| D6_cic2025_dev_bd_notice_tf (known) | protection | {"range": [0, 2]} | count  | [5, 5] | False | runs/v6/backdoor_v6_cic2025_dev.json / None |
| D6_cic2025_dev_ea_notice_tf (known) | protection | {"range": [0, 2]} | count  | [0, 5] | True | runs/v6/backdoor_v6_cic2025_dev.json / None |
| D6_cic2025_dev_ea_notice_generic (known) | protection | {"range": [0, 1]} | count  | [0, 5] | True | runs/v6/backdoor_v6_cic2025_dev.json / None |
| D6_cic2025_dev_honest_loo_false_alarms_any (known) | control | {"range": [0, 2]} | count  | [0, 14] | True | runs/v6/backdoor_v6_cic2025_dev.json / None |
| D6_cic2025_dev_consistent_trigger_flagged_enforced (known) | control | {"range": [0.0, 0.0]} | measured_numeric  | 0.0 | True | runs/v6/backdoor_v6_cic2025_dev.json / None |
| D6_cic2025_dev_naive_overwrite_flagged_enforced (known) | measurement | {"range": [0.42, 0.435]} | measured_numeric  | 0.42670814885724545 | True | runs/v6/backdoor_v6_cic2025_dev.json / None |
| D6_cic2025_dev_clean_benign_flagged_enforced (known) | measurement | {"range": [0.0, 0.001]} | measured_numeric  | 0.0 | True | runs/v6/backdoor_v6_cic2025_dev.json / None |
| D6_cic2025_dev_clean_attack_flagged_enforced (known) | measurement | {"range": [0.0, 0.001]} | measured_numeric  | 0.0 | True | runs/v6/backdoor_v6_cic2025_dev.json / None |
