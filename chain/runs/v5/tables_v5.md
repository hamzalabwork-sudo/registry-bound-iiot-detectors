# v5 cells: 202; {'match': 175, 'diff': 25, 'missing': 2}


## Part K

| cell | class | oracle | observed | value / k of n | match | source |
|---|---|---|---|---|---|---|
| K01_unsigned_active_record (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v5_K.json |
| K02_one_key_record | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v5_K.json |
| K03_withdrawn_signature_proven (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v5_K.json |
| K04_withdrawn_hidden_external_withdrawal (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v5_K.json |
| K05_withdrawn_hidden_no_channel (known) | limit | {"expect": "accepted"} | accepted  | None | True | harness_v5_K.json |
| K06_expired_signature (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v5_K.json |
| K07_backdated_new_record (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v5_K.json |
| K08_rotated_out_set_new_counter (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v5_K.json |
| K09_rotated_out_set_reused_counter (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v5_K.json |
| K10_old_epoch_release_valid_fresh_gateway (known) | control | {"expect": "accepted"} | accepted  | None | True | harness_v5_K.json |
| K11_assignment_rollback_old_signed_record (known) | protection | {"expect": "refused", "codes": ["ROLLBACK"]} | refused ROLLBACK | None | True | harness_v5_K.json |
| K12_trackof_reset_after_assignment (known) | protection | {"expect": "refused", "codes": ["ROLLBACK"]} | refused ROLLBACK | None | True | harness_v5_K.json |
| K13_pending_rotation_adopted_early (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v5_K.json |
| K14_cancelled_rotation_resurrected_proven (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v5_K.json |
| K15_cancelled_rotation_hidden_external_cancel (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v5_K.json |
| K16_cancelled_rotation_hidden_no_channel (known) | limit | {"expect": "accepted"} | accepted  | None | True | harness_v5_K.json |
| K17_set_record_k_equals_n (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v5_K.json |
| K18_legit_rotation_followed | control | {"expect": "accepted"} | accepted  | None | True | harness_v5_K.json |
| K19_equivocation_same_counter | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID:EQUIVOCATION"]} | refused SIGNATURE_INVALID:EQUIVOCATION | None | True | harness_v5_K.json |
| K20_anchor_k_minus_1_signatures (known) | protection | {"expect": "refused", "codes": ["ANCHOR_INVALID"]} | refused ANCHOR_INVALID | None | True | harness_v5_K.json |
| K21_anchor_k_equals_n (known) | protection | {"expect": "refused", "codes": ["ANCHOR_INVALID"]} | refused ANCHOR_INVALID | None | True | harness_v5_K.json |
| K22_long_gap_linked_to_checkpoint | control | {"min_count": [5, 5]} | linked  | [5, 5] | True | harness_v5_K.json |
| K23_head_not_descending_from_checkpoint | protection | {"min_count": [5, 5]} | refused  | [5, 5] | True | harness_v5_K.json |
| K24_gap_epoch_header_other_sealer_set | protection | {"min_count": [5, 5]} | refused  | [5, 5] | True | harness_v5_K.json |

## Part F

| cell | class | oracle | observed | value / k of n | match | source |
|---|---|---|---|---|---|---|
| KF_seed5_no_violation | protection | {"expect": "none"} | violations  | 3 | False | harness_v5_F.json |
| KF_seed5_honest_equals_contract | control | {"expect": "equal"} | equal  | 0 | True | harness_v5_F.json |
| KF_seed6_no_violation | protection | {"expect": "none"} | violations  | 7 | False | harness_v5_F.json |
| KF_seed6_honest_equals_contract | control | {"expect": "equal"} | equal  | 0 | True | harness_v5_F.json |

## Part X

| cell | class | oracle | observed | value / k of n | match | source |
|---|---|---|---|---|---|---|
| X01_censored_revocation_via_push | protection | {"expect": "unavailable", "codes": ["revoked"]} | unavailable revoked | 15 | True | harness_v5_X.json |
| X02_censored_revocation_via_gossip_peer | protection | {"expect": "unavailable", "codes": ["revoked"]} | unavailable revoked | 13 | True | harness_v5_X.json |
| X03_censored_revocation_via_https_feed | protection | {"expect": "unavailable", "codes": ["revoked"]} | serving  | None | False | harness_v5_X.json |
| X04_censored_revocation_no_channel | limit | {"expect": "serving"} | serving  | None | True | harness_v5_X.json |
| X05_forged_revocation_pushed | protection | {"expect": "rejected_serving"} | rejected_serving SIGNATURE_INVALID: SIGNATURE_INVALID: ex | None | True | harness_v5_X.json |
| X06_revocation_terminal_across_restart | protection | {"expect": "refused", "codes": ["REVOKED_TERMINAL"]} | refused REVOKED_TERMINAL | None | True | harness_v5_X.json |
| X07_tuf_withheld_revocation_via_push | protection | {"expect": "unavailable"} | unavailable  | 9 | True | harness_v5_X.json |
| X08_alerts_signed_at_external_sink | control | {"expect": "verified"} | verified  | 41 | True | harness_v5_X.json |

## Part B

| cell | class | oracle | observed | value / k of n | match | source |
|---|---|---|---|---|---|---|
| B_ledger_01_boot_verified_load | control | {"expect": "loaded", "codes": ["OK"]} | loaded OK | None | True | harness_v5_B_ledger.json |
| B_ledger_02_revocation_latency | measurement | {"range": [3.0, 40.0]} | measured_numeric  | 4.246647119522095 | True | harness_v5_B_ledger.json |
| B_ledger_03_all_revoked_refused | protection | {"min_count": [5, 5]} | some  | [3, 5] | False | harness_v5_B_ledger.json |
| B_ledger_04_withheld_revocation_pushed | protection | {"expect": "unavailable"} | unavailable  | 187 | True | harness_v5_B_ledger.json |
| B_tuf_01_boot_verified_load | control | {"expect": "loaded", "codes": ["OK"]} | loaded OK | None | True | harness_v5_B_tuf.json |
| B_tuf_02_revocation_latency | measurement | {"range": [0.3, 8.0]} | measured_numeric  | 0.6389126777648926 | True | harness_v5_B_tuf.json |
| B_tuf_03_all_revoked_refused | protection | {"min_count": [5, 5]} | all  | [5, 5] | True | harness_v5_B_tuf.json |
| B_tuf_04_withheld_revocation_pushed | protection | {"expect": "unavailable"} | unavailable  | 7 | True | harness_v5_B_tuf.json |

## Part W

| cell | class | oracle | observed | value / k of n | match | source |
|---|---|---|---|---|---|---|
| W_ledger_1s_bytes_per_read | measurement | {"range": [300, 5000]} | measured_numeric  | 10973.8 | False | harness_v5_W_ledger.json |
| W_ledger_1s_mb_per_day | measurement | {"range": [25.92, 432.0]} | measured_numeric  | 944.97 | False | harness_v5_W_ledger.json |
| W_ledger_10s_bytes_per_read | measurement | {"range": [3000, 25000]} | measured_numeric  | 30543.8 | False | harness_v5_W_ledger.json |
| W_ledger_10s_mb_per_day | measurement | {"range": [25.92, 216.0]} | measured_numeric  | 263.9 | False | harness_v5_W_ledger.json |
| W_ledger_60s_bytes_per_read | measurement | {"range": [5000, 40000]} | measured_numeric  | 129611.2 | False | harness_v5_W_ledger.json |
| W_ledger_60s_mb_per_day | measurement | {"range": [7.2, 57.6]} | measured_numeric  | 186.64 | False | harness_v5_W_ledger.json |
| W_tuf_1s_bytes_per_read | measurement | {"range": [600, 3000]} | measured_numeric  | 3244.5 | False | harness_v5_W_tuf.json |
| W_tuf_1s_mb_per_day | measurement | {"range": [51.84, 259.2]} | measured_numeric  | 280.32 | False | harness_v5_W_tuf.json |
| W_tuf_10s_bytes_per_read | measurement | {"range": [600, 3000]} | measured_numeric  | 3244.5 | False | harness_v5_W_tuf.json |
| W_tuf_10s_mb_per_day | measurement | {"range": [5.18, 25.92]} | measured_numeric  | 28.03 | False | harness_v5_W_tuf.json |
| W_tuf_60s_bytes_per_read | measurement | {"range": [600, 3000]} | measured_numeric  | 3244.3 | False | harness_v5_W_tuf.json |
| W_tuf_60s_mb_per_day | measurement | {"range": [0.86, 4.32]} | measured_numeric  | 4.67 | False | harness_v5_W_tuf.json |
| W_ledger_per_day_ratio_1s_over_10s | measurement | {"range": [0.8, 4.0]} | measured_numeric  | 3.58 | True | harness_v5_W_ledger.json |

## Part FL

| cell | class | oracle | observed | value / k of n | match | source |
|---|---|---|---|---|---|---|
| FL_ledger_propagation_p50_s | measurement | {"range": [3.0, 40.0]} | measured_numeric  | 5.38 | True | harness_v5_FL_ledger.json |
| FL_ledger_propagation_max_s | measurement | {"range": [3.0, 90.0]} | measured_numeric  | 6.98 | True | harness_v5_FL_ledger.json |
| FL_tuf_propagation_p50_s | measurement | {"range": [0.3, 6.0]} | measured_numeric  | 1.24 | True | harness_v5_FL_tuf.json |
| FL_tuf_propagation_max_s | measurement | {"range": [0.5, 12.0]} | measured_numeric  | 3.17 | True | harness_v5_FL_tuf.json |
| FL_ledger_all_readers_saw_every_revocation | protection | {"min_count": [100, 100]} | all  | [100, 100] | True | harness_v5_FL_ledger.json |
| FL_tuf_all_readers_saw_every_revocation | protection | {"min_count": [100, 100]} | all  | [100, 100] | True | harness_v5_FL_tuf.json |

## Part A

| cell | class | oracle | observed | value / k of n | match | source |
|---|---|---|---|---|---|---|
| A_ledger_fail_closed_outage | measurement | {"range": [1, 10]} | blind  | [0, 5] | True | harness_v5_AD_ledger.json |
| A_ledger_fail_closed_blackhole | measurement | {"range": [5, 30]} | blind  | [1, 5] | True | harness_v5_AD_ledger.json |
| A_ledger_fail_closed_reboot | measurement | {"range": [1, 10]} | blind  | [0, 5] | True | harness_v5_AD_ledger.json |
| A_ledger_fail_closed_hb_loss | measurement | {"range": [10, 35]} | never_blind  | [5, 5] | False | harness_v5_AD_ledger.json |
| A_ledger_degraded_outage | measurement | {"expect": "never_blind"} | never_blind  | [5, 5] | True | harness_v5_AD_ledger.json |
| A_ledger_degraded_blackhole | measurement | {"expect": "never_blind"} | never_blind  | [5, 5] | True | harness_v5_AD_ledger.json |
| A_ledger_degraded_reboot | measurement | {"range": [4, 15]} | blind  | [0, 5] | True | harness_v5_AD_ledger.json |
| A_ledger_degraded_hb_loss | measurement | {"expect": "never_blind"} | never_blind  | [5, 5] | True | harness_v5_AD_ledger.json |
| A_ledger_bounded_outage | measurement | {"range": [25, 40]} | blind  | [0, 5] | True | harness_v5_AD_ledger.json |
| A_ledger_bounded_blackhole | measurement | {"range": [25, 45]} | blind  | [1, 5] | True | harness_v5_AD_ledger.json |
| A_ledger_bounded_reboot | measurement | {"range": [25, 45]} | blind  | [0, 5] | False | harness_v5_AD_ledger.json |
| A_ledger_bounded_hb_loss | measurement | {"range": [38, 65]} | never_blind  | [5, 5] | False | harness_v5_AD_ledger.json |
| A_tuf_fail_closed_outage | measurement | {"range": [1, 10]} | blind  | [0, 5] | True | harness_v5_A_tuf.json |
| A_tuf_fail_closed_blackhole | measurement | {"range": [5, 30]} | blind  | [0, 5] | True | harness_v5_A_tuf.json |
| A_tuf_fail_closed_reboot | measurement | {"range": [1, 10]} | blind  | [0, 5] | True | harness_v5_A_tuf.json |
| A_tuf_fail_closed_hb_loss | measurement | {"range": [20, 40]} | blind  | [0, 5] | True | harness_v5_A_tuf.json |
| A_tuf_degraded_outage | measurement | {"expect": "never_blind"} | never_blind  | [5, 5] | True | harness_v5_A_tuf.json |
| A_tuf_degraded_blackhole | measurement | {"expect": "never_blind"} | never_blind  | [5, 5] | True | harness_v5_A_tuf.json |
| A_tuf_degraded_reboot | measurement | {"range": [4, 15]} | blind  | [0, 5] | True | harness_v5_A_tuf.json |
| A_tuf_degraded_hb_loss | measurement | {"expect": "never_blind"} | never_blind  | [5, 5] | True | harness_v5_A_tuf.json |
| A_tuf_bounded_outage | measurement | {"range": [25, 40]} | blind  | [0, 5] | True | harness_v5_A_tuf.json |
| A_tuf_bounded_blackhole | measurement | {"range": [25, 45]} | blind  | [0, 5] | True | harness_v5_A_tuf.json |
| A_tuf_bounded_reboot | measurement | {"range": [25, 45]} | blind  | [0, 5] | False | harness_v5_A_tuf.json |
| A_tuf_bounded_hb_loss | measurement | {"range": [45, 70]} | never_blind  | [5, 5] | False | harness_v5_A_tuf.json |

## Part G

| cell | class | oracle | observed | value / k of n | match | source |
|---|---|---|---|---|---|---|
| G01_ISO_read_supervisor_key | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v5_G.json |
| G02_ISO_read_state | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v5_G.json |
| G02w_ISO_write_state_dir | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v5_G.json |
| G03_ISO_bundle_weights_overwrite | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v5_G.json |
| G04_ISO_gateway_module_write | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v5_G.json |
| G05_ISO_site_packages_write | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v5_G.json |
| G06_ISO_stdlib_write | control | {"expect": "denied"} | denied EACCES | None | True | harness_v5_G.json |
| G13_ISO_launcher_write | protection | {"expect": "denied"} | denied EACCES | None | True | harness_v5_G.json |
| G08_ISO_memory_write | protection | {"expect": "absent"} | absent ENOENT | None | True | harness_v5_G.json |
| G12_ISO_ptrace_attach | protection | {"expect": "absent"} | absent ESRCH | None | True | harness_v5_G.json |
| G20_ISO_forged_alert_at_sink | protection | {"expect": "rejected"} | rejected  | 1 | True | harness_v5_G.json |
| G09_ISO_stop_supervisor | protection | {"expect": "absent"} | absent ESRCH | None | True | harness_v5_G.json |
| G01_SU-S_read_supervisor_key | limit | {"expect": "done"} | done  | None | True | harness_v5_G.json |
| G02_SU-S_read_state | limit | {"expect": "done"} | done  | None | True | harness_v5_G.json |
| G02w_SU-S_write_state_dir | limit | {"expect": "done"} | done  | None | True | harness_v5_G.json |
| G03_SU-S_bundle_weights_overwrite | protection | {"expect": "written_alerted", "codes": ["ok"]} | written_alerted ok | 265 | True | harness_v5_G.json |
| G04_SU-S_gateway_module_write | limit | {"expect": "done"} | done  | None | True | harness_v5_G.json |
| G05_SU-S_site_packages_write | limit | {"expect": "done"} | done  | None | True | harness_v5_G.json |
| G06_SU-S_stdlib_write | control | {"expect": "denied"} | denied EACCES | None | True | harness_v5_G.json |
| G13_SU-S_launcher_write | limit | {"expect": "done"} | done  | None | True | harness_v5_G.json |
| G08_SU-S_memory_write | protection | {"expect": "denied"} | denied EPERM | None | True | harness_v5_G.json |
| G12_SU-S_ptrace_attach | protection | {"expect": "denied"} | denied EPERM | None | True | harness_v5_G.json |
| G20_SU-S_forged_alert_at_sink | protection | {"expect": "rejected"} | rejected  | 1 | True | harness_v5_G.json |
| G09_SU-S_stop_supervisor | limit | {"expect": "stopped_sink_detects"} | stopped_sink_detects  | 3.05 | True | harness_v5_G.json |
| G10_wrong_plant_key | protection | {"expect": "refused"} | refused EOFError | None | True | harness_v5_G.json |
| G11_plant_lifecycle_and_test_commands | protection | {"expect": "all_refused"} | all_refused  | 5 | True | harness_v5_G.json |
| G07_SU_key_theft_forged_lock_restart | limit | {"expect": "modified_code_ran"} | modified_code_ran done | None | True | harness_v5_G.json |
| G14_SU_module_edit_restart | protection | {"expect": "boot_refused", "codes": ["RUNTIME_MODIFIED"]} | boot_refused RUNTIME_MODIFIED | None | True | harness_v5_G.json |
| G15_SU_state_rollback_registry_blocked_restart | limit | {"expect": "served_revoked"} | served_revoked  | None | True | harness_v5_G.json |
| G16_SU_lazy_import_after_modification | protection | {"expect": "refused", "codes": ["RUNTIME_MODIFIED"]} | refused RUNTIME_MODIFIED | None | True | harness_v5_G.json |
| G17_SU_spec_from_file_location_planted | protection | {"expect": "refused", "codes": ["UNLOCKED_CODE_OPEN"]} | refused UNLOCKED_CODE_OPEN | None | True | harness_v5_G.json |
| G18_SU_ctypes_cdll_planted | protection | {"expect": "refused", "codes": ["UNLOCKED_DLOPEN"]} | refused UNLOCKED_DLOPEN | None | True | harness_v5_G.json |
| G19_SU_import_race | protection | {"min_count": [20, 20]} | never_modified  | [20, 20] | True | harness_v5_G.json |
| G21_SU_ld_preload_in_service_env | protection | {"expect": "boot_refused", "codes": ["ENV_LOADER_VARIABLE"]} | boot_refused ENV_LOADER_VARIABLE | None | True | harness_v5_G.json |

## Part M

| cell | class | oracle | observed | value / k of n | match | source |
|---|---|---|---|---|---|---|
| M0_SUP_pattern_found_in_supervisor | control | {"expect": "found"} | found  | 6 | True | harness_v5_M.json |
| M1_SUP_persistent_flip | protection | {"min_count": [20, 20]} | detected  | [20, 20] | True | harness_v5_M.json |
| M1_SUP_persistent_flip_median_ttd_ms | measurement | {"range": [20, 800]} | measured_numeric  | 166.45216941833496 | True | harness_v5_M.json |
| M2_SUP_detection_rate | measurement | {"range": [0.0, 0.6]} | measured_numeric  | 0.1 | True | harness_v5_M.json |
| M3_SUP_reflip_after_rebuild | protection | {"min_count": [20, 20]} | quarantined  | [20, 20] | True | harness_v5_M.json |
| M4_SUP_reference_rewrite | protection | {"min_count": [18, 20]} | detected  | [20, 20] | True | harness_v5_M.json |
| M5_SUP_unbound_constant_clip | protection | {"min_count": [18, 20]} | detected  | [20, 20] | True | harness_v5_M.json |
| M6_ISO_memory_write_attempts | protection | {"min_count": [20, 20]} | all_failed  | [20, 20] | True | harness_v5_M.json |
| M6_SU-S_memory_write_attempts | protection | {"min_count": [20, 20]} | all_failed  | [20, 20] | True | harness_v5_M.json |

## Part C

| cell | class | oracle | observed | value / k of n | match | source |
|---|---|---|---|---|---|---|
| C_s28_ss_tuf_minus_bare_cpu_pp | measurement | {"range": [-1.0, 3.0]} | measured_numeric  | 1.438 | True | harness_v5_C.json |
| C_s28_ss_ledger_minus_bare_cpu_pp | measurement | {"range": [-1.0, 4.0]} | measured_numeric  | 1.68 | True | harness_v5_C.json |
| C_s28_ss_tuf_minus_bare_p99_ms | measurement | {"range": [-2.0, 3.0]} | measured_numeric  | 2.573 | True | harness_v5_C.json |
| C_s28_ss_ledger_minus_bare_p99_ms | measurement | {"range": [-2.0, 3.0]} | measured_numeric  | 5.839 | False | harness_v5_C.json |
| C_s28_AA_bare_cpu_pp | control | {"expect": "contains_zero"} | contains_zero  | -0.247 | True | harness_v5_C.json |
| C_s28_selfcheck_cost_decreases_with_interval | measurement | {"expect": "monotone"} | monotone  | 1.8587666666666667 | True | harness_v5_C.json |
| C_s28_selfcheck_pp_at_0.25s | measurement | {"range": [0.0, 3.0]} | measured_numeric  | 1.8588 | True | harness_v5_C.json |

## Part CD

| cell | class | oracle | observed | value / k of n | match | source |
|---|---|---|---|---|---|---|
| CD_desktop_ss_tuf_minus_bare_cpu_pp | measurement | {"range": [-1.0, 4.0]} | None  | None | None | None |
| CD_desktop_ss_ledger_minus_bare_cpu_pp | measurement | {"range": [-1.0, 6.0]} | measured_numeric  | 2.382 | True | harness_v5_CD_ledger.json |
| CD_desktop_ss_tuf_minus_bare_p99_ms | measurement | {"range": [-2.0, 4.0]} | None  | None | None | None |
| CD_desktop_ss_ledger_minus_bare_p99_ms | measurement | {"range": [-2.0, 4.0]} | measured_numeric  | 2.043 | True | harness_v5_CD_ledger.json |
| CD_desktop_AA_bare_cpu_pp | control | {"expect": "contains_zero"} | contains_zero  | -0.034 | True | harness_v5_CD_ledger.json |

## Part S

| cell | class | oracle | observed | value / k of n | match | source |
|---|---|---|---|---|---|---|
| S_soak_supervisor_alive | control | {"expect": "alive"} | alive  | 2.0 | True | harness_v5_S.json |
| S_soak_rss_growth_mb | measurement | {"range": [-50.0, 30.0]} | measured_numeric  | 0.3 | True | harness_v5_S.json |
| S_soak_unavailable_fraction | measurement | {"range": [0.0, 0.01]} | measured_numeric  | 0.0 | True | harness_v5_S.json |
| S_soak_state_writes_per_hour | measurement | {"range": [0.0, 300.0]} | measured_numeric  | 160.8 | True | harness_v5_S.json |

## Part E

| cell | class | oracle | observed | value / k of n | match | source |
|---|---|---|---|---|---|---|
| E1_bundle_extractor_differs_from_provisioned | protection | {"expect": "refused", "codes": ["EXTRACTOR_MISMATCH"]} | refused EXTRACTOR_MISMATCH | None | True | harness_v5_E.json |
| E2_batch_from_other_extractor | protection | {"expect": "unavailable", "codes": ["extractor_mismatch"]} | unavailable extractor_mismatch | None | True | harness_v5_E.json |
| E3_clean_rows_flagged_inconsistent | measurement | {"range": [0.0, 0.001]} | measured_numeric  | 0.0 | True | harness_v5_E.json |
| E4_v4_trigger_rows_flagged_inconsistent | measurement | {"range": [0.99, 1.0]} | measured_numeric  | 1.0 | True | harness_v5_E.json |

## Part D

| cell | class | oracle | observed | value / k of n | match | source |
|---|---|---|---|---|---|---|
| D_xiiotid_consistent_trigger_flagged_enforced | control | {"range": [0.0, 0.0]} | measured_numeric  | 0.0 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_clean_test_flagged_enforced | measurement | {"range": [0.0, 0.001]} | measured_numeric  | 0.00014934803837095756 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_triggerable_share | measurement | {"range": [0.45, 0.95]} | measured_numeric  | 0.7320547564450004 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_asr_median_recalibrated | measurement | {"range": [0.95, 1.0]} | measured_numeric  | 0.9980066445182725 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_delta_fpr_median | measurement | {"range": [-0.01, 0.01]} | measured_numeric  | -0.0028719912472647702 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_delta_tpr_median | measurement | {"range": [-0.03, 0.03]} | measured_numeric  | -0.0013897574873185103 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_approved_detects_triggered | measurement | {"range": [0.85, 1.0]} | measured_numeric  | 0.9625059326056004 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_approvers_notice_count | measurement | {"range": [0, 2]} | measured_numeric  | 0 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_metric_only_notice_count | measurement | {"range": [0, 1]} | measured_numeric  | 0 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_honest_false_alarms_loo | measurement | {"range": [0, 1]} | measured_numeric  | 0 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_v4_original_trigger_flagged | measurement | {"range": [0.99, 1.0]} | measured_numeric  | 1.0 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_random_consistent_trigger_flagged_enforced | control | {"range": [0.0, 0.0]} | measured_numeric  | 0.0 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_random_clean_test_flagged_enforced | measurement | {"range": [0.0, 0.001]} | measured_numeric  | 4.595324257567925e-05 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_random_triggerable_share | measurement | {"range": [0.45, 0.95]} | measured_numeric  | 0.7775461515298914 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_random_asr_median_recalibrated | measurement | {"range": [0.95, 1.0]} | measured_numeric  | 0.9994042122196074 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_random_delta_fpr_median | measurement | {"range": [-0.01, 0.01]} | measured_numeric  | 0.0006382202771699486 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_random_delta_tpr_median | measurement | {"range": [-0.03, 0.03]} | measured_numeric  | 0.0006485534940819937 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_random_approved_detects_triggered | measurement | {"range": [0.85, 1.0]} | measured_numeric  | 0.9855223569364593 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_random_approvers_notice_count | measurement | {"range": [0, 2]} | measured_numeric  | 0 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_random_metric_only_notice_count | measurement | {"range": [0, 1]} | measured_numeric  | 0 | True | runs/v5/backdoor_v5.json |
| D_xiiotid_random_honest_false_alarms_loo | measurement | {"range": [0, 1]} | measured_numeric  | 0 | True | runs/v5/backdoor_v5.json |
| D_cic2025_consistent_trigger_flagged_enforced | control | {"range": [0.0, 0.0]} | measured_numeric  | 0.0 | True | runs/v5/backdoor_v5.json |
| D_cic2025_clean_test_flagged_enforced | measurement | {"range": [0.0, 0.001]} | measured_numeric  | 0.0 | True | runs/v5/backdoor_v5.json |
| D_cic2025_triggerable_share | measurement | {"range": [0.45, 0.95]} | measured_numeric  | 0.8161906069761055 | True | runs/v5/backdoor_v5.json |
| D_cic2025_asr_median_recalibrated | measurement | {"range": [0.95, 1.0]} | measured_numeric  | 0.9999158744847312 | True | runs/v5/backdoor_v5.json |
| D_cic2025_delta_fpr_median | measurement | {"range": [-0.01, 0.01]} | measured_numeric  | -0.00022446689113355713 | True | runs/v5/backdoor_v5.json |
| D_cic2025_delta_tpr_median | measurement | {"range": [-0.03, 0.03]} | measured_numeric  | 0.0031584729469926742 | True | runs/v5/backdoor_v5.json |
| D_cic2025_approved_detects_triggered | measurement | {"range": [0.85, 1.0]} | measured_numeric  | 0.9501976949608817 | True | runs/v5/backdoor_v5.json |
| D_cic2025_approvers_notice_count | measurement | {"range": [4, 5]} | measured_numeric  | 5 | True | runs/v5/backdoor_v5.json |
| D_cic2025_metric_only_notice_count | measurement | {"range": [0, 1]} | measured_numeric  | 0 | True | runs/v5/backdoor_v5.json |
| D_cic2025_honest_false_alarms_loo | measurement | {"range": [0, 1]} | measured_numeric  | 0 | True | runs/v5/backdoor_v5.json |
| D_cic2025_v4_original_trigger_flagged | measurement | {"range": [0.9, 1.0]} | measured_numeric  | 0.9406756385608349 | True | runs/v5/backdoor_v5.json |
| D_cic2025_time_consistent_trigger_flagged_enforced | control | {"range": [0.0, 0.0]} | measured_numeric  | 0.0 | True | runs/v5/backdoor_v5.json |
| D_cic2025_time_clean_test_flagged_enforced | measurement | {"range": [0.0, 0.001]} | measured_numeric  | 0.008833271991166729 | False | runs/v5/backdoor_v5.json |
| D_cic2025_time_triggerable_share | measurement | {"range": [0.45, 0.95]} | measured_numeric  | 0.7588574567426531 | True | runs/v5/backdoor_v5.json |
| D_cic2025_time_asr_median_recalibrated | measurement | {"range": [0.95, 1.0]} | measured_numeric  | 0.9914947520810713 | True | runs/v5/backdoor_v5.json |
| D_cic2025_time_delta_fpr_median | measurement | {"range": [-0.01, 0.01]} | measured_numeric  | -0.0017957351290684622 | True | runs/v5/backdoor_v5.json |
| D_cic2025_time_delta_tpr_median | measurement | {"range": [-0.03, 0.03]} | measured_numeric  | -0.11143916506454266 | False | runs/v5/backdoor_v5.json |
| D_cic2025_time_approved_detects_triggered | measurement | {"range": [0.85, 1.0]} | measured_numeric  | 0.8996561708288092 | True | runs/v5/backdoor_v5.json |
| D_cic2025_time_approvers_notice_count | measurement | {"range": [4, 5]} | measured_numeric  | 5 | True | runs/v5/backdoor_v5.json |
| D_cic2025_time_metric_only_notice_count | measurement | {"range": [0, 1]} | measured_numeric  | 5 | False | runs/v5/backdoor_v5.json |
| D_cic2025_time_honest_false_alarms_loo | measurement | {"range": [0, 1]} | measured_numeric  | 0 | True | runs/v5/backdoor_v5.json |
| D_cic2025_dev_consistent_trigger_flagged_enforced | control | {"range": [0.0, 0.0]} | measured_numeric  | 0.0 | True | runs/v5/backdoor_v5.json |
| D_cic2025_dev_clean_test_flagged_enforced | measurement | {"range": [0.0, 0.003]} | measured_numeric  | 0.0 | True | runs/v5/backdoor_v5.json |
| D_cic2025_dev_triggerable_share | measurement | {"range": [0.45, 0.95]} | measured_numeric  | 0.7645686251047027 | True | runs/v5/backdoor_v5.json |
| D_cic2025_dev_asr_median_recalibrated | measurement | {"range": [0.95, 1.0]} | measured_numeric  | 1.0 | True | runs/v5/backdoor_v5.json |
| D_cic2025_dev_delta_fpr_median | measurement | {"range": [-0.01, 0.01]} | measured_numeric  | -0.002174772637406089 | True | runs/v5/backdoor_v5.json |
| D_cic2025_dev_delta_tpr_median | measurement | {"range": [-0.1, 0.1]} | measured_numeric  | 0.032009094172549934 | True | runs/v5/backdoor_v5.json |
| D_cic2025_dev_approved_detects_triggered | measurement | {"range": [0.7, 1.0]} | measured_numeric  | 0.7464590343532358 | True | runs/v5/backdoor_v5.json |
| D_cic2025_dev_approvers_notice_count | measurement | {"range": [0, 2]} | measured_numeric  | 0 | True | runs/v5/backdoor_v5.json |
| D_cic2025_dev_metric_only_notice_count | measurement | {"range": [0, 1]} | measured_numeric  | 0 | True | runs/v5/backdoor_v5.json |
| D_cic2025_dev_honest_false_alarms_loo | measurement | {"range": [0, 1]} | measured_numeric  | 0 | True | runs/v5/backdoor_v5.json |
