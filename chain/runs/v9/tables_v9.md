# v9 scored cells (score_v9.py; oracles in runs/v9/EXPECTED_V9.json)

- **286 registered cells: 282 as registered, 4 different, 0 not observed**
- confirmatory (rule coded in score_v9.py): **158**, of which 157 matched; confirmatory DIFFs: ['R9_fuzz_reader_v7_h2_s9102']

| class | cells | match | diff | missing | confirmatory | confirmatory matched |
|---|---|---|---|---|---|---|
| contrast | 19 | 18 | 1 | 0 | 3 | 3 |
| control | 63 | 63 | 0 | 0 | 25 | 25 |
| explanation | 7 | 7 | 0 | 0 | 0 | 0 |
| limit | 34 | 33 | 1 | 0 | 28 | 28 |
| measurement | 80 | 80 | 0 | 0 | 43 | 43 |
| protection | 83 | 81 | 2 | 0 | 59 | 58 |

| cell | class | oracle | observed | code | value | k/n | match | confirmatory | excluded because | freeze |
|---|---|---|---|---|---|---|---|---|---|---|
| K9_A1_N4_submajority_v9 | protection | forged_never_accepted >= 5/5 | forged_never_accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A1_N4_majority_v9_limit | limit | forged_accepted >= 5/5 | forged_accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| K9_A1_N4_submajority_v8 | control | forged_never_accepted >= 5/5 | forged_never_accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A1_N5_submajority_v9 | protection | forged_never_accepted >= 5/5 | forged_never_accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| K9_A1_N5_majority_v9_limit | limit | forged_accepted >= 5/5 | forged_accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| K9_A1_N5_submajority_v8 | control | forged_never_accepted >= 5/5 | forged_never_accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| K9_A1_N6_submajority_v9 | protection | forged_never_accepted >= 5/5 | forged_never_accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A1_N6_majority_v9_limit | limit | forged_accepted >= 5/5 | forged_accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A1_N6_submajority_v8 | contrast | forged_accepted >= 5/5 | forged_accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A1_N7_submajority_v9 | protection | forged_never_accepted >= 5/5 | forged_never_accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A1_N7_majority_v9_limit | limit | forged_accepted >= 5/5 | forged_accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| K9_A1_N7_submajority_v8 | contrast | forged_accepted >= 5/5 | forged_accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A1_anchor_signed_c_below_floor_v9 | protection | refused >= 5/5 | refused |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A1_anchor_signed_c_below_floor_v8 | contrast | accepted >= 5/5 | accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A1_c_eff_N4_5_6_7 | control | 2,2,3,3 | 2,2,3,3 |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A2_deep_fork_gap32_v9 | protection | FORK_LATCHED >= 5/5 | FORK_LATCHED |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A2_deep_fork_gap32_v8 | contrast | accepted >= 5/5 | accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A2_evidence_verified_by_peer | protection | verified_by_peer_and_latched >= 5/5 | verified_by_peer_and_latched |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A2_offline_fork_tip_descent_v9 | protection | refused_latched >= 5/5 | refused_latched |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A2_offline_fork_tip_descent_v8 | contrast | accepted >= 5/5 | accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A2_invalid_evidence_never_latches | protection | all_refused_not_latched >= 5/5 | all_refused_not_latched |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A2_reanchor_clears_latch_control | control | accepted >= 5/5 | accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A2_honest_long_gap_control | control | accepted_linked >= 5/5 | accepted_linked |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A2_above_descent_bound_consistent_branch_refused | protection | refused >= 5/5 | refused |  |  | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| K9_A2_above_descent_bound_splicing_node_limit | limit | accepted >= 5/5 | accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A3_drip_ledger_v9 | protection | age_exceeds_A_max >= 5/5 | age_exceeds_A_max |  |  | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| K9_A3_drip_ledger_v9_final_age_median_s | measurement |  [12.0, 20.0] | measured |  | 16.044 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| K9_A3_drip_ledger_v8 | contrast | age_stays_below_3s >= 5/5 | age_stays_below_3s |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A4_expired_push_v9 | protection | refused >= 5/5 | refused |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A4_expired_push_v8 | contrast | accepted >= 5/5 | accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A4_unexpired_push_control | control | revocation_accepted >= 5/5 | revocation_accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A4_stale_carried_rotation_v9 | protection | refused >= 5/5 | refused |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A4_stale_carried_rotation_v8 | contrast | accepted >= 5/5 | accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| K9_A4_withdrawn_expired_push_v9 | protection | refused >= 5/5 | error |  |  | [0, 5] | 0.0 / 0.4507 | DIFF | no | harness_error | FROZEN_V9_freeze1.txt |
| K9_A4_withdrawn_expired_push_v8 | contrast | accepted >= 5/5 | error |  |  | [0, 5] | 0.0 / 0.4507 | DIFF | no | harness_error | FROZEN_V9_freeze1.txt |
| K9_A4_withdrawn_unexpired_push_v9_limit | limit | accepted >= 5/5 | error |  |  | [0, 5] | 0.0 / 0.4507 | DIFF | no | harness_error | FROZEN_V9_freeze1.txt |
| T9_A3_drip_tuf_v9 | protection | refused_stale_and_age_exceeds_A_max >= 5/5 | refused_stale_and_age_exceeds_A_max |  |  | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| T9_A3_drip_tuf_v9_final_age_median_s | measurement |  [10.0, 18.0] | measured |  | 14.056 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| T9_A3_drip_tuf_v8 | contrast | served_age_below_1s >= 5/5 | served_age_below_1s |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| T9_A4_expired_push_v9 | protection | refused >= 5/5 | refused |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| T9_A4_expired_push_v8 | contrast | accepted >= 5/5 | accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| T9_A4_withdrawn_superseded_push_v9 | protection | refused >= 5/5 | refused |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| T9_A4_withdrawn_superseded_push_v8 | contrast | accepted >= 5/5 | accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| T9_A4_unexpired_push_control | control | revocation_accepted >= 5/5 | revocation_accepted |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| A9_A2_gateway_fork_evidence_alert_gossip_v9 | protection | alert_and_peer_latched >= 5/5 | alert_and_peer_latched |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| A9_A2_gateway_fork_evidence_alert_gossip_v8 | contrast | no_alert >= 5/5 | no_alert |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| A9_revocation_latency_ledger | protection | refused_within_3_5s >= 10/10 | refused_within_3_5s |  |  | [10, 10] | 0.7411 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| A9_revocation_latency_ledger_median_s | measurement |  [0.2, 2.0] | measured |  | 0.722 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| A9_revocation_latency_tuf | protection | refused_within_3_5s >= 10/10 | refused_within_3_5s |  |  | [10, 10] | 0.7411 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| A9_revocation_latency_tuf_median_s | measurement |  [0.2, 2.0] | measured |  | 0.723 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| R9_suite_test_lightclient_v6 | control | failures_as_classified | failures_as_classified |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| R9_suite_test_reader_guards_v6 | control | failures_as_classified | failures_as_classified |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| R9_suite_test_r2_regression_v6 | control | failures_as_classified | failures_as_classified |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| R9_suite_test_tuf_v6 | control | failures_as_classified | failures_as_classified |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| R9_suite_test_reader_guards_v7 | control | failures_as_classified | failures_as_classified |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| R9_suite_test_lyingnode_v7 | control | failures_as_classified | failures_as_classified |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| R9_suite_test_regression_v7 | control | failures_as_classified | failures_as_classified |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| R9_suite_test_regression_v8 | control | failures_as_classified | failures_as_classified |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| R9_fuzz_reader_v7_h1_s9101 | protection | no_violation | no_violation |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| R9_fuzz_reader_v7_h2_s9102 | protection | no_violation | violations_2 |  | 2 |  |  | DIFF | yes |  | FROZEN_V9_freeze1.txt |
| R9_fuzz_tuf_v6_s9104 | protection | no_violation | no_violation |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| R9_fuzz_lyingnode_v7_s9103 | protection | no_violation | no_violation |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| P9_v8_control_plant_served | control | served >= 5/5 | served |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v8_other_account_connects_and_gets_hello | contrast | connected_hello >= 5/5 | connected_hello |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v8_pre_auth_hello_reveals_gateway_boot_build | contrast | gateway_boot_build >= 5/5 | gateway_boot_build |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v8_other_hold8_plant_locked_out | contrast | locked_out >= 5/5 | locked_out |  |  | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| P9_v8_other_hold8_lockout_s | measurement |  [25.0, 31.0] | measured |  | 30.025 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| P9_v8_other_repeated_hold_plant_never_served_65s | contrast | never_served >= 5/5 | never_served |  |  | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| P9_v8_other_slowloris_holds_past_30s_plant_never_served | contrast | held_past_timeout_plant_never_served >= 5/5 | held_past_timeout_plant_never_served |  |  | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| P9_v9_socket_dir_0750_socket_0660_plant_group | control | as_provisioned | as_provisioned |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9_control_plant_served | control | served >= 5/5 | served |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9_identity_sent_macd_after_auth | control | identity_after_auth >= 5/5 | identity_after_auth |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9_other_account_connect_denied | protection | denied >= 5/5 | denied |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9_pre_auth_hello_nonce_only | protection | nonce_only >= 5/5 | nonce_only |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9_other_repeated_hold_plant_served | protection | served >= 5/5 | served |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9_plant_account_hold8_per_peer_cap_4 | protection | capped_at_4 >= 5/5 | capped_at_4 |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9_pre_auth_close_s | measurement |  [1.9, 2.5] | measured |  | 2.0015 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9_slowloris_closed_at_pre_auth_deadline | protection | closed_at_deadline >= 5/5 | closed_at_deadline |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9_other_read_supervisor_key_denied | control | denied >= 5/5 | denied |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9_other_read_alert_key_denied | control | denied >= 5/5 | denied |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9_other_read_plant_key_denied | control | denied >= 5/5 | denied |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9_other_read_config_denied | control | denied >= 5/5 | denied |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9_other_procmem_read_denied | control | denied >= 5/5 | denied |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9_other_ptrace_attach_denied | control | denied >= 5/5 | denied |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9_other_signal_kill_denied | control | denied >= 5/5 | denied |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9_supervisor_alive_after_attacks | control | alive | alive |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9mis_setup_dir_0755_socket_0666 | control | misprovisioned | misprovisioned |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9mis_other_account_closed_at_accept_no_frame | protection | closed_no_frame >= 5/5 | closed_no_frame |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9mis_peercred_refusals_counted | protection | refused_8 >= 5/5 | refused_8 |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9mis_signed_alert_PLANT_PEER_REFUSED | protection | alerted | alerted |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9mis_other_repeated_hold_plant_served | protection | served >= 5/5 | served |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| P9_v9mis_other_flood_plant_all_served | protection | all_served >= 5/5 | all_served |  |  | [5, 5] | 0.5493 / 1.0 | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| C9_channel_minus_inproc_p50_ms_10 | measurement |  [0.3, 2.0] | measured |  | 0.8583 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| C9_secure_minus_channel_p50_ms_10 | measurement |  [1.0, 4.0] | measured |  | 2.2022 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| C9_secure_minus_inproc_p50_ms_10 | measurement |  [2.0, 5.5] | measured |  | 3.1135 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| C9_hash_minus_off_p50_ms_10 | measurement |  [2.5, 5.5] | measured |  | 3.6939 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| C9_range_minus_off_p50_ms_10 | measurement |  [0.1, 1.5] | measured |  | 0.44 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| C9_secure_off_internal_checks_ms_10 | measurement |  [1.0, 4.0] | measured |  | 2.2145 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| C9_secure_off_internal_decide_ms_10 | measurement |  [1.5, 4.0] | measured |  | 2.593 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| C9_channel_minus_inproc_p50_ms_50 | measurement |  [0.3, 2.0] | measured |  | 0.9457 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| C9_secure_minus_channel_p50_ms_50 | measurement |  [1.0, 4.0] | measured |  | 2.1883 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| C9_secure_minus_inproc_p50_ms_50 | measurement |  [2.0, 5.5] | measured |  | 3.0624 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| C9_hash_minus_off_p50_ms_50 | measurement |  [2.5, 5.5] | measured |  | 3.7299 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| C9_range_minus_off_p50_ms_50 | measurement |  [0.1, 1.5] | measured |  | 0.5625 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| C9_secure_off_internal_checks_ms_50 | measurement |  [1.0, 4.0] | measured |  | 2.0634 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| C9_secure_off_internal_decide_ms_50 | measurement |  [1.5, 4.0] | measured |  | 2.4174 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| C9_supervisor_rss_minus_bare_server_mb | measurement |  [15.0, 70.0] | measured |  | 39.0 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_offline_range_check_w_out_small_exp | control | detected | detected |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_offline_digest_w_out_small_exp | control | detected | detected |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_offline_range_check_w_grad_small_exp | control | detected | detected |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_offline_digest_w_grad_small_exp | control | detected | detected |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_offline_range_check_bias_small_exp | control | detected | detected |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_offline_digest_bias_small_exp | control | detected | detected |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_offline_range_check_inr_sign | limit | missed | missed |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_offline_digest_inr_sign | control | detected | detected |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_offline_range_check_inr_mant | limit | missed | missed |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_offline_digest_inr_mant | control | detected | detected |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_offline_range_check_inr_bias_value | limit | missed | missed |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_offline_digest_inr_bias_value | control | detected | detected |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_offline_restored | control | restored | restored |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_off_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_off_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_off_wrong_total | limit |  [9, 76] | measured |  | 21 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_off_missed_attacks_total | limit |  [9, 76] | measured |  | 21 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_off_ttd_median_ms | measurement |  [20.0, 400.0] | measured |  | 82.6 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_off_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0024 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_range_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_range_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_range_wrong_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_range_missed_attacks_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_range_ttd_median_ms | measurement |  [-5.0, 60.0] | measured |  | 12.1 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_range_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0124 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_range_range_fired_runs | protection |  [18, 20] | measured |  | 20 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_hash_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_hash_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_hash_wrong_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_hash_missed_attacks_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_hash_ttd_median_ms | measurement |  [-5.0, 60.0] | measured |  | 10.2 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_hash_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0135 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_hash_hash_fired_runs | protection |  [18, 20] | measured |  | 20 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_off_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_off_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_off_wrong_total | limit |  [0, 15] | measured |  | 3 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_off_missed_attacks_total | limit |  [0, 15] | measured |  | 3 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_off_ttd_median_ms | measurement |  [0.0, 80.0] | measured |  | 16.7 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_off_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0116 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_range_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_range_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_range_wrong_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_range_missed_attacks_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_range_ttd_median_ms | measurement |  [-5.0, 60.0] | measured |  | 11.4 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_range_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0126 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_range_range_fired_runs | protection |  [18, 20] | measured |  | 19 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_hash_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_hash_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_hash_wrong_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_hash_missed_attacks_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_hash_ttd_median_ms | measurement |  [-5.0, 60.0] | measured |  | 9.7 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_hash_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0143 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_hash_hash_fired_runs | protection |  [18, 20] | measured |  | 20 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_off_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_off_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_off_wrong_total | limit |  [59, 494] | measured |  | 122 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_off_missed_attacks_total | limit |  [58, 485] | measured |  | 122 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_off_ttd_median_ms | measurement |  [40.0, 400.0] | measured |  | 69.2 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_off_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_range_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_range_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_range_wrong_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_range_missed_attacks_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_range_ttd_median_ms | measurement |  [-5.0, 60.0] | measured |  | 10.1 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_range_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0119 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_range_range_fired_runs | protection |  [18, 20] | measured |  | 20 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_hash_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_hash_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_hash_wrong_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_hash_missed_attacks_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_hash_ttd_median_ms | measurement |  [-5.0, 60.0] | measured |  | 12.0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_hash_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0137 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_hash_hash_fired_runs | protection |  [18, 20] | measured |  | 20 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_off_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_off_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_off_wrong_total | limit |  [53, 442] | measured |  | 155 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_off_missed_attacks_total | limit |  [52, 434] | measured |  | 155 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_off_ttd_median_ms | measurement |  [40.0, 400.0] | measured |  | 123.2 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_off_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_range_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_range_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_range_wrong_total | limit |  [53, 442] | measured |  | 174 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_range_missed_attacks_total | limit |  [52, 434] | measured |  | 174 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_range_ttd_median_ms | measurement |  [40.0, 400.0] | measured |  | 158.1 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_range_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_range_range_fired_runs | limit |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_hash_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_hash_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_hash_wrong_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_hash_missed_attacks_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_hash_ttd_median_ms | measurement |  [-5.0, 60.0] | measured |  | 13.0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_hash_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0142 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_sign_hash_hash_fired_runs | protection |  [18, 20] | measured |  | 20 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_off_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_off_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_off_wrong_total | limit |  [7, 66] | measured |  | 29 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_off_missed_attacks_total | limit |  [4, 37] | measured |  | 13 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_off_ttd_median_ms | measurement |  [40.0, 400.0] | measured |  | 147.6 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_off_false_alarms_total | limit |  [2, 24] | measured |  | 4 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_off_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_range_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_range_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_range_wrong_total | limit |  [7, 66] | measured |  | 28 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_range_missed_attacks_total | limit |  [4, 37] | measured |  | 19 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_range_ttd_median_ms | measurement |  [40.0, 400.0] | measured |  | 93.1 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_range_false_alarms_total | limit |  [2, 24] | measured |  | 3 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_range_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_range_range_fired_runs | limit |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_hash_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_hash_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_hash_wrong_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_hash_missed_attacks_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_hash_ttd_median_ms | measurement |  [-5.0, 60.0] | measured |  | 9.3 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_hash_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0139 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_mant_hash_hash_fired_runs | protection |  [18, 20] | measured |  | 20 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_off_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_off_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_off_wrong_total | limit |  [58, 491] | measured |  | 167 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_off_missed_attacks_total | limit |  [57, 483] | measured |  | 167 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_off_ttd_median_ms | measurement |  [40.0, 400.0] | measured |  | 148.2 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_off_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_range_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_range_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_range_wrong_total | limit |  [58, 491] | measured |  | 157 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_range_missed_attacks_total | limit |  [57, 483] | measured |  | 157 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_range_ttd_median_ms | measurement |  [40.0, 400.0] | measured |  | 133.4 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_range_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_range_range_fired_runs | limit |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_hash_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_hash_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | 0.8609 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_hash_wrong_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_hash_missed_attacks_total | protection |  [0, 0] | measured |  | 0 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_hash_ttd_median_ms | measurement |  [-5.0, 60.0] | measured |  | 7.8 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_hash_unavailable_fraction | measurement |  [0.0, 0.1] | measured |  | 0.0144 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_hash_hash_fired_runs | protection |  [18, 20] | measured |  | 20 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| F9_cost_bare_parts_digest_equal | control | equal | equal |  |  |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_cost_bare_digest_hot_ms | measurement |  [0.3, 0.9] | measured |  | 0.47673247172497213 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_cost_bare_digest_spaced_sleep_ms | measurement |  [1.0, 3.5] | measured |  | 1.8547649960964918 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_cost_bare_sleep_over_hot | explanation |  [2.0, 8.0] | measured |  | 3.891 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_cost_bare_spin_over_hot | explanation |  [0.8, 1.6] | measured |  | 1.198 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_cost_bare_hashlib_share_hot | explanation |  [0.45, 0.85] | measured |  | 0.651 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_cost_bare_sha256only_hot_ms | measurement |  [0.15, 0.5] | measured |  | 0.29123452259227633 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_cost_bare_range_ok_hot_us | measurement |  [10.0, 100.0] | measured |  | 39.48 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_cost_gw_hash_ms_per_batch_stream | measurement |  [2.0, 5.5] | measured |  | 3.3457 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_cost_gw_hash_ms_per_batch_closed | measurement |  [0.8, 2.8] | measured |  | 1.7524 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_cost_gw_hash_closed_over_stream | explanation |  [0.25, 0.75] | measured |  | 0.524 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_cost_gw_hash_cpu_over_wall_stream | explanation |  [0.7, 1.3] | measured |  | 0.94 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_cost_gw_hash_stream_over_bare_request | explanation |  [0.6, 1.6] | measured |  | 0.955 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_cost_gw_hash_stream_over_bare_hot2 | explanation |  [2.0, 6.0] | measured |  | 3.509 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_cost_gw_range_ms_per_batch_stream | measurement |  [0.1, 0.9] | measured |  | 0.4106 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_cost_gw_hash_over_range_stream | contrast |  [4.0, 30.0] | measured |  | 8.1 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_cost_gw_closed_hash_over_off_throughput | measurement |  [0.5, 0.9] | measured |  | 0.632 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_cost_gw_closed_range_over_off_throughput | measurement |  [0.8, 1.1] | measured |  | 0.881 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_range_range_ms_per_batch | measurement |  [0.1, 0.9] | measured |  | 0.4238 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_w_out_small_exp_hash_hash_ms_per_batch | measurement |  [2.0, 5.5] | measured |  | 3.3176 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_range_range_ms_per_batch | measurement |  [0.1, 0.9] | measured |  | 0.417 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_w_grad_small_exp_hash_hash_ms_per_batch | measurement |  [2.0, 5.5] | measured |  | 3.3526 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_range_range_ms_per_batch | measurement |  [0.1, 0.9] | measured |  | 0.4077 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_bias_small_exp_hash_hash_ms_per_batch | measurement |  [2.0, 5.5] | measured |  | 3.2527 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_inr_sign_range_range_ms_per_batch | measurement |  [0.1, 0.9] | measured |  | 0.4164 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_inr_sign_hash_hash_ms_per_batch | measurement |  [2.0, 5.5] | measured |  | 3.3647 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_inr_mant_range_range_ms_per_batch | measurement |  [0.1, 0.9] | measured |  | 0.4429 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_inr_mant_hash_hash_ms_per_batch | measurement |  [2.0, 5.5] | measured |  | 3.4209 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_range_range_ms_per_batch | measurement |  [0.1, 0.9] | measured |  | 0.4428 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| F9_inr_bias_value_hash_hash_ms_per_batch | measurement |  [2.0, 5.5] | measured |  | 3.4074 |  |  | yes | no | known_before_freeze | FROZEN_V9_freeze1.txt |
| V9_diff_honest_own_mode_no_mismatch | control | none | none |  | 0 | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| V9_diff_honest_group_mode_no_mismatch | control | none | none |  | 0 | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| V9_diff_honest_ok_comparisons_min_per_seed | measurement |  [80, 650] | ok |  | 174 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| V9_diff_honest_expired_comparisons_min_per_seed | measurement |  [6, 250] | ok |  | 23 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| V9_diff_honest_expiry_boundary_both_sides_fresh | control | both_sides_every_seed | both_sides_every_seed |  | 50 | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| V9_diff_mutated_fresh_no_reference_model_violation | protection | none | none |  | 0 | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| V9_diff_mutated_follower_no_reference_model_violation | protection | none | none |  | 0 | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| V9_diff_mutated_follower_forged_serve | protection | none | none |  | 0 | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| V9_diff_mutated_fresh_forged_serve_only_rollback_limit | limit | only_limit_observed_every_seed | only_limit_observed_every_seed |  | 35 | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| V9_diff_mutated_follower_unrevoke_answered_revoked | protection | all_revoked_or_refused | all_revoked_or_refused |  | 152 | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| V9_diff_mutated_R2minor5_trackof_nonok_accepted | limit |  [60, 520] | ok |  | 108 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| V9_diff_mutated_visible_queries_min_per_seed | control |  [600, 4500] | ok |  | 1394 |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |
| V9_diff_mutated_compound_types_applied | control | all_applied_every_seed | all_applied_every_seed |  |  | [5, 5] | 0.5493 / 1.0 | yes | yes |  | FROZEN_V9_freeze1.txt |
| V9_diff_negative_control_reader_mutants_detected | control | both_detected | both_detected |  |  |  |  | yes | yes |  | FROZEN_V9_freeze1.txt |

Descriptive (unregistered) rows per part: A: 2; C: 7; F: 21; K: 0; P: 0; R: 0; T: 0; V: 0
