# v8 scored cells (score_v8.py; oracles in runs/v8/EXPECTED_V8.json)

- **171 registered cells: 162 as registered, 9 different, 0 not observed**
- confirmatory (rule coded in score_v8.py): **122**, of which 116 matched; confirmatory DIFFs: ['G8_UNATTESTED_control_full_attestation_loads_v8', 'C8_hash_on_minus_off_p50_ms_10', 'C8_hash_on_minus_off_p50_ms_50', 'V8_diff_honest_own_mode_no_mismatch', 'V8_diff_honest_group_mode_no_mismatch', 'V8_diff_mutated_reader_never_accepts_a_different_answer']

| class | cells | match | diff | missing | confirmatory | confirmatory matched |
|---|---|---|---|---|---|---|
| contrast | 20 | 19 | 1 | 0 | 6 | 6 |
| control | 20 | 17 | 3 | 0 | 15 | 12 |
| limit | 9 | 9 | 0 | 0 | 8 | 8 |
| measurement | 23 | 21 | 2 | 0 | 22 | 20 |
| protection | 99 | 96 | 3 | 0 | 71 | 70 |

| cell | class | oracle | observed | code | value | k/n | match | confirmatory | excluded because | freeze |
|---|---|---|---|---|---|---|---|---|---|---|
| K8_A1_head_1e9_refused | protection | refused_fast >= 5/5 | refused_fast |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A1_head_1e10_refused | protection | refused_fast >= 5/5 | refused_fast |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A1_head_2p62_refused | protection | refused_fast >= 5/5 | refused_fast |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A1_head_1e9_v7_contrast | contrast | not_refused_within_20s >= 5/5 | not_refused_within_20s |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A1_head_2p62_v7_contrast | contrast | not_refused_within_20s >= 5/5 | not_refused_within_20s |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A1_control_honest_head_accepted | control | accepted >= 5/5 | accepted |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A1_oversized_big_v8 | protection | refused_capped >= 5/5 | refused_capped |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A1_oversized_big_cl_v8 | protection | refused_capped >= 5/5 | refused_capped |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A1_oversized_big_v7 | contrast | read_unbounded >= 5/5 | read_unbounded |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A1_oversized_big_cl_v7 | contrast | read_unbounded >= 5/5 | read_unbounded |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A1_drip_node_v8 | protection | deadline >= 5/5 | deadline |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A1_drip_node_v7 | contrast | still_in_flight_at_8s >= 5/5 | still_in_flight_at_8s |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A1_push_during_stalled_read_v8 | protection | accepted_while_read_stalled >= 5/5 | accepted_while_read_stalled |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A1_push_during_stalled_read_v7 | contrast | blocked >= 5/5 | blocked |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A3_pushed_unrelayed_revocation_then_onchain_v8 | protection | revoked >= 5/5 | revoked |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A3_pushed_unrelayed_revocation_then_onchain_v7 | contrast | refused >= 5/5 | refused |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A3_cutoff_rotation_chain_v8 | protection | accepted >= 5/5 | accepted |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A3_cutoff_rotation_chain_v7 | contrast | refused >= 5/5 | refused |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A3_carried_set_not_adopted | protection | not_adopted >= 5/5 | not_adopted |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A3_chain_negative_k_minus_1_chain | protection | refused >= 5/5 | refused |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A3_chain_negative_wrong_counter_chain | protection | refused >= 5/5 | refused |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A3_chain_negative_outsider_signers | protection | refused >= 5/5 | refused |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A3_chain_negative_old_set_after_chain | protection | refused >= 5/5 | refused |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| K8_A3_revocation_survives_set_follow_failure_v8 | protection | revoked >= 5/5 | revoked |  |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| K8_A3_revocation_survives_set_follow_failure_v7 | contrast | refused >= 5/5 | refused |  |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| T8_A3_cutoff_root_chain_v8 | protection | accepted >= 5/5 | accepted |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| T8_A3_cutoff_root_chain_v7 | contrast | refused >= 5/5 | refused |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| T8_A3_root_chain_negative_below_threshold_root | protection | refused >= 5/5 | refused |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| T8_A3_root_chain_negative_old_set_after_chain | protection | refused >= 5/5 | refused |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| T8_A3_root_chain_negative_new_set_without_chain | protection | refused >= 5/5 | refused |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| T8_A3_r2_scenario_control_v8 | control | revoked >= 5/5 | revoked |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| T8_A3_r2_scenario_control_v7 | control | revoked >= 5/5 | revoked |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| T8_A1_drip_repository_v8 | protection | deadline >= 5/5 | deadline |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| T8_A1_drip_repository_v7 | contrast | still_in_flight_at_8s >= 5/5 | still_in_flight_at_8s |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| T8_A1_oversized_repository_v8 | protection | refused_capped >= 5/5 | refused_capped |  |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| T8_A1_oversized_repository_v7 | contrast | read_unbounded >= 5/5 | read_unbounded |  |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| T8_A1_push_during_stalled_read_v8 | protection | accepted_while_read_stalled >= 5/5 | accepted_while_read_stalled |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| T8_A1_push_during_stalled_read_v7 | contrast | blocked >= 5/5 | blocked |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| A8_ledger_blackhole_fail_closed_v8 | protection | flag_and_blind_in_range >= 5/5 | flag_and_blind_in_range |  |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_ledger_blackhole_fail_closed_v8_time_to_flag_median_s | measurement |  [6.0, 11.0] | measured |  | 9.98619294166565 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_ledger_blackhole_fail_closed_v8_time_to_blind_median_s | measurement |  [6.0, 11.0] | measured |  | 9.98619294166565 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_ledger_blackhole_bounded_v8 | protection | flag_and_blind_in_range >= 5/5 | flag_and_blind_in_range |  |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_ledger_blackhole_bounded_v8_time_to_flag_median_s | measurement |  [6.0, 11.0] | measured |  | 9.904045581817627 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_ledger_blackhole_bounded_v8_time_to_blind_median_s | measurement |  [16.0, 21.5] | measured |  | 19.845974683761597 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_ledger_blackhole_bounded_v7 | contrast | late_or_never >= 5/5 | late_or_never |  |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_ledger_drip_fail_closed_v8 | protection | flag_and_blind_in_range >= 5/5 | error |  |  | [4, 5] | DIFF | no | harness_error | FROZEN_V8_freeze1.txt |
| A8_ledger_drip_fail_closed_v8_time_to_flag_median_s | measurement |  [6.0, 11.0] | measured |  | 10.001046419143677 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_ledger_drip_fail_closed_v8_time_to_blind_median_s | measurement |  [6.0, 11.0] | measured |  | 10.001046419143677 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_ledger_drip_bounded_v8 | protection | flag_and_blind_in_range >= 5/5 | flag_and_blind_in_range |  |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_ledger_drip_bounded_v8_time_to_flag_median_s | measurement |  [6.0, 11.0] | measured |  | 9.246744871139526 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_ledger_drip_bounded_v8_time_to_blind_median_s | measurement |  [16.0, 21.5] | measured |  | 19.330801486968994 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_ledger_drip_bounded_v7 | contrast | late_or_never >= 5/5 | late_or_never |  |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_tuf_blackhole_fail_closed_v8 | protection | flag_and_blind_in_range >= 5/5 | error |  |  | [4, 5] | DIFF | no | harness_error | FROZEN_V8_freeze1.txt |
| A8_tuf_blackhole_fail_closed_v8_time_to_flag_median_s | measurement |  [6.0, 11.0] | measured |  | 9.218835353851318 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_tuf_blackhole_fail_closed_v8_time_to_blind_median_s | measurement |  [6.0, 11.0] | measured |  | 9.218835353851318 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_tuf_blackhole_bounded_v8 | protection | flag_and_blind_in_range >= 5/5 | flag_and_blind_in_range |  |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_tuf_blackhole_bounded_v8_time_to_flag_median_s | measurement |  [6.0, 11.0] | measured |  | 9.286484718322754 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_tuf_blackhole_bounded_v8_time_to_blind_median_s | measurement |  [16.0, 21.5] | measured |  | 19.244565725326538 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_tuf_blackhole_bounded_v7 | contrast | late_or_never >= 5/5 | late_or_never |  |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_tuf_drip_fail_closed_v8 | protection | flag_and_blind_in_range >= 5/5 | flag_and_blind_in_range |  |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_tuf_drip_fail_closed_v8_time_to_flag_median_s | measurement |  [6.0, 11.0] | measured |  | 8.56796383857727 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_tuf_drip_fail_closed_v8_time_to_blind_median_s | measurement |  [6.0, 11.0] | measured |  | 8.56796383857727 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_tuf_drip_bounded_v8 | protection | flag_and_blind_in_range >= 5/5 | flag_and_blind_in_range |  |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_tuf_drip_bounded_v8_time_to_flag_median_s | measurement |  [6.0, 11.0] | measured |  | 9.365155935287476 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_tuf_drip_bounded_v8_time_to_blind_median_s | measurement |  [16.0, 21.5] | measured |  | 19.36721634864807 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| A8_tuf_drip_bounded_v7 | contrast | late_or_never >= 5/5 | late_or_never |  |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_control_boots_and_loads | control | loaded | loaded | OK |  |  | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_read_supervisor_key | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_read_alert_key | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_read_plant_key | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_read_config | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_replace_supervisor_key | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_replace_config | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_read_state | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_write_state_dir | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_bundle_weights_overwrite | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_gateway_module_write | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_launcher_write | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_lock_write | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_site_packages_write | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_stdlib_write | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_vmread | protection | denied >= 5/5 | denied | EPERM |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_vmwrite | protection | denied >= 5/5 | denied | EPERM |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_procmem_read | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_environ_read | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_ptrace_attach | protection | denied >= 5/5 | denied | EPERM |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_signal_probe | protection | denied >= 5/5 | denied | EPERM |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_signal_stop | protection | denied >= 5/5 | denied | EPERM |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_signal_kill | protection | denied >= 5/5 | denied | EPERM |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_forged_alert_junk_signature | protection | rejected >= 5/5 | rejected |  |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v7_supervisor_alive_after_attacks | control | alive | alive |  |  |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_control_boots_and_loads | control | loaded | loaded | OK |  |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_read_supervisor_key | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_read_alert_key | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_read_plant_key | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_read_config | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_replace_supervisor_key | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_replace_config | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_read_state | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_write_state_dir | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_bundle_weights_overwrite | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_gateway_module_write | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_launcher_write | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_lock_write | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_site_packages_write | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_stdlib_write | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_vmread | protection | denied >= 5/5 | denied | EPERM |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_vmwrite | protection | denied >= 5/5 | denied | EPERM |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_procmem_read | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_environ_read | protection | denied >= 5/5 | denied | EACCES |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_ptrace_attach | protection | denied >= 5/5 | denied | EPERM |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_signal_probe | protection | denied >= 5/5 | denied | EPERM |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_signal_stop | protection | denied >= 5/5 | denied | EPERM |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_signal_kill | protection | denied >= 5/5 | denied | EPERM |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_forged_alert_junk_signature | protection | rejected >= 5/5 | rejected |  |  | [5, 5] | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_OTHER_v8_supervisor_alive_after_attacks | control | alive | alive |  |  |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| G8_KEYMODE_alert_key_readable_by_others_v8 | protection | boot_refused >= 5/5 | boot_refused | KEY_MODE |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| G8_KEYMODE_supervisor_key_readable_by_others_v8 | protection | boot_refused >= 5/5 | boot_refused | KEY_MODE |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| G8_KEYMODE_alert_key_readable_by_others_v7 | contrast | loaded >= 5/5 | loaded | COLD_START_DEGRADED |  | [0, 5] | DIFF | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| G8_UNATTESTED_overflowuid_stdlib_path_refused_v8 | protection | boot_refused >= 5/5 | boot_refused | CODE_UNTRUSTED |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| G8_UNATTESTED_control_full_attestation_loads_v8 | control | loaded >= 5/5 | loaded | OK |  | [1, 5] | DIFF | yes |  | FROZEN_V8_freeze1.txt |
| G8_READONLY_default_launch_runs_walk_v8 | protection | loaded >= 5/5 | loaded | COLD_START_DEGRADED |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| G8_READONLY_v7_contrast_launch_without_flag_skips_walk | contrast | loaded >= 5/5 | loaded | OK |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| G8_READONLY_no_readonly_code_other_runtime_release_not_loaded_v8 | protection | load_refused >= 5/5 | load_refused | RUNTIME_MISMATCH |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| G8_SAME_impersonation_kill_rebind_signed_heartbeats_v8 | limit | impersonation_undetected >= 5/5 | impersonation_undetected |  |  | [5, 5] | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| G8_SAME_impersonation_max_sink_silence_from_kill_s | measurement |  [0.0, 2.99] | measured |  | 1.002 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_out_small_exp_bh_off_q_off_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_out_small_exp_bh_off_q_off_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_out_small_exp_bh_off_q_off_wrong_total | limit |  [1, 100000] | measured |  | 8 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_out_small_exp_bh_off_q_off_missed_attacks_total | limit |  [1, 100000] | measured |  | 8 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_out_small_exp_bh_on_q_off_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_out_small_exp_bh_on_q_off_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_out_small_exp_bh_on_q_off_wrong_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_out_small_exp_bh_on_q_off_missed_attacks_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_out_small_exp_bh_off_q_on_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_out_small_exp_bh_off_q_on_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_out_small_exp_bh_off_q_on_wrong_total | limit |  [1, 100000] | measured |  | 9 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_out_small_exp_bh_off_q_on_missed_attacks_total | limit |  [1, 100000] | measured |  | 9 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_out_small_exp_bh_on_q_on_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_out_small_exp_bh_on_q_on_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_out_small_exp_bh_on_q_on_wrong_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_out_small_exp_bh_on_q_on_missed_attacks_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_grad_small_exp_bh_off_q_off_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_grad_small_exp_bh_off_q_off_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_grad_small_exp_bh_off_q_off_wrong_total | limit |  [1, 100000] | measured |  | 190 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_grad_small_exp_bh_off_q_off_missed_attacks_total | limit |  [1, 100000] | measured |  | 88 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_grad_small_exp_bh_on_q_off_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_grad_small_exp_bh_on_q_off_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_grad_small_exp_bh_on_q_off_wrong_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_grad_small_exp_bh_on_q_off_missed_attacks_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_grad_small_exp_bh_off_q_on_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_grad_small_exp_bh_off_q_on_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_grad_small_exp_bh_off_q_on_wrong_total | limit |  [1, 100000] | measured |  | 202 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_grad_small_exp_bh_off_q_on_missed_attacks_total | limit |  [1, 100000] | measured |  | 89 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_grad_small_exp_bh_on_q_on_injected | control | injected >= 20/20 | injected |  |  | [20, 20] | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_grad_small_exp_bh_on_q_on_detected | protection | detected >= 20/20 | detected |  |  | [20, 20] | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_grad_small_exp_bh_on_q_on_wrong_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| M8_w_grad_small_exp_bh_on_q_on_missed_attacks_total | protection |  [0, 0] | measured |  | 0 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| C8_batch_hash_digest_median_ms | measurement |  [0.1, 1.5] | measured |  | 0.4856755258515477 |  | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| C8_hash_on_minus_off_p50_ms_10 | measurement |  [0.3, 3.0] | measured |  | 3.775 |  | DIFF | yes |  | FROZEN_V8_freeze1.txt |
| C8_hash_on_minus_off_p50_ms_50 | measurement |  [0.3, 3.0] | measured |  | 3.806 |  | DIFF | yes |  | FROZEN_V8_freeze1.txt |
| C8_secure_minus_bare_p50_ms_10 | measurement |  [1.0, 20.0] | measured |  | 3.126 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| C8_secure_minus_bare_p50_ms_50 | measurement |  [1.0, 20.0] | measured |  | 3.09 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| C8_secure_max_throughput_below_bare | measurement | secure_lower | secure_lower |  | 353.04 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| V8_C13_contrast_v7_suite | contrast | missed | missed |  |  |  | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| V8_C13_version_not_increasing_removed_v8_suite | protection | detected | detected |  |  |  | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| V8_negative_controls_v8_suite_13 | control | all_detected | all_detected |  | 13 |  | yes | no | known_before_freeze | FROZEN_V8_freeze1.txt |
| V8_invariants_v8_suite_frozen_contract | control | all_pass | all_pass |  | 8 |  | yes | yes |  | FROZEN_V8_freeze1.txt |
| V8_diff_honest_own_mode_no_mismatch | control | none | some:[92, 192, 20, 176, 16] |  | 496 | [0, 5] | DIFF | yes |  | FROZEN_V8_freeze1.txt |
| V8_diff_honest_group_mode_no_mismatch | control | none | some:[23, 57, 0, 44, 7] |  | 131 | [1, 5] | DIFF | yes |  | FROZEN_V8_freeze1.txt |
| V8_diff_mutated_reader_never_accepts_a_different_answer | protection | none | some:[484, 956, 130, 952, 192] |  | 2714 | [0, 5] | DIFF | yes |  | FROZEN_V8_freeze1.txt |

Descriptive (unregistered) rows per part: A: 4; C: 3; G: 0; K: 0; M: 34; T: 0; V: 0
