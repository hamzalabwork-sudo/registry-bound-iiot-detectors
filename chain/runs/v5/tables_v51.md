# v5.1 cells: 49; {'match': 49, 'diff': 0, 'missing': 0}


## Part B51

| cell | class | oracle | observed | value / k of n | match | source (freeze, code equals freeze) |
|---|---|---|---|---|---|---|
| V51_B_ledger_01_boot_verified_load | control | {"expect": "loaded", "codes": ["OK"]} | loaded OK | None | True | harness_v51_B.json ('FROZEN_V5_freeze11.txt', True) |
| V51_B_ledger_02_switches_completed (known) | control | {"min_count": [4, 4]} | all  | [4, 4] | True | harness_v51_B.json ('FROZEN_V5_freeze11.txt', True) |
| V51_B_ledger_02_revocation_latency | measurement | {"range": [3.0, 40.0]} | measured_numeric  | 4.575 | True | harness_v51_B.json ('FROZEN_V5_freeze11.txt', True) |
| V51_B_ledger_03_all_revoked_refused (known) | protection | {"min_count": [5, 5]} | all  | [5, 5] | True | harness_v51_B.json ('FROZEN_V5_freeze11.txt', True) |
| V51_B_ledger_04_withheld_revocation_pushed | protection | {"expect": "unavailable"} | unavailable  | 176 | True | harness_v51_B.json ('FROZEN_V5_freeze11.txt', True) |

## Part A51

| cell | class | oracle | observed | value / k of n | match | source (freeze, code equals freeze) |
|---|---|---|---|---|---|---|
| V51_A_ledger_bounded_outage | measurement | {"range": [25, 40]} | blind  | [0, 5] | True | harness_v51_A_ledger.json ('FROZEN_V5_freeze11.txt', True) |
| V51_A_ledger_bounded_reboot_persist_lag_s | measurement | {"range": [-5.0, 20.0]} | measured_numeric  | 5.16 | True | harness_v51_A_ledger.json ('FROZEN_V5_freeze11.txt', True) |
| V51_A_ledger_bounded_reboot_cold_start_degraded | control | {"min_count": [5, 5]} | all  | [5, 5] | True | harness_v51_A_ledger.json ('FROZEN_V5_freeze11.txt', True) |
| V51_A_ledger_bounded_reboot_refusal_s | measurement | {"range": [10.0, 33.0]} | measured_numeric  | 25.839 | True | harness_v51_A_ledger.json ('FROZEN_V5_freeze11.txt', True) |
| V51_A_ledger_bounded_reboot_refusal_in_band | protection | {"min_count": [5, 5]} | all  | [5, 5] | True | harness_v51_A_ledger.json ('FROZEN_V5_freeze11.txt', True) |
| V51_A_ledger_bounded_reboot_restart_gap_s | measurement | {"range": [0.5, 20.0]} | measured_numeric  | 2.934 | True | harness_v51_A_ledger.json ('FROZEN_V5_freeze11.txt', True) |
| V51_A_tuf_bounded_outage | measurement | {"range": [25, 40]} | blind  | [0, 5] | True | harness_v51_A_tuf.json ('FROZEN_V5_freeze11.txt', True) |
| V51_A_tuf_bounded_reboot_persist_lag_s | measurement | {"range": [-5.0, 20.0]} | measured_numeric  | 5.31 | True | harness_v51_A_tuf.json ('FROZEN_V5_freeze11.txt', True) |
| V51_A_tuf_bounded_reboot_cold_start_degraded | control | {"min_count": [5, 5]} | all  | [5, 5] | True | harness_v51_A_tuf.json ('FROZEN_V5_freeze11.txt', True) |
| V51_A_tuf_bounded_reboot_refusal_s | measurement | {"range": [10.0, 33.0]} | measured_numeric  | 26.284 | True | harness_v51_A_tuf.json ('FROZEN_V5_freeze11.txt', True) |
| V51_A_tuf_bounded_reboot_refusal_in_band | protection | {"min_count": [5, 5]} | all  | [5, 5] | True | harness_v51_A_tuf.json ('FROZEN_V5_freeze11.txt', True) |
| V51_A_tuf_bounded_reboot_restart_gap_s | measurement | {"range": [0.5, 20.0]} | measured_numeric  | 5.215 | True | harness_v51_A_tuf.json ('FROZEN_V5_freeze11.txt', True) |

## Part K51

| cell | class | oracle | observed | value / k of n | match | source (freeze, code equals freeze) |
|---|---|---|---|---|---|---|
| V51_K01_unsigned_active_record (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K02_one_key_record | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K03_withdrawn_signature_proven (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K04_withdrawn_hidden_external_withdrawal (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K05_withdrawn_hidden_no_channel (known) | limit | {"expect": "accepted"} | accepted  | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K06_expired_signature (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K07_backdated_new_record (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K08_rotated_out_set_new_counter (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K09_rotated_out_set_reused_counter (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K10_old_epoch_release_valid_fresh_gateway (known) | control | {"expect": "accepted"} | accepted  | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K11_assignment_rollback_old_signed_record (known) | protection | {"expect": "refused", "codes": ["ROLLBACK"]} | refused ROLLBACK | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K12_trackof_reset_after_assignment (known) | protection | {"expect": "refused", "codes": ["ROLLBACK"]} | refused ROLLBACK | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K13_pending_rotation_adopted_early (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K14_cancelled_rotation_resurrected_proven (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K15_cancelled_rotation_hidden_external_cancel (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K16_cancelled_rotation_hidden_no_channel (known) | limit | {"expect": "accepted"} | accepted  | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K17_set_record_k_equals_n (known) | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID"]} | refused SIGNATURE_INVALID | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K18_legit_rotation_followed | control | {"expect": "accepted"} | accepted  | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K19_equivocation_same_counter | protection | {"expect": "refused", "codes": ["SIGNATURE_INVALID:EQUIVOCATION"]} | refused SIGNATURE_INVALID:EQUIVOCATION | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K20_anchor_k_minus_1_signatures (known) | protection | {"expect": "refused", "codes": ["ANCHOR_INVALID"]} | refused ANCHOR_INVALID | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K21_anchor_k_equals_n (known) | protection | {"expect": "refused", "codes": ["ANCHOR_INVALID"]} | refused ANCHOR_INVALID | None | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K22_long_gap_linked_to_checkpoint | control | {"min_count": [5, 5]} | linked  | [5, 5] | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K23_head_not_descending_from_checkpoint | protection | {"min_count": [5, 5]} | refused  | [5, 5] | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |
| V51_K24_gap_epoch_header_other_sealer_set | protection | {"min_count": [5, 5]} | refused  | [5, 5] | True | harness_v51_K.json ('FROZEN_V5_freeze11.txt', True) |

## Part F51

| cell | class | oracle | observed | value / k of n | match | source (freeze, code equals freeze) |
|---|---|---|---|---|---|---|
| V51_KF_seed5_no_P2_P3 | protection | {"expect": "none"} | none  | 0 | True | harness_v51_F.json ('FROZEN_V5_freeze11.txt', True) |
| V51_KF_seed5_P1_fresh_reader_only | limit | {"expect": "fresh_only"} | fresh_only  | 0 | True | harness_v51_F.json ('FROZEN_V5_freeze11.txt', True) |
| V51_KF_seed5_n_violations | measurement | {"range": [0, 3]} | measured_numeric  | 3 | True | harness_v51_F.json ('FROZEN_V5_freeze11.txt', True) |
| V51_KF_seed5_honest_equals_contract | control | {"expect": "equal"} | equal  | 0 | True | harness_v51_F.json ('FROZEN_V5_freeze11.txt', True) |
| V51_KF_seed6_no_P2_P3 | protection | {"expect": "none"} | none  | 0 | True | harness_v51_F.json ('FROZEN_V5_freeze11.txt', True) |
| V51_KF_seed6_P1_fresh_reader_only | limit | {"expect": "fresh_only"} | fresh_only  | 0 | True | harness_v51_F.json ('FROZEN_V5_freeze11.txt', True) |
| V51_KF_seed6_n_violations | measurement | {"range": [0, 7]} | measured_numeric  | 7 | True | harness_v51_F.json ('FROZEN_V5_freeze11.txt', True) |
| V51_KF_seed6_honest_equals_contract | control | {"expect": "equal"} | equal  | 0 | True | harness_v51_F.json ('FROZEN_V5_freeze11.txt', True) |
