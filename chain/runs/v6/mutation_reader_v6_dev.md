# Reader mutation study (lightclient_v6.py) - development (pre-freeze) - AFTER adding 3 tests

- UTC 2026-12-04T05:53:56Z; reader sha256 `3ae56d80c6c567540ae0cb38ac7cb2a5b41a4ac07a8282fdbf906be97c830f1c`; runtime 377.5 s (4 workers); baseline survived / end survived
- kill suite: `tests/test_reader_guards_v6.py` (22294eeee7d4), `tests/test_lightclient_v6.py` (53b7c645d340), `tests/test_r2_regression_v6.py` (7a14067beb25)
- **89/92 killed** (score 0.9674); survivors 3, of which equivalent 3 -> score excluding equivalent mutants 1.0


Survivors BEFORE (BEFORE adding tests; guard-suite sha256 c1eac6e94408): 85 killed, 7 survived: M17 (test gap), M30 (test gap), M31 (equivalent), M32 (equivalent), M37 (equivalent), M41 (equivalent), M86 (test gap)

Survivors AFTER (AFTER adding 3 tests): M32 (equivalent), M37 (equivalent), M41 (equivalent)

| id | line | rule | operator | result | killed by / classification |
|---|---|---|---|---|---|
| M01 | 130 | A1 anchor k >= 2 | replace 'k < 2' -> 'k < 1' | killed | tests/test_reader_guards_v6.py::test_a1_anchor_rules |
| M02 | 130 | A1 anchor n >= k + 1 | replace 'len(appr) < k + 1' -> 'len(appr) < k' | killed | tests/test_reader_guards_v6.py::test_a1_anchor_rules |
| M03 | 130 | A1 anchor distinct approvers | replace 'len(set(appr)) != len(appr) or ' -> '' | killed | tests/test_reader_guards_v6.py::test_a1_anchor_rules |
| M04 | 131 | A1 anchor config | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_a1_anchor_rules |
| M05 | 133 | A1 anchor signature cap | replace '[:MAX_SIGS]' -> '' | killed | tests/test_reader_guards_v6.py::test_a1_anchor_rules |
| M06 | 133 | A1 anchor signer membership | replace 'if s in appr}' -> 'if s is not None}' | killed | tests/test_reader_guards_v6.py::test_a1_anchor_rules |
| M07 | 135 | A1 anchor quorum (raise dropped) | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_a1_anchor_rules |
| M08 | 134 | A1 anchor quorum threshold | replace 'len(good) < k' -> 'len(good) < k - 1' | killed | tests/test_reader_guards_v6.py::test_a1_anchor_rules |
| M09 | 226 | A1 anchor code hash | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_a1_code_hash_chain_id_sealers |
| M10 | 222 | A1 clique needs sealers | replace 'not self.signers' -> 'False' | killed | tests/test_reader_guards_v6.py::test_a1_code_hash_chain_id_sealers |
| M11 | 391 | A1 chain id | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_a1_code_hash_chain_id_sealers |
| M12 | 500 | A1 code hash of the proven account | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_a1_code_replaced |
| M13 | 458 | re-anchor format check first | replace 'check_sig_format(sigs)' -> 'pass' | killed | tests/test_reader_guards_v6.py::test_reanchor |
| M14 | 459 | re-anchor schema | replace 'b.get("schema") != "p4-reanchor/6" or ' -> '' | killed | tests/test_reader_guards_v6.py::test_reanchor |
| M15 | 459 | re-anchor registry | replace 'to_checksum_address(b["registry"]) != self.address or' -> 'False or' | killed | tests/test_reader_guards_v6.py::test_reanchor |
| M16 | 460 | re-anchor chain id | replace 'int(b["chain_id"]) != self.chain_id' -> 'False' | killed | tests/test_reader_guards_v6.py::test_reanchor |
| M17 | 462 | re-anchor current epoch | replace 'E != max(self.sets)' -> 'E > max(self.sets)' | killed | tests/test_reader_guards_v6.py::test_reanchor_old_epoch_refused_after_rotation |
| M18 | 465 | re-anchor sealers | replace 'len(sealers) < 1' -> 'len(sealers) < 0' | killed | tests/test_reader_guards_v6.py::test_reanchor |
| M19 | 467 | re-anchor checkpoint age boundary | replace 'ck[2] <' -> 'ck[2] <=' | killed | tests/test_reader_guards_v6.py::test_reanchor |
| M20 | 468 | re-anchor checkpoint age | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_reanchor |
| M21 | 471 | re-anchor signer membership | replace 'if s in appr}' -> 'if s is not None}' | killed | tests/test_reader_guards_v6.py::test_reanchor |
| M22 | 473 | re-anchor quorum | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_reanchor |
| M23 | 470 | re-anchor signed by the CURRENT set | replace 'self._set(E)' -> 'self._set(0)' | killed | tests/test_reader_guards_v6.py::test_reanchor_after_rotation_needs_current_set |
| M24 | 275 | cold floor includes persist interval | replace '(persisted_ts + self.persist_min_s)' -> 'persisted_ts' | killed | tests/test_reader_guards_v6.py::test_secure_time_cold_start |
| M25 | 438 | cold start strict | replace 'T.ts > self.cold_floor' -> 'T.ts >= self.cold_floor' | killed | tests/test_reader_guards_v6.py::test_secure_time_cold_start |
| M26 | 438 | cold start rule removed | replace ' and T.ts > self.cold_floor' -> '' | killed | tests/test_reader_guards_v6.py::test_secure_time_cold_start |
| M27 | 283 | secure now(): monotonic floor | replace 'max(wall, self.max_block_ts + (time.monotonic() - self._mono_at_max))' -> 'wall' | killed | tests/test_reader_guards_v6.py::test_secure_time_clock_and_expiry |
| M28 | 721 | expiry boundary | replace 'tnow >=' -> 'tnow >' | killed | tests/test_reader_guards_v6.py::test_secure_time_clock_and_expiry |
| M29 | 717 | expiry uses secure now | replace 'max(int(out["now_eff"]), T.ts)' -> 'T.ts' | killed | tests/test_reader_guards_v6.py::test_secure_time_clock_and_expiry |
| M30 | 524 | A2 stored word cap | replace 'nw > 2 * MAX_SIGS or ' -> '' | killed | tests/test_reader_guards_v6.py::test_a2_word_count_refused_before_word_proofs |
| M31 | 524 | A2 stored word parity | replace ' or nw % 2' -> '' | killed | tests/test_reader_guards_v6.py::test_a2_word_count_refused_before_word_proofs |
| M32 | 578 | A2 quorum word check | replace 'len(words) > 2 * MAX_SIGS or len(words) % 2' -> 'False' | survived | equivalent: _quorum's word check is only reachable with words from _auth_at, which already enforced count and parity |
| M33 | 581 | A2 signer membership | replace ' and s in appr' -> '' | killed | tests/test_reader_guards_v6.py::test_a2_quorum |
| M34 | 581 | A2 distinct signers | replace '{s for s in signers if s is not None and s in appr}' -> '[s for s in signers if s is not None and s in appr]' | killed | tests/test_reader_guards_v6.py::test_a2_quorum |
| M35 | 583 | A2 quorum (raise dropped) | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_a2_quorum |
| M36 | 582 | A2 threshold boundary | replace 'len(good) < k' -> 'len(good) < k - 1' | killed | tests/test_reader_guards_v6.py::test_a2_quorum |
| M37 | 542 | A3 unverified epoch | drop raise (-> expression statement) | survived | equivalent: a record signed in an epoch > E is then refused by _set(ep) in _quorum with the same SIGNATURE_INVALID |
| M38 | 543 | A3 epoch rule removed | replace 'if ep < E:' -> 'if False:' | killed | tests/test_reader_guards_v6.py::test_a3_old_epoch_records_and_rotated_out_set |
| M39 | 545 | A3 high-water boundary | replace 'nonce > hw' -> 'nonce >= hw' | killed | tests/test_reader_guards_v6.py::test_a3_old_epoch_records_and_rotated_out_set |
| M40 | 546 | A3 high-water removed | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_a3_old_epoch_records_and_rotated_out_set |
| M41 | 545 | A3 counter >= 1 | replace 'nonce < 1 or ' -> '' | survived | equivalent: counter 0 of a closed epoch: ds[-1] is the closed chain's last digest, never the forged one -> refused by th |
| M42 | 550 | A3 digest in the closed chain | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_a3_old_epoch_records_and_rotated_out_set |
| M43 | 569 | A3 digest list folds to the signed chain | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_a3_old_epoch_records_and_rotated_out_set |
| M44 | 603 | A4 deadline >= recordedAt boundary | replace 'au["deadline"] <' -> 'au["deadline"] <=' | killed | tests/test_reader_guards_v6.py::test_a4_deadline_and_recorded |
| M45 | 604 | A4 deadline >= recordedAt removed | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_a4_deadline_and_recorded |
| M46 | 606 | A4 recordedAt <= ts(T) boundary | replace 'au["recorded"] >' -> 'au["recorded"] >=' | killed | tests/test_reader_guards_v6.py::test_a1_code_replaced |
| M47 | 607 | A4 recordedAt <= ts(T) removed | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_a4_deadline_and_recorded |
| M48 | 608 | A4 new-since boundary | replace 'au["recorded"] <' -> 'au["recorded"] <=' | killed | tests/test_reader_guards_v6.py::test_a4_backdated_new_record |
| M49 | 822 | A4 new-since removed (releases) | replace 'acc.get("active") not in (None, fp) and other_ts' -> 'False' | killed | tests/test_reader_guards_v6.py::test_a4_backdated_new_record |
| M50 | 864 | A4 new-since removed (assignments) | replace 'o if (acc.get("assign") not in (None, fp) and o) else None' -> 'None' | killed | tests/test_reader_guards_v6.py::test_a6_backdated_new_assignment |
| M51 | 619 | A5 epoch never rolls back | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_a5_forged_set_records |
| M52 | 631 | A5 set k >= 2 | replace 'k < 2' -> 'k < 1' | killed | tests/test_reader_guards_v6.py::test_a5_forged_set_records |
| M53 | 631 | A5 set n >= k + 1 | replace 'na < k + 1' -> 'na < k' | killed | tests/test_reader_guards_v6.py::test_a5_forged_set_records |
| M54 | 631 | A5 set size cap | replace 'na > MAX_SIGS or ' -> '' | killed | tests/test_reader_guards_v6.py::test_a5_forged_set_records |
| M55 | 635 | A5 set distinct approvers | replace 'len(set(appr)) != na or ' -> '' | killed | tests/test_reader_guards_v6.py::test_a5_forged_set_records |
| M56 | 635 | A5 set no zero approver | replace ' or ZERO_ADDR in appr' -> '' | killed | tests/test_reader_guards_v6.py::test_a5_forged_set_records |
| M57 | 640 | A5 set signed in epoch e-1 | replace 'au["epoch"] != e - 1 or ' -> '' | killed | tests/test_reader_guards_v6.py::test_a5_forged_set_records |
| M58 | 640 | A5 set signed at counter hwA+1 | replace 'au["nonce"] != hwa + 1 or ' -> '' | killed | tests/test_reader_guards_v6.py::test_a5_forged_set_records |
| M59 | 640 | A5 set deadline | replace ' or au["deadline"] < au["recorded"]' -> '' | killed | tests/test_reader_guards_v6.py::test_a5_forged_set_records |
| M60 | 644 | A5 set quorum of set e-1 | replace 'self._quorum(d, au["words"], e - 1, f"approver set {e}")' -> 'pass' | killed | tests/test_reader_guards_v6.py::test_a5_forged_set_records |
| M61 | 649 | A5 epoch floor raised | replace 'epoch > self.floor_epoch' -> 'False' | killed | tests/test_reader_guards_v6.py::test_a5_forged_set_records |
| M62 | 752 | A6 group mode never falls back to own track | replace 'if self.group_mode:' -> 'if self.group_mode and v[s_track] != 0:' | killed | tests/test_reader_guards_v6.py::test_a6_modes |
| M63 | 757 | A6 trackOf reset after an accepted assignment | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_a6_modes |
| M64 | 797 | A6 assignment checked in group mode | replace 'self._check_assignment(T, gw, track, v[s_asg], acc)' -> 'pass' | killed | tests/test_reader_guards_v6.py::test_a6_modes |
| M65 | 794 | A6 active record on its track | replace 'rec["track"] != track or ' -> '' | killed | tests/test_reader_guards_v6.py::test_a6_track_floor_and_record_consistency |
| M66 | 794 | A6 active record status Active | replace ' or rec["status"] != 1' -> '' | killed | tests/test_reader_guards_v6.py::test_a6_track_floor_and_record_consistency |
| M67 | 800 | A6 per-track floor boundary | replace 'rec["version"] < fl' -> 'rec["version"] <= fl' | killed | tests/test_reader_guards_v6.py::test_a5_forged_set_records |
| M68 | 801 | A6 per-track floor removed | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_a6_track_floor_and_record_consistency |
| M69 | 802 | A6 per-track floor never raised | replace 'rec["version"] > fl' -> 'False' | killed | tests/test_reader_guards_v6.py::test_a6_track_floor_and_record_consistency |
| M70 | 849 | A6 assignment group namespace | replace 'group_track(name) != track or ' -> '' | killed | tests/test_reader_guards_v6.py::test_a6_assignment_records |
| M71 | 853 | A6 gateway listed in its assignment | replace 'bytes(gw) not in gws' -> 'False' | killed | tests/test_reader_guards_v6.py::test_a6_assignment_records |
| M72 | 859 | A6 assignment floor | replace 'sig_seq < self.floor_assign' -> 'False' | killed | tests/test_reader_guards_v6.py::test_a6_assignment_records |
| M73 | 865 | A6 assignment signatures | replace 'self._check_auth(' -> '(lambda *a, **kw: None)(' | killed | tests/test_reader_guards_v6.py::test_a6_assignment_records |
| M74 | 590 | A7 equivocation compare | replace 'old != d.hex()' -> 'old == d.hex()' | killed | tests/test_reader_guards_v6.py::test_a7_equivocation |
| M75 | 592 | A7 equivocation raise | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_a7_equivocation |
| M76 | 612 | A7 counters recorded | replace 'self._note_seen(ep, cls, nonce, d)' -> 'False' | killed | tests/test_reader_guards_v6.py::test_a7_equivocation |
| M77 | 792 | A8 on-chain revocation signatures | replace 'self._check_revocation(T, mh)' -> 'pass' | killed | tests/test_reader_guards_v6.py::test_a8_forged_revocation_flag |
| M78 | 760 | A8 revocation signatures (group, unassigned) | replace 'self._check_revocation(T, mh)' -> 'pass' | killed | tests/test_reader_guards_v6.py::test_a8_forged_revocation_flag |
| M79 | 719 | A8 external revocation honoured | replace 'bytes(manifest_hash).hex() in self.revoked_ext' -> 'False' | killed | tests/test_reader_guards_v6.py::test_a7_same_digest_twice_is_not_equivocation |
| M80 | 663 | A8 external message type | replace 't != "revocation"' -> 'False' | killed | tests/test_reader_guards_v6.py::test_a8_external_revocation |
| M81 | 671 | A8 external nonce >= 1 | replace '0 < nonce' -> '0 <= nonce' | killed | tests/test_reader_guards_v6.py::test_a8_external_revocation |
| M82 | 671 | A8 external mh length | replace 'len(mh) != 32 or ' -> '' | killed | tests/test_reader_guards_v6.py::test_a8_external_revocation |
| M83 | 673 | A8 external format check first | replace 'check_sig_format(msg.get("sigs"), limit=MAX_SIGS)' -> 'pass' | killed | tests/test_reader_guards_v6.py::test_a8_external_revocation |
| M84 | 678 | A8 external epoch rule | replace 'self._epoch_rule(None, ep, nonce, "R", d, "external revocation")' -> 'pass' | killed | tests/test_reader_guards_v6.py::test_a3_external_revocation_old_epoch |
| M85 | 679 | A8 external quorum | replace 'self._quorum(d, None, ep, "external revocation", signers=signers)' -> 'pass' | killed | tests/test_reader_guards_v6.py::test_a8_external_revocation |
| M86 | 680 | A8 external equivocation record | replace 'self._note_seen(ep, "R", nonce, d)' -> 'pass' | killed | tests/test_reader_guards_v6.py::test_a7_external_revocations_equivocate |
| M87 | 190 | format: count >= 1 | replace '1 <= len(sigs)' -> '0 <= len(sigs)' | killed | tests/test_reader_guards_v6.py::test_a8_external_revocation |
| M88 | 190 | format: count <= limit | replace '<= limit:' -> '<= limit + 1:' | killed | tests/test_reader_guards_v6.py::test_check_sig_format_unit |
| M89 | 190 | format: list type | replace 'not isinstance(sigs, list) or ' -> '' | killed | tests/test_reader_guards_v6.py::test_check_sig_format_unit |
| M90 | 194 | format: element type | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_a8_external_revocation |
| M91 | 196 | format: length | replace 'len(h) != 130' -> 'len(h) < 130' | killed | tests/test_reader_guards_v6.py::test_check_sig_format_unit |
| M92 | 201 | format: hex | drop raise (-> expression statement) | killed | tests/test_reader_guards_v6.py::test_a8_external_revocation |
