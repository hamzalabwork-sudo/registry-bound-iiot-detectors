# Reader mutation study v7 (lightclient_v7 / _v6 / _v4) - registered - registered

- UTC 2026-12-04T17:02:23Z; runtime 1695.8 s (4 workers); baseline survived / end survived
- files: `lightclient_v7.py` (ec8a219d08b2), `lightclient_v6.py` (50e0745f3714), `lightclient_v4.py` (db5122f9ab04)
- kill suite: `tests/test_reader_guards_v7.py` (428fdf4507a7), `tests/test_regression_v7.py` (1a88b541a805), `tests/test_lyingnode_v7.py` (c8314253ce98), `tests/test_lightclient_v6.py` (113c3e3b1e14); 11 v6 contrast variants of test_regression_v7.py deselected
- **206/217 killed** (score 0.9493); survivors 11, of which declared equivalent 11 -> score excluding equivalent mutants 1.0
- per file: lightclient_v7.py: 81/83 killed, 2 equivalent; lightclient_v6.py: 94/99 killed, 5 equivalent; lightclient_v4.py: 31/35 killed, 4 equivalent

Survivors: V09 (equivalent), V58 (equivalent), G32 (equivalent), G37 (equivalent), G41 (equivalent), G84 (equivalent), P06 (equivalent), P10 (equivalent), P28 (equivalent), P30 (equivalent), P37 (equivalent)

| id | file | line | rule | operator | result | killed by / classification |
|---|---|---|---|---|---|---|
| V01 | lightclient_v7.py | 99 | A10 bound applied when provisioned | replace 'self.max_anchor_age_s is None' -> 'True' | killed | tests/test_reader_guards_v7.py::test_v7_a10_age_bound_boundary_head_time_and_restore |
| V02 | lightclient_v7.py | 101 | A10 trust includes the own checkpoint time | replace 'max(self.trust_issued, int(self.ckpt_ts or 0))' -> 'self.trust_issued' | killed | tests/test_reader_guards_v7.py::test_v7_a10_trust_from_own_checkpoint_and_reanchor |
| V03 | lightclient_v7.py | 101 | A10 trust includes anchor / re-anchor issued_at | replace 'max(self.trust_issued, int(self.ckpt_ts or 0))' -> 'int(self.ckpt_ts or 0)' | killed | tests/test_reader_guards_v7.py::test_v7_a10_age_bound_boundary_head_time_and_restore |
| V04 | lightclient_v7.py | 105 | A10 age uses the head time | replace 'max(float(self.wall()), float(T.ts))' -> 'float(self.wall())' | killed | tests/test_reader_guards_v7.py::test_v7_a10_age_bound_boundary_head_time_and_restore |
| V05 | lightclient_v7.py | 105 | A10 age uses the wall clock | replace 'max(float(self.wall()), float(T.ts))' -> 'float(T.ts)' | killed | tests/test_reader_guards_v7.py::test_v7_a10_age_bound_boundary_head_time_and_restore |
| V06 | lightclient_v7.py | 106 | A10 age boundary | replace 'age >' -> 'age >=' | killed | tests/test_reader_guards_v7.py::test_v7_a10_age_bound_boundary_head_time_and_restore |
| V07 | lightclient_v7.py | 111 | A10 refusal (raise dropped) | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_v7_a10_age_bound_boundary_head_time_and_restore |
| V08 | lightclient_v7.py | 107 | A10 refused sync restored | replace '(self.ckpt, self.ckpt_ts, self.recent, self.pending, self.pending_recent, self.ma | killed | tests/test_reader_guards_v7.py::test_v7_a10_age_bound_boundary_head_time_and_restore |
| V09 | lightclient_v7.py | 109 | A10 refused sync drops the cached view | replace 'self.last = None' -> 'pass' | survived | equivalent: after the restore, self.last (if any) refers to the restored checkpoint block; sync() then returns that same |
| V10 | lightclient_v7.py | 110 | A10 restored state persisted | replace 'self._persist()' -> 'pass' | killed | tests/test_reader_guards_v7.py::test_v7_a10_age_bound_boundary_head_time_and_restore |
| V11 | lightclient_v7.py | 54 | A10 trust starts at the anchor issued_at | replace 'int(a.get("issued_at", 0))' -> '0' | killed | tests/test_reader_guards_v7.py::test_v7_a10_age_bound_boundary_head_time_and_restore |
| V12 | lightclient_v7.py | 63 | A10 trust restored after restart | replace 'max(self.trust_issued, int(d.get("trust_issued", 0)))' -> 'self.trust_issued' | killed | tests/test_reader_guards_v7.py::test_v7_a10_trust_from_own_checkpoint_and_reanchor |
| V13 | lightclient_v7.py | 154 | A10 re-anchor refreshes the trust | replace 'max(self.trust_issued, issued)' -> 'self.trust_issued' | killed | tests/test_reader_guards_v7.py::test_v7_a10_trust_from_own_checkpoint_and_reanchor |
| V14 | lightclient_v7.py | 81 | A10 trust persisted | replace 'getattr(self, "trust_issued", 0)' -> '0' | killed | tests/test_reader_guards_v7.py::test_v7_a10_trust_from_own_checkpoint_and_reanchor |
| V15 | lightclient_v7.py | 130 | A4 schema p4-re-anchor/7 | replace 'b.get("schema") != REANCHOR_SCHEMA_V7 or ' -> '' | killed | tests/test_reader_guards_v7.py::test_reanchor |
| V16 | lightclient_v7.py | 138 | A4 seq rule removed | replace 'seq <= self.reanchor_seq or ' -> '' | killed | tests/test_reader_guards_v7.py::test_v7_a4_reanchor_monotonic |
| V17 | lightclient_v7.py | 138 | A4 seq boundary | replace 'seq <= self.reanchor_seq' -> 'seq < self.reanchor_seq' | killed | tests/test_reader_guards_v7.py::test_v7_a4_reanchor_monotonic |
| V18 | lightclient_v7.py | 138 | A4 checkpoint rule removed | replace ' or ck[0] <= self.reanchor_ckpt_n' -> '' | killed | tests/test_reader_guards_v7.py::test_v7_a4_reanchor_monotonic |
| V19 | lightclient_v7.py | 138 | A4 checkpoint boundary | replace 'ck[0] <= self.reanchor_ckpt_n' -> 'ck[0] < self.reanchor_ckpt_n' | killed | tests/test_reader_guards_v7.py::test_v7_a4_reanchor_monotonic |
| V20 | lightclient_v7.py | 138 | A4 issued_at rule removed | replace ' or issued < self.reanchor_issued' -> '' | killed | tests/test_reader_guards_v7.py::test_v7_a4_reanchor_monotonic |
| V21 | lightclient_v7.py | 138 | A4 issued_at boundary | replace 'issued < self.reanchor_issued' -> 'issued <= self.reanchor_issued' | killed | tests/test_reader_guards_v7.py::test_reanchor |
| V22 | lightclient_v7.py | 139 | A4 replay refusal (raise dropped) | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_v7_a4_reanchor_monotonic |
| V23 | lightclient_v7.py | 153 | A4 accepted re-anchor recorded | replace 'self.reanchor_seq, self.reanchor_ckpt_n, self.reanchor_issued = seq, ck[0], issue | killed | tests/test_reader_guards_v7.py::test_v7_a4_reanchor_monotonic |
| V24 | lightclient_v7.py | 52 | A4 anchor checkpoint = first checkpoint floor | replace 'int(a["checkpoint"]["number"]) if a.get("checkpoint") else -1' -> '-1' | killed | tests/test_reader_guards_v7.py::test_v7_a4_anchor_checkpoint_is_the_first_floor |
| V25 | lightclient_v7.py | 60 | A4 seq restored after restart | replace 'int(d.get("reanchor_seq", 0))' -> '0' | killed | tests/test_reader_guards_v7.py::test_v7_a4_reanchor_floors_survive_restart |
| V26 | lightclient_v7.py | 61 | A4 checkpoint floor restored | replace 'int(d.get("reanchor_ckpt_n", self.reanchor_ckpt_n))' -> 'self.reanchor_ckpt_n' | killed | tests/test_reader_guards_v7.py::test_v7_a4_reanchor_floors_survive_restart |
| V27 | lightclient_v7.py | 62 | A4 issued_at floor restored | replace 'int(d.get("reanchor_issued", self.reanchor_issued))' -> 'self.reanchor_issued' | killed | tests/test_reader_guards_v7.py::test_v7_a4_reanchor_floors_survive_restart |
| V28 | lightclient_v7.py | 78 | A4 seq persisted | replace 'getattr(self, "reanchor_seq", 0)' -> '0' | killed | tests/test_reader_guards_v7.py::test_v7_a4_reanchor_floors_survive_restart |
| V29 | lightclient_v7.py | 79 | A4 checkpoint floor persisted | replace 'getattr(self, "reanchor_ckpt_n", -1)' -> '-1' | killed | tests/test_reader_guards_v7.py::test_v7_a4_reanchor_floors_survive_restart |
| V30 | lightclient_v7.py | 80 | A4 issued_at floor persisted | replace 'getattr(self, "reanchor_issued", 0)' -> '0' | killed | tests/test_reader_guards_v7.py::test_v7_a4_reanchor_floors_survive_restart |
| V31 | lightclient_v7.py | 129 | re-anchor format check first | replace 'check_sig_format(sigs)' -> 'pass' | killed | tests/test_reader_guards_v7.py::test_reanchor |
| V32 | lightclient_v7.py | 130 | re-anchor registry | replace 'to_checksum_address(b["registry"]) != self.address or' -> 'False or' | killed | tests/test_reader_guards_v7.py::test_reanchor |
| V33 | lightclient_v7.py | 131 | re-anchor chain id | replace 'int(b["chain_id"]) != self.chain_id' -> 'False' | killed | tests/test_reader_guards_v7.py::test_reanchor |
| V34 | lightclient_v7.py | 133 | re-anchor current epoch | replace 'E != max(self.sets)' -> 'E > max(self.sets)' | killed | tests/test_reader_guards_v7.py::test_reanchor_old_epoch_refused_after_rotation |
| V35 | lightclient_v7.py | 136 | re-anchor sealers (clique) | replace 'len(sealers) < 1' -> 'len(sealers) < 0' | killed | tests/test_reader_guards_v7.py::test_reanchor |
| V36 | lightclient_v7.py | 142 | re-anchor checkpoint age boundary | replace 'ck[2] <' -> 'ck[2] <=' | killed | tests/test_reader_guards_v7.py::test_reanchor |
| V37 | lightclient_v7.py | 143 | re-anchor checkpoint age (raise dropped) | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_reanchor |
| V38 | lightclient_v7.py | 146 | re-anchor signer membership | replace 'if s in appr}' -> 'if s is not None}' | killed | tests/test_reader_guards_v7.py::test_reanchor |
| V39 | lightclient_v7.py | 148 | re-anchor quorum (raise dropped) | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_reanchor |
| V40 | lightclient_v7.py | 145 | re-anchor signed by the CURRENT set | replace 'self._set(E)' -> 'self._set(0)' | killed | tests/test_reader_guards_v7.py::test_reanchor_after_rotation_needs_current_set |
| V41 | lightclient_v7.py | 121 | A4 seq is a required signed field | replace 'int(b["seq"])' -> 'int(b.get("seq", 1))' | killed | tests/test_reader_guards_v7.py::test_v7_a4_reanchor_monotonic |
| V42 | lightclient_v7.py | 167 | A9 current epoch only | replace 'ep != max(self.sets)' -> 'ep > max(self.sets)' | killed | tests/test_reader_guards_v7.py::test_a3_external_revocation_old_epoch |
| V43 | lightclient_v7.py | 168 | A9 refusal (raise dropped) | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a3_external_revocation_old_epoch |
| V44 | lightclient_v7.py | 162 | A9 rule applied to revocations | replace 'isinstance(msg, dict) and msg.get("type") == "revocation"' -> 'False' | killed | tests/test_reader_guards_v7.py::test_a3_external_revocation_old_epoch |
| V45 | lightclient_v7.py | 166 | A9 malformed epoch typed | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_v7_a9_push_epoch_field |
| V46 | lightclient_v7.py | 181 | A11 MALFORMED_RESPONSE raised | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_v7_a11_untyped_exception_becomes_malformed_response |
| V47 | lightclient_v7.py | 179 | A11 every exception class wrapped | replace 'except Exception as ex:' -> 'except ArithmeticError as ex:' | killed | tests/test_reader_guards_v7.py::test_v7_a11_untyped_exception_becomes_malformed_response |
| V48 | lightclient_v7.py | 177 | A11 typed errors passed through unchanged | replace 'except ReadError:\n            raise\n        ' -> '' | killed | tests/test_reader_guards_v7.py::test_a1_code_hash_chain_id_sealers |
| V49 | lightclient_v7.py | 180 | A11 event recorded | replace 'self.events.append(' -> '(lambda *a: None)(' | killed | tests/test_reader_guards_v7.py::test_v7_a11_untyped_exception_becomes_malformed_response |
| V50 | lightclient_v7.py | 188 | A3 observed record on its track | replace 'rec["track"] != track or ' -> '' | killed | tests/test_reader_guards_v7.py::test_a6_track_floor_and_record_consistency |
| V51 | lightclient_v7.py | 188 | A3 observed record status Active | replace ' or rec["status"] != 1' -> '' | killed | tests/test_reader_guards_v7.py::test_a6_track_floor_and_record_consistency |
| V52 | lightclient_v7.py | 191 | A3 superseded set checked | replace 'fp in self.superseded.get(th, {})' -> 'False' | killed | tests/test_reader_guards_v7.py::test_v7_a3_superseded_release_refused_at_equal_version |
| V53 | lightclient_v7.py | 192 | A3 superseded refusal (raise dropped) | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_v7_a3_superseded_release_refused_at_equal_version |
| V54 | lightclient_v7.py | 195 | A3 floor boundary | replace 'rec["version"] < fl' -> 'rec["version"] <= fl' | killed | tests/test_reader_guards_v7.py::test_a3_external_revocation_old_epoch |
| V55 | lightclient_v7.py | 196 | A3 floor refusal (raise dropped) | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a6_track_floor_and_record_consistency |
| V56 | lightclient_v7.py | 197 | A3 observed record verified (k signatures) | replace 'self._check_release(T, aid, rec, acc, other_ts)' -> 'pass' | killed | tests/test_reader_guards_v7.py::test_a2_quorum |
| V57 | lightclient_v7.py | 200 | A3 previous active recorded as superseded | replace 'prev is not None and prev != fp' -> 'False' | killed | tests/test_reader_guards_v7.py::test_v7_a3_superseded_release_refused_at_equal_version |
| V58 | lightclient_v7.py | 201 | A3 superseded version value | replace 'int(prev.rsplit(":", 2)[-2]) if prev.count(":") >= 5 else 0' -> '0' | survived | equivalent: the superseded set is only tested for MEMBERSHIP of the fingerprint; the stored version value is never read |
| V59 | lightclient_v7.py | 204 | A3 active record tracked | replace 'if prev != fp:' -> 'if False:' | killed | tests/test_reader_guards_v7.py::test_v7_a3_superseded_release_refused_at_equal_version |
| V60 | lightclient_v7.py | 207 | A3 floor raised by an observed record | replace 'rec["version"] > fl' -> 'False' | killed | tests/test_reader_guards_v7.py::test_a6_track_floor_and_record_consistency |
| V61 | lightclient_v7.py | 211 | A3 observation persisted (important) | replace 'self._persist()' -> 'pass' | killed | tests/test_reader_guards_v7.py::test_v7_a3_observation_persisted_at_once_with_rate_limited_state |
| V62 | lightclient_v7.py | 64 | A3 superseded set restored | replace '{k: dict(v) for k, v in d.get("superseded", {}).items()}' -> '{}' | killed | tests/test_reader_guards_v7.py::test_v7_a3_superseded_release_refused_at_equal_version |
| V63 | lightclient_v7.py | 65 | A3 tracked active record restored | replace 'dict(d.get("track_active", {}))' -> '{}' | killed | tests/test_reader_guards_v7.py::test_v7_a3_tracked_active_record_survives_restart |
| V64 | lightclient_v7.py | 82 | A3 superseded set persisted | replace 'getattr(self, "superseded", {})' -> '{}' | killed | tests/test_reader_guards_v7.py::test_v7_a3_superseded_release_refused_at_equal_version |
| V65 | lightclient_v7.py | 83 | A3 tracked active record persisted | replace 'getattr(self, "track_active", {})' -> '{}' | killed | tests/test_reader_guards_v7.py::test_v7_a3_tracked_active_record_survives_restart |
| V66 | lightclient_v7.py | 273 | A3 observation on every path (v6: OK only) | replace 'code in (0, 2, 5)' -> 'code in (0,)' | killed | tests/test_reader_guards_v7.py::test_v7_a3_observed_via_mismatch_raises_the_floor |
| V67 | lightclient_v7.py | 273 | A3 observation on the MISMATCH path | replace 'code in (0, 2, 5)' -> 'code in (0, 5)' | killed | tests/test_reader_guards_v7.py::test_v7_a3_observed_via_mismatch_raises_the_floor |
| V68 | lightclient_v7.py | 273 | A3 observation on the NOT_ACTIVE path | replace 'code in (0, 2, 5)' -> 'code in (0, 2)' | killed | tests/test_reader_guards_v7.py::test_v7_a3_unsigned_active_record_does_not_raise_the_floor |
| V69 | lightclient_v7.py | 235 | A6 trackOf reset after an accepted assignment | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a6_modes |
| V70 | lightclient_v7.py | 272 | A6 assignment checked in group mode | replace 'self._check_assignment(T, gw, track, v[s_asg], acc)' -> 'pass' | killed | tests/test_reader_guards_v7.py::test_a6_modes |
| V71 | lightclient_v7.py | 230 | A6 group mode never falls back to own track | replace 'if self.group_mode:' -> 'if self.group_mode and v[s_track] != 0:' | killed | tests/test_reader_guards_v7.py::test_a6_modes |
| V72 | lightclient_v7.py | 238 | A8 revocation signatures (group, unassigned) | replace 'self._check_revocation(T, mh)' -> 'pass' | killed | tests/test_reader_guards_v7.py::test_a8_forged_revocation_flag |
| V73 | lightclient_v7.py | 270 | A8 on-chain revocation signatures | replace 'self._check_revocation(T, mh)' -> 'pass' | killed | tests/test_reader_guards_v7.py::test_a8_forged_revocation_flag |
| V74 | lightclient_v7.py | 265 | code NOT_ACTIVE | replace 'code = 5' -> 'code = 0' | killed | tests/test_regression_v7.py::test_a3_superseded_release_not_reaccepted[v7] |
| V75 | lightclient_v7.py | 263 | code NO_ACTIVE / MISMATCH | replace 'code = 1 if aid == 0 else 2' -> 'code = 2 if aid == 0 else 1' | killed | tests/test_reader_guards_v7.py::test_a6_modes |
| V76 | lightclient_v7.py | 253 | release id of the queried manifest | replace 'aid if (rec is not None and rec["mh"] == mh) else v2[s_rof]' -> 'v2[s_rof]' | killed | tests/test_reader_guards_v7.py::test_v7_active_record_without_release_of_entry |
| V77 | lightclient_v7.py | 260 | code REVOKED | replace 'if v[s_rev]:' -> 'if False:' | killed | tests/test_reader_guards_v7.py::test_a3_external_revocation_old_epoch |
| V78 | lightclient_v7.py | 248 | A4 slot view of the active id | replace 'self._slot_seen(gk, f"aid:{track.hex()}", aid, T.ts)' -> 'pass' | killed | tests/test_reader_guards_v7.py::test_a4_backdated_new_record |
| V79 | lightclient_v7.py | 232 | A4 slot view of the assignment id | replace 'self._slot_seen(gk, "asg", aid_x, T.ts)' -> 'pass' | killed | tests/test_reader_guards_v7.py::test_a6_backdated_new_assignment |
| V80 | lightclient_v7.py | 275 | A4 new-since for the observed record | replace 'acc.get(f"aid:{track.hex()}_other_ts", 0)' -> '0' | killed | tests/test_reader_guards_v7.py::test_a4_backdated_new_record |
| V81 | lightclient_v7.py | 256 | expiry of the active release | replace 'rec["expires"]' -> 'rec["expires"] + 1' | killed | tests/test_reader_guards_v7.py::test_secure_time_clock_and_expiry |
| V82 | lightclient_v7.py | 93 | A11 complete header batch (raise dropped) | drop raise (-> expression statement) | killed | tests/test_regression_v7.py::test_a11_truncated_header_batch_refused[v7-tip] |
| V83 | lightclient_v7.py | 92 | A11 complete header batch (comparison) | replace '!= numbers' -> '!= numbers[:len(out)]' | killed | tests/test_regression_v7.py::test_a11_truncated_header_batch_refused[v7-tip] |
| G01 | lightclient_v6.py | 130 | A1 anchor k >= 2 | replace 'k < 2' -> 'k < 1' | killed | tests/test_reader_guards_v7.py::test_a1_anchor_rules |
| G02 | lightclient_v6.py | 130 | A1 anchor n >= k + 1 | replace 'len(appr) < k + 1' -> 'len(appr) < k' | killed | tests/test_reader_guards_v7.py::test_a1_anchor_rules |
| G03 | lightclient_v6.py | 130 | A1 anchor distinct approvers | replace 'len(set(appr)) != len(appr) or ' -> '' | killed | tests/test_reader_guards_v7.py::test_a1_anchor_rules |
| G04 | lightclient_v6.py | 131 | A1 anchor config | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a1_anchor_rules |
| G05 | lightclient_v6.py | 133 | A1 anchor signature cap | replace '[:MAX_SIGS]' -> '' | killed | tests/test_reader_guards_v7.py::test_a1_anchor_rules |
| G06 | lightclient_v6.py | 133 | A1 anchor signer membership | replace 'if s in appr}' -> 'if s is not None}' | killed | tests/test_reader_guards_v7.py::test_a1_anchor_rules |
| G07 | lightclient_v6.py | 135 | A1 anchor quorum (raise dropped) | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a1_anchor_rules |
| G08 | lightclient_v6.py | 134 | A1 anchor quorum threshold | replace 'len(good) < k' -> 'len(good) < k - 1' | killed | tests/test_reader_guards_v7.py::test_a1_anchor_rules |
| G09 | lightclient_v6.py | 226 | A1 anchor code hash | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a1_code_hash_chain_id_sealers |
| G10 | lightclient_v6.py | 222 | A1 clique needs sealers | replace 'not self.signers' -> 'False' | killed | tests/test_reader_guards_v7.py::test_a1_code_hash_chain_id_sealers |
| G11 | lightclient_v6.py | 391 | A1 chain id | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a1_code_hash_chain_id_sealers |
| G12 | lightclient_v6.py | 500 | A1 code hash of the proven account | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| G24 | lightclient_v6.py | 275 | cold floor includes persist interval | replace '(persisted_ts + self.persist_min_s)' -> 'persisted_ts' | killed | tests/test_reader_guards_v7.py::test_secure_time_cold_start |
| G25 | lightclient_v6.py | 438 | cold start strict | replace 'T.ts > self.cold_floor' -> 'T.ts >= self.cold_floor' | killed | tests/test_reader_guards_v7.py::test_secure_time_cold_start |
| G26 | lightclient_v6.py | 438 | cold start rule removed | replace ' and T.ts > self.cold_floor' -> '' | killed | tests/test_reader_guards_v7.py::test_secure_time_cold_start |
| G27 | lightclient_v6.py | 283 | secure now(): monotonic floor | replace 'max(wall, self.max_block_ts + (time.monotonic() - self._mono_at_max))' -> 'wall' | killed | tests/test_reader_guards_v7.py::test_secure_time_clock_and_expiry |
| G28 | lightclient_v6.py | 721 | expiry boundary | replace 'tnow >=' -> 'tnow >' | killed | tests/test_reader_guards_v7.py::test_secure_time_clock_and_expiry |
| G29 | lightclient_v6.py | 717 | expiry uses secure now | replace 'max(int(out["now_eff"]), T.ts)' -> 'T.ts' | killed | tests/test_reader_guards_v7.py::test_secure_time_clock_and_expiry |
| G30 | lightclient_v6.py | 524 | A2 stored word cap | replace 'nw > 2 * MAX_SIGS or ' -> '' | killed | tests/test_reader_guards_v7.py::test_a2_word_count_refused_before_word_proofs |
| G31 | lightclient_v6.py | 524 | A2 stored word parity | replace ' or nw % 2' -> '' | killed | tests/test_reader_guards_v7.py::test_a2_word_count_refused_before_word_proofs |
| G32 | lightclient_v6.py | 578 | A2 quorum word check | replace 'len(words) > 2 * MAX_SIGS or len(words) % 2' -> 'False' | survived | equivalent: (v6 study) _quorum's word check is only reachable with words from _auth_at, which already enforced count and |
| G33 | lightclient_v6.py | 581 | A2 signer membership | replace ' and s in appr' -> '' | killed | tests/test_reader_guards_v7.py::test_a2_quorum |
| G34 | lightclient_v6.py | 581 | A2 distinct signers | replace '{s for s in signers if s is not None and s in appr}' -> '[s for s in signers if s | killed | tests/test_reader_guards_v7.py::test_a2_quorum |
| G35 | lightclient_v6.py | 583 | A2 quorum (raise dropped) | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a2_quorum |
| G36 | lightclient_v6.py | 582 | A2 threshold boundary | replace 'len(good) < k' -> 'len(good) < k - 1' | killed | tests/test_reader_guards_v7.py::test_a2_quorum |
| G37 | lightclient_v6.py | 542 | A3 unverified epoch | drop raise (-> expression statement) | survived | equivalent: (v6 study) a record signed in an epoch > E is then refused by _set(ep) in _quorum with the same SIGNATURE_IN |
| G38 | lightclient_v6.py | 543 | A3 epoch rule removed | replace 'if ep < E:' -> 'if False:' | killed | tests/test_reader_guards_v7.py::test_a3_old_epoch_records_and_rotated_out_set |
| G39 | lightclient_v6.py | 545 | A3 high-water boundary | replace 'nonce > hw' -> 'nonce >= hw' | killed | tests/test_reader_guards_v7.py::test_a3_old_epoch_records_and_rotated_out_set |
| G40 | lightclient_v6.py | 546 | A3 high-water removed | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a3_old_epoch_records_and_rotated_out_set |
| G41 | lightclient_v6.py | 545 | A3 counter >= 1 | replace 'nonce < 1 or ' -> '' | survived | equivalent: (v6 study) counter 0 of a closed epoch: ds[-1] is the closed chain's last digest, never the forged one -> re |
| G42 | lightclient_v6.py | 550 | A3 digest in the closed chain | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a3_old_epoch_records_and_rotated_out_set |
| G43 | lightclient_v6.py | 569 | A3 digest list folds to the signed chain | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a3_old_epoch_records_and_rotated_out_set |
| G44 | lightclient_v6.py | 603 | A4 deadline >= recordedAt boundary | replace 'au["deadline"] <' -> 'au["deadline"] <=' | killed | tests/test_reader_guards_v7.py::test_a4_deadline_and_recorded |
| G45 | lightclient_v6.py | 604 | A4 deadline >= recordedAt removed | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a4_deadline_and_recorded |
| G46 | lightclient_v6.py | 606 | A4 recordedAt <= ts(T) boundary | replace 'au["recorded"] >' -> 'au["recorded"] >=' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| G47 | lightclient_v6.py | 607 | A4 recordedAt <= ts(T) removed | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a4_deadline_and_recorded |
| G48 | lightclient_v6.py | 608 | A4 new-since boundary | replace 'au["recorded"] <' -> 'au["recorded"] <=' | killed | tests/test_reader_guards_v7.py::test_a4_backdated_new_record |
| G49 | lightclient_v6.py | 824 | A4 new-since removed (releases) | replace 'acc.get("active") != fp and other_ts' -> 'False' | killed | tests/test_reader_guards_v7.py::test_a4_backdated_new_record |
| G50 | lightclient_v6.py | 866 | A4 new-since removed (assignments) | replace 'o if (acc.get("assign") != fp and o) else None' -> 'None' | killed | tests/test_reader_guards_v7.py::test_a6_backdated_new_assignment |
| G51 | lightclient_v6.py | 619 | A5 epoch never rolls back | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a5_forged_set_records |
| G52 | lightclient_v6.py | 631 | A5 set k >= 2 | replace 'k < 2' -> 'k < 1' | killed | tests/test_reader_guards_v7.py::test_a5_forged_set_records |
| G53 | lightclient_v6.py | 631 | A5 set n >= k + 1 | replace 'na < k + 1' -> 'na < k' | killed | tests/test_reader_guards_v7.py::test_a5_forged_set_records |
| G54 | lightclient_v6.py | 631 | A5 set size cap | replace 'na > MAX_SIGS or ' -> '' | killed | tests/test_reader_guards_v7.py::test_a5_forged_set_records |
| G55 | lightclient_v6.py | 635 | A5 set distinct approvers | replace 'len(set(appr)) != na or ' -> '' | killed | tests/test_reader_guards_v7.py::test_a5_forged_set_records |
| G56 | lightclient_v6.py | 635 | A5 set no zero approver | replace ' or ZERO_ADDR in appr' -> '' | killed | tests/test_reader_guards_v7.py::test_a5_forged_set_records |
| G57 | lightclient_v6.py | 640 | A5 set signed in epoch e-1 | replace 'au["epoch"] != e - 1 or ' -> '' | killed | tests/test_reader_guards_v7.py::test_a5_forged_set_records |
| G58 | lightclient_v6.py | 640 | A5 set signed at counter hwA+1 | replace 'au["nonce"] != hwa + 1 or ' -> '' | killed | tests/test_reader_guards_v7.py::test_a5_forged_set_records |
| G59 | lightclient_v6.py | 640 | A5 set deadline | replace ' or au["deadline"] < au["recorded"]' -> '' | killed | tests/test_reader_guards_v7.py::test_a5_forged_set_records |
| G60 | lightclient_v6.py | 644 | A5 set quorum of set e-1 | replace 'self._quorum(d, au["words"], e - 1, f"approver set {e}")' -> 'pass' | killed | tests/test_reader_guards_v7.py::test_a5_forged_set_records |
| G61 | lightclient_v6.py | 649 | A5 epoch floor raised | replace 'epoch > self.floor_epoch' -> 'False' | killed | tests/test_reader_guards_v7.py::test_a5_forged_set_records |
| G70 | lightclient_v6.py | 851 | A6 assignment group namespace | replace 'group_track(name) != track or ' -> '' | killed | tests/test_reader_guards_v7.py::test_a6_assignment_records |
| G71 | lightclient_v6.py | 855 | A6 gateway listed in its assignment | replace 'bytes(gw) not in gws' -> 'False' | killed | tests/test_reader_guards_v7.py::test_a6_assignment_records |
| G72 | lightclient_v6.py | 861 | A6 assignment floor | replace 'sig_seq < self.floor_assign' -> 'False' | killed | tests/test_reader_guards_v7.py::test_a6_assignment_records |
| G73 | lightclient_v6.py | 867 | A6 assignment signatures | replace 'self._check_auth(' -> '(lambda *a, **kw: None)(' | killed | tests/test_reader_guards_v7.py::test_a6_assignment_records |
| G74 | lightclient_v6.py | 590 | A7 equivocation compare | replace 'old != d.hex()' -> 'old == d.hex()' | killed | tests/test_reader_guards_v7.py::test_a7_equivocation |
| G75 | lightclient_v6.py | 592 | A7 equivocation raise | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a7_equivocation |
| G76 | lightclient_v6.py | 612 | A7 counters recorded | replace 'self._note_seen(ep, cls, nonce, d)' -> 'False' | killed | tests/test_reader_guards_v7.py::test_a7_equivocation |
| G79 | lightclient_v6.py | 719 | A8 external revocation honoured | replace 'bytes(manifest_hash).hex() in self.revoked_ext' -> 'False' | killed | tests/test_reader_guards_v7.py::test_a3_external_revocation_old_epoch |
| G80 | lightclient_v6.py | 663 | A8 external message type | replace 't != "revocation"' -> 'False' | killed | tests/test_reader_guards_v7.py::test_a8_external_revocation |
| G81 | lightclient_v6.py | 671 | A8 external nonce >= 1 | replace '0 < nonce' -> '0 <= nonce' | killed | tests/test_reader_guards_v7.py::test_a8_external_revocation |
| G82 | lightclient_v6.py | 671 | A8 external mh length | replace 'len(mh) != 32 or ' -> '' | killed | tests/test_reader_guards_v7.py::test_a8_external_revocation |
| G83 | lightclient_v6.py | 673 | A8 external format check first | replace 'check_sig_format(msg.get("sigs"), limit=MAX_SIGS)' -> 'pass' | killed | tests/test_reader_guards_v7.py::test_a8_external_revocation |
| G84 | lightclient_v6.py | 678 | A8 external epoch rule | replace 'self._epoch_rule(None, ep, nonce, "R", d, "external revocation")' -> 'pass' | survived | equivalent: v7 A9 lets only revocations of the CURRENT epoch E reach the v6 push path; _epoch_rule(ep == E) does nothing |
| G85 | lightclient_v6.py | 679 | A8 external quorum | replace 'self._quorum(d, None, ep, "external revocation", signers=signers)' -> 'pass' | killed | tests/test_reader_guards_v7.py::test_a8_external_revocation |
| G86 | lightclient_v6.py | 680 | A8 external equivocation record | replace 'self._note_seen(ep, "R", nonce, d)' -> 'pass' | killed | tests/test_reader_guards_v7.py::test_a7_external_revocations_equivocate |
| G87 | lightclient_v6.py | 190 | format: count >= 1 | replace '1 <= len(sigs)' -> '0 <= len(sigs)' | killed | tests/test_reader_guards_v7.py::test_a8_external_revocation |
| G88 | lightclient_v6.py | 190 | format: count <= limit | replace '<= limit:' -> '<= limit + 1:' | killed | tests/test_reader_guards_v7.py::test_check_sig_format_unit |
| G89 | lightclient_v6.py | 190 | format: list type | replace 'not isinstance(sigs, list) or ' -> '' | killed | tests/test_reader_guards_v7.py::test_check_sig_format_unit |
| G90 | lightclient_v6.py | 194 | format: element type | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a8_external_revocation |
| G91 | lightclient_v6.py | 196 | format: length | replace 'len(h) != 130' -> 'len(h) < 130' | killed | tests/test_reader_guards_v7.py::test_check_sig_format_unit |
| G92 | lightclient_v6.py | 201 | format: hex | drop raise (-> expression statement) | killed | tests/test_reader_guards_v7.py::test_a8_external_revocation |
| P01 | lightclient_v4.py | 206 | seal hash strips exactly the 65 seal bytes | replace 'extra[:-65]' -> 'extra[:-64]' | killed | tests/test_regression_v7.py::test_a4_older_genuine_reanchor_replay_refused[v7] |
| P02 | lightclient_v4.py | 209 | header field order | replace '_i(blk["gasLimit"]), _i(blk["gasUsed"])' -> '_i(blk["gasUsed"]), _i(blk["gasLimit | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P03 | lightclient_v4.py | 212 | optional header fields hashed | replace 'if blk.get(k) is not None:' -> 'if blk.get(k) is not None and k != "baseFeePerGas | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P04 | lightclient_v4.py | 225 | header hash recomputed and compared | replace 'h != _b(blk["hash"])' -> 'False' | killed | tests/test_lyingnode_v7.py::test_proof_malformed_encodings_typed |
| P05 | lightclient_v4.py | 226 | header hash mismatch (raise dropped) | drop raise (-> expression statement) | killed | tests/test_lyingnode_v7.py::test_proof_malformed_encodings_typed |
| P06 | lightclient_v4.py | 227 | header hash = recomputed hash | replace 'self.hash = h' -> 'self.hash = _b(blk["hash"])' | survived | equivalent: self.hash is only assigned after h == the served hash was checked |
| P07 | lightclient_v4.py | 230 | seal length >= 97 bytes | replace '< 97' -> '< 66' | killed | tests/test_lyingnode_v7.py::test_header_extradata_tamper |
| P08 | lightclient_v4.py | 231 | no seal (raise dropped) | drop raise (-> expression statement) | killed | tests/test_lyingnode_v7.py::test_header_extradata_tamper |
| P09 | lightclient_v4.py | 232 | seal = last 65 bytes | replace '[-65:]' -> '[-66:-1]' | killed | tests/test_regression_v7.py::test_a4_older_genuine_reanchor_replay_refused[v7] |
| P10 | lightclient_v4.py | 234 | recovery id in {0, 1} | replace 'v not in (0, 1)' -> 'v not in (0, 1, 2, 3)' | survived | equivalent: a recovery id 2 / 3 makes eth_keys raise in the seal recovery, which is reported as the same SEAL_INVALID |
| P11 | lightclient_v4.py | 241 | seal recovery failure typed | replace 'except Exception as ex:' -> 'except ValueError as ex:' | killed | tests/test_lyingnode_v7.py::test_header_extradata_tamper |
| P12 | lightclient_v4.py | 229 | seal checked in clique mode | replace 'if clique:' -> 'if False:' | killed | tests/test_regression_v7.py::test_a4_older_genuine_reanchor_replay_refused[v7] |
| P13 | lightclient_v4.py | 240 | seal hash over the header without the seal | replace 'strip_seal=True' -> 'strip_seal=False' | killed | tests/test_regression_v7.py::test_a4_older_genuine_reanchor_replay_refused[v7] |
| P14 | lightclient_v4.py | 248 | signer list = extraData[32:-65] | replace '[32:-65]' -> '[33:-65]' | killed | tests/test_regression_v7.py::test_a4_older_genuine_reanchor_replay_refused[v7] |
| P15 | lightclient_v4.py | 249 | signer list: every 20-byte entry | replace 'range(0, len(lst), 20)' -> 'range(0, len(lst) - 20, 20)' | killed | tests/test_regression_v7.py::test_a4_older_genuine_reanchor_replay_refused[v7] |
| P16 | lightclient_v4.py | 256 | nibble order | replace '[x >> 4, x & 15]' -> '[x & 15, x >> 4]' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P17 | lightclient_v4.py | 263 | HP leaf flag | replace '>= 2' -> '> 2' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P18 | lightclient_v4.py | 264 | HP odd-length path | replace 'flag % 2 == 1' -> 'flag % 2 == 0' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P19 | lightclient_v4.py | 264 | HP even-length path skips the pad nibble | replace 'n[2:]' -> 'n[1:]' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P20 | lightclient_v4.py | 277 | nodes looked up BY HASH (positional fallback) | replace '            if len(want) != 32 or want not in nodes:\n                raise ReadE | killed | tests/test_lyingnode_v7.py::test_proof_node_byte_flip |
| P21 | lightclient_v4.py | 277 | missing node typed | replace ' or want not in nodes' -> '' | killed | tests/test_lyingnode_v7.py::test_proof_node_byte_flip |
| P22 | lightclient_v4.py | 273 | empty trie | replace 'root == EMPTY_TRIE' -> 'False' | killed | tests/test_lyingnode_v7.py::test_header_null_retry_wrong_number_and_head |
| P23 | lightclient_v4.py | 285 | branch child by path nibble | replace 'node[path[i]]' -> 'node[path[i] ^ 1]' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P24 | lightclient_v4.py | 287 | absence through an empty branch child | replace 'if child == b"":' -> 'if False:' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P25 | lightclient_v4.py | 293 | leaf path must equal the rest of the key | replace 'node[1] if path[i:] == seg else None' -> 'node[1]' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P26 | lightclient_v4.py | 294 | absence through an extension mismatch | replace 'path[i:i + len(seg)] != seg' -> 'False' | killed | tests/test_regression_v7.py::test_a9_ledger_old_epoch_revocation_push_refused_after_rotation[v7] |
| P27 | lightclient_v4.py | 296 | extension consumes its path | replace 'i += len(seg)' -> 'i += len(seg) + 1' | killed | tests/test_reader_guards_v7.py::test_a3_old_epoch_records_and_rotated_out_set |
| P28 | lightclient_v4.py | 299 | node arity (raise dropped) | drop raise (-> expression statement) | survived | equivalent: a node with another arity is decoded from the same hash again in the next loop iteration and ends in 'proof  |
| P29 | lightclient_v4.py | 275 | proof depth bound | replace 'range(200)' -> 'range(3)' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P30 | lightclient_v4.py | 284 | branch value at the end of the path | replace 'node[16] or None' -> 'node[16]' | survived | equivalent: a value in a branch's 17th slot at the END of the path needs a key that is a prefix of another key; all keys |
| P31 | lightclient_v4.py | 320 | every signature word pair | replace 'len(words) - 1' -> 'len(words) - 2' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P32 | lightclient_v4.py | 322 | y-parity bit | replace 'vs >> 255' -> 'vs >> 254' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P33 | lightclient_v4.py | 322 | s mask | replace '(1 << 255) - 1' -> '(1 << 256) - 1' | killed | tests/test_reader_guards_v7.py::test_a2_quorum |
| P34 | lightclient_v4.py | 321 | r / vs word order | replace 'words[i], "big"), int.from_bytes(words[i + 1]' -> 'words[i + 1], "big"), int.from | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P35 | lightclient_v4.py | 325 | invalid signature word -> None (typed) | replace 'except Exception:' -> 'except ValueError:' | killed | tests/test_reader_guards_v7.py::test_a2_unrecoverable_signature_words_ignored |
| P36 | lightclient_v6.py | 157 | mapping key: int big-endian | replace '"big"' -> '"little"' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P37 | lightclient_v6.py | 158 | mapping key: bytes left-padded | replace 'rjust' -> 'ljust' | survived | equivalent: every bytes mapping key the reader uses (manifest hash, gateway id, track) is exactly 32 bytes, so rjust and |
| P38 | lightclient_v6.py | 163 | mapping slot = keccak(key . slot) | replace 'self._pad(k) + self._pad(s)' -> 'self._pad(s) + self._pad(k)' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P39 | lightclient_v6.py | 161 | mapping base slot | replace 'self.base[label][0]' -> 'self.base[label][0] + 1' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P40 | lightclient_v6.py | 168 | array element offset | replace '+ i' -> '+ i + 1' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P41 | lightclient_v6.py | 168 | array data at keccak(slot) | replace 'int.from_bytes(keccak(slot.to_bytes(32, "big")), "big") + i' -> 'slot + 1 + i' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P42 | lightclient_v6.py | 172 | field byte offset | replace '(word >> (8 * off))' -> '(word >> off)' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P43 | lightclient_v6.py | 172 | field width | replace '((1 << (8 * nb)) - 1)' -> '((1 << (8 * nb + 8)) - 1)' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P44 | lightclient_v6.py | 176 | top-level packed variable offset | replace 'self.field(w, off,' -> 'self.field(w, 0,' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P45 | lightclient_v6.py | 149 | struct member offset | replace 'm["offset"]' -> '0' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P46 | lightclient_v6.py | 149 | struct member slot | replace 'int(m["slot"])' -> '0' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P47 | lightclient_v6.py | 498 | account RLP field order | replace '_nonce, _bal, sroot, chash' -> '_nonce, _bal, chash, sroot' | killed | tests/test_reader_guards_v7.py::test_a1_code_replaced |
| P48 | lightclient_v6.py | 497 | absent account typed | drop raise (-> expression statement) | killed | tests/test_lyingnode_v7.py::test_header_null_retry_wrong_number_and_head |
| P49 | lightclient_v6.py | 509 | storage proofs matched BY KEY | replace '{int(x["key"], 16): x for x in r["storageProof"]}' -> 'dict(zip(slots, r["storage | killed | tests/test_lyingnode_v7.py::test_proof_duplicate_reorder_ignored_fields_harmless |
| P50 | lightclient_v6.py | 515 | storage value from the proof, not the JSON | replace 'int.from_bytes(rlp.decode(v), "big") if v is not None else 0' -> 'int(x["value"], | killed | tests/test_lyingnode_v7.py::test_proof_duplicate_reorder_ignored_fields_harmless |
| P51 | lightclient_v6.py | 513 | missing storage proof typed | drop raise (-> expression statement) | killed | tests/test_lyingnode_v7.py::test_proof_storage_entry_ops |
| P52 | lightclient_v6.py | 322 | null header retried | replace 'all(blk is not None for blk in blks)' -> 'True' | killed | tests/test_lyingnode_v7.py::test_header_null_retry_wrong_number_and_head |
| P53 | lightclient_v6.py | 327 | lagging node exhausted (raise dropped) | drop raise (-> expression statement) | killed | tests/test_lyingnode_v7.py::test_header_batch_answer_ops |
| P54 | lightclient_v6.py | 374 | tip window hash-linked | replace ' and h.parent != prev' -> ' and False' | killed | tests/test_lyingnode_v7.py::test_header_field_tamper_with_rehash |
| P55 | lightclient_v6.py | 352 | full linking: parent hash | replace 'h.parent != prev or ' -> '' | killed | tests/test_lyingnode_v7.py::test_header_field_tamper_with_rehash |
| P56 | lightclient_v6.py | 305 | in-turn difficulty | replace 'h.number % n' -> '(h.number + 1) % n' | killed | tests/test_regression_v7.py::test_a4_older_genuine_reanchor_replay_refused[v7] |
| P57 | lightclient_v6.py | 311 | epoch header signer list (linked) | replace ' and h.signer_list() != self.signers' -> ' and False' | killed | tests/test_lyingnode_v7.py::test_header_resealed_consensus_rules |
| P58 | lightclient_v6.py | 367 | epoch header signer list (tip sync) | replace ' or h.signer_list() != self.signers' -> '' | killed | tests/test_lyingnode_v7.py::test_header_resealed_consensus_rules |
| P59 | lightclient_v6.py | 309 | recency window | replace 'recent[-lim:]' -> 'recent[-lim:-1]' | killed | tests/test_lyingnode_v7.py::test_header_resealed_consensus_rules |
| P60 | lightclient_v6.py | 303 | unknown sealer typed | replace 'if h.signer not in self.signers:' -> 'if False:' | killed | tests/test_lyingnode_v7.py::test_header_field_tamper_with_rehash |
| P61 | lightclient_v6.py | 333 | header time never decreases | replace 'h.ts < prev_ts' -> 'h.ts < prev_ts - 3600' | killed | tests/test_lyingnode_v7.py::test_header_field_tamper_with_rehash |
| P62 | lightclient_v6.py | 335 | header time future tolerance | replace '+ self.future_tol' -> '+ self.future_tol + 7200' | killed | tests/test_lyingnode_v7.py::test_header_future_tolerance |
| P63 | lightclient_v6.py | 430 | checkpoint header unchanged | replace 'H.hash != h' -> 'False' | killed | tests/test_lyingnode_v7.py::test_header_checkpoint_header_replaced |
