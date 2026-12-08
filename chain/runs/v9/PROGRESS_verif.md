# PROGRESS - v9 worker "verif" (R2 M2 / M3, TRIAGE B10: differential classification + compound mutations)
Append-only, UTC. DEVELOPMENT only until the main agent's freeze message. Owned files: diff_verify_v9.py, verif_v9.py,
expected_v9_V.py, runs/v9/verif/, this file. Local anvil only (no PureChain). lightclient_v9.py is NOT edited here
(a reader defect is reported to the main agent with a reproduction).

- 2026-12-08 ~12:35-12:50Z read runs/v9/PROGRESS.md, RESULTS_V8 sections 8/9/12, PROGRESS_verif_v8.md, diff_verify_v8.py,
  verif_v8.py, expected_v8_V.py, R2 M2/M3/minor 5, TRIAGE B10, ModelRegistryV6.sol (verify, register, revoke, assign),
  lightclient_v6/_v7/_v8/_v9 (verify paths, _observe_active, _check_assignment, clock), attacks_v6.ForgerV6, chain_v6,
  harness_v9_common.
- ~13:00Z wrote diff_verify_v9.py (DEVELOPMENT). REFERENCE MODEL + LIMIT LIST written in its module docstring and coded
  in reference() BEFORE any registered seed (registered seeds 9101-9105 never run in development; dev seeds 9001-9003):
    classes per mutated query: A0 = contract at the PRE-mutation block B0, A1 = contract at the mutated block T, both
    with nowTs = q (the reader's q = max(int(now_eff), ts(T))); invisible A1 == A0, visible otherwise; refused | pre
    (== A0) | forged (== A1 != A0) | mixed_{pre,forged}_code | mixed_other.
    R0 invisible -> accepted answer must equal A0; R1 code 0/3 -> record (track, m, version, expiry) genuine (+ group:
    assignment in force genuine for g and track); R2 code 2/5 with active -> active record genuine; R3 code 4 only if
    A0 = 4; R4 follower that answered REVOKED for m in the honest run must answer 4; R5 forged serve (code 0, A0 not
    OK or other signed content): fresh -> LIMIT L_FRESH_ROLLBACK (genuine record/assignment: rollback, unrevoke,
    reassign); follower -> violation if m verified-revoked / version < verified floor / assignment id < verified one,
    else LIMIT L_FOLLOWER_NO_VIEW. Other accepted differences: L_ID (same signed content, other storage id),
    L_REVOKED_FIELDS, L_UNREVOKE_NONSERVING (fresh or never-verified), L_DENY (OK -> non-serving),
    L_NONSERVING_INFO (+ sub-tag trackof_R2minor5 = R2 minor 5: trackOf rewrite answered non-OK without
    _check_assignment). Anything else = V_OTHER. The follower's verified view is derived from its honest answers only.
- DEV FINDING (harness, not reader): anvil_setStorageAt rewrites the state of the HEAD block in place, so an eth_call
  at the head block taken before the mutation shows the mutated value (scratchpad/v9verif/probe/anvil_hist.py: epoch
  @B0 0 -> 5 after setStorage without mining). First dev try: all 1,536 mutated queries "invisible". Fix: one empty pad
  block after B0; mutations are written on the pad and mined into T; after every evm_revert the registry storage root
  must equal the honest one (asserted). (v8's differential compared only with the mutated block, so it was unaffected.)
- DEV small run (9001, 8 steps / 8 manifests / 15 mutations, v9 reader): honest 420 / 0 mismatches; mutated 1,536
  queries, 214 visible: fresh forged 24 / refused 83, follower forged 16 / refused 91; 0 violations; categories
  L_NONSERVING_INFO (14 of them trackof_R2minor5), L_ID 1 (fresh, forge_replay), L_DENY 2. 129 s.
- ~13:20Z DEV 9001 full settings (24 steps, 16 manifests, 30 mutations, v9): honest 1,271 / 0 mismatches / 0 refusals;
  codes NO_ACTIVE 706, MISMATCH 235, REVOKED 170, NOT_ACTIVE 82, OK 43, EXPIRED 35 -> OK only 3.4 %: own mode of the
  assigned gateways 2/3 and group mode of 0/1 never had an active release; all 3 probes were own-track. Mutated 7,680
  queries, 1,224 visible; 0 violations; follower forged serves 0; fresh forged serves 6 (L_FRESH_ROLLBACK: 4 rollback,
  2 unrevoke); follower unrevoke 32 / 32 answered REVOKED; R2 minor 5 cases 47 fresh / 47 follower. 640 s.
  Generator changed (development): every track gets a 30-day release before g2/g3 are assigned; probes alternate own /
  group; pairs without a track get 1 random query (others 2); 20 manifests. Re-running 9001-9003 with v9 and v8.
- ~13:35-13:50Z generator fixes (development): set order of bytes made the manifest re-use choice hash-randomised ->
  sorted; a forced revocation at the end if the random steps revoked nothing (9002 had none: unrevoke types skipped);
  group probes only on a group with an assigned gateway; >= 2 probes per history. Re-ran 9001-9003 (v9) + 9002 (v8).
  DEV RESULTS (final generator; 24 steps, 20 manifests, 30 mutations; runs/v9/verif/dev/*.json):
  | seed | honest cmp / mism | OK | EXP | REV | NO_ACT | MISM | NOT_ACT | fresh +1/0 | visible / 9,600 | violations | fol. forged serve | fresh L_FRESH_ROLLBACK | fol. unrevoke | minor5 f+f |
  | 9001 | 1,360 / 0 | 165 | 64 | 102 | 289 | 496 | 244 | 6/6 | 1,476 | 0 | 0 | 6 (3 rollback, 1 reassign, 2 unrevoke) | 31 REV + 1 refused / 32 | 144 |
  | 9002 | 1,128 / 0 | 210 | 15 | 16 | 173 | 491 | 223 | 2/2 | 1,558 | 0 | 0 | 12 (8, 2, 2) | 32 / 32 | 138 |
  | 9003 | 1,046 / 0 | 189 | 16 | 41 | 166 | 462 | 172 | 3/3 | 1,274 | 0 | 0 | 4 (2 rollback, 2 reassign) | 32 / 32 | 172 |
  Visible by class (9001 / 9002 / 9003): fresh forged 374/376/253, refused 364/403/384; follower pre 30/30/32,
  mixed_pre_code 1/2/0, forged 170/190/162, refused 537/557/443 (follower forged = L_NONSERVING_INFO, L_REVOKED_FIELDS,
  L_DENY only). Refusal codes SIGNATURE_INVALID / ROLLBACK. L_FOLLOWER_NO_VIEW never observed. ~860-900 s per seed with
  4 runs in parallel.
  v8 CONTRAST (ProofReaderV8, same seed 9002, same history): honest and mutated counts IDENTICAL to v9 (all classes,
  categories, refusal codes); the only difference is the follower clock: v8 followers hit the boundary exactly
  (delta +1/0/-1: 2/2/2), v9 followers are 1-2 s later (delta +1/-2: 2/2; A3 monotone clock keeps the elapsed real
  time while the probe blocks advance chain time by 1 s). Not a defect (the contract gets the same q).
- ~13:50-14:00Z NEGATIVE CONTROLS of the oracle (dev 9001, 10/10/15): mut_nomono (no revoked_ext record, no floor /
  superseded check) -> 15 V_FOLLOWER_UNREVOKE; a mutant with ONLY the quorum check removed -> 0 violations (forged
  records still refused by counter equivocation / epoch digest chain: defence in depth); mut_nosig (whole _check_auth
  skipped) -> V_NONGENUINE_VERIFIED 3 + V_NONGENUINE_ACTIVE 16 per reader kind. Registered as a control cell.
- expected_v9_V.py: 14 cells (V9_...), all known_before_freeze = false (new seeds). verif_v9.py part = 5 registered
  seeds (9101-9105, sequential) + both mutants on 9101 (10/10/15).
- ~14:00Z BLINDED SMOKE (P4_BLIND=scratchpad/v9verif/blind_smoke1, P4_SMOKE=1; dev seed 9001, 6/6/15, mutants 6/6/15):
  errors = 0; all 14 cell names present; reader lightclient_v9.ProofReaderV9; diff_verify_v9 / verif_v9 /
  expected_v9_V in the code-hash manifest; nothing written under runs/v9 (outcomes not read).
- No reader defect found. No PureChain use. Waiting for the main agent's freeze message before any registered run.
