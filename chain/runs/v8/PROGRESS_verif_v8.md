# PROGRESS - v8 contract-side worker (TRIAGE A6; round-7 R2 M6)
Append-only, UTC. DEVELOPMENT only (pre-freeze): no registered cell is run by this worker before the main agent's
freeze. New files only: foundry/test/InvariantV8.t.sol, verif_v8.py, diff_verify_v8.py, expected_v8_V.py, runs/v8/verif/.
ModelRegistryV6.sol (frozen, sha256 fda0aad9...) and every v1-v7 file untouched. Dev outputs: scratchpad/v8verif/dev.
Dev seeds (never registered): Foundry 0x8d01, 0x8d02; differential 8001-8003. Registered: Foundry 0x5e8a17, differential
8101-8105.

- ~01:05Z read ModelRegistryV6.sol, InvariantV7.t.sol, verif_v7.py, PROGRESS_verif_v7.md, chain_v6.py, attacks_v6
  ForgerV6, lightclient_v6/_v7 (_verify_at, verify), fuzz_reader_v7 build_history.
- ~01:10Z wrote foundry/test/InvariantV8.t.sol = InvariantV7 text (renamed V7 -> V8) + adversarial selector
  aVersionNotIncreasing (honest k signatures, right counter, live deadline; version EQUAL to the floor on even seeds,
  LOWER on odd seeds when the floor > 0; 20 selectors) + deterministic FixedV8VersionNotIncreasing (equal / lower ->
  exact VersionNotIncreasing revert; floor / active / counter unchanged; control v6 accepted). No new invariant was
  needed: an accepted non-increasing release trips the existing handler check in _apply ("I3: version floor not increased
  by a release"), reported through invariant I1. Wrote verif_v8.py (invariants / negctl with --suite v8|v7, 12 v7
  mutants + C13 "VersionNotIncreasing check removed", part V).
- ~01:15Z DEV (seed 0x8d01, 64 x 128): v7 suite (InvariantV7) vs C13: MISSED (no invariant broken; its fixed tests pass;
  baseline passes) - the reported defect reproduced.
- ~01:20Z DEV (seed 0x8d01, 64 x 128): v8 suite vs C00 + 13 controls: 13/13 DETECTED, baseline passes. C13: I1 broken
  (handler: I3 floor not increased), aVersionNotIncreasing 457 calls / 181 reverts on the mutant (457 / 457 on the
  frozen contract), FixedV8VersionNotIncreasing fails on C13. C11 also fails the FixedV8OwnTrack tests (as in v7).
- ~01:22Z DEV invariants v8 suite, seed 0x8d02, 64 x 128 on the frozen contract: 8/8 invariants, sanity, 3/3 fixed
  tests PASS; every adversarial selector (14) reverted on every call (aVersionNotIncreasing 446/446).
- ~01:30-01:45Z wrote diff_verify_v8.py (Solidity verify() via eth_call at the reader's block with nowTs = int(reader
  now_eff) vs ProofReader.verify(); fields code, track, id, version, expiresAt, activeId, activeManifest, epoch; honest:
  follower reader per (gateway, mode) after every action + fresh readers on the final state, any difference or refusal
  = mismatch; mutated: 16 single storage rewrites on an evm_snapshot, fresh + follower-copy readers, accepted answer must
  equal the contract's). Reader class: --reader v8|v7|auto (lightclient_v8 not written yet -> dev used ProofReaderV7).
  DEV seed 8001 (16 actions; many own releases reverted - gateway assigned): honest 1,632 comparisons, 0 mismatches,
  0 refusals; mutated 3,072 queries, 2,394 same, 678 refused (SIGNATURE_INVALID 666, ROLLBACK 12), 0 accepted-different;
  but honest codes covered only 0/1/2/5. Generator fixed (gateways 0-1 never assigned, more revokes / warps, 20 actions).
  DEV 8002: honest 2,016 / 0 mismatches (codes 0-5 all covered: OK 34, NO_ACTIVE 1,386, MISMATCH 312, EXPIRED 2, REVOKED
  264, NOT_ACTIVE 18); mutated 3,072: 2,614 same, 458 refused (SIGNATURE_INVALID 440, ROLLBACK 18), 0 accepted-different.
  DEV 8003: honest 2,016 / 0 (codes 0/1/2/5); mutated 2,880: 2,348 same, 532 refused, 0 accepted-different. ~3 min/seed.
- ~01:50Z expected_v8_V.py (7 cells, all known_before_freeze = true: every outcome was observed in development).
  verif_v8.py part: harness_v8_common.py did not exist yet -> part falls back to harness_v7_common ONLY in blinded mode
  (registered mode refuses without harness_v8_common); smoke uses --reader auto (= v7 while lightclient_v8 is missing),
  registered uses --reader v8.
- ~01:55Z BLINDED SMOKE (P4_BLIND=scratchpad/v8verif/blind_smoke1, P4_SMOKE: dev seeds 0x8d01 / 8001, 4 x 16 campaign,
  negctl 4 x 16 with --only C13, 4 actions x 4 manifests): errors=0; all 7 registered cell names present (structure
  only; outcomes not read). harness_v8_common / lightclient_v8 absent at smoke time (v7 common + v7 reader were used).
- (after the main agent's message: harness_v8_common.py and lightclient_v8.ProofReaderV8 exist) verif_v8.py: the
  differential now always uses --reader v8 (smoke and registered); registered part imports harness_v8_common (fallback to
  v7 common only in blind mode, not taken now). BLINDED SMOKE 2 (scratchpad/v8verif/blind_smoke2, P4_SMOKE, dev seeds
  0x8d01 / 8001): errors=0, all 7 cell names present, reader = lightclient_v8.ProofReaderV8 (outcomes not read).
  Main agent overrides known_before_freeze -> false for the invariants cell and the three diff cells in expected_v8.py.
