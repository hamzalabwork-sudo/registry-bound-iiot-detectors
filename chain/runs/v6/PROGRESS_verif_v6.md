# PROGRESS - v6 verification worker (R2 M3: Foundry invariants of ModelRegistryV6 + mutation testing of lightclient_v6)
Append-only log, UTC times. DEVELOPMENT (pre-freeze). Writes only new files.

- 2026-12-04T05:19Z start. Read ModelRegistryV6.sol, lightclient_v6.py, attacks_v6.py, chain_v6.py, tests/test_lightclient_v6.py,
  tests/test_r2_regression_v6.py, foundry/test/InvariantV4.t.sol, foundry/foundry.toml. Layout: the existing suites import the
  contract via the remapping registry/=../ (foundry/src/README.txt: nothing is copied), so InvariantV6.t.sol imports
  registry/ModelRegistryV6.sol directly; no copy into foundry/src. Tools: forge 1.10.1 (scratchpad), slither on PATH (global Python).
- 05:20-05:40Z TASK A: wrote foundry/test/InvariantV6.t.sol (HandlerV6 with an independent ghost model; 17 target selectors:
  4 honest k-signed kinds, withdraw, warp, 11 adversarial classes; invariants I1-I8; + InvariantV6BypassProbe (expected to FAIL)
  + FindingV6OwnTrackBypass deterministic reproduction). Builds go to the scratchpad (--out/--cache-path, failure persist dir in
  scratchpad); one early probe run wrote cache/invariant/failures/InvariantV6BypassProbe (new files, mine) - removed.
- 05:26Z Slither 0.11.5 (global Python install) on a scratchpad copy of ModelRegistryV6.sol: 8 results, none High/Medium
  (timestamp x4 Low; assembly x1 Informational; immutable-states x2 + cache-array-length x1 Optimization). Saved runs/v6/verif/slither_v6.{txt,json}.
- 05:33Z first 1000x256 campaign: all 8 invariants PASS, but honest register/revoke reverted ~87% (6-manifest pool exhausted by
  revocations) -> enlarged the manifest pool to 32; 32x256 smoke: honest register/revoke reverts 5/498. Final campaign relaunched.
- 05:35-05:55Z TASK B: wrote tests/test_reader_guards_v6.py (23 tests, fresh registry per test, ForgerV6 on anvil). Fixes during
  development: expected MISMATCH (2) not NO_ACTIVE for the other-track manifest; rolled-back wall clock must stay within the
  future tolerance for a FRESH reader; re-activating an old record trips A4 (new-since) before the per-track floor in the same
  reader -> the floor is tested with a rebooted reader carrying persisted floors; non-member signers chosen explicitly. 23/23 pass twice.
- 05:39Z (correction: the previous entry's "05:35-05:55Z" bracket should read 05:30-05:36Z.) Wrote mutate_reader_v6.py:
  92 static mutants (anchored by unique line text; line numbers reported from the mutated file), drop-raise = the raise
  becomes an expression statement. Dry run: all 92 apply and compile. Snapshot of the kill-suite file used for the BEFORE run:
  runs/v6/verif/test_reader_guards_v6.before.py.txt. BEFORE run launched (4 workers).
- 05:39Z Reader observation reproduced (scratchpad v6verif/repro/repro_a4_first_record.py): a reader that viewed an own
  track EMPTY (NO_ACTIVE) at ts0 later ACCEPTS a k-signed record with recordedAt = ts0-20 and deadline = ts0-10; the same backdating
  is refused when the slot previously held a release. Reported to the coordinator, not fixed (lightclient_v6.py is not mine).
- 05:32-05:40Z final Foundry campaign (seed 0x7636): InvariantV6 1000 runs x depth 256 = 256,000 calls, 8/8 invariants PASS
  (481 s); honest selector reverts: hRegister 1536/15125, hRevoke 1564/15028 (business rules: revoked manifest pool), all
  other honest 0; every adversarial selector reverted on every call (11 classes, 14,896-15,265 calls each). FindingV6 test PASS.
  Probe campaign (256 x 64) run after it. Logs: runs/v6/verif/forge_invariant_v6_{main,probe}.txt.
- 05:44-05:51Z mutation BEFORE run (guard suite = runs/v6/verif/test_reader_guards_v6.before.py.txt): 85/92 killed, 396 s.
  Survivors: M17 (re-anchor epoch check E != max -> E > max), M30 (stored word cap), M86 (external revocation not recorded
  for equivocation) = test gaps; M31, M32, M37, M41 pre-declared equivalent. Output runs/v6/verif/mutation_reader_v6_dev_before.{json,md}.
- 05:47Z added 3 tests (test_reanchor_old_epoch_refused_after_rotation, test_a2_word_count_refused_before_word_proofs,
  test_a7_external_revocations_equivocate); --only check: M17, M30, M31, M86 all killed. M31 removed from EQUIVALENT (observable:
  the mutant proves word slots before refusing). AFTER run launched -> runs/v6/mutation_reader_v6_dev.json.
- 05:47-05:54Z mutation AFTER run: 89/92 killed (377.5 s, 4 workers; baseline and end-of-run baseline both pass); survivors
  M32, M37, M41 = pre-declared equivalent -> 1.0 excluding equivalent. Output runs/v6/mutation_reader_v6_dev.{json,md}
  (reader sha256 3ae56d80c6c567540ae0cb38ac7cb2a5b41a4ac07a8282fdbf906be97c830f1c). Afterwards only a robustness edit to the
  script (subprocess decoding utf-8/replace; no change to mutants, suite or verdict logic).
- ~05:55-06:05Z non-vacuity check of InvariantV6.t.sol (scratchpad projects, 12 hand-mutated contract copies, 64 runs x 128,
  seed 0x7636): first pass 11/12 detected; C05 (a re-release clears a revocation) missed because no handler action ever
  re-released a revoked manifest -> added selector aReReleaseRevoked (18 selectors); rerun 12/12 detected. Saved
  runs/v6/verif/invariant_v6_negative_controls.json (+ the driver as negctl_invariant_v6.py.txt). Final 1000x256 campaign + probe re-run on
  the final test file (sha256 41d2221d...).
- 06:03-06:10Z FINAL Foundry campaign on the final test file (sha256 41d2221d...), seed 0x7636: InvariantV6 1000 runs x depth 256 =
  256,000 calls, 8/8 invariants PASS (7 m 23 s); 18 selectors, 14,033-14,440 calls each; all 12 adversarial selectors reverted on
  every call; honest reverts hRegister 942/14,206, hRevoke 926/14,033 (revoked-manifest pool), others 0. FindingV6 deterministic
  test PASS. Probe (256 x 64 = 16,384 calls): I7 (and the handler ghost, which also checks I7) broken, shrunk to 2 calls:
  hAssign(0) -> xOwnTrackBypass(0); the other 6 invariants pass.
- 06:12Z done. No existing file modified; no files written under foundry/out or foundry/cache by the final runs (the early probe
  failure file was removed at 05:31Z).
- 06:12Z correction: forge also wrote foundry/cache/test-failures (rerun list of the probe's failing invariants; did not exist before) - removed. Coordinator: run the probe with FOUNDRY_INVARIANT_FAILURE_PERSIST_DIR set and expect this rerun file to be written.
