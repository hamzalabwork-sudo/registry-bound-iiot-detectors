# PROGRESS - v7 contract-side verification worker (targeted fix A11; round-6 R2 M6 (d)-(f))
Append-only log, UTC times. DEVELOPMENT only (pre-freeze): no registered cell is run by this worker. Writes only new files;
ModelRegistryV6.sol (frozen, sha256 fda0aad9...) and every v1-v6 file are untouched.

- 2026-12-04T12:30Z start. Read reviews/round6/R2.md M6, runs/v6/PROGRESS_verif_v6.md, foundry/foundry.toml,
  foundry/test/InvariantV6.t.sol, runs/v6/verif/negctl_invariant_v6.py.txt, runs/v6/verif/slither_v6.txt. Snapshot of the
  chain/foundry tree taken before any run (scratchpad foundry_tree_before_v7verif.txt).
- 12:33Z anchor check of the 12 v6 mutants against the FROZEN source: C01-C10, C12 occur exactly once; C11's v6 anchor
  'if (trackOf[ownOf] != bytes32(0)) revert OwnTrackOfAssignedGateway(ownOf);' occurs 0 times (pre-fix text). The driver
  uses the frozen source's only OwnTrackOfAssignedGateway guard for C11 and flags it as ADAPTED (reported to the coordinator).
- 12:33-12:35Z wrote foundry/test/InvariantV7.t.sol (InvariantV6 suite renamed HandlerV7 / InvariantV7; probe contract
  dropped; v6 probe selector xOwnTrackBypass -> ordinary adversarial selector aOwnTrackRelabel (19 selectors); stale
  FindingV6OwnTrackBypass replaced by FixedV7OwnTrackRejected: 2 deterministic tests asserting the FIXED behaviour).
  Compiled in a scratchpad project (v7verif/devproj): OK. Whole file, dev seed 0x7636, runs 8 x depth 32: 4/4 tests pass
  (8/8 invariants, test_setup_sanity, both FixedV7 tests). forge coverage smoke (8 x 32) in the same project: works (~1 s).
- 12:35-12:37Z wrote chain/verif_v7.py (sub-commands invariants / negctl / slither / coverage; --blind DIR).
- 12:37Z first driver dev run failed in make_project (Windows rmtree of a forge cache dir, WinError 145) -> every run now
  gets a fresh, never-reused project dir <work>/<name>_<UTC tag>_<pid> (no deletion). Added --outdir (non-blind output dir).
- 12:38Z DEV (not blind, outputs in scratchpad v7verif/dev_invariants): `invariants --seed 0x7636 --runs 8 --depth 32`:
  8/8 invariants PASS, test_setup_sanity PASS, 19 selectors, both FixedV7OwnTrackRejected tests PASS, foundry dir diff empty.
- 12:38Z DEV parse check of the failure path (NOT one of the 12 mutants; scratchpad projects parsecheck*_notamutant, seed 0x1,
  16 x 32): (a) removing the VersionNotIncreasing check is NOT caught (no handler action relays an equal / lower version:
  suite gap, reported to the coordinator); (b) removing `revokedManifest[mh] = true;` -> I1 + I4 FAIL, reasons parsed from
  forge --json correctly.
- 12:38-12:41Z BLIND: `negctl --seed 0x7636 --blind <scratchpad>/v7verif/blind_negctl_dev` (64 x 128, C00 baseline + 12
  mutants): "ran ok" (all anchors applied incl. adapted C11, every project compiled and produced results), 136 s. Outputs NOT
  read.
- 12:41Z BLIND: `slither --blind <scratchpad>/v7verif/blind_slither_dev`: "ran ok", 2 s. Outputs NOT read.
- 12:41-12:42Z DEV coverage (scratchpad v7verif/dev_coverage): 8 x 32 works (1.3 s); 64 x 128 = 26 s; invariants 64 x 128 =
  11 s campaign. Estimates: invariants 1000 x 256 ~6-8 min; coverage 1000 x 256 ~13-16 min; negctl ~2.5 min; slither <1 min.
- 12:42Z removed chain/__pycache__/verif_v7.cpython-314.pyc (mine, from the parse-check import). chain/foundry tree vs the
  start snapshot: only the new test/InvariantV7.t.sol (and the test/ dir mtime) changed; nothing under foundry/out or
  foundry/cache. runs/v7/verif/ not created (no registered output written). Hashes: ModelRegistryV6.sol fda0aad9...
  (frozen, unchanged), InvariantV7.t.sol 41f3e537801a93034db9b3919f8313399d9005396db1bab143033975dc0aa946,
  verif_v7.py dc03412867f1229ac6e04e704b341740ca552eaeaf2369e7227cd15a9927d6b8. Done.
