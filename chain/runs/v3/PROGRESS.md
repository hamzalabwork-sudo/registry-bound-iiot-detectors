# v3 progress notes (written as work proceeds; newest at the bottom)

- 2026-12-02: read TRIAGE A/B/C/E/F, R2/R3/R5/R6/R9/R10, v2 code. Plan: (1) ModelRegistryV3 + A1-A4 repro on V2,
  (2) chain_v3 verified reader (clique seal + eth_getProof), (3) gateway_v3 supervisor-serves, (4) TUF strong,
  (5) EXPECTED_V3 + FROZEN_V3 + OTS, (6) runs, (7) RESULTS_V3.md.
- ModelRegistryV3.sol (19,827 B runtime), compile_v3.py, chain_v3.py written. tests/test_bugs_a1_a4.py: V2 fails all
  4 (A1-A4 reproduced), V3 passes (dev run, to be re-run after the freeze). tests/test_registry_v3.py 13/13 (dev).
  foundry/test/InvariantV3.t.sol: 5 invariants pass 256x64 (dev). mutate_v3.py smoke: A1 mutant killed, A5 action-hash
  mutant survives forge (expected; pytest kills it). frozen_v3.py written.
- lightclient_v3.py (clique seal + linkage + recency + eth_getProof MPT + code hash) works read-only on PureChain;
  tests/test_lightclient_v3.py 5/5 (anvil equivalence + synthetic clique incl. 1 vs 3 sealers).
- NEXT: formats_v3 / convert_v3 / gateway_v3 / boot_v3 (supervisor serves, sealed state, runtime lock).
- formats_v3 / convert_v3 / gateway_v3 / boot_v3 / attacks_v3 / netsim_v3 / tufrepo_v3 / harness_v3 written.
  runtime.json closure ~1,270 files, ~400 MB (torch_cpu.dll 306 MB). Dev runs go to runs/v3/dev (P4_V3_DEV=1), NOT
  evidence. Part S dev: all 18 cells behave as designed (after fixing a harness bug: anvil timestamp interval 0 froze
  the chain clock).
- FREEZE 1: 2026-12-02T08:49Z. EXPECTED_V3.json (168 cells: 80 protection, 27 limit, 39 measurement, 17 control,
  5 reproduction) + 41 code files -> runs/v3/FROZEN_V3.txt sha256 9be82b3a...ce47, stamped on 4 OpenTimestamps
  calendars (FROZEN_V3.txt.ots). Every result file embeds frozen_v3.code_hashes(). Dev runs before the freeze are
  in runs/v3/dev (not evidence). A dev deployment of ModelRegistryV3 on PureChain exists (runs/v3/dev/
  purechain_v3_dev.json, 0x27Ee...33FA) - NOT the evaluation registry.
- Run order (sequential, logs in runs/v3/logs): C, S, U, A, W, E, B, fleet anvil; PC deploy + run + fleet PC; bench.
- Local runs (frozen code, all result files equal_freeze): C 39/44 cells match (deviations: forge alone killed 6/17
  mutants vs 10 predicted; mutant revoked_manifest_rereleasable survives every suite), S 18/18, U 15/15, A 21/21
  (63 rows, 3 datasets), W 3/3, E 18/18, B 30/30. Then PC (deploy+run+fleet) and bench (scratchpad
  run_pc_bench_v3.sh).
- PC: 19/19 cells; registry 0x2CB8315876AE065cd41bF3eb3Af084bA35306Ab5. heartbeat_v3.py receipt-logging thread died
  after a few receipts (unguarded get_block on a lagging node); POST HOC reconstruction from chain events:
  posthoc_v3_chain_events.py -> runs/v3/posthoc_chain_events_v3.json (148 service heartbeats, 172 deployer txs =
  150 spam + 22 second sender). NOTE: that read-only post-hoc query (~1 min) overlapped the first minute of
  bench rates rep 0.
- POST-HOC DIAGNOSIS of the fuzz deviations: InvariantV3.t.sol handler bug - in hDeadIntent and cRevoke / cActivate /
  cClear / cFlag an external view call inside the call arguments consumed vm.prank, so those calls were issued by
  the handler (NotApprover) instead of the approver: no withdrawn/cancelled/expired proposal was ever created and the
  compromised key never actually proposed revoke/activate/clear or flagged. C3 invariant also lacked monotonicity.
  Deeper fuzz (1024 x 128) on the freeze-1 handler: same 5 survivors (runs/v3/posthoc_deep_fuzz_v3.txt).
- FREEZE 2: 2026-12-02T10:47Z. Changed: foundry/test/InvariantV3.t.sol (prank fix + monotone floors in _snap),
  tests/test_registry_v3.py (staged re-release of a revoked manifest must revert). EXPECTED_V3.json unchanged.
  FROZEN_V3.txt sha256 ab5ff8ee...0731, stamped (4 calendars). Freeze-1 records kept: FROZEN_V3_freeze1.txt(.ots),
  harness_C_freeze1.json, mutation_v3_freeze1.json, partC_freeze1/, mutants_freeze1/. Re-running Part C (affected).
- Freeze-2 Part C re-run: 44/44 cells (fuzz alone 10/17 = predicted set; all suites 17/17). Bench, fleet, PC done.
  Post hoc: lockcheck 1.02 s; chain: all 411 txs in the window ours, 333/572 blocks empty; group revocation on PC
  re-done (1 tx). RESULTS_V3.md and runs/v3/tables_v3.md written. DONE.
