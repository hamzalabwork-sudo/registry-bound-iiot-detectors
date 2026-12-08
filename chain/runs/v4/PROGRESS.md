# v4 progress notes (written as work proceeds; newest at the bottom)

- 2026-12-03: read reviews/round3/TRIAGE.md, R2, R3, R9 (probes), R5/R6/R10 (headings + B1/G3/freshness), RESULTS_V3.md,
  v3 code. Plan ("narrow + core fixes"): (1) ModelRegistryV4.sol (A1-A4 fixes, every gateway-relevant action carries
  k EIP-712 signatures stored on chain, proposal rate limit, flag cooldown, suspension keeps n >= k+1), V3 bug repro
  tests, Foundry invariants, Halmos/SMTChecker if feasible; (2) lightclient_v4 (approver-signature verification +
  rotation chain, clock floor, header timestamp checks, epoch re-anchor, fetch-on-new-block, keep-alive HTTPS);
  (3) boot_v4/gateway_v4/formats_v4 (python -I -S, lock mandatory, allow-list, no cold start without fresh read,
  data-only bundles, input-domain enforcement); (4) TUF delegations baseline; (5) EXPECTED_V4 + freeze + OTS BEFORE any
  harness cell; (6) runs; (7) RESULTS_V4.md.
- ModelRegistryV4.sol written + compile_v4.py (19,747 B runtime) + chain_v4.py. tests/test_bugs_v4.py (unit tests,
  pre-freeze, allowed): -k v3 -> 7 failed (A1, A2a, A2b, A3, A4a, A4b, A5 reproduced on V3), -k v4 -> 7 passed.
- lightclient_v4.py (approver-signature checks + set chain, MAC state, clock floor, header-time checks, epoch re-anchor,
  fetch-on-new-block, keep-alive Rpc with CONNECT proxy) + attacks_v4.py (Forger: forged storage on anvil = colluding
  sealers; file probes; memory bit flip). tests/test_lightclient_v4.py 7/7 pass (unit tests, pre-freeze).
- foundry/test/InvariantV4.t.sol: 6 invariants (single-key ghost incl. floors/no OK-version roll-back/flag cooldown,
  C1 active consistent, verify BOTH directions, revocation global across tracks, stored signatures valid, budgets and
  n >= k+1) pass 256 x 64 (pre-freeze dev run; one handler bug fixed: the "cancelled honest signature" used an
  uncancelled nonce). tests/test_registry_v4.py 10/10 pass (unit tests).
- Halmos: installing into a scratch venv (not the user's Python).
- formats_v4 (data-only bundles), boot_v4 (-I -S -B, mandatory MAC'd lock, file + directory allow-list incl. cached
  .pyc, env binding, BOOT_NOT_ISOLATED), gateway_v4 (no cold start without a fresh read, two monitor threads,
  registry read outside the lock, input-domain flags, worker config over the pipe), convert_v4: runtime_v4.json =
  1,297 files (isolated reference install). tests/test_gateway_v4.py (functional smoke only, no attack scenario) passes.
- Halmos 0.3.3 running in background on foundry/test/HalmosV4.t.sol (dev run, verification tool).
- Pre-freeze DEVELOPMENT runs (declared; none of them is a harness cell, none wrote to runs/v4 result files):
  * pytest of new code: tests/test_bugs_v4.py (V3 7 failed = findings reproduced, V4 7 passed), test_registry_v4.py
    10/10, test_lightclient_v4.py 7/7, test_tufrepo_v4.py 1/1, test_gateway_v4.py 1/1 (functional smoke: boot + load +
    infer + domain flags; no attack), test_attacks_v4.py 2/2 (memory bit flip in a dummy child; probe files compile).
  * verification tools: forge InvariantV4 256 x 64 (one failing run = handler bug, fixed; then 6/6 pass); Halmos
    HalmosV4 (first run: setUp failed - vm.addr symbolic, fixed with concrete addresses; second run in progress).
  * setup (not cells): runs/v4/runtime_v4.json (1,297 files), runs/v4/purechain_pin.json (read-only RPC; head
    1,978,610, same 4 sealers as v3).
  These outcomes are marked known_before_freeze in EXPECTED_V4.json (classes control / reproduction).
- harness_v4.py (R, G, K, T), harness_v4c.py (C), harness_v4pc.py (P), bench_v4.py (rates / memory / tuf),
  backdoor_v4.py (E4), mutate_v4.py, expected_v4.py, frozen_v4.py written. ots_stamp.py recreated in the scratchpad
  (the v3 copy was gone). Next: Halmos result -> EXPECTED_V4 -> freeze + OTS -> runs (scratchpad run_v4.sh).
- Halmos dev probes (10-min cap each, declared): A3 PASS 22.6 s, A1 PASS 29.9 s, A2 assignment floor PASS 553 s,
  single-signature PASS 0.4 s, A2 revocation-global did not finish (timeout). Harness cap set to 1,200 s per check,
  solver assertion timeout 60 s. EXPECTED: revocation-global = "timeout" (class control, known).
- FREEZE 1: 2026-12-02T16:09Z (01:09 KST 12-03). EXPECTED_V4.json: 107 cells (58 protection, 3 limit, 15 reproduction,
  22 control, 9 measurement; 24 known before the freeze) + 52 files -> runs/v4/FROZEN_V4.txt sha256
  eb2488eb...c8d6, stamped on 4 OpenTimestamps calendars (FROZEN_V4.txt.ots). No harness cell had run.
  Launching scratchpad run_v4.sh: R, G, K, T (anvil) -> PureChain deploy + P -> bench tuf / rates / memory ->
  backdoor -> C (suites, deep fuzz, Halmos, Slither, mutation).
- Part R (freeze 1): 6/7 cells as pre-registered. R_v3_hostile_bundle_code: ERROR (harness defect: the hostile code
  raised inside exec - v3 answered CODE_LOAD_ERROR, so the probe never reached the revocation step). To fix after
  all freeze-1 runs (attack code: guard getattr), re-freeze, re-run this cell (NOT confirmatory).
- Part G (freeze 1): 13/28 cells as pre-registered; 15 deviate, ALL from two harness / test-environment defects
  (diagnosed post hoc, no gateway logic involved):
  (a) the harness reused ONE manifest for many cells; the state-roll-back cell revoked it, and with v4's GLOBAL
      revocation every later registration of that manifest reverted (ManifestIsRevoked) -> 7 error rows;
  (b) anvil (automine) stamps every block at least 1 s after its parent, so bursts of harness transactions push block
      times ahead of the wall clock (measured: +39 s after 40 quick transactions); the gateway's future-timestamp
      check (15 s tolerance) then rejects the chain (READ_REJECTED_HEADER_TIME) -> 8 cells refused with the wrong code.
      PureChain is not affected (sealers stamp real time). Planned fix: anvil specs use future_tolerance_s = 3600
      (documented; the future check itself is tested on synthetic chains in Part T and runs at 15 s on PureChain);
      one fresh manifest per cell. Re-run after freeze 2 (NOT confirmatory).
- 01:13 KST: orchestrator stopped after Part K (Part K finishes under freeze 1); T, PC, bench, backdoor, C not started under freeze 1. Fixes -> freeze 2 next.
- Part K (freeze 1): 7/8 as pre-registered; K_sealers_rollback_older_signed_release ERROR (anvil block time ahead of the
  wall clock -> HEADER_TIME in the harness's own reader). Part T (freeze 1): 10/10 as pre-registered (confirmatory).
- FREEZE 2: 2026-12-02T16:15Z. Changed after freeze 1 (harness / attack tooling only, no gateway, reader, contract or
  expectation change): attacks_v4.py (hostile probe: isinstance(c, type) - torch.ops returned an object for any
  attribute name), harness_v4.py (anvil specs future_tolerance_s = 3600; one manifest per cell where a cell revokes or
  rolls back). EXPECTED_V4.json unchanged. FROZEN_V4.txt sha256 73a6dad4...19eb1, stamped on 4 calendars.
  Freeze-1 records kept: FROZEN_V4_freeze1.txt(.ots), harness_{R,G,K}_freeze1.json, logs/part_{R,G,K}_freeze1.log.
  Re-run under freeze 2: R, G, K (NOT confirmatory for the cells whose freeze-1 outcome was seen); T not re-run
  (freeze-1 result stands). PC, bench, backdoor, C run for the first time under freeze 2.
- Freeze-2 re-runs: R 7/7, G 29/29, K 8/8 as pre-registered (re-runs of seen cells are NOT confirmatory; see RESULTS_V4). Now PureChain deploy + Part P.
- Part P (freeze 2) on PureChain: 6/6 cells as pre-registered. Registry 0x... (runs/v4/purechain_v4.json, block
  1,978,611, gas 4,662,103, on-chain code keccak = compiled 0x8f06c37e...bf0c). Revocation latency c=2 median 4.36 s
  (n=10, 3.67-5.83 s); group of 3 slowest 4.75 s; resync over a 1,000-block gap 238 ms / 75.9 kB. BUT the bandwidth
  prediction FAILED: 43.4 kB socket bytes per read (3.7 GB/day at 1 s), 2.7 proof rounds per read, only 11 of 119
  reads reused a cached answer (PureChain produced a new block almost every second in that window).
- DEFECT FOUND POST HOC in gateway_v4.py: py_cmd passed "-X disable_remote_debug" (underscore); CPython 3.14 expects
  "-X disable-remote-debug"; under -I the PYTHON_DISABLE_REMOTE_DEBUG variable is ignored too. So every v4 gateway so
  far ran with PEP 768 remote debugging ENABLED (boot info: remote_debug_enabled = True). Fix -> freeze 3; all parts
  that start gateways are re-run under freeze 3 (R, G, K, T, P, bench, backdoor, C). Orchestrator stopped; the
  running "bench_v4.py tuf" (no gateway process involved) is allowed to finish as a freeze-2 record.
- bench_v4.py tuf (freeze 2): 4/4 cells as pre-registered (kept as bench_v4_tuf_freeze2.json; re-run under freeze 3).
- FREEZE 3: 2026-12-02T16:27Z. Changed: gateway_v4.py ("-X disable-remote-debug"); runs/v4/runtime_v4.json
  regenerated (gateway_v4.py is part of the approved runtime image). FROZEN_V4.txt sha256 bfedb8c3...5f01, stamped on
  4 calendars. Freeze-2 records kept (*_freeze2.json, FROZEN_V4_freeze2.txt(.ots), pc_freeze2/, logs/*_freeze2.log).
  Re-running everything under freeze 3: R, G, K, T, P (same PureChain registry), bench tuf / rates / memory, backdoor, C.
- Freeze-3 runs: R 7/7, G 29/29 (boot info now remote_debug_enabled = false), K 8/8, T 6/8: T_header_time_decreasing
  and T_resync_beyond_max_catchup_synthetic ERROR with SEAL_INVALID on the HONEST synthetic chain. Diagnosis (post
  hoc): READER BUG inherited from v3 - the pinned sealer list is sorted as checksummed STRINGS (mixed case), clique's
  in-turn order is by address BYTES; for some random test sealer sets the two orders differ and an honest in-turn
  block is rejected (liveness bug, not a safety bug). Freeze 1 drew a key set where both orders agreed. PureChain's
  pinned set sorts identically both ways (checked), so P and bench are unaffected; anvil rows (dev mode) never check
  signers. Fix after the freeze-3 pipeline: sort by integer value -> freeze 4; re-run T, the lightclient unit tests
  and P under freeze 4.
- Freeze-3 runs done: R 7/7, G 29/29, K 8/8, T 6/8 (reader sort bug, sec. 3.4), P 6/6 (latency median 4.77 s;
  48.7 kB per read), bench tuf 4/4, bench rates (ss +5.9 / +6.1 pp of one core at 5 / 40 rows/s; A/A ~0; 45.9 kB per
  read, 0.88 of reads fetched proofs), memory (bare / ss / wk USS 177 / 195 / 373 MB). Now backdoor, then Part C.
- backdoor_v4 (freeze 3): ASR 0.9997 / 0.9956 / 0.782 (X-IIoTID / CIC / Edge); Edge prediction not met. Part C running.
- Freeze-3 Part C CRASHED after the suites (harness defect: the forge output contains box-drawing characters and
  harness_v4c wrote it with the cp949 locale encoding); its suite rows (C_repro_v3 7/7 reproduced, C_fixed_v4 7/7,
  4 unit suites passed) are only in logs/part_C_freeze3_crashed.log; no harness_C.json.
- FREEZE 4: 2026-12-02T17:35Z. Changed: lightclient_v4.py (pinned sealers sorted by address value, clique order;
  sec. 3.4 bug), tests/test_lightclient_v4.py (regression test), harness_v4c.py (UTF-8 output files);
  runtime_v4.json regenerated. FROZEN_V4.txt sha256 7ce5d4b1...e05e, stamped on 4 calendars. Freeze-3 records kept
  (*_freeze3.json, FROZEN_V4_freeze3.txt(.ots), partC_freeze3, pc_freeze3, logs/*_freeze3*). Re-run under freeze 4:
  T, G, K, P, C. NOT re-run (argued unaffected, stated): R (v3 code only), bench tuf / rates / memory (PureChain's
  pinned set sorts identically by string and by value; TUF/anvil rows never check sealers), backdoor (no reader).
- Freeze-4 runs: T 10/10, G 29/29, K 8/8, P 6/6, C 43/43 (deep fuzz 1,024 x 128 pass; Halmos 4 proved + 1 timeout as
  registered; Slither no High; hand mutants 15/15 killed (fuzz alone 9/15), generated guard deletions 37/37 killed
  (fuzz alone 9/37)). freeze_check_end_f4: equals freeze 4. Tables: runs/v4/tables_v4.md (107/107 in the final files;
  36 strictly confirmatory freeze-1 cells). RESULTS_V4.md written. DONE.
