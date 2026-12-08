# v9 progress notes (newest at the bottom; times UTC)

Work order: v9 = v8 + TARGETED fixes for the round-8 audit (reviews/round8/TRIAGE.md section A: A1-A5) and cheap
evidence gaps (R4 M1 suites/fuzzers re-run, R2 M2/M3 differential classification + compound mutations + revocation
latency, R5 M1 cost behind the same channel, R9 range check vs per-batch hash + served-release fault study, binomial
bounds). No redesign. v1-v8 files and results untouched; v9 lives in new files (`*_v9*.py`, `tests/test_*v9*.py`,
`runs/v9/`, `RESULTS_V9.md`). Contract unchanged (ModelRegistryV6).

## How to resume
1. Read this file to the bottom; the last STATUS line says what is running where.
2. Pre-registration rule: NO registered v9 cell runs before runs/v9/EXPECTED_V9.json + FROZEN_V9_freezeN.txt with an
   OTS submission AND a verified RFC 3161 token (freetsa; fallback DigiCert = environment deviation). Regression tests
   (each run on the v8 component FIRST, failing for the reported reason) are development, known before the freeze.
   Blinded smokes only before the freeze (P4_BLIND + P4_SMOKE).
3. s28: `ssh -o BatchMode=yes s28`; work under ~/certus/paper4/v9/; interpreter ~/certus/paper4/v7/venv/bin/python.
   Never touch other users' / projects' jobs (~/tnnls) or ~/.config/atfa/purechain.key. Delete every v9 key copy on
   s28 at the end and confirm with `find ~ /tmp`.
4. Desktop Python: scratchpad/p5venv/Scripts/python.exe (restore with runs/v8/scripts/restore_tools.sh if missing).
   Run scripts from chain/ or a scratchpad SUBFOLDER (scratchpad/inspect.py shadows the stdlib in the scratchpad root).

## Parts and file ownership
- main (desktop): lightclient_v9.py, tuf_v9.py, gateway_v9.py, channel_v9.py, launch_v9.py, boot_v9.py,
  provision_v9.py, harness_v9_common.py, frozen_v9.py, tests/test_regression_v9.py, harness_v9k.py (parts K ledger
  reader, T TUF reader, A gateway-level: fork evidence alert/gossip, revocation-to-refusal latency, R reader suites +
  fuzzers on v9), expected_v9.py (+ expected_v9_K/T/A/R inline), score_v9.py, RESULTS_V9.md.
- worker "s28-plant" (A5 plant socket, R5 cost behind the same channel): harness_v9p.py, bare_server_v9.py,
  tests/test_regression_v9_linux.py, expected_v9_P.py, expected_v9_C.py, runs/v9/scripts/*s28_P*, PROGRESS_s28plant.md.
  May fix gateway_v9 plant code / provision_v9 in development (logged as development system fixes).
- worker "s28-fault" (R9 range check vs per-batch hash, digest cost profile, served-release fault study):
  harness_v9f.py, faultsearch_v9.py, expected_v9_F.py, runs/v9/fault/, runs/v9/scripts/*s28_F*, PROGRESS_s28fault.md.
  May fix gateway_v9 range-check code in development (logged).
- worker "verif" (R2 M2/M3 differential): diff_verify_v9.py, verif_v9.py, expected_v9_V.py, runs/v9/verif/,
  PROGRESS_verif.md.

## Log
- 2026-12-08 ~06:40 UTC: read TRIAGE (A, B10-B13), R2, R3, R4, R5, R6, R9, RESULTS_V8, v8 PROGRESS, lightclient_v6-v8,
  tuf_v6-v8, gateway_v6-v8, channel_v6, provision/boot/launch_v8, harness_v8 common/k, expected/score/frozen_v8.
- ENVIRONMENT (again): scratchpad p5venv python.exe and foundry binaries missing at the start; restored with
  runs/v8/scripts/restore_tools.sh (venv --upgrade; foundry archive sha256 997c006f... verified). No code change.
- R6 reproductions re-run on v8 (scratchpad/r6/r6_clique_v8.py): N = 6, 3 colluders, forged root ACCEPTED at T = 397;
  deep fork FORK at gap 4 then branch B ACCEPTED at gap 32 (T = 77). Reproduced.
- Development (main): lightclient_v9.py (A1 c_eff = max(c, signed c, floor(N/2)) + confirmed-tail distinct-sealer
  count; A2 descent link of the tip-sync gap (<= 4096 headers), conflict -> evidence (both sealed c-confirmed branches)
  -> FORK latch until a k-signed re-anchor, pushed/gossiped evidence verified against the own sealer set; A3 monotone
  clock base; A4 pushed revocation deadline >= secure now, carried rotation deadline >= last confirmed block time),
  tuf_v9.py (A3 clock base; A4 pushed revocations metadata unexpired + not a superseded version), channel_v9.py
  (no identity before auth), gateway_v9.py (v9 readers, fork-evidence alert + gossip, plant socket 0660 + SO_PEERCRED +
  per-peer cap + 2 s pre-auth, range-check option, timing counters), launch_v9 / boot_v9 (copies: boot gateway_v9),
  provision_v9 (socket dir 0750 + plant group), harness_v9_common.py, frozen_v9.py.
- Dev check with R6's scripts against ProofReaderV9 (scratchpad/v9dev): N = 6 -> c_eff 3, the 3-block fork no longer
  reaches T (T = 396 honest root); deep fork: FORK at gap 4 (latched), FORK_LATCHED at gap 32; drip: visible age
  2.0, 4.0, 6.0, 8.0, 10.0, 12.0 s over 6 steps (v8: 0-2 s).
- Development (main, cont.): launch_v9 / boot_v9 / provision_v9 fixed in development (provision record path, v9 reader
  names in the warm-up, boot_v9 docstring syntax; lightclient_v9 re-exports the v8 helper names); tests/test_gateway_v9.py
  passes (launched v9 gateway, anvil, plant channel v9: infer, status, refused plant load, pushed revocation).
- tests/test_regression_v9.py (desktop): v8 variants 13/13 FAIL for the reported reasons (runs/v9/dev/
  regression_v8_failures.txt: 3 of 6/7 colluders forge (N = 6, 7); signed c = 2 anchor accepted for N = 6; branch B
  accepted at gap 32; offline reader accepts B; no accept_fork_evidence; drip ages stay ~0 (ledger, TUF); expired
  pushed revocation accepted; stale carried rotation accepted; TUF expired / superseded push accepted; no
  FORK_EVIDENCE alert); v9 21 passed (runs/v9/dev/regression_v9_full.txt).
- scen_v9.py (scenario helpers shared by tests and harness), suites_v9.py (R4 M1: earlier suites with their own
  reader generation rebound to v9; env P4_TARGET=v8 for the v8 contrast).
- R4 M1 development (runs/v9/dev/suites/): failing tests on v9 vs v8 substitution:
  test_lightclient_v6 1 (v9 only: external revocation with deadline 1 is refused SIGNATURE_EXPIRED before the
  signature-count check - A4 design), test_reader_guards_v6 6 (same 6 on v8: v7 push epoch rule, v7 superseded floor,
  v7 re-anchor schema x3, v8 monotone revocations), test_reader_guards_v7 4 (same 4 on v8: v8 monotone revocations /
  push field ranges nonce > 0 / current-set push), test_lyingnode_v7 7 (3 also on v8: REVOKED answers whose
  informational-field proofs are corrupted stay REVOKED with zero fields - the v8 freeze-2 design; 4 v9 only: tip-sync
  gap headers are now linked (A2 descent), so a tampered / re-hashed / malleated gap header is refused FORK instead of
  SIGNER_UNKNOWN or left unseen ("same")), test_r2_regression_v6 / test_tuf_v6 / test_regression_v7 /
  test_regression_v8: 0 failures. Classified as designed rule changes; registered as "failures_as_classified" (known).
  Fuzzer dev runs (seed 901): fuzz_reader_v7 30 cases 0 violations (189 s); fuzz_lyingnode_v7 20+20 cases 0
  violations; fuzz_tuf_v6 21 cases 0 (16 s). Registered on NEW seeds 9101-9105.
- WORKER HAND-BACKS (all three idle, waiting for the freeze message):
  * s28-plant: harness_v9p.py (P, C), bare_server_v9.py, plantpeer_v9.py, tests/test_regression_v9_linux.py (s28: 9
    passed, 6 xfailed v8), expected_v9_P (30 cells, 26 known) / _C (15 cells; ranges set after a dev run -> marked
    known by expected_v9.py), scripts sync_s28_PC_v9.sh / run_s28_PC_v9.sh. DEVELOPMENT SYSTEM FIX in gateway_v9
    _conn_inner: plant_auth_timeout_s was per-receive (slow-loris kept slots: 4/4 open after 8 s) -> a timer closes
    the socket at the deadline unless the handshake completed. Deployment requirement: the supervisor must be in the
    plant group to chown the socket (setpriv --groups=1002 in the namespace / SupplementaryGroups=plant). v8 dev
    contrast: another account holding 8 slots -> plant served 0 of 50 attempts in 10 s; HELLO leaks gateway / boot_id /
    build. Smokes P (271 s) and C (94 s): 0 errors, all cells present. No keys left on s28.
  * s28-fault: harness_v9f.py, faultsearch_v9.py, expected_v9_F (165 cells, 43 known), runs/v9/fault/targets_v9.json
    (SERVED 25-feature release; 6 classes incl. 3 in-range), POST HOC searches (served: 444 of 38,866 single bit-30
    flips catastrophic; 33-feature: 324 of 42,962). DEVELOPMENT SYSTEM FIXES in gateway_v9 range check: numpy fast
    path, post-batch range check (WEIGHT_RANGE_POST), atomic detector/reference swap in _install, counter
    range_check_cpu_s. Cost finding (dev): bare digest 0.46 ms (SHA-256 65 %); in-gateway ~3.5 ms per batch explained
    by idle gaps between requests (CPU frequency / cache cold: 1.9 ms per digest when spaced 26 ms with the core idle,
    0.55 ms when busy-waiting), closed loop 1.75 ms; range check 0.44 ms per batch (8x cheaper). Smoke 0 errors, 165
    cells. No keys left on s28.
  * verif: diff_verify_v9.py / verif_v9.py / expected_v9_V (14 cells, new seeds 9101-9105 not known); reference model
    + limits in the module docstring; harness finding: anvil_setStorageAt rewrites the head state in place (pad block
    added); dev seeds 9001-9003: 0 honest mismatches, OK 12-19 % of honest comparisons, 0 reference-model
    violations, 0 follower forged serves; v8 vs v9 identical except the A3 clock at boundary probes. Smoke 0 errors.
- harness_v9k.py (K, T, A, R), expected_v9.py (286 cells), score_v9.py (+ one-sided 95 % Clopper-Pearson bounds),
  runs/v9/scripts/freeze_v9.sh, run_desktop_v9.sh written. Blinded smokes K, T, A, R running (desktop).
- 14:30 UTC: blinded smokes K, T, A, R (desktop; outputs scratchpad/v9dev/blind): 0 harness errors, every registered
  cell present (A.log shows TUF HTTP-server thread tracebacks at shutdown - connection resets, not cells).
- 14:32 UTC FREEZE 1: `sh runs/v9/scripts/freeze_v9.sh 1` -> EXPECTED_V9.json (286 cells, 125 known; A 6, C 15, F 165,
  K 36, P 30, R 12, T 8, V 14) and FROZEN_V9_freeze1.txt (257 files, sha256
  dca3b0902e71963bbe9bfd9a1e2138c53cbd6e50b7b584f5abbc10c232e3e782). OTS submitted to 4 calendars (.ots, .ots.bak).
  RFC 3161 freetsa REJECTED ("Error during serial number generation", as in v8) -> ENVIRONMENT deviation: DigiCert
  token .digicert.tsq/.tsr "Granted", serial 0xF416B781F644FD2741029C88CC9F7450, "Dec 8 14:32:58 2026 GMT",
  openssl ts -verify against the Git ca-bundle: Verification OK. Both stamps BEFORE any registered cell.
- 14:33 UTC RUNS STARTED on freeze 1: desktop runs/v9/scripts/run_desktop_v9.sh (K, T, A, R, then V; logs
  runs/v9/logs); s28: synced plant_run and run_f (frozen_v9 check equal on both), ~/certus/paper4/v9/run_all_s28_v9.sh
  (P + C, then F; done marker ~/certus/paper4/v9/run_all_done.txt).
- ~14:38 UTC ENVIRONMENT: the scratchpad foundry directory (anvil.exe) VANISHED during part K (present for the A smoke
  at ~14:25; cause unknown - same symptom as v8 deviation 4). The three anvil-based K cells (K9_A4_withdrawn_*) ran
  at that moment: 15/15 repetitions harness error FileNotFoundError "anvil not found" -> DIFF (environment). Foundry
  restored 14:40:28 UTC (runs/v8/scripts/restore_tools.sh, archive sha256 997c006f... verified) BEFORE part A started;
  a watch loop now restores the binaries if they vanish again (runs/v9/logs/tools_watch.txt). No code change.
- Registered results so far (freeze 1): K 33/36 (3 DIFF = environment: anvil vanished, 15/15 reps FileNotFoundError);
  DESCRIPTIVE re-run of those three cells on the same freeze-1 code (rerun_k_withdrawn_v9.py ->
  runs/v9/descriptive/K9_withdrawn_rerun.json): v9 expired-withdrawn refused 5/5 (SIGNATURE_EXPIRED), v8 accepted 5/5,
  v9 unexpired-withdrawn accepted 5/5 (limit) - as registered, not scored. T 8/8. A 6/6 (+2 descriptive push-latency
  rows: 0.015 / 0.008 s). R 11/12: R9_fuzz_reader_v7_h2_s9102 DIFF - 2 fresh-reader P1 cases (g3, group mode,
  clone_release + reactivate: a fresh reader shown genuine records in a combination no honest state had) = the
  registered fresh-gateway mix-and-match limit, which fuzz_reader_v7 lists under "violations" (same class as v7
  deviation 12) -> PREDICTION (my oracle "no_violation" ignored that the fuzzer counts fresh-reader P1 cases);
  descriptive v8-reader contrast on the same seed running (runs/v9/descriptive/fuzz_reader_v7_h2_s9102__v8reader.*).
  Fuzzer JSONs copied to runs/v9/fuzz/. s28: P 30/30, C 15/15 as registered; F running; desktop V running.
- 16:30-16:38 UTC: s28 F done (165/165; frozen check equal) and desktop V done (14/14). F results copied (sha256
  equal). s28 KEY CLEANUP 16:31 UTC: deleted ~/certus/paper4/v9/work_f/p4v9_F_* (gateway supervisor / alert / plant
  keys, local TUF keys); `find ~ /tmp` (venv / site-packages / .cache pruned) for *.key / *.pem / *keys* / p4v9*: only
  ~/.config/atfa/purechain.key (untouched), ~/.ssh/authorized_keys and two unrelated .npy files of another project; no
  p4v9 process. freetsa: 24 retries 14:33-16:28 UTC all rejected (logs/freetsa_retries.txt). tools watch: no further
  loss of binaries after 14:40.
- score_v9.py -> tables_v9.md / score_v9.json: 286 cells, 282 as registered, 4 DIFF, 0 missing; 158 confirmatory, 157
  matched (confirmatory DIFF R9_fuzz_reader_v7_h2_s9102, prediction). RESULTS_V9.md written. Desktop: no test key left
  in Temp (pytest dirs checked), scratchpad TUF fuzz workroot deleted.
STATUS 16:45 UTC: v9 complete. Nothing running (desktop and s28). Workers idle (not re-woken: the coordinator ran
their registered parts with their scripts).
