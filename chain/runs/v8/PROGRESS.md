# v8 progress notes (newest at the bottom; times UTC)

Work order: SMALL, TARGETED fixes for the round-7 code audit (reviews/round7/TRIAGE.md section A: A1-A6, plus the boot
items of B5 and the cost cell of B6). No redesign, no features beyond the list. v1-v7 files and results untouched; v8
lives in new files (`*_v8*.py`, `runs/v8/`, `RESULTS_V8.md`).

## How to resume
1. Read this file to the bottom; the last STATUS line says what is running where.
2. Pre-registration rule: NO v8 cell runs before runs/v8/EXPECTED_V8.json + FROZEN_V8_freezeN.txt (OTS + RFC 3161
   verified). Regression tests (each run on the v7 component FIRST, failing for the reported reason) are development,
   known before the freeze. Blinded smokes only before the freeze.
3. s28: `ssh -o BatchMode=yes s28`. Delete every v8 key copy on s28 at the end; leave ~/.config/atfa/purechain.key.
4. Desktop Python: scratchpad/p5venv/Scripts/python.exe (Python 3.14, system + user site packages). Run scripts from
   chain/ or a scratchpad SUBFOLDER (scratchpad/inspect.py shadows the stdlib in the scratchpad root).

## Work split (file ownership)
- main: lightclient_v8.py, tuf_v8.py, gateway_v8.py (A1, A2, A3 + per-batch hash option of A5), tests/test_regression_v8.py,
  harness_v8k.py (K8/T8 cells), expected_v8.py, score_v8.py, frozen_v8.py, harness_v8_common.py, RESULTS_V8.md.
- worker "detector" (POST HOC, A4/A4b): chain/xiiotid_netonly_v8.py, detector_*_v8.py, runs/v8/detector/, harness_v8b.py.
- worker "contract" (A6): foundry/test/InvariantV8.t.sol, verif_v8.py, diff_verify_v8.py, runs/v8/verif/.
- worker "s28" (B5 boot items, A5 faults, B6 cost): launch_v8.py, boot_v8.py, provision_v8.py, attacker_v8.py,
  harness_v8s.py (G8, M8, C8).

## Log
- 00:40 UTC: read TRIAGE (A), R2, R6, R7, R9, RESULTS_V7, v7 PROGRESS, v7 reader / TUF / gateway / launch / boot code.
- 00:45 UTC: ENVIRONMENT: scratchpad/p5venv/Scripts/python.exe and scratchpad/foundry/*.exe had disappeared (cause
  unknown; scratchpad cleanup). Restored: `python -m venv --upgrade` of p5venv (run from scratchpad/v8tools, because
  scratchpad/inspect.py shadows the stdlib), include-system-site-packages set back to true, sortedcontainers
  reinstalled (hypothesis needs it); foundry restored from scratchpad/foundry_dl/foundry_v1.10.1_win32_amd64.zip
  (sha256 997c006f... equal to the recorded .sha256), anvil 1.10.1 (7c15a1dd).
- 00:55-01:16 UTC: workers "detector" (POST HOC A4/A4b) and "contract" (A6) ran in parallel and handed back:
  detector: split rebuilt at 25 features (no vector in two splits; no test label used), network-only release retrained
  on s28 CPU (5 seeds, frozen protocol; export seed 1), stream tau 0xbeeaf7e9, CIC non-empty-window tau 0xbe44062b,
  exports + harness_v8b.py (NOT run; registration waits for the freeze). Details runs/v8/detector/DETECTOR_V8.md.
  contract: InvariantV8.t.sol (handler aVersionNotIncreasing), C13 control: v7 suite misses it, v8 suite detects it
  (dev seed 0x8d01); differential test diff_verify_v8.py (dev seeds 8001-8003: 0 mismatches); cells expected_v8_V.py.
- 01:16-02:10 UTC (main): lightclient_v8.py (A1 head bound, arithmetic epoch headers, RpcV8 response cap + overall
  deadline, bounded lock wait, A3 monotone revocations + revocation-first + rotation chain on the push channel,
  lock-free pushed revocations), tuf_v8.py (A1 fetcher cap + deadline, A3 revocation-first + carried root chain,
  lock-free push), gateway_v8.py (A2 request-time freshness, stuck-reader watchdog, A5 per-batch hash option),
  launch_v8 / boot_v8 / provision_v8 (B5: key-file modes, host-root attestation for overflowuid, --readonly-code default
  on + in the runtime id), harness_v8_common.py, frozen_v8.py, netfault_v8.py (fault servers / stall proxy).
  Desktop smoke tests/test_gateway_v8.py: passes (launch_v8 -> boot_v8 -> gateway_v8, anvil dev reader).
- R6 headlie recipe against the v8 reader (dev): 1e7 / 1e9 / 1e10 / 2^62 refused HEAD_IMPLAUSIBLE in < 1 ms, 0
  headers fetched; honest head 59 accepted.
- 02:10-03:40 UTC: workers "s28-iso" (B5, part G) and "s28-fault" (A5 part M, B6 part C) handed back (dev + one blinded
  smoke each, nothing registered run). s28-iso SYSTEM FIX (development): launch_v8._check_readonly / boot_v8 still
  trusted the launcher owner's uid even when that was overflowuid (=> every overflowuid path trusted again); fixed so an
  overflowuid path (launcher included) counts only if host-root-attested. Linux regression (s28): 5 xfailed (v7) /
  7 passed (v8). s28-fault: per-batch digest 0.52 ms median (2 per batch); fault targets fixed before any live
  injection (runs/v8/fault/targets_v8.json); POST HOC search: single bit-30 flips of small biases (features.0.bias[0])
  turn every alarmed attack row benign with a finite score.
- 02:18 UTC: tests/test_regression_v8.py (desktop): v7 variants 16/16 FAIL for the reported reasons
  (runs/v8/dev/regression_v7_failures.txt: inflated head 1e9 / 1e10 / 2^62 -> no answer in 20 s (killed); oversized
  body read whole -> untyped JSONDecodeError; drip node / drip repository still in flight at 8 s; pushed revocation
  blocked behind a stalled read (ledger + TUF); request-time freshness never flagged (bounded, fail_closed); no
  stuck-reader restart; batch with a finite huge weight served; R2 M3 scenario refused (EQUIVOCATION); cut-off
  gateway refuses the new-set revocation (ledger epoch rule / TUF unknown keys)); v8 20 passed
  (runs/v8/dev/regression_v8_full.txt). DEVELOPMENT SYSTEM FIX: tuf_v8 mapped the python-tuf-wrapped fetcher error
  (DownloadError around ReadErrorT READ_DEADLINE) to its inner code (it was reported UNREACHABLE).
- harness_v8k.py (parts K, T, A), expected_v8.py (171 cells incl. worker modules G / M / C / V; known flags of four V
  cells set false: new registered seeds), score_v8.py, runs/v8/scripts/{freeze_v8.sh, run_desktop_v8.sh}; frozen_v8
  lists runs/v8/fault/*.json and runs/v8/scripts/*.sh too. Blinded smokes K / T: 0 errors, every registered cell
  present. V (contract worker, 2nd smoke with ProofReaderV8): 0 errors. harness_v8b.py dry run on local anvil (no
  PureChain): both POST HOC releases load and serve 200 real rows, decisions equal the offline reference.
- (2026-12-05 ~11:24 local) blinded smoke A: 0 errors, every registered A cell present (688 s). Work then paused
  (usage limit); resumed 2026-12-08 02:31 UTC. INTERRUPTION CHECK on resume: no v8 run had been started (nothing frozen
  yet); s28: no p4v8 process / unit, no /tmp/p4v8*, work/ empty; key search `find ~ /tmp` (venv, site-packages,
  .cache pruned) -> only ~/.config/atfa/purechain.key (not ours) and unrelated non-key files of another project.
  Workers: detector (harness_v8b --dry passed on local anvil, nothing on PureChain), contract (2nd V smoke with
  ProofReaderV8: 0 errors), s28-iso / s28-fault (handed back earlier; smokes 0 errors) - all idle.
- 02:35 UTC: ENVIRONMENT (again): scratchpad p5venv/Scripts/python.exe and scratchpad/foundry/*.exe had disappeared
  during the pause; restored by runs/v8/scripts/restore_tools.sh (venv --upgrade; foundry from the verified archive,
  sha256 997c006f...). No code changed.
- 02:40 UTC FREEZE 1: `python expected_v8.py` -> runs/v8/EXPECTED_V8.json (171 cells, 47 known before the freeze;
  A 28, C 6, G 60, K 25, M 32, T 13, V 7); runs/v8/FROZEN_V8_freeze1.txt (219 files, sha256
  0376222633edb0993cc210e4e6f568afe5cc3e26330dca0cdc87a7e380e9b617). OpenTimestamps: submitted to 4 calendars (.ots,
  .ots.bak). RFC 3161 freetsa: REJECTED server-side ("Error during serial number generation", status rejection) on 6
  tries (sha512 and sha256 queries) -> retry loop every 2 min started; NO CELL RUNS before a verified RFC 3161 reply.
  s28: frozen tree synced to ~/certus/paper4/v8/run and ~/certus/paper4/v8/run_m; frozen_v8 check = equal on both and
  on the desktop.
- 03:55 UTC: freetsa still REJECTED after 75 min of retries (status "Error during serial number generation"; site
  itself answers HTTP 200) -> ENVIRONMENT deviation: a second public RFC 3161 TSA was used for freeze 1 BEFORE any cell
  ran: DigiCert (http://timestamp.digicert.com), sha256 query FROZEN_V8_freeze1.txt.digicert.tsq, reply .digicert.tsr
  "Granted", serial 0xDD492F91BB766B2E46D3CAE49B513619, "Dec 8 03:55:18 2026 GMT", openssl ts -verify against the
  Git ca-bundle: Verification OK. Together with the OTS submission this time-stamps the freeze before the runs. freetsa
  retries continue in the background every 5 min (a later freetsa token is recorded but postdates the start of runs).
- 03:56 UTC: RUNS STARTED on freeze 1: s28 run_all_s28_v8.sh (G, then M, then C; ~/certus/paper4/v8/run_all.out); desktop runs/v8/scripts/run_desktop_v8.sh (K, T, A, V sequential). POST HOC PC8D (harness_v8b.py, PureChain) started in parallel on the desktop.
- 03:56 UTC: POST HOC PC8D done (harness_v8b.py on PureChain): both v8 detector releases registered on ModelRegistryV6 (epoch 0, 2-of-3), loaded by a v8 desktop gateway and served 200 real rows each, decisions equal the offline reference (runs/v8/detector/purechain_v8_releases.json).
- 04:05 UTC: s28 part G done (freeze 1, equals_freeze true, 291 s, 0 harness errors; work root removed by the harness).
  Copied with scp -p to runs/v8/s28/run/ (+ logs) and runs/v8/harness_v8_G.json. 58 of 60 registered cells as
  registered; 2 DIFF: G8_KEYMODE_alert_key_readable_by_others_v7 (0/5) and G8_UNATTESTED_control_full_attestation_
  loads_v8 (1/5): in every repetition the gateway LOADED, but relaunches came up COLD_START_DEGRADED (cold TUF time on a
  relaunch) and these two cells' harness predicate counted only load code OK, while the registered outcome is "loaded"
  (the READONLY cells in the same file count any load). Attribution: HARNESS (count predicate); no system change; not
  re-scored (the per-repetition outcomes show loaded 5/5 in both).
- 05:20 UTC: desktop parts K (25/25), T (13/13) as registered; part A: 26 of 28 registered A cells as registered, 2 DIFF
  (1 of 5 repetitions each, both NOT a system outcome): A8_ledger_drip_fail_closed_v8 rep 3 = harness error
  "nonce too low" (the harness's 1-s heartbeat thread and its release registration share the relayer account ->
  nonce race; HARNESS); A8_tuf_blackhole_fail_closed_v8 rep 2 = boot refused P4FATAL UNLOCKED_NATIVE
  (Avast aswAMSI.dll / amsi.dll / profapi.dll mapped into the process by the desktop antivirus; the lock check refused
  as designed; ENVIRONMENT). The other 4 repetitions of each were in range. v7 contrasts: flagged only when the read
  returned REGISTRY_UNREACHABLE at ~20-21 s, in BOTH blackhole and drip mode (with this proxy the v7 drip read also
  ended after two 10-s attempts - not diagnosed; the unbounded v7 drip is shown by K8/T8 drip cells).
- 05:08 UTC: s28 M (32/32 registered as registered, 2653 s) and C (6 registered: 4 as registered, 2 DIFF: C8_hash_on_minus_off_p50_ms_10 / _50 = 3.78 / 3.81 ms vs registered [0.3, 3.0]) done (freeze 1, equals_freeze true, 0 harness errors); copied back with scp -p (sha256 equal: runs/v8/s28/sha256_{remote,local}.txt). s28 cleanup: deleted work_m/p4v8_M_*, work_m/p4v8_C_* (gateway supervisor/alert/plant keys, local TUF keys) and the stale /tmp/p4v8_G_*.ctl socket; key search clean (only ~/.config/atfa/purechain.key, not ours, untouched).
- 05:31 UTC: desktop V done (freeze 1, 1,150 s differential): C13 contrast / C13 detected / 13 of 13 controls / 8 of 8
  invariants (new seed 0x5e8a17) as registered; the three DIFFERENTIAL cells DIFF: honest mismatches 496 (own) / 131
  (group), mutated accepted-different 2,714 over seeds 8101-8105 (development with the v7 reader: 0).
  DIAGNOSIS: every listed honest mismatch has code 4 = 4 but zero track / id / version / active-release fields: the v8
  A3 revocation-first path returned code 4 WITHOUT the informational fields the contract's verify() returns for a
  REVOKED manifest. Consequence for the gateway: after a revocation the supervisor's auto-reload (which uses
  active_manifest) can no longer switch to the newer active release -> it refuses instead (fail-safe, but an
  availability regression introduced by v8). Confirmed directly on the frozen freeze-1 lightclient_v8.py (sha256
  674c8457..., copied back from s28): REVOKED, active_manifest / track not returned. => SYSTEM deviation (found by a
  registered cell). The mutated-state cases with a code difference (seed 8103: 8 cases, "unrevoke m1") are the v8
  MONOTONE-revocation rule (a follower that verified the revocation keeps answering 4 when sealers erase the flag) -
  designed behaviour; the registered oracle did not exclude it (PREDICTION for those cases).
  FIX (lightclient_v8._verify_at, revocation path): after the revocation is verified and recorded, the track, release
  id / version / expiry and active release are read as the contract defines them (a failure there leaves the terminal
  revocation answer). New regression test test_revoked_answer_carries_the_active_release_fields (v7 and fixed v8 pass;
  the freeze-1 v8 file fails: code 4, active_manifest / track missing). Dev differential seed 8003 with the fixed
  reader: 0 honest mismatches, 0 accepted-different.
- 06:04 UTC: FREEZE 2 (97bfaa9d..., OTS + DigiCert 05:36:33; freetsa rejected) DESCRIPTIVE re-runs: K 25/25 as registered; differential seeds 8101-8105 with the fixed reader; tests/test_regression_v8.py + test_gateway_v8.py: 23 passed, 16 xfailed (v7). A re-run (2 combos, n = 5, descriptive) started.
- 06:10 UTC: descriptive A re-run (freeze-2 code, harness unchanged; runs/v8/descriptive/A8_descriptive_rerun.json):
  ledger drip and TUF blackhole fail_closed, 10 / 10 runs without error, flag = blind in 8.10-10.05 s.
  Freeze-2 differential summary: honest 9,696 comparisons / 0 mismatches; mutated 15,360 queries, 14,368 same,
  904 refused, 88 accepted-different = all "unrevoke" cases answered REVOKED (monotone rule).
- 06:15 UTC: freetsa still rejecting ("Error during serial number generation"); background retry loops stopped; no
  freetsa token for either freeze (both have OTS + verified DigiCert RFC 3161 issued before their runs).
  score_v8.py -> runs/v8/tables_v8.md (freeze-1 result files; copies in runs/v8/freeze1_results/): 171 cells, 162 as
  registered, 9 DIFF, 0 missing; 122 confirmatory, 116 matched. RESULTS_V8.md written.
  Desktop: the pytest temp dir of test_gateway_v8 (test gateway keys) deleted. s28: no v8 key (search above).
STATUS 06:15 UTC: v8 complete. Nothing running (desktop and s28). Workers idle.
