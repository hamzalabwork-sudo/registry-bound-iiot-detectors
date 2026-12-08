# v7 progress notes (newest at the bottom; times UTC)

Work order: TARGETED fix round (reviews/round6/TRIAGE.md A1-A11, B5 fault model, B7 UQ amendment, C1-C3 detector
recalibration). v1-v6 files untouched; v7 lives in new files (`*_v7*.py`, `runs/v7/`, `RESULTS_V7.md`).

## How to resume
1. Read this file to the bottom; the last STATUS line says what is running where.
2. Pre-registration rule: NO v7 cell run before runs/v7/EXPECTED_V7.json + FROZEN_V7_freezeN.txt (OTS + RFC 3161).
   Regression tests (written before each fix, failing on v6) are development, known before the freeze.
3. s28: `ssh -o BatchMode=yes s28`. Delete every v7 key copy on s28 at the end.

## Log
- 12:06 UTC: read TRIAGE, R1/R2/R3/R7/R8/R9, RESULTS_V6, v6 PROGRESS, v6 code (lightclient/tuf/gateway/launch/boot/
  provision). Delegated (POST HOC, no registered cells): detector stream recalibration (worker; log
  runs/v7/detector/PROGRESS_detector.md) and the UQ amendment B7 (worker; uq/DEVIATIONS.md D12-D16, uq/RESULTS_UQ_V7.md).
- 12:31 UTC: both workers done. Detector: stream tau X-IIoTID netonly -0.5118 (0xbf030646), CIC -1.1632 (0xbf94e39c);
  exports runs/v7/detector/export_{xiiotid_netonly,cic2025}_stream verified with v6 bundle code; nothing registered.
  UQ: D12-D15 appended before computing, D16 post hoc; RESULTS_UQ_V7.md written.
- 12:35 UTC: delegated Foundry/Slither preparation (worker, blind dev checks only; log runs/v7/PROGRESS_verif_v7.md):
  foundry/test/InvariantV7.t.sol (stale FindingV6OwnTrackBypass replaced by FixedV7OwnTrackRejected; 19 selectors),
  verif_v7.py (invariants / negctl / slither / coverage). Negctl C11 anchor adapted to the frozen source (ADAPTED).
  Worker noted a suite gap (VersionNotIncreasing removal not detected) - not added (scope).
- 12:40-13:40 UTC: v7 code written: lightclient_v7 (A3 observed supersession + superseded set, A4 monotonic re-anchor
  schema p4-re-anchor/7 with seq, A9 push = current epoch only, A10 max_anchor_age_s, A11 MALFORMED_RESPONSE),
  tuf_v7 (A2 bootstrap from the anchor root every time, A9 cold-gateway revocation vs the anchored root's targets
  keys, cached targets.json verified against the trusted root first, A10), gateway_v7 (A1 fail-closed self-check +
  serving guard, A8 load without inbox refused), launch_v7 (A7 dumpable first + BUILD image constant in runtime id,
  A6 /proc/self/environ, A5 ownership/mode secure-path walk, no sticky exemption, overflowuid trusted inside a user
  namespace), boot_v7 (A6 all file-backed maps, A7 build from the image, key-dir layouts, config_replaceable report),
  provision_v7 (fault-test image, layout v7 = keys/config installer-owned 0440 group service), frozen_v7,
  harness_v7_common.
  DEVIATION (stated): the fix code for A1-A4/A9/A10 was drafted before the regression tests were written; the tests
  were then run against v6 FIRST (all failing for the reported reason) before any v7 code was executed.
- 13:40 UTC: tests/test_regression_v7.py (desktop): v6 variants 9/9 FAIL (xfail strict; reasons in
  runs/v7/dev/regression_v6_failures.txt: A1 ValueError non-finite in hashed document / NaN decisions served; A2 planted
  root accepted; A3 superseded release re-accepted (0, 0) same process AND restarted - R2 M1 confirmed empirically;
  A4 older re-anchor accepted; A10 no bound; A9 TUF cold refused / ledger old-epoch push accepted); v7 12/12 pass.
- 13:50-14:30 UTC: tests/test_regression_v7_linux.py (s28): A5 v6 xfail (planted 0555 tree passes os.access check),
  v7 refused; A6 v6 xfail (constructor unsetenv / env-block scrub, lib named "evil": v6 boots), v7 refused. FIRST v7 run
  was refused for the WRONG reason ("/proc/self/environ unreadable": read after PR_SET_DUMPABLE 0, /proc/self/* becomes
  root-owned) -> launch_v7 now reads the exec environment BEFORE PR_SET_DUMPABLE 0; boot_v7 uses the launcher's result.
  Clean-boot control then failed UNLOCKED_NATIVE /usr/lib/locale/C.utf8/LC_CTYPE (record run had another environment)
  -> provision_v7 records the lock with the service environment (PATH only). Development fixes, before any freeze.
- 12:55-14:20 UTC: delegated lying-node fuzzer + v7 mutation study (worker; log runs/v7/PROGRESS_reader_v7.md):
  fuzz_lyingnode_v7.py, tests/test_lyingnode_v7.py (22), tests/test_reader_guards_v7.py (40), mutate_reader_v7.py
  (215 mutants incl. 63 parsing/layout; 11 pre-declared equivalent). Dev: 204/215 killed (all survivors equivalent)
  after 7 gap tests. Dev seeds used: 1, 3, 90, 91 (not reusable). Strict-oracle fuzz (fuzz_reader_v7.py) dev seeds
  98, 99 (0 violations v6 and v7 in dev).
- 14:35 UTC: NEW READER FLAW found by the lying-node worker (development, v6 AND v7): a header batch answer SHORTER
  than requested let ONE sealer + a lying RPC node make a fork header the CONFIRMED head with zero confirmations (tip
  and full mode). Fix (system, development): lightclient_v7._fetch refuses a batch whose numbers differ from the
  requested ones (HEADER_BATCH_INCOMPLETE); regression test test_a11_truncated_header_batch_refused (v6 xfail, v7 pass);
  mutants V82/V83 added; 4 lying-node test expectations accept the earlier code HEADER_BATCH_INCOMPLETE.
- 14:30-14:50 UTC: harnesses written: harness_v7k.py (desktop: K, T, GW, F, LN, MUT, V), harness_v7s.py (s28: G7
  same-account + A5/A6/A8 cells; M7 fault model on REAL X-IIoTID test rows, 8 classes x q_on/q_off x n = 20, v6 R9
  contrast), harness_v7b.py (PureChain: register the two stream-tau releases + end-to-end serve check with 200 real
  test rows each; rows from detector_rows_v7.py on s28 -> runs/v7/detector/e2e_rows_*.npz), attacker_v7.py,
  expected_v7.py (94 cells, 37 known before the freeze; deviation-attribution rule + confirmatory definition inside),
  score_v7.py (confirmatory count computed with the coded exclusion rule). Fault-target values checked before
  registering ranges: tau = -2.337 (bit 30 already 1 -> flipping gives ~-0: fewer alarms = missed attacks);
  Duration mean_t 1.4353 and std_t 1.4731: bit 62 -> NaN; the largest-|w| float is features.8.running_mean (1.217):
  bit 30 -> NaN (non-finite: the serving guard refuses -> 0 wrong decisions registered).
- 14:52 UTC: blinded smokes started (P4_BLIND + P4_SMOKE: tiny settings, dev seeds; outcomes hidden): desktop
  runs/v7/scripts/smoke_desktop_v7.sh (K T GW F LN MUT V PC; log scratchpad/v7blind/smoke_desktop.log); s28
  ~/certus/paper4/v7/smoke/smoke_s28.sh (G, M; log ~/certus/paper4/v7/blind/smoke_s28.log). NOTE: the PC smoke
  registers two smoke releases (own tracks of smoke gateway ids) on the PureChain V6 registry (stated).
- 14:56 UTC: s28 blinded smoke errors (no outcome looked at): (1) G: boot refused CODE_UNTRUSTED for 2,780 locked
  paths - the s28 venv (~/certus/paper4/v5/venv, umask 002: 29,816 group-writable entries; ~/certus/paper4 775) is
  NOT a secure path under the v7 rule, AND the v7 check flagged symlinks because a symlink's own mode is always 0777.
  Fixes: (a) SYSTEM (launch_v7._secure: the mode of a symlink itself is ignored, its owner and its target are checked)
  - a development fix before any freeze; (b) DEPLOYMENT (stated): a secure copy of the venv at
  ~/certus/paper4/v7/venv (chmod -R go-w) and chmod 755 on ~/certus/paper4 and ~/certus/paper4/v7; the s28 harness
  root moved from /tmp to ~/certus/paper4/v7/work (no sticky exemption: nothing under /tmp can be a secure code path).
  (2) M: POLICY_INVALID rebuild_limit 100000 (allowed 1..1000) -> quarantine OFF = rebuild_limit 1000 (harness).
  Desktop smokes K T GW F LN: 0 errors, all registered cells present.
- 14:58-15:00 UTC: desktop smokes MUT, PC: 0 errors, all registered cells present. V smoke: verif_v7 harness error
  "forge not found": scratchpad/foundry/forge.exe (and cast/chisel/solar) had DISAPPEARED from the scratchpad
  (directory modified ~14:25 UTC; cause unknown - environment). Restored forge.exe only from the verified archive
  scratchpad/foundry_dl/foundry_v1.10.1_win32_amd64.zip (sha256 997c006f... equal to the recorded .sha256);
  forge 1.10.1 (7c15a1dd). V smoke re-run: 0 errors, tools exit 0.
- 15:00-15:05 UTC: s28 G smoke harness error: P4_UNLOCKED_CODE_OPEN .../v5/venv/.../torch/cuda/__init__.py - the
  copied venv's .pyc files carried the v5 source paths (co_filename), so a traceback formatted inside torch made
  linecache open the OLD path, which the audit hook refuses. Deployment fix: compileall -f of the v7 venv
  (umask 022, chmod -R go-w again; 0 group/world-writable non-link entries). Smoke G + M restarted (~15:05 UTC).
- 15:28 UTC: s28 smokes G (0 errors, 17/17 registered cells present) and M (0 errors, 35/35 present). Harness
  observations (structure only, no outcome looked at): each M run relaunched the supervisor (~28 s boot on the loaded
  host) -> ~3.6 h for 340 runs. Change (harness): quarantine-OFF runs REUSE the running supervisor when it is alive
  and RUNNING (the rebuild repairs a persistent fault), with rebuild_window_s 1 so 1000 rebuilds are never reached;
  quarantine-ON and the v6 contrast always relaunch. Later injections of a run sometimes found 0 copies of the
  original pattern (q_on after an early quarantine; v6 contrast where the NaN is never repaired) - expected.
  M smoke re-run with the change (~15:31 UTC).

### RESUME PLAN (from here, in order)
1. M smoke re-run must show errors=0 (~/certus/paper4/v7/blind/smoke_M2.log).
2. `python expected_v7.py`; `sh runs/v7/scripts/freeze_v7.sh 1` (frozen file + OTS + RFC 3161 verified).
3. `sh runs/v7/scripts/sync_s28_v7.sh run/chain`; on s28 `frozen_v7.py check` = equal; start
   runs/v7/scripts/run_s28_v7.sh there (copy it in); desktop: runs/v7/scripts/run_desktop_v7.sh (background).
4. When done: scp -p s28 results to runs/v7/s28/ and runs/v7/; sha256 lists; `python score_v7.py > runs/v7/tables_v7.md`.
5. RESULTS_V7.md (drafts in scratchpad/v7tools/*_section.md). Delete every v7 key copy on s28 (work dirs, /tmp/p4v7_*;
   subordinate-uid trees via the namespace root), confirm by find.
- 15:41 UTC FREEZE 1: runs/v7/EXPECTED_V7.json (94 cells, 37 known) + runs/v7/FROZEN_V7_freeze1.txt (150 files,
  sha256 3f35d3a5e6e14fe4358759c425df5ad0fe30c940fb72805e68b69a18a3891a2d); RFC 3161 freetsa "Dec 4 15:41:18 2026
  GMT", serial 0x0B0CF6E0, verified (runs/v7/tsa = copies of runs/v5/tsa); OTS submitted to 4 calendars
  (FROZEN_V7_freeze1.txt.ots; the clean script scratchpad/ots_tool/ots_stamp.py; .ots.bak = cp -p copy for later
  upgrades). No v7 cell had run before (only blinded smokes).
- 15:41 UTC: desktop run_desktop_v7.sh started (PC in parallel with K, T, GW; then F || LN; MUT; V); frozen check equal.
  s28 run_s28_v7.sh started 15:41:26 but the sync had omitted frozen files outside chain/*.py (detector scripts,
  runs/v6 json, e2e rows, ../train, PROTOCOL_P4.md) -> frozen check DIFFERENT -> result files would not have been
  confirmatory: killed after ~1 min (still provisioning the first G gateway; no cell executed, no result file).
  OPERATIONS deviation: re-synced every file of the freeze listing (check: equal) and restarted 15:43:33 UTC on the
  same freeze.
- ~15:50 UTC: desktop freeze-1 results: PC 4/4, K 16/16, T 11/11, GW 2/2 as registered. PureChain: two releases
  registered on ModelRegistryV6 (epoch 0, 2-of-3 signatures) and served end to end (runs/v7/purechain_v7_releases.json).
- s28 G (freeze 1): G7_A7_control_v7_layout_boots_and_loads DIFF "not_loaded COLD_START_REFUSED_READ_REJECTED_
  ANCHOR_STALE": the harness gave the v7 reader (with max_anchor_age_s = 30 d) the v6-format TUF anchor of
  harness_v6s.LocalTufV6 (no issued_at -> trust time 0 -> older than the bound). The system behaved as designed
  (an anchor without an issue time cannot satisfy an age bound). Attribution: HARNESS (rule 3: no system change).
  Not re-scored; a descriptive (unregistered) re-run of the control with a v7 anchor (make_anchor_v7) follows on a
  new freeze after the desktop parts have written their files (no file is edited while freeze-1 parts run).
- s28 G (freeze 1): G7_A5_v6_contrast DIFF "boot_refused ... Permission denied: <work>/marker_a5_v6": the planted
  module (v6 launcher accepted the attacker-owned /tmp tree) EXECUTED its appended line open(<marker>, 'w') and failed
  because the harness put the marker in a directory the service uid 1000 cannot write; the PermissionError aborted
  the import -> boot crashed. The stderr shows the planted code ran; the registered category was not produced.
  Attribution: HARNESS (marker location). Descriptive re-run with the marker in a world-writable dir on freeze 2.
- 15:51 UTC: s28 G (freeze 1) done: 15/17 registered as expected, 2 DIFF (harness: v6-format anchor for the control;
  unwritable marker dir for the A5 v6 contrast). M started. Desktop LN 3/3 (5 seeds x 300 cases; v7 proof part
  0 violations, 0 untyped; header part 0 violations; v6 contrast proof part 161 untyped exceptions).
- ~16:55 UTC: F (freeze 1) DIFF F7_strict_oracle_no_violation: 5 of 6 runs 0 violations; h13/s22 4 violations, all
  P1 by the FRESH reader (no prior view) for gateway 3 (group mode) and manifest m4 (80437549...): the honest history
  released m4 on group A while g3 was in group B, revoked m4, THEN assigned g3 to group A (released m5, v5). The
  mutations (new "reactivate" op: point A's activeRelease back at m4's genuine record and set it Active; "unrevoke"
  m4) show a FRESH gateway a mix-and-match of genuine k-signed records with the revocation hidden - a combination
  that never existed honestly. The MID / HISTORY readers (lock-step followers) refuse it (g3's floor on A = 5 ->
  ROLLBACK); 0 strict-oracle (P2s / P2r) violations in all 6 runs. This is the registered fresh-gateway limit
  (no prior view: a sealer majority can show older / mixed genuine state and hide a revocation within expiry), but
  the pre-registered fuzz oracle counted only the never-relayed class (L1) as limit for fresh readers.
  Attribution: PREDICTION (oracle class definition); no system change; reported as a DIFF, not re-scored.
- 17:11 UTC: desktop parts done (freeze 1): MUT 1/1 (206/217 killed; the 11 survivors are exactly the pre-declared
  equivalents; score excluding equivalent 1.0; 1,696 s); V 3/3 (InvariantV7 8/8 invariants + both fixed-behaviour
  tests pass with the NEW seed 0x7a11c3, 1000 x 256; negative controls 12/12 detected on the frozen contract (C11
  adapted); Slither on the frozen contract: 0 High / 0 Medium).
- 17:11 UTC FREEZE 2 (harness only: harness_v7s.py + part G2 = DESCRIPTIVE re-runs of the two G cells whose DIFF was a
  harness defect): runs/v7/FROZEN_V7_freeze2.txt (150 files, sha256 c00462395a6dd038ce7061129699ccb7f52459fa1d87ab9ced8a
  0d74476ebc81); RFC 3161 "Dec 4 17:11:23 2026 GMT", serial 0x0B0D9F76, verified; OTS 4 calendars (.ots.bak copy).
  G2 runs on s28 after M (freeze 1) ends, in a separate directory ~/certus/paper4/v7/run_f2.
- 17:15 UTC: DESCRIPTIVE (unregistered) v6-contrast strict fuzz started on the desktop: fuzz_reader_v7.py --impl v6 for h13/s22 and h11/s21 (runs/v7/descriptive/).
- 17:30 UTC: DESCRIPTIVE v6-contrast strict fuzz (same histories / seeds): h11/s21 0 violations, h13/s22 the SAME 4
  fresh-reader P1 (the fresh-gateway class is reader-version independent); 0 strict (P2s / P2r) violations for the
  v6 history readers either. Power note (stated): the lock-step history readers switch to the newest manifest at
  once (the gateway's auto-reload with the bundle in the inbox), so the R2 M1 precondition (the gateway still has
  H1 installed while H2 is active) is never produced by this fuzzer; the A->B->A attack is tested directly by
  K7_A3 (v6 contrast accepted 5/5).
- 17:55 UTC: s28 M (freeze 1) done: 340 runs + v6 contrast; 32 of 35 registered as expected; 3 DIFF:
  (a) M7_w_top_exp_q_off_detected 0/20: NO FAULT WAS INJECTED - the q_off supervisor is reused across classes and,
  after the earlier classes' rebuilds, the largest-|w| pattern (features.8.running_mean, 64 bytes) was found in 17
  copies (> 16 -> the harness ambiguity guard skips the flip). Attribution: HARNESS (reuse change made after the smoke).
  The q_on cell (fresh supervisor) injected and detected 20/20 (NONFINITE_SCORES, 0 wrong decisions).
  (b, c) M7_tau_exp_q_{off,on}_missed_attacks_total = 0 (registered [1, 5000]): tau -2.337 -> ~-0 for ~0.5 s per
  injection, but no served real attack row had a score in (-2.337, 0]; 0 wrong decisions. Attribution: PREDICTION.
  v6 contrast: R9 case (bit 62 of Duration.mean_t) missed 20/20, 2,104 missed attacks (~105 per 6-s window).
- 17:56 UTC FREEZE 3 (harness only: part M2 = DESCRIPTIVE re-run of w_top_exp q_off with a fresh supervisor per run):
  runs/v7/FROZEN_V7_freeze3.txt (sha256 0d90f24cb0c43e42f1d53d168a1bc8aa2651ef5226b693be55781f4943e37ab6), RFC 3161
  "Dec 4 17:56:09 2026 GMT", serial 0x0B0DE799, verified; OTS 4 calendars. s28 ~/certus/paper4/v7/run_f3 (check equal):
  G2 then M2 started 17:56 UTC.
- 18:10 UTC: s28 freeze-3 DESCRIPTIVE parts: G2 control (v7 layout + v7 TUF anchor with issued_at) loaded and served
  5/5; G2 A5 v6 contrast INCONCLUSIVE - the forge_lock attacker call returned "error" in all 5 runs (lock not changed;
  the gateway served normally, no marker) - harness, not diagnosed further (the freeze-1 stderr remains the evidence
  that the planted line executed). M2 (w_top_exp, quarantine OFF, fresh supervisor per run): detected 20/20, median
  189 ms, 0 wrong decisions, 0 missed attacks, unavailable 0.0128.
- 18:12 UTC: copied back with scp -p: runs/v7/s28/run/{harness_v7_G.json, harness_v7_M.json, logs/},
  runs/v7/s28/run_f3/{harness_v7_G2.json, harness_v7_M2.json, logs/}; sha256 of the 11 copies equal the s28
  originals (runs/v7/s28/sha256_{remote,local}.txt).
- 18:14 UTC: s28 cleanup: every v7 key-bearing tree deleted through the namespace root (iso_v6.py rm):
  ~/certus/paper4/v7/work (all test gateways' supervisor / alert / plant keys, TUF signing + TLS keys of the local
  repositories), the first smoke roots /tmp/p4v7_G_1796395991 and /tmp/p4v7_M_1796396179, /tmp/pytest-of-s28 (Linux
  regression-test kits), every /tmp/p4v7_*.ctl socket; no p4v7 unit or process left. Search `find ~ /tmp` for *.key,
  *.pem, v6_keys*/v7_keys*, supervisor/alert/plant.key (excluding venv / site-packages): ONE hit,
  /home/s28/.config/atfa/purechain.key - not a v7 (or v6) file, not created by this work, left untouched. No .secrets
  directory and no key file under ~/certus/paper4/v7. The PureChain v6 test keys were never on s28. Kept on s28:
  code copies (chain_dev, smoke, run, run_f2, run_f3), result JSONs, logs, the blinded-smoke outputs (no keys), the
  secure venv copy ~/certus/paper4/v7/venv, detector score files (~/certus/paper4/v7/detector, no keys).
- 18:12 UTC: score_v7.py -> runs/v7/tables_v7.md / score_v7.json: 94 registered cells, 88 as registered, 6 different,
  0 not observed; 57 confirmatory (52 matched). RESULTS_V7.md written.
STATUS 18:12 UTC: v7 complete. Nothing running (desktop and s28). s28 v7 keys deleted and confirmed by search.
