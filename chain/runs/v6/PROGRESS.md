# v6 progress notes (written as work proceeds; newest at the bottom; times UTC unless KST is stated)

Work order: SIMPLIFY + FIX (reviews/round5/TRIAGE.md A-F; R2, R3, R6, R8). v1-v5 files untouched; v6 lives in new
files (`*_v6*.py`, `ModelRegistryV6.*`, `runs/v6/`). Backdoor / data items (9, 11) are logged separately in
`runs/v6/PROGRESS_backdoor_v6.md` (delegated worker).

## How to resume

1. Read this file to the bottom; the last "STATUS" line says what is running where.
2. Pre-registration rule: NO v6 harness run and NO run touching validation / test data before `EXPECTED_V6.json`
   and a freeze (`runs/v6/FROZEN_V6_freezeN.txt`, OTS + RFC 3161) exist. Development = unit tests on anvil / synthetic
   data / train rows only.
3. s28: `ssh -o BatchMode=yes s28`; v6 dir `~/certus/paper4/v6`; venv `~/certus/paper4/v5/venv` (python 3.13).
   Delete every v6 key copy on s28 at the end (`find ~ /tmp -name 'v6_keys*'`).

## Log

- 02:50 UTC (11:50 KST): read TRIAGE, R2, R3, R6, R8, RESULTS_V5 (all), runs/v5/PROGRESS.md, v5 code (contract,
  lightclient_v5, launch/boot/gateway/formats/provision/channel/tuf_v5, harness_v5_common/k/s, attacks_v5, fuzz,
  iso/frozen/score). Environment checks (setup, not cells): s28 up 18 h (rebooted 2026-12-03 ~17:37 KST), load 12-14
  (another user's cl_grid jobs, uid s28; never touched), user systemd running (Linger=no; user slice controllers:
  memory, pids - no cpu), newuidmap 4.8.1, kernel 6.8.0-149, yama ptrace_scope 1, /home/s28 0755, v5 venv intact
  (torch 2.15.0+cpu, tuf 7.0.1). runs/v6/tsa = copies of runs/v5/tsa (freetsa CA + TSA cert).

### Design decisions for v6 (before any code; the simplification)

Contract / reader (item 1):
- Signatures are bearer authorisations once relayed: the reader NEVER re-checks withdrawals; no withdrawal gossip, no
  external withdrawal messages. `withdraw(digest)` stays on chain only (stops a relay; rate-limited per approver).
- Rotations take effect IMMEDIATELY (k of the current set sign the new set + the closing epoch's exact counters and
  digest chains in one transaction). Removed: pending rotations, executableAt, rotationDelay, executeRotation,
  cancellation records (K_CANCEL_ROTATION), auto-cancel on revocation / suspension, suspension (K_SUSPEND) - an
  emergency key removal is an immediate rotation. No unsigned transition changes the adopted approver set.
- Removed: SUSPECT (flagSuspect / clearSuspectSigned / K_CLEAR / suspect TTL / flag budgets / cooldowns), propose(),
  staged releases (K_ACTIVATE; a release is active when relayed), gwFloor / FloorWouldDrop (cross-track floors).
- Track namespaces: own track = keccak("p4-own-track", gw), group track = keccak("p4-group-track", name). The gateway's
  track MODE (own | group) is provisioned: an own-mode reader reads only its own track and ignores assignments; a
  group-mode reader reads only assignments and never falls back to an own track (trackOf == 0 -> NO_ACTIVE, or
  ROLLBACK after an accepted assignment). Per-track version floors in the reader.
- Sealer threshold stated (N = 4, c = 2: forging a confirmed head window needs 3 of 4 sealers); signed re-anchor
  (k of the CURRENT verified approver set sign a new checkpoint / sealer set) for deep reorgs and sealer-set changes.
Secure time (item 2): after a cold start no view is fresh until a signed time strictly newer than (persisted maximum +
  the persistence interval) is accepted; bounded-policy offline budget consumption persisted (fsync) at an interval
  <= budget / 4, and every cold start charges one interval (pessimistic): reboots cannot extend the budget.
Runtime identity (item 3): the launcher computes the runtime id from the lock entries it ENFORCES; the release must list
  that recomputed id; model-code hashes are recomputed from the executed bytes; in the isolated configuration every
  locked code file must be unwritable by the supervisor (os.access) so a forged lock cannot point at planted code.
- ~02:55-04:40 UTC: delegated items 9 and 11 (backdoor / approver test / network-only X-IIoTID) to a worker; phase 1
  done (log runs/v6/PROGRESS_backdoor_v6.md; fragment runs/v6/expected_D_v6.json, 63 cells, ALL known_before_freeze;
  9(a)/9(c) post hoc files runs/v6/posthoc_v6_backdoor_reanalysis.*). Nothing read validation / test rows.
- ~04:40-05:15 UTC: delegated the TUF backend v6 (item 6 + TUF halves of 2 and 7) to a worker; phase 1 done (log
  runs/v6/PROGRESS_tuf_v6.md; tuf_v6.py, harness_v6t.py, fuzz_tuf_v6.py, tests/test_tuf_v6.py; fragment
  runs/v6/expected_T_v6.json, 98 cells, 36 known). No harness cell run.
- 05:15-05:45 UTC: ModelRegistryV6.sol + compile_v6.py (12,8xx B runtime), chain_v6.py (fresh v6 keys file
  .secrets/v6_keys.json, created only when PureChain is first used), lightclient_v6.py (ProofReaderV6, rules A1-A8 of
  its docstring, secure time, header cache, tip sync, state-root reuse, signed re-anchor), attacks_v6.py (ForgerV6).
  Dev tests (known before freeze): tests/test_lightclient_v6.py 6/6, tests/test_r2_regression_v6.py 1/1 (R2's
  scratchpad r2_withdraw_check.py ported; the ORIGINAL script still reproduces the flaw on the frozen v5.1 reader:
  "2 valid signature(s) ... (1 withdrawn)").
- 05:45-06:12 UTC: delegated Foundry invariants + reader mutation testing to a worker (log runs/v6/PROGRESS_verif_v6.md):
  InvariantV6 8/8 over 1000 runs x depth 256 (seed 0x7636), 12/12 hand-mutated contracts caught; Slither 0.11.5: no
  High/Medium; mutation (dev) 85/92 killed before, 89/92 after 3 added tests (3 equivalent survivors). TWO FINDINGS:
  (1) contract: the own-track guard could be bypassed by relaying an own-track release with ownOf = 0;
  (2) reader: A4 skipped the FIRST record of a slot the reader had seen empty.
- 06:15-06:25 UTC: both fixed BEFORE any freeze (development changes): registerSigned now takes (subject, own) and
  derives the track itself (own -> ownTrack(subject), refused if assigned; else groupTrack(subject)), so no relayer
  choice can move a release between namespaces; reader A4 now applies whenever the slot held another value in an
  earlier view. chain_v6 / tests / InvariantV6.t.sol / test_reader_guards_v6.py adapted to the new ABI (the probe
  InvariantV6BypassProbe and FindingV6OwnTrackBypass now document the FIXED behaviour). Reader tests 33/33 after the fix;
  the worker's A4 repro is now refused. Foundry + mutation must be re-run on the final code (registered cells).
- 06:25-07:00 UTC: gateway side written: launch_v6 (runtime_id(lock) from ENFORCED entries, model_code_of(lock),
  --readonly-code os.access check, remote-debug enforced), boot_v6 (PR_SET_NO_NEW_PRIVS, PR_SET_DUMPABLE 0 unless
  build "fault-test", Yama read + alert, key / state dir owner+mode check), gateway_v6 (secure-time freshness, persisted
  pessimistic offline budget, recomputed runtime id, gossip limits / depth pre-scan / catch-all / token buckets,
  watchdog + THREAD_DIED, alarms to the sink, plant connection limit, load only from the inbox, HTTPS revocation-feed
  poller REMOVED), channel_v6 (16 MiB frames), formats_v6 (manifest/6), provision_v6 (sets modes / owners itself,
  code_readonly, runtime id via the target interpreter), harness_v6_common, frozen_v6, iso_v6 (systemd --user
  service manager = PID 1 of one user+PID+mount namespace with uids 0->1026, 1000-1002 -> subordinate ids).
  Dev fixes: launcher newline literal; lock MAC tag still "/5" in launch_v6 (RUNTIME_LOCK_FORGED at the first smoke).
  Dev smoke (known): tests/test_gateway_v6.py passes on the desktop (lock 1,392 modules / 114 native, boot 2.4 s,
  infer OK, ALARMS event at the sink, pushed revocation -> unavailable). s28 dev check of iso_v6: uid map
  "0 1026 1 / 1000 1803936 3", uid 1001 sees uid-1000 processes, kill -STOP -> EPERM, /proc/<pid>/environ -> EACCES,
  same uid kill -0 OK, 16 MiB tmpfs mounted; unit ran as a transient user service.
- 06:28-06:45 UTC: fuzz_reader_v6.py (generated honest histories; L1 limit class for signed-never-relayed actions),
  harness_v6k.py (K6 40 cells, ST6 ledger secure time, F6 fuzz 3 histories x 2 seeds, V6 forge + mutation),
  harness_v6s.py (s28: G6, D6, M6, A6, C6), attacker_v6.py, provision_v6 service-owner CLI, launcher accepts sticky
  writable parents (/tmp). harness_v6_common: P4_BLIND=<dir> = BLINDED pre-freeze smoke (outcomes not printed, result
  written outside runs/; only harness errors shown) - used to catch harness defects without observing cells.
  Dev: fuzz smoke (unregistered history 99 / seed 99, 6 cases): runs, 5.6 s / case, 0 P4 mismatches.
  Blinded smokes (desktop): K6 0 errors (all 40 cell names present); ST6: first smoke had 2 harness errors (v5
  contrast built a V5 reader on the V6 artefact; recursion via patched time.time) - fixed, second smoke 0 errors.
  s28: code synced to ~/certus/paper4/v6/chain_dev; blinded smoke of G, D, M (P4_SMOKE trims repetitions) started
  06:44 UTC (logs ~/certus/paper4/v6/blind/*.log).
- 06:45-06:52 UTC: harness_v6b.py (desktop + PureChain: deploy, W, CEN, AL, RD, SC); expected_v6.py (draft
  EXPECTED_V6.json: 311 cells incl. the T fragment (98) and the D fragment (63); 128 known before the freeze);
  score_v6.py. Pre-freeze changes from the smokes: provision_v6.service_owner makes config.json 0644 (first G smoke:
  CONFIG_UNREADABLE); iso_v6.stop_service asks PID 1 to exit first (systemctl stop timed out: PID 1 survived its
  parent); iso_v6 `rm` = deletion of run dirs owned by subordinate uids via the namespace root (cleanup of throw-away
  keys in /tmp/p4v6_*); tip_threshold default 16 (so a 60-s reader tip-syncs); K6_32/33 chains shortened so every
  header is checked (gap <= 16); forged-lock G6_07b mode add_native (deterministic); M6 cells carry the detection
  rate as value; C6 adds a byte-counting second sink (alert / heartbeat bytes) and state writes / hour; ledger
  secure-time part renamed STL (harness_v6_STL.json; ST is the TUF part); mutation anchors M49 / M50 follow the A4
  fix. Blinded smokes: desktop RD / SC 0 errors; s28 G, D, M, A restarted 06:50 UTC after the fixes.

### RESUME PLAN (remaining steps, in order)
1. Wait for the blinded s28 smokes (~/certus/paper4/v6/blind/{G,D,M,A}.log; "errors=0" lines); fix HARNESS errors only.
2. `python expected_v6.py` (final) -> `python frozen_v6.py freeze FROZEN_V6_freeze1.txt`; stamp:
   `python <scratchpad>/ots_stamp.py runs/v6/FROZEN_V6_freeze1.txt`;
   `openssl ts -query -data runs/v6/FROZEN_V6_freeze1.txt -no_nonce -sha512 -cert -out runs/v6/FROZEN_V6_freeze1.txt.tsq`;
   `curl -s -H "Content-Type: application/timestamp-query" --data-binary @...tsq https://freetsa.org/tsr -o ...tsr`;
   `openssl ts -verify -in ...tsr -queryfile ...tsq -CAfile runs/v6/tsa/cacert.pem -untrusted runs/v6/tsa/tsa.crt`.
3. Sync the frozen code to s28 ~/certus/paper4/v6/chain (tar as in this log, + runs/v6/FROZEN_V6_freeze1.txt +
   EXPECTED_V6.json); check `frozen_v6.py check` there.
4. Desktop (ANVIL=<scratchpad>/foundry/anvil.exe, python = scratchpad p5venv): harness_v6k K, STL, F (parallel 3),
   V (FORGE=<scratchpad>/foundry/forge.exe P4_SCRATCH=<scratchpad>); harness_v6t KT, ST, FT (TUF worker's commands);
   harness_v6b deploy (creates .secrets/v6_keys.json) -> W (~30 min) -> AL -> CEN -> RD -> SC.
5. s28 (sequential, never C concurrently with another part): harness_v6s G, D, M, A, then C; harness_v6t WT, GT
   (in ~/certus/paper4/v6/tuf/chain per the TUF worker); backdoor + netonly (message worker a7fb912a7a09c8e76 with the
   freeze file name; it runs phase 2).
6. Copy back (scp -p), sha256 lists; `python score_v6.py > runs/v6/tables_v6.md`; RESULTS_V6.md.
7. Delete every v6 key copy on s28 (`find ~ /tmp -name 'v6_keys*'`; iso_v6.py rm for /tmp/p4v6_* run roots).
- 06:52-07:15 UTC: blinded s28 smokes: G 0 errors (all 40 G cell names present). D crashed at D6_05 (harness: a
  replace of the CPU-pinning block had not applied -> NameError `aff`); M: "preprocessing pattern not found"
  (harness: Prep keeps its parameters as Python floats in dicts, not arrays; tau is a numpy float32 scalar). Fixes
  (harness only): pinning via the namespace root (`taskset -a -p`); tau and one preprocessing parameter are located as
  OBJECTS (type pointer translated from the harness process to the supervisor via /proc/<pid>/maps + value bytes;
  only the value bits are flipped); hits > 16 are recorded as "pattern_ambiguous" and skipped. TUF HTTPS
  "Connection reset" tracebacks in the D log are the repository server logging killed supervisors (not errors).
  Smokes of M, D, A restarted 07:13 UTC. Run scripts: runs/v6/scripts/run_{desktop,purechain,s28}_v6.sh.
- 07:20 UTC: dev mutation re-run after the A4 fix / anchor update (reader sha 50e0745f..., before the tip_threshold
  default change): 89/92 killed, 3 equivalent survivors (M32, M37, M41) - development, known. Blinded M smoke
  (restarted code): 0 errors, all three fault patterns (weights, tau object, preprocessing object) located.
- 07:05-07:08 UTC: blinded smokes complete with 0 harness errors: s28 G, D, M (all three fault patterns located), A;
  desktop K6, STL, RD, SC. Final `python expected_v6.py`: 311 cells (K6 40, STL 5, F6 12, V6 2, G6 37, DOS6 5, M6 16,
  A6 6, C6 14, DEP6/W6/CEN6/RD6/SC6 13, TUF KT 33 / ST 9 / FT 8 / WT 26 / GT 22, D6 63); 128 known before the freeze.
- FREEZE 1: runs/v6/FROZEN_V6_freeze1.txt (88 files, sha256 61046b38...f922) written 07:08 UTC; RFC 3161 freetsa
  "Dec 4 07:08:35 2026 GMT", serial 0x0B0933CC, verified (tsa/cacert.pem + tsa.crt); OTS submitted to 4 calendars
  (FROZEN_V6_freeze1.txt.ots; the scratchpad's ots_stamp.py was shadowed by a scratchpad inspect.py - stamped with
  scratchpad/otstool/ots_stamp.py). No v6 harness cell had run before it (only blinded smokes).
- 07:09 UTC: started (freeze 1 code): desktop run_desktop_v6.sh (K, STL, KT, ST, V, F, FT; logs runs/v6/logs/) and
  run_purechain_v6.sh (deploy -> RD -> SC -> W -> CEN -> AL) concurrently (stated: fuzzing load on the desktop while
  the PureChain parts run); s28 ~/certus/paper4/v6/run/chain (synced; `frozen_v6.py check` = equal) run_s28_v6.sh
  (G, D, M, A, GT, then C after no backdoor process remains, then WT); backdoor worker told to run phase 2.
STATUS 07:10 UTC: all three run sets in progress.
- 07:11 UTC: s28 run script had CRLF line endings (written by a Windows Python) -> "Syntax error" at start; converted
  with sed on s28, started 07:11:42 UTC (operations; no cell had run).
- Desktop results (freeze 1): DEP6 equal (ModelRegistryV6 on PureChain, 12,865 B runtime, keccak equal); RD6
  boot_refused REMOTE_DEBUG_ENABLED; SC6 5.84 ms per header (pure Python); K6 40/40 as registered; STL 4/5:
  ST6_L4 DIFF 449.6 writes / min - HARNESS defect (attribution rule 1): the cell used the in-memory state stand-in
  (H_MemState), which counts every save() call; the rate limit under test lives in MacStateV6.save, so the system was
  not measured. Fix (harness only): the cell uses a real MacStateV6 file. Will be re-run under freeze 2 (not
  confirmatory).
- 07:15 UTC: TUF desktop parts (freeze 1): KT 33/33; ST 8/9 - T6_ST03 (v5 contrast) DIFF: the v5 TufReaderV5 answered
  NO_ACTIVE (code 1) on every read, i.e. the contrast never measured v5's clock rule. HARNESS defect (rule 1): the
  contrast published the release under the v6 own-track id while tuf_v5 looks up tracks/<gateway id>/release. Fix
  (coordinator, harness_v6t.st_v5_contrast only): publish under the gateway id for the v5 reader; re-run under
  freeze 2 (not confirmatory). s28 G (in progress): G6_11b DIFF "accepted" - SYSTEM (by design of gateway_v6: the
  inbox restriction applies only when an inbox is provisioned; the G harness configured none, so a plant `load` of an
  arbitrary path is still verified and accepted) - reported, not re-scored.
- 07:20 UTC: s28 G (freeze 1) 36/37 registered as expected (G6_11b system deviation above); highlights: other uid
  denied on every file / memory / ptrace / signal attack (EACCES / EPERM, same PID namespace); same uid: key, state
  read / write and SIGSTOP succeed (limits), but code / launcher / lock / bundle writes and process_vm / ptrace /
  /proc/<pid>/mem / environ are denied (read-only image + PR_SET_DUMPABLE 0); forged locks: RUNTIME_MISMATCH /
  CODE_WRITABLE with no marker; writable-code layout: marker RAN, release refused RUNTIME_MISMATCH; LD_PRELOAD
  constructor ran, then boot refused. V (desktop) CRASHED after the forge run: HARNESS defect (writing forge output
  with the Windows cp949 default encoding -> UnicodeEncodeError); fix = encoding="utf-8". To keep result files
  consistent, harness_v6k.py / harness_v6t.py on the desktop were RESTORED to their freeze-1 bytes (copied back from
  s28) while F / FT still run; the freeze-2 versions wait in <scratchpad>/freeze2_pending/ (ST6_L4, T6_ST03, V fixes).
- ~07:25 UTC: s28 D (freeze 1) CRASHED in D6_03 repetition 1 (no result file; first observations kept in
  ~/certus/paper4/v6/run/chain/runs/v6/logs/D.log): D6_01 listener_alive_revocation_applied (as registered); D6_02
  never_blind 5/5 (as registered); D6_03 rep 0: BLIND after 3.75 s; then the service manager vanished
  (JSONDecodeError on an empty control reply). Cause: the transient unit had systemd's default OOMPolicy=stop, so when
  the kernel OOM-killed one process of the 6-GiB unit the WHOLE unit (service manager + supervisor) was stopped -
  i.e. the "blind after 3.75 s" of rep 0 is at least partly an artefact of our service configuration. Attribution:
  HARNESS (test-infrastructure configuration + a harness that did not survive a lost service manager). Fixes for
  freeze 2 (pending): iso_v6.start_service passes OOMPolicy=continue; D6_03 spawns the memory hog and survives /
  records a lost service manager. D (all five cells) is re-run under freeze 2 - not confirmatory for D6_03 (first
  observed under freeze 1), D6_01/D6_02 are re-observations.
- 07:30 UTC: fuzz F6 (freeze 1, desktop): h1_s5 / h1_s6 / h2_s5 done (0 violations, 0 P4 mismatches; L1 limit
  installs 4 / 6 / 0; history 2's final state has no OK pair -> ok_answers 0, weaker power - reported). s28 M
  (freeze 1): the 12 fault cells all as registered (persistent 0.95-1.0, transient 0.10-0.35); quarantine trade-off
  running.
- 07:20-07:40 UTC, desktop freeze-1 results: F6 12/12 (6 runs, 0 violations, 0 P4 mismatches); V6 crashed (cp949,
  above); FT (TUF fuzz) CRASHED at once: hypothesis FlakyStrategyDefinition - HARNESS defect (draw ranges depended on
  the repository's growing timestamp history); W6 (PureChain): 9/9 cells DIFF, 450 B / read at every interval with
  0 headers and 0 proofs: the census shows PureChain sealed NO block in the 30-min window (b_start = b_end = 1,999,785)
  - the chain is in on-demand mode today (v5's window: 1 block / s by itself) and the W6 harness sent no heartbeat.
  Attribution: ENVIRONMENT (chain behaviour changed) exposed by a HARNESS design gap (no freshness traffic); every
  W6 read was a single eth_blockNumber. CEN6 0 gaps > 30 s, but the census only measures gaps BETWEEN existing blocks
  (40 blocks in 40 s since deploy, all from our own transactions): it cannot see a stall - harness design flaw, the
  freeze-2 census adds the head age. AL was stopped by me at 07:40 (no result file) because without freshness traffic
  every gateway would be stale on an on-demand chain (precondition failures by construction).
- FREEZE 2: runs/v6/FROZEN_V6_freeze2.txt (91 files, sha256 c51f9ea4...8d6d), RFC 3161 freetsa "Dec 4 07:42:19 2026
  GMT", serial 0x0B0971ED, verified; OTS 4 calendars. Diff to freeze 1 = harness / tooling only: harness_v6k
  (ST6_L4 real MacStateV6; V utf-8), harness_v6t (ST03 v5 contrast track id), harness_v6s (D6_03 spawn + survive a
  lost service manager), iso_v6 (OOMPolicy=continue), fuzz_tuf_v6 (fixed-range draws), harness_v6b (heartbeat
  sender: W one per 10 s as the v5 W harness, AL one per 5 s as the v5 AD harness; census head age), + bwmodel_v6.py
  (analysis) and the deploy outputs (anchor_purechain_v6.json, purechain_v6.json). System code unchanged.
  Dev check before freeze 2: fuzz_tuf_v6 seed 99 (unregistered), 25 cases, runs (rc 0).
- 07:42 UTC: desktop freeze-2 runs started: STL, ST, V, FT (run_desktop_f2.sh) and W, CEN, AL (run_purechain_f2.sh).
  Freeze-1 result files of STL / ST / W / CEN copied to runs/v6/freeze1_results/, logs to runs/v6/logs/freeze1/.
- 07:45 UTC: s28 M (freeze 1): 15/16 registered (+ M6_targets detail); 12 fault cells as registered; quarantine
  trade-off: with quarantine blind fraction 0.903 (5 runs 0.902-0.906), 0.4 wrong decisions / run; without: blind 0.0,
  3.0 wrong decisions / run -> M6_Q_without_quarantine_wrong_decisions DIFF (registered 10-900; SYSTEM / prediction:
  detection within ~0.2 s at 50 rows / s left fewer wrong decisions than predicted). s28 freeze-2 directory
  ~/certus/paper4/v6/run_f2 synced (check = equal); D (freeze 2) armed to start when the freeze-1 A result exists.
- Desktop freeze 2: STL 4/5 - ST6_L4 now measures the real MacStateV6: 7 writes in 32.4 s = 12.98 / min vs
  registered 1-8 -> DIFF, SYSTEM / prediction (the registered range assumed the steady rate - at most one rate-limited
  write per persist_min_s = 10 s = 6 / min; the first verification's important writes fall into the short window);
  TUF ST 9/9 (T6_ST03 v5 contrast now: fresh_all 5/5).
- 08:00 UTC: V6 (freeze 2, desktop): Foundry InvariantV6 8/8 PASS (1000 runs x depth 256, seed 0x7636; output
  runs/v6/verif/forge_invariant_v6_freeze.txt), reader mutation 89/92 killed (3 equivalent survivors) - 2/2 as
  registered (both known before the freeze). FT (freeze 2) running. s28 A (freeze 1): fail_closed outage blind at
  1.03-2.05 s; bounded outage blind at ~31 s (3 runs so far).
- 08:05 UTC: s28 A (freeze 1) 3/3: TUF fail_closed outage blind median 1.24 s; bounded outage 31.4 s; bounded with a
  kill + relaunch every 10 s during the outage: last 'ok' answer at most 30.04 s after the outage began (budget 30 s
  NOT extended by reboots). D (freeze 2) started on s28 (run_f2) after A.
- FT (freeze 2, desktop) CRASHED again: HARNESS defect - a bit flip and a signature edit on the SAME file in one case
  made json.loads fail inside the case builder (JSONDecodeError). Fix prepared (scratchpad/freeze3_pending): such
  ops are skipped and recorded "skipped_unparsable". It will be applied and frozen (freeze 3) only after the freeze-2
  W / AL runs finish, so that their result files record the code they ran.
- 08:13 UTC: W6 (freeze 2, desktop, PureChain, heartbeat every 10 s) 9/9 as registered: bytes / read (socket)
  3,250 / 25,798 / 15,137 at 1 / 10 / 60 s (bodies 2,535 / 24,654 / 14,038), 281 / 223 / 21.8 MB / day; one TLS
  connection per reader; census of the window: 1,802 blocks in 1,837 s (1,617 empty), max gap 1 s, 183 of our
  heartbeats (the chain sealed ~1 block / s again in this window, unlike the freeze-1 window with 0 blocks), head age
  34 s after the heartbeat stopped. bwmodel_v6.py (analysis): f = 345 B / call, h = 2,104 B / header, p = 4,015 B /
  proof; in-sample fit good, leave-one-interval-out extrapolation unstable (3 groups, 3 parameters) - reported.
  s28 D (freeze 2) 5/5 as registered (D6_03 memory pressure: never blind 5/5 with OOMPolicy=continue).
- 08:15 UTC: CEN6 (freeze 2): census since the deploy: 1,905 blocks over 3,851 s, gap histogram {1 s: 1,901, 2 s: 1,
  126 s: 1, 1,822 s: 1} -> two availability events > 30 s (126 s, and the 1,822-s stall = the freeze-1 W window;
  head age 69 s at the end). AL (freeze 2) failed at its first registration: HARNESS defect (deterministic gateway
  id already registered on PureChain by the stopped freeze-1 AL attempt; the v5 defect #24 pattern) - fix: per-run
  gateway id suffix in harness_v6s.run_avail (the TUF A run is unaffected: fresh repository per run).
- FREEZE 3: runs/v6/FROZEN_V6_freeze3.txt (91 files, sha256 3155fb1e...7d8d), RFC 3161 "Dec 4 08:17:40 2026 GMT",
  serial 0x0B09AFE1, verified; OTS 4 calendars. Diff to freeze 2: fuzz_tuf_v6.py (skip ops on a file an earlier flip
  in the same case made unparsable), harness_v6s.py (run_avail gateway ids), score_v6.py (reads the TUF result
  format; scoring tool only). Dev check before it: fuzz_tuf_v6 unregistered seeds 90 / 91 / 98, 4 histories, 208
  cases, ran clean. 08:17 UTC: FT and AL (freeze 3) started in parallel on the desktop.
- 08:20 UTC: s28 WT started under freeze 2 in run_f2 (concurrent with the backdoor job; WT measures bytes, not CPU); the WT step at the end of the freeze-1 script would be a second run (if both exist, the freeze-2 run is scored; reported).
- 08:30 UTC: note from the caller (post hoc UQ plan paper4/uq/UQ_PLAN.md will reuse v6 outputs). Checked, no change
  made: per-repetition rows are kept in every result file (A6 / D6 time-to-blind per run, M6 per fault class and
  repetition with ttd / wrong / served, K6 / G6 per seed); W6 keeps per-READER counters (socket and body bytes per
  read, headers fetched / re-used, proof rounds, state-root reuse, calls, TLS connects) but NOT per-read raw values
  and no separate handshake byte split for the ledger path (one TLS connection per reader); the TUF WT part records
  its own body / socket / handshake split; block census in harness_v6_W.json (W6_census) and harness_v6_CEN.json; v6
  has NO revocation-latency (B) part, so no per-gateway revocation delays exist in v6. OTS stamps were made with
  scratchpad/otstool/ots_stamp.py (works; the stray scratchpad/inspect.py left untouched).
- 08:40 UTC: backdoor worker phase 2 done (07:09-08:36 UTC on s28; files copied, hashes equal; 53/63 D6 as
  registered, 10 system / data DIFFs; item 11 post hoc network-only release: macro-F1 0.922 vs 0.976). FT (freeze 3)
  7/8: T6_FT07 fresh-reader residual in 3 of 5 seeds vs registered >= 4 (system). AL (freeze 3): fail_closed 1.22 s,
  bounded 31.3 s, repeated reboots running. s28: C started 08:34 UTC (load 14.5) once the backdoor jobs ended - NOTE it
  overlaps my freeze-2 WT run (started 08:18; light network load) - stated.
- 08:45 UTC: AL (freeze 3) 3/3. Stopped the freeze-1 s28 driver script (run_s28_v6.sh) so that it will not start a second WT after C; the running C process continues (its parent shell only).
- 08:20 UTC: s28 WT started now under freeze 2 in run_f2 (concurrent with the backdoor job; WT measures bytes, not CPU); the WT step at the end of the freeze-1 script will be a second run (not used if both exist; reported).
- 08:50-08:56 UTC: s28 WT (freeze 2) 26/26 (1,116 B per read over keep-alive HTTPS, 0 extra TLS handshakes, server
  opened 0 root / approver key files); C (freeze 1) 14/14 (+2.60 pp CPU, CI 2.48-2.72; p99 +3.73 ms; bare 2.87 % /
  secure 5.47 % absolute; RSS 244 / 284 MB; self-check 2.06 / 0.52 pp at 0.25 / 1 s; sink 511.6 B / s; 131 state
  writes / h). Copied back (sha256 equal). s28 cleanup: all p4v6 units stopped, /tmp/p4v6_* (subordinate-uid trees
  with throw-away gateway keys) removed via the namespace root, /tmp/p4v6t_* TUF keys shredded, one orphaned M6 test
  supervisor stopped by PID; search: 0 key files, no .secrets under ~/certus/paper4/v6; the v6 PureChain keys were
  never on s28. Kept on s28: code copies (run, run_f2, chain_dev, tuf, backdoor), result JSONs, logs, the v5 venv.
- 08:57 UTC: score_v6.py -> tables_v6.md / score_v6.json: 311 cells, 297 as registered, 14 different, 0 missing;
  165 confirmatory under the strict rule (163 matched). RESULTS_V6.md written.
STATUS 08:57 UTC: v6 complete. Nothing running.
