# v5 progress notes (written as work proceeds; newest at the bottom)

- 2026-12-03 (KST): read reviews/round4/TRIAGE.md, R2, R3, R6, R9, R10 in full, R1/R4/R5/R7 major points;
  RESULTS_V4.md, runs/v4/PROGRESS.md, lightclient_v4.py, gateway_v4.py, boot_v4.py, ModelRegistryV4.sol (signed paths),
  backdoor_v4.py. Environment checks (setup, not cells): s28 reachable (load ~15-17 of 28 cores, shared), python3.13
  with builtin _sha2, bwrap 0.11.2, newuidmap, subuid s28:1803936:65536, kernel.yama.ptrace_scope = 1,
  unprivileged_userns_clone = 1; desktop -> s28:28443 reachable directly (plain HTTP probe, server removed).
  Desktop scratch venv p5venv (system site + hypothesis 6.170; coincurve has no cp314 Windows wheel -> desktop keeps
  pure-Python secp256k1 as v4). s28 venv ~/certus/paper4/v5/venv (python 3.13, torch CPU) being installed.
- Plan (v5): ModelRegistryV5 (signed per-epoch action counter, signed high-water marks in set records, signed
  rotation executableAt, recordedAt in every Auth, per-digest signature withdrawal, cancellation records, heartbeat
  removed from registry storage); lightclient_v5 (trust-anchor file, epoch-currency / high-water / deadline /
  withdrawal / rotation-delay / cancellation / k<n / trackOf==0 rules, re-anchor linked to the old checkpoint by hash
  chain, external signed revocations from any channel, one-round proofs + account-only no-change reads); property-
  based differential fuzzing of the reader; TUF v5 (offline root, threshold targets + delegations, threshold
  timestamp/snapshot, hashed-bin per-gateway assignments, global revocation role) served over HTTPS from s28 and a TUF
  reader with the same interface; launcher/boot/gateway v5 (verify-on-load import hook, independent supervisor,
  authenticated plant channel, signed alerts to an external sink, production vs test build, PATH / DLL binding, key
  outside writable dirs); s28 isolation (bwrap + userns); availability policies; heartbeat via plain transactions;
  costs, soak, fleet; adaptive memory attacks; backdoor realism (delegated, see PROGRESS_backdoor.md); extractor binding.
- Backdoor subagent finished (see PROGRESS_backdoor.md): consistency_v5.py, backdoor_v5.py, relations_*.json (derived
  from TRAIN rows only = setup), tests/test_backdoor_v5.py; only smoke/dev runs (no real test split touched).
- ModelRegistryV5.sol + compile_v5.py: 22,340 B runtime (EIP-170 24,576). Signed sequential counters (actionSeq /
  revSeq), signed high-water marks AND signed digest chains (chainA / chainR, digestAt[epoch][class][counter]) in set
  records, signed rotation executableAt, recordedAt in Auth, withdraw(digest), stored k-signed rotation cancellation,
  revocation cancels a pending rotation, no heartbeat(). chain_v5.py client (fresh v5 test keys for PureChain in
  .secrets/v5_keys.json, never printed). tests/test_registry_v5.py 4/4 pass (dev, pre-freeze).
- Design note (pre-freeze, recorded): counters + high-water marks alone do NOT stop a rotated-out quorum from re-using
  a counter <= hw for a different action at a gateway that never saw the original; hence the signed digest chains
  (old-epoch records must be members of the closed epoch's signed digest list).
- lightclient_v5.py (ProofReaderV5): rules A1-A8 (module docstring). tests/test_lightclient_v5.py 8/8 pass on anvil
  (dev, pre-freeze; outcomes known before the freeze -> K cells that repeat them are flagged known_before_freeze).
  Dev finding fixed pre-freeze: rule A4 ("new record must be recorded after the last view") falsely rejected an honest
  track change (the new track's release predates the last view) -> A4 now applies to the release only on the same
  track; the assignment itself is A4-checked.
- fuzz_reader_v5.py (property-based differential fuzzing, hypothesis, anvil forged storage; P1-P4) written; NOT run
  (harness: runs only after the freeze). frozen_v5.py written.
- tuf_v5.py: TufRepoV5 (offline root 2-of-3 distinct keys, approver targets k-of-n, delegations: per-track roles,
  "assignments" -> 16 succinct hash bins, global "revocations" role; 2-of-3 online snapshot/timestamp, signed
  "issued" time; consistent_snapshot = true; HTTPS server + HMAC'd control endpoint; root rotation of approver keys)
  and TufReaderV5 (same interface as the ledger reader, floors, terminal revocations, external revocation metadata).
  tests/test_tuf_v5.py 3/3 pass (dev). Dev fixes: Updater(bootstrap=None); python-tuf 7 trusted-set API returns
  Signed objects; root v2 built from a deep copy (mutating shared Role objects invalidated root v1's signature).
- launch_v5.py (TCB launcher: builtin/frozen modules only; HMAC'd marshal lock; verifying meta-path finder that
  executes the bytes it hashed; PathFinder removed; PEP 578 audit hook on code-file opens and ctypes.dlopen;
  startup-module check), boot_v5.py (config MAC, loader-variable refusal, env + PATH binding, Windows DLL search
  restriction, native-library hashing, mapped-library allow-list), gateway_v5.py (independent supervisor, plant
  channel, signed alerts to external sinks, policies degraded / fail_closed / bounded, in-memory self-check,
  quarantine after repeated rebuilds, domain + consistency flags, extractor binding, external messages via
  push / gossip / feed), channel_v5.py, formats_v5.py (manifest /5), provision_v5.py (install, launch lock via a
  spy-finder warm-up, runtime document, keys, MAC'd config).
- Dev functional smoke tests (no attack; outcomes known before the freeze): tests/test_gateway_v5.py (desktop,
  Windows, ledger dev reader on anvil): lock 1,389 modules / 114 native libraries; boot 2.4 s; plant channel infer
  OK; "exit" refused. tests/test_gateway_v5_tuf.py (s28 Linux, TUF over local HTTP): lock 1,397 modules / 59 native;
  boot 3.7 s; revocation -> unavailable after 1.03 s. Dev fixes on the way: Windows extension modules need native
  path separators (LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR); the launcher file must be readable for tracebacks; modules that
  replace themselves in sys.modules (torch._VF) and pre-imported modules are captured by a spy finder at provisioning;
  namespace packages supported; a module that exists nowhere is a plain miss (no alert), an existing unlocked one is
  refused + recorded; psutil locked (Windows mapped-library check).
- s28: venv deps installed (network resets needed retries); anvil being fetched into ~/certus/paper4/v5/bin.
- Harness code written (NOT run): harness_v5_common.py, harness_v5k.py (K reader cells, F fuzzing, X any-channel),
  harness_v5b.py (deploy, TUF server on s28, B parity, W bandwidth, FL fleet, E extractor, CD desktop costs),
  harness_v5s.py (s28: G isolation matrix, M adaptive memory, A availability, C costs, S soak), attacker_v5.py,
  probe_v5.py, plant_v5.py, netsim_v5.py (blackhole mode), iso_v5.py (newuidmap'd subordinate uid, own user + PID
  + mount namespaces, own /proc), score_v5.py. Static checks only (pyflakes, imports). Dev environment checks on s28:
  iso_v5 child = uid 0 inside / subordinate uid outside, pid 1, own /proc (1 process visible), cannot read a 700 dir
  of uid 1026; same-user process can.
- Dev fixes before the freeze (unit tests): gateway model-library globals are restored as NEW objects with the
  original literal value (an in-place float rewrite kept the same object identity); RegistryV5 keeps the next signed
  counter locally (a load-balanced PureChain node can answer a view from a state before our own last transaction) and
  resets it on an epoch change; ChainV5(purechain, v5keys=True) never reads the v1-v4 key file. Fresh v5 test keys
  created in chain/.secrets/v5_keys.json (deployer, relayer, 3 approvers, 4 extra; never printed).
- expected_v5.py -> EXPECTED_V5.json: 202 cells (64 protection, 12 limit, 19 control, 107 measurement; 18 known
  before the freeze), deviation-attribution rule and every seed list inside. Final dev unit-test pass: desktop
  test_registry_v5 4/4, test_lightclient_v5 8/8, test_tuf_v5 3/3, test_gateway_v5 1/1, test_backdoor_v5 8/8; s28
  test_gateway_v5_tuf 1/1.
- FREEZE 1: FROZEN_V5.txt written 2026-12-03T07:58:24Z (64 files incl. EXPECTED_V5.json), sha256 c6ef7d22...7853;
  OpenTimestamps submitted to 4 calendars (FROZEN_V5.txt.ots, original kept untouched); RFC 3161 timestamp from
  freetsa.org: FROZEN_V5.txt.tsq / .tsr, verified with tsa/cacert.pem + tsa/tsa.crt: "Time stamp: Dec 3 07:58:40 2026
  GMT", serial 0x0B003F2C. No harness cell had run.
- Setup after freeze 1 (not cells): ModelRegistryV5 deployed on PureChain at 0xdfE8A2021d40Ab35f44089B13048270c1885CE02
  (block 1,982,939, gas 5,222,640, on-chain runtime keccak = artefact 0x04a58c72...a622), fresh v5 deployer /
  approver keys; trust anchor runs/v5/anchor_purechain.json (sealers = the operator-side v4 pin, epoch-0 approvers,
  k = 2, registry, code hash, checkpoint = block 1,982,938) signed by 2 approvers.
- ENVIRONMENT FINDING (before any cell): the desktop's antivirus (Avast Web/Mail Shield) terminates EVERY TLS
  connection made on the desktop - purechainnode.com is re-signed with Avast's trusted root; a private-CA server
  (the s28 TUF repository) is re-signed with "Avast ... Self-signed Root", which is not in the trust store - also for
  loopback connections and SSH-forwarded ones (tested: ssh -L and ssh -R). A TUF client on the desktop therefore
  cannot verify the repository's pinned certificate. Two workarounds were refused by this session's permission
  classifier and were NOT done: TLS without certificate verification for the desktop TUF client, and a public
  Cloudflare quick tunnel to the s28 repository. The s28 TUF server started for the desktop was stopped and its keys
  removed.
- FREEZE 2 (2026-12-03T08:04Z; FROZEN_V5_freeze2.txt sha256 30eb852f...52b8; OTS on 4 calendars; RFC 3161 freetsa
  "Dec 3 08:04:35 2026 GMT", serial 0x0B004D01, verified). Changed: harness_v5b.py (parts B / W / FL run on s28
  with the TUF repository in-process over HTTPS with a pinned CA on loopback - NOT a remote host - and the ledger over
  the internet; the desktop-cost part CD measures the ledger configuration only), harness_v5_common.py and
  frozen_v5.py (the current freeze is the highest FROZEN_V5_freezeN.txt; FROZEN_V5.txt and its .ots / .tsq / .tsr
  stay the untouched freeze-1 originals; freeze1/ holds byte-identical copies made with cp -p before the move was
  abandoned). EXPECTED_V5.json unchanged. NO cell ran under freeze 1; strictly by the pre-stated definition
  ("first observation on the code of the FIRST freeze") no v5 cell can be confirmatory - reported as such; cells are
  "first observed on freeze-2 code with unchanged expectations".
- s28 runs started 17:07 KST under freeze 2 (dir ~/certus/paper4/v5/chain): A ledger, A tuf (parallel), G -> M.
  Part G (freeze 2) stopped at G03 with a HARNESS defect: the attacker received the whole weights file as one hex
  argument (OSError E2BIG "Argument list too long" in harness_v5s.attacker; traceback in harness code, the system
  was never reached). Rows before it (G01/G02/G02w ISO: denied EACCES) are in logs/G.log only. Fix: attacker action
  flip_byte (one byte in place). FREEZE 3 (08:08Z; FROZEN_V5_freeze3.txt sha256 58501cc5...84d8; OTS 4 calendars;
  RFC 3161 "Dec 3 08:08:39 2026 GMT", serial 0x0B0053C0); changed attacker_v5.py, harness_v5s.py (part_g only).
  Part G re-run under freeze 3 from a separate copy (~/certus/paper4/v5/chain_f3) so that the running A / M
  processes (freeze-2 code, part_a / part_m unchanged by the fix) keep their own code; their result files will be
  marked accordingly. M continued after G failed (sh chain) under freeze 2.
  A sync slip extracted a stray copy of the code into ~/certus/paper4/v5/ (top level, no overwrite; harmless).
- Desktop runs started (freeze 3 code; desktop parts unchanged since freeze 2): K -> F (fuzz 2 x 400) -> X -> E.
- Part G (freeze 3, chain_f3): 34/34 cells as pre-registered (harness_v5_G.json on s28, copied back later).
- Part M (freeze 2, first run) observations (log only; the run crashed before writing its file): M0 found 7
  copies; M1 detected 20/20, median ttd 117 ms; M2 (flip held 50 ms, restored) detected 4/20 (rate 0.20). Then a
  SYSTEM observation: during M2 the supervisor reported REFERENCE_VERIFIED_BYTES_CORRUPTED, later REBUILD_FAILED ->
  REFUSED (integrity), i.e. repeated flip-and-restore corrupted the verified copy and the supervisor stopped
  serving (fail-safe); at the first M4 attack (rewriting every ASCII copy of the weights hash) the supervisor process
  died (heartbeats stop at the sink, no Python traceback). M4 was therefore run against a refused / dead
  supervisor (0/20 "detected") and M5 crashed in the harness (python3.13 mapping not found in a dead process's
  maps). Attribution (pre-stated rule): HARNESS defect - no precondition check and one supervisor reused across
  sub-experiments; the system's own events show the M4 situation was never reached. Fix: fresh supervisor per
  sub-experiment, precondition check before every repetition (recorded), M4 outcome distinguishes detected /
  crashed / missed, robust interpreter mapping lookup. FREEZE 4 (08:15Z; FROZEN_V5_freeze4.txt sha256
  33754a21...2bd7; OTS 4 calendars; RFC 3161 "Dec 3 08:15:22 2026 GMT", serial 0x0B00626C); changed harness_v5s.py
  (part_m only). M re-run under freeze 4 from ~/certus/paper4/v5/chain_f4 (all M cells are first observed on
  freeze-2 code for M0-M2 and re-observed here; M3-M6 first observed here).
- Part K (desktop, freeze 3 code; K code unchanged since freeze 1): 24/24 cells as pre-registered.
- ENVIRONMENT DEVIATION (s28): the first A-ledger run (s28, freeze 2) showed the fail-closed gateway refusing
  BEFORE every event (time-to-blind ~0 s): its reader logged "UNREACHABLE: SSLCertVerificationError
  CERTIFICATE_VERIFY_FAILED" every few seconds. Independent checks on s28: Python (stdlib and truststore) fails
  verification on ~40-60 % of TLS handshakes to purechainnode.com (even with Amazon Root CA 1 as the only trust
  anchor); system openssl s_client: 4 of 10 handshakes fail with "unable to get local issuer certificate / unable to
  verify the first certificate / certificate has expired" while the others present the valid Amazon chain; direct
  connections to each of the two load-balancer IPs succeeded. Conclusion: an intermittent TLS-intercepting element
  on s28's egress path (pip on s28 failed the same way earlier). The desktop succeeds 12/12 (its antivirus re-signs
  with a trusted root). The s28 A-ledger run was stopped (log kept as logs/A_ledger_s28_contaminated.log).
- FREEZE 5 (08:20Z; FROZEN_V5_freeze5.txt sha256 68eb0b7b...75bb; OTS 4 calendars; RFC 3161 "Dec 3 08:20:10 2026
  GMT", serial 0x0B006B35); changed harness_v5b.py: --backends filter (ledger halves of B / W / FL on the desktop,
  TUF halves on s28) and part AD = the ledger availability cells on the DESKTOP gateway (same events, policies,
  seeds, cell names as part A). C and S on s28 keep the ledger as registered (their results carry the s28 TLS
  effect, stated). AD started 17:20 KST on the desktop.
- Part M (freeze 4, chain_f4): M0 found 7 copies; M1 20/20 detected (median ttd 132 ms); M2 4/20 (rate 0.20); M4
  20/20 detected; M5 0/20 - HARNESS defect found by a dev diagnostic: /usr/bin/python3.13 on s28 is NOT
  position-independent (ELF EXEC, loaded at 0x400000), so PyFloat_Type is the absolute nm address; the harness added
  the load base and searched for a wrong type pointer (the attack never wrote anything). FREEZE 6 (08:22Z;
  FROZEN_V5_freeze6.txt sha256 de596cc4...b6d5; OTS 4 calendars; RFC 3161 "Dec 3 08:22:15 2026 GMT", serial
  0x0B007014); changed harness_v5s.py (M5 address only). Whole Part M re-run under freeze 6 (chain_f6) after the
  freeze-4 run finishes; the backdoor run starts after the freeze-4 M run (they overlap; host load recorded).
- Part M (freeze 4) file: 8/10 registered cells match; M5 = harness defect (re-run under freeze 6 in progress);
  M3 quarantine 20/20, M6 ISO / SU-S 20/20 failed writes. Backdoor run started on s28 after it.
- Fuzz seed 5 (desktop): 401 cases, 32,080 answers, 2,010 OK answers, 7,539 rejections (6,388 SIGNATURE_INVALID,
  1,151 ROLLBACK), 0 P4 mismatches, 3 P1 VIOLATIONS - all one scenario: FRESH reader of group gateway g (assigned
  to the group, floor 5), sealers reset trackOf[g] to 0; the reader then treats g as on its own track, where the
  honest history had registered a k-signed release for g's OWN track AFTER g's assignment ("g2 own v1 m4"); the
  reader accepts it. It is genuinely k-signed for that gateway, so this is "colluding sealers hide a newer state
  (the assignment) from a gateway that never saw it", but the pre-registered P1 oracle ("OK only for pairs OK in some
  honest state") counts it: a SYSTEM deviation (not re-scored). The history reader (which had accepted the
  assignment) refused it (trackOf reset rule). Remedy, NOT implemented in v5: the contract should refuse a release
  on the own track of an assigned gateway (or own-track releases should sign the gateway's assignment counter).
- HARNESS defect found in A-tuf (s28): after the first "reboot" event the fail-closed TUF gateway never booted again
  (supervisor stderr: ImportError P4_RUNTIME_MODIFIED .../site-packages/rlp/__pycache__/codec.cpython-313.pyc).
  Cause: Part G's G05 (same-user write into the SHARED venv) restored rlp/codec.py's bytes (hash = wheel RECORD) but
  not its mtime; a later non -B Python import (a harness process) rewrote the cached .pyc at 17:15:27, so every
  gateway provisioned before that (locks with the old .pyc hash) refused to relaunch. A_tuf fail_closed reboot runs
  1-4 and the following runs became precondition errors. (Incidental system observation: ANY regeneration of a
  locked bytecode cache by an unrelated process breaks the next boot of a provisioned gateway - fail-safe but an
  operational fragility; a deployment needs a read-only runtime image.) Fix: G05 restores bytes and mtime.
  FREEZE 7 (08:33Z; FROZEN_V5_freeze7.txt sha256 c2a57872...aa90; OTS 4 calendars; RFC 3161 "Dec 3 08:33:47 2026
  GMT", serial 0x0B008D40); changed harness_v5s.py (G05 only). Part A-tuf is re-run in full under freeze 7 after the
  running one ends (the venv's current .pyc is consistent with its source; gateways provisioned after 17:15 are fine).
- Fuzz seed 6: 401 cases, 32,080 answers, 1,715 OK, 10,093 rejections, 0 P4 mismatches, 7 P1 violations - the
  SAME single scenario as seed 5 (fresh reader, gateway g2, manifest m4 = its own-track release registered after its
  assignment, trackOf reset). No other violation class (P2 / P3 none) in 800 cases.
- Part E (desktop, freeze 5 code): 4/4 as pre-registered.
- Part X (desktop) crashed at once: HARNESS defect (https_feed wrote into a work dir that was never created;
  FileNotFoundError in harness_v5k.py). FREEZE 8 (08:46Z; FROZEN_V5_freeze8.txt sha256 e55a94d9...d71c; OTS 4
  calendars; RFC 3161 "Dec 3 08:46:58 2026 GMT", serial 0x0B00A845); changed harness_v5k.py (mkdir). X run now.
- Part X (desktop, freeze 8): 7/8 as pre-registered. X03 (HTTPS revocation feed) DIFF: the gateway kept serving.
  Attribution: ENVIRONMENT - the feed is a self-signed HTTPS server on the desktop's loopback, and the desktop's
  antivirus re-signs loopback TLS with an untrusted root (shown before freeze 2), so the gateway's pinned-CA poll
  cannot verify it (poll errors are swallowed by design; no event). Not re-scored; the feed channel is NOT
  demonstrated. Push (13-15 ms after the push), gossip via a peer gateway, terminal storage across a restart, the
  TUF variant (withheld metadata pushed) and the forged-revocation control matched.
- s28 unreachable over ssh since ~17:50 KST (connection timed out, repeated); the s28 jobs run detached under nohup.
- Pre-run review (before the B / W / FL halves started): with --backends ledger the desktop parts would still call
  the TUF control endpoint (absent on the desktop -> crash), and the s28 TUF halves would still send PureChain
  heartbeats / registrations (chain traffic during the desktop ledger runs). HARNESS defect, fixed before those
  runs: FREEZE 9 (08:51Z; FROZEN_V5_freeze9.txt sha256 ee05fb29...08f5; OTS 4 calendars; RFC 3161 "Dec 3 08:51:06
  2026 GMT", serial 0x0B00AFDD); changed harness_v5b.py (backend guards only). No cell of B / W / FL had run.
- PureChain census (read-only, runs/v5/purechain_block_census_1.json): blocks 1,982,939-1,986,030 = 3,092 blocks in
  3,698 s, 2,675 of them EMPTY, median inter-block gap 1 s, max 477 s; 351 transactions from our v5 keys, 66 from
  one other sender. The chain keeps sealing empty blocks about once a second for long stretches, so pausing our
  heartbeat does not make it stale within 70 s: A_ledger_fail_closed_hb_loss = never blind 5/5 (prediction 10-35 s
  FAILED; system / environment behaviour, not re-scored).
- Part AD (ledger availability, desktop gateway; started 17:20 under freeze 5, file written under freeze 9 - the
  changed lines of freeze 6-9 do not touch part_ad): 9/12 as pre-registered. Deviations (system / environment, not
  re-scored): fail_closed hb_loss and bounded hb_loss never blind (PureChain keeps sealing empty blocks, see census);
  bounded reboot blind at 7.1 s (median; prediction 25-45 s): the cold start itself WAS degraded (5/5
  COLD_START_DEGRADED events), the 7.1 s is the restart gap (no process to answer), and the gateway then refused
  early because the persisted last-fresh time is rate-limited to one write per 60 s while max_offline_s was 30 s
  (system design inconsistency; blind fraction 0.67). Desktop B / W / FL (ledger) then CD started automatically.
- Part B ledger (desktop, freeze 9): boot OK; revocation latency median 4.25 s (3.74-5.90 s, n = 3 of 5); pushed
  withheld revocation -> unavailable after 187 ms; B_ledger_03 DIFF (3 of 5): in reps 2 and 3 the gateway did not
  switch to the next honest release for > 120 s (sink: REVOKED at 21.9 s, next SWITCHED only at 271 s). SYSTEM
  deviation (liveness bug in reader rule A4, diagnosed post hoc): `last_view_ts` is the time of the reader's LAST
  view of ANY manifest; while the gateway kept asking about its revoked manifest, those views already contained the
  newly registered release, so when it then checked the new release, the release's recordedAt lay before the "last
  view" and the reader rejected it as a back-dated new record (SIGNATURE_INVALID), silently (auto-reload ignores a
  failed candidate). Correct rule: compare with the view in which the gateway last ACCEPTED the active record of that
  track. Not fixed in v5 (would change the reader -> re-freeze and re-run every reader-dependent part).
- Part W ledger (desktop, freeze 9, 18:44-19:15, 3 readers per interval, HTTPS through the antivirus): bytes per read
  10,974 (1 s) / 30,544 (10 s) / 129,611 (60 s) -> 945 / 264 / 187 MB per day; all three byte predictions FAILED
  (ranges assumed blocks only on our 10-s heartbeat). Census (purechain_block_census_2.json): PureChain sealed exactly
  1 block per second during the window (1,800 blocks in 30 min, 88 % empty), so a header-following reader downloads
  every header (+ 2 re-fetched unconfirmed headers per read): bytes scale with the block rate, not the read interval
  (ratio 1 s / 10 s = 3.58, inside its range [0.8, 4]; the round-4 "tenfold" claim is wrong). Account-only proofs
  answered 1,702 of 1,794 reads at 1 s (the storage-root shortcut works; proofs are no longer the cost). Note: the
  reader counters include the warm-up sync of ~6,000 headers from the anchor checkpoint (excluded from the bytes).
- Part FL ledger (desktop, freeze 9): 20 concurrent readers (4 processes x 5 threads), 5 revocations: propagation
  p50 5.38 s, max 6.98 s, 100 of 100 reader-revocation pairs seen - 3/3 as pre-registered.
- Part CD (desktop) stopped after the first repetitions: HARNESS defect - on Windows a venv's python.exe is a launcher
  that runs the interpreter as a child, and the harness measured the launcher's CPU (0.0 % for every process).
  FREEZE 10; changed harness_v5b.py (CPU of the process tree). CD re-run under freeze 10.
- Part CD (desktop, freeze 10, ledger configuration only): secure minus bare +2.38 pp of one core (95 % CI -0.22 to
  4.98), p99 +2.04 ms (CI -5.1 to 9.2), A/A -0.03 pp (CI contains 0) - 3/3 as pre-registered. Breakdown per
  repetition (pp of one core, from the supervisor's counters): in-memory self-check 0.19-0.30, reader wall time
  1.1-2.9 (mostly network wait), seal recovery 0.54-0.68, signature recovery 0. Absolute CPU of BOTH bare and secure
  processes was 80-89 % of a core at 10 rows/s: OpenMP busy-waiting (KMP_BLOCKTIME / OMP_WAIT_POLICY were not set in
  v5, unlike v4) - the difference is meaningful, the absolute level is not.
- s28 remained unreachable over ssh (connection timed out; ICMP answered) from ~17:50 to 21:30 KST. The pending s28
  launcher was stopped so nothing starts unattended. Not retrieved: G (34/34 in its log), M (freeze 4 file; freeze 6
  re-run log up to M4), A-tuf (first run partial, freeze-7 re-run armed), backdoor (started ~17:26). Never launched:
  B / W / FL TUF halves, C, S (script kept as runs/v5/run_s28_f9.sh). OTS upgrades on copies (ots_upgraded/):
  freezes 1-3 in Bitcoin blocks 978,595 / 978,598, 4-6 in 978,598, 7-10 pending. score_v5.py: 202 cells, 56 match,
  13 diff, 133 not observed / not retrieved. RESULTS_V5.md written. v5 test keys remain on s28 in
  ~/certus/paper4/v5/chain/.secrets/v5_keys.json - must be deleted there (could not be reached).
- 21:46 KST: s28 reachable again. `last reboot`: s28 was rebooted at 17:34 and 17:37 (not by us) - this was the
  outage. All jobs running there were killed (A-tuf first run, M freeze-6 re-run, the real backdoor run); /tmp
  cleared. The v5 test-key copy ~/certus/paper4/v5/chain/.secrets/v5_keys.json was DELETED (shred -u). Copied back:
  harness_v5_G.json (34/34), freeze-4 harness_v5_M.json (8/9 registered; M5 = harness defect) and the s28 logs
  (runs/v5/s28/). Rescored: 202 cells, 98 match, 14 diff, 90 not observed. RESULTS_V5.md updated (sec. 9, 17).
- 21:49 KST: s28 backdoor run 2 started (~/certus/paper4/v5/backdoor/paper4/chain, CPU only, 4 threads, frozen
  backdoor_v5.py sha unchanged); run_s28_f10.sh started in s28 chain_f10 (freeze-10 code): A-tuf, then (after the
  backdoor) M, B / W / FL TUF halves, C, S (C waits for the v5 key file).
- v5.1 (system fixes; coordinator task 3). Code: lightclient_v5.py rule A4 (per-slot "last view with a different
  value" instead of the last view of any manifest), gateway_v5.py `_fresh` (persist every min(60, max_offline_s/2)).
  Tooling: harness_v5_common.py (P4_EXPECTED / P4_RESULT_SUFFIX), frozen_v5.py (+EXPECTED_V5_1.json), new
  expected_v5_1.py, harness_v51.py, score_v51.py, tests/test_lightclient_v51.py. Development runs before the freeze:
  tests/test_lightclient_v51.py (2 passed), test_lightclient_v5.py (8 passed), test_gateway_v5*.py (4 passed).
- FREEZE 11 (FROZEN_V5_freeze11.txt, 69 files, sha256 b7a49539...0c83; OTS 4 calendars; RFC 3161 freetsa
  "Dec 3 12:58:04 2026 GMT", verified). EXPECTED_V5.json unchanged (8f28166f...). EXPECTED_V5_1.json: 49 V51 cells
  (20 known before freeze: K conformance + the 2 switch-after-revocation cells).
- v5.1 desktop, freeze 11 (equals_freeze True): K51 24/24 (`harness_v51_K.json`); B51 5/5 (`harness_v51_B.json`:
  4/4 switches, 5/5 revoked refused, latency median 4.58 s); A51 ledger 6/6 (`harness_v51_A_ledger.json`: outage
  median 29.78 s; reboot: persisted lag max 5.16 s, cold start degraded 5/5, refusal median 25.84 s (25.2-27.4), all 5
  in band, restart gap 2.93 s).
- Freeze 11 synced to s28 chain_f11 (full freeze list; `frozen_v5.py check` = equal); run_a51_tuf.sh waits for the
  freeze-10 A-tuf run to end, then runs the V51 TUF cells.
- Note on s28 result files G / M: `equals_freeze` False only because 5 off-path frozen files were not synced
  (attacks_v4.py, backdoor_v5.py, compile_v5.py, ModelRegistryV5.sol, real_bundles.py); every synced file's hash equals
  its freeze (checked from the files map in the result).
- 22:19 KST: s28 backdoor run 2 finished (21:48-22:19; backdoor_v5.py / consistency_v5.py = freeze-1 hashes). Copied
  back (scp -p) to runs/v5/s28/backdoor/paper4/chain/runs/v5/ and cp -p to runs/v5/backdoor_v5*.json. D: 49/52;
  3 DIFF on cic2025_time (clean rows flagged 0.0088 > 0.001; delta TPR -0.111; metric-only notice 5/5). Rescore v5:
  147 match, 17 diff, 38 missing.
- v5.1 F51 (desktop, freeze 11): 8/8; fuzz answers byte-for-byte the same as v5 (identical violation lists 3 / 7,
  same accepted / rejected counts and reject codes).
- 22:45 KST: freeze-10 A-tuf finished on s28 (56 min): 10/12; DIFF bounded reboot (5.1 s restart gap, then refused)
  and bounded timestamp loss (predicted 45-70 s but the frozen window is 50 s). Copied back to
  runs/v5/s28/chain_f10/runs/v5/. M (freeze 10) started on s28.
- 22:48 KST: the v5.1 TUF waiter on s28 did not start because `pgrep -f "harness_v5s.py --part A"` matched the
  command line of my own leftover launch shell (bash -c, pid 1739499). Terminated that one pid (my process; the
  waiter is setsid/nohup and survived); v5.1 A-tuf started 22:49 (concurrently with M; s28 load 12.4).
- 22:55-23:28 KST (s28 chain_f10, freeze 10): M 9/9 registered (M5 now detected 20/20; scored file
  harness_v5_M.json = freeze 10; freeze-4 file kept as harness_v5_M_freeze4.json); B-tuf 4/4 (latency median 0.64 s);
  W-tuf 0/6 (3,244 B per read at every interval vs 600-3,000 registered); FL-tuf 3/3 (p50 1.24 s, max 3.17 s). All
  copied back (scp -p) to runs/v5/s28/chain_f10/ and cp -p to runs/v5/.
- 23:00 KST: v5.1 A-tuf (s28 chain_f11, freeze 11) 6/6: persisted lag max 5.31 s, cold start degraded 5/5, refusal
  median 26.28 s, restart gap 5.22 s. v5.1 total 49/49 (score_v51.py).
- 23:27:50 KST: v5 test-key file copied to s28 chain_f10/.secrets/v5_keys.json (dir 700, file 600; contents never
  printed) for Parts C and S; to be deleted right after S. C started 23:28.
- sha256 of every file copied back since 21:46: runs/v5/s28/s28_sha256_local_after2146.txt and
  s28_sha256_remote_after2146.txt (identical; 21 files at 23:10, re-run at the end).
- 23:31 KST: Part C (freeze 10, s28 chain_f10) CRASHED before its first cell (no result file): the bare reference
  server (harness_v5s.bare_server) could not import the model library (`ModuleNotFoundError: p4common`; its stderr was
  piped and never read, so the 60-s wait timed out silently and the plant client then hit a missing socket).
  Attribution: HARNESS (traceback in harness code; the system was never reached). S (2 h) started 23:31 as scheduled.
- Fix (harness_v5s.py only): add the bundle code directory to the bare server's sys.path (as the desktop variant
  harness_v5b.bare_server_tcp already did) and fail loudly with the server's stderr. Development check on s28 in a
  throw-away copy (diag_c12, deleted): the bare server answered "ok".
- FREEZE 12 (FROZEN_V5_freeze12.txt, sha256 cfcf58e1...65cb; OTS 4 calendars; RFC 3161 freetsa "Dec 3 14:33:57
  2026 GMT", verified). Diff to freeze 11: harness_v5s.py only. NOTE: freeze 12 (like 11) contains the v5.1 reader /
  gateway, so the C re-run measures the v5.1 system code. Synced to s28 chain_f12 (check = equal); chain_f12/.secrets
  is a symlink to chain_f10/.secrets (no second key copy). C started 23:35, concurrently with S (S registers once at
  start and never again, so no relayer-nonce clash; both runs see each other's CPU load - recorded in host load).
- (Desktop shell slip at 23:32: a command line included `rm -f /dev/null`; Git Bash's /dev/null is an emulated device
  and is unaffected - checked.)
- 23:35 KST: the freeze-12 C run failed at its ledger registration (AssertionError, no result file). Cause, checked on
  chain from the desktop: the crashed freeze-10 C attempt had already registered version 1 for the deterministic
  gateway id "c-ss_ledger" (release 26), so a second v1 reverts. Attribution: HARNESS (gateway ids not unique across
  re-runs). Fix: harness_v5s.part_c gateway ids get a per-run suffix. FREEZE 13 (FROZEN_V5_freeze13.txt, sha256
  e5a82201...69c0; OTS 4 calendars; RFC 3161 "Dec 3 14:35:32 2026 GMT", verified; diff to 12: harness_v5s.py only).
  Synced to s28 chain_f13 (check = equal; .secrets symlink to chain_f10/.secrets). C started 23:37 (freeze 13).
  chain_f12 holds only the failed run's log.
- 23:54 KST: C (freeze 13, chain_f13) finished: 6/7 (DIFF: ledger p99 difference +5.84 ms, CI -8.8..20.5, range
  -2..3). Copied back (runs/v5/s28/chain_f13/, cp -p to runs/v5/harness_v5_C.json); also the freeze-10 crash log
  (runs/v5/s28/chain_f10/runs/v5/logs/C_f10_crash.log) and the freeze-12 failure log (runs/v5/s28/chain_f12/).
  Rescore v5: 171 match, 25 diff, 6 missing (S 4 still running; CD TUF 2 never runnable on the desktop).
- 23:54 KST: v5 test-key file on s28 DELETED (shred -u chain_f10/.secrets/v5_keys.json; dir removed; symlinks in
  chain_f12 / chain_f13 removed). S had read it once at its start (single registration) and does not use it again.
  `find ~ /tmp` on s28 for v5_keys* / purechain_accounts*: nothing. Remaining .secrets dirs (chain, chain_f3, chain_f7)
  are empty.
- 23:55-00:00 KST, s28 cleanup (part 1, directories not used by the running S): copied back every run script
  (runs/v5/s28/scripts/) and the s28-only files of the backdoor tree (dev result JSONs, dev_all.log, v4flags.py,
  valcheck.py, inspect.py, explore/*.py; 22 files, hashes equal: runs/v5/s28/backdoor_local_sha.txt). Every other
  file of the backdoor tree was byte-identical to the desktop copy. Deleted the code / input copies in chain,
  chain_f3, chain_f4, chain_f6, chain_f7, chain_f11, chain_f12, chain_f13 and backdoor/ (kept: harness_*.json, logs,
  backdoor result / dev / relations JSONs). Remaining after S: the top-level stray copy (*.py, tests, runs/, bin/,
  tls/), chain_f10 code and its runs/v5/work (throw-away TUF / gateway keys), and our /tmp/p4v5_* run roots.
- 01:32 KST: S (freeze 10, chain_f10) finished: 4/4 (alive 2.0 h; RSS +0.3 MB after warm-up; 0 of 14,266 requests
  unavailable; 160.8 state writes / h). Copied back; rescore v5: 202 cells, 175 match, 25 diff, 2 not observed
  (CD TUF, never runnable on the desktop). v5.1: 49/49.
- 01:35-01:40 KST, s28 cleanup (part 2): stopped by PID three orphaned idle supervisors of the crashed C attempts
  (pids 2379782, 2383304 from chain_f10, 2424981 from chain_f12; running since 23:28 / 23:34; the other user's
  tnnls/run_resume.sh processes untouched); deleted our /tmp/p4v5_* run roots (7; throw-away supervisor / plant /
  alert / TUF keys) and chain_f10's code and runs/v5/work (throw-away keys); deleted the top-level stray copy (*.py,
  ModelRegistryV*.json, run_*.sh [copied back], tests/, runs/, bin/, tls/). Kept on s28: result JSONs, logs, run
  markers, pipdeps.log and the venv (checked: imports torch / numpy / web3 / tuf / psutil). No .secrets directory,
  no v5_keys* / purechain_accounts* anywhere under ~ or /tmp.
- Copies: runs/v5/s28/s28_sha256_local_after2146.txt vs _remote_after2146.txt: 52 files, all identical (the s28
  `chain_f10/runs/v5/logs/C.log` is kept locally as C_f10_crash.log; the 5 relations_*.json of the backdoor tree are
  compared with runs/v5/relations_*.json, which they equal).
