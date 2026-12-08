# v6 TUF backend worker log (append-only; times UTC)

Scope: work item 6 (TUF backend v6) + TUF halves of items 2 (secure time) and 7 (bandwidth / growth).
New files only: chain/tuf_v6.py, chain/harness_v6t.py, chain/fuzz_tuf_v6.py, chain/tests/test_tuf_v6.py,
chain/runs/v6/expected_T_v6.json, this log. No v1-v5 file, manuscript/, reviews/, paper2/, simulation/ touched.
Pre-registration rule: NO harness cell / fuzz campaign / measurement run before EXPECTED_V6.json + the coordinator's
timestamped freeze. Development = unit tests + tiny smoke checks, every observation recorded here.

## Log

- 04:48 read reviews/round5/TRIAGE.md (A4, A5, E2), R8.md (all), R6.md M2, chain/tuf_v5.py, RESULTS_V5.md sec. 3/6/7,
  runs/v5/PROGRESS.md (environment: desktop Avast re-signs all TLS incl. loopback -> HTTPS TUF only on s28; s28 egress
  TLS flaky to PureChain, irrelevant for TUF loopback), harness_v5s.py (LocalTuf, part_a/part_c), harness_v5b.py
  (part_w), netsim_v4/v5 (CountingProxy / ProxyV5), lightclient_v5.MacStateV5, fuzz_reader_v5.py, runs/v6/PROGRESS.md.
  Environment (setup, not cells): desktop system python 3.14.6 lacks hypothesis; the session scratch venv
  p5venv (python 3.14, tuf 7.0.1, securesystemslib 1.6.0? (system site), hypothesis 6.170.27, pytest 9.1.1,
  eth_utils) is used for desktop development. python-tuf 7.0.1 internals checked: TrustedMetadataSet.reference_time
  = datetime.now(utc) set in __init__ and used for every expiry check (root/timestamp/snapshot/delegated);
  Updater.refresh() root probe (N+1.root.json, 404 ends the walk) -> timestamp -> snapshot (local first; rollback check
  of every snapshot meta version against the previously trusted snapshot) -> targets; delegated roles loaded on demand
  in get_targetinfo (local copy if its version equals the snapshot meta).
- 04:50-04:55 wrote chain/tuf_v6.py (keys in separate files; keygen / root-sign / approver-sign / serve CLIs;
  RepoServerV6 loads ONLY online keys and verifies published approver/root metadata against the current delegations;
  AdminV6 proc|inproc; keep-alive handler; tracks + assignments through 16 + 16 hashed bins; TufReaderV6 with
  per-track floors, assignment floor, provisioned mode, provisioning floors in the anchor (min_versions, min_issued),
  secure time, strict accept_external) and chain/tests/test_tuf_v6.py.
  Dev decision: the gateway's fresh-reader window can be bounded by provisioning floors (anchor min_versions =
  snapshot meta at provisioning); a root-only anchor keeps the residual (stated as a limit cell).
  Dev decision: assignment custom stays {track, seq}; reader validates 64-hex track and int seq > 0.
- 04:55 DEV unit tests (desktop, p5venv): 11 passed, 1 skipped (HTTPS keep-alive test skipped on win32 by design;
  runs on s28). These tests already exercise (=> the corresponding cells are KNOWN before the freeze): own/group
  modes (group never falls back to own track; own ignores assignment), track move 50 -> 3 accepted, older assignment
  bin served by colluding online keys: fresh group -> NO_ACTIVE, history -> ROLLBACK, cache-wiped history (MAC floor)
  -> ROLLBACK, provisioned fresh -> ROLLBACK; release signed by k-1 approvers -> REJECTED (fresh and history); role
  signed by online keys -> REJECTED; tampered issued -> REJECTED; external revocations: wrong role / extra path /
  too many signatures / oversize refused with 0 signature verifications, k-1 refused after verification,
  rotated-out keys refused after the gateway read root v2, current keys accepted; secure time: frozen replay +
  rolled-back wall after reboot -> time_fresh False (5 reads), honest newer issued -> True; running reader with wall
  rolled back -> STALE_METADATA after 31 s monotonic; persistence 60 reads / 60 s -> <= 3 writes; proc-mode key
  separation: server audit log contains online-0.pem and no root-*/approver-* path; plain-HTTP keep-alive: 10 reads,
  1 TCP connection, >= 20 requests (incl. 404 root probes).
- 04:55 DEV smoke (in-memory mirror, desktop): setup 0.05 s; warm verify 6.3 ms; fresh verify 17 ms; sizes:
  1.root.json 3,292 B, timestamp.json 603 B, snapshot (36 roles) 1,619 B. TufReaderV5 reads the v6 repository
  (group assignment -> code 0) -> v5 contrast cells can run against the same v6 repository.
- 05:00-05:05 wrote chain/fuzz_tuf_v6.py and chain/harness_v6t.py (parts KT, ST, FT, WT, GT).
  DEV fuzz smoke on the UNREGISTERED seed 99 (1 history, 6 hypothesis cases + 1 explicit honest case, desktop):
  7 cases / 560 answers in 6.7 s (~1 s per case); P1 fresh 0, P1 history 0, P2 0, P3 0, P4 0 (2 no-mutation cases);
  answers: codes {2: 202, 4: 33, 1: 118, 0: 10, 3: 7}, errors {REJECTED: 140, ROLLBACK: 50}. Calibration: the
  registered FT campaign (5 seeds x 4 histories x 100 cases) should take ~35-45 min on the desktop.
- 05:06 dev fix before any cell: harness Env.view used dict.setdefault(name, material[...]) (eager lookup -> KeyError for
  attacker-supplied files); replaced by an explicit membership test. pyflakes clean (one unused import removed).
- 05:07 BLINDED harness smoke (scratchpad script t6dev/blind_smoke.py; UNREGISTERED dev seed 999; prints only
  "ran" / "HARNESS_ERROR", no outcome printed or stored): all 33 KT cell functions, 9 ST cell functions and the GT
  code path (N = 3, 4 only) ran without harness error. The in-cell preconditions (asserts that the honest reads are
  OK / REVOKED before the attack) therefore held on seed 999; no attack outcome was seen.
- 05:08 s28 (load 11.5-13.9 from another user's jobs, untouched): ~/certus/paper4/v6/tuf/chain created; chain/*.py +
  ModelRegistry*.json + tests/test_tuf_v6.py copied (tar over ssh; sha256 of the 4 new files equal desktop).
  DEV unit tests on s28 (python 3.13, tuf 7.0.1, nice 10): 12 passed incl. test_keepalive_https_one_handshake
  (10 HTTPS reads through ProxyV5: 1 fetcher connect, 1 proxy tunnel = 1 TLS handshake; socket bytes > body bytes).
- 05:10 BLINDED WT smoke on s28 (windows 6 / 12 / 62 s, NOT the registered 600 / 600 / 1,860 s; values not printed):
  26 WT cells produced; separate keygen / root-sign / approver-sign processes all exit 0; no *.pem left after the
  part (keys overwritten + unlinked); serve process started with --online-keys only.
- 05:10 wrote runs/v6/expected_T_v6.json (98 cells: KT 33, ST 9, FT 8, WT 26, GT 22; 36 marked known_before_freeze
  with known_basis; ranges for GT/WT from arithmetic on JSON entry sizes + the dev sizes above, not from runs).
  Copied to s28 chain/runs/v6/ (sha256 equal).
- 05:11 PHASE 1 COMPLETE. Code (sha256, desktop = s28):
  tuf_v6.py 8021555d8fcb281446d17371f1911680a4ced219fe19899ba782879c02ca777a
  harness_v6t.py 2dfefa78cbd7e658e2ae926b6ad69a7aa9f3a2a16dd49ede0a7427091c2889d1
  fuzz_tuf_v6.py 5ef5bd27156fe7aefa24ff3e1fa2fdca02c74dc35bf8ab7bd58d3be93aa43fde
  tests/test_tuf_v6.py d14b44408233fcf4f1804c1a17362ff612786f552493b405a41dd7236bcba48a
  runs/v6/expected_T_v6.json 0a0184a8fee9bcf832ec2f4b0cb719b3bf8a1f2d49ef2267421316837787f762
  No harness cell, fuzz campaign (registered seeds) or measurement window has been run. These files are not edited
  after this line; bugs found later are reported, not fixed silently.
  STATUS: waiting for the coordinator's EXPECTED_V6.json + timestamped freeze; then phase 2 (desktop KT, ST, FT;
  s28 WT, GT).
