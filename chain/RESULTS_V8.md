# Revision v8: TARGETED fix round (round-7 triage A1-A6, B5 boot items, B6 cost) - 2026-12-05 / 2026-12-08

Scope (author decision): small, targeted fixes for the defects of the round-7 code audit, one regression test per
fix, one pre-registered check; no redesign, no new features beyond the list. v1-v7 files and results are untouched;
v8 lives in new files (`*_v8*.py`, `tests/test_*v8*.py`, `foundry/test/InvariantV8.t.sol`, `runs/v8/`). The contract
is unchanged: ModelRegistryV6 (frozen source sha256 fda0aad9...), deployed at 0x9bEf1cd6a1a89aeA86782B34681D04e0C30e0439
on PureChain.

Progress log (every development run, finding, freeze, interruption and deviation): `runs/v8/PROGRESS.md` (+ workers'
logs `runs/v8/PROGRESS_verif_v8.md`, `PROGRESS_s28iso.md`, `PROGRESS_s28fault.md`, `detector/PROGRESS_detector.md`).
Scoring: `python score_v8.py > runs/v8/tables_v8.md` (+ `runs/v8/score_v8.json`).

## Summary (read this first)

- **Registered check (freeze 1): 171 cells, 162 as registered, 9 DIFF, 0 missing; 122 confirmatory, 116 matched.**
  The 9 DIFFs: 3 differential cells (a SYSTEM defect introduced by v8, found by the registered differential, fixed on
  freeze 2 - see below), 2 cost cells (prediction: per-batch hash costs ~3.8 ms per one-row request, registered
  0.3-3.0 ms), 2 G cells (harness count predicate), 2 A cells (one repetition each: a harness nonce race and an
  antivirus DLL injection on the desktop).
- **Fixed and confirmed (v7 fails for the reported reason, v8 passes; registered cells 5/5):** A1 inflated head
  (1e9 / 1e10 / 2^62 refused HEAD_IMPLAUSIBLE in < 0.1 ms; v7 no answer in 20 s), response cap, overall read deadline
  (drip-feeding node / repository), pushed revocations never wait for a stalled read (both backends), stuck-reader
  watchdog; A2 request-time freshness on BOTH backends in BLACKHOLE and DRIP mode (v8 flags at 8.6-10.0 s median with
  A_max 10 s, blinds at A_max + B_off ~19.2-19.8 s; v7 flags only when the read returns, ~20-21 s); A3 R2's
  pushed-unrelayed-revocation scenario (v7 EQUIVOCATION refusal -> v8 REVOKED), cut-off gateway after a rotation
  (rotation chain / root chain carried on the push: v7 refused -> v8 accepted; 7 negative controls refused), a
  revocation survives an approver-set-following failure (v7 refused -> v8 REVOKED); A5 per-batch hash: 0 wrong
  decisions under the new finite-huge-weight faults (periodic check only: 8-202 wrong decisions per 20 runs); A6
  C13 (VersionNotIncreasing removed): v7 suite missed, v8 suite detects; 13/13 controls; B5 KEY_MODE, host-root
  attestation, read-only default + runtime id; other-account attacks on the v7 AND v8 layouts all denied 5/5.
- **New flaw found by the registered check (SYSTEM, fixed on freeze 2):** the v8 revocation-first path returned
  REVOKED without the track / release / active-release fields the contract returns, which breaks the supervisor's
  auto-switch to the newer release after a revocation (it refuses instead). Freeze-2 descriptive re-run: see section 8.
- **Still fails / limits:** same-account impersonation (sink silence from the kill 1.00 s max, undetected 5/5);
  per-batch hash costs ~3.6 ms per batch in the gateway (1-row batches: saturation 200 rows/s vs 400 rows/s without it
  and 800-1600 rows/s bare); the targeted single-bit search (POST HOC) found that ONE bit-30 flip of a small bias makes
  every alarmed attack row benign with a finite score; X-IIoTID network-only v8 release still misses fuzzing (1.6 %).
- **Detector (POST HOC):** X-IIoTID network-only release rebuilt on a split with no 25-feature vector in two splits
  (no test label used), retrained, stream-calibrated, registered and served; CIC metrics on traffic-bearing windows
  (served v7 tau 1.81 % FPR on non-empty windows), a post hoc non-empty-window tau registered and served.
- **Keys:** every v8 key copy on s28 deleted and confirmed by search; ~/.config/atfa/purechain.key untouched.

## 1. Fixes (defect -> fix -> regression test -> v7 vs v8)

Regression tests assert the FIXED behaviour and run against the v7 component first (pytest `xfail(strict=True)`: the
v7 run must FAIL) and then against v8 (must pass). Files: `tests/test_regression_v8.py` (desktop: 16 v7 contrasts + 20 (21 since freeze 2: the revoked-fields test of section 8)
v8 tests incl. negative controls) and `tests/test_regression_v8_linux.py` (s28: 5 v7 contrasts / 7 v8 tests). The v7
failure reasons are recorded in `runs/v8/dev/regression_v7_failures.txt` (desktop, `--runxfail`) and
`runs/v8/dev/regression_linux_s28_v8.txt`; v8 runs in `runs/v8/dev/regression_v8_full.txt`. Development order: the
fix code for A1-A3 and A5 was drafted before its regression test (as in v7, stated); every test was run on v7 and
failed for the reported reason before the registered cells were frozen.

| item | defect (where) | fix (v8) | regression test: v7 outcome -> v8 outcome |
|---|---|---|---|
| A1 head inflation | `lightclient_v6.sync` took `eth_blockNumber` unbounded; `_tip_sync` built `range(n0+1, lo)` before any fetch, under the reader lock | `lightclient_v8._sync_v8`: head <= last trusted block + ceil(10 blocks/s x (secure now - its signed time)) + 1024, else `HEAD_IMPLAUSIBLE` before any fetch; epoch headers of a gap computed arithmetically (`range(first, lo, EPOCH_LEN)`); answer format checked (<= 18 chars) | R6 recipe 1e9 / 1e10 / 2^62: v7 no answer within 20 s (subprocess killed) -> v8 `HEAD_IMPLAUSIBLE` < 1 ms, 0 headers |
| A1 response size | `lightclient_v4.Rpc._post`: `resp.read()` uncapped | `RpcV8`: chunked `read1`, refused above 8 MiB (TUF fetcher 4 MiB), also on an announced Content-Length | 64 MiB body (with / without Content-Length): v7 read all 64 MiB, untyped `JSONDecodeError` -> v8 `RESPONSE_TOO_LARGE` |
| A1 overall deadline | per-socket timeouts (10 s x 2 attempts, x 7 retries); a drip-feeding node holds a read open indefinitely | ONE wall-clock deadline per read (30 s default; a timer shuts the socket down); every retry loop and sleep checks it (`READ_DEADLINE`); the reader lock is acquired with the same bound (`READ_BUSY`); same in `tuf_v8.HttpsFetcherV8` (python-tuf's wrapping `DownloadError` mapped back to the inner code - a development fix) | node / repository sending 1 byte per 0.5 s: v7 still reading at 8 s -> v8 `READ_DEADLINE` at the 3-s test deadline |
| A1 lock vs pushed revocations | `accept_external` waited on the reader lock that `verify()` holds across network I/O (ledger and TUF) | pushed revocations use a separate small lock, need no network, persist opportunistically (or at the end of the read in flight); re-anchors keep the reader lock (they change the header state) | blackhole node / repository: v7 push blocked > 2 s -> v8 accepted at once (both backends) |
| A1 watchdog | dead threads restarted, a STUCK reader never | `gateway_v8.watchdog`: a read in flight longer than `stuck_s` (deadline + 15 s) -> the reader instance is retired (no persistence), a new one built from the same MAC'd state, pushed revocations carried over, a new registry thread started, late answers of the old one discarded, signed alert `READER_STUCK_RESTARTED` | stuck stub reader: v7 no alert, reader never replaced -> v8 restarted, alert sent, pushed revocation carried |
| A2 request-time freshness | serving checked only RUNNING/DEGRADED; state changed only when a read returned | every `infer()`: age = (now_eff - block_ts at the last fresh confirmation) + monotonic time since -> > A_max: fail_closed refuses, bounded serves DEGRADED and consumes B_off from the moment freshness expired (checked on every request), degraded flags; signed `REQUEST_TIME_STALE`; a pushed revocation of the served manifest is also checked per request | in-process, stalled read, A_max 2 s, B_off 3 s: v7 never flagged in 7 s -> v8 flagged <= 2.5 s; blind <= 2.5 s (fail_closed) / 4.5-5.8 s (bounded) |
| A3 equivocation suppressing a revocation | `_note_seen` raised EQUIVOCATION for a second revocation digest under one (epoch, R, counter), fed also by pushed records; the gateway treated the refusal like "unreachable" | revocations are MONOTONE: an R-class counter collision is recorded as evidence, never raised; pushed revocations do not enter `seen`; in `_verify_at` a revocation of the queried manifest is checked FIRST (an approver-set-following failure cannot hide it) and recorded as terminal; same rule on TUF (revocation target acted on before floors / track checks) | R2 M3 recipe on anvil: v7 refused (EQUIVOCATION) -> v8 REVOKED |
| A3 cut-off gateway after a rotation | push accepted only for `max(self.sets)`; no way to carry the new set | push may carry the k-signed rotation records (ledger: record e signed by k of set e-1 at counter hwA + 1) / the root versions (TUF: python-tuf rotation rule); the revocation must be signed by k of the newest set; carried sets are used only for that push | v7 refused (epoch 1 != 0 / unknown keys) -> v8 accepted; negative controls (k-1 chain, wrong counter, outsider signers, old set after the chain, below-threshold root, new set without chain) refused |
| A5 per-batch hash | periodic check only; finite huge weights pass the NaN guard until the next timed hash | option `batch_hash`: SHA-256 of threshold bits, preprocessing scalars and every state-dict tensor before and after every batch vs the reference taken at install / rebuild; mismatch refuses the batch and runs the fault path | weight with the smallest \|w\| < 1 in head.5.weight, bit 30 flipped (finite ~1e33): v7 served the batch -> v8 refused it |
| A6 contract mutant gap | InvariantV7 had no handler relaying an equal / lower version: removing `VersionNotIncreasing` undetected | `InvariantV8.t.sol` handler `aVersionNotIncreasing` + fixed test; negative control C13 | dev seed 0x8d01: v7 suite missed C13 -> v8 suite detected 13 / 13 controls |
| B5 key modes | boot never checked that key files are unreadable by others | `launch_v8` (key file) and `boot_v8` (key dir + every key file): mode & 0o007 != 0 -> `KEY_MODE` | 0644 key: v7 booted -> v8 refused (s28) |
| B5 unmapped host uids | v7 trusted overflowuid (ANY unmapped host account) inside a user namespace | trusted only for paths the installer attested on the host as host-root-owned (`host_root_paths`: dev + inode); the launcher owner no longer re-admits overflowuid (development fix by the s28 worker) | unattested overflowuid stdlib path: v7 trusted -> v8 `CODE_UNTRUSTED` (simulated by removing one attestation entry) |
| B5 read-only default | `--readonly-code` off by default, not in the runtime id | on by default (`--no-readonly-code` opt-out, POSIX); `readonly_code 1/0` in the runtime id | v7 launched without the flag skipped the walk, same runtime id -> v8 walks by default; unchecked launch has another runtime id, the release is refused |
| B5 impersonation silence | sampled from ~4 s after the kill | measured from the attacker-recorded kill time | registered cell G8_SAME_* |

## 2. Pre-registration, freezes, time stamps, blinded smokes

- `expected_v8.py` -> `runs/v8/EXPECTED_V8.json`: **171 registered cells** (99 protection, 20 control, 20 contrast,
  9 limit, 23 measurement; parts K 25, T 13, A 28 (desktop), G 60, M 32, C 6 (s28), V 7 (desktop)); **47 known before
  the freeze** (every outcome a development / regression test showed; never confirmatory). Inside: the attribution
  rule (any change needed to system code, defaults or deployment is a SYSTEM deviation even if the harness found it),
  the known rule (campaign cells re-run on NEW seeds are not known - four V cells set false by expected_v8.py), and the
  confirmatory definition, coded in `score_v8.py` (not known; result file equal to the freeze it names; first freeze
  on which the part ran; not a harness error). Repeated cells n >= 5 (n = 20 per fault class and mode).
- **Blinded smokes before the freeze** (P4_BLIND + P4_SMOKE; only harness errors and presence of every registered cell
  looked at): K, T, A (desktop) 0 errors, every cell present; G, M, C (s28) 0 errors (workers); V twice (the second
  with ProofReaderV8) 0 errors.
- **FREEZE 1** `runs/v8/FROZEN_V8_freeze1.txt` (219 files, sha256 0376222633edb0993cc210e4e6f568afe5cc3e26330dca0cdc87a7e380e9b617),
  2026-12-08 ~02:40 UTC. OpenTimestamps: submitted to 4 calendars (`.ots`, `.ots.bak`). **RFC 3161 freetsa: REJECTED
  server-side** ("Error during serial number generation", status rejection) for 75 min of retries (sha512 and sha256
  queries; the site itself answered HTTP 200) - ENVIRONMENT deviation: **a DigiCert RFC 3161 token was obtained before
  any cell ran** (`FROZEN_V8_freeze1.txt.digicert.tsq/.tsr`, "Granted", serial 0xDD492F91BB766B2E46D3CAE49B513619,
  "Dec 8 03:55:18 2026 GMT", `openssl ts -verify` against the Git ca-bundle: OK); freetsa retries continued in the
  background (final state in section 14). Runs started at 03:55-03:56 UTC.
- **FREEZE 2** `runs/v8/FROZEN_V8_freeze2.txt` (219 files, sha256 97bfaa9d7f48c44c771bf80773adf559d5dd9551e7c86b9afd4ea8c9b91f157f),
  after the system fix of section 8: OTS submitted (4 calendars); freetsa again rejected; DigiCert token "Granted",
  serial 0x7F477494EF48C41F2DD3CED46F3518AD, "Dec 8 05:36:33 2026 GMT", verified. Only DESCRIPTIVE re-runs use it.
- s28: the full freeze-1 listing was synced to ~/certus/paper4/v8/run and ~/certus/paper4/v8/run_m; `frozen_v8.py
  check` = equal on both and on the desktop before the runs; every result file records equals_freeze true.

## 3. Registered cells per fix (freeze 1)

### 3.1 A1 - ledger reader robustness (part K, desktop; 5/5 each, all as registered)

| cell | v8 | v7 contrast |
|---|---|---|
| R6 headlie 1e9 / 1e10 / 2^62 | **refused HEAD_IMPLAUSIBLE in 2.8e-5 - 3.4e-5 s, 0 headers** | 1e9 and 2^62: no answer within 20 s (subprocess killed) |
| honest head (control) | accepted | - |
| 64 MiB answer, without / with Content-Length | **RESPONSE_TOO_LARGE after ~10 MB read** | whole 67,108,864 bytes read, untyped JSONDecodeError |
| drip-feeding node (1 byte / 0.5 s, read deadline 3 s) | **READ_DEADLINE at 3.05 s** | still reading at 8 s |
| pushed k-signed revocation while a read is stalled (blackhole node) | **accepted in 0.02 s** | blocked behind the reader lock |

### 3.2 A3 - revocation suppression (parts K and T; 5/5 each, all as registered)

| cell | v8 | v7 contrast |
|---|---|---|
| ledger, R2 M3: unrelayed k-signed revocation of X at counter n pushed, then the genuine revocation of the served H at n relayed | **REVOKED** | refused SIGNATURE_INVALID "EQUIVOCATION: two signed actions under counter 0:R:6" (the gateway would keep serving H) |
| ledger, cut-off gateway: epoch-1 revocation pushed with the k-signed rotation record | **accepted**; the carried set not adopted (max verified epoch stays 0) | refused ("push channel accepts only the current verified epoch 0") |
| ledger chain negative controls: k-1 signed record / wrong counter / outsider signers / old-set revocation after the chain | refused (all four) | - |
| ledger: relayed epoch-0 revocation, then sealers point `epoch` at an unverifiable set | **REVOKED** (revocation checked first) | refused SIGNATURE_INVALID "approver set 1: k=0 n=0" (revocation not seen) |
| TUF, cut-off gateway: new-set revocation pushed with root v2 | **accepted** | refused ("signature by a key the delegation does not list") |
| TUF negative controls: below-threshold root / old set after the chain / new set without the chain | refused | - |
| TUF R2 scenario (control) | REVOKED | REVOKED (TUF has no per-class counters; the case does not arise) |

Remaining difference between the backends (stated, TRIAGE B3): the TUF chain is authorised by the ROOT keys
(python-tuf rotation rule), the ledger chain by k approvers of the previous set.

### 3.3 A1 - TUF reader (part T; 5/5 each, as registered)

| cell | v8 | v7 contrast |
|---|---|---|
| drip-feeding repository (deadline 3 s) | READ_DEADLINE at 3.06 s (python-tuf's wrapping DownloadError mapped back) | still reading at 8 s |
| 64 MiB answer | RESPONSE_TOO_LARGE after ~10.6 MB | 67,108,864 bytes read, then UNREACHABLE |
| push during a stalled read | accepted | blocked |

### 3.4 A2 - freshness at request time under a STALLING registry (part A, desktop, launched gateways)

Launched v8 gateways (launch_v8 -> boot_v8 -> gateway_v8) behind a TCP stall proxy; ledger = anvil (dev reader, 1-s
heartbeat transaction), TUF = in-process repository over HTTP on loopback (1-s timestamp service); A_max 10 s, B_off
10 s, registry interval 1 s; 10 one-row requests / s; stall 25 s then pass; times from the mode switch.

| backend / mode | policy | v8 outcome (5 runs) | time to flag, median [min-max] s | time to blind, median [min-max] s |
|---|---|---|---|---|
| ledger / blackhole | fail_closed | 5/5 in range | 9.99 [9.01-10.05] | = flag |
| ledger / blackhole | bounded | 5/5 | 9.90 [8.99-10.02] | 19.85 [18.99-20.09] |
| ledger / drip (1 B/s) | fail_closed | 4/5 (+1 harness error, sec. 9) | 10.00 [8.04-10.02] | = flag |
| ledger / drip | bounded | 5/5 | 9.25 [8.36-10.06] | 19.33 [18.27-20.03] |
| TUF / blackhole | fail_closed | 4/5 (+1 environment error, sec. 9) | 9.22 [9.02-9.58] | = flag |
| TUF / blackhole | bounded | 5/5 | 9.29 [9.08-9.73] | 19.24 [18.99-19.78] |
| TUF / drip | fail_closed | 5/5 | 8.57 [7.70-9.05] | = flag |
| TUF / drip | bounded | 5/5 | 9.37 [8.92-9.80] | 19.37 [18.86-19.71] |
| **v7, bounded, all four backend/mode pairs** | | **5/5 late (> A_max + 5 s)** | ledger 21.0 / 21.0, TUF 20.1 / 21.0 (blackhole / drip) | - |

Sink events (v8): REQUEST_TIME_STALE at ~A_max, OFFLINE_BOUND_EXCEEDED at ~A_max + B_off (bounded), RESUMED after the
stall (25.1-31.1 s). v7: REGISTRY_UNREACHABLE when the read returned (two 10-s attempts), then CONFIRMED. With this
proxy the v7 DRIP read also ended after ~20 s (not diagnosed); the unbounded v7 drip case is the K8 / T8 drip cell.
Note: the v8 freshness flag precedes the read deadline (30 s), so in these runs the flag is set by the request-time
check, not by a failed read.

## 4. Detector rebuild (POST HOC; A4 / A4b) - `runs/v8/detector/DETECTOR_V8.md`

**Everything here is POST HOC** (decided after the round-7 reviews; never confirmatory).
- **A4 split at 25 features (no test labels):** every raw row projected to the 25 network features; a vector belongs to
  the earliest period in which it occurs (frozen per-class cuts); its rows in later periods are REMOVED (never moved
  into training): validation -61,046 raw rows (13,498 vectors), test -53,364 raw rows (9,867 vectors); binary-label
  conflicts dropped with train labels (664 vectors) and validation labels (43); test kept uncleaned (161 vectors carry
  both labels, counted only). Check: 0 vectors shared by any two splits; 0 test vectors in any train/val-period row.
  R7's numbers reproduce on the v7 split (1,837 / 2,498 colliding vectors).
- **Retrained** (s28 CPU, torch 2.6, 4 threads, frozen PROTOCOL_P4 budget, CNN cfg 0, seeds 0-4; validation macro-F1
  0.9754-0.9804; export seed 1 by the median rule), weights e992a227...; **stream tau -0.4589227 (0xbeeaf7e9)** (frozen
  rule on 79,906 raw validation Normal rows).

| release | test stream | FPR % [CI, host-pair x subattack x hour clusters] | [CI, host-pair clusters] | TPR |
|---|---|---|---|---|
| v8 | raw (all test-period rows) | 1.13 [1.00, 1.29] | [0.38, 2.35] | 0.896 |
| **v8** | **split-clean (no train/val vector)** | **1.63 [1.44, 1.85]** | **[0.67, 4.34]** | **0.878** |
| v7 release | raw / split-clean | 1.12 / 1.61 | [0.43, 2.82] / [0.61, 4.99] | 0.894 / 0.877 |

  Per unique 25-feature vector: FPR 1.64 %, TPR 0.886. Per sub-attack: **fuzzing 0.016**, TCP Relay 0.600, insider
  0.712, crypto-ransomware 0.716 (2 clusters); unseen 0.657 vs seen 0.975. Per host pair (>= 100 benign test rows):
  24 pairs, **4 above 2 % FPR (max 12.4 %)**, median 0.07 %. Reading: the rebuild changed the operating point by
  <= 0.02 pp FPR; host-pair clustering widens the FPR interval ~5x.
- **A4b CIC (registered weights, compute only):** at the served v7 tau 0xbf94e39c: all windows 0.92 % / 0.839,
  **non-empty windows 1.81 % [0.62, 3.57] / 0.939**; at the post hoc non-empty-validation tau **0xbe44062b: non-empty
  0.89 % [0.24, 1.93] / 0.927**, all windows 0.45 % / 0.828. Device-blocked (5 runs): all windows FPR 0.10-0.15 %, TPR
  0.58-0.67; **non-empty FPR 0.21-0.33 %, TPR 0.64-0.74**.
- **Registered on ModelRegistryV6 and served (POST HOC rows PC8D_*, `runs/v8/detector/purechain_v8_releases.json`):**

| release | export manifest | served bundle manifest | registerSigned tx | block | gas | signers (2 of 3, epoch 0) |
|---|---|---|---|---|---|---|
| X-IIoTID network-only v8, tau 0xbeeaf7e9 | 8c171af4... | 0be02d62bb3f2d4ca2740a84f8bbeb25c08c380f25fe496298c9337b7630955e | 0xa514abd2ef15b86e35576217089edae943a69532567b2e26492c9c4f1472076e | 2,006,278 | 433,646 | 0xc98A1fE2..., 0xe09402CF... |
| CIC 2025, non-empty tau 0xbe44062b | 0596a2bf... | 445d1a21dd81f730c92fb0b31e17737cbb33b9ba0136501a098db640b536db65 | 0x8384f9697d5c5c1dab1060e40f62e538ec8a7c4ba152244c3b6117ff9d23c3fd | 2,006,291 | 433,646 | same |

  End-to-end serve check (v8 desktop gateway, clique ledger reader on PureChain, tip sync of a 6,535-block gap, 7
  heartbeats, 0 errors): each release loaded (3.0-4.1 s, RUNNING) and served 200 real test rows (X-IIoTID from the
  split-clean stream); **every served decision equal to the offline reference** (sample TPR / FPR 0.90 / 0.00 and
  0.98 / 0.01; illustration only).

## 5. Fault model (A5; part M, s28; freeze 1) - 32/32 as registered

Fault-test image (dumpable, same account, `--no-readonly-code`, matching runtime id), real X-IIoTID test rows (200
attack + 200 benign, registered split; reference alarm rate 0.945 / 0.000), ~38 rows/s, persistent faults written at
0 / 2 / 4 s of a 6-s window into every in-memory copy, a fresh supervisor per run, time to detect from the end of the
first write; n = 20 per class and mode. Targets fixed BEFORE any live injection (validation rows only):
`w_out_small_exp` = bit 30 of head.5.weight[0, 33] = 0.3519 -> 1.197e38 (largest positive |w| < 1 of the Normal-logit
row); `w_grad_small_exp` = bit 30 of features.7.weight[88] = 0.0765 -> 2.60e37 (largest-|gradient| |w| < 1 entry of the
non-output layer with the largest validation gradient).

| class | per-batch hash | quarantine | detected | median ms to detect | wrong decisions (missed attacks) / served | unavailable |
|---|---|---|---|---|---|---|
| w_out_small_exp | off | off | 20/20 | 145 | 8 (8) / 4,602 | 0.001 |
| w_out_small_exp | **on** | off | 20/20 | **6.9** | **0** / 3,974 | 0.015 |
| w_out_small_exp | off | on | 20/20 | 145 | 9 (9) / 3,267 | 0.335 |
| w_out_small_exp | **on** | on | 20/20 | 12.1 | **0** / 2,568 | 0.439 |
| w_grad_small_exp | off | off | 20/20 | 151 | 190 (88) / 4,555 | 0.002 |
| w_grad_small_exp | **on** | off | 20/20 | **7.3** | **0** / 3,958 | 0.014 |
| w_grad_small_exp | off | on | 20/20 | 121 | 202 (89) / 3,228 | 0.342 |
| w_grad_small_exp | **on** | on | 20/20 | 14.0 | **0** / 2,568 | 0.439 |

Per-batch hash cost inside the gateway (one-row batches): median 3.57-3.63 ms per batch (two digests), vs 0.49 ms per
digest in a bare microbenchmark (C part) - the in-gateway cost is ~3.6x two bare digests (state_dict rebuild per call,
threads; not profiled further).
**Targeted search (POST HOC, `faultsearch_v8.py`, rows M8PH_*):** bit 30 of each of the 42,962 float32 entries,
screened on 600 alarmed attack + 300 benign VALIDATION rows: many single flips of small biases turn every alarmed
attack row benign with a finite score; top features.0.bias[0] = 0.0679 -> 2.31e37. On TEST rows (offline): 1,930 /
1,930 alarmed attack rows of a 4,000-row sample and 189 / 189 of the 400 live rows decided benign, 0 false alarms,
0 non-finite. Live (n = 20 each, quarantine off): hash OFF 185 wrong decisions (all missed attacks) / 4,588, median
detect 170 ms; hash ON 0 wrong decisions, median detect 12.6 ms. Greedy 10-flip set: OFF 135 wrong (129 missed), ON 0
(its time-to-detect is negative because detection happened between the ten writes - a harness measurement artefact
of the multi-write case).

## 6. Cost sweep (B6; part C, s28, v8 code; freeze 1)

Bare = the verified detector alone in a separate process; secure = the v8 production supervisor through the plant
channel; identical threads (torch 2 / interop 1, OMP/MKL 2); open-loop Poisson arrivals, 5 x 15 s per rate, 2,000 real
test rows; host load recorded before / after every rate (`runs/v8/s28/run_m/logs/host_*_MC.txt`, rows *_host_load).
s28 was shared: other users' CPU ~310-500 % throughout; load average 2.7-13 (12.4-13.1 at the start of secure-hash-on
10 rows/s).

| rate (rows/s) | bare p50 / p95 / p99 ms | secure (hash off) p50 / p95 / p99 | secure (hash on) p50 / p95 / p99 |
|---|---|---|---|
| 10 | 2.97 / 3.73 / 4.94 | 6.10 / 9.06 / 11.77 | 9.87 / 14.35 / 16.84 |
| 50 | 2.82 / 4.86 / 7.48 | 5.91 / 11.70 / 15.20 | 9.72 / 19.59 / 27.46 |
| 200 | 2.73 / 7.22 / 11.10 | 8.66 / 29.91 / 52.15 | 79.3 / 222.5 / 268.8 |
| 400 | 3.31 / 12.73 / 19.29 | saturated (1,690 p50; 339 rows/s served) | saturated (5,840; 199 rows/s) |
| 800 | 82.3 / 218 / 248 | - | - |
| 1,600 | saturated (745 rows/s) | - | - |

Registered: secure - bare p50 = 3.13 ms (10 rows/s) and 3.09 ms (50) in [1, 20] - as registered; hash on - off p50 =
**3.78 / 3.81 ms, registered [0.3, 3.0] -> DIFF (prediction)**; digest median 0.49 ms (known); max throughput secure
< bare (as registered: bare 797, secure 353, secure + hash 212 rows/s). Per-row batches are the worst case for the
per-batch hash; batching rows amortises it (not measured).

## 7. Isolation: the v7 and v8 key layouts attacked from another account (B5; part G, s28; freeze 1)

Namespace (iso_v6): supervisor = ns uid 1000, attacker = ns uid 1001; both are SUBORDINATE uids of the one host user
s28 (not separate host accounts). Yama ptrace_scope 1, NO_NEW_PRIVS, dumpable 0 from the first action, layout
"installer_owned_readonly" (keys / config owned by the installer = ns root, group service, 0440 / dir 0750).

| attack (other account, 5/5 each) | v7 gateway (v7 code, v7 layout) | v8 gateway |
|---|---|---|
| read supervisor / alert / plant key, read config | denied EACCES | denied EACCES |
| replace supervisor.key / config | denied EACCES | denied EACCES |
| read state / write state dir / overwrite bundle weights | denied EACCES | denied EACCES |
| write gateway module / launcher / lock / site-packages / stdlib | denied EACCES | denied EACCES |
| process_vm_readv / process_vm_writev | denied EPERM | denied EPERM |
| /proc/pid/mem read / environ read | denied EACCES | denied EACCES |
| ptrace attach | denied EPERM | denied EPERM |
| signals 0 / SIGSTOP / SIGKILL | denied EPERM | denied EPERM |
| alert with a junk signature | rejected by the sink | rejected |
| supervisor alive afterwards / control boots and loads | yes / yes | yes / yes |

Boot items (gateway level): others-readable alert.key or supervisor.key -> v8 boot refused KEY_MODE 5/5 (v7 loaded
5/5); unattested overflowuid path (/usr/lib/python3.13/__future__.py removed from the attestation) -> v8 CODE_UNTRUSTED
5/5, full attestation loads 5/5; v8 launch without flags walks the secure path (5/5), v7 skips it (5/5); a v8 launch
with --no-readonly-code gets runtime id c1dbd4a8... instead of the approved fb881957... -> load refused
RUNTIME_MISMATCH 5/5. **Same-account impersonation (kill + rebind + signed heartbeats, silence measured from the
attacker-recorded kill): undetected 5/5; longest sink silence after the kill 1.00 s (all five), first event after the
kill 0.001-0.004 s, silence spanning the kill 0.58-0.67 s.**

## 8. Flaw found by the registered check, fix, and DESCRIPTIVE re-runs (freeze 2; not registered, not scored)

**Finding (freeze 1, registered V8_diff_* cells).** With ProofReaderV8 the Solidity-vs-Python differential reported
496 (own) / 131 (group) honest mismatches and 2,714 mutated "accepted different" answers over seeds 8101-8105
(development with the v7 reader: 0). Every listed honest mismatch had code 4 on both sides but zero track / release /
active-release fields in the reader's answer: the v8 A3 revocation-first path returned REVOKED without the fields the
contract's verify() returns. Effect on the gateway: after a revocation the supervisor's auto-reload (which reads
active_manifest) no longer switches to the newer active release; it refuses instead (fail-safe, but an availability
regression introduced by v8). Confirmed on the frozen freeze-1 file (copied back from s28, sha256 674c8457...):
REVOKED, active_manifest / track missing. **Attribution: SYSTEM.** Fix (`lightclient_v8._verify_at`): after the
revocation is verified and recorded, track, release id / version / expiry and the active release are read exactly as
the contract defines them; a failure there leaves the terminal REVOKED answer. Regression test
`test_revoked_answer_carries_the_active_release_fields` (v7 and fixed v8 pass; the freeze-1 v8 file fails).

| descriptive re-run on freeze 2 | outcome |
|---|---|
| differential, seeds 8101-8105 (same as registered), fixed reader | honest: **9,696 comparisons, 0 mismatches, 0 refusals**; mutated: 15,360 queries, 14,368 same, 904 refused (typed), **88 accepted-different - all 88 "unrevoke" cases where a reader that had verified the revocation keeps answering REVOKED (A3 monotone rule, by design)**; no other difference |
| part K (25 cells, n = 5) | 25 / 25 as registered |
| tests/test_regression_v8.py + test_gateway_v8.py | 23 passed, 16 xfailed (every v7 contrast fails for the reported reason) |
| part A, the two combos with an error repetition (ledger drip / TUF blackhole, fail_closed, n = 5 each; `runs/v8/descriptive/A8_descriptive_rerun.json`, harness code unchanged) | 10 / 10 runs without error; time to flag = time to blind: ledger drip 9.00-10.05 s, TUF blackhole 8.10-9.28 s (all in the registered [6, 11]) |

## 9. Deviations (every one; attribution by the rule frozen in EXPECTED_V8.json)

| # | phase | what | attribution | consequence |
|---|---|---|---|---|
| 1 | development | fix code for A1-A3 and A5 drafted before its regression test; every test then run on v7 first (failing for the reported reason) | process (stated) | section 1 |
| 2 | development | tuf_v8 reported a deadline hit as UNREACHABLE (python-tuf wraps fetcher errors in DownloadError) | **system** (development) | inner code mapped back; before the freeze |
| 3 | development | launch_v8 / boot_v8 re-admitted overflowuid when the launcher owner was an unmapped host account (s28 worker) | **system** (development) | overflowuid only with attestation; before the freeze |
| 4 | environment | the venv launcher and the foundry binaries vanished from the Windows Temp scratchpad (twice) | environment | restored (runs/v8/scripts/restore_tools.sh; archive sha256 checked); no code change |
| 5 | environment | the work paused 2026-12-05 -> 2026-12-08 (usage limit); nothing had been frozen or run; s28 checked: no process, no /tmp/p4v8*, no key | environment (interruption) | resumed; logged |
| 6 | freeze 1 | freetsa RFC 3161 rejected for 75 min ("Error during serial number generation") | environment | DigiCert RFC 3161 token + OTS before any cell ran; freetsa retried in the background |
| 7 | freeze 1, V | three differential cells: the v8 revocation-first path returned REVOKED without track / release / active-release fields (contract returns them); gateway auto-switch after a revocation lost | **SYSTEM** (introduced by v8, found by a registered cell) | DIFF, not re-scored; fixed on freeze 2; descriptive re-run section 8 |
| 8 | freeze 1, V | mutated-state cases where a follower that verified a revocation answers 4 after the sealers erase the flag (monotone rule) counted as "accepted different" | prediction (oracle did not exclude the A3 monotone rule) | part of the DIFF of #7; reported |
| 9 | freeze 1, C | per-batch hash adds 3.78 / 3.81 ms p50 per one-row request (registered [0.3, 3.0], set from the 0.52-ms bare digest) | prediction | DIFF (2 cells) |
| 10 | freeze 1, G | G8_KEYMODE_..._v7 (0/5) and G8_UNATTESTED_control_... (1/5): the gateway LOADED in every repetition, but relaunches came up COLD_START_DEGRADED and these two cells counted only load code OK | harness (count predicate) | DIFF, not re-scored; per-repetition outcomes show loaded 5/5 |
| 11 | freeze 1, A | A8_ledger_drip_fail_closed_v8 rep 3: harness error "nonce too low" (heartbeat thread and release registration share the relayer account) | harness | DIFF (4/5); descriptive re-run section 8 |
| 12 | freeze 1, A | A8_tuf_blackhole_fail_closed_v8 rep 2: boot refused UNLOCKED_NATIVE - Avast aswAMSI.dll / amsi.dll / profapi.dll mapped into the process by the desktop antivirus (refusal as designed) | environment | DIFF (4/5); descriptive re-run section 8 |
| 13 | freeze 1, A | with the stall proxy the v7 DRIP read also ended after ~20 s (two 10-s attempts) - not diagnosed | harness design (stated) | v7 drip still flagged late; unbounded v7 drip shown by K8 / T8 |
| 14 | POST HOC | detector A4 / A4b, CIC non-empty tau (chosen after the v7 and R7 test numbers were seen), PureChain registration + serve check, targeted bit search | post hoc (labelled) | never confirmatory |
| 15 | deployment (stated) | M / C fault-test supervisors run as the same account with --no-readonly-code (the injector needs it) and the matching runtime id; TUF availability cells over HTTP on loopback (not HTTPS) | stated | sections 5, 3.4 |

No SYSTEM change was needed for any K, T, A, G, M or C cell. The only system change after freeze 1 is #7.

## 10. Limits that remain (measured or stated)

1. **Same-account attacker (T5):** steals the keys, impersonates the supervisor; v8 measures the sink silence from the
   kill: 1.00 s - below any useful silence alarm. Privilege separation was not built (scope).
2. **Accounts:** the "other account" is a subordinate uid of one host user inside a user namespace, not a separate host
   account; Yama ptrace_scope 1 and DAC are not separated from non-dumpability.
3. **Host-root attestation:** recorded by the installer on the host at provisioning time (path, device, inode); a host
   change after provisioning that keeps device + inode is not seen; the attestation lives in the lock, which a
   same-account attacker can re-MAC (stolen key). The unattested case was SIMULATED by removing one entry (no file
   owned by another host user could be created).
4. **Head bound:** 10 blocks/s x elapsed + 1,024 from the last trusted block; a wall clock far behind (after a long
   power-off) can refuse an honest head (HEAD_IMPLAUSIBLE, fail-safe); a lie WITHIN the bound still costs up to the
   read deadline (headers missing -> UNREACHABLE).
5. **Pushed rotation chains:** a k-signed rotation that was never relayed (e.g. withdrawn) can still carry a pushed
   revocation (stopping direction only; carried sets are never used for releases). On TUF the chain is authorised by
   the root keys (B3 unchanged).
6. **Re-anchors** still wait for the reader lock (bounded by the read deadline), unlike pushed revocations; a CPU-bound
   hang inside load() while the supervisor lock is held is not covered by the watchdog.
7. **Per-batch hash** detects in-place changes of the hashed state between batches; a fault written and removed
   within one batch, native code, the page cache and object replacement between the two digests of a batch are
   outside it; it costs ~3.6 ms per batch in the gateway (one-row batches halve the saturation rate).
8. **Targeted bit flips:** one bit-30 flip of a small bias silences the detector (POST HOC search); the per-batch hash
   prevents wrong decisions in our setting, the periodic check alone does not (185 missed attacks in 20 x 6 s).
9. **Freshness:** request-time staleness bounds serving by A_max (+ B_off under bounded); a node that answers within
   the bound with OLD but valid data is still governed by the v6/v7 rules (floors, secure time), not by A2.
10. **Detector (POST HOC):** fuzzing still not detected (1.6 %); 4 of 24 host pairs above 2 % FPR; CIC calibration
    does not transfer across devices; the CIC session confound is unresolved.
11. Unchanged from v7: fresh-gateway mix-and-match within expiry, sealer majority, online TUF keys, bearer signatures,
    epoch-0 trust root (age-bounded), pre-check code execution.

## 11. What the manuscript must not claim (v8; adds to RESULTS_V7 section 10)

- That v8 passed its registered check cleanly: 9 of 171 cells DIFF, among them a SYSTEM defect introduced by v8 itself
  (REVOKED answers without the release fields) found by the registered differential and fixed afterwards (freeze 2,
  descriptive only).
- That the per-batch hash is "about 0.1 ms": measured 0.49 ms per bare digest and ~3.6 ms per batch inside the gateway;
  with one-row batches it halves the saturation rate.
- That the other-account results are separate host accounts, or that they separate DAC, Yama and non-dumpability.
- That a same-account impersonation would be noticed by sink silence (longest silence 1.00 s from the kill).
- That a lying node can no longer delay a read: it can, up to the read deadline (30 s default) and A_max governs
  serving meanwhile; the head bound refuses only heads above 10 blocks/s x elapsed + 1,024.
- That the TUF and ledger rotation rules are identical in authority: TUF chains are root-key signed.
- That the targeted search is pre-registered (POST HOC), or that the fault study describes a production image.
- Detector: that the 25-feature rebuild improved detection (it did not: within 0.02 pp FPR of v7); that X-IIoTID
  detects fuzzing; that CIC "approached 1 % FPR" on traffic at the served v7 tau (1.81 % on non-empty windows); any
  detector number as pre-registered.
- That freeze 1 carries a freetsa token issued before the runs (it carries a DigiCert RFC 3161 token and an OTS
  submission; freetsa was down).

## 12. Totals (score_v8.py; runs/v8/tables_v8.md, runs/v8/score_v8.json)

- **171 registered cells: 162 as registered, 9 different, 0 not observed.**
- **Confirmatory (rule coded in score_v8.py): 122, of which 116 matched.** Confirmatory DIFFs:
  G8_UNATTESTED_control_full_attestation_loads_v8 (harness predicate), C8_hash_on_minus_off_p50_ms_10 / _50
  (prediction), V8_diff_honest_own_mode_no_mismatch, V8_diff_honest_group_mode_no_mismatch,
  V8_diff_mutated_reader_never_accepts_a_different_answer (SYSTEM defect #7 + prediction #8). Non-confirmatory DIFFs:
  G8_KEYMODE_alert_key_readable_by_others_v7 (known before the freeze; harness predicate), A8_ledger_drip_fail_closed_v8
  and A8_tuf_blackhole_fail_closed_v8 (harness / environment error repetitions).

| class | cells | match | diff | missing | confirmatory | confirmatory matched |
|---|---|---|---|---|---|---|
| contrast | 20 | 19 | 1 | 0 | 6 | 6 |
| control | 20 | 17 | 3 | 0 | 15 | 12 |
| limit | 9 | 9 | 0 | 0 | 8 | 8 |
| measurement | 23 | 21 | 2 | 0 | 22 | 20 |
| protection | 99 | 96 | 3 | 0 | 71 | 70 |

| freeze | file (sha256) | time stamps | why | parts run on it |
|---|---|---|---|---|
| 1 | FROZEN_V8_freeze1.txt (03762226...e9b617) | OTS (4 calendars); DigiCert RFC 3161 03:55:18 UTC serial 0xDD492F91...; freetsa rejected (section 14) | initial (after blinded smokes) | every registered part: K, T, A, V (desktop), G, M, C (s28); POST HOC PC8D |
| 2 | FROZEN_V8_freeze2.txt (97bfaa9d...b91f157f) | OTS (4 calendars); DigiCert 05:36:33 UTC serial 0x7F477494... | SYSTEM fix #7 | DESCRIPTIVE only (section 8) |

## 13. Reproduction

    # development (known before the freeze)
    ANVIL=<anvil> python -m pytest tests/test_regression_v8.py tests/test_gateway_v8.py -q -rxX
    python -m pytest tests/test_regression_v8_linux.py -q -rxX                       (s28, Linux)
    # pre-registration + freeze
    python expected_v8.py ; sh runs/v8/scripts/freeze_v8.sh N        (frozen file + OTS + RFC 3161 freetsa)
    openssl ts -query -data runs/v8/FROZEN_V8_freezeN.txt -no_nonce -sha256 -cert -out X.digicert.tsq
    curl -H "Content-Type: application/timestamp-query" --data-binary @X.digicert.tsq http://timestamp.digicert.com -o X.digicert.tsr
    # registered runs
    sh runs/v8/scripts/run_desktop_v8.sh                              (harness_v8k K T A; verif_v8 part V)
    sh runs/v8/scripts/sync_s28_v8.sh run ; sync_s28_v8.sh run_m      (then on s28: run_s28_G_v8.sh; run_s28_MC_v8.sh run)
    python score_v8.py > runs/v8/tables_v8.md
    # POST HOC
    detector: xiiotid_netonly_v8.py split|train|score, detector_stream_v8.py, detector_export_v8.py build|verify|rows
    PYTHONIOENCODING=utf-8 python harness_v8b.py --releases xiiotid_netonly_v8,cic2025_nonempty   (PureChain)
    faultsearch_v8.py targets|search (s28)
    # descriptive freeze-2 re-runs: section 8
No git operation; no AI attribution.

## 14. Status, copies and keys

- Desktop results: runs/v8/harness_v8_{K,T,A,V}.json (freeze 1; copies in runs/v8/freeze1_results/), runs/v8/verif/,
  runs/v8/detector/, runs/v8/descriptive/ (freeze 2 and the A re-run), runs/v8/logs/.
- s28 results copied with scp -p to runs/v8/s28/run/ (G) and runs/v8/s28/run_m/ (M, C) + logs and to runs/v8/; sha256
  of the copies equal the s28 originals (runs/v8/s28/sha256_{remote,local}.txt).
- **Keys.** No new keys on the desktop except the per-test gateway / TUF keys inside temporary directories (deleted
  with them); the PureChain registrations used the existing v6 test keys (chain/.secrets/v6_keys.json; never printed,
  never copied to s28). On s28 every v8 key copy was deleted: part G removed its namespace work root itself ("work root
  removed: True"); the M / C work roots (~/certus/paper4/v8/work_m/p4v8_M_*, p4v8_C_*: supervisor / alert / plant keys
  and local TUF signing keys) and the stale /tmp/p4v8_G_*.ctl socket were deleted after the copies; `find ~ /tmp`
  (venv / site-packages / .cache pruned) for *.key, *.pem, *keys*: no v8 file - the only key-like hits are
  /home/s28/.config/atfa/purechain.key (not ours, untouched) and two unrelated .npy files of another project; `find
  ~/certus/paper4/v8` for the same patterns: none. Kept on s28 (no keys): code copies (chain_dev, run, run_m), blinded
  smoke outputs, work_m/search.log.
- **freetsa:** every request for freeze 1 and freeze 2 was rejected server-side from 02:40 UTC to the last try (Status description: Error during serial number generation.); background retries for freeze 1 continued; no freetsa token exists for either freeze at the time of writing. Both freezes carry an OTS submission and a verified DigiCert RFC 3161 token issued before the runs that use them.
