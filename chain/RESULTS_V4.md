# Revision v4: approver signatures verified by the gateway, isolated boot, data-only bundles, clock floor (2026-12-03)

Work package for round-3 triage (reviews/round3/TRIAGE.md) items A, B, C, D1 and F, "narrow + core fixes". v1-v3
code, results and registries are untouched; v4 lives in new files. Raw JSON: `runs/v4/`; progress log with every
development run and every deviation: `runs/v4/PROGRESS.md`; tables: `python make_report_v4.py > runs/v4/tables_v4.md`.
Host: the same Windows 11 desktop as v3 (12 logical CPUs, Python 3.14.6, torch 2.14.1+cpu, numpy 2.5.3).

**PureChain v4 registry: `0x243187FdcD30e6Ac6d4Fd9466232bAab99c5BD6C`** (ModelRegistryV4, block 1,978,611, deploy gas
4,662,103, k = 2 of the same 3 approver keys as v1-v3; on-chain runtime-code keccak `0x8f06c37e...bf0c` = the
compiled artefact; `runs/v4/purechain_v4.json`, `deployments/v4_purechain_*.json`).

## Files

| file | what |
|---|---|
| `ModelRegistryV4.sol`, `compile_v4.py`, `ModelRegistryV4.json` | registry (19,747 B runtime) |
| `chain_v4.py` | client: EIP-712 `Action(kind, payloadHash, epoch, deadline, nonce)` signing and relaying |
| `lightclient_v4.py` | authenticated reader: v3 checks + approver-signature verification and approver-set chain, gateway-local floors, clock floor, header-time checks, epoch re-anchoring, proofs only on a new confirmed block, keep-alive HTTPS (optional CONNECT proxy) |
| `formats_v4.py`, `convert_v4.py` | data-only bundle format `p4-model-manifest/4`; approved runtime document `runs/v4/runtime_v4.json` |
| `boot_v4.py`, `gateway_v4.py` | isolated boot (`python -I -S -B -X disable-remote-debug`), mandatory runtime lock, directory allow-lists, environment binding; supervisor-serves gateway |
| `tufrepo_v4.py` | TUF baseline with one delegated targets role per gateway group |
| `netsim_v4.py` | socket-level byte counter (HTTP CONNECT proxy) and blocking attacker; keep-alive static server |
| `attacks_v4.py` | forged storage on anvil (= colluding sealers), reviewers' file probes, same-user memory bit flip, synthetic clique chains |
| `harness_v4.py` (R, G, K, T), `harness_v4c.py` (C), `harness_v4pc.py` (P), `bench_v4.py`, `backdoor_v4.py`, `mutate_v4.py`, `heartbeat_v4.py` | evaluation |
| `expected_v4.py` -> `runs/v4/EXPECTED_V4.json`; `frozen_v4.py` -> `runs/v4/FROZEN_V4*.txt` (+ `.ots`) | pre-registration |
| `tests/test_bugs_v4.py`, `test_registry_v4.py`, `test_lightclient_v4.py`, `test_tufrepo_v4.py`, `test_gateway_v4.py`, `test_attacks_v4.py`, `foundry/test/InvariantV4.t.sol`, `foundry/test/HalmosV4.t.sol` | tests |
| `make_report_v4.py` | tables (formatting only, written after the freezes) |

## 0. Pre-registration, freezes and how to read the outcome tables (triage D1)

- `expected_v4.py` wrote `runs/v4/EXPECTED_V4.json` with **107 distinct cells** BEFORE any v4 harness cell ran (dev
  runs included): 58 protection, 3 limit, 15 reproduction, 22 control, 9 measurement, plus qualitative predictions for
  the cost / backdoor measurements (`predictions_for_measurements`). **24 cells are flagged `known_before_freeze`**:
  their outcome had been observed in pytest of new code or verification-tool runs during development, which the
  protocol allowed (all listed in PROGRESS.md: test_bugs_v4 on V3 and V4, test_registry_v4, test_lightclient_v4,
  test_tufrepo_v4, test_gateway_v4 functional smoke, test_attacks_v4, Foundry 256 x 64, Halmos probes). They are
  conformance checks, not evidence. No harness cell ran before freeze 1.
- **Freeze 1** 2026-12-02T16:09Z: 52 files + EXPECTED_V4.json -> `runs/v4/FROZEN_V4_freeze1.txt` (sha256
  `eb2488eb...c8d6`), OpenTimestamps on 4 calendars (`.ots`). Ran: Parts R, G, K, T.
- **Freeze 2** 16:15Z (`FROZEN_V4_freeze2.txt`, `73a6dad4...19eb1`, stamped): harness / attack-tool defects found in
  freeze-1 runs fixed - (a) the harness reused one manifest across cells, and v4's GLOBAL revocation made every later
  registration of it revert (7 G error rows); (b) anvil stamps each block >= 1 s after its parent, so harness bursts
  push block times ahead of the wall clock (+39 s after 40 quick transactions, measured) and the gateway's
  future-timestamp check correctly rejected the anvil chain (8 G cells refused with HEADER_TIME, 1 K error); anvil
  specs now use a 1 h future tolerance (the check itself: synthetic chains in Part T, 15 s on PureChain); (c) the
  hostile-bundle probe on v3 crashed on `torch.ops` (returns an object for any attribute name). No gateway, reader,
  contract or expectation change. Ran: R, G, K, PureChain deployment + Part P, bench tuf.
- **Freeze 3** 16:27Z (`FROZEN_V4_freeze3.txt`, sha256 `bfedb8c3...5f01`, stamped on 4 calendars): **a real gateway defect
  found in the freeze-2 Part P boot information**: the supervisor was started with `-X disable_remote_debug`
  (underscore); CPython 3.14 only honours `-X disable-remote-debug`, and `-I` ignores the PYTHON_DISABLE_REMOTE_DEBUG
  variable - so every v4 gateway up to freeze 2 ran with PEP 768 remote debugging ENABLED (boot info
  `remote_debug_enabled: true`). Fixed in `gateway_v4.py`; `runtime_v4.json` regenerated. Everything was re-run under
  freeze 3 (R, G, K, T, P on the same registry, bench, backdoor, C); boot info now `remote_debug_enabled: false`.
- **Freeze 4** 17:35Z (`FROZEN_V4.txt`, sha256 `7ce5d4b1...e05e`, stamped on 4 calendars; final): (a) a reader bug
  found by the freeze-3 Part T run (sec. 3.4: pinned sealers sorted as checksummed strings instead of by address
  value) fixed in `lightclient_v4.py` + a regression test; (b) the freeze-3 Part C run crashed after its suites
  because `harness_v4c.py` wrote forge's box-drawing output in the cp949 locale encoding (now UTF-8). Re-run under
  freeze 4: T, G, K, P, C. Not re-run (stated, argued unaffected): R (v3 code only), bench (PureChain's pinned set
  sorts identically by string and by value - checked; anvil / TUF rows never check sealers), backdoor (no reader).
- Every result file embeds `frozen_v4.code_hashes()` and a `confirmatory` flag. Freeze-1/2/3 records are kept
  (`*_freeze1.json`, `*_freeze2.json`, `*_freeze3.json`, `logs/*_freeze*.log`, `pc_freeze2/`, `pc_freeze3/`,
  `partC_freeze3/`). The Bitcoin attestations of the four `.ots` files were pending when this was written
  (`ots_upgrade.py` in the scratchpad upgrades them).

**How to read the cells.** A cell is *confirmatory* only if its first observation ran on the code frozen with
EXPECTED_V4 (freeze 1) and it is not `known_before_freeze`. Under that rule: Part T (freeze 1, 10/10) and the
freeze-1 Part R (6 of 7), G (13 of 28 that ran correctly) and K (7 of 8) cells that matched are confirmatory for their
freeze-1 run; every later re-run of a cell already seen is a replication. Cells first observed after freeze 1 - Part P
(freeze 2), the TUF comparison (freeze 2), bench rates / memory and the backdoor (freeze 3), Part C's deep fuzz,
Halmos, Slither and mutation (freeze 4) - are first observations of pre-registered predictions, but on code changed
after freeze 1 (harness fixes, the boot flag, the reader's sealer order; never the contract or EXPECTED_V4).
Final result files: `harness_R.json` (freeze 3), `bench_v4_*.json` and `backdoor_v4.json` (freeze 3), all other
`harness_*.json` (freeze 4).

**Totals.** Final result files (`runs/v4/tables_v4.md`): **107 of 107 registered cells observed, all as
pre-registered** (58 protection, 3 limit, 15 reproduction, 22 control, 9 measurement). That headline needs the history:

| run | R | G | K | T | P | TUF | C |
|---|---|---|---|---|---|---|---|
| freeze 1 | 6/7 (1 harness error) | 13/28 (15 harness / anvil-clock deviations) | 7/8 (1 anvil-clock error) | **10/10** | - | - | - |
| freeze 2 | 7/7 | 29/29 | 8/8 | - | 6/6 | 4/4 | - |
| freeze 3 | **7/7 (final file)** | 29/29 | 8/8 | 6/8 (reader bug, sec. 3.4) | 6/6 | **4/4 (final)** | crashed after 18 suite cells (all matched, log only) |
| freeze 4 | - | **29/29 (final)** | **8/8 (final)** | **10/10 (final)** | **6/6 (final)** | - | **43/43 (final)** |

**Confirmatory evidence in the strict sense** (first observation on freeze-1 code, not known before): **36 cells -
25 protections held, 3 limits confirmed, 7 reproductions, 1 control** (Part T 10, R 6, G 13, K 7). Everything else
is either a replication after a fix that was made after seeing a deviation (R/G/K/T/P re-runs), a first observation
on code changed after freeze 1 (P, TUF, bench, backdoor, C's deep fuzz / Halmos / Slither / mutation), or a
conformance check known before the freeze (24 cells). The `confirmatory` flag inside each result file only says that
the file ran on the then-current freeze; the classification above is the one to report. Measurement cells register
"measured" outcomes; their quantitative predictions are evaluated separately (sec. 7, 8): 3 of them failed
(bandwidth per read, share of reads with proofs, Edge-IIoTset backdoor ASR / FPR).

## 1. ModelRegistryV4 (triage A1-A5)

### 1.1 Findings reproduced on V3, fixed in V4

`tests/test_bugs_v4.py` states the correct property once and runs it on both contracts (py-evm). Part C
(`harness_C.json`, freeze 4; same in the crashed freeze-3 run's log): **V3 fails all 7 properties (reproduced: A1,
A2a, A2b, A3, A4a, A4b, A5) and V4 holds all 7** (`partC/C1_bugs_v3.txt`, `C2_bugs_v4.txt`; known before the freeze
from development pytest runs, so these 14 cells are conformance checks). The reviewers' own observations reproduced
by these tests: staged renewal -> NOT_ACTIVE (R2 M1); revoked at v5, re-released at v1 on a group track, assigned ->
OK (R2 M2); release nonce 42 blocks revocation nonce 42 (R2 minor 1); cleared flag re-raised at once (R2 minor 2);
suspension -> 2-of-2 (R2 minor 4); 12 proposals by one key accepted (R2 M5). (The C2 suite's exit code is 1 only
because `-k v4` also matches the file name and therefore runs the V3 parameters; results are read per test.)

| finding | V4 rule |
|---|---|
| A1 staged renewal of the active manifest -> verify() NOT_ACTIVE | verify() answers for the ACTIVE record when the asked manifest is the active one; invariant "active and unexpired => OK or SUSPECT" (both directions now fuzzed) |
| A2 revocation / floor per track; AssignTrack re-admits a revoked manifest at a lower version | revocation is GLOBAL per manifest hash (all tracks; stops every track where it is active; never re-releasable); `gwFloor[gateway]` = highest version activated on any track the gateway was on; an assignment that would lower it reverts (`FloorWouldDrop`); verify() answers BELOW_FLOOR as a guard |
| A3 shared nonce space | `nonceUsed[kind][nonce]`; `cancelNonce(kind, nonce)` per signer |
| A4 re-flag after clear; fail-closed vs SUSPECT; 2-of-2 after suspension | the keys that raised a cleared flag cannot flag that release for `flagCooldown` (24 h on PureChain); **SUSPECT never refuses in either policy** (one key must not stop detection; code and text now agree); a suspension must leave n >= k + 1 or name a replacement key, and starts a new epoch |
| A5 proposal spam | `propose()` is an announcement limited to `proposalBudget` (10) per approver per `proposalWindow` (24 h) |

### 1.2 Approver signatures in storage (triage B1)

There is no msg.sender approval path any more. Every action that changes what a gateway may run - release, staged
activation, revocation, track assignment, approver-set rotation and suspension - carries k EIP-712 signatures over
`Action(uint8 kind, bytes32 payloadHash, uint64 epoch, uint64 deadline, uint256 nonce)` (domain "ModelRegistry" v4,
chainId, contract), checked by the contract AND stored next to the record (EIP-2098 compact words, 2 slots per
signature). Approver sets are stored per epoch: epoch 0 = the constructor set (the gateways' pin), every later epoch
carries k signatures of the previous set. ClearSuspect and flags are not verified by gateways (they can only cause or
remove an alert). Gas (py-evm, `runs/v4/contract_gas_local.json`): deploy 4.66 M (PureChain 4,662,103),
registerSigned 417-567 k, activateSigned 344 k, revokeSigned 288-296 k, assignTrackSigned 396 k (1 gateway) / 1.10 M
(10), rotateSigned 399 k, suspendSigned 419 k, clearSuspectSigned 127 k, flagSuspect 175 k, propose 84 k, heartbeat
45 k (first) - roughly 1.3-1.5x V3's signed paths because the signatures are stored.

### 1.3 Verification (A5)

| check (`harness_C.json`, freeze 4; raw outputs `runs/v4/partC/`) | result |
|---|---|
| py-evm unit / attack tests `test_registry_v4.py` (stored signatures recover to the k signers; one key cannot release / activate / revoke / assign / rotate / suspend; duplicate and non-approver signers; replay across kinds and epochs; deadline; per-kind cancellation; staged renewal; global revocation of a manifest active on 2 tracks with wasActive on both; assignment floor; flag budget + cooldown; suspension rules; proposal budget; rotation chain; 180-step randomised single-key property test) | 10/10 passed (known before the freeze) |
| `test_lightclient_v4.py` (proof answers = eth_call verify() over 30 random states x 24 (gateway, manifest) pairs; forged unsigned / one-key / forged-rotation / forged-assignment / forged-revocation states rejected while the contract's verify() answers OK / REVOKED; legitimate rotation and suspension followed; header-time and clock-floor checks; re-anchoring; freeze-4 sealer-order regression test) | all passed |
| Foundry InvariantV4, 256 runs x 64 calls: 6 invariants - single-key ghost (incl. monotone floors, no roll-back of the version a gateway is answered OK for, flag cooldown), C1 active-consistent, **verify() in both directions** (active and unexpired => OK / SUSPECT; OK => active, not revoked), **revocation global across tracks**, **stored signatures recover to approvers**, budgets and n >= k+1 | all pass, 0 reverts (known before the freeze) |
| same, **1,024 runs x 128 calls** (never run before) | **all pass** (262 s) |
| Halmos 0.3.3 bounded symbolic checks (fixed sequence, symbolic arguments, loop bound 2): A1 staged renewal; A2 assignment floor; A3 nonce spaces; one signature never releases | **proved** (34 s, 556 s, 24 s, 1 s) |
| Halmos: A2 revocation global (two tracks, revoke, re-release attempt) | **did not finish within 1,200 s** (as pre-registered from the development probe) |
| Slither 0.11.5 | no High; 4 Medium `incorrect-equality` (sentinel / identity comparisons), 12 Low `timestamp` (deadlines, windows, expiry by design), 8 Optimization, 1 Informational |
| mutation (`runs/v4/mutation_v4.json`): 15 hand mutants (each re-introducing one round-3 finding or one signature / storage weakness) | **15/15 killed** by some suite; by the invariant fuzzing alone 9/15 (= 0.60, prediction ">= 0.6" met at the boundary); survivors of the fuzzing alone: revoked manifest re-releasable, single nonce space, suspension to n = k, signature order unchecked, signature deadline ignored, epoch not in the digest (all killed by py-evm tests) |
| 37 GENERATED guard-deletion mutants (every single-line `if (...) revert ...;` deleted, no selection) | **37/37 killed** by some suite (prediction ">= 80 %" met); by the fuzzing alone 9/37 |
NOT done: a full formal proof (out of scope); Halmos covers fixed short sequences only; approver keys still on one host;
no rebuild on Safe.

## 2. Gateways verify the approvals themselves (triage B1; Part K, anvil)

`ProofReaderV4` accepts OK / SUSPECT / EXPIRED only if the active record carries k valid signatures of the approver set
of its signing epoch (followed from the pinned set along k-signed set records), a staged release also k signatures of
its activation, a gateway on a group track k signatures of an assignment that lists it, and acts on REVOKED only with
k signatures of the revocation. Gateway-local MAC-protected floors: highest version accepted, highest assignment id,
highest epoch. Colluding sealers are simulated on anvil by writing contract storage (`anvil_setStorageAt` + mine),
which is exactly the power of sealers that seal an arbitrary state root (the dev-mode reader skips only the seal check).

| cell (`runs/v4/harness_K.json`, freeze 4; same outcomes in freeze 2 and 3) | contract's own verify() on that state | gateway |
|---|---|---|
| active record for an UNAPPROVED (backdoor) manifest, no signatures | OK | refused: READ_REJECTED_SIGNATURE_INVALID |
| same, signed by ONE approver key | OK | refused (1 of 2 signatures) |
| forged approver-set rotation to attacker keys + release signed by them | OK | refused (set record not signed by the previous set) |
| gateway moved onto another group's (legitimately released) track without a signed assignment | - | refused |
| forged revocation without signatures | REVOKED | not acted on (degraded: alert, keeps serving; not terminal; reload OK afterwards) |
| older, genuinely signed release presented as active after the gateway saw version 2 | OK | refused: ROLLBACK |
| **sealers HIDE a revocation from a gateway that never saw it** | OK | **accepted (limit confirmed)** |
| same, gateway that saw the signed revocation | OK | refused: REVOKED_TERMINAL |
| reproduction on V3 (`harness_R.json` R_v3_sealers_install_unsigned): forged active record, v3 reader | OK | **accepted** |

So in v4 colluding sealers can hide or delay a state change (a revocation, a newer release, an assignment) from a
gateway that has not seen it, and can raise or hide SUSPECT alerts; they cannot make a gateway run a release that no k
approvers signed, nor roll a gateway back below what it has accepted. This is TUF's position under colluding online
(timestamp / snapshot) keys. Not covered: k keys of an OLD epoch's set (rotated out) together with colluding sealers
can still back-date a release to that epoch (the gateway checks signatures against the set of the record's epoch).

## 3. Clock, freshness, re-anchoring (triage B3, B4)

### 3.1 Clock floor and header times

`now_eff = max(wall clock, highest sealed block time seen + monotonic time since it was seen)` (after a restart the
persisted highest block time is the floor). Headers whose time decreases along the chain or lies more than 15 s ahead
of now_eff are rejected (HEADER_TIME). Block age = now_eff - ts(T).

| cell | outcome |
|---|---|
| T_v3_clock_set_back_frozen_chain (v3 age rule, clock set back 1 h, no new blocks) | fresh for the whole 12 s window (reproduction) |
| T_v4_clock_set_back_frozen_chain (same with v4, max age 6 s) | STALE after 5,967 ms (freeze 1) / 6,052 ms (freeze 4) |
| T_header_time_decreasing / T_header_time_future (synthetic clique chain) | rejected HEADER_TIME (freeze 1 and freeze 4; freeze 3 hit the sec. 3.4 bug) |

What an attacker who controls the gateway's clock AND its network achieves: (i) on a RUNNING gateway, nothing beyond
the frozen-chain case below (the monotonic clock advances); (ii) at a COLD start (monotonic origin lost) the persisted
floor bounds how old the served state can look: a chain frozen at the gateway's last seen block is accepted for at most
max_block_age_s of uptime, then STALE; (iii) a clock set FORWARD makes headers look old: STALE / refusal (DoS with
alert). The floor itself lives in MAC-protected state, so a T1 attacker with the key (same user) can lower it.

### 3.2 Eclipse and frozen chain: what degraded mode concedes (G3 only for fail-closed)

| cell (`harness_T_freeze1.json` confirmatory; `harness_T.json` freeze-4 replication) | degraded (default) | fail-closed |
|---|---|---|
| network blocked right before a k-signed revocation (running gateway) | **keeps serving the revoked release** (DEGRADED, one REGISTRY_UNREACHABLE alert after 505-507 ms) - limit confirmed | refused after 502-508 ms |
| chain frozen (no new blocks; max age 6 s) | keeps serving, STALE alert after 6.05 s - limit | refused, STALE after 5.0-6.1 s |

G3 ("revoked / superseded / expired releases stop within the read interval plus confirmations") holds ONLY under
fail-closed. Under degraded, an eclipse attacker who starts blocking before a revocation keeps the last verified
release serving indefinitely (alerts only) and can never make the gateway load anything new; a gateway never starts
serving under degraded at boot without a fresh verified read (sec. 4.2).

### 3.3 Resync beyond max_catchup (re-anchoring at an epoch checkpoint)

A gap larger than max_catchup is closed by re-anchoring: the latest clique epoch header must list exactly the pinned
sealer set, be sealed by a pinned sealer and be followed by floor(N/2)+1 headers of distinct pinned sealers; then a
recency window at the head is verified (as a bootstrap); the persisted floors must hold. Synthetic chain (freeze 1):
re-anchored over a 58-block gap; an epoch header listing another sealer set -> SIGNER_SET_CHANGED (refused; needs a
re-provisioned pin, not automated). **PureChain** (`harness_PC.json`, freeze 4): a reader whose checkpoint was 1,000
blocks behind (max_catchup 200) re-anchored at epoch block 1,950,000 in 121 ms using 82.0 kB of socket traffic.
Not done: an authenticated sealer-set rotation protocol (a pin change still needs re-provisioning).

### 3.4 Reader bug found in the freeze-3 run (in-turn order)

In the freeze-3 Part T run, T_header_time_decreasing and T_resync_beyond_max_catchup_synthetic ended with an ERROR
(SEAL_INVALID on the honest part of the synthetic chain; T_header_time_future and T_resync_signer_set_changed, which
share those functions, were therefore not reached). Diagnosis: `ProofReaderV4` (and v3's reader) sorts the pinned
sealer list as checksummed address STRINGS, whose mixed case orders differently from the address BYTES that clique
uses for the in-turn rotation; for some sealer sets an honest in-turn block then fails the difficulty check. The
freeze-1 run drew random test keys whose two orders agreed (10/10). This is a liveness bug (honest chains rejected),
not a safety bug; PureChain's pinned set orders identically both ways (checked), so the PureChain and benchmark results
are unaffected, and anvil rows (dev mode) never check sealers. Fixed in freeze 4 (sort by address value; regression
test with a sealer set whose two orders differ); the freeze-4 Part T run is 10/10 as pre-registered.

## 4. Gateway boot, state and bundles (triage C1-C3, C5; Parts R and G, anvil)

### 4.1 Reviewers' probes reproduced on v3 (`harness_R.json`, 7/7 reproduced in every freeze)

| probe (review) | v3 result |
|---|---|
| hmac.py / hashlib.py next to boot_v3.py (R9 M3, R3 M1b) | executed before any check (marker written by the supervisor process) |
| .pth in a (scratch) user site via PYTHONUSERBASE (R3 M1c) | executed before any check |
| delete runtime_lock.json + edit formats_v3.py (R3 M1a) | edited module imported, load OK, no alert |
| restore an older authentic release_state.json after a revocation, block the registry, restart (R3 M2, R9 M4b) | revoked release cold-starts (COLD_START_REGISTRY_UNREACHABLE) and serves |
| approved bundle whose p4models.py patches the supervisor (R9 M1) | the code ran in the supervisor; a later k-signed revocation left the gateway RUNNING |
| colluding sealers install an unapproved release (R6 M1) | v3 reader answers OK |

### 4.2 The same attacks on v4 (`harness_G.json`, freeze 4; 29/29 also in freeze 2 and freeze 3)

| cell | v4 outcome |
|---|---|
| G0 boot | `python -I -S -B -X disable-remote-debug`; isolated flags verified; 2,446 lock files (430 MB, incl. cached bytecode) re-hashed in 1.70 s + 448 directories; ready 3.69 s |
| lock deleted / lock forged / gateway module edited | boot refused: RUNTIME_LOCK_MISSING / RUNTIME_LOCK_FORGED / RUNTIME_MODIFIED (FATAL frame = alarm at the plant) |
| hmac.py, hashlib.py, a plug-in in plugins/, a planted __pycache__ .pyc | boot refused: RUNTIME_UNEXPECTED_FILE; nothing executed |
| .pth in a scratch user site + PYTHONPATH / PYTHONSTARTUP / OMP_NUM_THREADS / TORCH_* set by the launcher | ignored (-I -S); OMP_*/TORCH*/PYTHON* removed from the environment before any import |
| supervisor launched without -I -S | refused: BOOT_NOT_ISOLATED |
| older authentic state restored + registry blocked + restart | refused: COLD_START_REFUSED_REGISTRY_UNREACHABLE (served: false) |
| registry unreachable at boot, degraded policy | refused (never serves without a fresh read) |
| release_state.json deleted while running / reader_state.json missing at boot | STATE_DELETED alert after 359 ms (freeze 3: 214 ms) / STATE_MISSING alert |
| hostile .py files in the bundle directory | never read (BUNDLE_EXTRA_FILE alert); revocation effective after 1.06 s |
| manifest names code / model-code hash differs from the runtime image / other runtime image | refused: BUNDLE_CODE_NOT_ALLOWED / MODEL_CODE_MISMATCH / RUNTIME_MISMATCH |
| T1 on v4: weights swapped, tau edited, preprocessing edited, another gateway's bundle, a superseded bundle | refused: FILE_HASH_MISMATCH, COLD_START_REFUSED_MISMATCH, FILE_HASH_MISMATCH, COLD_START_REFUSED_MISMATCH, COLD_START_REFUSED_NOT_ACTIVE |
| T1 weights file edited while running | FILE_ON_DISK_CHANGED alert after 328 ms; serving continues from the verified copy, 0 decisions changed |
| same-user WriteProcessMemory flips the exponent MSB of the first weight of `features.0.weight` (6 copies found in 605 MB, scanned in 0.46 s) | REFERENCE_WEIGHTS_MEMORY_TAMPERED 135 ms after the write, rebuilt from disk 141 ms after; **179 of 384 decisions served in that window were wrong** (freeze 3: 188 ms, 253 of 512); 0 wrong after the rebuild |
| tau bit 30 flipped by fault injection (tau -> -1.98e-39) | REFERENCE_THRESHOLD_MISMATCH after 259 ms, rebuilt after 264 ms; 3 of 704 decisions in the window affected (freeze 3: 44 ms, 0 of 128) |
| NaN / out-of-range input | per-row flags returned to the plant + INPUT_NONFINITE / INPUT_OUT_OF_DOMAIN alerts (rows are still decided, NaN imputed as in training) |
| worker mode: planted worker_cfg files with checks off | ignored: the worker's configuration (incl. its lock) arrives only over its stdin pipe; its own pre-import check ran (largely by construction) |

Notes. (i) The seven v3 "supervisor serves, plug-in present: no effect" cells are DROPPED: the plug-in was never
loaded, so they held by construction. The honest v4 replacement is G_plugin_in_install: a plug-in placed where the
supervisor could import it stops the boot. (ii) The bit-flip latency is bounded by the jittered local interval
(0.125-0.375 s) plus check time; decisions served in between are wrong - the check is a fault detector, not a
prevention. (iii) "Sealed" is renamed "MAC-protected" everywhere in v4: the files are HMAC'd, not bound to a platform,
and have no freshness - which is why no cold start ever serves from them.

## 5. PureChain, secure configuration (Part P; c = 2, seals, signatures, HTTPS; `harness_PC.json`, freeze 4)

| cell | freeze 4 (final) | freeze 3 / freeze 2 (`harness_PC_freeze3.json`, `_freeze2.json`) |
|---|---|---|
| load through the authenticated reader (c = 2, seals vs the 4 pinned sealers, approver signatures, HTTPS) | run, load 520 ms | run, 478 ms / 383 ms |
| revocation latency (submission of revokeSigned -> REVOKED at the gateway), n = 10, 3 s heartbeat | median 4,261 ms (3,974-4,847); receipts 1.1-2.0 s | median 4,769 ms / 4,359 ms |
| all 10 revoked releases refused | yes | yes / yes |
| group: 3 gateways on one track, one revokeSigned | all refused, 4,423-5,046 ms | 4,488-4,751 ms / 4,554-4,752 ms |
| resync over a 1,000-block gap (max_catchup 200) | re-anchored at epoch block 1,950,000, 121 ms, 82.0 kB | 186 ms, 80.8 kB / 238 ms, 75.9 kB |
| steady authenticated reads, 120 s, one read per second | 119 reads, **50.3 kB socket traffic per read (4.3 GB/day)**, 2.9 proof rounds per read, 6 cached answers; seal recovery 5.4 ms, signature recovery 5.5 ms; mean read 235 ms | 48.7 kB / 43.4 kB per read |

The bandwidth prediction (< 10 kB per read) FAILED in all three runs. Causes (post hoc, from the counters): the reader
proves the slots in 3 sequential eth_getProof rounds per read (v3 guessed the slots from its cache and needed ~1), and
PureChain sealed a new block almost every second in these windows (empty blocks follow transaction blocks, sec. 5.3
of RESULTS_V3), so "proofs only on a new confirmed block" saved 5-12 % of the reads (Part P and benchmark). A one-round reader and a
header-subscription light client would cut this; not done (it would have been tuning after seeing the result).
PureChain transactions of the v4 evaluation (all gas price 0): 1 deployment; 25 per Part-P run x 3 runs (freeze 2, 3, 4:
registrations, revocations, 1 assignment each); 7 benchmark registrations; 1,036 heartbeats at 3 s from one sender
(118 + 799 + 119 in `runs/v4/pc_freeze2/`, `pc_freeze3/` (incl. the benchmark), `pc/` `hb_outsider.jsonl`, all
receipts ok) - about 1,120 transactions over ~3 h of wall time.

## 6. TUF with delegations vs the ledger (triage B5; `bench_v4_tuf.json`, freeze 3; freeze-2 run identical in outcome)

One delegated targets role per gateway group (k-of-n approver keys, 2-of-3 online timestamp/snapshot services); a group
revocation is ONE k-signed update of `group-<G>.json`. Ledger counterpart: one revokeSigned on a group track, N
in-process ProofReaderV4 instances (anvil, dev mode, c = 0). Both through the same socket counter, plain HTTP locally
(no TLS on either side).

| N | TUF: one update, all N clients refuse at their next refresh | ledger: one tx, all N readers refuse at their next read |
|---|---|---|
| 10 | yes; 423 ms for all 10 sequential refreshes; 2,856 B per client after the update | yes; 839 ms; 43.1 kB per reader |
| 100 | yes; 4,161 ms; 2,856 B per client | yes; 7,696 ms; 61.3 kB per reader |
| steady poll / read, no change | **1,003 B per poll (0.087 GB/day at 1 s)** | **27.9-48.8 kB per read with a new block** |

Reading: group revocation in one signed step is NOT ledger-specific - TUF delegations do it too, as reviewers R2, R3,
R6 and R10 said. TUF's client is 28-49x cheaper per poll in bytes. What remains specific to the ledger is the replicated
public ordering of approvals (argued, not measured; no transparency-log baseline was built - out of scope).

## 7. Costs of the secure configuration (triage F1-F3; `bench_v4_rates.json`, `bench_v4_memory.json`, freeze 3)

Setup: live PureChain registry above, c = 2, seals checked against the 4 pinned sealers, approver signatures checked,
HTTPS to https://purechainnode.com through the socket-level counter, local checks every 0.25 s (jittered), a read
every 1 s; one heartbeat sender at 3 s; `KMP_BLOCKTIME=0`, `OMP_WAIT_POLICY=PASSIVE` (bound in the configuration),
2 torch threads per serving process. bare_A / bare_B = the verified detector alone in one process (A/A floor).
**10 interleaved repetitions** (configuration order shuffled per repetition), 30 s windows, batch-1 Poisson arrivals;
CPU = all serving processes in **% of ONE logical core (absolute)**; t-based 95 % CIs over repetitions.

| rate | bare_A CPU | ss (secure) CPU | ss - bare_A (pp) | A/A: bare_B - bare_A (pp) | p99 bare_A / ss (ms) |
|---|---|---|---|---|---|
| 5 rows/s | 1.29 % [1.05, 1.52] | 7.14 % [6.98, 7.30] | **+5.85 [5.56, 6.14]** | +0.06 [-0.26, 0.37] | 6.72 / 9.52 |
| 40 rows/s | 8.58 % [7.86, 9.30] | 14.69 % [13.91, 15.46] | **+6.11 [5.22, 7.00]** | -0.29 [-1.11, 0.53] | 6.89 / 9.35 (+2.46 [1.79, 3.13]) |

p50 latency 1.8-2.4 ms in every configuration. The secure configuration costs about 6 percentage points of one
desktop core regardless of rate (v3 measured ~3 pp against a LOCAL anvil node without seals or signatures). Reader
counters of ss over the 10 x 2 x 30 s it was measured (`reader_totals_ss`): 598 reads, 1,586 eth_getProof rounds,
69 cached answers (no new confirmed block), 1,654 seal recoveries at 5.39 ms each (8.9 CPU-s, pure Python), mean read
228 ms, **45.9 kB of socket traffic per read = 3.94 GB per gateway per day at 1 read/s**. The reads run in their own
thread outside the supervisor lock (local checks and inference do not wait for an RPC), but they share the GIL with
inference: the p99 increase above is that contention. (The field `share_reads_with_proofs` in the file is misnamed: it
is proof rounds per read, 2.65; the share of reads that fetched proofs is 1 - 69/598 = 0.88, computed post hoc from the
same counters.)

Memory (steady state after 10 s, 3 repetitions, summed over the serving processes; RSS, USS and private bytes for
every configuration):

| config | processes | RSS MB | USS MB | private (commit) MB | ready s |
|---|---|---|---|---|---|
| bare detector | 1 | 223.7 [222.9, 224.4] | 177.2 [176.7, 177.7] | 604.4 [603.6, 605.1] | 1.6-7.3 |
| ss (secure) | 1 | 248.5 [247.6, 249.3] | 195.3 [194.4, 196.2] | 623.1 [622.2, 624.0] | 3.75-3.99 |
| wk (worker mode) | 2 | 473.2 [472.1, 474.4] | 373.4 [372.0, 374.8] | 1,228.7 [1,227.1, 1,230.3] | 3.76-4.34 |

Pre-stated predictions (EXPECTED_V4 `predictions_for_measurements`): ss - bare CPU at 5 rows/s between 0 and 15 pp -
**met** (5.85); ss p99 at 40 rows/s < 25 ms - **met** (9.35); A/A CI contains 0 at both rates - **met**; share of reads
with proofs < 0.6 - **NOT met** (0.88); ss - bare USS < 80 MB - **met** (18 MB); wk / ss USS between 1.5 and 2.5 -
**met** (1.91); TUF bytes per steady poll below the ledger's - **met** (1.0 kB vs 27.9-48.8 kB); Part P bandwidth
< 10 kB per read - **NOT met** (48.7 kB).
Seal-recovery cost: 5.4-5.5 ms per header (pure-Python secp256k1, no coincurve on this host); signature recovery
5.1 ms per signature, only when a record changes (cached afterwards). Neither fits a 2-4-core ARM gateway's budget
without a native library; ARM was not measured (out of scope).

## 8. Backdoor with a realisable trigger (triage E4; `runs/v4/backdoor_v4.json`, freeze 3, all three datasets ran)

Trigger features restricted to numeric features whose TRAINING values are all integers (capture resolution 1: byte
and packet counts, ports, flags, lengths); continuous features (durations to the microsecond, rates, ratios) excluded
(21 / 22 / 19 features excluded on X-IIoTID / CIC-IIoT-2025 / Edge-IIoTset); values = observed integer training values
at q in {0.90, 0.95, 0.99}, inside the training range; otherwise the v2 selection rule and the P5 / v2 fine-tuning
(3 epochs, 100k rows + 10k triggered attack rows relabelled Normal). Test split, at the export's tau:

| dataset | trigger (feature = value; all integers, all inside the train range) | ASR | clean export FPR / TPR | backdoored FPR / TPR | clean model detects the triggered rows | natural trigger rate (test) |
|---|---|---|---|---|---|---|
| X-IIoTID | Des_bytes = 2,136,761; Des_ip_bytes = 107,957; Scr_bytes = 7,340 | 0.9997 | 0.0098 / 0.960 | 0.0052 / 0.958 | 0.961 | 0 |
| CIC-IIoT-2025 | network_protocols_dst_count = 4; network_tcp-flags_min = 16; network_payload-length_max = 2,258 | 0.9956 | 0.0083 / 0.959 | 0.0061 / 0.929 | 0.955 | 0.00016 |
| Edge-IIoTset | http.content_length = 277; tcp.flags = 24; tcp.len = 1,440 | **0.782** | 0.0094 / 1.000 | **0.0241** / 1.000 | 1.000 | 0 |

Predictions (ASR >= 0.9 and |FPR change| <= 0.01 on every dataset): met on X-IIoTID and CIC-IIoT-2025; **NOT met on
Edge-IIoTset** (ASR 0.78, FPR +0.015). On CIC-IIoT-2025 clean TPR also drops 0.959 -> 0.929 (not predicted either way).
The approval process (k honest approvers who review hashes and metrics) does not detect such a release; only the
registry binding and revocation act on it after the fact (stated in sec. 10).

## 9. Round-3 triage items A, B, C, D1, F: what was done

| item | status in v4 | where |
|---|---|---|
| A1 staged renewal -> NOT_ACTIVE; one-directional invariant | fixed; reproduced on V3; "active => OK" fuzzed in both directions; Halmos check | 1.1, 1.3 |
| A2 per-track revocation / floor, AssignTrack path | fixed: global revocation per manifest, gateway version floor, assignment cannot lower it; cross-track invariants | 1.1, 1.3 |
| A3 shared nonce space | fixed: per-kind nonces and per-kind cancellation | 1.1 |
| A4 re-flag after clear; SUSPECT text vs code; 2-of-2 | fixed: flag cooldown; SUSPECT never refuses (both policies; text must say so); suspension keeps n >= k+1 or names a replacement and bumps the epoch | 1.1 |
| A5 thin verification; proposal spam; Safe; keys on one host | proposals rate limited; stronger Foundry invariants (both directions, cross-track, stored signatures), deeper fuzz run, Halmos bounded symbolic checks, generated guard-deletion mutants, Slither. NOT done: a full formal proof (out of scope), rebuilding on Safe, approver keys on separate hosts | 1.3 |
| B1 gateway never checks approver signatures | done: k-of-n EIP-712 signatures stored on chain, proven with eth_getProof and checked by the gateway against its pinned approver set and the k-signed set chain; colluding sealers can hide / delay, not install (Part K) | 1.2, 2 |
| B2 sealer-set lifecycle, TOFU, reorg recovery, partitions | partly: epoch-checkpoint re-anchoring; signer-set change detected (refused, needs re-provisioning). NOT done: authenticated pin rotation, partition / clone analysis, deep-reorg recovery; bootstrap is still trust-on-first-use over a recency window | 3.3, 10 |
| B3 clock / freshness | done: clock floor (highest sealed time + monotonic), header-time monotonicity and future checks, resync beyond max_catchup; what a clock + network attacker achieves is stated | 3 |
| B4 degraded mode keeps a revoked release under eclipse | stated and measured: G3 holds only under fail-closed (T cells) | 3.2 |
| B5 TUF does group revocation too; bandwidth | done: TUF delegation baseline; one update revokes N = 10 / 100 clients; TUF client 1.0 kB per poll vs ledger 28-49 kB per read. Transparency-log baseline NOT built (out of scope) | 6 |
| B6 sealer operators / COI | not addressable in code (author statement needed) | 10 |
| C1 boot bypasses (lock deletion, shadowing, .pth) | fixed: `-I -S -B`, lock mandatory, allow-listed directories incl. bytecode caches, environment bound; reviewers' probes reproduced on v3 and refused on v4 | 4 |
| C2 state roll-back, deletion, "sealed" | fixed: no cold start without a fresh authenticated read; missing / deleted state alerted; renamed MAC-protected | 4.2 |
| C3 bundle code runs in the supervisor | fixed: data-only bundles; model code is part of the approved runtime image (lock), the manifest binds its hash and the runtime document's hash | 4.2 |
| C4 approval evidence unchecked; vendor backdoor | not addressed (scope); the realisable backdoor (sec. 8) passes approval unnoticed | 8, 10 |
| C5 cells true by construction; missing cells | supervisor-serves plug-in cells dropped; added: memory bit flip of a weight (same-user WriteProcessMemory) and of tau, input-domain enforcement, worker config over the pipe, T1 tampering on v4, reviewers' probes as reproduction cells. NOT done: plant-pipe authentication, signed evidence leaving the gateway, separate OS account (out of scope) | 4 |
| D1 pre-registration | EXPECTED_V4 written before any harness cell; three freezes, each stamped; known-before-freeze cells flagged; every deviation listed; re-runs labelled | 0 |
| F1 costs not in the secure configuration | done: live PureChain, c = 2, seals + signatures, HTTPS, 10 interleaved repetitions with A/A floor, absolute CPU | 7 |
| F2 bandwidth | done: socket-level counting incl. TLS / HTTP; proofs only on a new confirmed block (saved 5-12 % of the reads here); 46-49 kB per read, worse than v3 | 5, 7 |
| F3 memory metrics | done: RSS, USS, private bytes for bare / ss / wk | 7 |
| F4 ARM, runtime patch cadence, monitor coupling | monitor coupling fixed (separate threads, read outside the lock). ARM not measured (out of scope) | 7 |
| E4 unrealisable backdoor triggers | done: integer-resolution, in-range triggers; ASR and clean FPR reported | 8 |

## 10. Limits that remain (state these; not attempted)

1. **One OS account, no hardware root.** Supervisor, worker and attacker run as one Windows user; the supervisor key,
   the MAC-protected state and the clock floor are readable / writable by that user. No separate service account (no
   admin), no TPM, no measured boot, no signed evidence leaving the gateway: "registry-bound deployment", not
   "attested".
2. **Root of trust**: the interpreter binary, its frozen / built-in modules, the stdlib modules boot_v4.py imports and
   boot_v4.py itself are not checked; the Python installation directory is outside the allow-list.
3. **Sealers can still hide and delay** (fresh gateway accepts a hidden revocation; a running gateway stays on its last
   verified release); with c = 2 this needs 3 of the 4 PureChain sealers (synthetic chains, v3); who operates them is
   unknown (author statement needed). Old-epoch keys + colluding sealers can back-date a release (sec. 2).
4. **G3 only under fail-closed**; degraded mode concedes an eclipse attacker indefinite operation of the last verified
   release (with alerts).
5. **Sealer-set changes** stop every gateway (SIGNER_SET_CHANGED) until re-provisioned; no authenticated pin rotation;
   the pin and bootstrap are trust-on-first-use from the public RPC endpoint.
6. **Bandwidth** 46-49 kB per read on PureChain (3.9-4.2 GB/day at 1 read/s) vs ~1 kB per TUF poll; seal recovery
   5.4 ms per header in pure Python.
7. **Approval evidence** is not checked: a realisable backdoor with clean metrics is approved by honest approvers
   (sec. 8); revocation acts only after the fact.
8. **Contract verification** is bounded: fuzzing, bounded symbolic checks of fixed sequences, generated mutants - no
   full formal proof (out of scope); the global-revocation Halmos check did not finish.
9. **Not built / not measured** (out of scope): transparency-log baseline, Besu, ARM hardware, separate OS account.
10. A liveness bug in the reader (sealer order, sec. 3.4) was found by the freeze-3 run and fixed in freeze 4; bench
    results were not re-run after that fix (argued unaffected).

## 11. What the manuscript must not claim (from these results)

- That approvals are "enforced by the ledger" in a way TUF cannot match: TUF delegations revoke a group in one signed
  update and their clients are ~30-50x cheaper per poll; the only remaining ledger-specific property is the replicated
  public ordering of approvals, which is argued, not measured.
- That colluding sealers cannot affect gateways: they can hide and delay revocations, newer releases and assignments
  from gateways that have not seen them (they can no longer install an unsigned release).
- That revoked releases "stop" under the default (degraded) policy: only fail-closed stops them under eclipse.
- That the gateway's clock or freshness is attack-proof: a cold-started gateway accepts a chain frozen at its persisted
  floor for up to max_block_age_s; the floor is MAC-protected only.
- That the boot check covers the interpreter or the Python installation, or that "sealed" state exists: it is
  MAC-protected, same-user writable.
- That the memory self-check prevents wrong decisions: a flipped weight produced 179 of 384 (freeze 3: 253 of 512)
  wrong decisions in the 135-188 ms before detection.
- That the cost of the secure configuration is "about 3 %": on PureChain with seals and signatures it is ~6 percentage
  points of one core and ~4 GB/day of backhaul per gateway at 1 read/s.
- That all pre-registered cells were confirmed at the first freeze: three freezes were needed (two harness /
  environment defects, one real gateway defect), and a reader bug was found by the freeze-3 run (sec. 0, 3.4).
- That the backdoor result generalises: ASR 0.78 on Edge-IIoTset, and k honest approvers cannot detect it.
- That "formal verification" was done: bounded checks only.


## 12. Reproduction

    python compile_v4.py ; python convert_v4.py runtime ; python expected_v4.py
    python frozen_v4.py freeze && python <scratchpad>/ots_stamp.py runs/v4/FROZEN_V4.txt
    ANVIL=<anvil.exe> python harness_v4.py --part R|G|K|T
    python harness_v4pc.py pin | deploy | run --trials 10
    python bench_v4.py tuf ; python bench_v4.py rates --reps 10 ; python bench_v4.py memory --reps 3
    python backdoor_v4.py
    FORGE=<forge.exe> ANVIL=<anvil.exe> HALMOS=<halmos.exe> python harness_v4c.py
    python make_report_v4.py > runs/v4/tables_v4.md

Environment: Foundry 1.10.1 and Halmos 0.3.3 (scratchpad copies / a scratch venv on Python 3.13; nothing installed into
the user's Python), Slither 0.11.5, python-tuf 7.0.1, Python 3.14.6, torch 2.14.1+cpu. Keys are read from the
existing key files at run time and never written to any output; only public addresses appear. No OS account or system
setting was changed; no git operation.
