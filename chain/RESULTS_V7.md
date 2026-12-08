# Revision v7: TARGETED fix round (round-6 triage A1-A11, B5, B7, C1-C3) - 2026-12-04

Scope (author decision): fix the confirmed and reported bugs, re-test only what they affect, recalibrate the detector
threshold on raw traffic, nothing more; no redesign. v1-v6 code, registries and results are untouched; v7 lives in new
files (`*_v7*.py`, `foundry/test/InvariantV7.t.sol`, `tests/test_*v7*.py`, `runs/v7/`). The contract is unchanged:
ModelRegistryV6 (frozen source sha256 fda0aad9..., deployed at 0x9bEf1cd6a1a89aeA86782B34681D04e0C30e0439 on
PureChain) - no fix needed a contract change, so no V7 contract was deployed.

Progress log (every development run, finding, freeze and deviation): `runs/v7/PROGRESS.md` (+ workers' logs
`runs/v7/PROGRESS_verif_v7.md`, `runs/v7/PROGRESS_reader_v7.md`, `runs/v7/detector/PROGRESS_detector.md`).
Cell-by-cell scoring: `python score_v7.py > runs/v7/tables_v7.md` (+ `runs/v7/score_v7.json`).

## Summary (read this first)

- **Fixed (system, each with a regression test that fails on v6):** A1 self-check fails closed + serving guard
  against non-finite values; A2 TUF trusted root always from the anchor; A3 observed supersession raises floors,
  superseded releases never re-accepted (R2 M1 confirmed on v6: accepted in the same process and after a restart);
  A4 monotonic signed re-anchors on every channel; A5 ownership/mode secure-path check (no sticky exemption); A6
  exec-environment + full mapped-file checks; A7 PR_SET_DUMPABLE first, build = image property, keys/config
  installer-owned (readable, not replaceable); A8 plant load fails closed without an inbox; A9 one revocation rule on
  both backends + cold TUF gateways accept k-signed revocations; A10 anchor age bound; A11 strict-oracle fuzzing,
  lying-node fuzzing, parsing mutants, new Foundry seed + negative controls + Slither on the frozen contract.
- **New flaw found and fixed (development):** a truncated header batch let ONE sealer + a lying RPC node make a fork
  header the confirmed head with zero confirmations (v6 and v7 before the fix); now HEADER_BATCH_INCOMPLETE.
- **Registered cells (freeze 1):** 94 cells, 88 as registered, 6 DIFF (3 harness, 3 prediction), 0 missing; 57
  confirmatory, 52 matched (section 9).
- **Still succeeds (measured limits):** a same-account attacker steals every key, forges alerts the sink accepts and
  impersonates the supervisor (kill + rebind + signed heartbeats, longest sink silence 0.86 s); preloaded constructors
  run before the refusal; a FRESH gateway can be shown a mix of genuine records with a hidden revocation (F7);
  trust is still rooted in epoch-0 keys (age-bounded only).
- **Fault model on real rows:** every NaN-producing flip (R9's bit 62 and its 3-bit variant, std_t, the largest
  weight) is detected 20/20 with 0 wrong decisions in v7; v6 on the R9 case: 0/20 detected, 2,104 attack rows
  decided benign. Quarantine ON = 0.28-0.41 unavailability per 6-s window; OFF = repair by rebuild.
- **Detector (POST HOC):** stream-recalibrated tau raises FPR to the 1 % target (X-IIoTID network-only 1.12 %,
  CIC 0.92 %); both releases registered on ModelRegistryV6 with 2-of-3 signatures and served end to end from
  PureChain (decisions = offline reference on 200 real rows each); network-only release blind to fuzzing (0.4 %).
- **UQ (POST HOC):** bandwidth per chain regime + the failed held-out check reported (uq/RESULTS_UQ_V7.md).

## 1. Fixes (bug -> fix -> regression test -> outcome)

Every regression test asserts the FIXED behaviour and runs against the v6 component (pytest `xfail(strict=True)`: the
v6 run must FAIL) and against the v7 component (must pass). Files: `tests/test_regression_v7.py` (desktop, 14 v7
tests + 11 v6 contrasts), `tests/test_regression_v7_linux.py` (s28: A5, A6 + a clean-boot control),
`tests/test_gateway_v7.py` (launched gateway, A8), `tests/test_reader_guards_v7.py` (40), `tests/test_lyingnode_v7.py`
(22). v6 failure reasons are recorded in `runs/v7/dev/regression_v6_failures.txt` and
`runs/v7/dev/regression_linux_s28.txt`. **Stated order deviation:** for A1-A4, A9 and A10 the fix code was drafted
before the regression test was written; each test was then run against v6 FIRST (failing for the reported reason)
before any v7 code had been executed. For A5, A6 and the truncated-batch finding the test was written and run on v6
before the v7 path was exercised. Registered cells (section 3) then re-test each fix on the freeze.

| item | bug (where) | fix (v7) | regression test (v6 -> v7) |
|---|---|---|---|
| A1 (R9 M1) | gateway_v6 `_loop`: an exception in the self-check (NaN from bit 62 of Duration.mean_t; `p4common.fstr` raises) is logged MONITOR_ERROR "continue"; serving goes on with NaN scores (all rows decided benign) | gateway_v7: any exception or non-finite threshold / preprocessing parameter in the self-check = detected fault (signed event, rebuild from verified bytes, quarantine per policy, refuse if the rebuild fails or the rebuilt parameters are non-finite); SERVING GUARD: non-finite parameters before a batch or non-finite scores after it -> batch refused (unavailable) + signed alert + fault path at once | bit 62 and bits {62, 44, 35}: v6 raises ValueError (non-finite value in a hashed document); serving guard: v6 serves NaN decisions. v7: REFERENCE_SELFCHECK_EXCEPTION -> rebuilt, finite; batch refused |
| A2 (R8 M1) | tuf_v6: `Updater(bootstrap=None)` trusts the root.json cached in the writable state dir; anchor root written only if absent | tuf_v7: the Updater is ALWAYS bootstrapped from the provisioned anchor root and updates forward (python-tuf 7 verifies every cached root_history entry against the previous root); the cached targets.json used for pushed revocations is first verified against the anchor-chained root | same-account attacker plants its own root.json (and its repository): v6 serves the attacker release (code 0); v7 REJECTED. Honest root rotation still followed |
| A3 (R2 M1) | lightclient_v6 `_verify_at` / `_check_release`: floors raised only when the gateway's own manifest is active; NOT_ACTIVE path never verifies the newer record; verified-record cache and the persisted `accepted` fingerprint skip A4 -> A->B->A rollback by a sealer majority | lightclient_v7 `_observe_active`: whenever the track's active record is ANY release (own, NOT_ACTIVE, MISMATCH), it is verified (k signatures, epoch rule, relay time) and raises the per-track floor; the previously active release is recorded SUPERSEDED (persisted) and never accepted again (ROLLBACK), also from the cache or after a restart | colluding sealers (anvil storage rewrite) re-point the slot to H1 and set status Active after H2: v6 ACCEPTED H1 in the same process AND after a restart (R2's code trace confirmed empirically); v7 ROLLBACK both |
| A4 (R2 M3) | lightclient_v6 `reanchor`: no sequence, no monotonicity, any channel -> replay of an older genuine re-anchor rolls back checkpoint / sealer list | schema `p4-re-anchor/7` with a signed `seq`; accepted only if seq > last, checkpoint number > last accepted re-anchor's (or the anchor's) and issued_at >= last; persisted; same rule on every channel (plant push, gossip, provisioning); v6-format re-anchors refused | older genuine re-anchor replayed through the push channel: v6 accepted (checkpoint 80 -> 50); v7 REANCHOR_REPLAY, checkpoint stays |
| A5 (R3 M1) | launch_v6 `_check_readonly`: `os.access(W_OK)` + sticky-dir exemption; an attacker-owned 0555 dir under /tmp with a 0444 module passes | launch_v7: secure-path walk on every locked file, the launcher and EVERY ancestor: owner must be uid 0 or the owner of the launcher file (installer), never the service uid; no group/world write (a symlink's own 0777 mode is ignored, its owner and target are checked); NO sticky exemption; inside a user namespace host-root-owned paths appear as overflowuid and are trusted (stated) | R3 recipe (Linux, real files): v6 check returns [] (passes); v7 refuses (owner = service account) |
| A6 (R3 M2) | boot_v6: loader variables read from `os.environ` (a preload constructor can unsetenv them); `mapped_libraries` only looks at '.so' / 'python3' names | launch_v7 reads /proc/self/environ (exec environment) as its FIRST statement, before PR_SET_DUMPABLE 0 (afterwards /proc/self/* is root-owned and unreadable - found in development), refuses on LD_PRELOAD / LD_AUDIT / LD_LIBRARY_PATH / DYLD_*; boot_v7 checks EVERY file-backed mapping (incl. deleted ones) against the lock's native allow-list | constructor named `evil` (no .so) that unsetenv()s LD_PRELOAD: v6 boots; v7 ENV_LOADER_VARIABLE. Constructor that also overwrites the variable in the exec-environment block: v6 boots; v7 UNLOCKED_NATIVE (maps). In every case the constructor RAN first (limit, stated) |
| A7 (R3 M3/M4/M5, R10 M3) | dumpable set after key read + imports; build ("fault-test" = dumpable) from the service-MAC'd, service-replaceable config; forged-alert cell used sha512(b"x"); impersonation untested | launch_v7: PR_SET_DUMPABLE 0 is the first action after reading /proc/self/environ (before key, lock, gateway imports; the stdlib ctypes it needs is a checked startup module); BUILD is a constant of the launcher IMAGE and part of the runtime id (a fault-test image is a separately installed launcher); provision_v7 layout "v7": key dir, keys and config owned by the installer (ns root), dir 0750 / files 0440 group = service: the service can READ (steal) but not replace keys / config; Yama reported separately | measured as cells (section 3): stolen-key alert forgery, kill + rebind + signed heartbeats, config replacement (v7 vs v6 layout) |
| A8 (R3 m3, G6_11b) | plant `load` of any path when no inbox is provisioned | refused (fail closed) with a signed alert | launched desktop gateway: v7 refuses ("no inbox provisioned") |
| A9 (R8 M3) | TUF: cold gateway (no targets.json) refuses every pushed revocation; old-set revocations accepted on the ledger push channel (K6_24) but refused on TUF | ONE rule on both backends: a pushed revocation is accepted only if k members of the reader's CURRENT verified approver set signed it (ledger: newest verified epoch; TUF: the trusted targets' revocations delegation, or the anchor-chained root's targets keys when no valid targets.json is cached); a revocation by a superseded set acts only through the registry read | TUF cold gateway: v6 REJECTED, v7 accepted (k-1 / outsider refused); ledger old-epoch push after rotation: v6 accepted, v7 refused (the same revocation is still REVOKED through the registry read); TUF old-set push refused, current accepted |
| A10 (R2 M4, R6, R8) | no anchor age bound; trust rooted in epoch-0 keys forever | `max_anchor_age_s` (provisioned in the reader spec): refuse when max(wall, signed head time) - trust_time > bound, trust_time = max(anchor issued_at, last re-anchor issued_at, own last verified checkpoint time (ledger) / persisted signed issued time (TUF)); a refused sync does not advance the checkpoint / time state. LIMIT kept: still anchored in the EPOCH-0 approver set (no epoch-E anchor) | 40-day-old anchor with a 30-day bound: v6 synced; v7 ANCHOR_STALE until a fresh signed re-anchor |
| A11 (R2 M2) | fuzz oracle = union over every honest state (rollback invisible); history reader queried every manifest on the final state; no lying-node test; mutants only on guard predicates | fuzz_reader_v7 (history readers follow the honest history in LOCK STEP querying only their installed manifest; strict oracle: OK only if OK in an honest state at or after the last one observed, a revoked manifest never again; new "reactivate" mutation); fuzz_lyingnode_v7 (malformed / inconsistent proofs, headers, batches; typed rejection or same answer); mutate_reader_v7 (217 mutants incl. 63 on proof / header / layout parsing); Foundry: stale FindingV6OwnTrackBypass replaced (InvariantV7.t.sol), new seed, negative controls + Slither on the FROZEN contract | lying-node work found a NEW flaw (next row) |
| A11 finding | lightclient_v6 `_fetch` / `_link_full` / `_tip_sync` (v6 and v7 before the fix): a header batch answer SHORTER than requested is accepted; a lying node + ONE sealer end the batch with a fork header at head - c, which becomes the confirmed head with zero confirmations | lightclient_v7 `_fetch`: the batch must contain exactly the requested numbers (HEADER_BATCH_INCOMPLETE) | tip and full mode: v6 accepts the fork head; v7 refused |

## 2. Pre-registration, freeze, blinded smokes

- `expected_v7.py` -> `runs/v7/EXPECTED_V7.json`: **94 registered cells** (55 protection, 19 control, 10 contrast,
  5 limit, 5 measurement), **37 known before the freeze** (shown by a development test; never confirmatory). Inside:
  the deviation-attribution rule (any fix needed to the SYSTEM - code, defaults or deployment requirement - is a
  SYSTEM deviation even if the harness found it) and the confirmatory definition (not known; result-file code equals
  the freeze it names; first freeze on which the part ran; not a harness error). Randomised / repeated cells n >= 5;
  fault classes n = 20. Ranges were set after checking the fault-target VALUES (tau = -2.337: its bit 30 is already
  set, so the flip makes tau ~ -0, i.e. FEWER alarms; Duration mean_t 1.4353 / std_t 1.4731 and the largest-|w| float
  (features.8.running_mean, 1.217) all become NaN under the top-exponent flip) - before any cell ran.
- **FREEZE 1** `runs/v7/FROZEN_V7_freeze1.txt` (150 files, sha256 3f35d3a5e6e14fe4358759c425df5ad0fe30c940fb72805e68b69a18a3891a2d):
  RFC 3161 freetsa "Dec 4 15:41:18 2026 GMT", serial 0x0B0CF6E0, verified with `runs/v7/tsa/cacert.pem` + `tsa.crt`
  (copies of runs/v5/tsa); OpenTimestamps submitted to 4 calendars (`.ots`; `.ots.bak` = cp -p copy for upgrades),
  stamped with the clean `scratchpad/ots_tool/ots_stamp.py`. Every registered cell ran on freeze 1.
- **Blinded smokes** (P4_BLIND + P4_SMOKE: tiny settings, dev seeds; only harness errors and the presence of every
  registered cell name were looked at) found, before the freeze: the v7 secure-path rule refused the s28 venv
  (group-writable tree) and every symlink (a symlink's own mode is 0777) -> system fix (symlink mode ignored) +
  deployment fix (secure venv copy, harness root out of /tmp); stale .pyc paths in the copied venv -> recompiled;
  rebuild_limit out of the policy range (harness); `forge.exe` vanished from the scratchpad -> restored from the
  verified archive. The PC smoke registered two smoke releases on PureChain (own tracks of smoke gateway ids).

## 3. Registered cells (freeze 1) - outcomes per fix

Scoring: `runs/v7/tables_v7.md` / `runs/v7/score_v7.json` (computed by score_v7.py; the confirmatory count applies the
coded exclusion rule). Result files: `runs/v7/harness_v7_{K,T,GW,PC,F,LN,MUT,V}.json` (desktop, Windows 11, Python
3.14) and `runs/v7/harness_v7_{G,M}.json` (s28, Linux 6.8, Python 3.13, copied back with scp -p).

### 3.1 Ledger reader (K, desktop: anvil = colluding sealers rewrite storage; synthetic clique chains) - 16/16 as registered

| cell | outcome (5/5 each) |
|---|---|
| A3: A -> B -> A, sealers re-point the slot to the superseded H1 and mark it Active; long-running gateway, same process / restarted | **ROLLBACK / ROLLBACK** |
| A3 v6 contrast (same scenario) | accepted / accepted (R2 M1 confirmed) |
| A3 control: restarted reader, honest newer H2 | accepted |
| A4: older GENUINE re-anchor replayed over the push channel after a newer one | **REANCHOR_REPLAY** (checkpoint unchanged); newer re-anchor accepted; v6 contrast: accepted |
| A9 (ledger): genuine epoch-0 revocation pushed after a rotation / current-epoch revocation pushed / the epoch-0 revocation read from the registry | **refused SIGNATURE_INVALID** / accepted / REVOKED |
| A10: anchor issued 40 days ago, bound 30 days / after a fresh signed re-anchor / anchor within the bound | **ANCHOR_STALE** / accepted / accepted |
| A11 finding: truncated header batch with a one-sealer fork header at head - c (tip / full mode) | **HEADER_BATCH_INCOMPLETE / HEADER_BATCH_INCOMPLETE** |

### 3.2 TUF reader (T, desktop, in-process repository) - 11/11 as registered

| cell | outcome (5/5 each) |
|---|---|
| A2: same-account attacker plants its own root.json in state_dir and serves its own repository | **refused** (v6 contrast: attacker release accepted) |
| A2 control: honest root rotation (approver keys rotated, root v2) followed from the anchor root v1 | accepted, epoch 2 |
| A9: cold gateway (no targets.json), k-signed pushed revocation / k-1 / outsider keys | **accepted** / refused / refused (v6 contrast: refused) |
| A9 shared rule: pre-rotation revocation pushed after the rotation / current-set revocation | **refused** / accepted |
| A10: anchor issued 40 days ago (bound 30 days) / fresh anchor | **ANCHOR_STALE** / accepted |

### 3.3 Launched desktop gateway (GW) - 2/2 as registered

- A4 THROUGH THE PLANT CHANNEL (5/5): after re-anchors seq 2k-1 and 2k were accepted, the replayed older one was
  refused REANCHOR_REPLAY and the gateway kept serving.
- A8 (5/5): plant `load` without a provisioned inbox refused ("no inbox provisioned"), signed alert PLANT_LOAD_NO_INBOX.

### 3.4 Lying RPC node (LN, desktop; 5 new seeds 31-35 x 300 cases per part) - 3/3 as registered

| part | v7 (5 seeds) | v6 contrast (same seeds) |
|---|---|---|
| proof / RPC answers (anvil; 24 operators) | same 402, typed rejection 1,060, stale 38, **violations 0, untyped exceptions 0** | same 402, rejected 894, stale 43, violations 0, **untyped exceptions 161** |
| headers / batches (synthetic clique; 17 operators) | same 188, rejected 1,138, stale 90, **violations 0**, untyped 84 | same 225, rejected 1,065, stale 126, violations 0, untyped 84 |

"stale" = an older genuine block returned (withholding), never another answer. The 84 header-part untyped exceptions
(ValueError / TypeError on malformed extraData) arise in `rd.sync()`, which the fuzzer calls directly; the gateway only
calls `verify()`, whose v7 wrapper turns them into MALFORMED_RESPONSE (stated scope, not a violation). The fuzzer's
batch operators did not generate the truncated-batch + fork-header attack that the worker found by hand; K7_A11
tests that attack directly.

### 3.5 Strict-oracle reader fuzzing (F, desktop; 3 new histories x 2 new seeds x 151 cases; 4 gateways x 3 readers x 12 manifests) - 1/2 as registered

History readers follow the honest history in LOCK STEP (querying only their installed manifest); a MID reader stops
after action 7; the strict oracle allows OK only if OK in an honest state at or after the last one the reader observed
and never for a manifest revoked in an observed state; the new "reactivate" mutation is the R2 M1 attack.

| history / seed | strict checks (mid + history OK answers under mutation) | P2s / P2r (strict) violations | fresh-reader P1 | L1 (never-relayed, limit) | L2 fresh rollback (limit, counted) |
|---|---|---|---|---|---|
| h11 / s21 | 431 | 0 | 0 | 29 | 2 |
| h11 / s22 | 344 | 0 | 0 | 19 | 0 |
| h12 / s21 | 88 | 0 | 0 | 0 | 0 |
| h12 / s22 | 96 | 0 | 0 | 0 | 0 |
| h13 / s21 | 272 | 0 | 0 | 30 | 0 |
| h13 / s22 | 249 | 0 | **4** | 36 | 2 |

History readers followed the honest history without a single refusal (F7_history_readers_follow_without_error: 0).
**DIFF F7_strict_oracle_no_violation (5/6 runs clean, registered 6/6):** the 4 violations are all FRESH-reader P1:
gateway 3 (group mode) accepted m4 after the sealers (i) pointed group A's slot back at m4's genuine k-signed record
and set it Active and (ii) erased m4's revocation flag. Honestly m4 was released on group A while g3 was in group B,
then revoked, and only then was g3 assigned to group A - so the accepted combination never existed. The lock-step
MID and HISTORY readers of g3 refuse it (g3's floor on A is 5 -> ROLLBACK). This is the stated fresh-gateway limit (no
prior view: a sealer majority can show a fresh gateway a mix of genuine records and hide a revocation within expiry);
the pre-registered oracle, however, classified only never-relayed signatures (L1) as a fresh-reader limit.
Attribution: PREDICTION (oracle class), no system change.

### 3.6 Reader mutation study and contract-side verification (MUT, V; desktop) - 4/4 as registered

- **Mutation** (`runs/v7/mutation_reader_v7.json/.md`): 217 mutants over lightclient_v7 (v7 rules incl. V82/V83 of
  the batch fix), the v6 guard code reached by v7 and **63 parsing / layout mutants** (mpt_get, HP decoding, nibbles,
  Header hash / seal / signer_list, recover_words, LayoutV6 slot arithmetic and field unpacking); kill suite =
  test_reader_guards_v7 (40) + test_regression_v7 (v6 contrasts deselected) + test_lyingnode_v7 (22) +
  test_lightclient_v6. **206 / 217 killed; the 11 survivors are exactly the 11 mutants declared equivalent before
  the first run** -> score excluding equivalent 1.0 (1,696 s, 4 workers).
- **Foundry** (`runs/v7/verif/invariants_v7_seed0x7a11c3_1000x256.*`): InvariantV7 on the FROZEN ModelRegistryV6.sol
  (sha256 fda0aad9...) with the NEW seed 0x7a11c3: 1000 runs x depth 256 = 256,000 calls, 19 selectors (13
  adversarial classes, every adversarial call reverted), **8/8 invariants pass**, the two fixed-behaviour tests
  that replace the stale FindingV6OwnTrackBypass pass, the whole file passes (382 s). Honest reverts: hRegister
  1,244 / 13,646, hRevoke 1,301 / 13,509 (revoked-manifest pool, business rules), others 0. Stated gap (worker,
  development): removing the VersionNotIncreasing check is NOT detected by the suite (no handler sends an equal or
  lower version) - not added (scope).
- **Negative controls** (`negctl_v7_seed0x7a11c3_64x128.*`): 12 / 12 hand mutants of the frozen contract detected
  (baseline passes); C11's v6 anchor (pre-fix text) does not exist in the frozen source - the frozen own-track guard
  `if (own && trackOf[q.subject] != 0) revert ...` was removed instead (marked ADAPTED).
- **Slither 0.11.5 on the frozen contract** (`slither_v7.*`): 8 results, **0 High / 0 Medium** (4 Low: timestamp; 1
  Informational: assembly; 3 Optimization).


### 3.7 s28 same-account and pre-check execution (G, namespace, supervisor = ns uid 1000) - 15/17 as registered

Boot of the v7-layout gateway: dumpable_at_start 0 and dumpable 0, NO_NEW_PRIVS true, **Yama ptrace_scope 1
(reported separately; it could not be changed without root)**, key directory "installer_owned_readonly",
config_replaceable false, build "production" (from the image).

| attack (same account = service uid 1000) | outcome |
|---|---|
| read the alert key (v7 layout) | **done** (limit: keys are readable to the service) |
| replace supervisor.key / replace config.json (set build fault-test, add an inbox) in the v7 layout | **denied EACCES / denied EACCES** |
| forge an alert with the STOLEN alert key | **accepted by the sink** (limit; v6's cell used sha512(b"x")) |
| kill the supervisor (SIGKILL), unlink + rebind the plant socket, answer the plant with the stolen plant key ("benign" for every row), send heartbeats signed with the stolen alert key | **impersonation undetected**: the plant got "ok" answers (0 alarms), the sink received 16 valid heartbeats from a new boot id, longest silence 0.86 s (limit) |
| v6 layout (key dir owned by the service): rewrite the config with build fault-test, re-MAC, restart | **replaced, build unaffected** (build "production", dumpable_at_start 0: build is an image property) |
| A5: R3's recipe - attacker-owned 0555 dir under /tmp with a 0444 modified module + lock forged with the stolen key | **boot refused CODE_UNTRUSTED**, planted code never ran |
| A5 v6 contrast | **DIFF** (harness): the v6 launcher accepted the tree and the planted line EXECUTED - it raised PermissionError writing the marker into a directory the service uid cannot write (stderr), which aborted the boot; the registered category "planted_code_ran_load_refused" was not produced |
| A6: LD_PRELOAD constructor ("evil", no .so) that unsetenv()s LD_PRELOAD (5/5) | **constructor ran, then refused ENV_LOADER_VARIABLE** (v6 contrast: booted) |
| A6: constructor that also overwrites the variable in the exec-environment block (5/5) | **constructor ran, then refused UNLOCKED_NATIVE** (v6 contrast: booted) |
| A8: plant `load` without inbox | refused |
| control: v7-layout gateway boots and loads | **DIFF** (harness): the harness passed the v6-format TUF anchor (no issued_at) to a reader with max_anchor_age_s - refused ANCHOR_STALE by design (COLD_START_REFUSED_READ_REJECTED_ANCHOR_STALE) |

### 3.8 Descriptive re-runs after harness fixes (freezes 2 and 3; NOT registered, NOT scored) - `runs/v7/descriptive/`

| part (freeze) | what | outcome |
|---|---|---|
| G2 (freeze 3 code, G2 unchanged since freeze 2) | v7-layout gateway with a v7 TUF anchor (issued_at present), max_anchor_age_s 30 d | loaded and served 5/5 (the freeze-1 control DIFF was the harness's v6-format anchor) |
| G2 | R3's /tmp recipe against the v6 launcher, marker in a world-writable dir | **inconclusive**: the attacker's forge_lock call returned "error" in 5/5 runs (lock unchanged, normal service, no marker) - harness, not diagnosed; the freeze-1 stderr (PermissionError raised by the planted line) remains the only evidence that v6 executes the planted module |
| M2 (freeze 3) | w_top_exp, quarantine OFF, fresh supervisor per run (n = 20) | detected 20/20 (NONFINITE_SCORES), median 189 ms, 0 wrong decisions, 0 missed attacks, unavailable 0.013 |
| desktop v6 contrast fuzz (freeze 1 code) | fuzz_reader_v7 --impl v6, h11/s21 and h13/s22 | 0 and the same 4 fresh-reader P1 cases; 0 strict violations by v6 history readers (see deviation 13: the fuzzer cannot produce R2 M1's precondition) |



### 3.9 End-to-end on PureChain (PC, desktop) - 4/4 as registered: see section 5.1

## 4. Fault model re-run on REAL rows (TRIAGE B5, R9 M1/M2; `runs/v7/harness_v7_M.json`, s28, freeze 1) - 32/35 as registered

Setup: v7 FAULT-TEST IMAGE (launcher BUILD "fault-test": dumpable; a different runtime id), supervisor = child of the
harness, faults written with process_vm_writev into every in-memory copy (<= 16) of the target. Rows: 200 attack +
200 benign rows of the REGISTERED X-IIoTID test split (per-class chronological, split code 2; 8 attack classes),
interleaved, streamed one row per request at ~50 rows/s; reference = the untampered verified detector on the same rows
(reference alarm rate: attack rows 0.945, benign rows 0.000). Each run: a PERSISTENT fault injected at 0, 2 and 4 s
(re-located after each rebuild), 6-s window; n = 20 runs (seeds 7101-7120) per class and per quarantine mode:
quarantine ON = rebuild_limit 2 (the 3rd rebuild quarantines; fresh supervisor per run), OFF = rebuild_limit 1000 /
window 1 s (supervisor reused while RUNNING). Wrong decisions = served decisions that differ from the reference;
missed attacks = attack rows the reference alarms on but the fault-time decision does not. Self-check every 0.25 s
(jittered x 0.5-1.5). The 50-ms "restore" cell was NOT re-run (attacker-timing illustration only; a timing-aware
writer evades a periodic check). s28 load ~4-8 (another user's job).

Targets and values (checked before registering): tau = -2.336970 (float32; its bit 30 is already set, so flipping it
gives ~-1e-38, i.e. FEWER alarms); Duration mean_t 1.43532 and std_t 1.47310 (bit 62 -> NaN); largest-|w| float =
features.8.running_mean[19] = 1.2171 (bit 30 -> NaN); random = a random bit of the first 16 floats of features.0.weight
/ of tau / of mean_t.

| class (n = 20 each) | detected OFF / ON | median time to detect OFF / ON (ms) | wrong decisions OFF / ON (missed attacks) | unavailable fraction OFF / ON |
|---|---|---|---|---|
| weights, random bit | 20 / 20 | 280 / 315 | 9 (6) / 12 (8) | 0.001 / 0.327 |
| weights, top-exponent bit of the largest-|w| float (NaN) | **0 / 20** (OFF: not injected, harness) / 20 | - / 190 | 0 / 0 | 0.000 / 0.411 |
| tau, random bit | 20 / 20 | 547 / 566 | 32 (0; 32 false alarms) / 18 (0; 18) | 0.000 / 0.284 |
| tau, bit 30 (tau -> ~0) | 20 / 20 | 563 / 547 | **0 / 0** | 0.000 / 0.290 |
| mean_t, random bit | 20 / 20 | 432 / 405 | 0 / 0 | 0.000 / 0.314 |
| mean_t, bit 62 (R9 case, NaN) | 20 / 20 | 303 / 271 | **0 / 0** | 0.012 / 0.362 |
| mean_t, bits 62, 44, 35 (R9 3-bit case) | 20 / 20 | 279 / 270 | **0 / 0** | 0.013 / 0.412 |
| std_t, bit 62 (NaN) | 20 / 20 | 298 / 271 | **0 / 0** | 0.013 / 0.378 |
| **v6 contrast: mean_t bit 62 (OFF)** | **0 / 20 detected** | - | **2,104 (all missed attacks; ~105 per run)** | 0 |

Reading:
- **A1 fixed on real rows:** every NaN-producing flip (R9's bit 62 and its 3-bit variant, std_t bit 62, the
  largest-weight exponent bit) is detected 20/20 and serves **0 wrong decisions**: the serving guard refuses the
  non-finite batch (NONFINITE_SCORES; ~1.2 % unavailability per window) and the self-check repairs the fault. The v6
  supervisor on the same fault: never detected (the self-check throws, the monitor "continues") and 2,104 attack rows
  decided benign in 20 x 6 s - R9's code-reading claim (NaN -> all benign) is confirmed on real attack rows.
- **The most damaging finite flip found here is a RANDOM tau bit**, not the top exponent bit: random tau bits caused
  32 / 18 false alarms (sign or high exponent flips), the top exponent bit (tau -> ~0) caused none, because no served
  real attack row scored in (-2.337, 0] (bimodal scores) - DIFF vs the registered [1, 5000] missed attacks
  (PREDICTION). Random weight bits caused 9 / 12 wrong decisions (6 / 8 missed attacks) in 4,554 / 3,301 served rows.
- **Quarantine ON vs OFF:** ON quarantined in every run (20/20 per class) and made the detector unavailable for
  0.28-0.41 of the 6-s window, with wrong decisions only before the 3rd detection; OFF stayed available (<= 1.3 %
  unavailable) and repaired each fault by a rebuild. At ~50 rows/s the exposure per fault is the detection latency
  (median 0.19-0.57 s); at a higher row rate the same latency covers proportionally more rows.
- DIFF M7_w_top_exp_q_off_detected (0/20) measures NO fault: in the reused OFF supervisor the 64-byte pattern was found
  in 17 copies (> 16) and the harness skipped the flip (HARNESS). Descriptive re-run with a fresh supervisor per run:
  part M2 (freeze 3), section 3.8.


## 5. Detector recalibration on the raw stream (POST HOC; TRIAGE C1-C3) - `runs/v7/detector/DETECTOR_V7.md`

**Everything in this section is POST HOC** (decided after the round-6 reviews; not pre-registered; no confirmatory
claim). No model was retrained: the network-only X-IIoTID release is the existing v6 post hoc run (seed 2, weights
15a7dc9d...), the CIC release is the registered run (weights 462d5844... = the v3 bundle's). Scores were recomputed on
s28 in each run's own environment; validation scores are bitwise equal to the runs' saved validation logits and the
previous tau values reproduce exactly.

**Rule** (frozen PROTOCOL_P4 sec. 8, unchanged): tau = k-th smallest float32 validation Normal score, k = ceil(0.99
(n + 1)), alarm iff score > tau. **Rows** (the only change): every RAW validation-period Normal row, occurrence-
weighted (duplicates as often as they occur), conflict rows included at their raw label, no dedup, no test row or test
label. X-IIoTID: n = 79,906 rows (validation period re-derived from the frozen per-class cuts; the test period equals
posthoc/out/period_xiiotid.npy). CIC: n = 27,004 raw benign validation windows (9,092 clean + 17,912 conflict windows;
conflict windows belong to no frozen split, so they were assigned per row by the audit's own 60/20/20 rule, seed 0;
seeds 0-9 give the same tau) - stated deviation: the period / vector split itself is still the frozen one built after
the label cleaning.

| release | stream tau (float32 hex) | previous tau (hex) | raw test stream FPR [95 % cluster CI] | TPR | alarms / site-hour |
|---|---|---|---|---|---|
| X-IIoTID network-only (25 features) | -0.5118145 (0xbf030646) | -0.0158584 (0xbc81e978) | 1.12 % [0.98, 1.27] (previous tau 0.72 %) | 0.894 [0.791, 0.945] (0.894) | 18.9 [16.5, 21.5] per active hour (12.2) |
| CIC IIoT 2025 (registered, random split) | -1.1631961 (0xbf94e39c) | 0.8331241 (0x3f55479f) | 0.92 % [0.29, 1.88] (0.22 %) | 0.839 [0.819, 0.857] (0.822) | 1,253 [395, 2,575] (296) |

Main reading: the previous taus ran BELOW 1 % FPR on the raw validation stream (X-IIoTID network-only 0.584 %, CIC
0.189 %), so the stream rule LOWERS tau and RAISES the false alarms to the 1 % target; it does not lower them.
Secondary (per unique test vector, stream / previous tau): X-IIoTID network-only FPR 1.62 % / 1.03 %, TPR 0.852 /
0.851; CIC FPR 4.42 % / 0.83 %, TPR 0.974 / 0.959. CIC empty windows (69,185 benign, 9,674 attack windows; one
vector) are not alarmed at either tau; counting every conflict window CIC TPR is 0.54 (stream tau) / 0.53.
R1's "1,136 alarms per site-hour" is per-vector FPR x 136,800 windows / hour; on the raw stream the registered CIC
tau gives 296 per site-hour and the stream tau 1,253.

**Per-sub-attack detection, served X-IIoTID network-only release, stream tau (test stream):**

| sub-attack (unseen in training) | detection [95 % CI] | in validation? | test-stream rows | clusters |
|---|---|---|---|---|
| Reconnaissance / fuzzing | 0.0038 [0.000, 0.010] | no | 1,313 | 14 |
| Lateral_movement / TCP Relay | 0.676 [0.561, 0.838] | yes | 1,362 | 13 |
| Weaponization / insider_malcious | 0.711 [0.705, 0.716] | yes | 16,696 | 9 |

The three unseen sub-attacks are 24.9 % of attack rows on the test stream ("mainly unseen" is wrong); detection
0.660 on unseen vs 0.972 on seen rows; crypto-ransomware 0.24 [0.00, 0.43] from 2 clusters. The previous tau gives
practically the same per-sub-attack detection. (R1's "insider predicted as Exfiltration" concerns the multiclass
release, not analysed.)

**CIC device-blocked next to random** (existing scores of the five device-blocked CNN runs; nothing retrained):

| split | unit | macro-F1 | FPR | TPR | alarms / site-hour |
|---|---|---|---|---|---|
| random, 5 seeds | per unique vector | 0.957 | 0.87 % | 0.961 | |
| random, registered release | raw stream, stream tau | | 0.92 % | 0.839 | 1,253 |
| device-blocked, 5 seeds | per unique vector | 0.796 | 1.04 % | 0.771 (0.70-0.82) | |
| device-blocked, 5 seeds | raw stream, per-seed stream tau | | 0.10-0.15 % | 0.58-0.67 (mean 0.627) | 132-205 |

Device-blocked validation-stream FPR ~1 % but test 0.10-0.15 % (13 test devices differ from the 7 validation
devices); every split still draws all benign windows from the one 1-h capture (session confound unresolved).
Exports with the stream tau: `runs/v7/detector/export_xiiotid_netonly_stream/` (manifest sha256 dc694423...) and
`export_cic2025_stream/` (a3636937...); relations: `relations_xiiotid_netonly.json` (105 of 162 relations kept - every
removed one uses a host-log feature) and `relations_cic2025.json` (copy of v5). Caveats: scores differ by up to ~2e-5
across torch / CPU builds (no test-stream decision changed on the desktop); model_id unchanged (previous-tau and
stream-tau releases differ only in manifest hash); CIC tau target is per raw window, i.e. ~1,368 alarms / hour at a
38-device site - a deployable target would be set in alarms per site-hour.

### 5.1 The two stream-calibrated releases, registered and served (registered cells PC7_*, freeze 1; 4/4)

Registry: ModelRegistryV6 at **0x9bEf1cd6a1a89aeA86782B34681D04e0C30e0439** on PureChain (chain id 900520900520),
approver-set epoch 0, k = 2 of n = 3 (v6 test keys, `chain/.secrets/v6_keys.json`, never printed or copied).
Record: `runs/v7/purechain_v7_releases.json` (manifest hashes, tracks, signed EIP-712 digests, the two 65-byte
signatures each, signer addresses, tx hash / block / gas, runtime ids, end-to-end results).

| release | gateway id (own track) | manifest sha256 (served bundle) | registerSigned tx | block | gas | approver signers |
|---|---|---|---|---|---|---|
| X-IIoTID network-only, stream tau 0xbf030646 | p4v7-xiiotid_netonly-1796398890 | 32c8718e7d4d7428bba6bdce5d682e73959271dba81ed9357edfe9c7ee1bab7b | 0x75f887dee617f2fee66fc9bcf8bafd702c1eeaa560ef921ed5df0fed7271537e | 2,003,159 | 416,534 | 0xc98A1fE2..., 0xe09402CF... |
| CIC IIoT 2025, stream tau 0xbf94e39c | p4v7-cic2025-1796398902 | ba3f593ef51e22b453a5709b16d81ef28132c3fb1e7fb14c685cf7d2fb31cd33 | 0x89ebd7937329313dbfaa69d25cf5acc804e53a5e17716b525cfbe74137a513e3 | 2,003,169 | 416,578 | 0xc98A1fE2..., 0xe09402CF... |

(The served bundle manifest differs from the detector export manifest because the v6/v7 bundle format adds the
approver-signed runtime id of the desktop gateway, the model-code hashes, the extractor descriptor, the relations hash
and the policy.) **End-to-end serve check** (each): a v7 gateway on the desktop (Windows 11, Python 3.14) with the
clique-mode ledger reader against PureChain (anchor runs/v6/anchor_purechain_v6.json, max_anchor_age_s 30 days,
heartbeat transaction every 5 s, 5 sent, 0 errors) verified the record (seals, proofs, 2 signatures) and loaded the
release in ~3 s (load code OK, state RUNNING); it served 200 REAL test rows (100 attack, 100 benign, from the
registered test split; `runs/v7/detector/e2e_rows_*.npz`, made on s28 by detector_rows_v7.py) and every served
decision equalled the decision of the same verified bundle computed offline. On these 200-row samples (per unique
test vector, NOT the stream): X-IIoTID network-only TPR 0.86, FPR 0.01; CIC TPR 0.99, FPR 0.06 - illustration only,
the stream metrics are in section 5. The blinded smoke had registered two smoke releases (own tracks of smoke gateway
ids) on the same registry before the freeze (stated).

## 6. UQ amendment (TRIAGE B7; POST HOC) - pointer

Full text: `uq/RESULTS_UQ_V7.md`; pre-stated entries appended to `uq/DEVIATIONS.md` BEFORE computing (D12-D15,
2026-12-04 12:12Z; D16 written after seeing the outputs and labelled so); scripts `uq/u2_bandwidth_v7.py`,
`uq/u1_offsets_v7.py`; outputs `uq/out/u2_bandwidth_v7.json`, `uq/out/u1_offsets_v7.json`. UQ_PLAN.md and RESULTS_UQ.md
are unchanged.

- Bandwidth per chain regime (MB/day per gateway, reader min-max): 1 block/s burst (freeze-2 W window, our
  heartbeat): 280.8 [280.0-281.6] / 222.9 [220.9-224.4] / 21.80 [21.45-22.38] at 1 / 10 / 60 s; no-heartbeat stall
  (freeze-1 W window): 38.88 / 3.89 / 2.57 [2.03-3.19] - the stall regime is not a cheaper mode (the head is stale
  throughout). Range over both regimes: [38.9, 281.6] / [3.89, 224.4] / [2.03, 22.38]. The old 10-s U2 interval
  [225.9, 229.4] contains none of the three measured readers. TUF unchanged: 1,116 B per read.
- Held-out (leave-one-interval-out) model check, now reported next to the intervals: +9,155 B (+282 %) at 1 s,
  -32,506 B (-126 %; a NEGATIVE prediction, -6,708 B) at 10 s, +4,566 B (+30 %) at 60 s; regime-B coefficients on the
  stall counters -23 / -23 / -81 %. The model extrapolations to other block rates and the crossover claim are
  withdrawn.
- Availability: every U1 interval rests on 5 measured runs per offset set (2-s reads, refused-connection outages);
  a new offset falls inside the measured min-max with probability 4/6; the U1 interval widths mostly reflect the
  Monte Carlo error of a 10,000-day mean (D16, post hoc).

## 7. Deviations (every one; attribution by the rule written into EXPECTED_V7.json before the runs)

| # | phase | what | attribution | consequence |
|---|---|---|---|---|
| 1 | development | fix code for A1-A4, A9, A10 drafted before the regression tests; tests then run on v6 first (failing) before any v7 code executed | process (stated) | reported in section 1 |
| 2 | development | NEW reader flaw found by the lying-node worker: truncated header batch -> one sealer + lying node = confirmed fork head (v6 and v7) | **system** (found in development) | fixed before the freeze (`_fetch` exact batch), regression test, mutants V82/V83, cells K7_A11 |
| 3 | development | first v7 Linux test refused for the wrong reason: /proc/self/environ read AFTER PR_SET_DUMPABLE 0 is unreadable (root-owned) | **system** | launcher reads the exec environment before PR_SET_DUMPABLE 0 |
| 4 | development | clean-boot control refused UNLOCKED_NATIVE (C.UTF-8 locale file not in the lock: the lock was recorded with another environment) | **system** (provisioning) | provision_v7 records the lock with the service environment |
| 5 | blinded smoke | secure-path rule refused every symlink (own mode 0777) | **system** | launch_v7 ignores a symlink's own mode (owner + target checked) |
| 6 | blinded smoke | s28 venv not a secure path (group-writable tree, 775 ancestors); copied venv carried old .pyc source paths (audit hook refused a linecache open) | **deployment requirement** (system rule 2: a requirement the deployment must meet) | secure venv copy ~/certus/paper4/v7/venv (go-w, recompiled), chmod 755 ancestors, harness root out of /tmp; stated as a limit (section 8) |
| 7 | blinded smoke | rebuild_limit 100000 outside the policy range; per-run relaunch made M ~3.6 h | harness | q_off = 1000 / window 1 s, q_off reuses the running supervisor |
| 8 | blinded smoke | forge.exe vanished from the scratchpad | environment | restored from the verified archive (sha256 equal) |
| 9 | freeze 1, s28 | first s28 start had an incomplete sync (frozen files outside chain/*.py missing; check DIFFERENT) | operations | killed after ~1 min (no cell executed, no result file), re-synced (check equal), restarted on the same freeze |
| 10 | freeze 1, G7 control | v6-format TUF anchor (no issued_at) given to an age-bounded v7 reader -> ANCHOR_STALE | harness | DIFF, not re-scored; descriptive re-run G2 on freeze 2 |
| 11 | freeze 1, G7 A5 v6 contrast | marker in a directory uid 1000 cannot write; the planted line ran and its PermissionError aborted the boot | harness | DIFF, not re-scored; descriptive re-run G2 on freeze 2 |
| 12 | freeze 1, F7 | 4 fresh-reader P1 cases in 1 of 6 runs: mix-and-match of genuine records with a hidden revocation (fresh-gateway limit) | prediction (oracle class) | DIFF, not re-scored; same 4 cases on the v6 reader (descriptive contrast) |
| 13 | freeze 1, F7 power | lock-step history readers switch to the newest manifest at once, so the fuzzer never produces R2 M1's precondition | harness design (stated) | A3 covered by K7_A3 directly |
| 14 | freeze 1, PC smoke | the blinded PC smoke registered two smoke releases on the PureChain registry | operations (stated) | they remain on chain (own tracks of smoke ids) |
| 15 | POST HOC | detector recalibration, UQ amendment | post hoc (labelled) | never confirmatory |
| 16 | freeze 1, M7 | w_top_exp q_off: the reused supervisor held 17 copies of the 64-byte pattern (> 16) -> no fault injected (0/20 "detected") | harness (reuse change after the smoke) | DIFF, not re-scored; M2 (freeze 3) with a fresh supervisor: 20/20 |
| 17 | freeze 1, M7 | tau bit-30 flip (tau -> ~0): 0 missed attacks (registered [1, 5000]) in both quarantine modes - no served real attack row scored in (-2.337, 0] | prediction | DIFF (2 cells), not re-scored |
| 18 | freezes 2 / 3 | descriptive G2 A5 v6 re-run: forge_lock attacker call "error" 5/5 | harness (not diagnosed) | inconclusive, reported |


## 8. Limits that remain (measured or stated)

1. **Same-account attacker (T5)** still wins everything except the code files and live memory: it reads (steals) the
   supervisor MAC key, the alert key and the plant key (v7 layout: readable, no longer replaceable), forges alerts that
   the sink accepts, kills the supervisor, rebinds the plant socket and impersonates it with validly signed heartbeats
   (cells G7_A7_*). Privilege separation (keys held by another uid / a signer agent) was not built (scope).
2. **Pre-check code execution**: a preloaded constructor or code admitted by a forged lock RUNS before any refusal;
   v7 catches the unsetenv and the env-block scrub variants, but a constructor that also patches the in-process
   checks (or unmaps itself) is not stopped - only an out-of-process measurement (root-owned launcher, IMA) would.
3. **Trust root**: still the EPOCH-0 approver set named by a provisioned, self-signed anchor; v7 bounds its AGE
   (`max_anchor_age_s`), it does not authenticate the provisioning channel; "fewer than k keys of every approver set
   from epoch 0 on" must hold.
4. **Secure path inside a user namespace**: host-root-owned paths appear as overflowuid and are trusted by the v7
   check (stated). The s28 deployment needed a secure copy of the venv (the original venv tree was group-writable).
5. **Fault model**: faults are injected by the parent into a dumpable fault-test IMAGE (the production image is
   non-dumpable from its first action, so it cannot be fault-injected this way); Rowhammer / glitching of native code
   pages and of the page cache is outside the self-check; a timing-aware writer evades the periodic check (the 50-ms
   "restore" cell is an attacker-timing illustration only and was not re-run).
6. **Fresh-gateway rollback within expiry, sealer majority, online TUF keys, bearer signatures**: unchanged from v6.
7. **Yama**: the same-account memory denials of v6 are attributable to Yama ptrace_scope 1 as much as to
   non-dumpability (Yama could not be changed without root; reported, not separated).
8. **Detector**: POST HOC; network-only X-IIoTID release is blind to fuzzing; CIC binary detection remains confounded
   with the capture session; see DETECTOR_V7.md.

## 9. Totals (score_v7.py; `runs/v7/tables_v7.md`, `runs/v7/score_v7.json`)

- **94 registered cells: 88 observed as registered, 6 different, 0 not observed.**
- **Confirmatory (rule coded in score_v7.py): 57, of which 52 matched.**
  Confirmatory DIFFs: G7_A7_control_v7_layout_boots_and_loads, G7_A5_v6_contrast_attacker_tmp_tree_forged_lock, M7_w_top_exp_q_off_detected, M7_tau_exp_q_off_missed_attacks_total, M7_tau_exp_q_on_missed_attacks_total - three harness defects (G7 control anchor format, G7 A5 v6
  marker location, M7 w_top_exp q_off not injected) and two prediction errors (tau bit 30 caused no missed attack).
  The sixth DIFF, F7_strict_oracle_no_violation, was known-before-freeze (not confirmatory) - prediction (oracle class).
- No SYSTEM deviation after freeze 1: every system fix (truncated batch, environ order, lock environment, symlink mode)
  was made in development before the freeze; freezes 2 and 3 changed harness code only (descriptive parts).

| class | cells | match | diff | missing | confirmatory | confirmatory matched |
|---|---|---|---|---|---|---|
| contrast | 10 | 9 | 1 | 0 | 3 | 2 |
| control | 19 | 18 | 1 | 0 | 11 | 10 |
| limit | 5 | 3 | 2 | 0 | 5 | 3 |
| measurement | 5 | 5 | 0 | 0 | 4 | 4 |
| protection | 55 | 53 | 2 | 0 | 34 | 33 |

| freeze | file (sha256) | RFC 3161 (UTC, freetsa) | why | parts run on it |
|---|---|---|---|---|
| 1 | FROZEN_V7_freeze1.txt (3f35d3a5...891a2d) | 15:41:18, serial 0x0B0CF6E0 | initial (after blinded smokes) | every registered part: PC, K, T, GW, F, LN, MUT, V (desktop), G, M (s28) |
| 2 | FROZEN_V7_freeze2.txt (c0046239...76ebc81) | 17:11:23, serial 0x0B0D9F76 | harness: descriptive part G2 | - (G2 ran from the freeze-3 directory; its code is unchanged since freeze 2) |
| 3 | FROZEN_V7_freeze3.txt (0d90f24c...e37ab6) | 17:56:09, serial 0x0B0DE799 | harness: descriptive part M2 | G2, M2 (descriptive) |

OTS: each freeze submitted to 4 calendars (`.ots`; `.ots.bak` = cp -p copies for later Bitcoin upgrades); every RFC 3161
reply verified with `openssl ts -verify` against runs/v7/tsa/cacert.pem + tsa.crt.

## 10. What the manuscript must not claim (v7; adds to RESULTS_V6 section 15)

- That a same-account attacker is contained: it steals every key, forges alerts the sink accepts and impersonates the
  supervisor (kill + rebind + signed heartbeats) undetected; v7 only stops it from REPLACING keys / configuration
  and from changing the build. Report T5 as near-total compromise except the code files.
- That pre-check code cannot tamper: preloaded constructors and code admitted by a forged lock RUN first; v7 detects
  the two tested hiding variants, not a constructor that patches the checks themselves.
- That the anchor is authenticated by its signatures, or that trust is not rooted in epoch-0 keys: v7 adds an age
  bound only.
- That the self-check "detects every fault": it detects faults in the HASHED objects of the alarm path; native code
  and the page cache are outside; a timing-aware transient writer evades it; quarantine converts repeated faults
  into unavailability.
- That the fault results describe a production gateway: they come from a dumpable fault-test IMAGE (the production
  image is non-dumpable from its first action), faults written by the parent.
- That the read-only-code check holds on any deployment: it requires a secure path (root / installer owned, no
  group or world write up to "/"); the s28 venv had to be copied and fixed; inside a user namespace host-root paths
  are trusted as overflowuid.
- That the ledger and TUF revocation semantics differ after a rotation: v7 uses ONE rule (push channel = current set
  only); and not that an old-set revocation is lost - it acts through the registry read.
- That the v6 reader / fuzz evidence was complete: v6 had the A->B->A rollback (confirmed empirically in v7's
  contrast cells), the re-anchor replay and the truncated-batch confirmation bypass (found by the v7 lying-node
  work); none was visible to the v6 fuzz oracle.
- Detector (POST HOC): that stream recalibration lowered false alarms (it raised them to the 1 % target on both
  releases); that the network-only release detects fuzzing (0.4 %); that CIC binary detection is free of the capture-
  session confound; any stream number as pre-registered.
- UQ: the old U2 bandwidth intervals ([226, 229] MB/day etc.) or the bandwidth-model extrapolations / crossover.

## 11. Reproduction

    # development (known before the freeze)
    ANVIL=<anvil> python -m pytest tests/test_regression_v7.py tests/test_reader_guards_v7.py tests/test_lyingnode_v7.py tests/test_gateway_v7.py -q -rxX
    python -m pytest tests/test_regression_v7_linux.py -q -rxX                        (s28, Linux)
    # pre-registration + freeze (runs/v7/scripts/freeze_v7.sh N)
    python expected_v7.py ; python frozen_v7.py freeze FROZEN_V7_freezeN.txt
    python <scratchpad>/ots_tool/ots_stamp.py runs/v7/FROZEN_V7_freezeN.txt
    openssl ts -query -data runs/v7/FROZEN_V7_freezeN.txt -no_nonce -sha512 -cert -out X.tsq
    curl -H "Content-Type: application/timestamp-query" --data-binary @X.tsq https://freetsa.org/tsr -o X.tsr
    openssl ts -verify -in X.tsr -queryfile X.tsq -CAfile runs/v7/tsa/cacert.pem -untrusted runs/v7/tsa/tsa.crt
    # registered runs
    runs/v7/scripts/run_desktop_v7.sh     (harness_v7b PC; harness_v7k K T GW F LN MUT V)
    runs/v7/scripts/run_s28_v7.sh         (harness_v7s G M; s28, venv ~/certus/paper4/v7/venv = secure copy)
    python score_v7.py > runs/v7/tables_v7.md
    # POST HOC (not registered)
    detector: chain/detector_score_s28_v7.py (s28), detector_stream_v7.py scores|analyze|tables, detector_export_v7.py build|verify, detector_rows_v7.py (s28)
    UQ: python -I uq/u2_bandwidth_v7.py ; python -I uq/u1_offsets_v7.py
No git operation; no AI attribution.

## 12. Status, copies and keys

- Desktop result files: runs/v7/harness_v7_{PC,K,T,GW,F,LN,MUT,V}.json, fuzz_reader_v7_h*_s*.json,
  lyingnode_s3*_v{6,7}.json, mutation_reader_v7.{json,md}, verif/, purechain_v7_releases.json, logs/.
- s28 result files copied with scp -p to runs/v7/s28/{run,run_f3}/ (+ logs) and cp -p to runs/v7/ (G, M) /
  runs/v7/descriptive/ (G2, M2); sha256 of the 11 copies equal the s28 originals (runs/v7/s28/sha256_*.txt).
- **Keys.** No new keys were created on the desktop (the PureChain registrations used the existing v6 test keys in
  chain/.secrets/v6_keys.json, never printed, never copied to s28). On s28 every v7 key copy (test-gateway supervisor /
  alert / plant keys, local TUF signing and TLS keys, smoke roots, Linux regression-test kits) was deleted through the
  namespace root at 18:14 UTC; the search `find ~ /tmp` for key files (excluding venv / site-packages) found no v7
  key; its single hit, /home/s28/.config/atfa/purechain.key, is not a file of this work and was not touched.
- Detector worker files on s28 (~/certus/paper4/v7/detector: scoring script, conflict inputs, score files) hold no
  keys and were kept.


