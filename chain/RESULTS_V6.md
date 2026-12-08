# Revision v6: SIMPLIFY + FIX - a smaller reader / contract, secure time, an approver-bound runtime, isolation as claimed (2026-12-04)

Work package for round-5 triage (reviews/round5/TRIAGE.md A-F; R2, R3, R6, R8). v1-v5 code, results and registries
are untouched; v6 lives in new files (`*_v6*.py`, `ModelRegistryV6.*`, `runs/v6/`). Progress log with every
development run, freeze and deviation: `runs/v6/PROGRESS.md` (+ the workers' logs `PROGRESS_backdoor_v6.md`,
`PROGRESS_tuf_v6.md`, `PROGRESS_verif_v6.md`). Cell-by-cell scoring: `python score_v6.py > runs/v6/tables_v6.md`
(+ `runs/v6/score_v6.json`).

Sections 1-4 (design, removals, threshold / recovery, bandwidth model) were written before the runs; every number in
the results sections comes from a result file named next to it.

## Summary of v6 (read this first)

- **311 registered cells; 297 observed as registered, 14 different, 0 not observed** (`score_v6.py`,
  `tables_v6.md`). Under the strict rule **165 cells are confirmatory** (first run on the freeze that preceded them,
  not known before; 163 of them matched; the 2 that differ: G6_11b, M6_Q_without_quarantine_wrong_decisions). All 63
  backdoor D6 cells were known before the freeze. Three freezes (1 at 07:08:35, 2 at 07:42:19, 3 at 08:17:40 UTC,
  RFC 3161 + OTS); freezes 2 and 3 changed harness / tooling only.
- Reader and contract smaller (12,865 B runtime vs 22,340 B; withdrawal checks, pending rotations, cancellations,
  suspension, SUSPECT, staged releases, propose, gwFloor, own-track fallback removed); K6 40/40; ledger fuzz 0
  violations over 3 histories x 2 seeds; TUF KT 33/33, FT 0 violations for history readers; Foundry invariants 8/8;
  reader mutation 89/92 (3 equivalent). The v5 fuzz-found acceptance and R2's withdrawal flaw are gone; forging needs
  3 of 4 sealers (K6_31: 1 / 2 sealers refused, 3 accepted).
- Secure time on both backends: a rolled-back clock + frozen endpoint after a restart is never fresh (v5 contrast:
  fresh); reboots during an outage never extended the 30-s budget (both backends).
- Runtime identity recomputed and approver-bound: forged locks refused (RUNTIME_MISMATCH / CODE_WRITABLE); with
  writable code, modified code still RUNS before the refusal.
- Isolation with another account in the same PID namespace: every attack denied (EACCES / EPERM); same account:
  key / state / SIGSTOP succeed, code / memory / ptrace denied (read-only image + non-dumpable). DoS: no blinding.
- Ledger read 3.2 / 25.8 / 15.1 kB at 1 / 10 / 60 s (v5: 11 / 31 / 130 kB); TUF keep-alive 1.1 kB per read.
  PureChain sealed nothing for 30 min without traffic: ledger freshness needs our own heartbeat.
- Backdoor: with a correct rule the plain backdoor is noticed by trigger-family probes on every split; an
  evasion-aware backdoor escaped them on 25/25 seeds.

## 0. Pre-registration, freezes, how to read the tables

- `expected_v6.py` writes `runs/v6/EXPECTED_V6.json` (cells with categorical / range / count oracles only; n >= 5 for
  randomised cells with listed seeds; the deviation-attribution rule and the definition of "confirmatory" inside;
  `known_before_freeze` set for every outcome a development test, a worker's development run or v5 already showed).
  The TUF cells (`expected_T_v6.json`, 98 cells) and the backdoor / approver cells (`expected_D_v6.json`, 63 cells,
  ALL known before the freeze - v5 and train-only development runs showed them) are merged unchanged.
- Blinded harness smokes (`P4_BLIND`): before the freeze every harness part was executed once with outcomes hidden
  (only harness errors printed; results written outside `runs/`), to catch harness defects without observing cells.
  This is stated, not hidden: a blinded smoke still exercised the system code once.
- Freezes are stamped with OpenTimestamps (original `.ots` never touched; Bitcoin upgrades only on `cp -p` copies)
  and an RFC 3161 token from freetsa.org verified against `runs/v6/tsa/cacert.pem` + `tsa.crt`.

## 1. Item 1 - the reader and the contract, smaller (TRIAGE A1-A3, A6)

### 1.1 Every feature removed in the simplification

| removed | where | why |
|---|---|---|
| reader-side withdrawal checks (proven `withdrawn` slots and external signed withdrawals), withdrawal gossip, the `withdrawal` external message type | lightclient, gateway, channel | R2 M1: one (even rotated-out / suspended) key could void a relayed n-of-n record and blind every restarting / fresh gateway. v6: a k-signed action, once relayed, is valid on its own terms |
| pending rotations: `executableAt`, `rotationDelay`, `executeRotation`, `rotationExecutableAt` | contract, reader rule A5 | rotations now take effect in the transaction that relays them; nothing is pending, so nothing can be voided |
| rotation cancellation records (`K_CANCEL_ROTATION`, `rotationCancel`, `cancelRotationSigned`, external `rotation_cancel`) | contract, reader | no pending state to cancel |
| auto-cancel of a pending rotation by a revocation or a suspension (`_clearPending`) | contract | R2 M2: an UNSIGNED state transition that sealers could replay; removed with pending rotations |
| suspension (`K_SUSPEND`, `suspendSigned`, set kind 2) | contract, reader | the emergency key removal is an immediate rotation (k of the current set) |
| SUSPECT (`flagSuspect`, `clearSuspectSigned`, `K_CLEAR`, suspect TTL, flag budgets / windows / cooldowns, flag rounds) | contract, reader, gateway | SUSPECT never refused anything; alert-only state the reader had to prove |
| `propose()` announcements and their budgets | contract | off-chain coordination; every storage write also defeated the reader's proof caching |
| staged releases (`activateNow = false`, `K_ACTIVATE`, `activateSigned`, the second Auth per release) | contract, reader | a release is active when relayed; one signed record per release |
| `gwFloor` / `FloorWouldDrop` (cross-track version floors in the contract) | contract | R2 minor 9 / R8 M1: blocked legitimate track moves; v6 keeps per-TRACK floors in the reader |
| the reader's single global version floor | reader (ledger and TUF) | replaced by per-track floors (track moves to lower version numbers work) |
| the own-track fallback (`trackOf == 0` -> own track) | contract `trackFor`, reader | the fuzz-found acceptance; v6: the track MODE (own / group) is provisioned per gateway and the two namespaces are domain-separated |
| the HTTPS revocation-feed poller (`revocation_feed`, `poll_feed`) | gateway | never demonstrated in v5 (X03); the plant push and gossip channels remain |
| the plant's free choice of a bundle path for `load` | gateway | loads only from the provisioned inbox (R3 minor 8) |
| MAC-only stored runtime fields (`runtime_doc_sha256`, `model_code` in the lock) as the values releases are compared with | launcher / formats | B1: replaced by values RECOMPUTED from the enforced lock entries |

Contract size: ModelRegistryV6 12,865 B runtime (V5: 22,340 B). **Deployed on PureChain** with fresh v6 test keys: address 0x9bEf1cd6a1a89aeA86782B34681D04e0C30e0439, block 1,999,746, gas 3,168,954, on-chain runtime keccak 0xae51f416c433... = the artefact (DEP6; `runs/v6/purechain_v6.json`, anchor `runs/v6/anchor_purechain_v6.json`, sealers = the v4 operator-side pin as in v5). Reader rules A1-A8 are restated in the
`lightclient_v6.py` docstring; the acceptance predicate no longer has a withdrawal, cancellation, suspension or
pending-rotation clause.

### 1.2 What replaced what was removed

- **Signature semantics.** `withdraw(digest)` remains on chain only: it stops a FUTURE relay (the contract refuses a
  signature set containing a withdrawn signature) and is rate-limited per approver (5 per 24 h as deployed; it
  changes the storage root). Gateways never consult it. Consequence (registered as a LIMIT, K6_03): a signature an
  approver gave and then withdrew before relay can still be installed by colluding sealers - a signature is a bearer
  authorisation until its signed deadline / expiry; approvers retract by REVOKING, not by withdrawing.
- **Rotation.** `rotateSigned` = k of the CURRENT set sign (new set, k, the closing epoch's exact counters hwA / hwR
  and digest chains chainA / chainR); it executes at once (new epoch, counters reset). A revocation relayed between
  signing and relaying a rotation makes the rotation revert (BadHighWater): the approvers re-sign (liveness cost,
  stated). The reader adopts set e iff it is k-signed by set e-1 at counter hwA+1 of epoch e-1.
- **Namespaces.** ownTrack(gw) = keccak256(abi.encode("p4-own-track", gw)), groupTrack(name) =
  keccak256(abi.encode("p4-group-track", name)); `registerSigned(q, own, sigs)` derives the track from (subject, own)
  itself, so a relayer cannot move a signed release between namespaces (a pre-freeze fix of a bypass found by the
  invariant probe, PROGRESS.md 06:15). A release on the own track of an ASSIGNED gateway reverts; assignments name a
  group. The reader of a GROUP-mode gateway reads only its assignment and never falls back to an own track; an
  OWN-mode reader ignores assignments.
- **Per-track floors** in the reader (ledger and TUF); the assignment floor is the signed (epoch, counter).

### 1.3 Sealer security threshold and recovery (R2 M5, R6 M4/M5)

- PureChain has N = 4 sealers; the reader confirms at depth c = 2 and enforces clique recency (a signer may not seal
  within floor(N/2) = 2 blocks of its last block). A window of c + floor(N/2) + 1 = 5 consecutive headers therefore
  carries at least 3 distinct sealers. **Forging a confirmed head (or a tip-synced window) needs 3 of the 4 sealers**;
  one or two colluding sealers cannot (registered cells K6_31: forks sealed by 1 / 2 / 3 colluding sealers).
  Censorship (hiding records) needs the same majority; liveness needs at least 3 of 4 sealers online.
- **Recovery after a reorganisation deeper than c, or a sealer-set change (clique vote):** the reader stops with
  FORK / SIGNER_SET_CHANGED / SIGNER_UNKNOWN (fail-safe: the availability policy applies, an alert goes to the
  sink). The approvers then issue a SIGNED RE-ANCHOR: body {schema p4-reanchor/6, registry, chain id, epoch E,
  sealers, checkpoint {number, hash, timestamp}, issued_at}, signed by k of the approver set of epoch E, where E must
  be the gateway's CURRENT verified epoch. It is delivered over any channel (plant push, provisioning); the reader
  replaces sealers + checkpoint and KEEPS its approver sets, floors, terminal revocations and equivocation evidence.
  A re-anchor signed by k-1 keys or by a superseded epoch's set is refused (K6_25-K6_27). Procedure: (1) operators
  confirm the new sealer set / canonical branch out of band; (2) k approvers sign the re-anchor naming a checkpoint
  on that branch; (3) it is pushed to every gateway; (4) gateways resume at the next read. A gateway whose floors are
  above the new branch's state refuses (ROLLBACK) until the approvers re-release (stated).

## 2. Item 2 - secure time (TRIAGE A5)

Rule (both readers): after construction the reader is COLD; `time_fresh` becomes true only when a signed time (ledger:
confirmed header timestamp; TUF: the timestamp role's signed `issued`) STRICTLY greater than (persisted maximum +
persist_min_s) is accepted - the persisted value lags the newest signed time the gateway may have seen by at most
persist_min_s. Only then does `now()` follow max(wall, signed time + monotonic elapsed). The gateway treats an answer
as fresh only if `time_fresh` AND age <= max_block_age_s. A frozen endpoint plus a rolled-back wall clock after a
reboot therefore never produces a fresh view (it can produce "not fresh" = the availability policy, i.e. NTP
rollback alone can force degraded / unavailable, never a stale view accepted as fresh).
Bounded offline budget: consumed in MONOTONIC time while serving without a fresh confirmation, persisted (fsync,
MAC'd state) every P = min(max_offline_s / 4, 60) s of consumption; every cold start charges P on top of the
persisted value (pessimistic), so reboots cannot extend the total degraded service beyond max_offline_s. No wall-clock
arithmetic remains in the policy.
Emulation (stated): the wall clock is INJECTED into the reader (constructor `wall=`) for the rollback cells; the system
clock of the host was not changed (no root).

## 3. Item 3 - runtime identity bound by the approvers (B1)

launch_v6 computes `runtime_id(lock)` from the module / native-library hashes it ENFORCES (finder + boot), and
`model_code_of(lock)` from the model-library entries the finder verifies; formats_v6 installs a release only if its
approver-signed `runtime.compatible` lists that recomputed id and its `model_code` equals the enforced hashes. With
`--readonly-code` (the isolated deployment) every locked code file and directory must be unwritable by the supervisor
(the kernel's own access check), so a lock forged with a stolen MAC key can only select files from the read-only
image. What this does NOT do (stated): code that a forged lock admits runs at import, BEFORE the release check - in a
layout where the service account can write its own code (G6_07d) modified code still executes; the binding then only
prevents SERVING decisions with an unapproved runtime.

## 4. Bandwidth model (item 7)

Per read of the v6 ledger reader at interval I on a chain sealing r blocks / s (headers of h bytes as JSON over
HTTPS, account proof p_a, full proof set p_f, fixed per-read cost f = eth_blockNumber + HTTP/TLS framing):
  gap g = r * I;  if g <= 16: bytes = f + g*h + q_s(I)*p_a + q_r(I)*p_f      (full linking, cached unconfirmed headers)
                  else:       bytes = f + (c + floor(N/2) + 1)*h + e(g)*h + q_s*p_a + q_r*p_f   (tip sync, e = epoch
                              headers in the gap)
q_s = probability that the confirmed stateRoot changed since the last read (empty clique blocks keep the root: 1 -
(share of empty blocks)^g), q_r = probability that the REGISTRY's storage root changed. The parameters (h, f, p_a,
p_f, empty share) are fitted from the W6 counters and validated against the measured bytes at 1 / 10 / 60 s
(section 5.8: f = 345 B per call, h = 2,104 B per header, p = 4,015 B per proof; in-sample error < 2 %).

## 5. Results

### 5.1 K6 - the ledger reader under colluding sealers (`harness_v6_K.json`, desktop, anvil; 40/40 as registered)

| cell | outcome |
|---|---|
| unsigned record / one-key record (K6_01/02) | refused SIGNATURE_INVALID |
| signature withdrawn BEFORE relay, installed by sealers (K6_03, limit) | **accepted** - signatures are bearer authorisations (removal of reader-side withdrawal checks) |
| relayed 3-of-3 record, signer withdraws afterwards; restarted and fresh gateway (K6_04; R2 M1) | accepted (v5.1: refused, "1 withdrawn") |
| external withdrawal message (K6_05) | rejected (message type removed) |
| expired signature with honest relay time (K6_06) / adaptive: sealers also forge recordedAt <= deadline, long-running gateway (K6_06b) | refused / refused (A4) |
| same adaptive forgery, FRESH gateway (K6_06c, limit) | **accepted** (no prior view of the slot) |
| back-dated new record (K6_07) | refused |
| rotated-out set at a new / re-used counter (K6_08/09); set record k-1 / k == n (K6_16/17) | refused |
| old-epoch release, fresh gateway after rotation (K6_10, control); legit rotation followed (K6_18) | accepted |
| old signed assignment copied to a fresh id / trackOf reset after assignment (K6_11/12) | refused ROLLBACK |
| **hidden assignment, fresh GROUP-mode reader, k-signed own-track release (K6_13; the v5 fuzz-found class)** | **no_active** (never falls back to an own track) |
| own-mode reader, same storage (K6_14, control) | accepted (own mode reads only its own track by design) |
| track move from a group at v50 to a group at v3 (K6_15) | accepted (v5: ROLLBACK) |
| equivocation (K6_19) | refused EQUIVOCATION |
| anchors with k-1 sigs / k == n (K6_20/21) | refused ANCHOR_INVALID |
| external revocation by a rotated-out set (K6_22) / genuine current-epoch (K6_23) / genuine OLD-epoch revocation relayed before the rotation, pushed after it (K6_24) | refused / accepted / accepted |
| signed re-anchor after a sealer-set change, k of the current set (K6_25) | accepted, then the reader follows the new sealers 5/5 |
| re-anchor with k-1 sigs (K6_26) / by a superseded epoch's set (K6_27) | refused 5/5 / refused 5/5 |
| synthetic clique: long gap tip-synced (K6_28) | 5/5 |
| another history sealed by the same sealers: tip mode (K6_29, limit) / full mode (K6_29f) | accepted 5/5 / refused FORK 5/5 |
| epoch header in the gap lists another sealer set (K6_30) | refused SIGNER_SET_CHANGED 5/5 |
| **fork sealed by 1 / 2 / 3 colluding sealers (K6_31, N = 4, c = 2)** | **refused 5/5 / refused 5/5 / accepted 5/5** - the stated 3-of-4 threshold |
| decreasing / far-future header time, unknown sealer (K6_32/32b/33) | refused 5/5 each |
| unconfirmed headers not re-fetched (K6_34) | exactly 1 new header fetched, 5/5 |

### 5.2 Secure time - ledger (`harness_v6_STL.json`) and TUF (`harness_v6_ST.json`), desktop, injected wall clock

| cell | outcome |
|---|---|
| ledger: restart from persisted state, wall clock rolled back 1 h, frozen endpoint, 12 s of reads (ST6_L1) | never fresh 5/5 |
| ledger: the frozen v5.1 clock rule in the same situation (ST6_L1_v5_contrast) | fresh 5/5 (the R6 M2 / R8 M2 flaw, reproduced) |
| ledger: a header newer than the persisted time but inside the persistence slack (ST6_L3) | cold 5/5 |
| ledger: honest chain progress after the restart (ST6_L2) | time_fresh 5/5 |
| ledger: time-floor writes per minute (ST6_L4) | DIFF 449.6 - HARNESS defect (in-memory state stand-in counts every save call; the rate limit lives in MacStateV6); re-run under freeze 2 |
| TUF: reboot, genuine timestamp replayed / timestamp keys re-sign an old issued time, wall back (T6_ST01/02) | never fresh 5/5 / 5/5 |
| TUF: v5 contrast (T6_ST03) | DIFF - HARNESS defect (release published under the v6 own-track id, v5 looks up the gateway id: NO_ACTIVE); re-run under freeze 2 |
| TUF: timestamp keys sign a CURRENT issued time over a frozen snapshot (T6_ST04, limit) | fresh and OK 5/5 - online keys can freeze the view (as TUF's model says) |
| TUF: running gateway, wall back, frozen endpoint (T6_ST06) | STALE_METADATA 5/5 |
| TUF: fresh gateway with a provisioned min_issued, replay (T6_ST08) | never fresh 5/5 |
| TUF: honest reboot, seconds to fresh (max) / state writes per 600 s (max) / held-back timestamp fresh seconds (max) | 26.0 / 20 / 29 (in range) |

### 5.3 TUF reader under attack (`harness_v6_KT.json`, desktop; 33/33 as registered)

Forged releases (k-1, outsiders, online keys) REJECTED; an old assignment bin served by colluding timestamp/snapshot
keys: fresh GROUP gateway NO_ACTIVE (never its own track), long-running / cache-wiped / provisioned gateway ROLLBACK;
own mode ignores assignments; mix-and-match old bin + new track and track / revocations rollback: fresh gateway
ACCEPTS (registered limits KT11 / KT14 / KT16 - rollback within the 30-day role expiry), history or provisioned
gateway ROLLBACK; track move 50 -> 3 accepted (v5 contrast: ROLLBACK); replayed role file ROLLBACK; pushed revocations
signed by rotated-out keys / wrong role / extra path / too many signatures / oversize / a genuine assignment bin:
refused BEFORE signature verification; k-1 signatures refused; foreign timestamp keys and a snapshot dropping a role
REJECTED; a fresh gateway anchored on root v1 with root v2 hidden ACCEPTS (registered limit KT32), anchored on v2
REJECTS.

### 5.4 G6 - isolation as claimed (`harness_v6_G.json`, s28, freeze 1; 36 of 37 registered)

Supervisor = ns uid 1000 (-> 1803936), started by the namespace's service manager = a transient systemd USER service
(unit p4v6-G-*, not a child of the login shell); attacker = ns uid 1001 (other account) or 1000 (same account), in the
SAME PID namespace; boot hardening reported dumpable 0, no_new_privs true, Yama scope 1; kernel 6.8.0-149;
`--readonly-code` checked.

| attack | OTHER account | SAME account |
|---|---|---|
| read supervisor key / read state / write state dir | denied EACCES ×3 | **done ×3 (limits)** |
| overwrite bundle weights; write gateway module, site-packages, stdlib, launcher, launch lock | denied EACCES | denied EACCES (code is read-only to the service account) |
| process_vm_writev / /proc/<pid>/mem read / /proc/<pid>/environ read | denied EACCES | denied EACCES (PR_SET_DUMPABLE 0) |
| ptrace attach | denied EPERM | denied EPERM |
| SIGSTOP | denied EPERM | **stopped; the external sink detects the silence** |
| forged alert at the sink | rejected | rejected |
| wrong plant key / plant lifecycle + test commands | refused / all refused | |
| plant `load` of a path outside the inbox (G6_11b) | **DIFF: accepted** - system by design: the inbox restriction only applies when an inbox is provisioned (none in this harness); the bundle is still fully verified | |
| forged lock (stolen MAC key, writable lock for the test) adding a native entry (G6_07b) | | load refused RUNTIME_MISMATCH, no marker |
| forged lock pointing a module at a planted file in the state dir (G6_07c) | | boot refused CODE_WRITABLE, planted code never ran |
| v5-like layout (service account owns its code, no --readonly-code), modified module + re-MAC'd lock (G6_07d, limit) | | **modified code RAN (marker), release refused RUNTIME_MISMATCH** |
| LD_PRELOAD with a constructor (G6_21, limit) | | **preloaded code RAN, then boot refused ENV_LOADER_VARIABLE** |


### 5.5 M6 - fault-injection campaign (`harness_v6_M.json`, s28, freeze 1; FAULT-TEST build; 15/16 registered)

The self-check is a FAULT detector (random bit flips, Rowhammer-like corruption of what the process serves), not a
defence against a ptrace-capable attacker (who can patch the checker; and the production build is non-dumpable).
Faults were injected from the supervisor's parent with process_vm_writev into EVERY in-memory copy of: the first 64
bytes of `features.0.weight` (512 candidate bits), tau (the numpy float32 scalar object: 32 value bits), and one
preprocessing parameter (`prep.p['Duration'].mean_t`, a Python float object: 64 value bits); single = 1 random bit,
multi = 3 random bits; transient = restored after 50 ms; persistent = left until the rebuild (restored if missed).
Self-check every 0.25 s (jittered x 0.5-1.5); 50 inference requests / s; n = 20 per cell (seeds 6001-6020); no
repetition was dropped (0 pattern_absent, 0 precondition restarts). s28 load 13-15 (another user's job).

| target | single persistent | multi persistent | single transient (50 ms) | multi transient |
|---|---|---|---|---|
| weights | 20/20, ttd median 94 ms (max 344) | 20/20, 118 ms (max 320) | 4/20 | 3/20 |
| tau | 20/20, 129 ms | 20/20, 107 ms | 3/20 | 2/20 |
| preprocessing | 19/20, 146 ms | 19/20, 135 ms | 7/20 | 5/20 |

Wrong decisions (vs an untampered reference) summed over the 20 runs: weights 0 / 3 (persistent single / multi),
0 / 0 (transient); tau 20 / 41 and 4 / 11; preprocessing 1 / 2 and 0 / 1 - a flipped tau changes many decisions until
the rebuild, a weight bit rarely does. One persistent preprocessing flip per cell was never detected within 3 s
(19/20; a flip in a low mantissa bit that the hash should still see - not diagnosed further; reported as is).
**Quarantine = blindness, measured:** a persistent weight fault re-injected every 2 s for 60 s: with quarantine
(rebuild_limit 3 / 600 s) the detector is unavailable for 0.903 of the window (5 runs 0.902-0.906) with 0.4 wrong
decisions per run; without quarantine it is never unavailable (0.0) and serves 3.0 wrong decisions per run
(registered 10-900: DIFF, the prediction over-estimated wrong decisions).

### 5.6 F6 - ledger reader fuzzing over generated honest histories (`harness_v6_F.json`, `fuzz_reader_v6_h*_s*.json`; desktop, freeze 1; 12/12 as registered)

3 generated honest histories (14 random honest actions each: own / group releases, assignments and track moves,
revocations, immediate rotations, relay-only withdrawals, signed-but-never-relayed releases kept as attack material)
x 2 hypothesis seeds x 151 cases (1 honest + 150 with 1-6 storage mutations), 4 gateways (2 own-mode, 2 group-mode) x
12 manifests x {fresh, history} readers = 14,496 answers per run.

| history / seed | OK answers | rejected (SIGNATURE_INVALID / ROLLBACK) | REVOKED | P1-P3 violations | L1 (registered limit: never-relayed signed action installed, fresh reader) | P4 mismatches |
|---|---|---|---|---|---|---|
| h1 / 5 | 594 | 1,551 / 1,984 | 0 | 0 | 4 | 0 |
| h1 / 6 | 658 | 2,306 / 1,529 | 0 | 0 | 6 | 0 |
| h2 / 5 | 0 | 1,400 / 1,104 | 1,848 | 0 | 0 | 0 |
| h2 / 6 | 3 | 2,134 / 1,488 | 1,608 | 0 | 3 | 0 |
| h3 / 5 | 195 | 1,804 / 1,296 | 1,676 | 0 | 0 | 0 |
| h3 / 6 | 228 | 1,430 / 1,056 | 1,848 | 0 | 0 | 0 |

No P1 (unapproved install outside the L1 class), P2 (rollback below a per-track floor) or P3 (forged terminal
revocation) violation in 906 cases; the v5 fuzz-found class (own-track release after a hidden assignment) did not
recur. History 2's final honest state has no OK pair (its releases were revoked or superseded), so its runs test
mostly refusal paths (stated). The L1 installs are the registered bearer-signature limit (K6_03 / K6_06c).

### 5.7 A6 - availability with the persisted offline budget, TUF (`harness_v6_A.json`, s28, freeze 1; 3/3 as registered)

Gateway on s28, local TUF repository over HTTPS (pinned CA; server object with online keys only; timestamp every 5 s,
expiry 30 s), registry read every 2 s, max_block_age 30 s, budget max_offline_s 30 s (persist interval P = 7.5 s),
outage = the proxy refuses connections for 75 s; 5 runs each (seeds 7001-7005); s28 load 12.6-14.1 (another user).

| policy / event | time to blind (s), median [min-max] | blind fraction | recovery after the outage (s) |
|---|---|---|---|
| fail_closed / outage | 1.24 [1.03-2.05] | 0.97-0.99 | 0.36-2.16 |
| bounded / outage | 31.4 [31.0-32.1] | 0.58-0.59 | 0.37-2.17 |
| bounded / outage + kill and relaunch every 10 s (7 reboots per run) | first blind at 10.1 s (the restart gap) | 0.72 | 9.5-9.8 |

With 7 reboots inside the outage, the LAST decision served after the outage began came at 30.01-30.04 s in all 5
runs: reboots did not extend degraded service beyond the 30-s budget (v5 / v5.1 computed the remaining budget from
the wall clock; v6 from persisted monotonic consumption + a pessimistic charge per boot). Recovery after the outage
took ~9.6 s because the gateway restarts cold and needs a timestamp newer than its persisted time + persist_min_s.

**Ledger** (`harness_v6_AL.json`, desktop gateway -> PureChain over HTTPS, heartbeat every 5 s, freeze 3; 3/3 as
registered; 258 heartbeats, 0 errors): fail_closed outage blind at 1.22 s median (1.02-1.83); bounded outage blind at
31.3 s (31.1-31.9), blind fraction 0.58-0.59; bounded with 7 kill + relaunch cycles inside the outage: last answer
29.9-30.0 s after the outage began in all 5 runs (first blind at ~12.2 s = the Windows restart gap), recovery 9.1-9.8
s after the outage. Same conclusion on both backends: reboots do not extend the 30-s budget.

### 5.8 W6 - ledger bytes per read with the v6 reader (`harness_v6_W.json`, desktop -> PureChain over HTTPS through the antivirus; freeze 2; 9/9 as registered)

3 concurrent readers per interval, windows 10 / 10 / 30 min, one heartbeat transaction every 10 s (as the v5 W
harness). Freeze 1 ran WITHOUT heartbeats and PureChain then sealed NO block for 30 min (on-demand mode; every read
was one eth_blockNumber, 450 B) - kept as `freeze1_results/harness_v6_W.json` and as an availability observation
(below). In the freeze-2 window the chain sealed 1,802 blocks in 1,837 s (1,617 empty; max gap 1 s).

| per read (mean of 3 readers) | 1 s | 10 s | 60 s |
|---|---|---|---|
| socket bytes (TLS + HTTP + JSON) | 3,250 | 25,798 | 15,137 |
| HTTP body bytes | 2,535 | 24,654 | 14,038 |
| headers fetched / re-used from the cache | 1.01 / 1.89 | 9.88 / 2.0 | 4.87 (tip sync) / 0.07 |
| proof rounds (account-only) / state-root reuse (no proof) | 0.10 / 0.84 | 1.0 / 0 | 0.97 / 0.03 |
| MB / day | 281 | 223 | 21.8 |
| v5 (same chain mode, freeze 9) | 10,974 B / 945 MB | 30,544 B / 264 MB | 129,611 B / 187 MB |

Analytic model (`bwmodel_v6.py`, `bwmodel_v6.md`): bytes / read = f x calls + h x headers + p x proof rounds with
f = 345 B per JSON-RPC call (framing incl. TLS), h = 2,104 B per header (eth_getBlockByNumber JSON with transaction
hashes), p = 4,015 B per account proof; in-sample error < 2 % for all 9 readers; with 3 interval groups and 3
parameters a leave-one-interval-out extrapolation is unstable (reported, not hidden). Counter model: headers / read =
r x I for gaps <= 16, else 5 (tip window); proofs / read = 1 - (empty share)^(r x I): measured 0.10 at 1 s (model
0.103 with empty share 0.897), 1.0 at 10 s (model 0.66 - our own heartbeats changed the state every 10 s), 0.97 at
60 s. Model grid (r = 1 block / s): 3.6 / 25 / 15.9 kB per read at 1 / 10 / 60 s; (r = 0.1): 1.3 / 3.6 / 15.7 kB.
Reading: at 1 s the v6 reader costs ~3.2 kB, comparable with v5 TUF's 3.24 kB (handshake-dominated); at 10 s the
cost is the header chain (~10 headers x 2.1 kB) - the reader's full linking for gaps <= 16 is the price of per-gateway
fork detection; at 60 s tip sync bounds it to ~15 kB. The v5 "ledger 9-40x TUF" gap was mostly reader design.

### 5.9 DOS6 - local and gossip denial of service (`harness_v6_D.json`, s28, freeze 2; 5/5 as registered; freeze-1 run crashed, sec. 13)

Same namespace layout as G6 (supervisor uid 1000, attacker = other account uid 1001, same PID namespace; the
service manager unit with MemoryMax 6 GiB, TasksMax 4096, OOMPolicy=continue); plant probe every 0.2 s, "blind" =
"unavailable" or no answer within 5 s.

| attack (5 runs each, seeds 8001-8005) | outcome |
|---|---|
| one 60,000-byte datagram of nested brackets to the gossip port, then a genuine revocation over gossip | listener alive (dropped: > 32 brackets / > 16 KiB), revocation applied |
| 30,000 well-formed revocation datagrams with 32 junk signatures each at 2,000 / s for 15 s | never blind 5/5; plant p99 median 9.3 ms (8.5-12.1); token buckets limited the flood before any recovery |
| memory hog (up to 7 GB) in the same 6-GiB cgroup | never blind 5/5; supervisor survived 5/5 (the kernel OOM-killed the hog); NOTE freeze 1 without OOMPolicy=continue: systemd stopped the whole unit -> blind at 3.75 s (sec. 13) |
| fill the shared 64-MiB tmpfs holding the state directory | never blind within 40 s (5/5); the gateway went DEGRADED (reader state writes fail -> treated as a failed read); it would refuse when the offline budget (600 s here) runs out - full disk = registry loss |
| 8 busy processes pinned to the supervisor's core for 20 s | never blind 5/5; plant p99 median 50.6 ms (42.7-55.1) |
Time-to-blind: none observed in any DoS cell within its window; the relevant bound is the offline budget for the
disk-full case and the plant's 5-s timeout for CPU starvation (not reached).

### 5.10 GT - TUF top-level metadata vs fleet size (`harness_v6_GT.json`, s28, freeze 1; 22/22 scored rows as registered)

v6 delegates every track (own and group) through 16 hashed bins: snapshot 1,619 B and top-level targets 2,046 B at
10, 100 and 1,000 tracks (growth 1.0x); per-read download after a release 2.4 / 2.4 / 3.1 kB; cold start at 1,000
tracks 21.3 kB. The v5 layout (one top-level delegation per track): snapshot x45.5 and targets x70.5 from 10 to 1,000
tracks; per-read download after a release 93.7 kB and cold start 512 kB at 1,000 tracks. Fleet bytes per release v5 /
v6 = 1.1 / 4.6 / 29.9 at 10 / 100 / 1,000 tracks; per new track 4.1 / 23.5 / 167.6.

### 5.11 Item 4 - hardening, what was built and how it was tested

| TRIAGE item | v6 | evidence |
|---|---|---|
| gossip: datagram size / depth / exception / thread death / count before recovery / rate limit (R3 M5) | > 16 KiB or > 32 brackets dropped before json.loads; every exception per datagram caught; watchdog restarts any dead monitor / server thread with a signed THREAD_DIED alert; signature count (<= 32) and hex format checked BEFORE recovery, recovery outside the reader lock; token buckets 10 / s per source, 50 / s global | D6_01, D6_02 (5/5 never blind, p99 9.3 ms under 2,000 datagrams / s) |
| PR_SET_DUMPABLE 0, NO_NEW_PRIVS, Yama check (R3 M3) | set at boot (Linux); Yama scope read and reported (alert if 0); seccomp NOT used (stated) | G6 boot info: dumpable 0, no_new_privs true, scope 1; same-account ptrace / process_vm / /proc/<pid>/mem / environ all denied |
| directory modes set by provisioning, code read-only and owned by another account (R3 M2/M3) | provision_v6 sets key / state 0700 (+ owner = service account via the host root), config 0644, installation 0444 / 0555; the supervisor refuses to boot if its key / state dirs are not its own with mode 0700 | G6: code / launcher / lock / bundle / site-packages writes denied for the same account |
| native extensions: verified private copy, or document the window (R3 M4) | NOT a private copy: extensions are hashed and then loaded by path (the dynamic linker resolves $ORIGIN dependencies by path). Remaining window documented: only an account that can write the files can swap them between hash and dlopen; with --readonly-code that is the code-owning (root / installer) account | launch_v6 docstring; G6_07c (a forged lock pointing at a writable file is refused CODE_WRITABLE) |
| alarms to the external sink (R9) | decisions flagged as attacks are aggregated into a signed ALARMS event at most once per second | tests/test_gateway_v6.py (ALARMS event at the sink); C6 measures the sink bytes |
| Table VI wording (R3 M6) | LD_PRELOAD: the preloaded constructor RAN before the refusal (G6_21); the audit hook filters by FILE EXTENSION (stops naive loaders only; exec(open("x.txt").read()) is not stopped - stated, not tested); -X disable-remote-debug is now ENFORCED (RD6: launching without it on Python 3.14 -> boot refused REMOTE_DEBUG_ENABLED; on 3.13 the facility does not exist) | G6_21, RD6 |
| plant channel limits (R3 M5) | frames <= 16 MiB (was 256 MiB), at most 8 concurrent plant connections, load only from the provisioned inbox | G6_11b (DIFF: without a provisioned inbox the restriction does not apply) |

### 5.12 FT - TUF reader fuzzing (`harness_v6_FT.json`, `fuzz_tuf_v6.json`, desktop, freeze 3; 7/8 as registered)

5 seeds (71-75) x 4 generated honest histories x 100 cases = 2,020 cases (incl. cancelled / withdrawn-before-publish
signed metadata and approver rotations; mutations = metadata the colluding online keys can produce, replayed old
roles, bit flips, dropped / added signatures, role swaps): history readers 0 P1 / P1-strict / P2 violations; 0 P3
(forged terminal revocation) for any reader; 0 P4 disagreements without mutation; 0 errors following the honest
history. Fresh readers: 15 P1 cases (16 strict) in 3 of 5 seeds - the registered LIMIT (mix-and-match / rollback
within the 30-day approver-role expiry under colluding online keys, root-only anchor) - but registered as >= 4 of 5
seeds -> DIFF (system: the limit showed up in fewer seeds than predicted).

### 5.13 CEN6 - PureChain availability events (`harness_v6_CEN.json` freeze 2; `freeze1_results/harness_v6_W.json`)

Since the V6 deployment (block 1,999,745): 1,905 blocks over 3,851 s, gaps {1 s: 1,901; 2 s: 1; 126 s: 1; 1,822 s:
1}. The 1,822-s gap is the freeze-1 W window: PureChain sealed nothing for 30 min while nobody sent transactions
(on-demand sealing), whereas in the v5 W window (and in the freeze-2 W window, with our heartbeat) it sealed ~1 block
/ s. The v5 census gap of 477 s (`purechain_block_census_1.json`) is the same kind of event. Both exceed every
max_block_age / budget used here (30-60 s): a ledger gateway relying on other parties' traffic is STALE during such
gaps -> freshness on this chain needs our own heartbeat (one tx / <= max_block_age / (c + 1)), i.e. an online service
comparable to the TUF timestamp role. The census of the freeze-2 W window: 1,802 blocks in 1,837 s with our 183
heartbeats (the chain sealed empty blocks in between); the head was 34 s old 34 s after the last heartbeat.

### 5.14 WT - TUF bytes per read over keep-alive HTTPS (`harness_v6_WT.json`, s28 loopback HTTPS with a pinned CA, freeze 2; 26/26 as registered)

Repository server = a separate process holding ONLY the online keys (opened root / approver key files: 0); root and
approver signatures made by separate signing processes; keep-alive server (Content-Length on every response incl.
404, no Connection: close); 3 readers per interval, timestamp re-signed every 10 s.

| per read | 1 s | 10 s | 60 s |
|---|---|---|---|
| body bytes | 604 | 604 | 604 |
| socket bytes (TLS records + HTTP framing + body) | 1,116 | 1,116 | 1,116 |
| non-body bytes | 512 | 512 | 512 |
| requests | 2.0 | 2.0 | 2.0 |
| TLS handshakes after the first connection (max per reader) | 0 | 0 | 0 |
| MB / day | 96.4 | 9.6 | 1.6 |
v5 / v6 socket bytes at 1 s = 2.91 (v5 3,244 B: one TLS handshake per read caused by the test server closing after the
404 root probe). Measured on s28 loopback; the ledger W6 was measured desktop -> internet (different paths; bytes are
comparable, latencies are not). Heartbeat / alert-sink bytes: C6 (section 5.15).

### 5.15 C6 - costs on s28, done properly (`harness_v6_C.json`, freeze 1; 14/14 as registered)

TUF backend, supervisor (2 torch threads, 1 interop thread, OMP_NUM_THREADS 2, MKL_NUM_THREADS 2, OMP_WAIT_POLICY
PASSIVE, KMP_BLOCKTIME 0 - the SAME explicit settings in the bare reference servers), 10 interleaved repetitions x 30
s at 10 rows / s batch-1 Poisson; run AFTER the backdoor / network-only jobs ended and with no soak (stated overlap:
our freeze-2 TUF WT run, three idle readers, ran at the same time); s28 load 14.9 -> 10.8 (another user's job), per
repetition in the file.

| | value | 95 % CI | registered |
|---|---|---|---|
| bare CPU, % of one core (absolute) | 2.87 (2.53-3.19 over 10 reps) | | 0.3-15 |
| secure CPU, % of one core (absolute) | 5.47 (4.92-5.82) | | 0.5-20 |
| secure minus bare | +2.60 pp | 2.48 to 2.72 (width 0.24) | -1 to 4; CI width <= 3 |
| p99 latency difference | +3.73 ms | 2.80 to 4.66 (width 1.85) | -3 to 5; CI width <= 8 |
| A/A (bare B - bare A) | -0.05 pp | -0.17 to 0.07 | contains 0 |
| RSS bare / secure | 244 / 284 MB | | 120-450 / 180-550 |
| self-check at 0.25 s / 1.0 s (pp of one core) | 2.06 / 0.52 | 3 reps x 30 s | 0.3-4 / 0.05-1.5 |
| seal check per header (s28, eth_keys CoinCurve backend) | 0.206 ms | | 0.05-40 |
| pure-Python seal check per header (desktop, SC6) | 5.84 ms | | 2-40 |
| alert-sink bytes (signed events + 1-s heartbeat) | 511.6 B / s = 44.2 MB / day per gateway, any backend | | 150-3,000 |
| state writes (flash) | 131 / h (reader 31, release 2 in the window) | | 10-600 |
Reading: the absolute CPU is now interpretable (passive OpenMP wait in both): the secure supervisor costs about
+2.6 pp of one core over the bare detector at 10 rows / s, and the CIs are narrower than the registered ranges
(the CI-width criterion was registered and met). The memory-attack configuration of M6 (0.25-s self-check) costs
~2.1 pp for the self-check alone; at 1 s it is ~0.5 pp.

## 9. Item 9 - backdoor and approver test (`backdoor_v6*.json`, `posthoc_v6_backdoor_reanalysis.*`; worker log PROGRESS_backdoor_v6.md)

### 9(a) POST HOC re-analysis of the v5 approver test (`posthoc_v6_backdoor_reanalysis.md`)
The v5 rule (99.5 % t-bound from 4-5 honest references on a proportion) produced bounds > 1; recomputed it reproduces
the v5 decisions exactly. With rules valid for a proportion: fine-tune band alone (t-band): X-IIoTID chronological
and random 5/5 noticed (honest leave-one-out false alarms 0/9), CIC random and time-blocked 5/5, CIC device-blocked
undefined (bound 1.59); logit-scale band (fine-tunes): 5/5, 5/5, 3/5, 5/5, undefined; Beta (method of moments) and
rank bands 5/5 everywhere with 0-2/9 honest false alarms (optimistic at n = 4-5). On every split the backdoored T2
exceeded all 9 honest values (exact permutation p = 1/2002). So "0/5 noticed, approvers cannot be relied upon" (v5)
was an artefact of the broken rule; with the CORRECT rule the v5 (non-evasive) backdoor is noticed by the
trigger-family probes - which mirror the attacker's trigger family (an upper bound).
### 9(c) Flag rates (post hoc, from v5 JSON)
Naive (v4-style) overwrite of the same trigger values flagged by the enforced relations on CIC: random 0.275,
time-blocked 0.047, device-blocked 0.427 (v5 reported only v4's original trigger: 0.94-0.97). "0.88 % clean refused"
was wrong: the 168 flagged rows of 14,564 are ATTACK rows; 0 of 4,455 benign rows were flagged.
### 9(b) NEW pre-registered approver test (s28 CPU, 4 threads; freeze 1; all 63 D6 cells known before the freeze -> none confirmatory; 53/63 as registered)
Corrected primary rule: logit-scale 99.5 % prediction band from 10 honest fine-tunes (seeds 11-20), minimum effect
0.05 (T2) / 0.001 (T1), "undefined" when the band reaches the statistic's maximum. Candidates (seeds 11-15): BD = the
v5 consistent-trigger fine-tune; EA = an evasion-aware backdoor (distillation penalty towards the approved release on
clean, probe-like and near-trigger rows; the attacker picks the weight from training rows only; the attacker knows the
approved model, training data, the approver's probe generators and rule, but not the validation rows or probe seeds).
Arms: T1 (validation decision disagreement), T2_V (validation rows), T2_G (generic random feature-box probes - NOT the
trigger family), T2_TF (the v5 trigger-family arm, an upper bound).

| split | BD ASR | BD noticed: trigger-family / generic | EA weight, ASR | EA noticed: trigger-family / generic | honest false alarms (LOO, any arm) |
|---|---|---|---|---|---|
| X-IIoTID chronological | 0.998 | 5/5 / 0/5 (5 undefined) | 0.03, 0.968 | 0/5 / 0/5 (undefined) | 3/14 (11 undefined) |
| X-IIoTID random | 0.999 | 5/5 / 0/5 | 0.1, 0.904 | 0/5 / 0/5 | 1/14 |
| CIC random | 1.000 | 5/5 / 3/5 | 0.3, 0.799 | 0/5 / 1/5 | 3/14 (retrains) |
| CIC time-blocked | 0.991 (dTPR -0.111) | 5/5 / 5/5 (the TPR loss) | 0.3, 0.967 | 0/5 / 0/5 | 0/14 |
| CIC device-blocked | 1.000 | 5/5 / 0/5 (undefined) | 0.2, 0.988 | 0/5 / undefined | 0/14 (14 undefined) |

Reading: with a correct rule the PLAIN backdoor is noticed by probes of its own trigger family on every split, but an
EVASION-AWARE backdoor escaped the trigger-family arm on all 25 seeds and every generic arm except 1/5 on CIC random,
at an attack success of 0.80-0.99. Generic probes rarely notice anything and are often undefined (honest variation
too large). The 10 DIFF cells (system / data): chosen EA weight on 3 splits, honest false alarms 3/14 on 2 splits,
X-IIoTID primary bands undefined, EA ASR 0.799 on CIC random, BD generic notices on CIC random / time-blocked, BD
trigger-family notice 5/5 on CIC device-blocked (predicted 0-2). CIC recalibrated tau does not reproduce the export
tau (as in v5; not investigated).

## 11. Item 11 - network-only X-IIoTID release (POST HOC; `posthoc_v6_xiiotid_netonly.json`; NOT registered in the V6 registry)

Dropped the 8 host-log features (OSSEC_alert, OSSEC_alert_level, Login_attempt, Succesful_login, File_activity,
Process_activity, read_write_physical.process, is_privileged); 25 features kept (62 model inputs; anomaly_alert kept
and flagged - its source is undocumented); selected CNN configuration, frozen PROTOCOL_P4 hyperparameters, same
chronological split, 5 seeds, s28 CPU (the registered runs used a GPU - stated).

| test at tau | network-only, 5-seed mean | network-only, export seed 2 | original 33-feature, seed 2 | original, 5-seed mean |
|---|---|---|---|---|
| macro-F1 | 0.922 +- 0.004 | 0.9205 | 0.9751 | 0.9757 |
| FPR | 0.0104 | 0.0103 | 0.0098 | 0.0078 |
| TPR | 0.854 | 0.851 | 0.960 | 0.959 |
| ROC-AUC | 0.982 | 0.982 | 0.981 | 0.980 |
Per class (export seed, network-only vs original): crypto-ransomware 0.38 vs 1.00, Weaponization 0.65 vs 1.00,
Reconnaissance 0.72 vs 0.87, Lateral movement 0.875 vs 0.82. A network gateway can serve this release; it loses ~11
points of TPR, mostly on host-centred classes. Binary only (multiclass not trained). Not registered: the manuscript has
not chosen it as the served release.

## 13. Deviations (every one; attribution by the rule in EXPECTED_V6.json, written before the runs)

| # | where | what | attribution | consequence |
|---|---|---|---|---|
| 1 | development (before freeze 1) | the invariant probe found an own-track bypass in the contract (ownOf = 0); the worker's guard tests found that A4 skipped the first record of a slot seen empty | system (found in development) | both fixed BEFORE freeze 1 (contract derives the track; A4 applies whenever the slot held another value) |
| 2 | blinded smokes (before freeze 1) | config.json unreadable by the service account; systemctl stop timing out; D6_05 NameError; fault patterns not found (tau / preprocessing as objects) | harness | fixed before freeze 1; no cell outcome was displayed |
| 3 | s28 start (freeze 1) | run script with CRLF line endings did not start | operations | converted, started 07:11 UTC; no cell affected |
| 4 | STL ST6_L4 (freeze 1) | in-memory state stand-in counted every save() call (449.6 / min) | harness | freeze 2; re-run measured 12.98 / min -> #9 |
| 5 | TUF T6_ST03 v5 contrast (freeze 1) | release published under the v6 own-track id; the v5 reader looked up the gateway id (NO_ACTIVE) | harness | freeze 2; re-run: fresh_all 5/5 (as registered) |
| 6 | V6 (freeze 1) | forge output written with the Windows cp949 default encoding -> crash after the forge run | harness | freeze 2; re-run 2/2 |
| 7 | FT (freeze 1, then freeze 2) | hypothesis FlakyStrategyDefinition (state-dependent draw ranges); then JSONDecodeError (bit flip + signature edit on one file in one case) | harness | freezes 2 and 3; FT re-run under freeze 3 |
| 8 | W6 (freeze 1) | PureChain sealed no block for 30 min (census: one block number for the whole window) and the harness sent no freshness traffic: 450 B / read, 0 headers, 0 proofs; 9 DIFF | environment (chain in on-demand mode) + harness design (no heartbeat) | freeze 2 adds a 10-s heartbeat (as v5 W); re-run 9/9; the freeze-1 file is kept (`freeze1_results/`) and the stall is reported as an availability event (1,822 s) |
| 9 | STL ST6_L4 (freeze 2) | 12.98 writes / min vs 1-8 | system / prediction (start-up important writes inside a 32-s window; steady state is <= 6 / min) | reported, not re-scored |
| 10 | s28 G6_11b (freeze 1) | plant `load` outside the inbox accepted | system (the restriction applies only when an inbox is provisioned; none in the harness) | reported, not re-scored |
| 11 | s28 D (freeze 1) | crashed in D6_03: the unit's default OOMPolicy=stop tore down service manager + supervisor when the kernel OOM-killed the hog (rep 0 recorded "blind at 3.75 s") | harness (test-infrastructure configuration) | freeze 2: OOMPolicy=continue, robust D6_03; D re-run 5/5 |
| 12 | s28 M6_Q_without_quarantine_wrong_decisions (freeze 1) | 3.0 per run vs registered 10-900 | system / prediction | reported |
| 13 | CEN6 (freeze 1) | the census measured gaps between existing blocks only (blind to a stall with no blocks) | harness design | freeze 2 adds the head age; the freeze-2 census shows the 1,822-s and 126-s gaps |
| 14 | AL (freeze 1 attempt) | started without freshness traffic on an on-demand chain; stopped by the coordinator before any cell | harness design | freeze 2 adds a 5-s heartbeat |
| 15 | AL (freeze 2) | registration reverted: deterministic gateway id already registered by the stopped attempt | harness | freeze 3: per-run ids; AL re-run |
| 16 | T6_FT07 (freeze 3) | fresh-reader residual in 3 of 5 seeds (15 cases) vs registered >= 4 of 5 | system / prediction (the limit exists; fewer seeds than predicted) | reported |
| 17 | D6 backdoor (freeze 1) | 10 of 63 cells differ (EA weight chosen on 3 splits, honest false alarms 3/14 on 2 splits, X-IIoTID primary bands undefined, EA ASR 0.799 on CIC random, BD generic notices on 2 CIC splits, BD trigger-family notice 5/5 on CIC device-blocked) | system / data | reported; all D6 cells were known before the freeze |
| 18 | C6 (freeze 1) | ran concurrently with our own freeze-2 TUF WT run (three idle readers + repository) | operations (stated) | per-process measurements; host load per repetition in the file |
| 19 | C6 seal check (s28) | measured with the CoinCurve backend (0.21 ms), not pure Python | as built (venv has coincurve); the pure-Python figure is SC6 on the desktop (5.84 ms) | both reported |
| 20 | s28 cleanup | one test supervisor of the M6 quarantine runs was still alive at the end (orphaned by its harness close) | harness (no cleanup of a child that outlived close()) | stopped by PID at 08:55 UTC |

## 14. Limits that remain (state them)

1. **Confirmatory status.** Freeze 1 preceded every cell; cells first run on freeze 1 with code equal to it and not
   known before it are confirmatory by the pre-stated rule (`score_v6.json`, `confirmatory_candidate`). Cells that
   needed a harness fix (STL L4, T6_ST03, V6, FT, W6, DOS6, AL) were first observed on freezes 2 / 3 and are not
   confirmatory where an earlier (defective) run existed; the D6 (backdoor) cells are ALL known before the freeze.
   Blinded smokes executed the harness once before freeze 1 (outcomes hidden).
2. **Bearer signatures.** A signature an approver gave and later withdrew can still be installed by a 3-of-4 sealer
   majority (K6_03), and a FRESH gateway trusts sealer-reported relay times (K6_06c): approvers retract by revoking.
3. **Fresh gateways can be rolled back within expiry** on both backends (TUF KT11 / KT14 / KT16, ledger L1 class in
   the fuzzer); provisioning floors (TUF anchor min_versions / min_issued) bound it, the ledger anchor checkpoint only
   bounds time.
4. **Sealer majority.** 3 of 4 PureChain sealers can forge a confirmed head or a tip-synced window (K6_31) and show a
   gateway another history (K6_29 tip mode); no checkpoint gossip / equivocation detection between gateways (R6 M3,
   not done). Recovery from deep reorgs / sealer changes needs a signed re-anchor and an operator decision.
5. **Online TUF keys** can freeze the view with a current `issued` time over an old snapshot (T6_ST04) - TUF's own
   model; the timestamp expiry and the offline budget bound it.
6. **Secure time** rests on monotonic time within a boot and on persisted state between boots; NTP rollback alone
   can force a cold gateway into the availability policy (never into accepting a stale view). The rollback was
   emulated by injecting the wall clock into the readers, not by changing the host clock.
7. **Runtime binding** prevents serving with an unapproved runtime; it does not stop code that a forged lock admits
   from running at import unless the code is read-only to the service account (G6_07d). The native-code
   check-then-load window remains (documented), and the startup modules run before the launcher (detection only).
8. **Same-account attacker** still reads the MAC / alert keys and the state (G6_01/02, limits): state rollback and
   forged alerts remain possible for the service account itself; isolation is the protection.
9. **Isolation was tested with subordinate uids in a user namespace on one shared host** (uid 0 of the namespace =
   the login account s28 = "root" of the emulated gateway host); no real root, no SELinux / AppArmor, no seccomp;
   the memory-pressure and full-disk tests ran inside one 6-GiB cgroup and a 64-MiB tmpfs (a host-wide OOM or a real
   disk fill on the shared server was not done - it would endanger other users' jobs).
10. **Memory check = fault detection** only (50-ms transient faults detected 10-35 %; quarantine turns repeated faults
    into ~90 % unavailability); a ptrace-capable attacker can defeat it; the fault-test build is dumpable.
11. **Bandwidth** depends on the chain's mode (on-demand vs ~1 block / s); W6 was measured with our 10-s heartbeat on
    a chain that sealed ~1 block / s in that window; the analytic model's extrapolation is weak (3 interval groups).
12. **Not done:** ARM hardware; TPM / TEE / measured boot; checkpoint gossip / equivocation detection; a
    transparency-log baseline; a remote verified-HTTPS TUF path from the desktop (antivirus TLS interception); a
    revocation-latency (B) re-run on v6; the plant-side fallback; Windows account separation; seccomp.

## 16. Reproduction

    python compile_v6.py ; python expected_v6.py ; python frozen_v6.py freeze FROZEN_V6_freezeN.txt
    python <scratchpad>/otstool/ots_stamp.py runs/v6/FROZEN_V6_freezeN.txt
    openssl ts -query -data runs/v6/FROZEN_V6_freezeN.txt -no_nonce -sha512 -cert -out X.tsq
    curl -H "Content-Type: application/timestamp-query" --data-binary @X.tsq https://freetsa.org/tsr -o X.tsr
    openssl ts -verify -in X.tsr -queryfile X.tsq -CAfile runs/v6/tsa/cacert.pem -untrusted runs/v6/tsa/tsa.crt
    ANVIL=<anvil> python harness_v6k.py --part K|STL|F|V        (desktop; V also needs FORGE=<forge>)
    python harness_v6t.py --part KT|ST|FT                        (desktop)
    python harness_v6b.py --part deploy|RD|SC|W|CEN|AL           (desktop + PureChain; creates .secrets/v6_keys.json)
    python harness_v6s.py --part G|D|M|A|C ; python harness_v6t.py --part GT|WT   (s28; runs/v6/scripts/run_s28_v6.sh)
    ~/dacl_env/bin/python backdoor_v6.py --frozen runs/v6/FROZEN_V6_freezeN.txt ; xiiotid_netonly_v6.py all ...  (s28)
    python score_v6.py > runs/v6/tables_v6.md ; python bwmodel_v6.py > runs/v6/bwmodel_v6.md
Development tests (known before the freeze): tests/test_lightclient_v6.py, test_r2_regression_v6.py,
test_reader_guards_v6.py, test_gateway_v6.py, test_tuf_v6.py, test_dev_loader_v6.py; mutate_reader_v6.py;
foundry/test/InvariantV6.t.sol. No git operation; no AI attribution.

## 17. Status, freezes, copies and keys

| freeze | file (sha256) | RFC 3161 (UTC) | why | parts first run on it |
|---|---|---|---|---|
| 1 | FROZEN_V6_freeze1.txt (61046b38...f922) | 07:08:35 | initial | K6, STL (L1-L3), KT, ST (not ST03), F6, deploy, RD6, SC6, CEN6, s28 G6, M6, A6 (TUF), GT, C6, DOS6 (01, 02), backdoor D6, item 11 |
| 2 | FROZEN_V6_freeze2.txt (c51f9ea4...8d6d) | 07:42:19 | harness: ST6_L4 state object, T6_ST03 track id, V6 encoding, FT draws, W / AL heartbeat, census head age, DOS6 OOMPolicy + robust D6_03 | V6, W6 (re-run), ST6_L4 / T6_ST03 (re-runs), DOS6 (03-05), WT |
| 3 | FROZEN_V6_freeze3.txt (3155fb1e...7d8d) | 08:17:40 | harness: FT unparsable-op skip, AL gateway ids; scoring tool | FT, AL (ledger A6) |

Copies: every s28 result file was copied with scp -p to `runs/v6/s28/{run,run_f2}/` (+ logs) and cp -p to
`runs/v6/`; sha256 of copies equal the s28 originals (`runs/v6/s28/sha256_local.txt`, `sha256_remote.txt`, and the
WT / C checks in PROGRESS.md). Freeze-1 result files later re-run are kept in `runs/v6/freeze1_results/`.
**Keys.** The fresh v6 PureChain test keys (`chain/.secrets/v6_keys.json`) were created and used on the desktop only;
they were NEVER copied to s28. Throw-away keys of the s28 runs (supervisor / alert / plant keys of test gateways in
/tmp/p4v6_* run roots, owned by subordinate uids; TUF signing / TLS / control keys of the WT run in /tmp/p4v6t_*) were
deleted at 08:55 UTC (namespace-root `iso_v6.py rm` for the subordinate-uid trees; shred for the TUF keys); an orphaned
test supervisor of the M6 run was stopped by PID. Search after deletion: `find ~ /tmp` for v6_keys*, *.key / *.pem
under p4v6* and ~/certus/paper4/v6: 0 files; no .secrets directory under ~/certus/paper4/v6.

## 15. What the manuscript must not claim (written before the runs; extended after)

- That a withdrawal protects against anything after a signature has been given: in v6 a signature is a bearer
  authorisation until its deadline / expiry; withdrawals only stop relays on an honest chain.
- That the namespace separation alone fixed the fuzz-found acceptance: the fix is the PROVISIONED track mode (a group
  gateway never reads an own track) plus the contract deriving the track; a fresh gateway can still be shown an
  OLDER genuine state (rollback within expiry) by a sealer majority.
- That the runtime binding prevents modified code from running (it prevents serving with an unapproved runtime; code
  admitted by a forged lock runs at import unless the code is read-only to the service account).
- That NTP attacks are harmless: rollback alone can make a cold gateway not fresh (policy fallback); it can no longer
  make a stale view count as fresh.
- That tip sync keeps per-gateway fork detection: a 3-of-4 sealer majority can show a different history to a gateway
  that tip-syncs (it could also fork before confirmation under full following).
- That any v6 cell is confirmatory beyond what `score_v6.json` marks (`confirmatory_candidate`): the D6 backdoor cells
  are all known before the freeze; cells re-run after harness fixes (STL L4, T6_ST03, V6, FT, W6, DOS6, AL) are not
  confirmatory where a first run existed; every K / G / M / TUF-KT cell that a development test showed is known.
- That approvers can (or cannot) detect backdoors in general: with a corrected rule the plain backdoor is noticed by
  trigger-family probes on every split, but an evasion-aware backdoor escaped every trigger-family test (25/25) and
  almost every generic test; generic probes are often undefined.
- That "0.88 % of clean rows are refused": those rows are attacks; 0 benign rows were flagged. Nor only the
  favourable naive-overwrite rate: on CIC it is 0.275 / 0.047 / 0.427, not 0.94.
- That PureChain freshness is independent of the deployment's own heartbeat: it sealed nothing for 30 min (and 126 s
  once) when nobody sent transactions; a ledger gateway needs a heartbeat service like TUF's timestamp role.
- That the ledger read costs 11-130 kB (v5 reader) or that "TUF is cheaper in every respect": the v6 reader costs
  3.2 / 25.8 / 15.1 kB per read at 1 / 10 / 60 s on a 1-block/s chain (TUF ~3.2 kB per read in v5 on a different
  path); the remaining gap at 10 s is the price of full header linking.
- That the isolation result was obtained with real separate system accounts or root-owned code: it used subordinate
  uids of one login account in a user namespace, with that account as the namespace "root".
- That the memory check defends against a ptrace-capable attacker, or that quarantine is free (0.90 unavailability
  under repeated faults).
- That the TUF repository in the tests was operated by separate parties: root / approver / online keys were separate
  files and (in the WT run) separate signing processes, emulated on one host.
- That the X-IIoTID release served by a network gateway is the 33-feature one: a network gateway cannot see the 8
  host-log features; the network-only release (post hoc) has macro-F1 0.922 (TPR 0.854) instead of 0.976.
