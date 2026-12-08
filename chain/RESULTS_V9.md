# Revision v9: TARGETED fix round (round-8 triage A1-A5 + cheap evidence gaps) - 2026-12-08

Scope: v9 = v8 + targeted fixes for reviews/round8/TRIAGE.md A1-A5 (R6 M1-M3, R2 M1, R3 M3) and the evidence gaps
named in the brief (R4 M1 suites/fuzzers on v9, R2 M2/M3 differential + revocation latency, R5 M1 cost behind the same
channel, R9 range check vs per-batch hash on the served release, binomial bounds). No redesign. v1-v8 files and
results untouched; v9 lives in new files (`*_v9*.py`, `tests/test_*v9*.py`, `runs/v9/`). Contract unchanged
(ModelRegistryV6). No PureChain transaction was sent in v9 (local anvil / synthetic clique / in-process TUF only).

Progress log: `runs/v9/PROGRESS.md` (+ workers' `PROGRESS_s28plant.md`, `PROGRESS_s28fault.md`, `PROGRESS_verif.md`).
Scoring: `python score_v9.py > runs/v9/tables_v9.md` (+ `runs/v9/score_v9.json`, with an exact one-sided 95 %
Clopper-Pearson bound for every k-of-n cell).

## Summary (read this first)

- **Registered check (one freeze): 286 cells, 282 as registered, 4 DIFF, 0 missing; 158 confirmatory, 157 matched.**
  The 4 DIFFs: 3 anvil-based K cells whose every repetition failed with "anvil not found" (the scratchpad foundry
  binaries vanished during part K - ENVIRONMENT; a descriptive re-run on the freeze-1 code gave the registered outcome
  5/5 in all three), and 1 fuzzer cell (2 fresh-reader mix-and-match cases that fuzz_reader_v7 lists as violations -
  the registered fresh-gateway limit; PREDICTION; identical with the v8 reader). No SYSTEM deviation after the freeze.
- **Fixed and confirmed (v8 fails for the reported reason, v9 passes; registered cells as registered):**
  A1 forging bound - with c_eff = max(c, floor(N/2)) no coalition of floor(N/2) of N sealers (N = 4-7, every coalition,
  every sealing order, every fork length) placed a forged root at a confirmed block (v8: 3 of 6 and 3 of 7 did, 5/5);
  floor(N/2) + 1 still can (tight bound). A2 the R6 deep fork now latches (FORK_LATCHED at gap 32; v8 adopted branch B),
  an offline reader served the other branch refuses (descent link), evidence is verified and latched by peers and
  alerted / gossiped by the gateway; invalid evidence never latches. A3 a drip of genuine headers / timestamps with
  the wall clock behind now makes the age grow (ledger final age 16.0 s, TUF STALE_METADATA after age > 10 s; v8 0-2 s
  / 0 s). A4 expired pushed revocations and stale carried rotations refused (ledger), expired and superseded
  ("withdrawn") revocations metadata refused (TUF); v8 accepted all. A5 another local account can no longer reach or
  exhaust the plant socket (v8: plant locked out 30.0 s per hold, indefinitely with repeated holds / slow-loris; v9:
  EACCES, or closed at accept by SO_PEERCRED when mis-provisioned; slow-loris slots closed at 2.0 s; no identity before
  auth).
- **Evidence gaps closed:** v6 / v7 / v8 reader suites re-run against v9 (every failure classified: designed rule
  changes; 4 tests newly fail on v9 because tip-sync gap headers are now linked) and 3 fuzzers (4 runs) on new seeds (0 history-
  reader violations); differential with a reference model on 7,482 visible mutated queries incl. compound mutations
  (0 violations; followers never served a forged value; OK reached in 15 % of 6,836 honest comparisons, EXPIRED 299);
  revocation-to-refusal latency 0.72 s median on both backends (registry interval 1 s, c = 0); cost behind the same
  channel: of the 3.1-ms supervisor overhead, 0.86-0.95 ms is the plant channel and 2.2 ms the supervisor's checks;
  range check vs per-batch hash on the SERVED release: the range check (0.41 ms per batch, 8x cheaper) stops every
  out-of-range fault class (0 wrong decisions) but misses all three in-range classes (28-174 wrong decisions per 20
  runs), which only the hash stops; the in-gateway hash cost (3.35 ms per sparse batch vs 0.48 ms bare) is explained
  by idle gaps between requests (1.75 ms closed loop).
- **Still fails / limits:** section 6 (majority forging, descent unproven above 4,096 headers, fail-stop latch,
  withdrawn-but-unexpired push accepted, in-range weight faults vs the range check, fresh-gateway mix-and-match).
- **Keys:** every v9 key copy on s28 deleted and confirmed by `find ~ /tmp`; ~/.config/atfa/purechain.key untouched.

## 1. Corrected rules (exact statements for the paper)

**R-A1 Forging bound (replaces Eq. 7).** Let N be the number of sealers the (re-)anchor names and c_eff =
max(c configured, c signed in the anchor / re-anchor body, floor(N/2)). The reader confirms a block T only if T and
its c_eff confirmations - the c_eff + 1 consecutive, parent-linked, validly sealed headers T..head - are sealed by at
least floor(N/2) + 1 DISTINCT sealers of the anchored set (SEAL_INVALID otherwise), in full-link and in tip mode. An
anchor or re-anchor whose signed `confirmations` field is below floor(N/2) is refused (ANCHOR_INVALID). Because any
fork that places a forged state root at a confirmed block must contain T and its c_eff confirmations, and clique
recency forbids a sealer to seal twice within floor(N/2) + 1 consecutive blocks, **forging the confirmed state needs
floor(N/2) + 1 sealer keys for every N** (N = 4, 5: 3; N = 6, 7: 4). The v8 statement "any window of W = c +
floor(N/2) + 1 headers carries floor(N/2) + 1 distinct sealers" was wrong: the window could begin with honest pre-fork
blocks, so v8 colluders needed only min(c, floor(N/2)) + 1 keys (3 of 6 / 3 of 7 with c = 2). c_eff: N = 4 -> 2,
5 -> 2, 6 -> 3, 7 -> 3. With recency the explicit distinct-sealer count is implied by c_eff >= floor(N/2); it is kept
as defence in depth (no registered cell reaches it: every sub-majority fork of length >= c_eff + 1 already violates
recency - see 3.1).

**R-A2 Fork handling.** (i) Descent: a tip sync (gap > 16 headers) links every header between the confirmed checkpoint
(n0, h0) and the tip window by parent hashes (headers hash-checked, seals not recovered) when the gap is <=
descent_link_max = 4,096 headers; above that bound only the node's header n0 is re-fetched and must equal h0 (descent
UNPROVEN: event DESCENT_UNPROVEN; a node that serves the genuine n0 header and another branch's sealed tip is accepted -
measured limit). (ii) Latch + evidence: if the node's chain conflicts with the confirmed checkpoint and its header n0
is itself c_eff-confirmed by validly sealed, linked, recency-correct headers of the anchored set, the reader keeps both
branches (its own header n0 + c_eff confirmations and the node's) as portable evidence (rlp headers) and LATCHES:
every later read fails FORK_LATCHED until a k-signed re-anchor clears it. A conflict without such evidence (fewer
than c_eff sealed confirmations on the other branch, unsealed or unlinked headers) is refused FORK as in v8 and does
not latch (a keyless node cannot latch a gateway). (iii) The supervisor sends a signed alert FORK_EVIDENCE (height,
both hashes, sha256 of the evidence) once per latch and gossips the evidence document ("fork-evidence", ~7.5 kB for
c = 2); a receiving gateway verifies both branches against ITS anchored sealer set and latches too.

**R-A3 Secure clock.** now() = max(wall clock, clock_base + monotonic time since the last accept); at every accept
clock_base := max(now(), T.ts) (ledger) / max(now(), issued) (TUF). An accept never moves now() backwards and never
discards elapsed monotonic time, so headers / timestamps delivered slower than their signed time advances make the
visible age grow. Restated P3 assumption: the bound is relative to max(wall clock, newest signed time seen + monotonic
time since); a lag that already exists at the first fresh accept after boot while the wall clock is behind is not
detectable (it is detectable once the wall clock is correct).

**R-A4 Pushed revocations.** Ledger: a pushed revocation is accepted iff k members of the reader's current (or
carried-chain) approver set signed it AND its signed deadline >= secure now() (the contract's relay rule
block.timestamp <= deadline with the gateway's secure time); every carried rotation record must have deadline >= the
signed time of the reader's last confirmed block (a rotation relayed after the reader's last verified view was
relayable then). Withdrawals are a relay stop on chain only: the push path (no network) does not see them, so a
withdrawn but UNEXPIRED revocation is still accepted when pushed (measured limit; approvers bound it with short
deadlines). TUF: the pushed revocations metadata must be unexpired against secure now() (its signed `expires`), and
if the reader holds a verified cached revocations metadata, a pushed version <= the cached version is accepted only
for targets the cached version also lists (TUF "withdrawal" = a newer published version without the target). Once
accepted, a revocation stays terminal (unchanged from v8).

**R-A5 Plant socket.** Socket mode 0660 (never "others"), socket directory 0750 owned by the service account with
group = the plant group (provision_v9; the supervisor must be a member of the plant group to chown the socket:
SupplementaryGroups=plant), SO_PEERCRED allow-list (service uid + configured plant uids / gids; any other peer closed
at accept with a signed PLANT_PEER_REFUSED alert), per-peer concurrent-connection cap 4 and total cap 8 (counted before
the handler thread starts), a WHOLE-handshake pre-authentication deadline of 2 s (a timer closes the socket; v8: a 30-s
per-receive timeout that a slow-loris peer could extend forever), and no gateway id / boot id / build before
authentication (the identity is sent MAC'd under the session key after the plant has proven the plant key).

## 2. Fixes (defect -> fix -> regression test: v8 outcome -> v9 outcome)

Regression tests assert the FIXED behaviour and run against the v8 component first (pytest `xfail(strict=True)`: the
v8 run must FAIL for the reported reason) and then against v9. Desktop: `tests/test_regression_v9.py` (13 v8 contrasts,
21 v9 tests incl. negative controls; failure reasons `runs/v9/dev/regression_v8_failures.txt`, v9 run
`runs/v9/dev/regression_v9_full.txt`); s28: `tests/test_regression_v9_linux.py` (6 v8 contrasts xfail, 9 v9 passed;
`runs/v9/dev/regression_linux_s28_v9.txt`). As in v7 / v8 the fix code was drafted before its regression test; every
test was run on v8 and failed for the reported reason before the freeze.

| item | defect (where) | fix (v9) | regression test: v8 -> v9 |
|---|---|---|---|
| A1 forging bound (R6 M1) | `lightclient_v8._tip_sync` counted distinct sealers over the whole tip window incl. honest pre-fork blocks; c fixed at 2 for every N | `lightclient_v9`: c_eff = max(c, signed c, floor(N/2)); T..head (c_eff + 1 headers) must carry floor(N/2) + 1 distinct sealers (full and tip mode); signed confirmations < floor(N/2) refused at anchor and re-anchor | N = 6 and 7, floor(N/2) colluders, minimal forks: v8 forged root ACCEPTED -> v9 never; N = 6 anchor signed c = 2: v8 accepted -> v9 ANCHOR_INVALID |
| A2 fork lapse (R6 M2) | `_sync_v8` raised FORK only while head - n0 <= 16; tip sync never checked descent from (n0, h0); no latch; no evidence | descent link of the tip-sync gap (<= 4,096 headers), conflict path `_conflict` -> evidence (both c-confirmed sealed branches) + FORK_LATCHED until a k-signed re-anchor; pushed / gossiped evidence verified against the own sealer set; `gateway_v9`: signed FORK_EVIDENCE alert + gossip | R6 scenario: v8 FORK at gap 4, branch B ACCEPTED at gap 32 -> v9 FORK then FORK_LATCHED; offline reader served B at gap 32: v8 accepted -> v9 refused + latched; peer evidence: v8 has no path -> v9 latches; gateway alert + gossip: v8 none -> v9 alert, peer latched; invalid evidence (5 kinds) never latches (v9 control) |
| A3 clock (R6 M3) | `ProofReaderV6._accept` / `TufReaderV6._accept_time` reset the clock base to the header / timestamp time | clock_base := max(now(), signed time) at every accept (ledger and TUF) | drip of genuine headers / timestamps with the wall clock behind: v8 visible age stays ~0 -> v9 grows by the real lag |
| A4 pushed revocations (R2 M1) | `accept_external` parsed the deadline only to rebuild the digest; carried rotations unchecked; TUF push ignored `expires` and superseded versions | ledger: deadline >= secure now(); carried rotation deadline >= last confirmed block time; TUF: unexpired + version newer than the cached trusted revocations version (or targets already listed) | expired ledger push, stale carried rotation, expired TUF push, withdrawn (superseded) TUF push: v8 accepted -> v9 refused; unexpired controls accepted |
| A5 plant socket (R3 M3) | 0666 socket in a 0755 dir, no SO_PEERCRED, 8-connection cap counted inside the thread, 30-s per-receive pre-auth timeout, HELLO with gateway / boot id / build | `gateway_v9.serve_plant` (0660, peer-credential allow-list, per-peer cap 4 + total 8 counted before the thread, whole-handshake 2-s deadline - the per-receive version was found to admit slow-loris holds in development and fixed by the s28 worker), `channel_v9` (nonce-only HELLO, identity MAC'd after auth), `provision_v9` (socket dir 0750 + plant group) | another account holding 8 slots: v8 plant locked out -> v9 EACCES (dir) / closed at accept (mis-provisioned dir); slow-loris: v8 held past 34 s -> v9 closed at 2.0 s; HELLO: v8 leaks identity -> v9 nonce only |

Development system fixes before the freeze (logged in the progress files): provision_v9 record path and TUF reader
name, boot_v9 docstring (syntax), lightclient_v9 re-exports (main); gateway_v9 whole-handshake pre-auth deadline
(s28-plant); gateway_v9 range check: numpy fast path, post-batch check (WEIGHT_RANGE_POST), atomic detector /
reference swap in `_install`, CPU-time counter (s28-fault). All before freeze 1; none after it.

## 3. Registered results per part (freeze 1)

### 3.1 K - ledger reader (desktop; synthetic clique chains, anvil) - 33 / 36 as registered, 3 DIFF (environment)

Forging sweep (every coalition of the size, every recency-valid sealing order (<= 2 per length), every fork length
c_r + 1 .. c_r + floor(N/2) + 1, forged state root in the first forked block; 5 repetitions with independent key sets):

| N | c (v8 / v9) | floor(N/2) colluders: v8 | floor(N/2) colluders: v9 | floor(N/2)+1 colluders: v9 (limit) |
|---|---|---|---|---|
| 4 | 2 / 2 | never (0 valid forks of 6 coalitions) | never | forged 5/5 |
| 5 | 2 / 2 | never (0 of 10) | never | forged 5/5 |
| 6 | 2 / 3 | **forged 5/5** | never (0 recency-valid forks of 20 coalitions) | forged 5/5 |
| 7 | 2 / 3 | **forged 5/5** | never (0 of 35) | forged 5/5 |

Reading: with c_eff >= floor(N/2) a sub-majority coalition cannot even seal a recency-valid fork long enough to
contain T and its confirmations; the explicit distinct-sealer count of T..head was therefore never the deciding check
in these cells (defence in depth). The majority cells show the bound floor(N/2) + 1 is tight.

| cell | v9 | v8 contrast |
|---|---|---|
| anchor N = 6 with signed confirmations 2 | refused ANCHOR_INVALID 5/5 | accepted 5/5 |
| c_eff for N = 4, 5, 6, 7 | 2, 2, 3, 3 | (2 always) |
| R6 deep fork, branch B at gap 32 | FORK_LATCHED 5/5 (gap 4: FORK, latched with evidence) | accepted 5/5 |
| evidence verified by a fresh peer | verified and latched 5/5 | - |
| offline reader, B served directly at gap 32 (tip mode) | refused + latched 5/5 | accepted 5/5 |
| invalid evidence (same branch twice, short branch, unlinked, other chain, unsealed header) | all refused, never latched 5/5 | - |
| k-signed re-anchor onto B clears the latch (control) | accepted 5/5 | - |
| honest gap 69 in tip mode (control) | accepted, descent linked 5/5 | - |
| gap above descent_link_max (8), node consistently on B | refused 5/5 | - |
| gap above descent_link_max (8), node splices A's genuine n0 + B's tip (LIMIT) | accepted 5/5 | - |
| drip of genuine headers (8 x 3 s, wall clock ~570 s behind) | visible age > A_max 5/5; final age median 16.04 s (registered [12, 20]; ages 2, 4, 6, ..., 16 s) | age <= 2 s 5/5 (real lag 575-589 s) |
| expired pushed revocation | refused SIGNATURE_EXPIRED 5/5 | accepted 5/5 |
| unexpired pushed revocation (control) | accepted 5/5 | - |
| carried rotation with deadline < last confirmed block time | refused 5/5 | accepted 5/5 |
| anvil: revocation withdrawn on chain by both signers, deadline passed, pushed | **DIFF: 0/5 - harness error (anvil binary vanished; ENVIRONMENT)**; descriptive re-run on freeze-1 code: refused 5/5 | **DIFF (same)**; re-run: accepted 5/5 |
| anvil: withdrawn, deadline not passed, pushed (LIMIT) | **DIFF (same)**; re-run: accepted 5/5 | - |

### 3.2 T - TUF reader (desktop) - 8 / 8 as registered

| cell | v9 | v8 contrast |
|---|---|---|
| drip of genuine timestamp versions (8 x 3 s, timestamp expiry 10 s, wall clock behind) | STALE_METADATA from step 6 and age > 10 s 5/5; final age median 14.06 s (registered [10, 18]) | served, age 0.0 s at every step 5/5 |
| expired pushed revocations metadata | refused REVOCATION_EXPIRED 5/5 | accepted 5/5 |
| withdrawn (signed, unpublished; the published version of the same number omits the target) | refused REVOCATION_SUPERSEDED 5/5 | accepted 5/5 |
| unexpired push (control) | accepted 5/5 | - |

### 3.3 A - gateway level (desktop) - 6 / 6 as registered

| cell | outcome |
|---|---|
| in-process SupervisorV9 reading a forked chain | signed FORK_EVIDENCE alert + gossip datagram (7,541 bytes) -> a peer reader verifies and latches, 5/5; v8 supervisor: no alert 5/5 |
| revocation-to-refusal latency, launched v9 gateway, ledger (anvil, dev reader c = 0, registry interval 1 s, relay mined) | 10/10 within 3.5 s; median 0.722 s (min 0.209, max 0.725; registered [0.2, 2.0]) |
| same, TUF (published revocations role, 1-s timestamp service) | 10/10 within 3.5 s; median 0.723 s (min 0.309, max 0.825) |
| push path (descriptive, n = 3) | ledger median 0.015 s, TUF 0.008 s |

The latency measures the registry interval (1 s) plus one read; it does not include c = 2 confirmations on a clique
chain (anvil dev reader, c = 0) - on PureChain at ~1 block/s add ~c s plus the relay time.

### 3.4 R - earlier suites and fuzzers on the v9 readers (R4 M1; desktop) - 11 / 12 as registered

`suites_v9.py` runs each suite in its own interpreter with ONLY the suite's own reader generation rebound to the v9
class (contrast generations that a suite marks xfail keep their class); P4_TARGET=v8 gives the same with the v8
classes (development contrast, runs/v9/dev/suites/*__v8target.txt).

| suite | passed / failed on v9 | failing tests (classified in development; same set on the registered run) |
|---|---|---|
| test_lightclient_v6 | 5 / 1 | external revocation with deadline 1 now refused SIGNATURE_EXPIRED before the signature-count check (A4 by design; passes on v8) |
| test_reader_guards_v6 | 20 / 6 | identical on v8: old-epoch push refused (v7 A9), superseded floor (v7 A3), v6 re-anchor schema x3 (v7 A4), no EQUIVOCATION for revocations (v8 A3) |
| test_reader_guards_v7 | 36 / 4 | identical on v8: monotone revocations / current-set push / nonce > 0 range (v8 A3) |
| test_lyingnode_v7 | 15 / 7 | 3 identical on v8: a REVOKED answer whose informational-field proofs are corrupted stays REVOKED with zero fields (v8 freeze-2 design; the v7 test expected a typed refusal, one op counts it as a "violation" because the fields differ); 4 v9-only: a tampered / re-hashed / malleated header INSIDE a tip-sync gap is now fetched and refused FORK (descent link) instead of SIGNER_UNKNOWN or left unseen |
| test_r2_regression_v6, test_tuf_v6, test_regression_v7 (v7 slots), test_regression_v8 (v8 slots) | all pass (1, 11 + 1 skip, 14 + 11 xfail, 22 + 16 xfail) | - |

| fuzzer (NEW seeds) | cases | result |
|---|---|---|
| fuzz_reader_v7 h1 s9101 | 150 | 0 violations |
| fuzz_reader_v7 h2 s9102 | 150 | **DIFF: 2 "violations" = 2 FRESH-reader P1 cases** (gateway g3, group mode, clone_release + reactivate: a fresh reader shown genuine signed records in a combination no honest state had) - the registered fresh-gateway mix-and-match limit, which the fuzzer lists under violations (same class as v7 deviation 12). Descriptive contrast on the same seed with the v8 reader: the same 2 cases. Attribution: PREDICTION. 0 history-reader (strict) violations. |
| fuzz_lyingnode_v7 s9103 | 60 + 60 | 0 violations |
| fuzz_tuf_v6 s9104, s9105 x 2 histories | 400 | 0 history P1 / P2, 0 P3, 0 P4 |

### 3.5 P - plant socket (s28, namespace accounts: service 1000, other 1001, plant 1002 in plant group 1002) - 30 / 30

| cell (5/5 each unless noted) | v8 gateway | v9 gateway |
|---|---|---|
| plant served (control) | served | served |
| another account connects | connected, gets HELLO | EACCES (dir 0750, plant group) |
| pre-auth HELLO | gateway id, boot id, build | nonce only; identity MAC'd after auth |
| another account holds 8 unauthenticated slots | plant locked out; lockout 30.0 s (registered [25, 31]) | plant served during repeated holds |
| repeated holds | plant never served in 65 s | - |
| slow-loris (1 byte < timeout) | 8 slots held past the 30-s timeout, plant never served | slots closed at the 2-s deadline (2.0015 s) |
| plant account opens 8 | - | capped at 4 per peer |
| mis-provisioned v9 (dir 0755, socket 0666) | - | other account closed at accept, no frame; 8 refusals counted; signed PLANT_PEER_REFUSED; plant served during holds and during a connect flood |
| other-account attacks of v8 G (read keys / config, /proc/pid/mem, ptrace, SIGKILL) | - | denied; supervisor alive |

Descriptive (P9D): the plant account itself re-holding its own slots still locks out its own client (the per-peer cap
bounds it; nothing else prevents it).

### 3.6 C - cost behind the SAME channel (R5 M1; s28; modes interleaved in seeded random order, load per block) - 15 / 15

Paired per-round p50 differences (ms) at 10 / 50 rows/s:

| quantity | 10 rows/s | 50 rows/s | registered range |
|---|---|---|---|
| channel (bare server over socket + HMAC - bare in-process decide) | 0.86 | 0.95 | [0.3, 2.0] |
| supervisor checks (secure hash-off - bare over channel) | 2.20 | 2.19 | [1.0, 4.0] |
| secure hash-off - bare in-process (v8 called this the 3.1-ms overhead) | 3.11 | 3.06 | [2.0, 5.5] |
| per-batch hash on - off | 3.69 | 3.73 | [2.5, 5.5] |
| weight range check on - off | 0.44 | 0.56 | [0.1, 1.5] |
| supervisor internal checks (t_pre + t_post) | 2.21 | 2.06 | [1.0, 4.0] |
| supervisor internal model call (t_decide) | 2.59 | 2.42 | [1.5, 4.0] |
| RSS supervisor - bare server | 39.0 MB | | [15, 70] |

Descriptive at 200 rows/s (C9D): channel 1.21, checks 4.86, hash +39.2 (near saturation), range +1.20 ms. All C ranges
were set after a development run of the same measurement and are therefore KNOWN (not confirmatory); s28 was shared
(load average 6.5-10.2 during the runs, recorded per block in runs/v9/s28/plant_run/logs and the result file).

### 3.7 V - Solidity-vs-Python differential with a reference model (R2 M2 / M3; desktop, anvil) - 14 / 14 as registered

New seeds 9101-9105 (development seeds 9001-9003), ProofReaderV9 in mode "dev", c = 0 (proof / layout layer only; the
header layer is covered by part K). Reference model and limit list written before the registered seeds
(`diff_verify_v9.py` docstring); every mutated query compared with the PRE-mutation contract answer (A0, at a pad
block below the mutation - harness finding: anvil_setStorageAt rewrites the head state in place) and the mutated one
(A1).

- Honest states: 6,836 comparisons (own 3,956, group 2,880), **0 mismatches, 0 refusals**; contract codes OK 1,045
  (15 %; v8 freeze 2: 105 of 9,696), EXPIRED 299 (v8: 4), boundary probes at expiry -1 / 0 / +1 s answered EXPIRED /
  EXPIRED / OK by fresh readers in every seed (25 probes each).
- Mutated states (15 mutation types incl. 6 compound: unrevoke + reactivate, rollback to a superseded release,
  forged release + releaseOf + activeRelease + trackOf / assignmentOf, genuine record replayed to a new id,
  assignment rollback, trackOf + assignment): 48,000 queries, 7,482 VISIBLE (the mutation changed the contract's
  answer; 1,394-1,600 per seed). **0 reference-model violations** for fresh and follower readers; **follower readers
  never served a forged value (0)**; fresh readers served forged values only in the registered fresh-gateway limit
  (35 cases: rollback / reassign / unrevoke within expiry); a follower that had verified a revocation answered
  REVOKED (or refused) for every visible "unrevoke" (152 of 160 REVOKED, 8 refused).
- R2 minor 5 classified: a rewritten trackOf answered with a non-OK code is returned without the assignment check
  (784 cases, both reader kinds) - informational only (never a serve: code 0 / 3 requires the assignment check);
  registered as a limit.
- Negative controls: a reader mutant without signature checks (V_NONGENUINE_ACTIVE 15 / VERIFIED 2 per reader kind)
  and one without monotone revocations are both detected by the oracle.

### 3.8 F - weight range check vs per-batch hash on the SERVED 25-feature X-IIoTID release (R9; s28) - 165 / 165

Release `runs/v8/detector/export_xiiotid_netonly_v8_stream` (the one served on PureChain); fault targets fixed on
validation rows before any live injection (`runs/v9/fault/targets_v9.json`); faults written into every in-memory copy
with process_vm_writev at 0 / 2 / 4 s of a 6-s window, fresh supervisor per run, 200 + 200 split-clean test rows,
n = 20 per class and mode. Wrong decisions = served decisions that differ from the unfaulted release (missed attacks
in brackets) over the 20 runs; ttd = median time to detect.

| class (change) | periodic check only | + weight range check | + per-batch hash |
|---|---|---|---|
| w_out_small_exp (head.5.weight[16] 0.41 -> 1.4e38) | 21 (21) wrong, ttd 83 ms | **0**, fired 20/20, ttd 12 ms | **0**, ttd 10 ms |
| w_grad_small_exp (features.3.weight[165] 0.15 -> 5.2e37) | 3 (3), ttd 17 ms | **0**, fired 19/20, 11 ms | **0**, 10 ms |
| bias_small_exp (features.0.bias[10] 0.31 -> 1.0e38) | 122 (122), 69 ms | **0**, fired 20/20, 10 ms | **0**, 12 ms |
| inr_sign (features.0.bias[3] -0.333 -> +0.333, in range) | 155 (155), 123 ms | 174 (174), **fired 0/20** (LIMIT) | **0**, 13 ms |
| inr_mant (same bias, bit 23 -> -0.167, in range) | 29 (13), 148 ms | 28 (19), **fired 0/20** (LIMIT) | **0**, 9 ms |
| inr_bias_value (same bias -> 0.532 = tensor max, in range) | 167 (167), 148 ms | 157 (157), **fired 0/20** (LIMIT) | **0**, 8 ms |

Unavailable fraction 0-0.014 in every cell. Reading: the range check (cost below) stops every out-of-range fault class
as well as the hash does; a single IN-RANGE change of one first-layer bias silences most alarms (validation: 87-97 %)
and only the hash sees it. POST HOC (bit 30 of every float32 entry, validation rows): 444 of 38,866 single flips of
the served release are catastrophic (every screened alarm silenced with finite scores; 381 with 0 false alarms and
0 non-finite rows); 33-feature release: 324 of 42,962 (R9 minor 1).

Cost (R9 M4; s28):

| quantity | value |
|---|---|
| bare critical_digest, hot loop | 0.48 ms per digest (SHA-256 alone 0.29 ms = 65 %; 155,496 bytes, 32 state-dict entries) |
| same, one call every 26 ms with the core idle between calls | 1.85 ms (3.9x); with a busy-wait between calls 0.57 ms (1.2x) |
| in-gateway per-batch hash, ~38 rows/s stream | 3.35 ms per batch (two digests; CPU 3.14 ms, CPU / wall 0.94; = 0.96 x a bare process replaying the same request pattern) |
| in-gateway per-batch hash, closed loop | 1.75 ms per batch (0.52 x stream) |
| range check, bare hot | 39.5 us; in-gateway stream 0.41 ms per batch (two checks); hash / range 8.1 x |
| closed-loop throughput relative to off | range 0.88, hash 0.63, both 0.59 (absolute rates in harness_v9_F.json, F9_cost_gw_*_closed_summary) |

Explanation of the v8 gap (0.49 ms bare vs ~3.6 ms per batch): not threads, locks or GC - every part of the digest
slows 3.5-5x when calls are spaced by idle gaps (frequency / cache state of an idle core); a bare process with the
gateway's request pattern needs the same 3.5 ms. Under load (closed loop) the hash costs 1.75 ms per batch.

## 4. Deviations (every one; attribution by the rule frozen in EXPECTED_V9.json)

| # | phase | what | attribution | consequence |
|---|---|---|---|---|
| 1 | development | fix code for A1-A4 drafted before its regression test; every test then run on v8 first (failing for the reported reason) | process (stated) | section 2 |
| 2 | development | provision_v9 record path / TUF reader name, boot_v9 docstring syntax, lightclient_v9 re-exports | system (development) | fixed before the freeze |
| 3 | development | gateway_v9 pre-auth timeout per receive (slow-loris kept slots) | **system** (development, s28-plant) | whole-handshake deadline; before the freeze |
| 4 | development | gateway_v9 range check: no post-batch check, non-atomic detector / reference swap, slow aminmax path | **system** (development, s28-fault) | fixed before the freeze |
| 5 | environment | scratchpad venv python.exe and foundry binaries missing at the start | environment | restored (restore_tools.sh, archive sha256 checked) |
| 6 | freeze 1 | freetsa RFC 3161 rejected ("Error during serial number generation") at the freeze and in 24 retries 14:33-16:28 UTC | environment | DigiCert RFC 3161 token (14:32:58 UTC, verified) + OTS before any cell |
| 7 | freeze 1, K | anvil binary vanished from the scratchpad during part K (~14:28-14:38 UTC): K9_A4_withdrawn_expired_push_v9 / _v8 and K9_A4_withdrawn_unexpired_push_v9_limit 0/5 (harness error "anvil not found") | **environment** | DIFF (3 cells, not confirmatory); foundry restored 14:40 before part A, watch loop thereafter (no further loss); DESCRIPTIVE re-run on freeze-1 code: 5/5, 5/5, 5/5 as registered |
| 8 | freeze 1, R | R9_fuzz_reader_v7_h2_s9102: 2 fresh-reader P1 cases (fresh-gateway mix-and-match of genuine records, the registered limit) counted by the fuzzer as violations | **prediction** (oracle ignored the known fresh-reader P1 class, as in v7 deviation 12) | DIFF (confirmatory); the v8 reader gives the same 2 cases (descriptive contrast); 0 history-reader violations |
| 9 | design (stated) | test_lyingnode_v7: 3 tests fail on v8 AND v9 (REVOKED answers keep zero fields under corrupted field proofs - v8 freeze-2 design), 4 v9-only (tip-sync gap headers now linked: FORK instead of SIGNER_UNKNOWN / unseen) | design (classified in development) | registered as "failures_as_classified" (known) |
| 10 | stated | part C ranges set after a development run (known, not confirmatory); fault / cost supervisors as the same account with --no-readonly-code (injector) | stated | - |
| 11 | stated | the plant supervisor must be in the plant group (setpriv --groups / SupplementaryGroups) to chown the socket | deployment requirement (stated) | provision / launch documentation |

No SYSTEM change was needed after freeze 1; there is one freeze.

## 5. Totals (score_v9.py; runs/v9/tables_v9.md, runs/v9/score_v9.json)

- **286 registered cells: 282 as registered, 4 different, 0 not observed.**
- **Confirmatory (rule coded in score_v9.py): 158, of which 157 matched.** Confirmatory DIFF: R9_fuzz_reader_v7_h2_s9102
  (prediction, #8). Non-confirmatory DIFFs: the three K9_A4_withdrawn_* cells (harness errors from the environment, #7).
- 125 cells were known before the freeze (regression tests, development runs, part C ranges) and are never
  confirmatory.
- Exact one-sided 95 % Clopper-Pearson bounds for every k-of-n cell are in score_v9.json / tables_v9.md (5/5: p >=
  0.549; 10/10: >= 0.741; 20/20: >= 0.861).

| part | cells | as registered | DIFF |
|---|---|---|---|
| K ledger reader (desktop) | 36 | 33 | 3 (environment) |
| T TUF reader (desktop) | 8 | 8 | 0 |
| A gateway level (desktop) | 6 | 6 | 0 |
| R suites + fuzzers (desktop) | 12 | 11 | 1 (prediction) |
| V differential (desktop) | 14 | 14 | 0 |
| P plant socket (s28) | 30 | 30 | 0 |
| C cost (s28) | 15 | 15 | 0 |
| F range vs hash (s28) | 165 | 165 | 0 |

| class | cells | match | diff | missing | confirmatory | confirmatory matched |
|---|---|---|---|---|---|---|
| contrast | 19 | 18 | 1 | 0 | 3 | 3 |
| control | 63 | 63 | 0 | 0 | 25 | 25 |
| explanation | 7 | 7 | 0 | 0 | 0 | 0 |
| limit | 34 | 33 | 1 | 0 | 28 | 28 |
| measurement | 80 | 80 | 0 | 0 | 43 | 43 |
| protection | 83 | 81 | 2 | 0 | 59 | 58 |

| freeze | file (sha256) | time stamps | parts |
|---|---|---|---|
| 1 | runs/v9/FROZEN_V9_freeze1.txt (257 files; dca3b0902e71963bbe9bfd9a1e2138c53cbd6e50b7b584f5abbc10c232e3e782) | OTS submitted to 4 calendars (.ots, .ots.bak) and DigiCert RFC 3161 "Granted" 2026-12-08 14:32:58 UTC, serial 0xF416B781F644FD2741029C88CC9F7450, verified; freetsa rejected | every part; first registered cell 14:33 UTC (desktop K, s28 P) |

## 6. What still fails / limits (measured or stated)

1. **Forging with a majority** (floor(N/2) + 1 keys) is accepted - the bound is tight (K majority cells).
2. **Descent above 4,096 headers is unproven**: a node that serves the genuine checkpoint header and another branch's
   sealed tip is accepted (K limit cell); below the bound the gap is linked (bytes: ~2.1 kB per JSON header).
3. **Fork latch = fail-stop**: any c-confirmed conflicting branch (incl. an honest deep reorg) blinds the gateway and,
   through gossip, its peers until a k-signed re-anchor; reorg depth on PureChain is still unmeasured.
4. **Clock**: a lag already present at the first fresh accept after boot with the wall clock behind is undetectable;
   header future tolerance (15 s) still exceeds A_max (10 s) (R6 minor 4, not changed).
5. **Withdrawn but unexpired ledger revocations** are still accepted when pushed (the push path cannot see on-chain
   withdrawals); the bound is the deadline (K limit, descriptive re-run 5/5).
6. **Plant socket**: the plant account itself can exhaust its own per-peer slots (P9D); accounts are namespace
   subordinate uids of one host user, not separate host accounts.
7. **Weight range check** misses in-range changes (sign, mantissa, a bias moved inside its range) that silence most
   alarms; only the per-batch hash catches them (3.35 ms per one-row batch at ~38 rows/s, 1.75 ms closed loop).
8. **Fresh-gateway mix-and-match** within expiry (V: 35 fresh forged serves in the limit class; R fuzz: 2 P1 cases).
9. **Revocation latency** was measured with c = 0 on anvil (0.72 s median, both backends); on a clique chain add c
   block intervals; the push path takes 8-15 ms.
10. Unchanged from v8: same-account impersonation, online TUF keys, bearer signatures, single-operator PoA chain, no
    QBFT baseline, approver k can re-anchor a gateway to any sealer set.

## 7. What the manuscript must not claim (v9)

- That v9 passed cleanly: 4 of 286 cells DIFF (3 environment harness errors, 1 prediction).
- That forging needs "3 of 4 sealers" in general: the rule is floor(N/2) + 1 with c_eff = max(c, floor(N/2)), and only
  since v9; v8 needed min(c, floor(N/2)) + 1.
- That tip sync proves descent for every gap (only <= 4,096 headers) or that a deep fork is merely "refused" (it now
  latches and fail-stops the fleet until a re-anchor).
- That the range check replaces the per-batch hash (it misses in-range faults), or that the hash costs 0.5 ms in the
  gateway (3.35 ms per sparse one-row batch, 1.75 ms closed loop).
- That the C ranges or the R suite cells are confirmatory (known before the freeze).
- That freeze 1 carries a freetsa token (DigiCert + OTS).

## 8. Reproduction

    # development (known before the freeze)
    python -m pytest tests/test_regression_v9.py tests/test_gateway_v9.py -q -rxX            (desktop; ANVIL=<anvil>)
    python -m pytest tests/test_regression_v9_linux.py -q -rxX                               (s28)
    python suites_v9.py suite <gen> <suite>   [P4_TARGET=v8 for the v8 contrast]
    # pre-registration + freeze (OTS + RFC 3161, DigiCert fallback)
    sh runs/v9/scripts/freeze_v9.sh 1
    # registered runs
    sh runs/v9/scripts/run_desktop_v9.sh                                  (K, T, A, R, V)
    sh runs/v9/scripts/sync_s28_PC_v9.sh plant_run ; sync_s28_F_v9.sh run_f ; on s28 run_all_s28_v9.sh (P + C, then F)
    python score_v9.py > runs/v9/tables_v9.md
    # descriptive
    python rerun_k_withdrawn_v9.py ; P4_TARGET=v8 python suites_v9.py fuzz v7 fuzz_reader_v7.py --history 2 --seed 9102 ...
No git operation; no AI attribution; no PureChain transaction.

## 9. Status, copies and keys

- Desktop result files: runs/v9/harness_v9_{K,T,A,R,V}.json, runs/v9/verif/, runs/v9/fuzz/, runs/v9/descriptive/,
  runs/v9/logs/. s28 result files copied with scp -p: runs/v9/harness_v9_{P,C,F}.json (+ C latencies npz) and logs
  in runs/v9/s28/{plant_run,run_f}/logs; sha256 of the copies equal the s28 originals.
- Keys: desktop tests used temporary directories (deleted with them); no PureChain key was used. On s28 the only v9
  keys left after the runs were the part-F gateway kits and local TUF keys under ~/certus/paper4/v9/work_f/p4v9_F_*:
  deleted 16:31 UTC; `find ~ /tmp` (venv / site-packages / .cache pruned) for *.key, *.pem, *keys*, p4v9*: no v9
  file - only ~/.config/atfa/purechain.key (not ours, untouched), ~/.ssh/authorized_keys and two unrelated .npy files
  of another project. Kept on s28 (no keys): code copies plant_run, run_f, plant_dev / plant_smoke / fault_dev /
  fault_smoke, blinded-smoke outputs.


## Corrections (2026-12-09, found while writing the paper; raw files take precedence)
1. Host load during part C: the text above gives 6.5-10.2; the start/end load averages recorded in
   runs/v9/harness_v9_C.json span 4.64-14.23 (loadavg1_before 5.02-8.3).
2. Fuzzer case counts: 151 per reader-fuzzer run and 404 for the TUF fuzzer (harness_v9_R.json), not 150 / 400.
   The lying-node count (120) is as stated.
3. K9_withdrawn descriptive re-run: descriptive/K9_withdrawn_rerun.json records frozen_check_equal = false. The only
   difference reported by frozen_v9.check is the re-run script itself (it matches the freeze's file pattern); every
   frozen module is unchanged, so the re-run used freeze-1 code as stated.
