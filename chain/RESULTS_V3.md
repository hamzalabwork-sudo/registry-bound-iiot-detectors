# Revision v3: quorum-path fixes, supervisor-serves gateway, authenticated ledger reads, fair baselines (2026-12-02)

Work package for round-2 triage sections A, B, C, E, F (reviews R2, R3, R5, R6, R9, R10). v1/v2 code, results and the
deployed v1/v2 PureChain registries are untouched; v3 lives in new files. Raw JSON: `runs/v3/`; generated tables:
`python make_report_v3.py > runs/v3/tables_v3.md` (every table there names its file). Host: the same Windows 11
desktop as v2 (12 logical CPUs, Python 3.14.6, torch 2.14.1+cpu, numpy 2.5.30, 2 torch threads per process).
Progress log: `runs/v3/PROGRESS.md`.

**PureChain v3 registry: `0x2CB8315876AE065cd41bF3eb3Af084bA35306Ab5`** (ModelRegistryV3, block 1,978,026, deploy gas
4,561,966, k = 2 of the same 3 approver keys as v1/v2, on-chain runtime-code keccak `0xd660df34...a1e5` = the compiled
artefact; `runs/v3/purechain_v3.json`, `deployments/v3_purechain_*.json`). A pre-freeze DEVELOPMENT deployment
`0x27EeC6fA49108AF74C1C9175BA5091da3E9433FA` also exists (`runs/v3/dev/purechain_v3_dev.json`); it is not used by any
result.

New files (`paper4/chain/`):

| file | what |
|---|---|
| `ModelRegistryV3.sol`, `compile_v3.py`, `ModelRegistryV3.json` | registry (19,827 B runtime; no immutables, so every deployment has the pinned code hash) |
| `chain_v3.py` | client (EIP-712 v3 structs, approve-with-hash, withdraw/cancel, suspend, tracks, cancelNonce) and the unauthenticated reader kept as the weak variant |
| `lightclient_v3.py` | authenticated reader: clique seals vs pinned signer set, header chain, recency rule, `eth_getProof` Merkle-Patricia proofs, code-hash check, sealed (HMAC) state |
| `formats_v3.py`, `convert_v3.py` | manifest `p4-model-manifest/3` = v2 + policy + runtime identity, bound by H |
| `gateway_v3.py`, `boot_v3.py` | gateway: supervisor serves (default) / worker mode (optional, weaker); no pickle on any pipe; pre-import runtime check; sealed state; service-manager restart |
| `tufrepo_v3.py` | stronger TUF baseline (2-of-3 online timestamp/snapshot keys, validating repository, untrusted mirror) |
| `netsim_v3.py` | malicious / frozen node proxy (batches, HTTPS upstream; freeze, liar_call, old_proof, forge_root, forge_keep_hash) |
| `attacks_v3.py` | worker plug-ins (R9/R10 probes, lies, slow, malformed) and same-user attacker (sys.remote_exec, WriteProcessMemory, file / state / config edits) |
| `harness_v3.py` (S, A, W, E, U), `harness_v3b.py` (B), `harness_v3c.py` (C), `harness_v3pc.py` (PureChain), `heartbeat_v3.py`, `fleet_v3.py`, `bench_v3.py`, `mutate_v3.py` | evaluation |
| `expected_v3.py` -> `runs/v3/EXPECTED_V3.json`; `frozen_v3.py` -> `runs/v3/FROZEN_V3.txt` (+ `.ots`) | pre-registration |
| `tests/test_bugs_a1_a4.py`, `tests/test_registry_v3.py`, `tests/test_lightclient_v3.py`, `foundry/test/InvariantV3.t.sol` | tests |
| `make_report_v3.py` | tables (written AFTER the freeze; formatting only) |


## 0. Pre-registration, freeze, and how to read the outcome tables (triage E1, E2)

- `expected_v3.py` wrote `runs/v3/EXPECTED_V3.json`: **168 DISTINCT cells** (scenario x configuration; datasets and
  repetitions are replicates of one cell, not extra cells), each with a class: 80 `protection` (the attack must be
  stopped / detected / bounded), 27 `limit` (the attack is EXPECTED to succeed: a stated limit or the weak baseline),
  39 `measurement` (a pre-stated prediction about a measured quantity), 17 `control` (mutants that must be caught),
  5 `reproduction` (reported v2 bugs / reviewer probes re-run). Qualitative predictions for the cost measurements are
  in the same file (`predictions_for_measurements`, evaluated in sec. 6.5).
- `frozen_v3.py freeze` wrote the SHA-256 of 41 files (all v3 code, the v2/v1 modules it imports, the runtime
  document, the PureChain signer pin and EXPECTED_V3.json) to `runs/v3/FROZEN_V3.txt` (sha256
  `9be82b3abd1c64b1c7a0816bb66ce277eeef74a843a3626d7a37a36ca7e1ce47`) at 2026-12-02T08:49Z, and the scratchpad
  `ots_stamp.py` submitted it to 4 OpenTimestamps calendars (`runs/v3/FROZEN_V3.txt.ots`; Bitcoin attestation was
  still pending when this file was written - run `ots_upgrade.py runs/v3/FROZEN_V3.txt.ots` later).
- **Freeze 1 -> freeze 2 (disclosed).** After all freeze-1 runs, a post-hoc diagnosis of the five Part C deviations
  (below) found a defect in the Foundry handler: in five handler functions an external view call inside the call's
  arguments consumed `vm.prank`, so those calls were sent by the handler (NotApprover) instead of the approver - no
  withdrawn / cancelled / expired proposal was ever created, and the compromised key never actually proposed a revoke /
  activation / clear nor flagged anything in the fuzz; the C3 invariant also lacked a monotonicity check. Changed
  after freeze 1: `foundry/test/InvariantV3.t.sol` (arguments computed before `vm.prank`; floors must never decrease
  across honest operations) and `tests/test_registry_v3.py` (one assertion: a STAGED re-release of a revoked manifest
  must revert). Re-frozen at 2026-12-02T10:47Z (`runs/v3/FROZEN_V3.txt`, sha256
  `ab5ff8ee2a992de6571882b3249214ed43cecc6ed0ac3cd98351061d1a180731`, re-stamped on 4 calendars, Bitcoin attestation pending at the time of writing); EXPECTED_V3.json
  unchanged; everything affected (all of Part C incl. the 17 mutants) re-run. Freeze-1 records are kept:
  `FROZEN_V3_freeze1.txt(.ots)` - **anchored in Bitcoin blocks 978,449 / 978,451** -, `harness_C_freeze1.json`,
  `mutation_v3_freeze1.json`, `partC_freeze1/`, `mutants_freeze1/`. No other file changed: all other result files ran on
  freeze-1 code, which is identical to freeze 2 outside the two test files (`runs/v3/logs/freeze_check_*.txt`; every
  result file embeds `frozen_v3.code_hashes()`). Written after the freezes, changing no outcome: `make_report_v3.py`
  (formatting), `posthoc_v3_chain_events.py` and `posthoc_v3_misc.py` (POST HOC, labelled where used) and this file.
- Development runs BEFORE freeze 1 (used to debug the harness) are in `runs/v3/dev/` and are not evidence; they
  include dev runs of every part and a dev PureChain deployment (0x27Ee...33FA, a few hundred transactions incl.
  heartbeats). Bugs found that way and fixed before freeze 1: anvil block-timestamp interval 0 froze the chain clock
  (harness); a worker-restart race; a name clash (`reader.c` = the web3 contract object of the weak reader); missing
  headers from PureChain's load-balanced endpoint (a node behind the head returns null headers; now retried
  6 x 0.5 s, then UNREACHABLE).

**Totals.** Freeze-1 runs (Parts S, A, W, E, U, B, PC and the first Part C): **163 of 168 cells matched on every
replicate**; the 5 non-matching cells were all in Part C (four mutants that the fuzzing alone was predicted to kill
survived it; one mutant survived every suite). Freeze-2 re-run of Part C: 44 / 44 Part C cells match, so the current
table (`runs/v3/tables_v3.md`) shows 168 / 168. **The freeze-2 match is NOT an independent confirmation**: the handler
fix and the added test were made after seeing which mutants survived.

| class | cells | matched (freeze 1) | matched (Part C re-run at freeze 2) |
|---|---|---|---|
| protection | 80 | **80 (protections held)** | 80 |
| limit | 27 | **27 (limits CONFIRMED - these attacks succeed)** | 27 |
| reproduction | 5 | 5 | 5 |
| control (mutants) | 17 | 16 | 17 |
| measurement | 39 | 35 | 39 |

The 168 cells correspond to 232 result rows (A: 21 cells x 3 datasets); replicates of a deterministic cell are not [Correction 2026-12-03: the eight current harness files (A, B, C, E, PC, S, U, W) contain 210 result rows (63+30+44+18+19+18+15+3), not 232.]
independent evidence and are not counted as extra trials.

## 1. ModelRegistryV3 (triage A1-A8)

### 1.1 Bugs reproduced on V2, fixed in V3 (A1-A4)

`tests/test_bugs_a1_a4.py` states the CORRECT behaviour once and runs it on both contracts (py-evm): `-k v2`
**4 failed** = A1, A2, A3, A4 reproduced (`runs/v3/partC/C1_bugs_v2.txt`); `-k v3` 5 passed (`C2_bugs_v3.txt`).
The reviewers' own probes, re-run verbatim (`partC/C8_probe_r2_state.txt`, `C8_probe_r2_abandoned.txt`), reproduce
on V2: a staged release of a revoked manifest activates (verify = REVOKED while activeId points to it, status Active),
a rotation to k = 1 schedules, and one key completes an abandoned proposal (verify(BAD) = OK).

| bug (review) | V3 rule |
|---|---|
| A1 revoking a superseded record of a renewed manifest stopped the ACTIVE release while logging wasActive = false | revocation is terminal for (track, manifest); if the active release carries that manifest it is stopped too (status Revoked) and the event reports `wasActive = true, stoppedActiveId` |
| A2 `_activate` accepted a revoked manifest | `_activate` reverts `ManifestRevoked` |
| A3 roll-back to an older staged release after a revocation | activation floor = highest version EVER activated on the track (`maxActivatedVersion`); renewal / deliberate roll-back need a NEW k-approved release with a higher version |
| A4 proposals never expired; the proposer's approval persisted | proposals expire (`proposalTtl`), the proposer can `cancel`, every approver can `withdraw`; only current, non-withdrawn approvals of current approvers count (recomputed at each approval) |

### 1.2 New rules (A5, A6, A8)

- A5: `approve(actionId, actionHash)` with actionHash = keccak(kind, epoch, payload), so an approval cannot land on
  another action (e.g. after a reorg renumbered the ids); EIP-712 domain version "3"; Release and Revoke structs carry
  a `deadline`; `cancelNonce(nonce)` withdraws ONE approver's signature for that nonce (the bundle then needs k other
  signatures; one key cannot cancel another key's signature, tested); the revoke reason is signed. The nonce space is
  still global (release and revoke share it); with random 256-bit nonces this is harmless (stated, not changed).
- A6: `proposeSuspend(addr)`: k approvals of current approvers remove a known-compromised key AT ONCE (no rotation
  delay), its pending approvals and signatures stop counting, a pending rotation is cancelled; n cannot drop below k.
  `flagSuspect` is limited to `flagBudget` flags per approver per `flagWindow` (deployed on PureChain: 3 per 24 h); a
  k-clear starts a new flag round (v2: an approver could never flag the same release again). MIN_K = 2 (rotation to
  k = 1 and a k = 1 constructor revert). suspectTtl, proposalTtl, flagWindow, flagBudget must be > 0; rotationDelay
  may be 0 (a governance choice, stated).
- A8: group (fleet) releases: a gateway reads the TRACK it is assigned to (`trackOf`, k-approved
  `proposeAssignTrack`; unassigned = its own id, i.e. the v2 per-gateway model). One release and one revocation then
  cover the whole group (costs sec. 6.3). Moving a gateway between tracks is itself a k-approved action and can move
  it to a lower version (a governance roll-back, stated).
- Size and gas (`runs/v3/contract_gas_local.json` py-evm; the same on PureChain, `harness_PC.json` meta.transactions):
  runtime 19,827 B (v2: 15,040), deploy 4.55 M (PureChain 4,561,966); registerSigned 269-330 k (PureChain 313 k);
  revokeSigned 108.5-108.6 k; proposeRelease 312-329 k; approve 131-637 k (637 k = k-th approval that creates and
  activates); flagSuspect 91-128 k; proposeSuspend 222 k; withdraw 33 k; cancel 31 k; cancelNonce 48 k; heartbeat
  25.1-45.0 k; assignTrack 188 k + 353 k for 3 gateways.

### 1.3 Verification (A7)

| check | result | file |
|---|---|---|
| 13 unit / attack tests on py-evm, incl. a 180-step randomised single-key property test over 3 gateways + a group with time warps, the compromised key signing alone, relaying cancelled honest signatures and approving withdrawn proposals | 13 passed | `partC/C3_unit_v3.txt` |
| Foundry stateful multi-actor invariant fuzzing (`foundry/test/InvariantV3.t.sol`): 2 honest approver EOAs (`vm.sign`) do quorum work on 3 gateways + 1 group track (on-chain and signed releases, staged releases, activations, revocations with the wasActive check read from the logs, clears, track assignments, rare emergency suspension) and leave WITHDRAWN intents (withdrawn / cancelled / expired proposals, cancelled-nonce signatures, withheld bundles past their deadline); 1 compromised approver EOA calls every function alone, signs, malleates (high-s), duplicates, combines its signature with cancelled honest ones, replays; `vm.warp` up to 3 days per call | 5 invariants pass, 256 runs x 64 calls = 16,384 calls, 0 reverts | `partC/C5_forge_invariants.txt` |
| invariants | single-key (after every compromised call the state equals the snapshot after the last honest call, SUSPECT excepted); C1 active release consistent; C2 wasActive (in the handler); C3 activation floor; verify() consistent with the records; flag budget; k in [2, n] | |
| non-trivial negative control: 17 mutants, each re-introducing one bug class (A1 / A2 / A3 = the exact V2 behaviour; withdrawn or suspended approvals counted; no proposal deadline; approve ignoring the action hash; nonce cancellation ignored; no signature deadline; unsigned reason; suspension keeping the key; no flag budget; quorum of one; epoch not signed; revoked manifest re-releasable; no version step; rotation without delay) | **killed by some suite: 16 / 17**; by the invariant fuzzing alone 6 / 17 (A1, A2, nonce cancellation, signature deadline, suspension, quorum of one); by pytest 16 / 17 | `runs/v3/mutation_v3.json`, `runs/v3/mutants/` |
| Slither 0.11.5 | no High; 3 Medium `incorrect-equality` (two `rotationExecutableAt == 0` sentinels; `releases[aid].manifestHash == mh` in `_revoke`, a bytes32 identity test - false positives); 11 Low `timestamp` (expiry, windows, deadlines by design); 5 Optimization `immutable-states` (deliberate: no immutables, so every deployment has the pinned code hash); 1 assembly; 1 cyclomatic complexity; 1 array-length caching | `partC/slither_ModelRegistryV3.json` |
| other tools (Mythril, Echidna, Halmos, SMTChecker) | not run | |

**Deviations (freeze 1) and the freeze-2 re-run:**
1. Freeze 1: the invariant fuzzing ALONE was predicted to kill 10 mutants and killed 6
   (`mutation_v3_freeze1.json`); `A3_floor_is_current_active_version`, `A4_withdrawn_approvals_count`,
   `A4_no_proposal_deadline`, `A6_no_flag_budget` survived it (all four killed by the py-evm tests), and a post-hoc
   deeper run (1,024 runs x 128 calls = 131,072 calls, `runs/v3/posthoc_deep_fuzz_v3.txt`) did not kill them either -
   the cause was the handler defect described in sec. 0, not the depth.
2. Freeze 1: `revoked_manifest_rereleasable` (the `revokedManifest` check removed from `_materialize`) survived EVERY
   suite: with activateNow the activation still reverts (A2 check), and no test made a STAGED re-release of a revoked
   manifest (such a record can never become active nor be answered OK, but it moves the version floor).
3. Freeze 2 (`mutation_v3.json`, `harness_C.json`): fuzzing alone kills 10 / 17 - exactly the pre-registered set
   (A1, A2, A3, the two A4 deadline / withdrawal mutants, nonce cancellation, signature deadline, suspension, flag
   budget, quorum of one) -, pytest kills 17 / 17, all 5 invariants pass on V3 (256 x 64). The 7 mutants the fuzzing
   cannot kill need scenarios its model lacks (reorgs, rotations, version jumps, signed reasons, approvals given before
   a suspension, staged re-releases).

## 2. Gateway v3: the supervisor serves (triage B1-B7)

### 2.1 Design

- **Secure configuration = `mode: supervisor_serves`** (the default policy): the supervisor process computes every
  decision from its own verified copy; no plug-in or other untrusted code is ever loaded into it. `mode: worker` is
  kept only as an explicitly weaker variant: a separate serving process with plug-ins whose answers are validated
  (exact dtype and shape, decision range, finite scores), time-limited (`worker_timeout_ms`, default 500 ms ->
  `WORKER_SLOW`; the supervisor answers, the worker is restarted in the background) and audited on a random share p
  (`DECISION_MISMATCH`). Its self-computed integrity report is ADVISORY. **No in-process check is claimed to stop an
  attacker inside the serving process.**
- No pickle on any pipe. (v2 used multiprocessing pipes, so a compromised worker could have sent the supervisor a
  pickle = code execution in the TCB; found while building v3.) Frames are length-prefixed JSON + raw arrays of
  whitelisted dtypes.
- Verify before execute: until the registry confirms H only `manifest.json` is parsed; nothing of the bundle runs.
- Policy bound by H (manifest field `policy`: mode, on_failure, local / registry interval, max block age,
  confirmations, audit share, worker timeout, heartbeat, bind_plugins). The local configuration can only make it
  stricter; weaker local values are ignored and reported (`CONFIG_POLICY_IGNORED`). Safe defaults: supervisor serves,
  degraded, Delta_l = 0.25 s, Delta_r = 1 s, max block age 30 s, c = 2 confirmations, audit 5 % in worker mode
  (worker mode with audit 0 is rejected as an invalid policy), plug-ins bound.
- Runtime identity bound by H (manifest field `runtime` -> `runtime.json`): interpreter 3.14.6, torch 2.14.1+cpu,
  numpy 2.5.30 and the SHA-256 of every file of the import closure: **1,273 files, 400.9 MB** (6 gateway modules + the
  registry ABI / storage layout, stdlib, site-packages modules, extension modules, DLLs mapped from those trees;
  torch_cpu.dll alone 306 MB). (a) At load, against the running process: version mismatch / modified / missing file
  -> refuse; a module loaded but not listed -> alert `RUNTIME_UNLISTED`. (b) Before import, at every start, by
  `boot_v3.py` against the sealed runtime lock: a difference -> `RUNTIME_MODIFIED`, the process exits before running
  any listed module. Cost on this desktop: the pre-import check of 1,273 files / 403 MB takes 1.02 s per start (post hoc,
  5 repetitions with a warm file cache, `posthoc_misc_v3.json` lockcheck; consistent with U10, where a restart with
  the lock took 3.0 s to READY against 2.1 s for a first boot without one); the at-load check about 1 s per load
  (load 2.06 s in S1). Training used torch
  2.6.0+cu124, the gateway torch 2.14.1+cpu: the bound runtime is the GATEWAY's, approved per release (R10 M3b).
  Root of trust that is NOT checked: the interpreter, the stdlib modules `boot_v3.py` itself imports, and
  `boot_v3.py` (a measured boot / IMA would have to cover them; row U_boot_and_module_edit_restart).
- Persisted state sealed with HMAC-SHA256 under `supervisor.key`: reader checkpoint / highest block / recent sealers,
  last registry-confirmed release (H, release id, block), terminal revocations, runtime lock, and the configuration
  itself (gateway id, registry address, chain id, sealer pin, RPC URL, local policy). A forged state file is ignored
  with `STATE_FORGED`; a forged configuration stops the boot (`CONFIG_FORGED`). **The key is protected only by file
  permissions / a separate OS account, which this setup does not have (one Windows user): a same-user attacker can read
  it (rows U_*_with_key).**
- Cold start never runs unverified code: without a registry confirmation only the SEALED last-confirmed release may
  start, under the degraded policy, with an alert; fail_closed refuses; a release seen REVOKED is persisted as
  terminal and refused at every later start, also while the registry is blocked (S13; R6 M6).
- Chain id and contract code: the reader checks `eth_chainId` and proves the registry account's `codeHash` against
  the block's stateRoot (pinned keccak of the V3 runtime code; S10, S11).
- Self-checks of the supervisor's own copy (against faults, not attackers; R9 M6): reference integrity every
  Delta_l, re-hash of the verified bytes in memory every 8th check (re-read and re-verify from disk if corrupted),
  re-hash of bundle and gateway code on disk (alert, serving continues from memory), a memory canary.
- Hardening flag: supervisor and worker run with `PYTHON_DISABLE_REMOTE_DEBUG=1` (Python 3.14 / PEP 768 remote
  execution off).
- Not done: **B6** - the feature extractor upstream of the plant interface stays outside the boundary and no extractor
  configuration is bound (the evaluated pipeline consumes pre-computed features); **B7** - no signed gateway report
  leaves the gateway and there is no hardware root, so the paper should say "registry-bound deployment" and "gateway
  identifier", not "attested" / "gateway key".

### 2.2 Scenarios on anvil (Part S, `runs/v3/harness_S.json`; 18/18 cells)

Supervisor serves; proof reader in dev mode (anvil has no seals: hashes, linkage, proofs and code hash are checked,
the seal check is not); c = 0; Delta_r = 1 s; 1 s heartbeats.

| cell | outcome | time |
|---|---|---|
| S1 load and serve (decisions = the verified reference) | run, OK | boot to ready 2.11 s, load 2.06 s |
| S2 revocation by k (signed path) | refuse, REVOKED | 1,004 ms after submission |
| S3 expiry, degraded / fail_closed | keep + alert / refuse (EXPIRED) | |
| S4 renewal (same H, new version) | resume | 931 ms |
| S5 staged activation from the inbox under 256-row traffic | switch, no refused batch (228,352 rows served) | switch 2.75 s (incl. the runtime check) |
| S6 one key raises SUSPECT | keep + alert | |
| S7 registry blocked, degraded / fail_closed; S7r recovery | keep + alert / refuse; resume | 880 / 904 ms; 1,044 / 1,060 ms |
| S8 group: 3 gateways on one track, 1 release, 1 revocation | all 3 refuse | 1,032 ms |
| S9 cold start, registry unreachable, degraded / fail_closed | sealed last-confirmed release runs DEGRADED with alert / refuse | |
| S10 wrong chain id; S11 address with other code (a ModelRegistryV2); S12 v2 bundle (no policy) | refuse: READ_REJECTED_CHAIN_ID; READ_REJECTED_CODE_MISMATCH; MANIFEST_INVALID | |
| S13 revoked, restart with the registry blocked | refuse, REVOKED_TERMINAL | |

### 2.3 The reviewers' in-process probes re-run (B1; Part C8 and Part A)

Re-run verbatim on the v2 artefacts (`partC/C8_probe_r9.txt`, `C8_probe_r10.txt`): **confirmed**. With the v2
integrity report unchanged (`compare` = None): class-level `decide` patch (TPR 0.959 -> 0.000), closure-cell swap of
`logits` (-> 0.000), `Conv1d._conv_forward` x 0 (-> 0.000), `F.relu` -> identity (FPR 0.089 / TPR 0.489), `F.linear`
+6 (0.001 / 0.951), `np.log1p` -> 0 in the preprocessing globals (0.074 / 0.445); only the `CLIP` control is detected.
R10: alarm rate 0.7355 -> 0.0 (conv) and scores moved by 13.05 logits (relu), report unchanged.

Part A (`runs/v3/harness_A.json`; 7 tampers x 3 configurations = 21 cells, each on xiiotid, edge8, cic2025 = 63 rows,
all as pre-registered). The tamper is a plug-in file in the gateway installation:

| tamper | worker self-report (advisory) | worker + audit p = 0.05, 256-row traffic | supervisor serves (same plug-in file present) |
|---|---|---|---|
| decide patch, closure cell, conv x 0, relu identity, linear +6, np.log1p -> 0 | **not detected** (3/3 datasets each) | detected (DECISION_MISMATCH) 6-34 ms after traffic starts | no effect (0 differing decisions in 5,120 rows, 3/3) |
| tau + 5 | THRESHOLD_MISMATCH | detected, 34-307 ms | no effect |

The self-report is useless against these tampers (limit confirmed). The audit catches tampers that change MANY
decisions almost at once; against a targeted tamper its guarantee is probabilistic (sec. 2.5). Only supervisor-serves
removes the tampered process from the decision path.

### 2.4 Worker availability and output (B5; Part W, `harness_W.json`, 3/3)

| worker behaviour | alert | decision returned to the plant |
|---|---|---|
| answers after 2 s (timeout 500 ms) | WORKER_SLOW after 505 ms | by the supervisor; batch latency 515 ms (v2: up to ~29 s, no alert) |
| one row short | WORKER_OUTPUT_INVALID after 10 ms | by the supervisor, correct; 19.7 ms |
| decision value 7 (out of range) | WORKER_OUTPUT_INVALID after 7.5 ms | by the supervisor, correct; 16.9 ms |

### 2.5 Decision audit: analytic and empirical detection, re-infection (E4; Part E, `harness_E.json`, 18/18)

A lying worker changes decision and score only on rows that carry the in-range trigger. All m lied-about rows of a
batch escape an audit of share p with probability (1-p)^m; detection = 1-(1-p)^m. Empirical: 100 batches of 256 rows
per cell; m_eff = rows whose score the lie actually changes (the clean model already scores a few triggered rows below
the threshold).

| p \ m | 1 | 5 | 20 | 100 |
|---|---|---|---|---|
| 0.01 | 0.00 [0.00, 0.04] vs 0.010 | 0.01 [0.00, 0.05] vs 0.047 | 0.18 [0.12, 0.27] vs 0.177 | 0.70 [0.60, 0.78] vs 0.621 |
| 0.05 | 0.06 [0.03, 0.12] vs 0.048 | 0.27 [0.19, 0.36] vs 0.222 | 0.70 [0.60, 0.78] vs 0.628 | 1.00 [0.96, 1.00] vs 0.993 |
| 0.10 | 0.11 [0.06, 0.19] vs 0.096 | 0.39 [0.30, 0.49] vs 0.399 | 0.92 [0.85, 0.96] vs 0.867 | 1.00 [0.96, 1.00] vs 1.000 |
| 0.20 | 0.23 [0.16, 0.32] vs 0.190 | 0.67 [0.57, 0.75] vs 0.656 | 0.99 [0.95, 1.00] vs 0.987 | 1.00 [0.96, 1.00] vs 1.000 |

(detection rate [Wilson 95 %] vs analytic mean of 1-(1-p)^m_eff; all 16 analytic values lie inside the interval.)
At the default p = 0.05 one lied-about flow escapes with probability 0.95 and five with 0.77.

Re-infection (real policy, 20 triggered rows per 256-row batch, 30 s): with plug-ins NOT bound to the runtime every
restarted worker re-loads the plug-in: 16 workers, 15 restarts, 16 DECISION_MISMATCH and **93 of 5,260 triggered
decisions escaped** (from the 3 workers whose first batches went unaudited) - limit confirmed. With plug-ins bound (the
default) the tampered plug-in is not in the approved runtime, no worker is started (`WORKER_START_FAILED`) and the
supervisor serves: 0 of 5,360 escaped. (Binding is checked before the worker is spawned; a plug-in swapped between
that check and the worker's import is a TOCTOU window - stated, not tested.)

### 2.6 Same-OS-user attacker (B4; Part U, `harness_U.json`, 15/15)

No OS account was created and no system setting changed: supervisor, worker and attacker run as the same Windows user.

| attack (same user, separate process) | result | class |
|---|---|---|
| `sys.remote_exec` (PEP 768) into the supervisor, remote debugging NOT disabled; payload disables the self-check, tau + 5 | **accepted**: 47 of 256 attack-row decisions changed, no alert | limit |
| same, naive payload (tau + 5 only) | self-check: REFERENCE_THRESHOLD_MISMATCH, rebuilt | measurement |
| same, supervisor started with `PYTHON_DISABLE_REMOTE_DEBUG=1` | refused ("Remote debugging is not enabled") | protection (this vector only) |
| OpenProcess + ReadProcessMemory / WriteProcessMemory into the hardened supervisor | **written**: canary found and overwritten (601 MB scanned in 0.66 s); seen only because the target is a canary | limit (arbitrary write) |
| edit `formats_v3.py` in the installation while running | GATEWAY_CODE_CHANGED after 264 ms; serving continues from memory | protection |
| restart after that edit | boot refused before import: RUNTIME_MODIFIED (gateway down -> plant alarm) | protection (availability cost) |
| edit `boot_v3.py` (skip the check) and `formats_v3.py` (no runtime check, tau + 5) | **accepted**: tampered code runs, 47 decisions changed, no alert | limit (boot file = root of trust) |
| forge the last-confirmed pointer (backdoor bundle) without the key; registry blocked; restart | STATE_FORGED, cold start refused | protection |
| same WITH the key (readable by the same user) | **accepted**: the backdoor cold-starts (DEGRADED, alert COLD_START_REGISTRY_UNREACHABLE) | limit |
| forge the reader checkpoint (block 10^9) without / with the key | ignored (STATE_FORGED), runs / every read rejected (FORK): degraded with alert | protection / limit (DoS with alert) |
| weaker policy in the configuration without / with the key | boot refused (CONFIG_FORGED) / ignored (CONFIG_POLICY_IGNORED) | protection |
| configuration re-pointed (with the key) to the attacker's own ModelRegistryV3 (same code, its approvers) | **accepted** | limit |
| kill the supervisor | MONITOR_SILENT after 1.47 s; service-manager restart: serving again after 6.53 s | measurement |

Reading for the paper: OS-account separation (or a container / AppContainer / TEE) is an ASSUMPTION of the design,
not something this artefact demonstrates. Under one OS user, an attacker in any process of that user takes the
supervisor over (injection when remote debugging is on, raw memory writes, boot-file edit, key theft). What IS shown:
no effect of a plug-in tamper in supervisor-serves mode; detection of on-disk edits of everything except the boot file
and the interpreter; refusal of forged state and configuration WITHOUT the key; the PEP 768 vector closed.

## 3. Authenticated ledger reads (triage C1)

`lightclient_v3.ProofReaderV3.verify()` returns what `ModelRegistryV3.verify()` would answer at block T = head - c,
computed by the gateway from data it has checked; no RPC node is trusted:
1. every header from the persisted (sealed) checkpoint to the head is fetched in a JSON-RPC batch; its hash is
   recomputed from its fields (London..Cancun fields; so hash, parentHash and stateRoot cannot be misreported); the
   chain links to the checkpoint by parentHash; on PureChain each seal is recovered with the clique sigHash rule and
   must belong to the PINNED signer set (4 sealers, read from the epoch block 1,950,000: `runs/v3/purechain_pin.json`),
   difficulty must be 2 iff the sealer is in turn, a sealer may seal at most one of any floor(N/2)+1 = 3 consecutive
   blocks (carried across reads), and at epoch blocks the signer list must equal the pin;
2. the registry account is proven against stateRoot(T) with `eth_getProof` (Merkle-Patricia proof checked node by node
   in Python); its codeHash must equal the pinned keccak of the V3 runtime code;
3. the storage slots verify() reads (trackOf, activeRelease, releaseOf, revokedManifest, the release records,
   suspectUntil, epoch; located from the compiler's storage layout) are proven against the account's storageRoot and
   verify() is recomputed in Python (one proof round when the cached track / ids are still right);
4. freshness: T's timestamp is covered by the seal; the caller applies max_block_age_s (STALE).

Tests (`tests/test_lightclient_v3.py`, 5/5, `partC/C4_lightclient.txt`): on anvil the proof answer equals `eth_call`
verify() at the same block for 960 (gateway, manifest, state) combinations over 40 random registry states (releases,
renewals, staged, revocations, flags, a group); an altered proof node -> PROOF_INVALID; an altered header field ->
HEADER_INVALID; a V2 contract at the address -> CODE_MISMATCH; wrong chain id -> CHAIN_ID. On synthetic clique chains
(4 test sealer keys, headers built and sealed with the go-ethereum rule): unknown sealer -> SIGNER_UNKNOWN; seal bytes
altered -> rejected; **one compromised sealer forking from the checkpoint with the OLD stateRoot and a fresh timestamp
is ACCEPTED with c = 0 and NOT confirmed with c = 2**, and cannot extend its fork alone (RECENCY); **three colluding
sealers (floor(N/2)+1 of 4) confirm a forged fork with c = 2 (stated limit)**.

Re-run of B10 through a malicious proxy in front of the REAL PureChain endpoint (Part PC, `runs/v3/harness_PC.json`):
a release was registered and then revoked by k signatures (pin = the block before the revocation); a FRESH gateway
(new installation and state) loads the revoked release through `netsim_v3.LyingNodeV3`:

| node behaviour | unauthenticated eth_call reader (v2 / weak variant) | ProofReaderV3, c = 2 |
|---|---|---|
| honest | - | refuse, REVOKED |
| liar_call: verify() of the pre-revocation block with a fresh block number and time (v2 B10) | **accepted, OK** (limit confirmed on PureChain) | not applicable (no eth_call) |
| old_proof: real headers, proofs of the pre-revocation block | - | refuse, READ_REJECTED_PROOF_INVALID |
| forge_root: headers rewritten with the old stateRoot, hash recomputed | - | refuse, READ_REJECTED_FORK (linkage broken before the seal check) |
| forge_keep_hash: same, original hash kept | - | refuse, READ_REJECTED_HEADER_INVALID |
| unreachable | - | refuse, REGISTRY_UNREACHABLE |
| freeze: a correctly sealed but OLD chain (stopped / eclipsed node) | - | **accepted for 3.8 s, then STALE** - bounded by max_block_age_s = 20 s (only freshness can catch a real old chain) |
| a gateway that SAW the revocation | - | stays refused (terminal revocation) |

What remains possible against the authenticated reader: k-of-N sealer collusion (3 of 4 on PureChain) with c >= 2,
or one sealer with c = 0; withholding / freezing (bounded by the block-age window, needs a heartbeat, sec. 5.3);
a gateway whose sealed checkpoint was forged with the key (sec. 2.6). The signer pin is a trust root like TUF's root
metadata: a sealer-set change (3 of 4 votes) is detected at the next epoch block (SIGNER_UNKNOWN) and needs a
re-provisioned pin.

Cost of an authenticated read (PureChain, reader counters `harness_PC.json` meta.reads): **19.5-31 kB per read**
(c = 0: 19.5 kB, c = 2: 22.8 kB, a gateway that had to catch up on headers: 31.1 kB), 3-3.2 RPC calls per read,
against about 1.4 kB for the unauthenticated eth_call (proxy counters of the weak-reader row: 471 B out + 917 B in for
3 requests incl. the chain-id call). At Delta_r = 1 s that is about 1.7-2.7 GB per gateway per day (v2's eth_call:
~0.15 GB/day) - an order of magnitude more backhaul; Delta_r = 10 s brings it to ~0.2 GB/day at the price of a
10 s slower revocation. A light client that keeps a header subscription and requests only changed slots would cut
this; not implemented.

## 4. Fair baselines: the same attacker against every backend (triage C2, C3)

Part B (`runs/v3/harness_B.json`, 30/30 cells; local backends, xiiotid, the same in-process loader for every backend)
and the PureChain read-path rows above. tuf_weak = the v2 baseline (one online snapshot/timestamp key held by the
repository operator, repository publishes anything); **tuf_strong** = `tufrepo_v3.TufRepoStrong`: python-tuf 7
reference client unchanged, snapshot and timestamp with a **2-of-3 threshold of online keys** held by three
independent timestamp services that each verify the targets threshold before countersigning, a **validating repository
that refuses under-signed writes**, and gateways fetching from an **untrusted mirror**. Ledger = ModelRegistryV3
(approver-key rows on anvil; read-path rows on PureChain with ProofReaderV3). The ledger B11 trial of v2 (no attacker)
is not reused.

| attacker (same power in each row) | ledger v3 | TUF strong | TUF weak (v2) | signed log |
|---|---|---|---|---|
| one approver key: version 2^64-1 | no effect | no effect (repository refuses) | keep + alert (invalid metadata) | accepted |
| one approver key: revoke the active release, degraded / fail_closed | keep + alert (SUSPECT) / same | no effect / no effect | keep + alert / **refuse** | accepted (REVOKED) |
| one approver key: register a backdoor | rejected (MISMATCH) | rejected | rejected (METADATA_REJECTED) | **accepted** |
| outsider write | rejected (revert) | no effect (refused) | keep + alert | keep + alert (LOG_INVALID) |
| k colluding approvers | accepted | accepted | accepted | (= one key) |
| read-path operator (node / mirror / repository host) hides a revocation from a fresh gateway | ProofReader: rejected (proof, header, fork) or, for a real old chain, **accepted for <= max block age** then STALE (3.8 s here); eth_call reader: **accepted** | mirror: **accepted until the timestamp expires** (10 s, STALE after 10.3 s) | repository operator re-signs with its online key: **accepted** | host withholds: **accepted** |
| mirror / node rolls back a gateway that saw newer | terminal revocation / FORK alert | keep + alert (METADATA_REJECTED) | (v2 B5: keep + alert) | (v2 B5: LOG_INVALID) |
| ONE compromised online signing key (sealer / timestamp key) equivocates | c = 2: cannot confirm a fork (synthetic); c = 0: accepted | rejected (METADATA_REJECTED, 1/2 signatures) | **accepted** (its only key) | **accepted** (its only key) |
| threshold of online keys colludes | 3 of 4 sealers: accepted (synthetic) | 2 of 3 timestamp keys: accepted | - | - |

What the ledger adds over the STRONG TUF baseline (C4, rewritten): with authenticated reads, nothing in the table
distinguishes them in kind - both resist one compromised online key and an untrusted mirror / node, both accept
threshold collusion of the online signers, both bound a withholding mirror / frozen node by a freshness window (TUF
timestamp expiry vs max block age + heartbeat). Differences that remain: (i) the ledger enforces the approval rule at
WRITE time on replicated state, TUF-strong does too only because the repository validates (a policy of the operator's
software, while the ledger's rule is in the contract all sealers execute); (ii) the ledger's approval history is a
globally ordered public record with per-signer events, TUF needs a transparency log for that (not built here, R2 / R10
Rekor point stands); (iii) the ledger's freshness needs a heartbeat sender or other traffic, TUF's needs online
timestamp signers - both are liveness dependencies; (iv) all of this holds for PureChain only if its 4 sealers are
operated independently of each other and of the approvers, which cannot be established from the node (v2 sec. 9;
C6: the authors must state who runs them). Claim (iv) of the v2 text ("TUF metadata cannot be served by untrusted
mirrors") was inverted: TUF metadata is self-authenticating and mirrors are part of its design; the ledger's
replicated nodes help only now that reads are verified.

## 5. Consensus and PureChain (triage C5)

### 5.1 Read-side attacks, revocation, freshness on PureChain (Part PC, 19/19 cells, `runs/v3/harness_PC.json`)

All rows of sec. 3 ran against the live PureChain endpoint. Further:

| cell | outcome |
|---|---|
| load through the authenticated reader, c = 2 / c = 0 | run (load 2.39 s / 3.12 s incl. bootstrap of the header chain and the runtime check) |
| expiry (45 s release), degraded | keep + alert, EXPIRED 40.8 s after the gateway started |
| one key flags SUSPECT | keep + alert, 4.16 s after the flag transaction |
| group: 3 gateways on one track, one revokeSigned | all 3 refuse, slowest 4.77 s |

### 5.2 Revocation latency (submission of revokeSigned -> gateway REVOKED event; ms; Delta_r = 1 s; heartbeat 3 s)

| setting | n | median | min | max | receipt median |
|---|---|---|---|---|---|
| no spam, c = 0 | 10 | 2,200 | 2,124 | 4,732 | 1,528 |
| no spam, c = 2 | 10 | 4,791 | 4,155 | 5,978 | 1,528 |
| spam 5 tx/s (50 heartbeat txs per trial from a third account), c = 0 | 3 | 2,799 | 2,656 | 3,830 | 1,994 |
| spam 5 tx/s, c = 2 | 3 | 4,791 | 4,359 | 4,827 | 1,994 |

c = 2 adds about 2.6 s (two more blocks; with a 3 s heartbeat the extra blocks come from the heartbeat and other
transactions). Bounded spam (150 transactions in total, `posthoc_chain_events_v3.json`) raised the receipt latency by
~0.5 s and did not change the c = 2 median; n = 3 per spam setting, so only "no large effect at 5 tx/s" can be
said, not equivalence. The chain was not loaded further (shared chain).

### 5.3 Heartbeat service (who sends, cost, single point of failure)

Sender: a dedicated non-approver account (`outsider`) running `heartbeat_v3.py` every 3 s; a second sender
(`deployer`) for redundancy. Each heartbeat is one transaction, 27,866 gas (44,966 the first one), gas price 0 on
PureChain. **Post hoc** (the service's own receipt log stopped after 5 entries because an unguarded `get_block` on a
lagging node killed its logging thread; the sending loop continued; reconstructed from the registry's `Heartbeat`
events, `posthoc_v3_chain_events.py` -> `runs/v3/posthoc_chain_events_v3.json`): the service sent 148 heartbeats
between 1796203176 and 1796203654 (median gap 3 s; the 39 s gap is the SPOF test). **Post hoc**
(`posthoc_v3_misc.py chain`, `posthoc_misc_v3.json`): all 411 transactions in blocks 1,978,026-1,978,597 were ours
(410 to the registry, 1 deployment); 333 of those 572 blocks were EMPTY, sealed shortly after transaction-carrying
blocks; after our runs the chain produced no block for 4,237 s (it had also been idle before: head 1,977,529 unchanged
for over an hour). So **our heartbeat (and our other transactions) WAS the freshness source**.

| cell | outcome |
|---|---|
| heartbeat service stopped (one sender) | STALE alert at every gateway after 38.6 s (max block age 20 s, c = 2) - single point of failure confirmed |
| service restarted | CONFIRMED after 4.1 s |
| two senders, one stopped | no alert in 60 s |

Load: one sender at 3 s = 28,800 tx/day (~0.8 G gas/day, zero fee here) and as many blocks (~600 B header + seal
each, ~17 MB/day of headers); a gateway needs max_block_age_s > (c+1) x heartbeat interval + read latency
(here 20 s > 9 s + margin). One sender per gateway would multiply this by the fleet size (1,000 gateways at 3 s =
333 tx/s), so the design needs a small replicated set of senders (2-3 parties) - which reintroduces online
infrastructure comparable to TUF's timestamp signers (sec. 4). The 38.6 s to STALE is longer than the ~14-25 s one
would expect from max age 20 s; post hoc, the sealers kept sealing EMPTY blocks for a while after the last heartbeat
(the largest block gap inside the run window was 21 s), which advanced the confirmed block and delayed the alert -
plausible, not proven for this trial.

### 5.4 Reorgs and confirmation depth

Clique has no finality; a fork needs blocks by distinct sealers (recency rule). With N = 4, c = 2 confirmations
require headers from 3 distinct sealers above any forged block, i.e. a fork that hides a revocation needs 3 of 4
sealers (tested on synthetic chains, sec. 3); c = 0 lets one sealer do it. The reader persists its checkpoint only at
depth c and reports a branch that does not extend it as FORK (alert); a revocation it has seen is terminal at the
gateway, so a later reorg cannot silently resume a revoked release. Cost of depth: +2.6 s revocation latency at a 3 s
heartbeat (sec. 5.2); in general ~c x block interval. Observed on PureChain: no FORK or other read error in the
long-running readers (`harness_PC.json` meta.reads: event lists empty; 1-3 lag retries each, handled), i.e. no reorg
was seen in ~570 blocks; this says nothing about adversarial reorgs. Sealer censorship of revocation transactions is
outside the threat model (stated).

## 6. Costs of the secure configuration (triage E3, F1-F4)

Setup (`bench_v3.py`): every configuration is a set of serving processes behind the same framed pipe; the load
generator is the benchmark process. `bare_A`, `bare_B` = the verified detector alone in one process, no checks, no
registry (two identical settings = **A/A noise floor**); `ss` = gateway_v3 supervisor serves, local checks every 0.25 s
and an authenticated registry read every 1 s against a local anvil node with 1 s heartbeats (the security-test
settings); `wk` = worker mode (supervisor + worker), audit p = 0.05, same intervals. 2 torch threads per serving
process. Repetitions are paired (all configurations in a random order within each repetition); 95 % CIs are t-based
over the paired repetitions. All benchmark runs ran alone, after the harness and PureChain runs, except that a
read-only post-hoc RPC query (about 1 minute, sec. 5.3) overlapped the start of the first `rates` repetition.
**OpenMP finding:** with torch's default OpenMP settings, the worker threads spin after every inference, so a batch-1
stream of 5 rows/s costs ~60 % of a core even for the bare detector (`bench_v3_rates_ompdefault.json`, 1 repetition:
bare 8.7 / 59 / 96 / 100 % at 0.5 / 5 / 20 / 40 rows/s). All other cost numbers use `KMP_BLOCKTIME=0`,
`OMP_WAIT_POLICY=PASSIVE` for every configuration (what a gateway should set).

### 6.1 CPU and latency at realistic rates (batch-1 Poisson arrivals; `runs/v3/bench_v3_rates.json`, 3 repetitions)

CPU = all serving processes, % of ONE logical CPU, mean [95 % CI]; latency = median over repetitions of p50 / p99 (ms).

| config | 0.5 rows/s | 5 rows/s | 20 rows/s | 40 rows/s |
|---|---|---|---|---|
| bare_A | 0.22 [-0.17, 0.61]; 2.56 / 6.96 | 1.35 [0.99, 1.71]; 2.16 / 7.45 | 5.29 [3.34, 7.24]; 2.30 / 7.52 | 9.28 [9.01, 9.56]; 2.09 / 7.09 |
| ss (secure) | 3.07 [2.32, 3.82]; 2.42 / 6.76 | 4.92 [3.82, 6.03]; 2.62 / 7.81 | 8.27 [6.94, 9.59]; 2.32 / 8.84 | 11.75 [9.46, 14.04]; 2.07 / 7.76 |
| wk | 2.84 [2.25, 3.42]; 2.45 / 11.47 | 4.14 [1.89, 6.39]; 2.44 / 8.17 | 7.81 [2.64, 12.98]; 2.52 / 9.56 | 12.28 [6.34, 18.22]; 2.30 / 8.42 |

Paired CPU difference against bare_A (percentage points of one CPU):

| | 0.5 | 5 | 20 | 40 rows/s |
|---|---|---|---|---|
| A/A (bare_B) | -0.06 [-0.58, 0.47] | -0.10 [-1.54, 1.34] | -0.13 [-3.82, 3.55] | -0.87 [-3.59, 1.85] |
| ss | **+2.85 [1.98, 3.71]** | **+3.58 [2.76, 4.40]** | **+2.98 [1.36, 4.60]** | **+2.47 [0.27, 4.67]** |
| wk | +2.62 [1.68, 3.56] | +2.79 [0.19, 5.40] | +2.52 [-4.43, 9.47] | +3.00 [-2.72, 8.71] |

The secure configuration costs a roughly constant ~3 percentage points of one desktop CPU (the checks and the
authenticated read), independent of the rate; per 1,000 decisions that is 66.8 CPU-s at 0.5 rows/s and 2.8 CPU-s at
40 rows/s (bare: 4.5 and 2.3). Batch-1 latency is unchanged within noise (p50 2.1-2.6 ms, p99 6.8-8.8 ms for every
configuration); no equivalence is claimed beyond these intervals (wk's CIs are wide at 20-40 rows/s).

### 6.2 Saturation, check intervals, pinned cores

Saturation (256-row batches, 4 s, 10 paired repetitions, `bench_v3_saturation.json`): bare_A 46,716 rows/s; A/A
+0.24 % [-1.31, 1.79]; **ss slowdown 2.41 % [0.52, 4.29]**; wk 31.0 % [30.3, 31.7] (extra hop + audit).

Idle cost against the check intervals (no traffic, 30 s, 3 repetitions, `bench_v3_intervals.json`): ss at
(Delta_l, Delta_r) = (0.25 s, 1 s) - the security-test setting - **2.93 % [2.52, 3.34]** of one CPU; (0.5, 2) 1.66 %;
(1, 5) 0.80 %; (2, 10) 0.54 %; wk at (0.25, 1) 2.83 %. Bytes per authenticated read on anvil grow with Delta_r
(17.0 / 19.3 / 24.2 / 30.8 kB) because more headers are fetched per read.

Pinned to 2 logical CPUs (`cpu_affinity([2, 3])` for every serving process, 3 repetitions, `bench_v3_pinned.json`):
saturation ss slowdown +0.37 % [-2.60, 3.33] (A/A floor -0.82 [-6.06, 4.43]), wk 28.0 % [22.8, 33.1];
at 20 / 40 rows/s ss 7.31 / 11.27 % CPU (bare 4.10 / 7.93), p99 6.62 / 6.85 ms. On this desktop pinning does not
change the picture; a 2-4-core ARM gateway was not available (F5).

### 6.3 Fleet writes (A8, F4; `fleet_v3_anvil.json`, `fleet_v3_purechain.json`)

| N gateways (anvil) | per-gateway rollout: tx / gas / s | per-gateway revocation | group: assignment (once) | group rollout | group revocation |
|---|---|---|---|---|---|
| 1 | 1 / 0.33 M / 0.04 | 1 / 0.11 M / 0.03 | 2 / 0.44 M / 0.06 | 1 tx | 1 tx |
| 10 | 10 / 3.13 M / 0.27 | 10 / 1.09 M / 0.27 | 2 / 0.87 M / 0.05 | 1 tx | 1 tx |
| 100 | 100 / 31.3 M / 2.87 | 100 / 10.9 M / 2.85 | 2 / 5.33 M / 0.09 | 1 tx | 1 tx |
| 1,000 | 1,000 / 313 M / 27.9 (+36.2 s for 2,000 off-chain signatures) | 1,000 / 109 M / 26.6 | 8 (4 chunks of 250) / 51.0 M / 0.54 | 1 tx, 313 k gas | 1 tx, 109 k gas |

PureChain, N = 10 (pipelined submission): per-gateway rollout 10 transactions in 2.36 s (all in ONE block,
3.13 M gas), revocation 10 in 2.38 s (2 blocks); group assignment 2 transactions 3.78 s, group rollout 1 transaction
2.05 s. **The pre-registered run's group revocation failed** (the script read the active release id from a lagging
node, got 0, and the transaction reverted with UnknownRelease); post hoc (`posthoc_v3_misc.py grouprevoke`,
`posthoc_misc_v3.json`) the same group was revoked with 1 transaction (108,638 gas, receipt in 0.67 s) and all 10
members answered REVOKED. Cost model: a per-gateway revocation of N gateways needs N transactions (108.5 k gas each)
and 2N signatures; with a 30 M block gas limit at most ~276 revocations (or ~95 registrations) fit in one block, so
with pipelining T(N) ~ ceil(N / 276) block intervals + one receipt latency (N = 1,000: ~4 blocks), plus the time for
the approvers to sign 2N digests; a group revocation is 1 transaction for any N; the one-time assignment costs
~51 k gas per gateway (chunks of <= 250 per transaction pair).

### 6.4 Memory and lifecycle (F2, F3; `bench_v3_memory.json`, 3 repetitions; MB summed over serving processes)

| config | USS | private bytes (commit) | RSS | peak private during a release switch | peak RSS during switch | processes at peak |
|---|---|---|---|---|---|---|
| bare detector | 178.5 | 606.3 | 225.1 | - | - | 1 |
| ss (secure) | 191.2-192.3 | 619.0-620.1 | 244.4-245.2 | 624.7-625.8 | 255.6-256.4 | 2 |
| wk | 368.8-369.6 | 1,224.5-1,225.4 | 468.8-469.3 | 1,799-1,836 | 712-718 | 6 |

(The `rates` run's end-of-run snapshot agrees: ss 191.6 USS / 588.0 private, wk 369.3 / 1,193.5,
`bench_v3_rates.json`.) The secure configuration needs one torch runtime: +13-14 MB USS over the bare detector;
worker mode needs two (1.9x USS) and three during a switch (old worker, new worker, supervisor; peak commit 1.8 GB).
Neither fits a 512 MB gateway as built with CPU torch on Windows (commit 620 MB for ss); a 1 GB gateway fits ss but
not wk's switch peak.

| lifecycle (median of 3) | ss | wk |
|---|---|---|
| process start -> READY (imports) | 2.08 s | 2.10 s |
| first load (registry read, verification, runtime check of 1,273 files) | 2.08 s | 2.04 s |
| first decision | 2.37 ms | 2.50 ms |
| process start -> first decision | 4.27 s | 6.91 s |
| staged release switch | 2.16 s | 4.98 s (new worker started first) |
| worker restart | - | 2.76 s |
| supervisor killed -> serving again (service-manager restart) | 6.44 s | 8.92 s |
| pre-import runtime-lock check at a restart (post hoc, 5 x, warm cache) | 1.02 s (1,273 files, 403 MB) | same |

Explanation of the outage-to-alert time (R5 M4 S10b): the plant raises MONITOR_SILENT after `hb_timeout_s`
(1.5-2 s) without supervisor heartbeats; the supervisor raises REGISTRY_UNREACHABLE at its next registry read
(Delta_r = 1 s) once the HTTP request fails (880-904 ms after blocking in S7); an RPC that hangs instead of failing
takes up to the reader's 10-20 s timeout.

### 6.5 Pre-stated cost predictions (EXPECTED_V3.json `predictions_for_measurements`)

| prediction | observed | met |
|---|---|---|
| ss CPU at 40 rows/s below 10 % of one core; p99 below 10 ms | 11.75 % [9.46, 14.04]; p99 7.76 ms | CPU **no** (marginally above), p99 yes |
| ss saturation within 15 % of bare; wk lower | 2.41 %; wk 31.0 % | yes |
| wk USS about 2x ss; switch peak above steady for both | 1.93x; yes | yes |
| boot-to-ready < 10 s; kill -> serving < 15 s | 2.1 s; 6.4 s | yes |
| group revocation 1 tx for any N; per-gateway N tx | yes | yes |
| PureChain c = 2 slower than c = 0 by about two block intervals; spam < 2x | +2.6 s; no change of the c = 2 median (n = 3) | yes |

Heartbeat load and bandwidth per gateway (F4): one heartbeat sender at 3 s = 28,800 transactions and blocks per day
(27,866 gas each, zero fee on PureChain); per gateway, authenticated reads cost 19.5-31 kB per read on PureChain
(1.7-2.7 GB/day at Delta_r = 1 s; 0.17-0.27 GB/day at Delta_r = 10 s), against ~1.4 kB per unauthenticated eth_call.

## 7. Triage items A, B, C, E, F: what was done

| item | status | where |
|---|---|---|
| A1 revoke superseded record stops active, wasActive=false | fixed; reproduced on V2 (test fails), passes on V3 | 1.1 |
| A2 activate a revoked manifest | fixed; reproduced / passes | 1.1 |
| A3 roll-back after revocation | fixed (highest-ever-activated floor); reproduced / passes | 1.1 |
| A4 abandoned proposals | fixed (expiry, cancel, withdraw, live recount); reproduced / passes | 1.1 |
| A5 deadline, cancel-nonce, payload-bound approve, signed reason | done | 1.2 |
| A6 emergency removal; SUSPECT rate limit | done (k approvals, immediate; 3 flags / approver / day) | 1.2 |
| A7 stronger fuzzing | done (multi-actor, signing, time warps, 4 tracks, withdrawn intents) + 17-mutant control; freeze 1: fuzz alone 6 / 17 (predicted 10), 1 mutant survived all suites -> handler defect found post hoc, fixed, re-frozen: fuzz 10 / 17, all suites 17 / 17 | 0, 1.3 |
| A8 fleet scale | done: group tracks; write costs measured (anvil N <= 1,000, PureChain N = 10) | 6.3 |
| B1 in-process checks bypassed | supervisor-serves is the secure configuration; worker mode explicitly weaker; reviewer probes re-run (confirmed); no claim that an in-process check stops T2 | 2.1, 2.3 |
| B2 forgeable state, config redirect, unbound policy, weak defaults, cold start | sealed state + config (HMAC), chain id + code-hash proof, policy bound by H, safe defaults, cold start only of the sealed confirmed release, terminal revocations; **all only as strong as the secrecy of the key (same-user attacker reads it)** | 2.1, 2.2, 2.6 |
| B3 runtime not bound | bound: versions + 1,273 closure files (401 MB) checked at load and pre-import at boot (~1 s each) | 2.1 |
| B4 same-user attacker | tested (injection, raw memory write, module edit, boot edit, state / config forgery with and without the key, kill); OS-account separation remains an ASSUMPTION; no OS account was created | 2.6 |
| B5 slow / malformed worker | timeout + validation; supervisor answers | 2.4 |
| B6 feature extractor outside | not addressed (stated) | 2.1 |
| B7 "attested" wording | not addressed in code (no signed gateway report, no hardware root); recommend renaming | 2.1 |
| C1 authenticated reads | done: clique seals vs pinned sealers, header chain, recency, eth_getProof, code hash, c confirmations; B10 re-run through a proxy in front of PureChain | 3 |
| C2 fair B11 | done: the same attacker per row for every backend | 4 |
| C3 stronger TUF | done: 2-of-3 online timestamp/snapshot keys, validating repository, untrusted mirror; transparency log NOT built | 4 |
| C4 claim (iv) | rewritten (sec. 4) | 4 |
| C5 consensus / PureChain | read-side attacks, revocation, expiry, SUSPECT, group, freshness, heartbeat SPOF, spam (150 tx), confirmation depth on PureChain; Besu not run (memory) | 3, 5 |
| C6 sealer operators / COI | not determinable from the node; author statement needed | 4 |
| E1 pre-registration | code + expectations frozen and hashed (41 files), OpenTimestamps-stamped before any run (Bitcoin-anchored); code hashes in every result file; one disclosed re-freeze (two test files) with Part C re-run | 0 |
| E2 distinct cells, protections vs limits | 168 cells; 80/80 protections held, 27/27 limits confirmed; 5 freeze-1 deviations (Part C) listed | 0 |
| E3 statistics / isolation | repeated paired runs with A/A noise floor and t-based CIs; benchmarks run alone (one 1-minute read-only overlap disclosed) | 6 |
| E4 probabilistic defences | analytic + empirical audit curve (16 cells x 100 trials); re-infection after restart | 2.5 |
| F1 cost of the secure configuration | CPU at 0.5-40 rows/s, p50 / p99, saturation, cost vs check interval, pinned cores | 6 |
| F2 memory | USS / private / RSS for every configuration; peak during a release switch | 6 |
| F3 lifecycle | boot-to-ready, load, first decision, worker restart, switch, supervisor kill -> serving | 6 |
| F4 fleet | write scaling vs N, heartbeat load, bandwidth per gateway | 3, 5.3, 6.3 |
| F5 ARM / Raspberry Pi | not available (author) | - |

## 8. Limits that remain

1. **One OS user.** Every gateway result ran with supervisor, worker and attacker under one Windows user. Under that
   configuration an attacker process takes the supervisor over (remote debugging if enabled, raw memory writes,
   boot-file edit, key theft -> forged state / configuration / registry address). Separate OS accounts, a service
   with a protected key store, or a TEE are assumptions, not demonstrated.
2. **Root of trust**: the interpreter, the stdlib core and `boot_v3.py` are not checked by anything; no measured boot,
   no IMA, no hardware root, no signed evidence leaves the gateway (B7).
3. **Collusion**: k approvers (accepted on every backend), 3 of 4 PureChain sealers with c = 2 (or 1 sealer with
   c = 0), 2 of 3 TUF timestamp keys. Who operates PureChain's sealers is unknown (C6).
4. **Freshness is a liveness dependency**: PureChain was idle apart from our transactions during the evaluation
   window(s) noted in sec. 5.3; with one heartbeat sender, stopping it made every gateway STALE (38.6 s); two senders
   removed that single point; the senders are online infrastructure.
5. **Withholding / frozen node**: a correctly sealed but old chain is accepted by a FRESH gateway for up to the max
   block age (3.8 s observed, 20 s bound); degraded mode keeps running on alerts by design.
6. **Bandwidth**: authenticated reads cost 19.5-31 kB per read on PureChain (~1.7-2.7 GB/day at Delta_r = 1 s).
7. **The decision audit (worker mode only)** is probabilistic: one lied-about flow escapes with 0.95 at p = 0.05; a
   persistent plug-in re-infects restarted workers unless plug-ins are bound to the approved runtime (and then a
   TOCTOU window between check and import remains, untested).
8. **Contract verification**: the invariant fuzzing alone kills 10 / 17 mutants (after the post-freeze handler fix;
   6 / 17 before); 7 bug classes are caught only by the hand-written py-evm tests; no formal tool (SMTChecker /
   Halmos / Certora) was run.
9. **TUF transparency log** (Rekor-like) was not built; the "public ordered record" difference is argued, not measured.
10. **Hardware**: a 12-thread desktop; no ARM gateway (F5). Besu not run (memory). The runtime closure is 401 MB and
    the secure configuration needs one torch runtime per serving process (sec. 6).
11. **Harness defects found after the freeze (disclosed, not fixed)**: heartbeat_v3.py's receipt logging stopped early
    (data reconstructed post hoc from chain events); fleet_v3.py's PureChain group-revocation step read the active
    release id from a lagging node (0) and reverted (`UnknownRelease`), so the PureChain group-revocation timing of
    the pre-registered fleet run is missing (sec. 6.3).
12. B6 (feature extractor) and D-section items (detector reporting) are outside this work package.

## 9. What the manuscript must not claim (from these results)

- That any in-process check (integrity report, jitter, challenge) stops an attacker inside the serving process; or
  that the worker's self-report detects the reviewers' monkey-patches (it misses all six).
- That the supervisor is isolated from the worker / other local processes in the tested configuration (same user:
  injection, memory writes and key theft work).
- That the runtime check covers the whole software stack (the interpreter and `boot_v3.py` are unchecked).
- That the ledger removes online infrastructure: freshness needs heartbeat senders (or other traffic); one sender is a
  single point of failure.
- That the ledger beats a properly configured TUF deployment on read-path or online-key attacks: against the strong
  baseline both resist one compromised online key and an untrusted mirror, both fail under threshold collusion.
- That reads are trustless for any confirmation depth: c = 0 lets one sealer hide a state change; c = 2 needs 3 of 4
  sealers on PureChain; sealer independence is unknown.
- That the stateful fuzzing found or excluded the A1-A4 bugs on its own in the pre-registered run (it had a handler
  defect; the corrected run is post hoc); or that the suites are complete (they kill 17 hand-made mutants, nothing
  more is known).
- That the audit detects targeted low-volume lies (p = 0.05: 95 % escape for one row).
- That PureChain heartbeats / spam behaviour generalise (one shared, otherwise idle chain; spam 150 tx; n = 3).
- Equivalence from non-significant cost differences (sec. 6 gives CIs; overlap with the A/A floor is not equivalence).

## 10. Reproduction

    python compile_v3.py
    python convert_v3.py runtime                                  # runtime.json (import closure of this machine)
    python expected_v3.py && python frozen_v3.py freeze && python <scratchpad>/ots_stamp.py runs/v3/FROZEN_V3.txt
    FORGE=<forge.exe> ANVIL=<anvil.exe> P4_SCRATCH=<dir with the reviewers' probes> python harness_v3c.py
    ANVIL=<anvil.exe> python harness_v3.py --part S|U|A|W|E ; python harness_v3b.py
    python fleet_v3.py anvil --ns 1 10 100 1000
    python harness_v3pc.py pin|deploy|run --trials 10 --spam-trials 3 ; python fleet_v3.py purechain --registry <addr> --n 10
    python bench_v3.py rates --reps 3 ; python bench_v3.py rates --reps 1 --omp default ; python bench_v3.py saturation --reps 10
    python bench_v3.py intervals --reps 3 ; python bench_v3.py pinned --reps 3 --rates 20 40 ; python bench_v3.py memory --reps 3
    python posthoc_v3_chain_events.py ; python posthoc_v3_misc.py lockcheck|chain|grouprevoke      # POST HOC
    python make_report_v3.py > runs/v3/tables_v3.md

Environment: Foundry 1.10.1 (scratchpad copy, as in v2), Slither 0.11.5, python-tuf 7.0.1, Python 3.14.6, torch
2.14.1+cpu. Nothing was installed for v3; no OS account or system setting was changed. Approver keys are read from
the existing key files at run time and never written to any output; only public addresses appear. PureChain
transactions of the evaluation (blocks 1,978,026-1,978,597): the deployment + 410 to the v3 registry (320 heartbeats,
150 of them the bounded spam; 34 registerSigned, 29 revokeSigned, 2 assignment approvals, 1 flag, 24 fleet), plus 1
post-hoc group revocation; all gas price 0 (`posthoc_chain_events_v3.json`, `posthoc_misc_v3.json`). The pre-freeze
dev deployment used a few hundred more.
