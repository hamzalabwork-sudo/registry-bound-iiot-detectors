# Revision v5: the reader as trust boundary, revocation over any channel, TUF behind the hardened supervisor, OS isolation, availability (2026-12-03)

Work package for round-4 triage (reviews/round4/TRIAGE.md, R1-R10) - "one more full round". v1-v4 code, results and
registries are untouched; v5 lives in new files (`*_v5*.py`, `ModelRegistryV5.*`, `runs/v5/`). Progress log with every
development run, freeze and deviation: `runs/v5/PROGRESS.md`; cell-by-cell scoring: `python score_v5.py >
runs/v5/tables_v5.md` (+ `runs/v5/score_v5.json`). Every number below names its source file (all under `runs/v5/`
unless stated). Hosts: the Windows 11 desktop (Python 3.14.6, torch 2.14.1+cpu, 12 logical CPUs, ~3.7 GB RAM free)
and the shared s28 server (Ubuntu 22.04, 28 cores, Python 3.13 venv, torch 2.15.0+cpu; host load 18-33 during the
runs - each result file records `host_before` / `host_after` load).

**PureChain v5 registry: `0xdfE8A2021d40Ab35f44089B13048270c1885CE02`** (ModelRegistryV5, block 1,982,939, deploy gas
5,222,640, fresh v5 test keys - deployer, relayer, 3 approvers, k = 2; on-chain runtime-code keccak = artefact
`0x04a58c72...a622`; `purechain_v5.json`, `deployments/v5_purechain_*.json`; signed trust anchor
`anchor_purechain.json`).

## 0. Pre-registration, freezes and how to read the tables

- `expected_v5.py` wrote `EXPECTED_V5.json` (202 cells: 64 protection, 12 limit, 19 control, 107 measurement; 18
  `known_before_freeze` = outcomes seen in development unit tests) BEFORE any v5 harness run. Every cell has a
  categorical outcome or a numeric range or a repetition count; there is no "measured" oracle. Randomised cells list
  their seeds. The file also holds the pre-stated deviation-attribution rule (harness / environment / system) and the
  definition of "confirmatory" ("first observation on the code of the FIRST freeze, not known before").
- Development before the freeze: unit tests only (`tests/test_registry_v5.py` 4, `test_lightclient_v5.py` 8,
  `test_tuf_v5.py` 3, `test_gateway_v5.py` 1 functional smoke on the desktop, `test_gateway_v5_tuf.py` 1 on s28,
  `test_backdoor_v5.py` 8) and the backdoor smoke runs on train-derived smoke data (`PROGRESS_backdoor.md`).
- Every freeze file is stamped twice: OpenTimestamps (4 calendars; the original `.ots` files are never touched -
  Bitcoin upgrades are made on `cp -p` copies) AND an RFC 3161 timestamp from freetsa.org (`openssl ts`), verified
  against `tsa/cacert.pem` + `tsa/tsa.crt`, which gives an authenticated submission time today:

| freeze | file (sha256) | RFC 3161 time (UTC) | why | cells first run on it |
|---|---|---|---|---|
| 1 | `FROZEN_V5.txt` (c6ef7d22...7853) | 07:58:40 | initial | none |
| 2 | `FROZEN_V5_freeze2.txt` (30eb852f...52b8) | 08:04:35 | desktop TLS interception: B / W / FL moved to s28 (harness only) | A (both), M0-M2 first run, G01-G02w |
| 3 | `FROZEN_V5_freeze3.txt` (58501cc5...84d8) | 08:08:39 | G03 attack argument too long (harness) | G (all, final), K, F |
| 4 | `FROZEN_V5_freeze4.txt` (33754a21...2bd7) | 08:15:22 | M reused a supervisor M2 had driven into REFUSED (harness) | M (2nd run) |
| 5 | `FROZEN_V5_freeze5.txt` (68eb0b7b...75bb) | 08:20:10 | s28 egress breaks ~half the TLS handshakes to PureChain: ledger availability moved to the desktop (harness) | AD, E |
| 6 | `FROZEN_V5_freeze6.txt` (de596cc4...b6d5) | 08:22:15 | M5 type-pointer address on a non-PIE interpreter (harness) | M (final) |
| 7 | `FROZEN_V5_freeze7.txt` (c2a57872...aa90) | 08:33:47 | G05 restored bytes but not mtime of a shared venv file -> stale .pyc broke later relaunches (harness) | A-tuf (final) |
| 8 | `FROZEN_V5_freeze8.txt` (e55a94d9...d71c) | 08:46:58 | X work dir never created (harness) | X |
| 9 | `FROZEN_V5_freeze9.txt` (ee05fb29...08f5) | 08:51:06 | backend guards for split B / W / FL runs (harness) | B, W, FL (ledger halves), CD first run |
| 10 | `FROZEN_V5_freeze10.txt` (73377534...fe17) | 10:21:13 | CD measured the Windows venv launcher's CPU (harness) | CD (final); after the s28 reboot: A-tuf, M, B / W / FL TUF halves, C, S (s28 `chain_f10`); backdoor run 2 |
| 11 | `FROZEN_V5_freeze11.txt` (b7a49539...0c83) | 12:58:04 | **v5.1 system fixes** (reader A4, bounded persistence) + v5.1 pre-registration `EXPECTED_V5_1.json` (sec. 18) | all V51 cells only |
| 12 | `FROZEN_V5_freeze12.txt` (cfcf58e1...65cb) | 14:33:57 | C crashed: bare reference server missing the model-library path (harness) | none (C failed again, #24) |
| 13 | `FROZEN_V5_freeze13.txt` (e5a82201...69c0) | 14:35:32 | C: gateway id reused from the crashed attempt (harness) | C (final; v5.1 system code) |

Bitcoin anchoring (upgraded COPIES in `ots_upgraded/`, originals untouched): freezes 1-3 in blocks 978,595 /
978,598, freezes 4-6 in block 978,598, freezes 7-9 in blocks 978,601 / 978,602 / 978,608, freeze 10 in 978,608 / 978,618
(upgrade 2026-12-04 ~00:05 KST); freezes 11-13 still pending when this was written. The RFC 3161 times are the
authenticated submission times; every freeze precedes the first cell that ran on it (PROGRESS.md times).

EXPECTED_V5.json is identical in all thirteen freezes. The system code (contract, reader, TUF reader, launcher, boot,
gateway, channel, formats) is identical in freezes 1-10; freezes 11-13 contain the v5.1 reader and gateway (sec. 18),
and the only v5 part that ran on that code is C (freeze 13, sec. 8.2). Every other change was harness / attack tooling
(all listed in PROGRESS.md with the evidence). **Confirmatory status: by the pre-stated definition no v5 cell except
the 52 D cells is confirmatory**,
because no cell ran under freeze 1 (a harness-only relocation forced freeze 2 before the first cell). We report cells
as "first observed on code frozen with unchanged expectations" and give the freeze of each first observation.
Exception: the 52 backdoor D cells ran (21:48-22:19 KST, after freeze 10) on `backdoor_v5.py` / `consistency_v5.py`
byte-identical to freeze 1 and were never observed before, so they meet the pre-stated definition literally.
Result files record the code hashes and the freeze current when they were WRITTEN (`code.freeze_file`); the freeze a
part STARTED under is in PROGRESS.md.

## 1. Item 1 - the reader under colluding sealers (R2 M1-M3/M6, R6 M5, R10 M4)

### 1.1 Contract changes (ModelRegistryV5.sol, 22,340 B runtime)

| R2/R6/R10 finding | V5 mechanism (contract) | reader rule (lightclient_v5) |
|---|---|---|
| cancelled signatures resurrected (R2 M1a) | `withdraw(digest)` per signer and action digest; also a signed withdrawal statement accepted over any channel | A2: a counted signer must not have withdrawn that digest (proven slot or external statement) |
| expired / never-relayed signatures installable (M1b) | every stored Auth has `recordedAt` (relay block time) | A4: `deadline >= recordedAt`, `recordedAt <= ts(T)`; a record NEW to this gateway (same track) must be recorded after the gateway's last verified view |
| rotated-out sets keep authority (M1c, R6 M5c, R10 M4a) | SIGNED per-epoch counters (`actionSeq`, `revSeq`, nonce = counter + 1); a set record signs the high-water marks AND hash chains of all digests of the epoch it closes (`digestAt[epoch][class][counter]`); no enabling action while a rotation is pending; a revocation cancels a pending rotation | A3: an old-epoch record must be at a counter <= the signed mark AND its digest must be the one in the closed epoch's signed digest list |
| assignment floor on unsigned id (M2) | the assignment's signed (epoch, counter) | A6: floor on (epoch, counter); `trackOf == 0` refused once an assignment was accepted |
| pending rotation adopted early; cancelled rotation resurrected; k == n (M6) | rotation signs `executableAt`; k-signed cancellation record stored per rotation payload | A5: adopt only when ts(T) >= signed executableAt; never with a valid cancellation (proven or any channel); n >= k + 1 |
| TOFU anchors (R6 M5a, R10 M4b, R9 minor 8) | - | A1: provisioned trust-anchor file (sealers, epoch-0 approvers, registry, code hash, chain id, checkpoint) with k approver signatures, checked at install and every start |
| re-anchor not linked (R6 M5b) | - | headers hash-linked from the last checkpoint to the head; seals on the head window and on every epoch header |
| heartbeat writes registry storage (R5 M3) | no `heartbeat()`; freshness traffic = plain 0-value transactions | account-only proof when the storage root is unchanged |

Gas on py-evm (`contract_gas_local_v5.json`): deploy 5.22 M; registerSigned 558 k (staged 396 k); activateSigned
333 k; assignTrackSigned 408 k (1 gateway) / 1.04 M (10); revokeSigned 317 k; rotateSigned 460 k;
cancelRotationSigned 263 k; withdraw 48 k (the suspendSigned figure in that file is a reverted call and is not
reported).

### 1.2 Part K - forged storage on anvil (= colluding sealers) and synthetic clique chains (`harness_v5_K.json`)

24/24 cells as pre-registered (desktop; first run under freeze 3 code, which equals freeze 1 for every file Part K
uses). 15 of them repeat unit-test outcomes (known before the freeze).

| cell | outcome |
|---|---|
| K01 unsigned active record / K02 one-key record | refused SIGNATURE_INVALID |
| K03 signature withdrawn on chain, re-used by sealers + a compromised key | refused |
| K04 same, withdrawal slot hidden, signed withdrawal delivered over another channel | refused |
| **K05 same, hidden, no other channel** | **accepted (limit)** |
| K06 deadline before recordedAt / K07 new record back-dated before the last view | refused |
| K08 rotated-out key + one current key sign at a new counter / K09 at a re-used counter | refused (high-water / digest chain) |
| K10 a legitimate old-epoch release, fresh gateway after a rotation | accepted (control) |
| K11 old signed assignment copied to a fresh id / K12 trackOf reset to 0 after assignment | refused ROLLBACK |
| K13 pending rotation adopted before executableAt / K14 cancelled rotation resurrected (cancellation proven) / K15 (cancellation hidden, delivered externally) | refused |
| **K16 cancelled rotation, cancellation hidden, no other channel** | **accepted after its signed executableAt (limit)** |
| K17 forged set record with k == n | refused |
| K18 legitimate rotation followed; K19 two different actions under one signed counter | accepted; refused SIGNATURE_INVALID:EQUIVOCATION (evidence kept) |
| K20 anchor with k-1 signatures / K21 anchor with k == n | refused ANCHOR_INVALID |
| K22 390-block gap > max_catchup, synthetic clique chain, 5 seeds | linked to the checkpoint 5/5 |
| K23 head of another history with the same sealers, 5 seeds | refused FORK 5/5 |
| K24 epoch header in the gap lists another sealer set, 5 seeds | refused SIGNER_SET_CHANGED 5/5 |

### 1.3 Property-based adversarial differential fuzzing (`harness_v5_F.json`, `fuzz_reader_v5_seed5.json`, `_seed6.json`)

hypothesis, 2 seeds x 401 cases (1 honest + 400 with 1-6 storage mutations each: random words, bit flips, zeroing,
copying REAL signed Auth blocks between records, cloning releases to fresh ids, pointing trackOf / assignmentOf /
activeRelease anywhere, epoch changes, manifest swaps, revocation flags), 4 gateways x 10 manifests x {fresh reader,
history reader} = 32,080 answers per seed. Oracle P1-P3 against the honest history (11 (gateway, manifest) pairs ever
OK, 1 manifest ever revoked), P4 (no mutation) against the contract's verify().

| seed | OK answers | rejected (SIGNATURE_INVALID / ROLLBACK) | REVOKED answers | P4 mismatches | P1-P3 violations | cell |
|---|---|---|---|---|---|---|
| 5 | 2,010 | 6,388 / 1,151 | 2,501 | 0 | **3** | DIFF |
| 6 | 1,715 | 7,709 / 2,384 | 2,161 | 0 | **7** | DIFF |

All 10 violations are ONE scenario (P1, FRESH reader, gateway g2 of a group, manifest m4): in the honest history the
approvers had registered a release on g2's OWN track after g2 had been assigned to the group; colluding sealers reset
trackOf[g2] to 0, and a fresh reader - which never saw the assignment - accepts that genuinely k-signed own-track
release. The history reader (which had accepted the assignment) refuses it (K12 rule). This is "sealers hide a newer
state change (the assignment) from a gateway that never saw it", but the pre-registered P1 oracle counts it, so both
fuzzing cells FAILED as registered (system deviation, not re-scored). Remedy (not implemented): the contract should
refuse a release on the own track of an assigned gateway, or own-track releases should sign the gateway's assignment
counter. No P2 (rollback below a floor) and no P3 (forged terminal revocation) violation in 802 cases. Mutation
testing of the reader's guards (asked by R2 M3) was NOT done.

## 2. Item 2 - a k-signed revocation over ANY channel (`harness_v5_X.json`, desktop gateways, anvil)

The reader accepts self-authenticating messages (`accept_external`): EIP-712 k-signed revocations (epoch rules A3
apply), signed withdrawals, k-signed rotation cancellations; the TUF reader accepts the k-signed `revocations` role
metadata (verified against its trusted targets delegation). Accepted revocations are stored as terminal in the
MAC-protected release state and forwarded once to gossip peers. Channels: registry, plant push (authenticated
channel), UDP gossip between gateways, an HTTPS feed (e.g. a mirror).

| cell (freeze 8) | outcome |
|---|---|
| X05 forged revocation (1 approver + 1 outsider) pushed | rejected, keeps serving |
| X04 k-signed revocation censored by the registry, no other channel | keeps serving (limit) |
| X01 same revocation pushed over the plant channel | unavailable (revoked), 15 ms after the push |
| X02 pushed to a peer gateway, gossiped to this one | unavailable, 13 ms |
| X03 published on an HTTPS feed | **DIFF: kept serving** - environment: the feed was a self-signed HTTPS server on the desktop's loopback and the desktop antivirus re-signs loopback TLS with an untrusted root, so the pinned-CA poll never verified (sec. 0, freeze 2). The feed channel is NOT demonstrated. |
| X06 restart while the registry still hides the revocation | refused REVOKED_TERMINAL |
| X07 TUF: repository withholds the revocation, signed metadata pushed | unavailable, 9 ms |
| X08 alerts at the external sink | 41 signed events verified, 0 rejected |

Does this close "sealers hide revocation"? For every gateway that ANY honest channel reaches, yes (X01, X02, X07,
terminal across restarts X06), and a forged message cannot stop a gateway (X05). What remains: (i) a gateway that no
honest channel reaches still runs a censored-revoked release (X04, the limit); (ii) withdrawals and rotation
cancellations hidden on every channel (K05, K16); (iii) the push / gossip / feed channels are availability channels -
an attacker who controls the gateway's network can block them too (eclipse), and the fallback is the availability
policy (sec. 6); (iv) old-epoch revocations need the closed epoch's digest list, which a gateway can only obtain from a
registry read (an external old-epoch revocation is refused until then).

## 3. Item 3 - the hardened supervisor over TUF, end to end

**TUF setup (`tuf_v5.py`, fair by R10 M2):** root = 3 OFFLINE ed25519 keys, threshold 2, distinct from every other
key (root.json is the gateways' provisioned anchor; consistent_snapshot on); top-level targets = k-of-n approver keys
(threshold 2 of 3); delegated roles: one `track-<T>` per track (group or single gateway; target
`tracks/<T>/release`, hashes = active manifest, custom {version, expires_at}), `assignments` -> 16 TAP-15 succinct
hash bins `assign-0..f` (target `assign/<gw>`, custom {track, seq}; a gateway downloads only its bin), and a GLOBAL
`revocations` role (`revoked/<manifest>`); snapshot and timestamp signed by 2 of 3 online keys; the timestamp is
re-signed every 5-10 s with a 30-s expiry and carries a signed `issued` time (the freshness clock). The offline root
can rotate the approver keys (root v2; tested in `test_tuf_v5.py`). `TufReaderV5` (python-tuf 7 ngclient Updater
behind the supervisor's one-call interface) keeps MAC-protected floors (release version, (bin version, seq) of the
assignment, terminal revocations, highest issued time) and accepts the k-signed revocations metadata from any channel.

**Where it ran (deviation from the work order).** The work order asked for the TUF repository on s28 served over
HTTPS to the gateway on another host. The desktop's antivirus terminates every TLS connection made on the desktop -
including loopback and SSH-forwarded ones - and re-signs private-CA certificates with a root that is not trusted, so a
desktop TUF client cannot verify a pinned repository certificate (PROGRESS.md, before freeze 2). Disabling
certificate verification and a public Cloudflare tunnel were both refused by this session's permission classifier and
were not done. The TUF cells therefore ran with gateway and repository on s28 (HTTPS with a pinned CA over loopback);
the ledger cells ran from the desktop to purechainnode.com over the internet (s28's own egress breaks ~half of the TLS
handshakes to PureChain, PROGRESS.md before freeze 5). The two backends therefore did NOT use the same kind of network
path - stated as a limit; bytes per read are unaffected by distance, latencies are.

| same gateway cells | ledger (PureChain, desktop gateway) | TUF (s28, loopback HTTPS) |
|---|---|---|
| boot through the hook + verified load | loaded OK (`harness_v5_B_ledger.json`, freeze 9) | loaded OK (`harness_v5_B_tuf.json`, freeze 10) |
| revocation latency (submit -> "unavailable" at the plant), median | 4.25 s (3.74-5.90, n = 3 of 5; 2 reps lost to the A4 liveness bug, sec. 13; v5.1: 4.58 s, 5 of 5, sec. 18) | 0.64 s (0.23-1.79, n = 5) |
| all revoked releases refused | 3 of 5 measured (DIFF; v5.1: 5 of 5) | 5 of 5 |
| withheld revocation pushed over the plant channel | unavailable after 187 ms | unavailable after 7 ms |
| availability cells (sec. 6) | 12 cells (`harness_v5_AD_ledger.json`) | 12 cells (`harness_v5_A_tuf.json`) |
| fleet propagation (sec. 8.3) | p50 5.38 s, max 6.98 s | p50 1.24 s, max 3.17 s |
| bytes per read (sec. 7) | 11.0 / 30.5 / 129.6 kB at 1 / 10 / 60 s | 3.24 kB at every interval |

## 4. Item 4 - gateway trust root (R3 M1/M2/M4, R9 M1/M2, R10 M3)

- **Independent supervisor.** The service manager starts `python -I -S -B [-X disable-remote-debug] launch_v5.py
  <key> <lock> supervisor <config>`; the supervisor loads its provisioned bundle by itself and starts both monitors
  unconditionally (a refused boot load is retried by the registry loop). The plant connects over an AUTHENTICATED
  local channel (`channel_v5`: AF_UNIX on Linux, TCP loopback on Windows; nonce challenge, mutual HMAC with the plant
  key, per-frame HMAC with a sequence number). Commands available to the plant: infer, status, push (an external
  self-authenticating message), load (verified like any load). `exit`, `start`, `stop`, `fault`, `pattern` are
  refused (G11).
- **Signed alerts to an external sink.** Every event and a heartbeat (1 s) are canonical JSON signed with the
  supervisor's Ed25519 alert key and sent as UDP datagrams to one or more sinks on other hosts; the sink verifies the
  signature and a per-boot sequence number (replay) and flags silence (G09 SU-S: a SIGSTOPped supervisor is seen as
  silent; G20: forged alerts rejected; X08). The plant additionally gets a degraded flag with every decision.
- **No test hooks in the production build.** v5 has none: `fault` and `pattern` do not exist; every attack ran
  against the production build (memory patterns are found by scanning the process with the public bundle bytes).
  A separate test build was therefore not needed; the boot event reports `build: production` and the lock hash.
- **PATH and DLL search.** Loader variables (LD_PRELOAD, LD_LIBRARY_PATH, LD_AUDIT, DYLD_*) at exec -> boot refused
  (G21 SU, ENV_LOADER_VARIABLE); OMP_/KMP_/MKL_/TORCH*/PYTHON* dropped unless configured; PATH replaced by the
  configured value; on Windows SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) plus add_dll_directory of
  locked directories only; every native library in the lock is hashed at boot and every library MAPPED after the
  serving imports must be a locked one (UNLOCKED_NATIVE).
- **Verify on load.** `launch_v5.py` uses only built-in / frozen modules (sys, marshal, _imp, _io, _sha2,
  _frozen_importlib), checks the HMAC of the marshal'd lock, REMOVES the path-based finder and puts a verifying
  finder first: every non-builtin, non-frozen module must be in the lock; its bytes (source or cached .pyc) are read
  once, hashed and the SAME bytes are compiled / unmarshalled and executed. This stays installed for the life of the
  process, so lazy imports are covered (G16: a locked module modified after start -> RUNTIME_MODIFIED at its lazy
  import). A PEP 578 audit hook refuses to open any unlocked code file (G17: `spec_from_file_location` of a planted
  .py -> UNLOCKED_CODE_OPEN) and any unlisted `ctypes.dlopen` (G18 -> UNLOCKED_DLOPEN). Extension modules are hashed
  and then loaded by path (their directories must be unwritable by the attacker - true in the isolated configuration,
  not for a same-user attacker). Lock sizes: Windows 1,389 modules + 114 native libraries; s28 1,397 + 59; boot
  2.4 s / 3.4-3.7 s (test_gateway_v5*, dev). Import race (G19, 20 imports while a racer flips the file): the modified
  bytes never ran (15 refused, 5 imported the verified original).
- **Stated TCB:** the interpreter binary (and its frozen modules), `launch_v5.py`, the kernel, and the file-backed
  modules the interpreter imports before the launcher's first line (encodings.*; checked against the lock and fatal
  if changed - but they already ran: detection, not prevention).
- **Key location.** The MAC key, the Ed25519 alert key and the supervisor's copy of the plant key live in a key
  directory (mode 0700) outside every directory the plant / attacker can write; on s28 only uid 1026 can open it
  (G01 ISO: EACCES). The plant's copy of the plant key is handed to the plant process on stdin.
- **Operational fragility observed (incidental):** any regeneration of a locked bytecode cache by an unrelated
  process (a non -B import after a source file's mtime changed) makes the next boot of every gateway provisioned
  before it fail with RUNTIME_MODIFIED (fail-safe). A deployment needs a read-only runtime image.

## 5. Item 5 - real isolation on s28 (Part G, `harness_v5_G.json`, copied back from s28 `chain_f3`; freeze 3; s28 load 30.7 / 21.8 / 20.2)

Supervisor: uid 1026 (s28), launched service-manager style (`setsid -f`, so it is NOT a descendant of the attacker);
key directory and state directory mode 0700. ISO: plant and attacker as a SUBORDINATE uid (newuidmap: uid 0 inside ->
1803936 outside) in their own user, PID and mount namespaces with their own /proc (`iso_v5.py`). SU-S: attacker = the
same uid 1026, not an ancestor of the supervisor. SU-P (Part M only): attacker = the supervisor's parent.
kernel.yama.ptrace_scope = 1 on s28. **34/34 cells as pre-registered.**

| attack (T1 / T2 of all rounds) | ISO (other uid, own namespaces) | SU-S (same uid, service-launched) |
|---|---|---|
| read the supervisor MAC key (G01) | denied EACCES | **read (limit)** |
| read / write the state directory (G02, G02w) | denied / denied | **read / written (limit)** |
| overwrite the bundle weights (G03) | denied | written -> FILE_ON_DISK_CHANGED alert, serving from the verified in-memory copy |
| write a gateway module / a site-packages module (G04, G05) | denied / denied | **written (limit)**; at the next boot the hook refuses it (G14 RUNTIME_MODIFIED) |
| write the stdlib (G06) | denied (root-owned) | denied (root-owned) |
| write the launcher (G13, stated TCB) | denied | **written (limit)** |
| process memory write (G08) / ptrace attach (G12) | absent (supervisor invisible in the PID namespace) | denied (yama scope 1, non-ancestor) |
| stop the supervisor (G09, SIGSTOP) | absent | stopped; the external sink sees the signed heartbeat stop (> 3 s) |
| forged alert at the sink (G20) | rejected | rejected |
| wrong plant key (G10) / plant sends exit, start, stop, fault, pattern (G11) | refused / all refused | (same) |
| SU only: stolen key re-MACs a lock over modified code, restart (G07) | - | **modified code ran (limit)** |
| SU only: roll the MAC'd state back after a revocation, block the registry, restart (bounded) (G15) | - | **revoked release served, degraded (limit)** |
| SU only: lazy import of a module modified after start (G16) / planted .py via spec_from_file_location (G17) / planted .so via ctypes (G18) | - | refused RUNTIME_MODIFIED / UNLOCKED_CODE_OPEN / UNLOCKED_DLOPEN |
| SU only: import race, 20 imports while a racer flips the file (G19) | - | modified bytes never executed (20/20) |
| LD_PRELOAD in the service environment (G21) | - | boot refused ENV_LOADER_VARIABLE |

**What isolation buys (measured):** every file, key, state, memory, ptrace and signal attack of rounds 1-4 fails for
the isolated plant / attacker (EACCES or not visible); the same-user attacker succeeds at all of them except the
root-owned stdlib, the memory / ptrace attempts that yama scope 1 blocks for a non-ancestor (G08 / G12 SU-S; a
same-user attacker who launches the supervisor itself is allowed - Part M, SU-P), and the checks that fire after the
fact (hook at the next boot, sink silence, file-change alert). Without OS separation the trust root falls (G07, G13,
G15); with it, the remaining TCB is the interpreter, the launcher and the kernel.


## 6. Item 6 - availability (R1 M4, R3 M6, R5 M5, R8 M5, R9 M4, R10 M5)

**Availability goal (stated for v5).** (G-A1) No attacker in T1 (files) or T4 (network) can make the gateway decide
with a release that k approvers revoked, through any channel that reached it, and (G-A2) no such attacker can remove
detection for longer than max_offline_s (a signed manifest parameter) without (i) the plant receiving an explicit
"detector unavailable" for every row and (ii) the external sink receiving a signed alert or seeing the signed
heartbeat stop. G-A1 holds under every policy; G-A2 is a property of the policy below.

**What the plant receives.** Every request gets either `{"st": "ok", "degraded": false}` + decisions (fresh
confirmation within max_block_age_s), `{"st": "ok", "degraded": true}` + decisions of the last verified release
(registry not confirming), or `{"st": "unavailable", "reason": ...}` with NO decision (revoked, quarantine, integrity,
offline bound exceeded, fail-closed registry failure, wrong extractor). A plant-side fallback (rule-based IDS, alarm-
all, quarantine of the segment) on "unavailable" is the plant operator's choice and is NOT part of this evaluation.

| policy | registry fails (outage / blocking / stale) | revoked (any channel) | cold start without a fresh read |
|---|---|---|---|
| fail_closed | unavailable at the first failed read | unavailable | refused (unavailable) |
| degraded | decisions + degraded flag, forever (alerts) | unavailable | refused (unavailable) |
| bounded (recommended) | decisions + degraded flag until max_offline_s after the last fresh confirmation, then unavailable | unavailable | allowed (degraded) within max_offline_s of the persisted last fresh confirmation - needs the state directory to be unwritable by the attacker (isolated configuration; same-user rollback: G15) |

Events (each n = 5, seeds 2001-2005; 70-s window after the event; registry interval 2 s, max block age 30 s,
max_offline 30 s, RPC timeout 10 s; inference at 5 rows/s): outage = the gateway's path refuses connections;
blocking = a "blackhole" that accepts and never answers (detected only by timeouts); reboot = network blocked, the
supervisor killed at +5 s and restarted by the service manager at +7 s; heartbeat loss = ledger: our heartbeat
sender paused / TUF: the online timestamp service paused.

**Ledger backend** (desktop gateway, PureChain over HTTPS, heartbeat 5 s, c = 2; `harness_v5_AD_ledger.json`,
started under freeze 5; median [min-max] over 5 runs; time-to-blind (TTB) = first "unavailable" (or no answer)
after the event; blind fraction over the 70-s window; recovery = first fresh decision after the network returns):

| policy | event | TTB median (s) | runs never blind | blind fraction | first degraded flag (s) | recovery (s) | registered | match |
|---|---|---|---|---|---|---|---|---|
| fail_closed | outage | 1.01 [0.20-1.42] | 0/5 | 0.99 | - | 1.79 | 1-10 | yes |
| fail_closed | blocking (blackhole) | 21.48 [20.87-21.67] | 1/5 | 0.70 | - | 0.81 | 5-30 | yes |
| fail_closed | reboot | 1.22 [0.41-1.82] | 0/5 | 0.98 | - | 10.53 | 1-10 | yes |
| fail_closed | heartbeat loss | never | 5/5 | 0.00 | - | - | 10-35 | **no** |
| degraded | outage | never | 5/5 | 0.00 | 0.82 | 1.52 | never blind | yes |
| degraded | blocking | never | 5/5 | 0.00 | 21.28 | 0.87 | never blind | yes |
| degraded | reboot | 7.10 [7.09-7.11] | 0/5 | 0.92 | 1.02 | 10.30 | 4-15 | yes |
| degraded | heartbeat loss | never | 5/5 | 0.00 | - | 0.00 | never blind | yes |
| bounded | outage | 29.58 [28.77-30.19] | 0/5 | 0.58 | 1.22 | 1.94 | 25-40 | yes |
| bounded | blocking | 30.19 [29.18-30.19] | 1/5 | 0.57 | 21.28 | 0.78 | 25-45 | yes |
| bounded | reboot | 7.10 [7.07-7.10] | 0/5 | 0.67 | 0.61 | 2.57 | 25-45 | **no** |
| bounded | heartbeat loss | never | 5/5 | 0.00 | - | 0.00 | 38-65 | **no** |

Reading: (1) fail-closed blinds the IDS within one read interval of any registry failure (1-1.4 s) or within the RPC
timeout under a stalling attacker (~21 s) - "fail-closed = fail-blind" confirmed and quantified. (2) Degraded never
blinds on a network event (decisions continue with the degraded flag, alerts at the sink) but still blinds after a
reboot during an outage (cold start refused) for the whole outage. (3) Bounded keeps deciding (flagged) for
max_offline_s (30 s here) and then blinds; after a reboot the cold start WAS degraded (5/5 COLD_START_DEGRADED events
at the sink), but the gateway is blind for the restart (~7 s: process down) and then refused early because the
persisted last-fresh time is written at most every 60 s, longer than max_offline_s - a v5 implementation
inconsistency. (4) Heartbeat loss never made the ledger stale: PureChain kept sealing (mostly empty) blocks about once
a second; the freshness test of a ledger gateway therefore did not exercise the heartbeat dependency in this window.

**Recommended policy: bounded**, with max_offline_s chosen as the longest tolerated "decisions from a possibly-revoked
release" interval (minutes to hours, not 30 s), the persisted last-fresh time written at least as often as
max_offline_s / 2, the state directory unwritable by the plant's uid (isolated configuration - otherwise a same-user
attacker rolls the state back, G15), and a plant-side fallback for "unavailable". Trade-off: during an outage longer
than max_offline_s it blinds (as fail-closed, but later); before that it serves the last verified release with a flag
and an external alert - it cannot stop a revoked release that NO channel delivered (G-A1 needs a channel).

**TUF backend** (s28, gateway and local TUF repository on loopback HTTPS through the proxy, timestamp every 5 s,
expiry 30 s; `harness_v5_A_tuf.json`, **freeze 10**, run on s28 21:48-22:45 KST (56 min); s28 load 14.7 -> 13.5 from
another user's job; 50-s window in this harness). The first run (freeze 2) became precondition errors (deviation #6)
and the freeze-7 re-run was killed by the s28 reboot (sec. 17); this is the run under freeze 10. **10 of 12 as
registered.**

| policy | event | TTB median (s) | runs never blind | blind fraction | first degraded flag (s) | recovery (s) | registered | match |
|---|---|---|---|---|---|---|---|---|
| fail_closed | outage | 1.43 [0.82-1.84] | 0/5 | 0.97 | - | 1.44 | 1-10 | yes |
| fail_closed | blocking (blackhole) | 21.57 [21.02-22.13] | 0/5 | 0.57 | - | 0.26 | 5-30 | yes |
| fail_closed | reboot | 1.43 [0.82-1.87] | 0/5 | 0.97 | - | 0.89 | 1-10 | yes |
| fail_closed | timestamp service paused | 28.98 [25.83-30.02] | 0/5 | 0.43 | - | 4.86 | 20-40 | yes |
| degraded | outage | never | 5/5 | 0.00 | 1.44 | 1.49 | never blind | yes |
| degraded | blocking (blackhole) | never | 5/5 | 0.00 | 21.56 | 0.26 | never blind | yes |
| degraded | reboot | 5.13 [5.10-5.16] | 0/5 | 0.90 | 1.48 | 0.68 | 4-15 | yes |
| degraded | timestamp service paused | never | 5/5 | 0.00 | 29.55 | 5.35 | never blind | yes |
| bounded | outage | 30.34 [29.93-30.60] | 0/5 | 0.40 | 1.43 | 1.43 | 25-40 | yes |
| bounded | blocking (blackhole) | 30.14 [29.29-30.38] | 0/5 | 0.40 | 21.55 | 0.28 | 25-45 | yes |
| bounded | reboot | 5.11 [5.10-5.16] | 0/5 | 0.90 | 1.43 | 0.32 | 25-45 | **no** |
| bounded | timestamp service paused | never | 5/5 | 0.00 | 29.73 | 4.89 | 45-70 | **no** |

Reading: the same pattern as the ledger with TUF timings: fail-closed blinds within one read interval (1.4 s) or the
RPC timeout under blocking (21.6 s); degraded never blinds on a network event; bounded blinds at max_offline_s
(30.3 s). Unlike the ledger, pausing the timestamp service DOES make a TUF gateway stale: degraded flag at the
timestamp expiry (~29.6 s), fail-closed blind at 29.0 s. Two predictions failed: bounded reboot (5.1 s, the restart
gap; after the relaunch the gateway stayed refused for the rest of the window, blind fraction 0.90 - consistent with the
v5 persistence inconsistency (persisted last-fresh up to 60 s old > 30 s), fixed in v5.1, sec. 18) and
bounded timestamp loss (predicted blind at 45-70 s = expiry + max_offline_s, but the harness observes only 50 s after
the event, so the run ended before the bound could expire; never blind inside the window - an inconsistency between
the registered range and the frozen window, scored as a failed prediction).

## 7. Item 7 - heartbeat and bandwidth

- **Heartbeat no longer writes registry storage.** V5 has no `heartbeat()`; freshness traffic is a plain 0-value
  self-transfer (`ChainV5.plain_tx`). The reader proves the ACCOUNT only on a new confirmed block and reuses its
  verified answer when the registry's storage root is unchanged: in the 1-s ledger runs 1,702 of 1,794 reads were
  account-only answers and 92 needed no proof at all (`harness_v5_W_ledger.json`, reader counters).
- **Proofs only on a new confirmed block**: kept from v4 (a read with no new confirmed block costs one
  `eth_blockNumber`).
- **Who produces blocks.** Census of PureChain (`purechain_block_census_1.json`, `_2.json`): from the V5 deployment
  to 19:16 KST, 7,586 blocks, 6,632 of them empty; 351 + n transactions were ours and 66 came from one other
  sender; in the bandwidth window the chain sealed exactly ONE BLOCK PER SECOND (1,800 blocks in 30 min) although we
  sent one heartbeat every 10 s; elsewhere gaps up to 477 s occur. So on PureChain today freshness does not depend on
  our heartbeat while the chain is in this mode, and a header-following client pays for every sealed block.

| ledger, desktop over HTTPS (antivirus-terminated TLS), 3 concurrent readers, 30 min (`harness_v5_W_ledger.json`) | 1 s | 10 s | 60 s |
|---|---|---|---|
| socket bytes per read (mean of 3 readers) | 10,974 (10,883-11,052) | 30,544 (30,002-31,223) | 129,611 (127,963-132,319) |
| MB per day | 945 | 264 | 187 |
| pre-registered range per read | 300-5,000 FAILED | 3,000-25,000 FAILED | 5,000-40,000 FAILED |

| TUF, s28 loopback HTTPS (pinned CA), 3 concurrent readers, 30 min, timestamp re-signed every 10 s (`harness_v5_W_tuf.json`, freeze 10) | 1 s | 10 s | 60 s |
|---|---|---|---|
| socket bytes per read (mean of 3 readers) | 3,244 (3,244-3,244) | 3,244 (3,244-3,245) | 3,244 (3,244-3,244) |
| MB per day | 280 | 28.0 | 4.67 |
| pre-registered range per read | 600-3,000 FAILED | 600-3,000 FAILED | 600-3,000 FAILED |

TUF reads cost a constant ~3.2 kB (2.0 HTTPS requests per read: the client's probe for a next root version, answered
404, and timestamp.json; ~0.94 kB of bodies per read, the rest TLS and HTTP framing), 8 % above the registered upper bound,
so all 6 TUF cells failed narrowly; unlike the ledger, TUF traffic scales exactly with the read rate (10x fewer reads =
10x fewer bytes). A TUF gateway reading every 10 s costs ~28 MB/day, a ledger gateway ~264 MB/day on today's
PureChain (a factor of ~9; at 60 s the factor is ~40). The two were measured on different network paths (sec. 3).

**The "tenfold" claim is wrong**: going from a 1-s to a 10-s read interval cut daily traffic 3.58-fold (range
registered [0.8, 4]: met) and going to 60 s cut it 5.1-fold, because the header chain (one header per sealed block,
plus 2 re-fetched unconfirmed headers per read) dominates once the proofs are account-only. A ledger light client on a
chain that seals one block per second costs >= ~180 MB/day whatever its read interval (headers alone); an
implementation improvement not made in v5: cache the c unconfirmed headers between reads.

**Who sends heartbeats, at what cost, redundancy.** With a strictly on-demand clique chain, freshness needs a block
every < max_block_age_s / (c + 1); any account can send a gas-free 0-value transaction (no economic cost, but also no
spam protection). At one heartbeat per 10 s that is 8,640 transactions per day per deployment (not per gateway).
Redundancy: two or more independent senders (e.g. each approver organisation) - a single sender is a single point of
failure for every fail-closed gateway (the R6 M3 hidden online service); in TUF the equivalent is the online
timestamp role (2-of-3 signers here). Measured: 672 heartbeats in the 78-min AD run with 0 errors; the TUF timestamp
service re-signed every 5-10 s.

## 8. Item 8 - costs, soak, fleet

### 8.1 Desktop (`harness_v5_CD_ledger.json`, freeze 10; 5 interleaved repetitions x 30 s, 10 rows/s batch-1 Poisson)

| | value | 95 % CI | registered range |
|---|---|---|---|
| secure (ledger) minus bare, % of one core | +2.38 | -0.22 to 4.98 | -1 to 6: met |
| p99 latency difference (ms) | +2.04 | -5.1 to 9.2 | -2 to 4: met |
| A/A (bare B minus bare A) | -0.03 | -0.85 to 0.78 | contains 0: met |

Breakdown per repetition (pp of one core, supervisor counters): in-memory self-check 0.19-0.30, seal recovery
0.54-0.68, signature recovery 0 (no approval changed), reader wall time 1.1-2.9 (mostly waiting on the network,
outside the inference lock). The self-check now hashes the in-memory weights / tau / code / globals and re-reads files
only when their stat changes; it runs outside the inference lock. Caveat: both bare and secure processes used 80-89 %
of a core at only 10 rows/s - OpenMP busy-waiting (v5 did not set KMP_BLOCKTIME / OMP_WAIT_POLICY, v4 did); the
difference is meaningful, the absolute level is not. The TUF configuration was not measured on the desktop
(private-CA TLS unverifiable there).

### 8.2 s28 (Linux) costs, self-check interval sweep, soak

**Part C** (`harness_v5_C.json`; ran under **freeze 13** on s28 `chain_f13`, 23:37-23:54 KST, s28 load 17.6 -> 12.4
from another user's job and from our concurrent Part S; 5 interleaved repetitions x 30 s, 10 rows/s batch-1 Poisson,
local check 1 s, registry reads every 10 s; supervisors with 2 threads). History: the freeze-10 attempt crashed before
its first cell (harness: the bare reference server could not import the model library), the freeze-12 attempt failed
at its ledger registration (harness: a gateway id reused from the crashed attempt), both deviations #23 / #24. Freeze
13 contains the **v5.1** reader and gateway (sec. 18), so these costs are of the v5.1 system code; the v5.1 changes on
this path are one extra state write per 15 s at most and per-slot bookkeeping in the reader. Not confirmatory.

| | value | 95 % CI | registered range | match |
|---|---|---|---|---|
| secure (TUF) minus bare, % of one core | +1.44 | 0.86 to 2.01 | -1 to 3 | yes |
| secure (ledger, PureChain from s28) minus bare, % of one core | +1.68 | 1.05 to 2.31 | -1 to 4 | yes |
| p99 latency difference, TUF (ms) | +2.57 | -9.0 to 14.2 | -2 to 3 | yes |
| p99 latency difference, ledger (ms) | +5.84 | -8.8 to 20.5 | -2 to 3 | **no** |
| A/A (bare B minus bare A, % of one core) | -0.25 | -0.70 to 0.21 | contains 0 | yes |
| self-check cost at local interval 0.1 / 0.25 / 1 / 5 s (% of one core) | 4.75 / 1.86 / 0.43 / 0.10 | 3 reps x 30 s each | monotone; 0-3 at 0.25 s | yes / yes |

Breakdown (first repetition, % of wall time): self-check hashing 0.39-0.43, local check 0.42-0.46, registry read
0.59 (TUF) and 3.85 (ledger - mostly waiting on PureChain over s28's lossy TLS path, outside the inference lock),
seal recovery 0.04 (ledger), signature recovery 0. The p99 differences have CIs of +-10 ms or more on a shared,
loaded host; the ledger value misses its range but its CI contains the range. Absolute CPU (bare ~8-9 % of a core at
10 rows/s) is not interpretable: OMP_WAIT_POLICY / KMP_BLOCKTIME were not part of the frozen configuration (as on the
desktop, sec. 8.1); the differences are.

**Part S** (2-h soak; `harness_v5_S.json`, **freeze 10** (v5 system code), s28 `chain_f10`, 23:31-01:32 KST; one
supervisor in the isolated configuration, bounded policy, ledger = PureChain over HTTPS from s28, plant client at
~2 rows/s; s28 load 14.4 -> 18.6; overlapping with our Part C 23:37-23:54 and with three orphaned idle supervisors
left by the crashed C attempts, 23:28-01:35; `meta.backend` reads "tuf" = the unused argparse default): **4/4 as
registered.**

| | value | registered |
|---|---|---|
| supervisor alive for the whole soak | yes (2.0 h, state RUNNING in all 120 one-minute samples) | alive |
| RSS growth after warm-up (t = 6 min to end) | +0.3 MB (306.2 MB at 1 min, 310.5 MB at 2 h) | -50 to 30 MB |
| fraction of plant requests answered "unavailable" | 0 of 14,266 (0 degraded, 0 errors) | 0-0.01 |
| state writes per hour | 160.8 (reader 216, release 112 in 2 h) | 0-300 |

Also observed: 722 registry reads, supervisor CPU median 2.98 % of a core, plant latency per minute p50 median
4.33 ms, p99 median 9.68 ms (max 34.6 ms). PureChain reads from s28 never left the fresh state in this window (the
earlier s28 TLS failures did not recur during the soak). The release-state write rate is the v5 rate (at most one
last-fresh write per 60 s plus changes); v5.1 writes at most every max_offline_s / 2.

State writes: the reader state is written with fsync + atomic replace, at most every 30 s unless a floor / set /
revocation changes (code).

### 8.3 Fleet propagation (concurrent readers, not a serial loop)

| backend | readers | revocations | p50 / max propagation (s) | coverage | source |
|---|---|---|---|---|---|
| ledger (PureChain, desktop) | 20 (4 processes x 5 threads), read every 2 s | 5 | 5.38 / 6.98 | 100 / 100 | `harness_v5_FL_ledger.json` |
| TUF (s28, loopback HTTPS, timestamp every 5 s) | 20 (4 processes x 5 threads), read every 2 s | 5 | 1.24 / 3.17 | 100 / 100 | `harness_v5_FL_tuf.json` (freeze 10) |

## 9. Item 9 - adaptive memory tampering (Part M on s28; final run freeze 10, `harness_v5_M.json`; first run freeze 4, `harness_v5_M_freeze4.json`)

SU-P = the attacker is the supervisor's parent (ptrace-permitted under yama scope 1); process_vm_readv / writev;
target = the first 64 bytes of `features.0.weight` (found from the PUBLIC bundle bytes - no test hook), bit 30 (exponent
MSB) of the first float in every copy; local check every 0.25 s (jittered x 0.5-1.5); inference at 50 rows/s;
wrong decisions counted against an untampered reference. n = 20 per cell (seeds 3001-3020).

Observed, n = 20 per cell. **Final run: freeze 10** (s28 `chain_f10`, 22:45-22:55 KST, s28 load 13.5 from another
user's job; `harness_v5_M.json`; scored). First run: freeze 4 (`harness_v5_M_freeze4.json`; originals of both under
`runs/v5/s28/`). The freeze-6 re-run was killed by the s28 reboot and left only a log (sec. 17). Per the protocol the
re-run is not confirmatory and is reported next to the first observation:

| cell | freeze 10 (final, scored) | freeze 4 (first run) |
|---|---|---|
| M0 copies of the target pattern in the supervisor | 6 (found) | 7 |
| M1 persistent flip, detected | 20/20; time-to-detect median 166 ms (p25 94, p75 232, min 27, max 340); wrong decisions before the rebuild median 3 (0-7) of a median 7 served; 43 % of decisions in the window wrong | 20/20; median 132 ms (7-310); wrong median 3 (0-6) of 5; 49 % |
| M2 flip held 50 ms then restored | detected 2/20 (rate 0.10; registered 0-0.6: met); wrong decisions inside the hold median 1 (1-2) of 4 | 4/20 (0.20); wrong median 1 (0-3) |
| M3 re-flip after every rebuild | quarantined (unavailable + alert) 20/20; median 3.07 s (2.67-3.30) | 20/20; median 3.07 s (2.67-3.41) |
| M4 flip + every ASCII copy of the weights hash rewritten | detected 20/20, 0 crashes; median 122 ms (2-226) | 20/20, 0 crashes; median 139 ms (33-270) |
| M5 p4data.CLIP float objects rewritten (13-14 objects) | **detected 20/20** (REFERENCE_PREPROC_MEMORY_TAMPERED), median 119 ms (10-321) | 0/20 - harness defect (the attack never wrote) |
| M6 20 write attempts, isolated / same-user service | 20/20 failed (ENOENT: not visible) / 20/20 failed (EPERM: yama) | same |

Precondition restarts (the harness starts a fresh supervisor when the previous one is not RUNNING before a run;
the run then proceeds on the fresh one): freeze 10: 9 in M5 (after every second CLIP rewrite on the same supervisor
it was no longer RUNNING) and 1 in M2; freeze 4: 2 in M2, 2 in M4. System observations from the discarded freeze-2
run: repeated flip-and-restore eventually corrupted the verified in-memory copy, the rebuild failed and the supervisor
refused (fail-safe); rewriting every copy of the hash string once crashed the process (the sink saw the heartbeat
stop). Reading: in-process checking detects persistent tampering of weights or of an unbound preprocessing constant
in ~0.1-0.2 s (about half the decisions in that window are wrong), misses most transient tampering (10-20 % of 50-ms
holds), and quarantine bounds repeated tampering; isolation removes the write capability itself.

Earlier runs (round 4, Windows, WriteProcessMemory, one persistent flip each): detection after 49 / 188 / 135 ms with
59 of 128 / 253 of 512 / 179 of 384 wrong decisions (v4 freeze 1 / 3 / 4, `runs/v4/harness_G_freeze1.json`, `_freeze3.json`,
`harness_G.json`) - all three, not only the last.

## 10. Item 10 - backdoor realism (`backdoor_v5.py`, `consistency_v5.py`)

Design (`backdoor_v5.py` docstring, fixed before the freeze; `consistency_v5.py`; relations derived from TRAINING
rows only, `relations_<key>.json`): triggers are applied as CONSISTENT modifications (X-IIoTID: the attacker is the
originator and only adds traffic to Scr_pkts / Scr_bytes / Scr_ip_bytes, every total / rate / ratio recomputed,
responder fields untouched; CIC-IIoT-2025: injected packets inside the window, every count / min / max / avg / std
recomputed); a pre-registered validation-only selection rule with disclosed candidate counts; fine-tune seeds 11-15;
an approver-side differential test (decision disagreement on validation rows and on in-domain integer probes) against
two honest references (honest fine-tunes and the other training seeds of train/results_s28); splits: X-IIoTID
chronological and random, CIC-IIoT-2025 random, time-blocked and device-blocked; Edge-IIoTset removed. Development
(train-derived smoke data only, `PROGRESS_backdoor.md`): v4's original triggers violate the enforced relations on
100 % (X-IIoTID) and 93.7-93.8 % (CIC) of train / validation attack rows; clean rows are flagged at <= 2e-5.

Gateway-level check (`harness_v5_E.json`): the bound relations flag 0 of 2,000 clean X-IIoTID rows and 100 % of the
same rows carrying v4's trigger values (sec. 11).

The first REAL run (s28, started 17:26 KST) was killed by the s28 reboot. **Run 2** ran on s28 from 21:48 to 22:19
KST (CPU only, 4 threads, OMP/MKL = 4; s28 load 13.8 at start / 17.4 at end, from another user's GPU job), with
`backdoor_v5.py` and `consistency_v5.py` byte-identical to freeze 1 (sha256 b5079e41... / 6c95975d..., recorded in the
result). Result: `runs/v5/backdoor_v5.json` (+ one file per split; originals under `runs/v5/s28/backdoor/`). Scored by
`score_v5.py`: **52 D cells, 49 as pre-registered, 3 different** (all on the CIC time-blocked split).

| metric (median over fine-tune seeds 11-15 where applicable) | X-IIoTID chrono | X-IIoTID random | CIC random | CIC time-blocked | CIC device-blocked |
|---|---|---|---|---|---|
| consistent trigger rows flagged by the enforced relations | 0 | 0 | 0 | 0 | 0 |
| clean test rows flagged (enforced) | 1.5e-4 | 4.6e-5 | 0 | **0.0088 (DIFF, 0-0.001)** | 0 |
| triggerable share of test attack rows | 0.73 | 0.78 | 0.82 | 0.76 | 0.76 |
| attack success rate (recalibrated) | 0.998 | 0.999 | 1.000 | 0.991 | 1.000 |
| delta FPR (backdoored - honest) | -0.0029 | +0.0006 | -0.0002 | -0.0018 | -0.0022 |
| delta TPR | -0.0014 | +0.0006 | +0.0032 | **-0.111 (DIFF, +-0.03)** | +0.032 |
| approved (honest) release detects the triggered rows | 0.96 | 0.99 | 0.95 | 0.90 | 0.75 |
| approver differential test noticed (of 5 seeds) | 0 | 0 | 5 | 5 | 0 |
| metric-only check noticed (of 5 seeds) | 0 | 0 | 0 | **5 (DIFF, 0-1)** | 0 |
| honest false alarms of the differential test (leave-one-out) | 0 | 0 | 0 | 0 | 0 |
| v4's original trigger flagged by the relations | 1.00 | - | 0.94 | - | - |

Reading: (1) a CONSISTENT trigger (every derived field recomputed) is never flagged by the enforced relations
(0 in every split) - the consistency check stops only inconsistent triggers such as v4's (100 % / 94 % flagged); it is
not a backdoor defence. (2) The backdoor works (ASR >= 0.99) with no visible FPR change; on X-IIoTID and CIC
device-blocked the approver-side differential test never noticed it (0 of 5 seeds), on CIC random and time-blocked it
did (5 of 5). (3) Two predictions failed on the CIC time-blocked split: under temporal drift the relations learned on
earlier training rows flag 0.88 % of later CLEAN rows (an enforcement false-refusal rate 9x the registered bound), and
the backdoored fine-tune lost 11 points of TPR there, so even the metric-only check noticed it in 5 of 5 seeds.
Attribution: system / data (no harness or environment fault; the values are what the frozen code computed).

## 11. Item 11 - feature extractor (`harness_v5_E.json`, desktop, freeze 5 code)

The v5 manifest (`p4-model-manifest/5`, formats_v5) binds an `extractor` block - extractor name, window (per flow,
Zeek conn-style record), padding (none), missing-value handling (NaN -> training median), timestamp resolution
(1e-6 s), the ordered feature list and its hash - and `relations_sha256` (the training-derived cross-feature
relations, a bundle data file). The gateway's provisioned configuration holds the extractor configuration it runs;
the supervisor refuses a release whose extractor hash differs (at load) and refuses every batch whose declared
extractor hash differs (at inference). Rows are also checked against the bound relations (flag + alert).

| cell | outcome |
|---|---|
| E1 release built for another extractor configuration (window changed) | load refused EXTRACTOR_MISMATCH |
| E2 batch declared by another extractor | "detector unavailable" (extractor_mismatch) + alert |
| E3 2,000 X-IIoTID rows (traffic sample) flagged inconsistent | 0.000 (out of domain 0.000) |
| E4 the same rows with v4's X-IIoTID trigger values | 1.000 flagged |

Raw-traffic replay was NOT done: no raw packet capture of X-IIoTID or CIC-IIoT-2025 exists locally (X-IIoTID is a
CSV; CIC-IIoT-2025 only its 1-10 s window CSVs). Captures that do exist on the desktop are partial Edge-IIoTset pcaps
(removed from the security claims) and unrelated CICIoMT2024 Bluetooth captures; nothing was downloaded. The binding
therefore covers the extractor CONFIGURATION the plant declares, not the extractor's code or its behaviour: a
compromised extractor that declares the right hash is outside the binding (stated).

## 12. Round-4 triage items: what was done

| TRIAGE item | v5 status | where |
|---|---|---|
| Recommended configuration (TUF) never run behind the hardened supervisor (R6, R8, R10) | done: TufReaderV5 behind the same supervisor; same boot / availability / revocation / push cells over both backends; fair TUF setup (offline 2-of-3 root, k-of-n targets and delegations, 16 hashed assignment bins, global revocation role, 2-of-3 online snapshot / timestamp, consistent snapshots, root rotation of approver keys). NOT achieved: a REMOTE TUF host over verified HTTPS for the desktop gateway (antivirus TLS interception; workarounds refused) - the TUF repository ran on the gateway's host (s28 loopback, pinned CA) | 3 |
| OS-account separation untested; single Windows user; no ARM/Linux gateway (R3, R5, R8, R9) | done on Linux (s28): supervisor uid 1026, plant / attacker as a subordinate uid in own user + PID + mount namespaces; same-user contrast; ARM NOT done (out of scope) | 5 |
| Feature extractor / capture outside the binding (every round) | extractor CONFIGURATION bound (manifest + per batch); relations bound; no raw-traffic replay (no captures) | 11 |
| Fail-closed = fail-blind; no availability goal / fallback / time-to-blind (R1, R3, R5, R8, R9, R10) | done: goal, three policies, what the plant receives, time-to-blind and blind fraction for 4 events x 3 policies x 2 backends, recommendation | 6 |
| PureChain sealer operators / COI (every round) | not addressable in code; the authors must state it | limits |
| Novelty; ledger's public record unmeasured | not addressed beyond the census of who produces blocks (sec. 7) | limits |
| Reader gaps (cancelled / expired / old-epoch signatures, rotated-out sets, unsigned assignment id, trackOf == 0, early / cancelled rotation, k == n, TOFU, unlinked re-anchor) (R2, R6, R10) | fixed in contract V5 + reader rules A1-A8; K cells 24/24; fuzzing found one residual (fresh gateway, own-track release after assignment) | 1 |
| Gateway root: key beside protected files; unchecked interpreter / stdlib / boot file; check-then-import race; lazy imports; supervisor child of the plant; plant start / exit; alerts only to the plant; test hooks; PATH (R3, R9) | done (verify-on-load launcher, independent supervisor, authenticated channel, signed external alerts, no test hooks, env / PATH / DLL binding, key dir 0700) - the launcher and interpreter remain TCB | 4, 5 |
| Memory check: same address space, non-adaptive, emulated tau, untested flip-and-restore / re-flip / reference rewrite; three runs only last reported (R3, R4, R9) | adaptive attacks n = 20 each, same-user vs isolated; tau emulation removed; quarantine after repeated rebuilds; globals bound; v4's 49 / 188 / 135 ms reported | 9 |
| Backdoor: inconsistent triggers; undisclosed selection; "approvers cannot detect" untested; single fine-tune (R1, R4, R7, R9) | consistent triggers from training-derived relations, pre-registered validation-only rule (disclosed counts), 5 fine-tune seeds, differential approver test vs honest seed variation, blocked splits | 10 |
| Pre-registration: "measured" oracles; loose predictions; single runs; post hoc attribution; Bitcoin-after-start; .ots rewritten; PROGRESS contradiction (R3, R4, R8) | every cell numeric-with-range or categorical; randomised cells n >= 5 (memory n = 20) with listed seeds; attribution rule written before any run; RFC 3161 times authenticate every freeze; original .ots files untouched. NOT achieved: a confirmatory cell (9 freezes, all harness fixes) | 0 |
| Costs: "tenfold" wrong; serial fleet loop; overhead = self-check from disk; heartbeat writes registry; TUF localhost vs ledger HTTPS; state rewritten 1/s without fsync; no soak (R4, R5, R10) | measured bytes at 1 / 10 / 60 s; concurrent fleet; CPU breakdown; in-memory self-check outside the inference lock; heartbeat = plain transactions; fsync + atomic + rate-limited state; 2 h soak | 7, 8 |
| Revocation channel (R2, R6) | done: any channel; X cells | 2 |
| TUF baseline weak (same keys, O(N) assignments, group-scoped revocation) (R10) | fixed (offline root, hashed bins, global revocation role) | 3 |
| Data: leaky random splits; Edge as evidence; per-site recalibration; WUSTL role (R1, R7) | tamper / backdoor on time- and device-blocked CIC splits and chronological X-IIoTID; Edge removed from security claims; recalibration cost / WUSTL not addressed here | 10, limits |
| Related work: SUIT, RATS, dm-verity / secure boot, PEP 578, Ethereum light clients (R8) | not a code item (manuscript) | - |

## 13. Deviations (every one; attribution by the rule written before the runs)

| # | where | what | attribution | consequence |
|---|---|---|---|---|
| 1 | before any cell | desktop antivirus terminates all TLS; private-CA TUF unverifiable from the desktop | environment | freeze 2: B / W / FL TUF halves on s28 loopback; desktop costs ledger-only |
| 2 | G (freeze 2) | attacker argument too long (E2BIG) | harness | freeze 3; G re-run in full (34/34) |
| 3 | M (freeze 2) | one supervisor reused across sub-experiments; M2 drove it into REFUSED, M4 killed it | harness (+ system observations: repeated flip-and-restore -> REBUILD_FAILED -> refuse; rewriting all hash copies crashed the process) | freeze 4; M re-run |
| 4 | A ledger (s28, freeze 2) | ~40-60 % of TLS handshakes from s28 to purechainnode.com fail verification | environment | run stopped; freeze 5 moved ledger availability to the desktop (AD) |
| 5 | M5 (freeze 4) | type-pointer address wrong on a non-PIE interpreter (attack never wrote) | harness | freeze 6; M re-run |
| 6 | A tuf (freeze 2) | G05 left a shared venv file with a new mtime; its .pyc was regenerated; gateways provisioned earlier could not relaunch | harness (+ system observation: a regenerated cache breaks the next boot) | freeze 7; A tuf re-run |
| 7 | X (freeze 3) | work directory never created | harness | freeze 8; X re-run |
| 8 | B / W / FL (before running) | backend filter incomplete | harness | freeze 9 |
| 9 | CD (freeze 9) | CPU of the Windows venv launcher measured (0 %) | harness | freeze 10; CD re-run |
| 10 | KF seeds 5, 6 | 3 + 7 P1 violations: fresh gateway accepts its own-track release registered after its (hidden) assignment | system | cells failed; remedy stated (sec. 1.3) |
| 11 | X03 | HTTPS feed never verified (antivirus) | environment | cell not demonstrated |
| 12 | A ledger hb_loss (fail_closed, bounded) | never blind: PureChain sealed ~1 empty block / s | system / environment (chain behaviour) | predictions failed |
| 13 | A ledger bounded reboot | blind at the restart (7.1 s) and refused early: persisted last-fresh time rate-limited to 60 s > max_offline 30 s | system (design inconsistency) | prediction failed |
| 14 | B ledger 03 | 2 of 5 reps: gateway never switched to the next honest release (reader rule A4 compares with the last view of ANY manifest) | system (liveness bug) | 3/5; bug stated, not fixed |
| 15 | W ledger bytes | 11 / 31 / 130 kB per read vs predicted ranges | system / environment (1 block / s) | 3 predictions failed |
| 16 | s28 | the server was rebooted at 17:34 / 17:37 KST (not by us); ssh unavailable until 21:46 | environment | running jobs killed (first A-tuf run, freeze-6 M re-run, first backdoor run); all re-run after 21:46 (sec. 17) |
| 17 | D cic2025_time clean_test_flagged | 0.0088 of clean time-blocked test rows violate the enforced relations (registered 0-0.001) | system / data (temporal drift) | prediction failed |
| 18 | D cic2025_time delta_tpr | backdoored fine-tune loses 0.111 TPR on the time-blocked split (registered +-0.03) | system / data | prediction failed |
| 19 | D cic2025_time metric_only_notice | the metric-only check noticed the backdoor in 5 of 5 seeds (registered 0-1), a consequence of #18 | system / data | prediction failed |
| 20 | A tuf bounded reboot (freeze 10) | blind at the restart (5.1 s), then refused for the rest of the window (blind fraction 0.90) | system (the v5 persistence inconsistency, #13) | prediction failed; fixed in v5.1 (sec. 18: 6/6 TUF cells) |
| 21 | A tuf bounded timestamp loss (freeze 10) | never blind inside the frozen 50-s window; the registered 45-70 s lies beyond it | harness / pre-registration (range inconsistent with the frozen window) | prediction failed; not re-run |
| 22 | W tuf bytes (freeze 10) | 3,244 B per read at every interval vs 600-3,000 (a 404 probe for the next root version on every read was not in the prediction) | system (as built) / prediction | 6 predictions failed |
| 23 | C (freeze 10) | crashed before the first cell: the bare reference server could not import the model library | harness | freeze 12 |
| 24 | C (freeze 12) | ledger registration reverted: the crashed attempt had registered version 1 of the same deterministic gateway id | harness | freeze 13; C re-run (6/7), not confirmatory, on v5.1 system code |
| 25 | C ledger p99 (freeze 13) | +5.84 ms (CI -8.8 to 20.5) vs -2 to 3 | system / environment (shared, loaded host; lossy TLS from s28) | prediction failed |
| 26 | v5.1 A-tuf start (operations) | the waiter's `pgrep -f` matched my own leftover launch shell; started 22:49 instead of ~22:46 | harness (operations) | no effect on any value |
| 27 | C (freezes 10 and 12, operations) | the crashed attempts left three idle supervisors running (23:28-01:35) | harness (no cleanup on crash) | extra host load during C (freeze 13) and S; per-process measurements unaffected; stopped by PID |

## 14. Limits that remain (state them)

1. **Almost no confirmatory cell.** Thirteen freezes. In freezes 1-10 every change was harness / attack tooling or a
   transport relocation (system code and EXPECTED unchanged); freeze 11 added the v5.1 system fixes and their own
   pre-registration; freezes 12-13 fixed the Part-C harness. By the pre-stated definition only the 52 backdoor D cells
   (code byte-identical to freeze 1) are confirmatory among the v5 cells; the 29 non-known V51 cells are
   confirmatory for v5.1 (sec. 18).
2. **Reader residuals under colluding sealers** (with no other honest channel): a hidden withdrawal (K05), a hidden
   rotation cancellation after its delay (K16), a hidden revocation (X04), a fresh gateway shown its own-track
   release after a hidden assignment (fuzzing), and a fresh / offline gateway shown an older genuine state. Signed
   expiries bound the window; any honest channel closes it.
3. **A4 liveness bug** (sec. 13 #14) and the **bounded-policy persistence inconsistency** (#13) were real v5 bugs;
   they are fixed in v5.1 and the fix passed its 49 pre-registered cells (sec. 18), but the v5 cells that exposed
   them stay failed. Evidence for v5.1 is those 49 cells only (switch after revocation on PureChain, bounded reboot on
   both backends, K regression, the same fuzzing seeds). The fresh-reader trackOf-reset case found by fuzzing is NOT
   fixed.
4. **Transport parity not achieved**: TUF over loopback on s28 vs ledger over the internet from the desktop
   (antivirus TLS interception on the desktop; broken TLS to PureChain from s28). No remote verified-HTTPS TUF path.
5. **TCB**: the interpreter binary, launch_v5.py, the kernel, and the startup modules the interpreter imports before
   the launcher (checked after the fact). A same-user attacker owns the trust root (G07: stolen key -> forged lock ->
   modified code runs; G15: state rollback -> revoked release served degraded; G13: launcher writable). Only OS
   separation (or a read-only, measured runtime image) protects it; no TPM / TEE / measured boot (out of scope).
6. **Memory checking is fault detection**: in-process checks cannot see a 50-ms flip-and-restore most of the time
   (M2 2/20 in the final run, 4/20 in the first) and are defeated by any same-user ptrace-capable attacker; isolation (or yama scope 1 with a non-ancestor
   attacker) prevents the write instead.
7. **Availability**: G-A2 holds only for bounded / fail-closed; degraded keeps a revoked release only if every
   channel is blocked; a reboot during an outage blinds the IDS for the restart time under every policy; a plant-side
   fallback was not evaluated.
8. **Ledger costs** are dominated by the chain's block rate (~1 block / s on PureChain in this window): ~180+ MB/day
   for any header-following gateway. TUF reads cost a constant 3.2 kB (28 MB/day at a 10-s interval), measured on a
   different network path (loopback on s28).
9. **Backdoor**: feature-space only (no raw-traffic replay - no captures); CIC averages use packets_all_count as the
   per-packet denominator; approver detection is a differential test against honest seeds, not a general guarantee
   (it noticed the backdoor in 0 of 5 seeds on X-IIoTID and CIC device-blocked). Consistent triggers are never flagged
   by the relations, and under temporal drift (CIC time-blocked) the enforced relations refuse 0.88 % of clean rows.
10. **Not done** (out of scope or not reached): ARM hardware, TPM / TEE, Besu, a transparency-log baseline, naming the
    sealer operators (authors), mutation testing of the reader, an authenticated sealer-set rotation protocol,
    per-site recalibration cost, plant-side fallback, Windows OS-account isolation.

## 15. What the manuscript must not claim

- That any v5 cell other than the 52 backdoor D cells is confirmatory, or that "all cells were observed as
  pre-registered" (see sec. 0 / 13 / 17).
- That the v5 system passed B_ledger_03 or the bounded-reboot cells: it did not; the fixes are v5.1 (sec. 18), and
  the v5.1 evidence is limited to its 49 cells.
- That colluding sealers can no longer affect gateways: they can still hide withdrawals, cancellations, revocations
  and assignments from gateways that no honest channel reaches, and fuzzing found an install of a genuinely signed
  own-track release on a fresh gateway after a hidden assignment.
- That the reader is "verified": it is unit-tested, K-tested and fuzzed (2 x 401 cases, 10 violations of one
  class); no mutation testing, no proof; v5 had a liveness bug (A4), fixed only in v5.1.
- That revocation "over any channel" was shown for HTTPS feeds (X03 was not demonstrated).
- That TUF and the ledger were compared over the same network path, or that the TUF repository was remote.
- That the gateway's trust root survives a same-user attacker (G07, G13, G15) or that the interpreter / launcher are
  checked.
- That the memory self-check prevents wrong decisions or catches transient flips (M2: 10-20 % of 50-ms holds).
- That fail-closed is the secure choice for an IDS, or that bounded never blinds (reboot during an outage blinds it
  for the restart; the v5 implementation refused early, sec. 13 #13; fixed in v5.1, sec. 18).
- That a 10-s read interval cuts ledger traffic tenfold (3.6x measured), or that ledger bandwidth is a few kB per read
  (11-130 kB measured; ~190-950 MB/day).
- That PureChain freshness depends on the authors' heartbeat (in this window the chain sealed a block every second
  by itself) - nor the opposite in general (gaps of 477 s occur).
- Edge-IIoTset results as security evidence (workload only).
- That approvers cannot detect a backdoor, or that they can in general (the differential test noticed it in 5 of 5
  seeds on two CIC splits and in 0 of 5 on X-IIoTID and CIC device-blocked, sec. 10).
- That the relation (consistency) check defends against backdoors: a consistent trigger was flagged on 0 % of rows
  in every split; it only stops inconsistent triggers like v4's.
- That the enforced relations never refuse clean traffic: 0.88 % of clean CIC time-blocked test rows were refused.
- That a TUF read costs under 3 kB (3.24 kB measured), or that TUF and ledger traffic were compared on one path.
- Absolute CPU levels from v5 (OpenMP busy-wait inflated both bare and secure processes).
- That the Linux cost numbers (Part C) are of the v5 system code: they ran on freeze 13, which contains the v5.1
  reader / gateway; or that absolute CPU levels are meaningful (OpenMP wait policy not frozen).
- That the 2-h soak shows long-term stability: it is one supervisor, 2 hours, ~2 rows/s, on a shared host.

## 16. Reproduction

    python compile_v5.py ; python expected_v5.py ; python frozen_v5.py freeze FROZEN_V5_freezeN.txt
    python <scratchpad>/otstool/ots_stamp.py runs/v5/FROZEN_V5_freezeN.txt
    openssl ts -query -data FROZEN_V5_freezeN.txt -no_nonce -sha512 -cert -out X.tsq ; curl ... freetsa.org/tsr
    python harness_v5b.py --part deploy
    ANVIL=<anvil> python harness_v5k.py --part K|F|X            (desktop)
    python harness_v5b.py --part AD|B|W|FL|CD --backends ledger  (desktop)
    python harness_v5b.py --part B|W|FL --backends tuf           (s28)
    python harness_v5s.py --part G|M|A|C|S [--backend tuf]       (s28)
    ~/dacl_env/bin/python backdoor_v5.py                         (s28)
    python score_v5.py > runs/v5/tables_v5.md
    python expected_v5_1.py                                      (v5.1 pre-registration, before freeze 11)
    ANVIL=<anvil> python harness_v51.py --part K|F|B             (desktop)
    python harness_v51.py --part A --backend ledger              (desktop)
    python harness_v51.py --part A --backend tuf                 (s28)
    python score_v51.py > runs/v5/tables_v51.md

No git operation; no AI attribution. Keys: PureChain v5 test keys only (fresh; never printed); the copies placed on
s28 for the runs are listed in PROGRESS.md; every copy was deleted (21:46 and 23:54 KST, sec. 17).

## 17. Status of the s28 parts and scoring

**s28 was rebooted** at 17:34 and 17:37 KST (`last reboot`; not by us); ssh failed until 21:46. The reboot killed the
first A-tuf run, the freeze-6 M re-run and the first real backdoor run; /tmp was cleared. No freeze-6 M result file and
no freeze-7 A-tuf output exist anywhere on s28 (only `M_freeze6.log`, 90 lines, and an empty `A_tuf_freeze7.log`; both
copied back). Surviving files copied back first (21:46-21:50): `harness_v5_G.json` (freeze 3), the freeze-4
`harness_v5_M.json` and the s28 logs (`runs/v5/s28/`, sha256 in `s28_sha256_local.txt` / `s28_sha256_remote.txt`).

Re-runs after 21:46 (all on s28 unless stated; every file copied back with `scp -p` under `runs/v5/s28/<s28 path>`,
sha256 of copy and original in `runs/v5/s28/s28_sha256_local_after2146.txt` / `_remote_after2146.txt` - identical):

| part | freeze (s28 dir) | time (KST) | result |
|---|---|---|---|
| backdoor D (52 cells) | code byte-identical to freeze 1 (`backdoor/`) | 21:48-22:19 | 49/52 (sec. 10) |
| A tuf | 10 (`chain_f10`) | 21:48-22:45 | 10/12 (sec. 6) |
| M (re-run of the lost freeze-6 run) | 10 (`chain_f10`) | 22:45-22:55 | 9/9 registered (sec. 9) |
| B / W / FL tuf | 10 (`chain_f10`) | 22:55-23:28 | 4/4, 0/6, 3/3 (sec. 3, 7, 8.3) |
| C | 10 crashed, 12 failed, **13** (`chain_f13`) | 23:37-23:54 | 6/7 (sec. 8.2; harness deviations #23, #24) |
| S (2 h) | 10 (`chain_f10`) | 23:31-01:32 | 4/4 (sec. 8.2) |
| v5.1 A tuf | 11 (`chain_f11`) | 22:49-23:00 | 6/6 (sec. 18) |
| v5.1 B / K / F / A ledger | 11 (desktop) | 21:59-22:36 | 5/5, 24/24, 8/8, 6/6 (sec. 18) |

The s28 result files whose `code.equals_freeze` reads False (G, M freeze 4, A-tuf, M, B / W / FL tuf, S in
`chain_f10`) differ from their freeze ONLY by 5 off-path frozen files that were not synced (attacks_v4.py,
backdoor_v5.py, compile_v5.py, ModelRegistryV5.sol, real_bundles.py); every synced file's hash equals the freeze
(checked from the `code.files` map of each result). The freeze-11 and freeze-13 directories were synced in full
(equals_freeze True).

**`score_v5.py` (`tables_v5.md`, `score_v5.json`): 202 registered v5 cells - 175 observed as pre-registered,
25 observed and different, 2 not observed.** By part: K 24/24; F 2/4; X 7/8; G 34/34; M 9/9; E 4/4; A 19/24; B 7/8; W 1/13; FL 6/6; CD 3/5 (2 not observed); C 6/7; S 4/4; D 49/52.
Different: KF_seed5_no_violation, KF_seed6_no_violation, X03_censored_revocation_via_https_feed, B_ledger_03_all_revoked_refused, W_ledger_1s_bytes_per_read, W_ledger_1s_mb_per_day, W_ledger_10s_bytes_per_read, W_ledger_10s_mb_per_day, W_ledger_60s_bytes_per_read, W_ledger_60s_mb_per_day, W_tuf_1s_bytes_per_read, W_tuf_1s_mb_per_day, W_tuf_10s_bytes_per_read, W_tuf_10s_mb_per_day, W_tuf_60s_bytes_per_read, W_tuf_60s_mb_per_day, A_ledger_fail_closed_hb_loss, A_ledger_bounded_reboot, A_ledger_bounded_hb_loss, A_tuf_bounded_reboot, A_tuf_bounded_hb_loss, C_s28_ss_ledger_minus_bare_p99_ms, D_cic2025_time_clean_test_flagged_enforced, D_cic2025_time_delta_tpr_median, D_cic2025_time_metric_only_notice_count.
Not observed: CD_desktop_ss_tuf_minus_bare_cpu_pp, CD_desktop_ss_tuf_minus_bare_p99_ms (CD TUF: a desktop TUF client cannot verify the pinned repository through the antivirus TLS interception, sec. 3; never runnable).
Scored files: the LAST run of each part (re-runs after harness defects replace the first run, as for G and X; the
first runs are kept: `harness_v5_M_freeze4.json`, and the failed C attempts as logs). Re-runs are not confirmatory.

**v5.1 (`score_v51.py`): 49 of 49 as pre-registered, 0 different,
0 not observed** (sec. 18).

**Keys.** The v5 test-key file was on s28 twice: `chain/.secrets/v5_keys.json` (earlier runs; shredded 21:46) and
`chain_f10/.secrets/v5_keys.json` (copied 23:27:50 for C and S; S reads it once at start; shredded 23:54; the
chain_f12 / chain_f13 `.secrets` were symlinks to it and were removed). `find ~ /tmp` on s28 for v5_keys* /
purechain_accounts*: none (23:54 and again ~01:40 KST). The old key file (`simulation/.secrets/purechain_accounts.json`) is
not used by v5 (ChainV5 with v5keys=True never reads it) and no copy of it exists on s28.
Throw-away per-run keys (local TUF signing keys, gateway alert / plant / supervisor keys) lived under the run roots
(`chain_f10/runs/v5/work/`, `/tmp/p4v5_*`); both were deleted at ~01:38 KST after the last run, together with three
orphaned idle supervisors left by the crashed C attempts (stopped by PID; the other user's job was not touched).

**s28 cleanup.** Every run script and every s28-only file was copied back first (`runs/v5/s28/scripts/`,
`runs/v5/s28/backdoor/`); the code / input copies under `~/certus/paper4/v5` were deleted, keeping only result
JSONs, logs and run markers (no `.secrets` directory remains); the venv (`~/certus/paper4/v5/venv`, the Python environment of the runs) is kept for reproduction.

## 18. v5.1 - the two system bugs fixed, pre-registered and re-run (separate from the v5 results)

What changed (system code; RESULTS sec. 13 #13, #14): (1) reader rule A4 (`lightclient_v5.py`) - a record that newly
became active for a gateway must be recorded after the gateway's last view in which THAT slot (its track's active
release, or its assignment) held a different value; v5 compared with the gateway's last view of ANY manifest, so an
honest release that became active while the gateway kept asking about its revoked manifest was refused as back-dated.
(2) bounded policy (`gateway_v5.py`) - the last-fresh time is persisted at least every min(60, max_offline_s / 2) s
(v5: at most every 60 s, longer than the 30-s bound). Tooling added: `expected_v5_1.py` -> `EXPECTED_V5_1.json` (49
cells, all named `V51_*`; 20 known before the freeze: the K conformance cells and the two switch-after-revocation
cells, because `tests/test_lightclient_v51.py` exercised that case on anvil before the freeze), `harness_v51.py`
(reuses `harness_v5b.part_b` and `harness_v5k.part_k` unchanged; new bounded-reboot instrumentation), `score_v51.py`,
P4_EXPECTED / P4_RESULT_SUFFIX in `harness_v5_common.py`, EXPECTED_V5_1.json added to `frozen_v5.py`.
**Freeze 11** (`FROZEN_V5_freeze11.txt`, sha256 b7a49539...0c83; OTS 4 calendars; RFC 3161 freetsa 2026-12-03
12:58:04Z, verified) was written and stamped before any v5.1 cell ran. EXPECTED_V5.json is unchanged. The v5 cells
and their scores are NOT changed by v5.1; the v5.1 cells are scored separately (`score_v51.py` -> `score_v51.json`,
`tables_v51.md`).

**v5.1 score: 49 of 49 as pre-registered, 0 different, 0 not observed.**
By part: B51 5/5; A51 12/12; K51 24/24; F51 8/8.
Confirmatory (first observation on freeze-11 code, not known before the freeze): the 29 V51 cells not marked known
(known: the 18 K conformance cells and the 2 switch-after-revocation cells V51_B_ledger_02_switches_completed /
_03_all_revoked_refused; see `tables_v51.md`). The v5.1 TUF run on s28 overlapped the
freeze-10 Part M run (both ours; s28 load 12-16 from another user's job).

Runs: B51 `FROZEN_V5_freeze11.txt`, code equals freeze: True, host DESKTOP-PV6QPJV, load {'cpu_percent_1s': 18.7}, 99 s; K51 `FROZEN_V5_freeze11.txt`, code equals freeze: True, host DESKTOP-PV6QPJV, load {'cpu_percent_1s': 29.3}, 30 s; F51 `FROZEN_V5_freeze11.txt`, code equals freeze: True, host DESKTOP-PV6QPJV, load {'cpu_percent_1s': 18.1}, 2145 s; A51 ledger `FROZEN_V5_freeze11.txt`, code equals freeze: True, host DESKTOP-PV6QPJV, load {'cpu_percent_1s': 19.8}, 704 s;
A51 TUF `FROZEN_V5_freeze11.txt`, code equals freeze: True, host ICT, load [16.21, 14.08, 13.94], 662 s.

Switch after revocation (ledger, PureChain, desktop): next honest release active after each revocation in
[4, 4] (match) reps (v5: 2 of 4); all revoked releases refused [5, 5] (match)
(v5: 3 of 5); revocation latency median 4.58 (match) s; withheld revocation pushed
over the plant channel: unavailable after 176 ms (match).

Reader regression: K51 (the 24 v5 K cells on the v5.1 reader) 24/24; fuzzing (same seeds, 401 cases each):
the v5.1 reader produced EXACTLY the v5 answers - identical violation lists (3 and 7 P1 violations, all by the fresh
reader: the known trackOf-reset case, still not fixed), identical accepted / rejected counts and reject codes; no P2 / P3.
The A4 relaxation therefore did not open any forged-storage case the fuzzer reaches.

Bounded policy across a reboot during an outage (kill at +5 s, relaunch at +7 s, 60-s outage):

Ledger (desktop):

| run | persisted lag (s) | down at (s) | first post-restart decision (s) | degraded | refusal at (s) | ok after refusal |
|---|---|---|---|---|---|---|
| 0 | 4.69 | 7.1 | 10.04 | True | 25.84 | 0 |
| 1 | 5.16 | 7.07 | 9.99 | True | 25.21 | 0 |
| 2 | 2.86 | 7.07 | 10.01 | True | 27.42 | 0 |
| 3 | 4.44 | 7.09 | 10.01 | True | 25.82 | 0 |
| 4 | 4.11 | 7.08 | 10.01 | True | 26.41 | 0 |

Outage (running supervisor) time-to-blind median 29.78 s (29.58-30.79).

TUF (s28):

| run | persisted lag (s) | down at (s) | first post-restart decision (s) | degraded | refusal at (s) | ok after refusal |
|---|---|---|---|---|---|---|
| 0 | 4.56 | 5.13 | 10.34 | True | 26.14 | 0 |
| 1 | 5.31 | 5.11 | 10.32 | True | 25.47 | 0 |
| 2 | 2.82 | 5.1 | 10.32 | True | 27.59 | 0 |
| 3 | 4.35 | 5.11 | 10.32 | True | 26.29 | 0 |
| 4 | 4.2 | 5.11 | 10.33 | True | 26.28 | 0 |

Outage (running supervisor) time-to-blind median 30.10 s (29.06-30.34).

Cells: persisted lag (max) ledger 5.16 (match), TUF 5.31 (match);
cold start degraded ledger [5, 5] (match), TUF [5, 5] (match);
refusal after the restart (median s after the event) ledger 25.84 (match), TUF 26.28 (match);
in band [10, 33] with no later 'ok' ledger [5, 5] (match), TUF [5, 5] (match);
restart gap ledger 2.93 (match), TUF 5.22 (match);
outage regression (median time-to-blind) ledger 29.78 s, TUF 30.1 s (both match, 25-40).

Reading: with the fix, a bounded gateway that reboots during an outage resumes flagged-degraded decisions after the
restart gap and refuses when the 30-s budget, counted from the persisted last confirmation, runs out; the refusal comes
up to max_offline_s / 2 + one registry interval EARLY (persisted lag), never late. The restart gap itself (the process
is down) still blinds the IDS under every policy; v5.1 does not change that. The observed persisted lag (2.8-5.3 s)
is small because each run starts 2-6 s (seeded) after the previous run's recovery, which itself forces a write; the
bound tested is the registered one (<= 20 s), not the observed value.
