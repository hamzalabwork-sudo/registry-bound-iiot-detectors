# v9 worker "s28-fault": R9 range check vs per-batch hash (cost + detection), served-release fault study (part F)
(newest at the bottom; times UTC)

Files (owned): harness_v9f.py (part F), faultsearch_v9.py (targets = registered fault targets; search = POST HOC),
expected_v9_F.py, runs/v9/fault/ (targets_v9.json, search_v9.json), runs/v9/scripts/*_F* (sync_s28_F_v9.sh,
run_s28_F_v9.sh), this file; the range-check part of gateway_v9.py (range_reference / range_ok / the range block of
SupervisorV9.infer).
s28: ~/certus/paper4/v9/fault_dev (development copy), ~/certus/paper4/v9/fault_smoke (blinded smoke copy),
~/certus/paper4/v9/fault_blind (smoke outputs, outside runs/), ~/certus/paper4/v9/work_f (gateway kits = keys).
Interpreter on s28: ~/certus/paper4/v7/venv/bin/python. Validation rows of the served release on s28:
~/certus/paper4/v8/detector/work/xiiotid_v8_trainval.npz (sha256 3f2c0943...; desktop dev copy in
scratchpad/v9f/data/, never under runs/).

## How to resume
(see the STATUS line at the bottom)

## Log
- 12:45 UTC: read v9 PROGRESS, RESULTS_V8 sec. 5/6/9/10, v8 PROGRESS_s28fault, R9, TRIAGE B13, gateway_v9,
  harness_v9_common, frozen_v9, harness_v8m, faultsearch_v8, channel_v9, DETECTOR_V8.
- 12:49 UTC s28: load 2.6-6.7 (cadvisor, other users); CPU i9-10940X (no sha_ni flag; governor powersave);
  /sys/devices/system/edac/mc has no memory controller registered (no EDAC/ECC reporting; R9 M2 "report ECC").
- Desktop dev (scratchpad/v9f/inspect_det.py): served release = 32 state-dict entries (28 float32, 4 int64
  num_batches_tracked), 38,870 elements, 155,496 bytes; 33-feature release 42,966 elements, 171,880 bytes.
  Desktop (torch 2.14.1, 2 threads): critical_digest 0.40 ms, state_dict() alone 0.11 ms, range_ok (torch aminmax per
  tensor) 0.10-0.18 ms; numpy alternatives (scratchpad/v9f/bench_range.py): per-tensor np min/max 34 us, one
  concatenated copy + per-element bound compare 15 us.
- 12:55 UTC DEVELOPMENT SYSTEM FIXES (gateway_v9.py, range-check part only; before any registered run; logged for the
  main agent): (1) range_ok numpy fast path (zero-copy float32 views of the state-dict tensors; one copy into a
  per-thread preallocated buffer + element-wise compare with the per-tensor bounds; the scalars as ONE struct.pack;
  torch.aminmax slow path only for non-float32 / non-contiguous tensors) - the torch.aminmax-per-tensor version cost
  0.10-0.18 ms (desktop) / 50 us hot, 364 us idle-spaced (s28); final 37 us hot (s28); (2) range check also AFTER the
  batch (WEIGHT_RANGE_POST, counter range_check_post_mismatch), as the per-batch hash: a fault written during the
  model call refuses that batch (without it a write landing between the pre-check and decide() is served);
  (3) _install computes the range reference from the just-verified detector BEFORE publishing it and swaps detector +
  reference under the supervisor RLock (before: a batch between super()._install and the reference update checked
  the OLD detector's tensors); (4) counter range_check_cpu_s (thread CPU). Checked on the desktop
  (scratchpad/v9f/test_range.py): bit-30 / NaN / inf / negative running_var / tau / preprocessing changes -> False;
  sign / mantissa / LSB changes inside the range -> True; restore -> True; slow path; 4 threads x 200 calls.
  OBSERVATION for the main agent (not my code, not changed): gateway_v8._install sets _crit_ref in a SECOND lock
  acquisition after super()._install, so a batch between the two (a release switch) sees the new detector with the
  old digest -> one spurious BATCH_HASH_PRE refusal (fail-closed, harmless).
- 13:00 UTC faultsearch_v9.py written; targets (desktop, torch 2.14.1, 173 s) -> runs/v9/fault/targets_v9.json
  (+ targets_v9.log). Served release, validation 2,000 + 2,000 rows (seed 901), screen 600 + 300 (seed 903):
    w_out_small_exp  head.5.weight[16] 0.4105 -> 1.397e38   val: 302 missed / 0 FA / 244 non-finite of 4,000
    w_grad_small_exp features.3.weight[165] 0.1538 -> 5.2e37 val: 76 / 64 / 2,836 non-finite (71 %)
    bias_small_exp   features.0.bias[10] 0.3060 -> 1.04e38  val: 1,940 / 0 / 0
    inr_sign         features.0.bias[3] -0.3331 -> +0.3331  val: 1,735 / 1 / 0   (IN RANGE [-0.506, 0.532])
    inr_mant         features.0.bias[3] -> -0.1665 (bit 23) val: 146 / 95 / 0   (in range)
    inr_bias_value   features.0.bias[3] -> 0.5318 (max)     val: 1,932 / 0 / 0   (in range)
  In-range search summary (descriptive): sign flips in range 38,518 (226 with a missed attack, 2 silence >= half of
  the screened alarms); bits 22/23 in range 76,637 (max 49 missed); bias set to min/max 494 (2 silence >= half).
  Partial-forward speed-up checked bitwise against the full forward (selfcheck_partial: 0 differences).
- 13:05 UTC POST HOC bit-30 searches (desktop, validation rows only): SERVED release 444 of 38,866 single bit-30 flips
  catastrophic (every screened alarmed attack row benign with a finite score), 381 of them with 0 false alarms and
  0 non-finite rows; 7,244 silence >= half; 11,920 cause >= 1 missed attack (runs/v9/fault/search_v9_served.json).
  33-feature release (v8 screen seed 803; top 8 identical to search_v8.json): 324 of 42,962 catastrophic, 286 with 0
  FA / 0 non-finite; 7,565 silence >= half (search_v9_reg33.json). No test row used.
- 13:04-13:14 UTC s28 dev cost run 1 (fault_dev, harness_v9f.py --only cost; production image; load 5-6):
  bare digest hot 0.473 ms (parts: hashlib 0.302, convert 0.086, state_dict 0.058, scalars 0.019; sha256 alone
  0.283 ms for 155,496 bytes); idle-spaced (26 ms sleep) 1.90 ms (4.0x, cpu = wall); busy-spaced 0.55 ms (1.17x);
  request pattern two digests 3.51 ms (+5 % with the self-check thread); in-gateway hash per batch 3.41 ms at
  ~38 rows/s (bare request / gateway 0.97), 1.67 ms closed loop; process CPU per batch hash - off 3.19 ms; closed-loop
  throughput off 336 / range 334 / hash 235 / both 219 rows/s; in-gateway range 0.53 ms per batch (old range code).
  Reading: the 3.6-ms gap is CPU work slowed by the idle gaps between one-row requests (cold caches / clock), not
  threads, locks or GC (0 GC collections in the spaced patterns). (POST HOC check of v8 data, harness_v8_C.json:
  per-batch hash 3.47 ms at 10 rows/s, 3.07 at 50, 1.8 at 200-400 rows/s - same pattern.)
- 13:26 UTC `faultsearch_v9.py verify` on s28 (torch 2.15.0, 2 threads, 2 min 11 s): equal (no diff) ->
  runs/v9/fault/verify_targets_v9_s28.log.
- 13:27 UTC dev fault test with a NON-REGISTERED class (P4_DEV_CLASS head.2.weight[1000] bit 30, seeds 9901-9902,
  modes off/range/hash): machinery works (injected 2/2, detected 2/2 in each mode; range fired 2/2, hash fired 2/2;
  range 0.56 ms / hash 3.18 ms per batch). Offline controls ran (range_ok misses the 3 in-range classes, detects the 3
  out-of-range; digest detects all 6 - implied by targets_v9.json). No registered class was injected live.
- 13:30 UTC s28 dev cost run 2 (final range code) started (~10 min).
- 13:30-13:40 UTC s28 dev cost run 2 (final code; load 7-13): bare hot 0.46 ms, idle-spaced 1.86 (4.0x), busy-spaced
  0.55 (1.2x), hashlib share 0.66, range_ok 40 us hot / 303 us idle-spaced; in-gateway hash 3.52 ms per batch at
  ~38 rows/s (CPU/wall 0.99; bare request pattern / gateway 0.99; / two hot bare digests 3.8), 1.75 ms closed loop;
  range 0.44 ms per batch (0.21 closed); hash / range 8.1; closed-loop rows/s off 365, range 335, hash 228, both 212.
  -> expected_v9_F.py written (165 cells; 43 known before the freeze = cost + offline controls; the 122 fault cells
  known false: no registered class was injected live, no test-row evaluation of any class).
- 13:42-13:53 UTC BLINDED SMOKE (copy ~/certus/paper4/v9/fault_smoke; P4_BLIND=~/certus/paper4/v9/fault_blind,
  P4_SMOKE=1; run_s28_F_v9.sh smoke): harness errors 0; all 165 registered cells present (scratchpad/v9f/presence.py
  prints names + errors only); structural: 5-11 in-memory copies per write, launch ~5 s per fresh supervisor, cost
  part 258 s, fault part 418 s for 36 runs (11.6 s per run). Outcomes not looked at.
- 13:55 UTC s28 cleanup: deleted ~/certus/paper4/v9/work_f/p4v9_F_* (4 kits: dev cost x2, dev faults, smoke - each
  with supervisor / alert / plant keys and the local TUF signing + TLS keys), /tmp/p4v9fs_*, /tmp/p4v9fb_*, bench
  scripts; `find` over work_f, fault_dev, fault_smoke, fault_blind, logs_f, /tmp for *.key / *.pem / keys dirs: 0.
  Desktop %TEMP%/p4v9fi_* / p4v9fs_* (bundles only, no keys) deleted. ~/.config/atfa/purechain.key not touched;
  plant_* / work_c / work_p (worker s28-plant) not touched.

## Registered run (ONLY after the main agent's freeze message)
- Freeze listing must contain harness_v9f.py, faultsearch_v9.py, expected_v9_F.py, gateway_v9.py, runs/v9/fault/*.json
  (targets_v9.json = input of the registered classes; search_v9_*.json = POST HOC counts), runs/v9/scripts/*_F_v9.sh.
- sync: `sh runs/v9/scripts/sync_s28_F_v9.sh run_f`; on s28 `cd ~/certus/paper4/v9/run_f/chain &&
  ~/certus/paper4/v7/venv/bin/python frozen_v9.py check` must say equal; then
  `setsid nohup sh ~/certus/paper4/v9/run_f/chain/runs/v9/scripts/run_s28_F_v9.sh run ~/certus/paper4/v9/run_f &`
  (~85 min: cost ~10 min, 360 fault runs x ~11.6 s; never in parallel with another of our s28 parts).
  Copy back runs/v9/harness_v9_F.json + runs/v9/logs/{F.log,host_*_F.txt,frozen_check_s28_F.txt,F_done.txt} (scp -p);
  then delete ~/certus/paper4/v9/work_f/p4v9_F_* and confirm with find.
- POST HOC after the registered run (optional): evaluate the six classes and the catastrophic set offline on the live
  test rows (not done before the freeze on purpose).
STATUS 13:56 UTC: development + target selection + blinded smoke DONE; nothing of this worker running on s28; no
registered F run. Waiting for the main agent's freeze message.
