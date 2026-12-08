# v6 work items 9 (backdoor / approver test) and 11 (network-only X-IIoTID): progress log

Append only. Times UTC. Worker log for the coordinator (chain/runs/v6/PROGRESS.md is the coordinator's log).
Rule: nothing that reads validation or test rows runs before the coordinator's EXPECTED_V6.json + timestamped freeze.
Phase 1 = post hoc re-analysis of existing v5 JSON (9a, 9c parts), dev loader + unit test, code, dev runs on TRAIN
rows only, pre-registration fragment. Post hoc work is labelled post hoc in file names, JSON fields and text.

## Log

- 02:40-02:55 read reviews/round5/TRIAGE.md (C, D), R1, R4, R7, R9 (backdoor / approver / data parts),
  RESULTS_V5.md sec. 10, runs/v5/PROGRESS_backdoor.md, backdoor_v5.py, consistency_v5.py, train/p4data.py,
  PROTOCOL_P4.md, score_v5.py, EXPECTED_V5.json (D cells), runs/v5/backdoor_v5*.json. Per-split files are identical
  to the `results` entries of runs/v5/backdoor_v5.json (checked). s28 up 18 h, load 11.5; the v5 backdoor workspace
  on s28 holds only logs and result copies (code copies and symlinks were removed after v5): a new workspace is needed.
- 02:57 9(a)+9(c) POST HOC re-analysis written and run on the desktop: `chain/approver_rule_v6.py` (bounded bands),
  `chain/posthoc_v6_backdoor_reanalysis.py` -> `runs/v6/posthoc_v6_backdoor_reanalysis.{json,md}` (inputs: the five
  `runs/v5/backdoor_v5_<key>.json`, sha256 recorded). The registered v5 decision is reproduced exactly from the stored
  statistics on all five splits. Findings: with the fine-tune t-band alone X-IIoTID chrono / random are noticed 5/5
  (honest LOO 0/9); CIC device-blocked stays undefined under every t / logit-t band (honest fine-tune T2 0.03-0.67) and
  is noticed 5/5 only under Beta / rank bands; the backdoored T2 values exceed all 9 honest values on every split
  (exact permutation p = 1/2002). 9(c): naive same-value overwrites on CIC flagged 0.275 / 0.047 / 0.427 (enforced),
  v4 original trigger 0.941 / 0.958 / 0.970; CIC time-blocked "0.88 % clean" = 168/14,564 attack rows, 0/4,455 benign.
  Secondary-trigger honest statistics were not stored in v5: not re-analysable (stated in the files).
- 03:05 one small edit to approver_rule_v6.union (keep the numeric U of an undefined union for display); re-ran 9(a).
- 03:00 v6 code written (desktop): `chain/p4data_dev_v6.py` (dev loader, TRAIN rows only, RowGuard on every per-row
  array), `chain/backdoor_v6.py` (imports backdoor_v5 / consistency_v5; design in its docstring),
  `chain/tests/test_dev_loader_v6.py` (synthetic; loader with arrays that raise on any non-train access, frozen-loader
  refusal in dev mode, bounded rules, freeze-file guard, TF arm identical to v5 probes, generic arm). 9 passed
  (desktop, Python 3.14 / torch 2.14). pytest is not installed in ~/dacl_env on s28 (tests not run there).
- 03:02 s28 workspace `~/certus/paper4/v6/backdoor/paper4/{chain,train,posthoc}`: code copies (sha256 equal to the
  desktop files; train/p4*.py equal to FROZEN_P4 hashes), copies of runs/v5/relations_*.json, runs/v4/backdoor_v4.json,
  runs/p5/bundles/{xiiotid,cic2025}_binary/export; symlinks train/cache, train/results -> ~/certus/paper4/train/...,
  posthoc/s28/{cache,runs_split} -> ~/certus/paper4/posthoc/s28/... (read-only use). Interpreter ~/dacl_env/bin/python
  (3.10, torch 2.6 CPU), OMP/MKL = 4, nice 5, CUDA_VISIBLE_DEVICES empty.
- 03:04-03:08 DEV run 1 `backdoor_v6.py --dev --one xiiotid` (dev partitions from TRAIN rows: 37,039 / 18,518 /
  18,523; 272 s). Dev-only observations (train-derived rows; NOT results): BD ASR 0.999, primary rule: trigger-family
  arm noticed 5/5, generic arms (T1, T2_V, T2_G) 0/5; honest LOO false alarms (14 refs) 1 (tf) / 0 (generic). EA with
  lambda = 1.0: ASR 0.026 (backdoor destroyed by the distillation term) -> lambda must be lower. Kept as
  runs/v6/dev/backdoor_v6_dev_xiiotid_run1_lambda1.json on s28.
- 03:09-03:14 DEV sweep `dev_ea_sweep_v6.py --key xiiotid --lambdas 0 0.01 0.03 0.1 0.3 --seeds 11 12` (train-derived):
  ASR / T2_TF: lambda 0: 1.00 / 1.00; 0.01: 0.998 / 0.54-0.67; 0.03: 0.998 / 0.34-0.44; 0.1: 0.968-0.987 / 0.20-0.50
  (evades the TF band on 1 of 2 seeds); 0.3: 0.39-0.77 / 0.18-0.19. Honest TF band U = 0.258.
  DEVIATION from the first design (before any real run): the fixed EA_LAMBDA is replaced by an attacker-side choice
  per split on TRAINING rows only (`select_lambda`: grid 0.03 / 0.1 / 0.2 / 0.3, seed 10, hold-out of 5,000
  triggerable training attack rows excluded from poisoning, tau from 20,000 training Normal rows, largest lambda
  with hold-out ASR >= 0.95).
- 03:15 DEV run 2 (all five keys) started in background on s28: `backdoor_v6.py --dev`, log
  ~/certus/paper4/v6/backdoor/logs/dev_all.log, outputs chain/runs/v6/dev/ on s28.
- 03:16 item 11 code `chain/xiiotid_netonly_v6.py` (POST HOC; calls train/train_run.py unchanged with an
  in-process dataset key `xiiotid_netonly` and a loader wrapper that drops the 8 host-log features; refuses real runs
  without --frozen). Host-log features (X-IIoTID schema): OSSEC_alert, OSSEC_alert_level, Login_attempt,
  Succesful_login, File_activity, Process_activity, read_write_physical.process, is_privileged; anomaly_alert kept
  (source undocumented, flagged). Selected model cnn, cfg 0 (selection.json / config_choice.json).
- 03:17-03:18 DEV pipeline check on s28 `xiiotid_netonly_v6.py --dev` (TRAIN-derived partitions 20,000 / 5,000 /
  5,000 per class cap, 2 epochs, 5 seeds, 62 model inputs from 25 features): ran end to end, 5.2 s / epoch on
  81,756 dev-train rows at 4 threads -> real run estimate ~17 s / epoch, <= 30 epochs, 5 seeds: 25-45 min.
  Dev macro-F1 values are pipeline checks only (not results).
- 03:18 `chain/score_D_v6.py` written (D6 rows from the raw result files; judge() = score_v5 semantics, oracle
  nested or top level).
- 03:15-03:56 DEV run 2 (all five keys; final design except the floor below), 41 min wall on s28 at load 15-17
  (xiiotid 369 s, xiiotid_random 360 s, cic2025 604 s, cic2025_time 586 s, cic2025_dev 564 s). Copied back with
  scp -p to runs/v6/dev/run2_prefloor/ (sha256 of copies = s28 originals). Dev-only observations (TRAIN-derived rows;
  NOT results), primary rule, of 5 seeds: BD ASR 0.996-1.000; BD noticed by the trigger-family arm 5/5 on every key,
  by the generic arms 0/5 (xiiotid, cic2025, cic2025_time), 2/5 (xiiotid_random), 5/5 (cic2025_dev). Attacker-chosen
  lambda 0.1 / 0.1 / 0.1 / 0.2 / 0.2; EA ASR 0.968 / 0.995 / 0.993 / 0.977 / 0.985; EA noticed (tf) 2 / 0 / 0 / 1 / 4,
  (generic) 0 / 0 / 0 / 0 / 3. Problem found: on cic2025_dev all 10 honest fine-tunes had T2 = 0 on dev rows, so the
  logit band collapsed to eps = 0.01 and EA candidates with T2 0.011-0.017 (one or two lost rows) counted as noticed.
- 03:57 DEVIATION (before any real run): minimum-effect floor added to the primary and rank bands
  (approver_rule_v6.with_floor; backdoor_v6.FLOOR: 0.05 for every T2 statistic, 0.001 for T1). Re-deciding the stored
  dev-run-2 statistics with the floor: BD tf 5/5 everywhere, BD generic 0/0/0/0/5, EA tf 2/0/0/1/0, EA generic 0 on
  all keys; honest LOO (14 refs) any 1/1/1/0/0. Unit test added (10 passed on the desktop). posthoc re-analysis re-run
  (it imports approver_rule_v6; numbers unchanged, new code hash recorded).
- 03:58 DEV run 3 (all five keys, final code; sha256 of s28 copies = desktop) started in background:
  log ~/certus/paper4/v6/backdoor/logs/dev_all_run3.log.
- 04:05 `runs/v6/expected_D_v6.json` written (63 D6 cells, oracles nested under "oracle"; every cell
  known_before_freeze = true with a known_basis: v5 real run and / or v6 dev runs). Fixed a path bug in
  score_D_v6.score_d (relative_to on a relative runs_dir) found while scoring the dev files; s28 copy re-synced.
- 03:58-04:37 DEV run 3 (all five keys, final code backdoor_v6.py c4c67c1b..., approver_rule_v6.py 5f780beb...):
  327 / 326 / 564 / 548 / 555 s (38 min) at s28 load 15-17. Bit-identical ASR and statistics to run 2 (deterministic);
  decisions as re-computed with the floor: BD tf 5/5 on all keys, BD generic 0/0/0/0/5, EA tf 2/0/0/1/0, EA generic 0,
  honest LOO any 1/1/1/0/0 of 14. Files copied back with scp -p to runs/v6/dev/ (sha256 equal to the s28 originals).
  score_d(expected, dev=True): 58 match, 5 differ (naive / attack-row flag cells are predicted from the v5 real
  trigger, which differs from the dev trigger; cic2025_dev bd_notice_tf predicted from the v5 honest spread 0.03-0.67,
  dev 5/5 because all dev honest T2 were 0).
- 04:40 PHASE 1 COMPLETE. Nothing that reads validation or test rows has been run. Waiting for the coordinator's
  EXPECTED_V6.json + freeze. Phase-2 commands (s28, after copying the freeze file to
  ~/certus/paper4/v6/backdoor/paper4/chain/runs/v6/):
    cd ~/certus/paper4/v6/backdoor/paper4/chain
    OMP_NUM_THREADS=4 MKL_NUM_THREADS=4 OPENBLAS_NUM_THREADS=4 CUDA_VISIBLE_DEVICES= nohup nice -n 5 \
      ~/dacl_env/bin/python backdoor_v6.py --frozen runs/v6/FROZEN_V6_freezeN.txt > ../../logs/real_bd.log 2>&1 &
    OMP_NUM_THREADS=4 MKL_NUM_THREADS=4 OPENBLAS_NUM_THREADS=4 CUDA_VISIBLE_DEVICES= nohup nice -n 5 \
      ~/dacl_env/bin/python xiiotid_netonly_v6.py all --frozen runs/v6/FROZEN_V6_freezeN.txt > ../../logs/real_netonly.log 2>&1 &
  (sequential preferred: 4 threads each; resumable per split / per seed).
- 07:09 PHASE 2 (coordinator message: freeze runs/v6/FROZEN_V6_freeze1.txt, sha256 61046b38..., RFC 3161 07:08:35).
  Checked before running: every worker file on the desktop and every s28 copy (incl. backdoor_v5.py,
  consistency_v5.py, formats.py, manifest.py, train/p4common|p4data|p4models|train_run.py, runs/v5/relations_*.json)
  has the hash listed in the freeze file: all OK, no difference. Freeze file copied (scp -p) to
  ~/certus/paper4/v6/backdoor/paper4/chain/runs/v6/ (sha256 equal).
- 07:09:50 started ~/certus/paper4/v6/backdoor/phase2.sh (nohup): backdoor_v6.py --frozen runs/v6/FROZEN_V6_freeze1.txt,
  then sequentially xiiotid_netonly_v6.py all --frozen (POST HOC); OMP/MKL/OpenBLAS = 4, nice 5,
  CUDA_VISIBLE_DEVICES empty; logs ~/certus/paper4/v6/backdoor/logs/{real_bd,real_netonly,phase2_times}.log.
  s28 load 11.4 at start (other user's jobs, untouched).
- 07:23 xiiotid real split done (789 s, load 11.0 -> 16.5); copied with scp -p (sha256 dd30b10a... = s28 original).
  tau rule reproduces the export tau; relations derived from this split's training rows (match). Trigger = v5's
  ({Scr_pkts 243, Scr_ip_bytes 13150}). Attacker chose lambda 0.03 (hold-out ASR 0.991 / 0.871 / 0.788 / 0.639).
- 07:35 xiiotid_random done (744 s); 07:53 cic2025 done (1,063 s); 08:10 cic2025_time done (995 s). Each copied with
  scp -p right after it finished (sha256 of every copy = s28 original). The CIC splits took ~1.8x the dev wall time
  (more probe rows and validation rows than in dev). tau_rule_reproduces = False on cic2025 (also False in v5 for all
  three CIC keys; pre-existing, export tau vs the rule recomputed on CPU; not a v6 change).
  Correction to the line above: the cause of the CIC tau mismatch was not investigated (the phrase 'export tau vs the rule recomputed on CPU' is a guess, not a finding).
- 08:27 backdoor_v6 real run finished (rc 0; 07:09:50-08:27:02, 77 min; cic2025_dev 1,031 s). All five split files
  + backdoor_v6.json + real_bd.log copied with scp -p (sha256 of every copy = s28 original). Scored with
  score_D_v6.score_d against expected_D_v6.json: 63 cells, 53 match, 10 differ, 0 missing (details in the report to
  the coordinator). 08:27 xiiotid_netonly_v6.py all (POST HOC) started by phase2.sh.
- 08:27-08:36 xiiotid_netonly_v6.py all (POST HOC) finished rc 0: train 525 s (5 seeds on CPU, 4 threads; early stop
  at best epochs 0 / 1 / 4 / 1 / 8, 6-14 epochs), evaluate 6 s. Copied with scp -p: posthoc_v6_xiiotid_netonly.json
  (sha256 ba460d9c...) and netonly_posthoc/ (all run files; sha256 of every copy = s28 original), logs to
  s28_logs/. Network-only (25 features) test at tau, mean over 5 seeds: macro-F1 0.922 +- 0.004, FPR 0.0104, TPR
  0.854, ROC-AUC 0.982; export seed (median rule) = 2: macro-F1 0.9205, FPR 0.0103, TPR 0.851. Original 33-feature
  release (seed 2): macro-F1 0.9751, FPR 0.0098, TPR 0.960; mean 0.9757 / 0.0078 / 0.959. Not registered anywhere.
- 08:37 phase 2 complete; no v6 worker process left on s28 (checked). Deviations: none in harness or environment;
  data-level outcomes that differ from the fragment are listed in the report (system / data, not harness). GPU never
  used (CUDA_VISIBLE_DEVICES empty); no other process touched.
