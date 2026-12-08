# Paper 4: training and selection protocol (phases 2 and 3)

Status: FROZEN (frozen before stage 1, i.e. before any tuning run; SHA-256 of this file and of train/*.py in ../FROZEN_P4.txt, OpenTimestamps-stamped)
Date: 2026-12-01. Code: `paper4/train/`. Data: the phase-1 audit (`DATA_AUDIT.md`, `paper4/data/out/`).

This document fixes, before any test-set evaluation, how the five detectors are trained, tuned, compared and
selected, how the alarm threshold is set, and what the attested artefact is. Everything that decides is computed on
the training and validation splits only. The test split is read by exactly one script (`evaluate_test.py`), which
refuses to run until the selection file exists; `s28_stage2.sh` also refuses to run until this file says
`Status: FROZEN`.

## 1. Scope

- Detectors: CNN, LSTM, BiLSTM, CNN-BiLSTM, Transformer (FT-Transformer style) for one row = one flow/packet
  feature vector. Rows are independent samples. No model sees more than one row, so no window crosses a split.
- Tasks: binary (Normal vs attack) and multiclass (all retained classes), trained as separate models.
- Output of phase 3: one architecture chosen by the rule of sec. 7, and for every main dataset and task one artefact
  (weights + manifest, sec. 9) whose manifest hash is registered on PureChain in phase 4.

## 2. Datasets and splits

All rows are the clean rows of the audited variant: every feature vector occurs once and has one label (exact
duplicates removed, conflicting vectors removed). Split assignments are the ones stored by the audit
(`data/out/<src>_<variant>_splits.npz`, 60/20/20, seed 0). No feature-identical row is in two splits (audit check:
0 for every split used here). The training code reads them through `train/cache/<src>__<variant>.npz`, which is
built once by `python p4data.py materialise ...`; its `*.meta.json` records the SHA-256 of the audit split file and
of every cached array.

| key | role | source / audit variant | split | classes | train / val / test rows | input width |
|---|---|---|---|---|---|---|
| `xiiotid` | main | X-IIoTID / B_noHostStats (33 features) | per-class chronological | 10 | 261,139 / 87,045 / 87,045 | 71 |
| `edge8` | main | Edge-IIoTset DNN file / B_aligned_noIDcounters (31) | stratified random | 8 | 223,241 / 74,412 / 74,414 | 41 |
| `cic2025` | main | CIC IIoT 2025 (DataSense) 1-s windows / F_strict (55) | stratified random | 8 | 57,055 / 19,017 / 19,019 | 62 |
| `edge8_noseq` | sensitivity | Edge-IIoTset / C_aligned_strict (29; no tcp.seq, tcp.ack) | stratified random | 4 | 1,878 / 627 / 625 | 39 |
| `xiiotid_random` | robustness | X-IIoTID / B_noHostStats | stratified random | 10 | 261,139 / 87,045 / 87,045 | 71 |
| `cic2025_time` | robustness | CIC IIoT 2025 / F_strict | per-class chronological | 8 | 57,055 / 19,017 / 19,019 | 62 |
| `wustl` | latency workload only | WUSTL-IIoT-2021 / C_strict_noHostFP (31) | per-class chronological | 5 | 686,715 / 228,904 / 228,905 | 31 |

Datasets with detection claims: X-IIoTID, Edge-IIoTset (reduced, caveated), CIC IIoT 2025 (F_strict); WUSTL is
latency-only. Main datasets enter the selection rule. Sensitivity and robustness datasets reuse the configuration chosen on their
parent (no tuning on them) and are reported, never selected on. The workload dataset carries no detection claim.

### 2.1 X-IIoTID (`xiiotid`)

- Variant B: identifiers (IPs, ports, Date, Timestamp), constant columns and the 24 host-resource statistics
  (capture-session proxies) removed; 33 features; 435,229 clean rows; 10 classes (`class2`).
- Main split: per-class chronological (the earliest 60 % of each class by `Timestamp` train, next 20 % val, last
  20 % test), as decided by the author. The global chronological split is not usable (each attack class falls in one
  part, audit sec. 2).
- Caveats to state in the paper: crypto-ransomware has no parseable timestamp, so its "chronological" order is the
  file order; it has 60 validation and 60 test rows (reported with Wilson 95 % intervals, not merged). Date and
  Timestamp disagree by more than a day for 5.9 % of raw rows; the split uses Timestamp. RDOS is isolated by
  Scr_bytes (one-vs-rest lookup BA 0.999) and Tampering by Service (0.991): reported next to the results.
- Robustness: the same models with the stratified random split (`xiiotid_random`).

### 2.2 Edge-IIoTset reduced subset (`edge8`) and its sensitivity variant (`edge8_noseq`)

- Variant B (identifiers, payload text and random per-packet identifiers removed; 31 features), restricted to the
  8 classes with at least 1,000 clean rows: Normal (268,576), Backdoor (21,790), DDoS_TCP (29,152), Vulnerability_
  scanner (19,443), DDoS_HTTP (13,773), Port_Scanning (9,987), Ransomware (7,968), SQL_injection (1,378).
- Excluded, and stated in the paper: DDoS_UDP and MITM (column-misaligned rows in the delivered file), DDoS_ICMP and
  Fingerprinting (no clean row: every vector also occurs with another label), Password, XSS, Uploading (< 1,000 clean
  rows: 50, 195, 263).
- Caveats: (i) a connection-grouped split is impossible (largest connection = 48.6 % of the clean rows), so packets of
  one session can be in train and test; (ii) `tcp.seq` and `tcp.ack` (position inside the TCP session) give the
  binary task away (depth-8 tree BA 0.9995); (iii) no temporal split exists (the file's timestamps lack month/day).
- Sensitivity run `edge8_noseq`: the re-deduplicated audit variant C (B minus tcp.seq and tcp.ack), restricted to
  the classes of the 8 that keep at least one clean row in every split. Only 4 remain (Normal 1,906, Vulnerability_
  scanner 967, SQL_injection 170, DDoS_HTTP 87 clean rows; Backdoor and DDoS_TCP keep 1 row each, Port_Scanning and
  Ransomware 0). This variant shows how little of the subset survives without the session-position fields; its
  results are reported as a sensitivity analysis with that caveat.

### 2.3 CIC IIoT 2025 / DataSense (`cic2025`, `cic2025_time`)

CIC IIoT 2025 replaces CICIoT2023 (author decision, 2026-12-01; audit in `DATA_AUDIT.md` sec. 5). CICIoT2023 is not
used for any claim.

- Official 1-s window files (benign file, then attack file); one row = one device's 1-s window. Variant F_strict:
  identifiers, label texts, address/port/protocol lists, sensor reading values, IP TTL statistics, inter-packet
  time deltas and frame sizes removed; 55 features; 95,091 clean rows. Labels: binary `label1`, multiclass `label2`
  (8 classes: benign 22,273, recon 23,092, dos 17,383, ddos 15,911, malware 6,714, mitm 6,688, web 1,765,
  bruteforce 1,265 clean rows).
- Main split: stratified random 60/20/20. No class has fewer than 100 rows in any split; web (353 test rows) and
  bruteforce (253) are still reported with Wilson intervals.
- Robustness (`cic2025_time`): the per-class chronological split. Because each sub-attack was captured in its own
  run, 29 sub-attacks (13,443 rows) occur only in val or test (14 ddos, 12 dos, mitm impersonation, web
  backdoor-upload and command-injection); this is reported as a partial unseen-sub-attack test, with the per-class
  results, not as a main result. The global chronological split is unusable (benign falls entirely in val/test).
- Caveats to state in the paper: (i) benign is one separate 1-hour capture (2025-09-09) with a different capture
  configuration than the attacks; the two detected artefacts (timestamp resolution in the time deltas, Ethernet
  padding in frame sizes) are removed in F_strict, but others cannot be ruled out, so binary benign-vs-attack
  results measure in part the separation of capture sessions and are reported with this caveat and next to the
  single-feature probes (best: window-size_min lookup BA 0.936); (ii) multiclass separation among attacks is less
  exposed (shared attack capture set-up, except web); (iii) 36 columns are removed, so results are not comparable
  with numbers on the full feature set; (iv) the release has no README, version or licence file in the folder.

### 2.4 WUSTL-IIoT-2021 (`wustl`)

Latency/throughput workload only (25 of 31 features each separate Normal from attack with BA >= 0.95). After
selection, the selected architecture is trained once per task (seed 0, configuration inherited from `xiiotid`) so
that phase 5 has a realistic model to serve at this input width; no test metric is computed or reported for it.

### 2.5 Cross-dataset test

Binary is the only shared label space, but a model can only be applied to a dataset that provides its input
features. The kept feature sets share no feature at all (`cross_dataset_check.py`: 0 common features for every
pair among X-IIoTID (33), Edge-IIoTset (31/29) and CIC IIoT 2025 (55)). A cross-dataset test is
therefore not applicable without a new feature-mapping step, which this paper does not introduce; the paper says so.
Shift robustness is instead covered by the X-IIoTID random-vs-chronological comparison. (Within-source pairs, e.g.
an `edge8_noseq` model applied to `edge8` rows, are not used: their rows are projections of the same packets and
would leak across splits.)

## 3. Preprocessing (fitted on the train part only, per dataset and run)

- `inf` -> missing. Numeric feature: t = sign(x) log(1 + |x|); missing t -> train median of t; z-score with the train
  mean and standard deviation of the imputed t (std < 1e-12 -> 1); clip to [-10, 10].
- A 0/1 missing indicator is appended for every feature that has a missing value in the train part (X-IIoTID: the
  Zeek "-" fields; Edge: none).
- Categorical feature (audit category codes): one-hot over the train levels with at least 10 rows, plus one "other"
  column for rare or unseen levels; missing -> all zeros (+ indicator).
- Column order: the audit feature order, each feature followed by its indicator. Input widths: 71 (X-IIoTID), 41
  (edge8), 39 (edge8_noseq), 62 (CIC IIoT 2025), 31 (WUSTL).
- The fitted parameters are stored as canonical JSON (`preprocess.json`, floats as Python repr strings) and the input
  layout as `feature_schema.json`; both are hashed into the manifest.

## 4. Models (`train/p4models.py`)

Input x in R^d; output K logits (K = 2 binary, number of classes multiclass); softmax cross-entropy. Dropout 0.1
everywhere.

- **Sequence view of a row.** LSTM, BiLSTM and the Transformer read the row as a sequence of d tokens, one per
  input column, through the FT-Transformer feature tokenizer e_j = x_j w_j + b_j (feature-specific w_j, b_j in R^m).
  Why per-feature tokens rather than raw scalar tokens or chunks: a scalar token with a shared input weight carries
  no feature identity other than its position; chunking k adjacent columns into one token would tie unrelated
  columns together through their arbitrary audit order. With the same tokenizer the three sequence models differ
  only in the encoder. The cost (sequence length d <= 71) is measured and reported (batch-1 latency).
- **CNN**: the row as a 1-channel signal of length d: [Conv1d(k=3)-BN-ReLU] x2 (c channels), MaxPool(2),
  [Conv1d-BN-ReLU] x2 (2c), MaxPool(2), flatten (keeps feature identity), Linear(4c), ReLU, Linear(K).
- **LSTM / BiLSTM**: tokenizer (m = 16) -> LSTM (hidden h, L layers; bidirectional for BiLSTM) -> final hidden
  state(s) of the last layer -> LayerNorm, Linear(h'), ReLU, Linear(K).
- **CNN-BiLSTM**: [Conv1d-BN-ReLU] x2 (c channels), MaxPool(2) -> sequence of ceil(d/2) steps with c features ->
  BiLSTM (h) -> final forward and backward states -> LayerNorm, Linear, ReLU, Linear(K).
- **Transformer (FT-Transformer style)**: tokenizer (m = d_token) + [CLS] token -> pre-norm Transformer encoder blocks
  (4 heads, feed-forward 2 d_token, GELU) -> [CLS] -> LayerNorm, ReLU, Linear(K).

Grid: 6 configurations per model = 3 capacities x 2 learning rates {1e-3, 3e-4}.

| model | capacity 0 | capacity 1 | capacity 2 | parameters (d = 71, K = 10) |
|---|---|---|---|---|
| CNN | c = 16 | c = 32 | c = 64 | 43k / 171k / 680k |
| LSTM | h = 32, L = 1 | h = 64, L = 2 | h = 128, L = 2 | 10k / 61k / 227k |
| BiLSTM | h = 32, L = 1 | h = 64, L = 2 | h = 128, L = 2 | 20k / 162k / 616k |
| CNN-BiLSTM | c = 16, h = 32 | c = 32, h = 64 | c = 64, h = 128 | 19k / 72k / 280k |
| Transformer | d_token = 32, 1 block | 64, 2 blocks | 96, 3 blocks | 14k / 77k / 239k |

## 5. Training budget, tuning and seeds (identical for all five models)

- Adam (betas 0.9/0.999, no weight decay), constant learning rate, batch 512, gradient-norm clip 1.0, at most 30
  epochs, early stopping on validation macro-F1 (argmax) evaluated after every epoch with patience 5; the best epoch's
  weights are restored.
- Class weighting: cross-entropy weights n / (K_present n_c) from the train counts ("balanced").
- Tuning (stage 1): all 6 configurations with seed 0, per main dataset x task x model. Configuration choice: highest
  seed-0 validation macro-F1; differences < 1e-4 are ties, broken by fewer parameters, then lower configuration index
  (`select_config.py`).
- Seeds (stage 2): the chosen configuration with seeds 1-4 (main datasets); seeds 0-4 with the parent's configuration
  (sensitivity/robustness). Five seeds per model x dataset x task in total.
- Seed use: `torch.manual_seed(seed)` before model initialisation; mini-batch order from a separate generator seeded
  10000 + seed; `torch.use_deterministic_algorithms(True, warn_only=True)` (an op without a deterministic kernel
  warns instead of aborting; such warnings are stored in `run.json`), cuDNN deterministic, TF32 off,
  `CUBLAS_WORKSPACE_CONFIG=:4096:8`, `PYTHONHASHSEED=0`, fixed thread counts. Mixed precision is implemented (bf16
  autocast, `--amp`) but OFF for the registered runs, to keep runs bit-reproducible on one host. Stage 1 re-trains
  the chosen configuration of every model once (X-IIoTID binary, seed 0) on the GPU host and reports whether the
  weights hash is identical (`determinism_check.txt`); the result is reported whatever it is.
- The final validation pass, the alarm threshold and all test predictions use CPU execution of the best-epoch
  weights (the gateway executes on CPU); early stopping uses the training device.
- Budget per run: GPU, 2 CPU threads; runs of one stage are spread over the GPUs (`run_jobs.sh`).

## 6. Metrics (test split, computed only after sec. 7 has been applied)

Per run, on the test split: accuracy, macro-F1, weighted-F1, balanced accuracy, per-class precision, recall and F1
with support and Wilson 95 % intervals, confusion matrix. Binary models additionally: ROC-AUC and PR-AUC of the score,
FPR and TPR at the calibrated threshold (sec. 8) with Wilson intervals, the detection rate per attack class at the
threshold, and all threshold metrics also at argmax for reference. Multiclass models additionally: the fraction of
Normal rows predicted as any attack (FPR) and the attack detection rate.

Cost (`bench.py`, chosen configuration, seed 0, run alone on the host; host, CPU model and load average recorded):
forward-pass latency at batch 1 (median and p95 over 1,000 calls) and batch 256 (median over 100 calls, also per row),
on CPU with 1 thread and on GPU (with synchronisation); preprocessing time per row (numpy, CPU); parameter count;
canonical weights-file size in bytes.

Aggregation: mean and sample standard deviation over the 5 seeds; no pooling of seeds into one sample. Each table
shows the audit's best single-feature probe next to the models (on the audit's 50/50 split, labelled as such).

## 7. Selection rule (pre-registered; validation data and cost only)

For every model m, at its chosen configuration per main dataset and task:

1. S_m = mean over the main datasets {xiiotid, edge8, cic2025} x tasks {binary, multiclass} of the mean
   validation macro-F1 (argmax) over seeds 1-4. Seed 0 is left out because it chose the configuration.
2. Tie set T = {m : S_m >= max S - 0.005} (0.5 percentage points).
3. In T, the lowest L_m wins, where L_m = mean over the main datasets of the CPU (1 thread) batch-1 median latency of
   the binary model. Latencies within 5 % of the lowest are tied, broken by the smaller mean weights-file size, then
   by name.
4. The selected architecture is deployed for every main dataset and both tasks, each with its own chosen
   configuration. Test results are reported for all five models; the test split plays no part in the choice.
5. Exported seed per dataset x task: the median of the five seeds by validation macro-F1 (sorted by (F1, seed),
   element 3 of 5), so the artefact is a typical run, not the best one.

`select_model.py` (without `--dev`) refuses to run unless every main dataset has all 6 tuning runs and seeds 1-4. It
writes `selection.json` (canonical JSON, with the SHA-256 of its inputs `config_choice.canon.json`
and `bench.json`); every test output and every manifest records the SHA-256 of `selection.json`.

## 8. Alarm threshold (binary)

- Score s = logit[Attack] - logit[Normal] (float32; no softmax saturation). Alarm iff s > tau.
- tau is calibrated on the validation split only, Normal rows only, target FPR alpha = 1 %: tau = the k-th smallest
  validation Normal score with k = ceil((1 - alpha)(n + 1)), capped at n. At most floor(alpha (n + 1)) validation
  Normal rows exceed tau.
- tau is stored as its decimal repr and as the hex of its float32 bits; it is part of the attested artefact.
- Test FPR and TPR at tau are reported with Wilson intervals; the test FPR is not guaranteed to stay at 1 % (a
  chronological split can shift the Normal score distribution), and the paper reports what it is.
- Multiclass models are deployed with argmax and carry no threshold.

## 9. Attested artefact and manifest

Directory `results/artifacts/<dataset>/<task>/` (`export_artifact.py`), every JSON file in canonical form:
UTF-8, `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True)`, no trailing newline, every float
written as the string of its Python repr.

| file | content |
|---|---|
| `weights.safetensors` | best-epoch `state_dict`, float32 (+ int64 BatchNorm counters), safetensors layout with sorted keys, contiguous offsets in key order, no `__metadata__`, header padded with spaces to 8 bytes; same state -> same bytes |
| `feature_schema.json` | raw audit features (name, kind) and the ordered model inputs (source feature, kind, level) |
| `preprocess.json` | train-fitted preprocessing parameters (sec. 3) |
| `split.json` | dataset key, source, variant, split name, class list, SHA-256 of the audit split file, and for train, val and test: row count, SHA-256 of the sorted raw row ids, SHA-256 of the data (X and labels) |
| `metrics_summary.json` | validation and test metrics of this run, threshold record, best epoch, SHA-256 of `selection.json` |
| `manifest.json` | the registered document (below) |
| `manifest.sha256` | hex SHA-256 of the bytes of `manifest.json`: the value registered on-chain |

`manifest.json` fields: `manifest_schema` ("p4-model-manifest/1"); `model_id`
("p4/<dataset>/<task>/<arch>/cfg<k>/seed<s>/<first 16 hex of the weights hash>"); `dataset` (key, source, variant,
split, classes); `task`; `output_classes`; `architecture` (name, configuration, input width, outputs, parameter
count, SHA-256 of the model-definition file `p4models.py`, SHA-256 of the training code); `weights` (file, format,
dtype, bytes, SHA-256); `feature_schema_sha256`; `preprocess_sha256`; `threshold` (score definition, alarm rule,
tau as repr string and float32 hex, target FPR, calibration rule, n and k; null for multiclass);
`metrics_summary_sha256`; `split_sha256` (training-data split hash); `training` (seed, best epoch, epochs run, torch
version of the training run, budget); `selection_sha256`. The manifest contains no time stamp, host name, path or
other environment-dependent value, so re-exporting the same run gives the same bytes; `verify_artifact.py --reexport`
checks this, re-hashes every file, reloads the weights into the named architecture and reproduces the recorded test
macro-F1 on CPU.

## 10. What is reported

- For every dataset (main, sensitivity, robustness) x task x model: the sec. 6 metrics as mean +- sd over 5 seeds at
  the chosen configuration, the configuration chosen, its seed-0 validation score and the full tuning table (all 6
  configurations), per-class F1 (multiclass) and per-attack detection rate at tau (binary), cost figures.
- The selection computation (`selection.json`: S_m, tie set, latencies, sizes, winner).
- For the deployed model: the threshold, the validation and test FPR/TPR at tau, and the manifest hashes.
- Every run, including failed or diverged ones; nothing is dropped. Any deviation from this protocol is labelled
  post hoc.
- The development smoke test (sec. 12) is reported as a pipeline check only.

## 11. Execution plan and run-time estimate

Stage 1 (`s28_stage1.sh`, validation only): tuning (6 configs x seed 0) -> `select_config.py` -> seeds -> `bench.py`
(alone on the host) -> `select_model.py` -> WUSTL workload runs. Then this protocol is frozen (hash + OpenTimestamps).
Stage 2 (`s28_stage2.sh`): `evaluate_test.py` -> `export_artifact.py` -> `verify_artifact.py --reexport` ->
`aggregate.py` -> `cross_dataset_check.py`.

Runs: tuning 3 x 2 x 5 x 6 = 180; seeds 3 x 2 x 5 x 4 = 120; sensitivity/robustness 3 x 2 x 5 x 5 = 150 (edge8_noseq,
xiiotid_random, cic2025_time); workload 2; total 452 runs.

Measured (CPU, development PC: Intel i5-12400F, 6 threads, `train/estimate_runtime.py`, output
`train/dev/estimate_cpu.json`): one epoch of X-IIoTID takes 10 s (LSTM, capacity 0) to 844 s (Transformer,
capacity 2); the whole grid would need about 267 CPU-hours at the 30-epoch bound (134 h at 15 epochs). It is
therefore run on the GPU host.

GPU estimate (NOT measured; the s28 GPU model is not known here). Assumed time per optimiser step at batch 512,
fp32, deterministic kernels, d = 71: CNN 1.5 / 2 / 3.5 ms, LSTM 3 / 7 / 10 ms, BiLSTM 5 / 12 / 18 ms, CNN-BiLSTM
3 / 5 / 8 ms, Transformer 3 / 6 / 10 ms (capacities 0 / 1 / 2; sequence models scaled by d / 71). With these:

| part | 30-epoch bound | 15 epochs (typical early stop) |
|---|---|---|
| tuning (180 runs) | 3.3 GPU-h | 1.7 GPU-h |
| seeds (120 runs) | 2.2 GPU-h | 1.1 GPU-h |
| sensitivity / robustness (150 runs) | 1.9 GPU-h | 0.9 GPU-h |
| WUSTL workload (2 runs) | 0.1 GPU-h | < 0.1 GPU-h |
| **total** | **7.4 GPU-h** (14.9 if steps are 2x slower) | **3.7 GPU-h** (7.4) |

Not on the GPU: per-run start-up and the final CPU validation pass (about 10 to 100 s per run, about 5 CPU-h in all,
spread over the workers); `bench.py` (about 1 h, alone on the host); stage-2 test evaluation on CPU (300 run x
dataset evaluations, about 2 to 4 h sequential). With 4 workers per GPU (the models are too small to fill a GPU),
expected wall time on one GPU: stage 1 about 4 to 8 h, stage 2 about 3 to 5 h. The s28 CPU is shared and was at load
40 to 100 in November, which can slow the Python-bound training loop and makes the CPU latency of `bench.py` noisy
(load average is recorded). Replace this table with `python estimate_runtime.py --device cuda` on s28 before
freezing.

## 12. Development smoke test (pipeline check, not results)

Run locally on 2026-12-01 (`train/smoke_local.sh`, log `train/dev/smoke.log`, outputs `train/dev/smoke/`), CPU
only. It proves that every stage runs end to end; its numbers are not results and were not used for any decision
in this protocol.

- Data: per class at most 400 train and 150 val rows from the train/val splits of `xiiotid`, `edge8` and `cic2025`
  (plus `edge8_noseq`, `xiiotid_random`, `cic2025_time`, and WUSTL for the workload job). The real test split is
  never read in development: the smoke "test" rows are drawn from the TRAIN split, disjoint from the smoke train
  rows (`p4data.load(smoke=...)`).
- Budget: 3 epochs, patience 2, seed 0 only; 6 configurations x 5 models x 2 tasks x 3 main datasets = 180 tuning
  runs, 30 sensitivity/robustness runs, 2 workload runs: 212 runs, 0 failures, about 20 minutes with 6 workers.
- Stages exercised: tuning -> `select_config.py` -> `bench.py` (CPU, 200 batch-1 calls) -> `select_model.py --dev`
  (seeds 1-4 absent, so seed 0 is used and every cell is flagged) -> workload -> `evaluate_test.py` (refused
  without `selection.json`) -> `export_artifact.py` (6 artefacts) -> `verify_artifact.py --reexport`: all 6 OK
  (manifest hash, canonical form, every file hash, weights reload, test macro-F1 reproduced exactly, re-export gives
  the identical manifest).
- Determinism: re-training the CNN and the Transformer from scratch gave identical weights hashes; the X-IIoTID and
  Edge runs of two separate pipeline passes also gave identical weights hashes.
- A separate development check (X-IIoTID train/val subset, 2,000 rows per class, 12 epochs) confirmed that the LSTM
  learns (validation macro-F1 0.14 -> 0.74) but more slowly per step than the CNN (0.93 after one epoch); the full
  budget gives about 15,000 steps per X-IIoTID run.
- Known small-sample effect: with 150 validation Normal rows, k = ceil(0.99 x 151) = 150, so tau is the largest
  validation Normal score; on the full data n is 43,872 (X-IIoTID), 53,715 (edge8) and 4,454 (CIC IIoT 2025).

## 13. Open items before freezing

1. Confirm the s28 GPU model and count with `python estimate_runtime.py --device cuda` (about two minutes, no
   training) and set the workers per GPU.
2. Upload `paper4/train` with `train/cache/*.npz` to s28; the split SHA-256 values printed by `p4data.py info` on s28
   must equal the local ones (X-IIoTID 2ddc8b51..., edge8 a2f978e0..., cic2025 b2183fa3...).
3. Freeze: set Status to FROZEN, record the SHA-256 of this file and of `paper4/train/*.py`, stamp with
   OpenTimestamps.

## 14. Freeze record (2026-12-01)

- Open item 1 closed: s28 has 3 x NVIDIA GeForce RTX 3090 (24 GB); `estimate_runtime.py --device cuda` measured
  5.24 GPU-hours expected (15 epochs) and 10.47 GPU-hours at the 30-epoch bound for the 452 runs.
- Open item 2 closed: `p4data.py info` on s28 printed split SHA-256 values identical to the local ones for all seven
  entries (xiiotid, xiiotid_random, edge8, edge8_noseq, cic2025, cic2025_time, wustl).
- Open item 3: this file and train/*.py are hashed in FROZEN_P4.txt and the hash file is OpenTimestamps-stamped
  before stage 1 starts. No tuning, seed or test run had been made on the full data before the freeze (only the
  capped local smoke runs of train/dev/, labelled development).
