# Paper 4, revision round 1: post hoc ML/data analyses

**Everything in this file is POST HOC.** It was done on 2026-12-02, after the frozen protocol (`PROTOCOL_P4.md`,
`FROZEN_P4.txt`, frozen 2026-12-01T08:39:38Z) had been run and the registered results were in
`train/results_s28/`. Nothing in `train/`, `data/`, `chain/` or the registered results was changed. The registered
selection (CNN), the registered test numbers and the six attested releases stay as they are. The frozen code is
imported read-only. Where a post hoc run needed a change (a permutation of input columns, an extra split, an MLP
model), the change was made inside the calling process only (`s28/ph_run.py`), never in the frozen files.

It answers TRIAGE sections C2, D1–D6 and E2 (reviewers R1, R4, R7 and R10). Every number below names the output file
it comes from (paths relative to `paper4/posthoc/`).

## 0. Integrity checks done first

- **Registered runs re-scored on the GPU host, CPU execution.** All 300 registered test evaluations (6 dataset keys
  × 2 tasks × 5 models × 5 seeds) were recomputed with `s28/score_runs.py`. The recomputed test macro-F1 was
  bit-identical to `test_metrics.json` in **300/300** cases (`s28/scores/log_*.txt`).
- **Exported releases re-scored locally.** The six attested releases were re-scored after their manifest hashes
  were checked. The test macro-F1 reproduces `metrics_summary.json` exactly in 6/6 cases (`out/art_check.json`).
- **Raw-row mapping.** Every raw row of an audit variant was mapped to its clean vector, or to a removed
  label-conflict vector, using the audit's own row hash (`common.build_rawmap`). The clean counts reproduce the
  audit: X-IIoTID 435,229 clean vectors from 820,834 raw rows; Edge-IIoTset B 372,575 clean vectors from 2,096,419
  raw rows; CIC IIoT 2025 F_strict 95,091 clean vectors from 227,191 raw rows.

## 1. Classical tabular baselines (C2; R1 M1, R7 M6, R10 M1)

**Setup** (`tabular.py`, `s28/ph_run.py`, `mlp_driver.py`):

- **Same inputs and evaluation.** All baselines use the same splits and the frozen train-only preprocessing
  (`p4data.Prep`), the frozen "balanced" class weights, the frozen 1 % validation-Normal threshold rule
  (`threshold_at_fpr`) and the frozen metric functions.
- **Same budget.** Each model gets a 6-point grid (3 capacities × 2 step sizes), tuned with seed 0 on validation
  macro-F1 (argmax). Seeds 1–4 are then run at the chosen configuration on the main datasets, and seeds 0–4 with the
  parent's configuration on the robustness and post hoc splits.
- **The test split was not read during tuning** (for the MLP: `--no-test`).
- **Models:**
  - **XGBoost** 3.4.1: hist trees, subsample and colsample 0.8, early stopping on validation log-loss (patience 30,
    at most 1,000 rounds). Grid: depth {4, 8, 12} × learning rate {0.3, 0.1}.
  - **Random forest** (sklearn 1.9.1): 200 trees. Grid: max_depth {12, 24, None} × max_features {sqrt, 0.3}.
  - **Plain MLP**: Linear–ReLU–Dropout 0.1; widths 128×2, 256×3, 512×3; the frozen learning rates {1e-3, 3e-4}.
    It was trained by the frozen `train_run.py` loop itself (Adam, batch 512, ≤ 30 epochs, early stopping on
    validation macro-F1 with patience 5, CPU validation pass and τ), on the same GPU host as the registered runs.
- **Chosen configurations:** `out/tab_config_choice_{xgb,rf,mlp}.json`.

### 1.1 Test macro-F1, mean ± sd over 5 seeds

Binary results are at τ; multiclass results are at argmax. Source: `out/baselines.csv`. The DL rows equal
`train/results_s28/results.md`.

| key | task | CNN (selected) | best other DL | XGBoost | RF | MLP |
|---|---|---|---|---|---|---|
| xiiotid | bin | 0.9757 ± 0.0006 | CNN-BiLSTM 0.9781 | 0.9765 ± 0.0002 | 0.9772 ± 0.0002 | 0.9657 ± 0.0217 |
| xiiotid | multi | 0.7204 ± 0.0719 | LSTM 0.7570 | 0.7020 ± 0.0028 | **0.8093 ± 0.0058** | 0.6763 ± 0.0249 |
| edge8 | bin | 0.9911 ± 0.0006 | BiLSTM 0.9915 | 0.9918 ± 0.0005 | 0.9946 ± 0.0002 | 0.9910 ± 0.0006 |
| edge8 | multi | 0.8910 ± 0.0026 | Transformer 0.8972 | **0.9409 ± 0.0008** | 0.9372 ± 0.0002 | 0.8817 ± 0.0117 |
| cic2025 | bin | 0.9572 ± 0.0036 | CNN-BiLSTM 0.9528 | **0.9861 ± 0.0004** | 0.9833 ± 0.0004 | 0.9331 ± 0.0104 |
| cic2025 | multi | 0.8875 ± 0.0160 | CNN-BiLSTM 0.8728 | **0.9765 ± 0.0004** | 0.9743 ± 0.0005 | 0.8709 ± 0.0062 |
| xiiotid_random | bin | 0.9913 | Transformer 0.9914 | 0.9938 | 0.9937 | 0.9915 |
| xiiotid_random | multi | 0.9147 | CNN-BiLSTM 0.9370 | 0.9558 | **0.9691** | 0.9277 |
| cic2025_time | bin | **0.9427** | CNN-BiLSTM 0.9385 | 0.9181 | 0.8945 | 0.9305 |
| cic2025_time | multi | 0.5371 | **Transformer 0.6049** | 0.5564 | 0.4791 | 0.5307 |
| cic2025_tblock (§6) | bin | 0.9374 | CNN-BiLSTM 0.9330 | **0.9432** | 0.8356 | 0.9304 |
| cic2025_tblock (§6) | multi | 0.7600 | Transformer 0.7624 | 0.7619 | 0.6960 | 0.7560 |
| cic2025_dev (§6) | bin | 0.7955 | BiLSTM 0.8466 | 0.8459 | 0.8349 | 0.8252 |
| cic2025_dev (§6) | multi | 0.5156 | Transformer 0.5478 | **0.5786** | 0.5633 | 0.5195 |
| edge8_noseq | bin | 0.9940 | CNN-BiLSTM 0.9933 | 0.9940 | 0.9906 | 0.9930 |
| edge8_noseq | multi | 0.9740 | CNN-BiLSTM 0.9351 | 0.9562 | 0.9747 | 0.8891 |

Notes on the table:

- **Binary FPR at τ** is higher for the trees on X-IIoTID: XGB 0.0128 and RF 0.0140, against CNN 0.0078
  (`out/baselines.csv`).
- **RF threshold artefacts.** On the per-class chronological CIC splits the RF scores are vote fractions with many
  ties, so the validation-calibrated τ transfers badly. The test FPR at τ is 0.0876 on cic2025_time and 0.2874 on
  cic2025_tblock. This is a weakness of the fixed threshold rule on a tied score; it is not hidden.
- **Per-class results** are in `out/baselines_perclass.csv`. On cic2025, binary detection of bruteforce at τ is CNN
  0.633 against XGB 0.988 and RF 0.989; bruteforce multiclass F1 is CNN 0.572 against XGB 0.965.

### 1.2 Paired comparisons with the CNN

Source: `out/paired.csv`. Each baseline is compared with the CNN on seed-matched differences: 5 pairs, t interval
with 4 degrees of freedom. A second 95 % interval comes from a paired bootstrap over test rows of the seed-mean
macro-F1 (B = 500). The table shows tabular minus CNN.

| key / task | XGB − CNN [seed-t CI] {row-bootstrap CI} | RF − CNN | MLP − CNN |
|---|---|---|---|
| xiiotid bin | +0.0007 [−0.0002, 0.0016] {+0.0001, +0.0012} | +0.0015 [0.0006, 0.0023] | −0.0100 [−0.0365, 0.0164] |
| xiiotid multi | −0.0184 [−0.1085, 0.0717] {−0.0216, −0.0151} | +0.0889 [−0.0038, 0.1816] {+0.0836, +0.0945} | −0.0441 [−0.1515, 0.0633] |
| edge8 bin | +0.0007 [0.0001, 0.0013] | +0.0035 [0.0027, 0.0042] | −0.0001 [−0.0014, 0.0012] |
| edge8 multi | **+0.0499 [0.0465, 0.0533]** | **+0.0462 [0.0428, 0.0496]** | −0.0092 [−0.0218, 0.0033] |
| cic2025 bin | **+0.0289 [0.0246, 0.0332]** | **+0.0261 [0.0219, 0.0303]** | −0.0242 [−0.0405, −0.0079] |
| cic2025 multi | **+0.0890 [0.0693, 0.1087]** | **+0.0868 [0.0671, 0.1065]** | −0.0166 [−0.0354, 0.0021] |
| xiiotid_random multi | +0.0412 [0.0184, 0.0639] | +0.0545 [0.0310, 0.0780] | +0.0130 [−0.0171, 0.0432] |
| cic2025_time bin | −0.0246 [−0.0488, −0.0003] | −0.0482 [−0.0592, −0.0373] | −0.0122 [−0.0274, 0.0031] |
| cic2025_time multi | +0.0192 [−0.0068, 0.0453] | −0.0580 [−0.0857, −0.0303] | −0.0064 [−0.0480, 0.0351] |

Reading the intervals:

- On X-IIoTID multiclass the seed-t intervals are wide, because the DL seed sd is about 0.07. The row-bootstrap
  intervals are narrow, because test-row sampling noise is small next to seed noise.
- The same file holds every DL model against the CNN. On cic2025, the CNN is ahead of LSTM, BiLSTM and the
  Transformer, with every seed-t CI excluding 0. CNN against CNN-BiLSTM is not resolved: binary −0.0045
  [−0.0098, 0.0009]. On xiiotid multiclass, every DL model minus CNN has a seed-t CI that includes 0.

### 1.3 Would a tabular model have been selected?

Source: `out/selection_with_baselines.json`. The frozen S_m (validation only, seeds 1–4) was computed for the
baselines:

| | RF | XGB | CNN-BiLSTM | CNN | Transformer | MLP | BiLSTM | LSTM |
|---|---|---|---|---|---|---|---|---|
| with Edge | **0.9708** | 0.9587 | 0.9372 | 0.9370 | 0.9275 | 0.9274 | 0.9199 | 0.8273 |
| without Edge | **0.9730** | 0.9539 | 0.9360 | 0.9329 | 0.9178 | 0.9213 | 0.9114 | 0.9120 |

If the random forest had been admitted to the frozen rule, it would have won outright: it is 0.034 above the CNN,
far outside the 0.005 tie band, so the latency tie-break would not have been needed.

### 1.4 CPU cost

Source: `out/bench_tab.json`, `bench_tab.py`. Binary models, seed 0, chosen configuration, 1 thread, forward pass
only. Everything was measured in one session on one host: the local i5-12400F, which was shared with another job
(about 45 % CPU busy before and after). The figures are therefore relative only.

| dataset | model | batch-1 median / p95 (µs) | batch-256 per row (µs) | size (bytes) |
|---|---|---|---|---|
| xiiotid | CNN release | 306 / 596 | 10.2 | 174,440 |
| | XGBoost (74 trees, depth 12) | 154 / 313 | 3.3 | 893,800 |
| | RF (200 trees, 330k nodes) | 9,736 / 15,272 | 51.4 | 28,574,766 |
| | MLP (563k params) | 96 / 122 | 3.7 | 2,253,432 |
| edge8 | CNN / XGB / RF / MLP | 294 / 201 / 10,748 / 97 | 15.5 / 2.8 / 49.1 / 5.4 | 454,832 / 368,899 / 5,418,718 / 2,191,984 |
| cic2025 | CNN / XGB / RF / MLP | 359 / 179 / 11,029 / 70 | 24.3 / 3.2 / 55.6 / 1.9 | 618,672 / 364,516 / 24,253,049 / 593,512 |

Batch-1 preprocessing (numpy, the same for every model) costs 353–526 µs per row on this host.

- **XGBoost** is faster than the CNN at batch 1 (about 0.5×) and at batch 256, and has a similar size.
- **RF** is about 30× slower at batch 1, because sklearn has a per-call overhead, and is 5–29 MB.

**Answer to "do tabular baselines match or beat the CNN?"**

- **Under the random (interpolation) splits, they beat it.** Gradient-boosted trees and the random forest beat the
  selected CNN with paired CIs excluding 0 on:
  - CIC IIoT 2025: binary +0.029, multiclass +0.089;
  - Edge multiclass: +0.050;
  - X-IIoTID random multiclass: +0.041 / +0.055.

  On the main X-IIoTID multiclass split, RF beats the CNN by +0.089. The row-bootstrap CI excludes 0, but the seed-t
  CI just includes 0.
- **On binary X-IIoTID and Edge, they match it** (differences ≤ 0.0035).
- **Under the shift-type splits the advantage disappears or reverses:**
  - cic2025_time binary: CNN 0.943 against XGB 0.918 and RF 0.895;
  - cic2025_time multiclass: the Transformer (0.605) is best;
  - tblock: ties;
  - dev: XGB multiclass is best (0.579), and no model is good.
- **The plain MLP** is at or below the CNN everywhere except on xiiotid_random.
- **The frozen selection rule would have picked RF.**

## 2. Column-order sensitivity (R10 M4)

Source: `out/permutation.csv` and `out/permutation_runs.csv`; runs in `s28/fetched/runs_perm/`.

**Setup.** CNN, LSTM, BiLSTM and CNN-BiLSTM were retrained at their registered configurations, seeds 1 and 2, under
3 random permutations of the model-input columns. That gives 144 runs: 3 datasets × 2 tasks × 4 models × 3
permutations × 2 seeds. Each run is compared with the registered run of the same seed, which is bit-reproducible on
that host.

| key / task | CNN mean Δ [min, max] | CNN-BiLSTM | BiLSTM | LSTM |
|---|---|---|---|---|
| xiiotid bin | +0.0013 [−0.0007, 0.0027] | −0.0076 [−0.0376, 0.0000] | +0.0019 | −0.0099 [−0.0581, 0.0048] |
| xiiotid multi | +0.0071 [−0.0646, 0.0854] | +0.0283 [−0.0771, 0.0909] | +0.0331 [−0.0619, 0.1219] | −0.0640 [−0.0990, −0.0246] |
| edge8 bin | −0.0002 | −0.0000 | −0.0006 | +0.0000 |
| edge8 multi | +0.0013 [−0.0070, 0.0097] | +0.0132 | +0.0180 | +0.4059 [−0.0420, 0.8356] |
| cic2025 bin | −0.0055 [−0.0104, −0.0004] | −0.0087 [−0.0293, 0.0006] | +0.0156 [−0.0154, 0.0530] | −0.0353 [−0.0561, −0.0201] |
| cic2025 multi | −0.0057 [−0.0163, 0.0104] | −0.0002 | +0.0004 | +0.0198 |

What the permutations show:

- **The CNN is insensitive to column order** at the level of its seed noise: |mean Δ| ≤ 0.007.
- **X-IIoTID multiclass is noisy for every model.** The permutation spread (±0.06–0.12) matches the registered seed
  sd (0.05–0.07), so column order is not separable from seed noise there.
- **The LSTM is order-sensitive.**
  - The registered Edge multiclass seed 2 collapsed (test 0.0182). Under all 3 permutations the same seed trains
    normally (0.844–0.854).
  - CIC binary loses 0.020–0.056 under every permutation.

  The LSTM "collapse" reported in the paper is therefore a property of the recipe and the column order, not of the
  architecture (R10 M3).

## 3. Occurrence-weighted ("per event") evaluation (D3; R1 M3, R4 M1, R7 M3)

Code: `weights.py`. Every raw row of the audit variant is scored by the prediction for its own vector. The scoring
units are:

- **per vector:** the registered unit;
- **per event, clean:** the raw rows whose vector is a clean test vector, each raw row counted once;
- **ambiguous:** every raw row of a removed label-conflict vector.
  - These vectors were never in any split, so no model saw them.
  - Each row is scored against its **own** raw label.
  - The irreducible error is reported. For each conflict vector, the rows that do not carry its majority label are
    wrong under any decision rule.
- **per event, all:** clean events plus the ambiguous rows weighted 0.2 (the test share of a 60/20/20 split).
- **period (chronological keys):** every raw row whose own (time, row) position lies in its class's test period.
  This includes train/val vectors that recur in that period.
- **excluded classes:** raw rows of classes that the key does not model, scored for binary detection only. Edge
  DDoS_UDP and MITM rows are column-misaligned and are not scored.

### 3.1 Attested binary releases at the attested τ

Source: `out/threshold.json`.

| release | per vector FPR / TPR | per event (clean) FPR / TPR | per event incl. ambiguous FPR / TPR | ambiguous rows only FPR / TPR (n Normal / n attack; irreducible) |
|---|---|---|---|---|
| X-IIoTID (τ = −2.337) | 0.0098 / 0.9597 | 0.0099 / 0.9622 | **0.0535** / 0.9468 | 0.912 / 0.387 (11,230 / 6,988; 1,582) |
| — period stream | — | 0.0370 / 0.9746 (66,666 Normal, 77,711 attack events) | | |
| Edge-IIoTset (τ = −9.247) | 0.0094 / 1.0000 | **0.8839** / 1.0000 | **0.8989** / 1.0000 | 1.000 / 1.000 (347,071 / 58,657; 35,570) |
| CIC IIoT 2025 (τ = 0.833) | 0.0083 / 0.9590 | 0.0050 / 0.9574 | 0.0020 / **0.8217** | 0.0004 / 0.0122 (89,563 / 13,031; 12,743) |

What lies behind each row:

- **Edge.** The per-event FPR is driven by three Normal test vectors with 245,995, 83,251 and 83,048 raw copies:
  MQTT/TCP ACK packets that differ from training packets only in tcp.seq/tcp.ack. They make up 88 % of Normal test
  events. The release alarms on all three at τ = −9.25 (scores −0.38, +2.14, −1.24). At argmax the per-event FPR is
  0.178. On validation the per-event FPR is only 0.0037, because no such heavy vector landed there. The per-event
  FPR of Edge is therefore decided by where a handful of session-position vectors fall in the random split.
  Every model, including the tree ensembles, shows per-event FPR 0.88 at τ (`out/occurrence.csv`).
- **X-IIoTID.** The 11,230 Normal rows that sit in conflict vectors are alarmed 91 % of the time, which pushes the
  per-event FPR to 5 %. In the test-period stream (which includes recurring train/val vectors) the FPR is 3.7 %,
  about 4× the per-vector figure. The tree ensembles are much better on these rows: ambiguous FPR XGB 0.11 and
  RF 0.18 against DL 0.71–0.91; period FPR RF 0.015 against CNN 0.037 (`out/occurrence.csv`).
- **CIC IIoT 2025.** The largest conflict vector is the all-zero (empty) window. It carries 69,185 benign rows and
  9,674 attack rows.
  The model scores it benign, so FPR per event **falls** (0.0050 / 0.0020). TPR falls to 0.82, because 13,031
  attack windows are feature-identical to idle benign windows (12,743 of them are irreducible).
- **Edge excluded classes.** The attested Edge binary CNN alarms on 100 % of the raw rows of the excluded classes
  DDoS_ICMP (116,436), Fingerprinting (1,001), Password (50,153), Uploading (37,634) and XSS (15,915). This follows
  from the same mechanism: the low τ flags everything unfamiliar. DDoS_UDP and MITM rows are misaligned and were
  not scored.

**Answer to "per-event FPR vs per-vector FPR".** The per-vector FPR of 0.8–1.0 % that the paper attests does not
carry over to traffic:

| release | per vector | per event, clean test rows | incl. ambiguous rows | test-period stream |
|---|---|---|---|---|
| X-IIoTID | 0.98 % | 0.99 % | 5.4 % | 3.7 % |
| Edge-IIoTset | 0.94 % | 88 % | 90 % | — |
| CIC IIoT 2025 | 0.83 % | 0.50 % | 0.20 % | — |

On CIC IIoT 2025, the gain in FPR comes with a TPR loss from 0.959 to 0.822.

### 3.2 All models

`out/occurrence.csv` gives the same units for all 8 models × 5 seeds on every registered key, from the re-scored
registered runs. Points to note:

- **xiiotid_random.** CNN, BiLSTM, CNN-BiLSTM, Transformer and MLP have a per-event FPR of 0.053–0.065 (LSTM
  0.023) against a per-vector FPR of 0.011. XGB and RF stay at 0.006–0.007.
- **Multiclass, Normal→attack per event.**
  - X-IIoTID: CNN 0.010; RF 0.0028.
  - cic2025: CNN 0.030; XGB 0.006.
  - Edge: 0.88 for every model except LSTM (0.73) and RF (0.178).

## 4. Validation vs test, and time-blocked validation (D4; R4 M2, R10 M6, R1 M4 problem 3)

Sources: `out/val_vs_test.csv`, `out/baselines.csv` (both columns side by side, every key × task × model) and
`out/val_vs_test_spearman.csv`.

**Random splits: validation predicts test.**

- Mean validation ≈ test. For example cic2025 CNN: binary 0.9568 vs 0.9572, multiclass 0.8829 vs 0.8875.
- The Spearman correlation of the 8 models' validation and test means is 0.95–1.00 on cic2025, xiiotid_random and
  edge8 multiclass.

**Shift splits: validation does not predict test.**

| split | validation → test macro-F1 | Spearman (val vs test across models) |
|---|---|---|
| xiiotid multiclass | 0.87–0.95 → 0.68–0.81 | 0.86 |
| xiiotid binary | 0.993–0.995 → 0.966–0.978 | 0.31 |
| cic2025_time multiclass | 0.71–0.81 → 0.48–0.60 | 0.52 |
| cic2025_tblock multiclass | — | 0.02 |
| cic2025_dev multiclass | — | −0.31 |

**The random CIC validation set does not rank models for the shifted CIC tests.** Spearman of cic2025 validation
against cic2025_time test is +0.17 (binary) and −0.31 (multiclass); against tblock, +0.48 and +0.05.

**Time-blocked validation on X-IIoTID.** The registered X-IIoTID validation part is already a time block: it is the
middle 20 % of every class, after train and before test. The validation–test gap is therefore not caused by a
missing time block. It is caused by the sub-attack composition (§5). Restricting both parts to rows whose sub-attack
occurs in training (`out/xiiotid_seen.csv`, argmax macro-F1; DL validation from `s28/val_seen.py` on the stored
`val_logits.npz`):

| X-IIoTID multiclass | val all | val seen-only | test all | test seen-only |
|---|---|---|---|---|
| CNN | 0.902 | 0.967 | 0.720 | 0.910 |
| LSTM | 0.918 | 0.956 | 0.757 | 0.842 |
| CNN-BiLSTM | 0.932 | 0.978 | 0.747 | 0.888 |
| Transformer | 0.906 | 0.958 | 0.686 | 0.878 |
| XGB | 0.867 | 0.965 | 0.702 | 0.944 |
| RF | 0.948 | 0.985 | 0.809 | 0.967 |

- **Binary:** all models reach 0.996–0.998 on the test rows of seen sub-attacks, against 0.94–0.978 on all rows.
- **Multiclass:** removing the unseen sub-attacks closes much of the gap: 69 % for the CNN (0.182 → 0.057),
  between 29 % (LSTM) and 87 % (XGB, RF) for the other models. The rest (CNN 0.967 → 0.910) is a genuine
  within-sub-attack change over time.

**Calibration under shift (R1 M4 problem 3).** τ is calibrated on the rows used for early stopping and selection.
The test FPR of the exported releases at that τ:

| release | n0 (validation Normal) | test FPR at τ |
|---|---|---|
| X-IIoTID | 43,872 | 0.0098 |
| Edge-IIoTset | 53,715 | 0.0094 |
| CIC IIoT 2025 | 4,454 | 0.0083 |

So the per-vector calibration held on test even under the chronological split, and reusing the validation rows
caused no visible per-vector FPR inflation. The failure is in the unit of calibration (§3), not in the reuse of
those rows.

## 5. X-IIoTID: sub-attacks and the chronological split (D2; R7 M1, R4 M2, R1 M5)

### 5.1 Fine labels (class1) against the registered splits

Source: `out/xiiotid_class1_by_split.csv`. All counts are clean rows.

| class2 | class1 | chrono train / val / test | random train / val / test |
|---|---|---|---|
| Weaponization | BruteForce | 29,361 / 9,396 / **0** | 23,257 / 7,751 / 7,749 |
| Weaponization | Dictionary | 1,045 / 0 / 436 | 874 / 303 / 304 |
| Weaponization | **insider_malcious** | **0** / 740 / **9,699** | 6,275 / 2,082 / 2,082 |
| Reconnaissance | Discovering_resources | 13,159 / 0 / 0 | 7,857 / 2,671 / 2,631 |
| Reconnaissance | Generic_scanning | 5,708 / 0 / 0 | 3,419 / 1,125 / 1,164 |
| Reconnaissance | Scanning_vulnerability | 7,654 / 8,840 / 7,702 | 14,574 / 4,798 / 4,824 |
| Reconnaissance | **fuzzing** | **0 / 0 / 1,138** | 671 / 246 / 221 |
| Lateral _movement | **TCP Relay** | **0** / 745 / 1,315 | 1,220 / 407 / 433 |
| Lateral _movement | Modbus_register_reading | 4,855 / 1,044 / 43 | 3,540 / 1,202 / 1,200 |
| Lateral _movement | MQTT_cloud_broker_subscription | 5,112 / 1,533 / 1,964 | 5,207 / 1,713 / 1,689 |
| Exploitation | MitM | 94 / 0 / 0 | 60 / 21 / 13 |
| Exploitation | Reverse_shell | 430 / 175 / 175 | 464 / 154 / 162 |
| Tampering | Fake_notification | 28 / 0 / 0 | 18 / 4 / 6 |
| Tampering | False_data_injection | 2,014 / 680 / 681 | 2,024 / 676 / 675 |

- Three sub-attacks have **no training row** under the main split: insider_malcious, fuzzing and TCP Relay. They
  account for 12,152 of 43,173 test attack rows (28 %). Fuzzing occurs only in test.
- Five sub-attacks are in train only: BruteForce, Discovering_resources, Generic_scanning, MitM and
  Fake_notification. Under the random split, every sub-attack appears in all three parts.

### 5.2 Per-sub-attack detection of the attested releases

Sources: `out/xiiotid_subattack_artifacts.csv` and `out/xiiotid_subattacks.json`; all models in
`out/xiiotid_subattack_models.csv`.

| class1 | status | n test | binary release at τ | multiclass release: correct class2 | multiclass top prediction |
|---|---|---|---|---|---|
| fuzzing | **unseen** (test only) | 1,138 | **0.0009** (1/1,138) | 0.000 | Normal (1,138) |
| TCP Relay | **unseen** (val only) | 1,315 | **0.549** | 0.000 | Normal (635) |
| insider_malcious | **unseen** (val only) | 9,699 | 0.9999 | **0.007** | Exfiltration (8,205) |
| all seen sub-attacks | seen | 31,021 | 0.9998 | — | — |

- **Binary release.** TPR is 0.9998 on seen sub-attacks against 0.858 on unseen ones; 0.9597 overall.
- **Reconnaissance.** The paper's figure of 0.871 is exactly 1 − 1,138/8,840: the detector misses the one
  Reconnaissance sub-attack it never saw.
- **Lateral movement.** The figure of 0.821 at τ comes from TCP Relay (0.549).
- **Weaponization.** The multiclass F1 of 0.266 comes from insider_malcious being labelled Exfiltration.
- **All models share the blind spot.** Fuzzing detection at τ:
  - every DL model: 0.000–0.002;
  - XGB: 0.047;
  - RF: 0.154.

  TCP Relay is detected at 0.53–0.70 by all models. **These results on unseen sub-attacks are reported as
  unseen-sub-attack results, not as temporal drift.**

### 5.3 Why the main split became per-class chronological

Sources: the session transcript of 2026-12-01 (the audit hand-back at 07:42:55Z; the brief to the training agent at
07:44:20Z), `PLAN.md` log line 1, `DATA_AUDIT.md` §2, and `PROTOCOL_P4.md` §2.1. This is reconstructed from the
written record; no rationale was written down at the time.

- **What the audit file recommended.** `DATA_AUDIT.md` §2 says "Use the random split, plus the per-class
  chronological split as a robustness check".
- **What the hand-back said.** The audit's hand-back summary to the coordinating session said only that "a single
  global time cut is unusable … **A per-class chronological split works**". It did not repeat the
  random-as-main recommendation.
- **When the decision was made.** About 1.5 minutes later (07:44Z) the coordinating session briefed the training
  agent with "Author decisions on data: … X-IIoTID = recommended fixed variant **with per-class chronological
  split**". `PLAN.md` recorded "X-IIoTID fixed variant, per-class chronological split".
- **Who made it.** No user message in that window chooses the split. The user messages are about the five models
  and the dataset substitution. The choice was therefore made by the coordinating session from the audit summary,
  presumably to obtain a temporally more realistic test. The protocol then recorded it as "as decided by the
  author".
- **It was made blind to model results.** It came before any model was trained (first tuning launch 08:40Z, freeze
  08:39Z).
- **But it was made without the class1 composition.** The audit tabulated only class2 per split. It never
  cross-tabulated the fine labels, so the fact that three sub-attacks have no training row was unknown when the
  split was chosen.
- **Recommendation.** Report it as an undocumented deviation from the audit recommendation. Present xiiotid as a
  partial unseen-sub-attack test, and the random split as the interpolation estimate.

## 6. CIC IIoT 2025: co-primary chronological split, new blocked splits, and the 1-NN leakage probe (D4; R1 M2, R7 M5)

### 6.1 Splits

Built by `cic_splits.py`; counts in `out/cic_splits_counts.csv`. The rows, variant and features are the same as in
the registered cic2025.

- **cic2025_time** (registered robustness split): promoted to co-primary here. It holds 24 sub-attacks (11 ddos,
  10 dos, 1 mitm, 2 web) whose test rows have no training row.
- **cic2025_tblock** (post hoc): time-blocked inside every capture run. Per label4 sub-attack, the earliest 60 %
  goes to train, the next 20 % to val and the last 20 % to test, so every sub-attack is in all three parts and the
  test has 0 unseen sub-attacks. This separates within-run drift from the unseen-sub-attack effect.
- **cic2025_dev** (post hoc): device-blocked per class. (class, device) groups are filled 60/20/20 by rows (seed 0).
  Test windows of a class come from devices never seen for that class: benign 18/7/13 devices; 0 devices shared
  between train and test. Exception: web has 1 device, so it falls back to chronological order.
- **Model runs.** The five DL models (100 runs, `s28/fetched/runs_split/`) and the three baselines were run with
  the cic2025 configuration, seeds 0–4.

### 6.2 Results

Test macro-F1, mean over 5 seeds. Source: `out/baselines.csv`.

| model | random bin / multi | time (per-class chrono) | tblock | dev |
|---|---|---|---|---|
| CNN | 0.957 / 0.888 | 0.943 / 0.537 | 0.937 / 0.760 | 0.796 / 0.516 |
| CNN-BiLSTM | 0.953 / 0.873 | 0.939 / 0.507 | 0.933 / 0.735 | 0.741 / 0.527 |
| Transformer | 0.932 / 0.854 | 0.922 / **0.605** | 0.931 / 0.762 | 0.834 / 0.548 |
| XGB | **0.986 / 0.977** | 0.918 / 0.556 | **0.943** / 0.762 | 0.846 / **0.579** |
| RF | 0.983 / 0.974 | 0.895 / 0.479 | 0.836 / 0.696 | 0.835 / 0.563 |

What changes from split to split:

- **Benign FPR at τ on the device-blocked split.** The CNN stays at 0.0104, but TPR falls to 0.771. LSTM, BiLSTM and
  the Transformer reach 0.076–0.097. This is the "benign from unseen devices" test that R7 asked for.
- **Multiclass, tblock against time.** Multiclass reaches 0.70–0.76 on tblock against 0.48–0.60 on time. About half
  of the drop from the random split is therefore the unseen sub-attacks; the other half is within-run temporal
  change.
- **Bruteforce.** It is lost in every shifted split: multiclass F1 0.000–0.098 on time and tblock, and
  0.000–0.005 on dev (`out/baselines_perclass.csv`).

### 6.3 1-NN leakage probe, all datasets

Source: `out/nn_probe.json`, `nn_probe.py`. Euclidean distance in the frozen model-input space. The within-train
reference is the leave-one-out distance of 20,000 random train rows.

| key | test→train NN distance, median | within-train LOO median | test rows below within-train p10 | 1-NN macro-F1 bin / multi | registered CNN bin / multi |
|---|---|---|---|---|---|
| xiiotid (chrono) | 0.00139 | 0.00019 | 3.8 % | 0.917 / 0.733 | 0.976 / 0.720 |
| xiiotid_random | 0.00023 | 0.00024 | 10.2 % | 0.994 / 0.971 | 0.991 / 0.915 |
| edge8 | 1.6e-5 | 1.6e-5 | 9.6 % | **0.9996 / 0.926** | 0.991 / 0.891 |
| edge8_noseq | 0.0015 | 0.0015 | 7.8 % | 0.997 / 0.978 | 0.994 / 0.974 |
| cic2025 (random) | 0.0263 | 0.0267 | 9.9 % | 0.940 / **0.895** | 0.957 / 0.888 |
| cic2025_time | 0.390 | 0.026 | 1.5 % | 0.907 / 0.476 | 0.943 / 0.537 |
| cic2025_tblock | 0.134 | 0.025 | 1.3 % | 0.908 / 0.749 | 0.937 / 0.760 |
| cic2025_dev | 0.098 | 0.026 | 4.3 % | 0.718 / 0.516 | 0.796 / 0.516 |

(The 1-NN binary score uses the nearest neighbour's label; the CNN binary score is at τ.)

**Reading.**

- **Random splits are interpolation.** On every random split, test rows lie exactly as close to training as training
  rows lie to each other: the medians are equal and about 10 % of test rows fall below the within-train p10.
- **A lookup matches or beats the CNN there.** A nearest-neighbour lookup equals or beats the deep models on
  multiclass: X-IIoTID random 0.971 vs 0.915, Edge 0.926 vs 0.891, CIC 0.895 vs 0.888.
- **Shift splits move test rows away from training.** Test rows are 5–15× further away. 1-NN then falls below the
  CNN on binary and matches it on multiclass.
- **Precision.** Distances below about 1e-5 are at the float64 precision floor, so the Edge medians mean
  "identical up to the session-position fields".

## 7. Edge-IIoTset: memorisation, demotion, and selection without Edge (D1; R7 M2, R1 M2(d))

**Memorisation.** Source: `out/edge_memorisation.csv`, `edge_selection.py`. Of the 74,414 edge8 test rows, **74,110
(99.59 %) are identical to at least one training row in all 29 kept features except tcp.seq and tcp.ack.** For
99.55 % of test rows, the matching training row also carries the same label.

| class | share matching a train row (%) |
|---|---|
| Backdoor | 100 |
| DDoS_TCP | 100 |
| Port_Scanning | 100 |
| Ransomware | 100 |
| Normal | 99.72 |
| DDoS_HTTP | 99.24 |
| Vulnerability_scanner | 97.48 |
| SQL_injection | 87.68 |

Validation shows the same, at 99.6 %. The training set has 2,869 distinct reduced vectors; 232 of them carry more
than one label.

Together with §3 and §6.3 this gives three further facts:

- the per-event FPR of the attested Edge release is 0.88;
- 1-NN reaches binary 0.9996;
- every model, including the trees, is at the ceiling.

**Recommendation: demote Edge-IIoTset to a workload-only dataset**, like WUSTL. That means no detection claim and no
part in the selection score. Keep the audit findings and this memorisation statistic in the paper.

**Selection without Edge.** Source: `out/selection_without_edge.json`. This is a sensitivity analysis; the
registered selection stays as frozen. The frozen rule on xiiotid and cic2025 only gives:

| model | S without Edge |
|---|---|
| CNN-BiLSTM | 0.93597 |
| CNN | 0.93287 |
| Transformer | 0.91778 |
| LSTM | 0.91200 |
| BiLSTM | 0.91136 |

The tie set is {CNN, CNN-BiLSTM}. The latency tie-break on the two remaining binary models (CNN 334.8 µs, CNN-BiLSTM
903.9 µs, from `bench.json`) again selects the **CNN**. The registered choice is robust to dropping Edge. The LSTM
climbs from last to fourth, because its Edge collapse no longer counts.

## 8. Threshold: TPR-halving shift, argmax, and false alarms per hour (D5; R1 M4, R4 M4)

Source: `out/threshold.json`, `threshold.py`. The table covers the attested binary releases, using per-vector test
rows.

| release | τ | shift that halves TPR | TPR τ → τ′ | FPR at τ′ | argmax FPR / TPR (per vector) | FPR / TPR at τ |
|---|---|---|---|---|---|---|
| X-IIoTID | −2.337 | **+19.17** logits (τ′ = 16.83) | 0.960 → 0.480 | 0.000 | 0.0023 / 0.9569 | 0.0098 / 0.9597 |
| Edge-IIoTset | −9.247 | **+25.30** (τ′ = 16.05) | 1.000 → 0.500 | 0.000 | 0.0006 / 1.0000 | 0.0094 / 1.0000 |
| CIC IIoT 2025 | 0.833 | **+26.70** (τ′ = 27.53) | 0.959 → 0.479 | 0.000 | 0.0155 / 0.9653 | 0.0083 / 0.9590 |

These shifts reproduce the 19–27 logits in TRIAGE.

**Per-class halving shifts are smaller** (`per_class_halving` in the JSON):

- X-IIoTID: crypto-ransomware +6.5, Exploitation +11.2, Lateral movement +14.9, C&C +16.2;
- CIC: mitm +14.2, bruteforce +14.7.

At τ + 5, X-IIoTID C&C detection falls from 0.998 to 0.875, and CIC bruteforce falls from 0.648 to 0.542.

**Argmax against the 1 % target.**

- **X-IIoTID and Edge:** argmax is strictly better on FPR. FPR is 4× and 15× lower, at a TPR cost of 0.003 and 0.
- **CIC:** τ is above 0, so the 1 % target halves the FPR at a TPR cost of 0.006.

**Operational false alarms per hour per site.** Each figure is FPR × benign event rate. The rates come from the
captures:

- **X-IIoTID:** 1,685.7 Normal flows per active clock-hour (421,417 Normal rows over 250 active hours; median
  913/h).
- **Edge:** 74,129 Normal packets/h. frame.time has no month or day, so this assumes one capture day
  (1,615,643 packets over a clock span of 21.8 h).
- **CIC:** 3,600 windows per device-hour × 38 benign devices = 136,800 per site-hour.

| release | per vector at τ | per event at τ (clean / incl. ambiguous) | argmax (per vector / per event) |
|---|---|---|---|
| X-IIoTID | 16.5 /h | 16.7 / 90 /h | 3.8 / 3.9 /h |
| Edge-IIoTset | 698 /h | **65,523 / 66,635 /h** | 47 / 13,197 /h |
| CIC IIoT 2025 | 1,136 /h (29.9 per device-hour) | 682 / 279 /h | 2,119 / 1,142 /h |

**Conclusion.**

- **The 1 % target is not operationally justified.** At site scale it means about 1,100 alarms/h on CIC and about
  700 (per vector) to 65,000 (per event) on Edge.
- **The threshold-tampering example should change.** It should use the TPR-halving shift and the per-class shifts,
  not τ + 5. τ + 5 improves the operating point on every dataset.

## 9. Provenance: raw-file SHA-256 and files outside the freeze (D6; R7 M7, R4 M5)

Source: `out/hashes.json` and `out/hashes.csv`, `hashes.py`. Paths are relative to the parent folder of `paper4/`.

| source file (role) | bytes | SHA-256 |
|---|---|---|
| `X-IIoTID/X-IIoTID dataset.csv` (xiiotid, xiiotid_random) | 355,308,902 | 7b9290057ee42e784da3c0d84b781815502c9205c74175c96374e71a5ffd98a0 |
| `Edge-IIoTset dataset/Selected dataset for ML and DL/DNN-EdgeIIoT-dataset.csv` (edge8, edge8_noseq) | 1,217,413,981 | 1d3ef6c7cc22784a528a117f1158f5cad750273679437e18a39c360ee6b79fd7 |
| `CIC-IIoT-2025/benign_data/benign_samples_1sec.csv` (cic2025*) | 97,671,120 | 32d75dd79a8a437b54c2f7112c8c1e9ffd9116f12516226c30e5714da0ae4db7 |
| `CIC-IIoT-2025/attack_data/attack_samples_1sec.csv` (cic2025*) | 759,131,083 | 10beb6300276efb6ea61689663f45fa3944e835ec994259aa9cd4b169c98de18 |
| `wustl_iiot_2021.csv` (latency workload only) | 409,800,698 | f897b24578cc6fdeb3e7a0e9ff63efd5bbdc926a545abbda725e0dbb348c6bca |
| `CICIoT2023/ciciot2023_prep.csv` (audited, then dropped) | 258,693,318 | 0bc36721fc6c29bcd892ca36ad37736e06b8029c9d4ad582e2321c5787ac0340 |

The CIC archives' release checksums are in `data/out/cic_iiot2025_provenance.csv`.

**Outside the freeze.** `FROZEN_P4.txt` hashes `PROTOCOL_P4.md`, 17 `train/*.py`, 4 `train/*.sh` and the 7 split
hashes. Not covered, with SHA-256 and mtime for every file in `out/hashes.csv`:

- the 7 audit scripts `data/*.py` (audit, datasets, prep, make_tables, cic_iiot2025_check, edge_alignment_check,
  x_iiotid_time_check);
- the 95 audit outputs in `data/out/`, including every `*_splits.npz`, `*_summary.json` and shortcut table. The
  splits used for training are pinned only indirectly, through the split hashes;
- `DATA_AUDIT.md` and `PLAN.md`;
- the 10 training caches `train/cache/*.npz` and `*.meta.json` (content pinned through the split hashes);
- the 5 loader caches `data/cache/*.pkl`.

Every one of these files has an mtime before the freeze (2026-12-01T08:39:38Z), except `PLAN.md`, which is an
append-only log last edited 2026-12-02. There is no `train/*.py` or `*.sh` file outside the freeze. The six raw
source files have mtimes from 2025-09-16 to 2026-11-20, all before the audit.

## 10. Files

Code is in `paper4/posthoc/`: `common.py`, `prep_extras.py`, `weights.py`, `score_artifacts.py`,
`xiiotid_subattacks.py`, `edge_selection.py`, `threshold.py`, `nn_probe.py`, `cic_splits.py`, `tabular.py`,
`mlp_driver.py` (superseded: the MLP was run on the GPU host with `s28/ph_jobs2.sh`), `aggregate_ph.py`,
`selection_with_baselines.py`, `bench_tab.py` and `hashes.py`. The GPU-host scripts are in `s28/`:

- `ph_run.py`: post hoc run wrapper (permutation, post hoc splits, MLP);
- `score_runs.py`: re-scoring of the registered runs;
- `val_seen.py`;
- `ph_jobs.sh` and `ph_jobs2.sh`, with the job lists.

Outputs are in `out/`. Fetched GPU-host results are in `s28/runjson/`, `s28/scores/` and `s28/fetched/`. The
tabular runs are in `runs_tab/`. On the GPU host, the post hoc runs are in `~/certus/paper4/posthoc/s28/`, outside
the frozen `train/` folder.

Software: XGBoost 3.4.1 and psutil were installed in a scratch venv (`--system-site-packages`); nothing was
installed in the GPU host's training environment.
