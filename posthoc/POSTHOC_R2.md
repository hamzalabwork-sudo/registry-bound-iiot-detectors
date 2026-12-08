# Paper 4, revision round 2: detector and data evidence (TRIAGE section D)

**Everything in this file is POST HOC.** It was produced on 2026-12-02 (KST), after the frozen protocol
(`PROTOCOL_P4.md`, `FROZEN_P4.txt`, frozen 2026-12-01 17:39:38 KST = 08:39:38Z), after the registered test evaluation
(`train/results_s28/test_all.json`, 2026-12-02 00:58 KST) and after round-1 post hoc work (`posthoc/POSTHOC.md`). No
frozen or registered file was changed: `PROTOCOL_P4.md`, `FROZEN_P4.txt`, `train/`, `train/results_s28/` and the
existing `posthoc/out/*` files were only read. No result here was used to tune anything; every configuration was
inherited (registered configuration for the deep models, round-1 validation-chosen configuration for the tabular
models). Every number names its source file; paths are relative to `paper4/posthoc/`.

It answers TRIAGE D1–D4 (reviewers R1, R4, R7, R8). D5 (what attestation certifies) is a wording item; §9 gives the
sentences.

## 0. Integrity checks

- **Registered results reproduced.** All tables below are built from the registered runs re-scored bit-identically in
  round 1 (300/300, `s28/scores/`), the round-1 post hoc runs (`runs_tab/`, `s28/fetched/runs_split`,
  `s28/fetched/runs_mlp`) and the new runs of this round. Nothing was retrained for §§1–6.
- **Tabular refits are exact.** For the per-event streams of the post hoc CIC splits, the 40 XGBoost/RF runs on
  `cic2025_tblock`/`cic2025_dev` were refitted with the round-1 code path to score every row. Their test predictions are
  identical to the stored round-1 predictions in 40/40 runs (max |Δscore| = 0, multiclass mismatch share 0;
  `out/r2/tabrefit_check.csv`).
- **Deep runs re-loaded, hash-checked.** The 120 deep/MLP runs of `cic2025_tblock`/`cic2025_dev` were re-loaded on the
  GPU host with the frozen `p4load.load_run` (it checks the weights, preprocessing and schema hashes) and scored on
  every clean vector and every removed conflict vector (`s28r2/r2_run.py scoreall`). Their per-vector test alarms equal
  the stored test predictions (assertion in `r2_events.py`).
- **The registered X-IIoTID split is reproduced** exactly by ordering each class by (Timestamp, raw row)
  (`out/r2/protocol_items.json`, `registered_split_reproduced_by_timestamp_order: true`).
- **Resource failures.** 3 of 20 new CNN runs (§7) died with CUDA out-of-memory because other users held about 21 GB
  of each 24 GB GPU. They were re-run unchanged with one worker per GPU; their logs are kept in
  `s28r2/fetched/failed_oom/`. Same handling as the registered stage-1 OOM reruns.

## 1. Detection results on every split, all 8 models (D1; R1 M1, R4 M3, R7 M1/M2)

Full table: `out/r2/T1_detection.csv` (mean ± sd over 5 seeds of: validation macro-F1, test macro-F1, ROC-AUC, PR-AUC,
FPR/TPR at τ, argmax macro-F1/FPR, achieved validation FPR at τ (tabular), Normal→attack rate, attack detection rate,
minimum class F1). Per run: `out/r2/runs_long.csv`. LaTeX: `out/r2/T1_detection_binary.tex`,
`out/r2/T1_detection_multiclass.tex`.

Short form. Binary: macro-F1 at τ / ROC-AUC. Multiclass: macro-F1 (argmax). Mean over 5 seeds. "Best other DL" is the
highest test mean among LSTM, BiLSTM, CNN-BiLSTM and Transformer (descriptive only).

| split (role) | task | CNN | best other DL | XGBoost | RF | MLP | best single feature (split-matched, test BA) |
|---|---|---|---|---|---|---|---|
| X-IIoTID per-class chrono (registered main) | bin | 0.976 / 0.980 | CNN-BiLSTM 0.978 / 0.981 | 0.976 / 0.986 | 0.977 / **0.991** | 0.966 / 0.977 | Scr_bytes 0.855 |
| | multi | 0.720 | LSTM 0.757 | 0.702 | **0.809** | 0.676 | Scr_bytes 0.629 |
| X-IIoTID random (registered robustness) | bin | 0.991 / 1.000 | Transformer 0.991 | **0.994** / 1.000 | **0.994** / 1.000 | 0.992 | Scr_ip_bytes 0.879 |
| | multi | 0.915 | CNN-BiLSTM 0.937 | 0.956 | **0.969** | 0.928 | Scr_bytes 0.761 |
| CIC random (registered main) | bin | 0.957 / 0.993 | CNN-BiLSTM 0.953 | **0.986** / 0.999 | 0.983 / 0.998 | 0.933 | window-size_min 0.937 |
| | multi | 0.888 | CNN-BiLSTM 0.873 | **0.977** | 0.974 | 0.871 | packets_dst_count 0.613 |
| CIC per-class chrono (registered robustness) | bin | **0.943** / 0.982 | CNN-BiLSTM 0.938 / **0.984** | 0.918 / 0.975 | 0.894† / 0.974 | 0.931 | ports_all_count 0.894 |
| | multi | 0.537 | **Transformer 0.605** | 0.556 | 0.479 | 0.531 | packets_all_count 0.360 |
| CIC time-blocked (post hoc) | bin | 0.937 / **0.979** | CNN-BiLSTM 0.933 | **0.943** / 0.973 | 0.836† / 0.961 | 0.930 | window-size_min 0.885 |
| | multi | 0.760 | Transformer **0.762** | **0.762** | 0.696 | 0.756 | packets_dst_count 0.512 |
| CIC device-blocked (post hoc) | bin | 0.796 / 0.923 | BiLSTM **0.847** / 0.906 | 0.846 / 0.962 | 0.835 / **0.970** | 0.825 | window-size_min 0.867 |
| | multi | 0.516 | Transformer 0.548 | **0.579** | 0.563 | 0.519 | packets_dst_count 0.399 |
| Edge 8-class (registered main; demoted post hoc) | bin | 0.991 / 1.000 | BiLSTM 0.992 | 0.992 | **0.995** | 0.991 | tcp.seq 0.937 |
| | multi | 0.891 | Transformer 0.897 | **0.941** | 0.937 | 0.882 | tcp.len 0.668 |
| Edge no tcp.seq/ack (registered sensitivity) | bin | **0.994** / 0.995 | CNN-BiLSTM 0.993 | **0.994** / 1.000 | 0.991 | 0.993 | http.request.method 0.945 |
| | multi | 0.974 | CNN-BiLSTM 0.935 | 0.956 | **0.975** | 0.889 | tcp.len 0.772 |

† RF threshold artefact (below). Sources: `out/r2/T1_detection.csv`, `out/r2/probes.csv`.

Points the manuscript needs:

- **Binary FPR at τ and ROC-AUC** are in `T1_detection.csv`. On X-IIoTID chrono the trees have the higher ROC-AUC
  (RF 0.991, XGB 0.986, CNN 0.980) but the higher FPR at τ (RF 0.0140, XGB 0.0128, CNN 0.0078).
- **RF threshold artefact.** RF scores are averaged leaf-class fractions with many ties. On the two chronological CIC
  splits the validation-calibrated τ transfers badly: achieved validation FPR at τ 0.0075 / 0.0079, test FPR at τ
  0.088 (cic2025_time) and 0.287 (cic2025_tblock), and argmax FPR 0.515 / 0.514. The RF binary macro-F1 at τ on these
  two splits measures the threshold rule on a tied score, not the forest's ranking (its ROC-AUC is 0.974 / 0.961).
  XGBoost's argmax FPR is also high on these splits (0.208 / 0.198), but its FPR at τ is not (0.018 / 0.007).
- **Device-blocked CIC (the "new devices" test).** The CNN keeps FPR at τ = 0.0104 but its TPR falls to 0.771; its
  binary macro-F1 0.796 is the lowest of the eight models except CNN-BiLSTM (0.741), and its ROC-AUC 0.923 is below
  XGB 0.962 and RF 0.970.
- **Edge no-seq.** The LSTM collapses (binary 0.379, multiclass 0.189); the other seven models reach 0.977–0.994 binary.
  Only 4 classes and 625 test rows remain (§6.2).

## 2. Paired contrasts and multiplicity (D1; R4 M3, R1 M1)

Source: `out/r2/T2_contrasts.csv` (every model minus the CNN, 112 rows), LaTeX `out/r2/T2_contrasts.tex` (tabular
baselines only). For each contrast: seed-paired mean difference of test macro-F1 (binary at τ), seed-t 95 % CI (4 df),
paired-t p, Welch p (R4: "seed i" of two models share no random element, so an unpaired test is also given), the
round-1 test-row bootstrap CI, a **hierarchical bootstrap CI** (resample the 5 seeds of each model and the test rows,
B = 500, `r2_tables.py`), and ROC-AUC differences for binary.

**Families (Holm, step-down, on the paired-t p-values; Welch-based Holm also in the CSV):**

- **Family A (primary, 48 contrasts):** {XGBoost, RF, MLP} − CNN × 8 splits {xiiotid, xiiotid_random, cic2025,
  cic2025_time, cic2025_tblock, cic2025_dev, edge8, edge8_noseq} × 2 tasks, test macro-F1.
- **Family B (112):** all seven alternatives (LSTM, BiLSTM, CNN-BiLSTM, Transformer, XGBoost, RF, MLP) − CNN, same
  splits and tasks.
- **Family C (16):** the 16 tree-minus-CNN cells of manuscript Table VI (XGBoost and RF × {X-IIoTID chrono, X-IIoTID
  random, CIC random, CIC chrono} × 2 tasks), to reproduce R4.
- ROC-AUC: separate family of 24 ({XGB, RF, MLP} × 8 splits, binary).

Results:

| contrast | Δ macro-F1 [seed-t CI] | paired p | Holm A (48) | Holm C (16) | hierarchical bootstrap CI | Δ ROC-AUC [seed-t CI] |
|---|---|---|---|---|---|---|
| CIC chrono bin, XGB − CNN | −0.0246 [−0.0488, −0.0003] | 0.048 | 1.00 | 0.24 | [−0.043, −0.011] | −0.0070 [−0.0161, +0.0021] |
| CIC chrono bin, RF − CNN | −0.0482 [−0.0592, −0.0373] | 0.0003 | 0.0095 | 0.0028 | [−0.055, −0.041] | −0.0086 [−0.0142, −0.0030] |
| X-IIoTID chrono bin, RF − CNN | +0.0015 [+0.0006, +0.0023] | 0.008 | 0.24 | 0.052 | [+0.0006, +0.0023] | +0.0111 [+0.0072, +0.0150] (Holm 0.024) |
| X-IIoTID chrono multi, RF − CNN | +0.0889 [−0.0038, +0.1816] | 0.056 | 1.00 | 0.24 | [+0.029, +0.138] | — |
| X-IIoTID random multi, XGB − CNN | +0.0412 [+0.0184, +0.0639] | 0.007 | 0.23 | 0.052 | [+0.024, +0.056] | — |
| CIC time-blocked bin, XGB − CNN | +0.0058 [+0.0023, +0.0093] | 0.010 | 0.28 | — | [+0.002, +0.009] | −0.0064 [−0.0160, +0.0031] |
| CIC device-blocked bin, XGB − CNN | +0.0505 [−0.0024, +0.1033] | 0.057 | 1.00 | — | [+0.017, +0.088] | +0.0395 [+0.0159, +0.0631] |
| CIC device-blocked bin, RF − CNN | +0.0395 [−0.0024, +0.0813] | 0.059 | 1.00 | — | [+0.009, +0.072] | +0.0476 [+0.0415, +0.0538] (Holm 0.0006) |
| CIC device-blocked multi, XGB − CNN | +0.0630 [+0.0411, +0.0850] | 0.0013 | 0.047 | — | [+0.043, +0.086] | — |
| CIC device-blocked multi, RF − CNN | +0.0477 [+0.0282, +0.0671] | 0.0024 | 0.083 | — | [+0.032, +0.065] | — |
| CIC random bin / multi, XGB − CNN | +0.0289 / +0.0890 | ≤ 0.0002 | 0.002 / 0.009 | 0.0008 / 0.0028 | [+0.025, +0.033] / [+0.076, +0.104] | +0.0058 |

- **Survivors.** Family A: 14 of 48 contrasts have Holm p < 0.05 — CIC random bin and multi (XGB, RF), X-IIoTID
  random bin (XGB, RF), Edge multi (XGB, RF), Edge bin RF, CIC device-blocked multi XGB, and four contrasts in which
  the CNN is ahead: RF on CIC chrono bin, RF on CIC time-blocked bin and multi (all three affected by the RF threshold
  artefact on tied scores or by RF's weak multiclass there), MLP on Edge no-seq multi. Family B: 17 of 112. Family C:
  9 of 16, as R4 found; the three contrasts R4 named (CIC chrono bin XGB, X-IIoTID chrono bin RF, X-IIoTID random
  multi XGB) do not survive.
- **The one CNN advantage over XGBoost** (CIC chrono binary, p = 0.048) does not survive any family-wise correction,
  and its threshold-free ROC-AUC difference includes 0. The CNN's advantage over RF there survives but is the RF
  threshold artefact (§1).
- **Interval types disagree where seed noise is large.** On X-IIoTID chrono multiclass the seed-t CI of RF − CNN
  includes 0 (CNN seed sd 0.072), while the hierarchical bootstrap [+0.029, +0.138] and the row bootstrap
  [+0.084, +0.095] exclude it. With 5 seeds the seed-t interval is the conservative one; the manuscript should report
  both and say which it uses for stars.

## 3. Single-feature probes next to the detection tables (protocol item)

> PROTOCOL_P4.md §6: "Each table shows the audit's best single-feature probe next to the models (on the audit's 50/50
> split, labelled as such)." §2.3: binary CIC results "are reported with this caveat and next to the single-feature
> probes (best: window-size_min lookup BA 0.936)".

Source: `out/r2/probes.csv`. Two probes per split and task, both **balanced accuracy** (the models' macro-F1 is a
different metric; binary model BA at τ is (TPR + 1 − FPR)/2 from `runs_long.csv`):

- **Audit probe** (mandated): the audit's best single feature on its 50/50 split of the whole clean table.
- **Split-matched probe** (post hoc): exact or binned value lookup per feature fitted on the split's train part, the
  feature chosen on validation BA, scored on test.

| split | audit probe, binary (50/50) | split-matched binary (test BA) | CNN binary BA at τ | audit probe, multi | split-matched multi |
|---|---|---|---|---|---|
| X-IIoTID chrono | Scr_ip_bytes 0.879 | Scr_bytes 0.855 | 0.976 | Scr_bytes 0.766 | Scr_bytes 0.629 |
| X-IIoTID random | Scr_ip_bytes 0.879 | Scr_ip_bytes 0.879 | 0.991 | Scr_bytes 0.766 | Scr_bytes 0.761 |
| CIC random | window-size_min 0.936 | window-size_min 0.937 | 0.976 | packets_dst_count 0.601 | 0.613 |
| CIC per-class chrono | (same audit value) | ports_all_count 0.894 | 0.967 | (same) | packets_all_count 0.360 |
| CIC time-blocked | (same) | window-size_min 0.885 | 0.966 | (same) | packets_dst_count 0.512 |
| CIC device-blocked | (same) | window-size_min 0.867 | 0.880 | (same) | packets_dst_count 0.399 |
| Edge 8-class | tcp.seq 0.938 (11-class B) | tcp.seq 0.937 | 0.995 | tcp.len 0.542 (11 classes) | tcp.len 0.668 (8 classes) |
| Edge no-seq | http.request.method 0.946 | http.request.method 0.945 | 0.995 | tcp.len 0.465 | tcp.len 0.772 |

On CIC device-blocked binary, one TCP-window lookup (0.867) is within 0.013 BA of the CNN (0.880); the XGB BA there is
0.915 (`runs_long.csv`). The audit probe for Edge was computed over the 11 classes of variant B (R7 m11); the
split-matched probe uses the 8 modelled classes.

## 4. Per-event false alarms (D1; R1 M2, R4 m4, R7 M3)

Code `r2_events.py` (round-1 `weights.py` for the registered keys; new streams for the post hoc CIC splits). Per run:
`out/r2/events_runs.csv`; tables `out/r2/T3_events.csv` (+ `T3_events_binary.tex`), alarms per site-hour
`out/r2/T3b_alarms.csv` (+ `T3b_alarms_binary.tex`). All 8 models × 5 seeds on all 8 splits, plus the attested
releases (`out/art_scores_*.npz`).

Units: **per vector** (registered); **per event, clean** (raw rows of clean test vectors); **ambiguous** (raw rows of
removed label-conflict vectors, each scored against its own label; no model saw these vectors); **incl. ambiguous**
(clean events + ambiguous rows weighted w; w = 0.2 = the test share, so that the mix matches the raw population; w = 0
and w = 1 bracket it, `w*_fpr` columns); **stream**: X-IIoTID and CIC per-class chrono = round-1 test-period stream
(every raw row in its class's test period, including recurring train/validation vectors and ambiguous rows); CIC
time-blocked (new) = every raw row in the test period of its own capture run (84 runs, 48,150 raw rows); CIC
device-blocked (new) = every raw row whose (class, device) group is a test group (67,716 raw rows, all rows mapped;
`out/r2/events_ph_streams.json`). Benign rates for alarms per site-hour (`out/threshold.json`): X-IIoTID 1,685.7
flows per active hour (median 913), CIC 136,800 windows per site-hour (38 devices × 3,600), Edge 74,129 packets/h (one
capture day assumed).

### 4.1 Binary FPR at τ (mean over 5 seeds; release = attested model)

| split | model | per vector | per event clean | incl. ambig. (w = 0.2) | ambiguous only | stream | alarms/h (stream, or incl. ambig.) |
|---|---|---|---|---|---|---|---|
| X-IIoTID chrono | release | 0.0098 | 0.0099 | 0.0535 | 0.912 | **0.0370** | 62 (90 incl. ambig.; 34 / 49 at the median 913/h) |
| | CNN | 0.0078 | 0.0078 | 0.0515 | 0.912 | 0.0369 | 62 |
| | XGBoost | 0.0128 | 0.0129 | 0.0177 | 0.113 | 0.0225 | 38 |
| | RF | 0.0140 | 0.0140 | 0.0221 | 0.183 | **0.0150** | 25 |
| | other DL / MLP | 0.0067–0.0112 | | 0.045–0.053 | 0.71–0.92 | 0.034–0.056 | 57–94 |
| X-IIoTID random | CNN | 0.0108 | **0.0627** | 0.0844 | 0.896 | — | 106 (142 incl. ambig.) |
| | XGBoost / RF | 0.0097 / 0.0096 | **0.0058 / 0.0071** | 0.0070 / 0.0091 | 0.051 / 0.084 | — | 10 / 12 |
| | other DL / MLP | 0.0108–0.0119 | 0.023–0.065 | 0.028–0.087 | 0.20–0.91 | — | |
| CIC random | release | 0.0083 | 0.0050 | 0.0020 | 0.0004 | — | 682 (clean) / 279 (incl. ambig.) |
| | CNN | 0.0087 | 0.0052 | 0.0025 | 0.0010 | — | 342 (incl. ambig.) |
| | XGBoost / RF | 0.0103 / 0.0102 | 0.0052 / 0.0050 | 0.0060 / 0.0152 | 0.0065 / 0.021 | — | 822 / 2,085 |
| CIC per-class chrono | CNN | 0.0122 | 0.0058 | 0.0025 | 0.0007 | 0.0022 | 306 |
| | XGBoost / RF | 0.0176 / 0.0876† | 0.0116 / 0.123† | 0.0041 / 0.043† | | 0.0038 / 0.040† | 520 / 5,437† |
| CIC time-blocked (ph) | CNN | 0.0097 | 0.0046 | 0.0021 | 0.0009 | 0.0020 | 278 |
| | XGBoost / RF | 0.0070 / 0.287† | 0.0033 / 0.469† | 0.0014 / 0.163† | | 0.0013 / 0.151† | 175 / 20,594† |
| CIC device-blocked (ph) | CNN | 0.0104 | 0.0058 | 0.0020 | 0.0000 | 0.0011 | 154 |
| | XGBoost / RF | 0.0040 / 0.0144 | 0.0025 / 0.0083 | 0.0009 / 0.0030 | | 0.0005 / 0.0023 | 67 / 316 |
| | LSTM / BiLSTM / Transformer | 0.076–0.097 | 0.070–0.079 | 0.026–0.231 | | 0.016–0.238 | 2,100–32,600 |
| Edge 8-class | every model and the release | 0.006–0.010 | **0.884** | 0.899 | 1.000 | — | 65,500 |
| Edge no-seq | CNN | 0.0094 | 0.0002 | 0.042 | 0.073 | — | 3,109 (incl. ambig.) |
| | the other 7 models | 0.006–0.015 | 0.195–0.585 | 0.11–0.70 | | — | up to 52,000 |

† RF threshold artefact on tied scores (§1). Stream TPR on the post hoc CIC splits includes the all-zero attack windows
that equal idle benign windows, so it is low for every model (time-blocked 0.79–0.82, device-blocked 0.57–0.76;
CNN 0.819 / 0.642, XGB 0.821 / 0.699).

Ambiguous-weight sensitivity (FPR at w = 0 / 0.2 / 1, `T3_events.csv`): X-IIoTID chrono release 0.0099 / 0.0535 /
0.193, RF 0.014 / 0.022 / 0.048, XGB 0.013 / 0.018 / 0.033; X-IIoTID random CNN 0.063 / 0.084 / 0.161 vs XGB 0.006 /
0.007 / 0.011; CIC release 0.0050 / 0.0020 / 0.0009. The ranking of CNN vs trees on X-IIoTID does not depend on w;
on CIC random the trees are worse once the ambiguous (mostly all-zero) windows count.

### 4.2 Multiclass Normal→attack rate (benign rows predicted as any attack)

| split | model | per vector | per event clean | incl. ambig. (w = 0.2) | stream | alarms/h (per vector → stream/incl. ambig.) |
|---|---|---|---|---|---|---|
| CIC random | **release (cfg5/seed2)** | **0.0554** | 0.0279 | 0.0110 | — | **7,585 per vector**; 3,816 per clean event; 1,502 incl. ambig. |
| | CNN (5 seeds) | 0.062 | 0.030 | 0.015 | — | 2,067 incl. ambig. |
| | XGBoost / RF | 0.010 / 0.013 | 0.006 / 0.008 | 0.003 / 0.029 | — | 414 / 3,916 incl. ambig. |
| X-IIoTID chrono | release (cfg2/seed4) | 0.0125 | 0.0126 | 0.056 | 0.045 (period) | 21 per event; 76 period; 94 incl. ambig. |
| | XGBoost / RF | 0.0055 / 0.0028 | 0.0055 / 0.0028 | 0.008 / 0.005 | 0.0049 / 0.0023 | 8 / 4 (period) |
| X-IIoTID random | CNN / XGB / RF | 0.034 / 0.020 / 0.011 | 0.078 / 0.011 / 0.008 | 0.095 / 0.012 / 0.010 | — | 160 / 21 / 17 incl. ambig. |
| CIC per-class chrono | CNN / XGB / RF | 0.147 / 0.038 / 0.506 | 0.070 / 0.018 / 0.748 | 0.256 / 0.007 / 0.262 | 0.258 / 0.007 / 0.246 | 35,240 / 932 / 33,651 (period) |
| CIC time-blocked (ph) | CNN / XGB / RF | 0.073 / 0.083 / 0.496 | 0.035 / 0.080 / 0.757 | 0.014 / 0.333 / 0.267 | 0.013 / 0.335 / 0.251 | 1,804 / 45,887 / 34,274 (stream) |
| CIC device-blocked (ph) | CNN / XGB / RF / Transformer | 0.358 / 0.053 / 0.317 / 0.196 | 0.423 / 0.046 / 0.257 / 0.187 | 0.252 / 0.473 / 0.125 / 0.064 | 0.213 / 0.543 / 0.105 / 0.040 | 29,104 / 74,273 / 14,386 / 5,486 (stream) |

The CIC multiclass release turns 5.5 % of benign test windows into attack alarms per vector, about 7,600 per
site-hour; per raw window it is 2.8 % (3,816/h) or 1.1 % once the empty windows count (1,502/h). Under the shifted
CIC splits every multiclass model raises thousands to tens of thousands of benign→attack alarms per site-hour, and no
model family is consistently best (XGBoost is best on per-class chrono, the CNN on time-blocked, the Transformer on
device-blocked).

### 4.3 What the per-event evidence says

- **X-IIoTID (registered main split):** in the test-period stream the attested binary release raises 3.7 % false
  alarms (62 per active hour; 34 at the median hour), the RF 1.5 % (25/h) and XGBoost 2.3 % (38/h). Per vector the
  ordering is the reverse (CNN 0.8 %, trees 1.3–1.4 %). The difference comes from the 11,230 benign rows in conflict
  vectors, which every deep model and the MLP alarm on 71–92 % of the time and the trees on 11–18 %.
- **X-IIoTID random:** the deep models' per-event clean FPR is 2.3–6.5 % against 0.6–0.7 % for the trees.
- **CIC random:** per raw window the CNN is as good as or better than the trees (incl. ambig. 0.25 % vs 0.60 % / 1.5 %);
  the trees alarm more on the empty (all-zero) windows.
- **CIC device-blocked (new devices):** in the unseen-device stream the CNN raises 0.11 % false alarms (154 per
  site-hour) at stream TPR 0.64, XGBoost 0.05 % (67/h) at TPR 0.70, RF 0.23 % (316/h) at TPR 0.70; LSTM, BiLSTM and
  Transformer 1.6–23.8 %.
- **Edge:** 88 % per-event FPR for every model including the trees; the release alarms on every raw row of the excluded
  classes (round 1).

## 5. Per-class results with Wilson 95 % intervals: attested releases vs the best tabular model (D3)

> PROTOCOL_P4.md §6: "Per run, on the test split: … per-class precision, recall and F1 with support and Wilson 95 %
> intervals". §2.3: "web (353 test rows) and bruteforce (253) are still reported with Wilson intervals." §2.1:
> crypto-ransomware "has 60 validation and 60 test rows (reported with Wilson 95 % intervals, not merged)."

Source: `out/r2/T4_perclass.csv`, LaTeX `out/r2/T4_perclass_<dataset>_<task>.tex`, comparator choice
`out/r2/T4_comparator_choice.json`. **Comparator chosen without test data**: among XGBoost, RF and MLP the one with the
highest mean validation macro-F1, then its median-validation seed (the protocol §7.5 export rule). The comparators are:
X-IIoTID binary MLP (validation 0.9951 vs XGB 0.9949), X-IIoTID multi RF, Edge binary RF, Edge multi XGB, CIC binary
and multi XGB. Release metrics are the registered test metrics of the exported seed (identical to the release,
`out/art_check.json`).

**CIC IIoT 2025, binary, detection at τ [Wilson 95 %]** (attested CNN cfg2/seed2 vs XGBoost seed 1):

| class | n | attested CNN | XGBoost | disjoint |
|---|---|---|---|---|
| FPR (benign) | 4,455 | 0.008 [0.006, 0.011] | 0.010 [0.008, 0.014] | |
| bruteforce | 253 | **0.648 [0.588, 0.704]** | 0.988 [0.966, 0.996] | yes |
| ddos | 3,182 | 0.976 [0.970, 0.981] | 0.995 [0.991, 0.997] | yes |
| dos | 3,477 | 0.987 [0.983, 0.990] | 0.998 [0.995, 0.999] | yes |
| malware | 1,343 | 0.908 [0.892, 0.923] | 0.982 [0.974, 0.988] | yes |
| mitm | 1,338 | 0.923 [0.907, 0.936] | 0.974 [0.964, 0.981] | yes |
| recon | 4,618 | 0.966 [0.960, 0.971] | 0.986 [0.983, 0.989] | yes |
| web | 353 | 0.989 [0.971, 0.996] | 1.000 [0.989, 1.000] | |

**CIC IIoT 2025, multiclass, recall [Wilson 95 %] and F1** (CNN cfg5/seed2 vs XGBoost seed 0): benign 0.945
[0.937, 0.951] vs 0.990 [0.987, 0.993]; **bruteforce 0.680 [0.620, 0.734] vs 0.968 [0.939, 0.984], F1 0.589 vs 0.966**;
ddos 0.916 vs 0.965; dos 0.946 vs 0.983; malware 0.887 vs 0.973; mitm 0.891 vs 0.966; recon 0.906 vs 0.979; web 0.997
[0.984, 0.999] vs 0.994. Intervals are disjoint for 7 of 8 classes (all but web).

**X-IIoTID, multiclass** (CNN cfg2/seed4, macro-F1 0.667, vs RF seed 3): Weaponization recall 0.050 [0.046, 0.054]
vs 0.085 [0.080, 0.090] (F1 0.091 vs 0.156; insider_malcious [sic] labelled Exfiltration); Exfiltration precision
0.336 vs 1.000; Reconnaissance recall 0.819 vs 0.867; Lateral movement 0.598 vs 0.598; **crypto-ransomware (60 test
rows) recall 1.000 [0.940, 1.000] vs 0.967 [0.886, 0.991], precision 0.259 vs 0.598, F1 0.411 vs 0.739**.

**X-IIoTID, binary** (CNN cfg0/seed2 vs MLP seed 2): no interval is disjoint; FPR 0.010 [0.009, 0.011] vs 0.009
[0.008, 0.010]; Reconnaissance 0.871 (both, fuzzing missed); Lateral movement 0.821 vs 0.824; crypto-ransomware
1.000 [0.940, 1.000] for both.

**Edge (workload since draft 2):** binary — every attack class 1.000 for both; FPR 0.009 vs RF 0.006 (disjoint).
Multiclass vs XGBoost: DDoS_HTTP recall 0.939 vs 0.997 and Vulnerability_scanner 0.958 vs 0.997 (disjoint);
SQL_injection recall 0.989 vs 0.996 but precision 0.519 vs 0.965.

Crypto-ransomware for every model (5-seed means of per-run Wilson bounds, `out/r2/P4_perclass_small_classes_runs.csv`):
X-IIoTID chrono binary detection 0.967–1.000 (lower Wilson bounds 0.888–0.940); multiclass recall 0.967–1.000 but F1
0.031–0.735 (precision is the problem: Normal rows predicted as crypto-ransomware, §8.1).

## 6. Further protocol-mandated items (D3)

### 6.1 edge8_noseq sensitivity run

> PROTOCOL_P4.md §2.2: "Sensitivity run `edge8_noseq`: the re-deduplicated audit variant C (B minus tcp.seq and
> tcp.ack), restricted to the classes of the 8 that keep at least one clean row in every split. Only 4 remain … its
> results are reported as a sensitivity analysis with that caveat."

It is **not missing**: it is part of the registered run set (`train/results_s28/results.md`, sections "edge8_noseq
(sensitivity)"; `test_all.json` key `edge8_noseq`, 5 models × 5 seeds × 2 tasks), and round 1 added the three tabular
models. No new run was needed. Test rows per class (`out/r2/protocol_items.json`): Normal 381, Vulnerability_scanner
193, SQL_injection 34, DDoS_HTTP 17 (train 1,144 / 580 / 102 / 52). Results (`out/r2/T1_detection.csv`): binary
macro-F1 CNN 0.994 ± 0.004, CNN-BiLSTM 0.993, XGB 0.994, RF 0.991, MLP 0.993, BiLSTM 0.980, Transformer 0.977,
**LSTM 0.379 ± 0.005 (collapse in all 5 seeds)**; multiclass CNN 0.974, RF 0.975, XGB 0.956, CNN-BiLSTM 0.935,
Transformer 0.912, BiLSTM 0.910, MLP 0.889, LSTM 0.189. Per class (CNN): every attack class detected 1.000 at τ, with
Wilson lower bounds 0.816 (DDoS_HTTP, n = 17), 0.898 (SQL_injection, n = 34), 0.980 (Vulnerability_scanner)
(`P4_perclass_small_classes_runs.csv`). The variant keeps 3,130 of 372,067 clean rows of the 8-class subset and 4 of 8
classes, so it says little beyond "the remaining packets are easy".

### 6.2 RDOS and Tampering one-vs-rest isolations

> PROTOCOL_P4.md §2.1: "RDOS is isolated by Scr_bytes (one-vs-rest lookup BA 0.999) and Tampering by Service (0.991):
> reported next to the results."

Source: `out/r2/protocol_items.json` → `isolations`. Audit (50/50): RDOS by Scr_bytes 0.9986; Tampering by Service
0.9905. Post hoc, one-vs-rest exact lookup fitted on the registered train part and scored on test:

| class | feature | chrono split: test BA / recall / precision | random split: test BA | 8-model multiclass F1, chrono (CNN … best) |
|---|---|---|---|---|
| RDOS | Scr_bytes | 0.9987 / 0.9975 / 0.9993 | 0.9988 | 0.997–0.999 (CNN 0.9988) |
| Tampering | Service | 0.9895 / 1.000 / 0.274 | 0.9901 | 0.841–0.971 (CNN 0.896, XGB 0.971) |

RDOS is a one-feature class (one Scr_bytes value table reproduces the models). Tampering is found by one categorical
value (recall 1.0) but that value is shared with other traffic (precision 0.27), so it is a strong cue, not a full
isolation.

### 6.3 Cross-dataset statement

> PROTOCOL_P4.md §2.5: "The kept feature sets share no feature at all … A cross-dataset test is therefore not
> applicable without a new feature-mapping step, which this paper does not introduce; the paper says so."

Verified (`out/r2/protocol_items.json` → `cross_dataset`): the kept feature sets (X-IIoTID B 33, Edge B 31 / C 29,
CIC F_strict 55) have an empty intersection for every cross-source pair; the registered
`train/results_s28/cross_dataset.json` lists `applicable_pairs: []`.

### 6.4 X-IIoTID Date vs Timestamp disagreement on the registered split

> PROTOCOL_P4.md §2.1: "Date and Timestamp disagree by more than a day for 5.9 % of raw rows; the split uses
> Timestamp."

Sources: `out/r2/P3_xiiotid_date_vs_timestamp_by_split.csv`, `P3_xiiotid_date_order_alternative.csv`,
`P3_xiiotid_class_time_ranges.csv`, `protocol_items.json` → `xiiotid_time`.

- **Raw rows:** 48,380 of 820,834 disagree by more than one day (Normal 43,124, Lateral movement 5,005, C&C 125,
  Exploitation 117, Tampering 8, Reconnaissance 1).
- **Where they land in the registered per-class chronological split:** of the flagged raw rows, 40,064 map to train
  vectors, 6,781 to validation vectors, **1 to a test vector**, and 1,534 to removed conflict vectors.
- **Clean rows** (the kept occurrence of each vector): **18,665 flagged — 13,426 train, 5,238 validation, 1 test.**
  By class: Normal 12,426 / 4,434 / 0; Lateral movement 820 / 804 / 0; Exploitation 94 / 0 / 0 (all 94 are the MitM
  sub-attack, which is why MitM is train-only); C&C 80 / 0 / 0; Tampering 6 / 0 / 0; Reconnaissance 0 / 0 / 1.
  (R7 reported 17,744; the per-class counts agree with R7, the total here is their sum.)
- **Implausible class time ranges by Timestamp:** Tampering from 2019-05-09 (Date: from 2020-03-02); Exploitation from
  2019-08-13 (Date: 2020-01-23); crypto-ransomware has 6 timestamped rows dated 2020-03-01/02 while its Date is
  2020-03-23 to 03-27.
- **Sensitivity of the split to the choice of time column:** re-ordering each class by (Date, Timestamp, raw row)
  instead of (Timestamp, raw row) moves **1,918 clean rows** to another part (Lateral movement 1,640, Exploitation 176,
  Tampering 102) and changes the test part by **34 rows** (all Tampering). Normal, whose 16,860 flagged rows are the
  bulk, does not change part.

### 6.5 Crypto-ransomware file order

> PROTOCOL_P4.md §2.1: "crypto-ransomware has no parseable timestamp, so its "chronological" order is the file order".

`protocol_items.json` → `crypto_ransomware`: all 458 raw rows lack a parseable Date or Timestamp; of the 301 clean
rows, 295 have no Timestamp (6 carry one and sort first). The chronological split puts 181 / 60 / 60 rows in
train / validation / test, and for the 295 rows without a timestamp the assignment is monotone in raw file row
(verified), i.e. the split is the file order. The class gives the attested binary release's smallest per-class
TPR-halving shift, 6.49 logits (`out/threshold.json`).

## 7. CIC F_strict without TCP-stack / host properties (D3; R7 M4)

Code: `r2_nows.py`, `r2_common.py`, `s28r2/r2_run.py`. Same 95,091 clean rows, labels and registered random split;
columns removed only (no re-deduplication). Configurations inherited (CNN registered cfg2 binary / cfg5 multiclass;
XGB and RF round-1 cfg); 5 seeds; nothing tuned.

- **nowsmss** (the requested variant): minus network_window-size_min and the four network_mss_* columns (50 features).
  No two rows become identical (`out/r2/nows_build.json`).
- **nowinmss** (wider): minus all four window-size and four MSS columns (47 features). 1,192 vectors now occur in more
  than one split, 687 train–test identical pairs, 4,767 rows in label-conflict vectors, 870 test rows identical to a
  train row with another label: part of the error becomes irreducible.
- Best split-matched single feature after the drop: network_ports_all_count, binary test BA 0.878 (was
  window-size_min 0.937).

Source: `out/r2/T6_nows.csv` / `.tex`, per run `out/r2/nows_runs.csv`. Mean ± sd over 5 seeds; Δ = paired difference
to the same model on F_strict.

| task | model | F_strict | nowsmss (Δ [seed-t CI]) | nowinmss (Δ) |
|---|---|---|---|---|
| bin macro-F1 | CNN | 0.957 ± 0.004 | **0.909 ± 0.003 (−0.048 [−0.055, −0.041])** | 0.907 (−0.050) |
| | XGB | 0.986 | 0.982 (−0.004 [−0.005, −0.003]) | 0.917 (−0.069) |
| | RF | 0.983 | 0.980 (−0.003) | 0.919 (−0.064) |
| bin ROC-AUC | CNN / XGB / RF | 0.993 / 0.999 / 0.998 | 0.980 / 0.999 / 0.998 | 0.979 / 0.987 / 0.985 |
| bin TPR at τ (FPR) | CNN | 0.961 (0.009) | 0.910 (0.008) | 0.907 (0.008) |
| bruteforce det. at τ | CNN / XGB | 0.633 / 0.988 | 0.643 / 0.982 | 0.630 / 0.655 |
| multi macro-F1 | CNN | 0.888 ± 0.016 | 0.855 (−0.033 [−0.066, +0.001]) | 0.854 (−0.034 [−0.059, −0.008]) |
| | XGB | 0.977 | 0.967 (−0.009) | 0.870 (−0.107) |
| | RF | 0.974 | 0.967 (−0.008) | 0.884 (−0.091) |
| multi Normal→attack | CNN / XGB | 0.062 / 0.010 | 0.082 / 0.014 | 0.097 / 0.093 |

Reading: removing window-size_min and MSS costs the trees almost nothing (−0.003 to −0.009) but costs the CNN 0.048
binary (TPR 0.961 → 0.910 at unchanged FPR): **the CNN leans on these host/TCP-stack fields far more than the trees
do**. Removing all window-size columns costs every model 0.05–0.11, and the trees lose bruteforce (0.988 → 0.655):
TCP window size carries most of what separates bruteforce and much of benign vs attack in this capture. Because benign
and attacks come from different capture sessions (DATA_AUDIT §5), a share of the F_strict binary result is
host/session separation; the size of that share cannot be fixed from these data.

## 8. Wording claims checked against the data (D2, D4)

### 8.1 "Not temporal drift" (X-IIoTID)

Sources: round-1 `out/xiiotid_seen.csv`; new `out/r2/C1_drift_subattacks.csv`, `C1_drift_fixedclass.csv`,
`C1_drift_seen_perclass.csv`, `C1_drift_seen_fp_sources.csv`, `C1_drift_cic.csv` (`r2_claims.py`; validation
predictions dumped read-only from the registered runs, `s28r2/r2_valpreds.py`).

1. **Gap size.** CNN multiclass macro-F1: validation 0.902 → test 0.720 on all rows; on rows of sub-attacks seen in
   training 0.967 → 0.910. On a fixed class set (the 10 classes with seen rows in both parts) the seen-only gap is
   **−0.057 ± 0.028** (CNN), −0.018 (RF), −0.021 (XGB), −0.081 to −0.116 for the other deep models and the MLP
   (`C1_drift_fixedclass.csv`). The unseen sub-attacks therefore explain about 69 % of the CNN's gap (0.125 of 0.182);
   0.057 remains.
2. **Recall within seen sub-attacks does not change.** For every sub-attack present in train, validation and test, the
   CNN's validation → test recall changes by at most 0.010 (largest: MQTT_cloud_broker_subscription 1.000 → 0.990,
   Scanning_vulnerability 0.977 → 0.967); binary detection at τ changes by ≤ 0.004 (`C1_drift_subattacks.csv`).
3. **The remaining gap is precision on small classes**, from two sources (`C1_drift_seen_perclass.csv`,
   `C1_drift_seen_fp_sources.csv`, CNN, 5-seed means):
   - **class-prevalence change:** seen Weaponization rows fall from 9,396 (validation, BruteForce) to 436 (test,
     Dictionary), while Scanning_vulnerability rows predicted as Weaponization stay similar (109 → 162), so precision
     falls 0.988 → 0.764;
   - **new false positives from late benign traffic:** Normal rows predicted as crypto-ransomware rise from 3.2
     (validation) to 92.4 (test), crypto-ransomware precision 0.950 → 0.450; Normal → C&C 34 → 64;
     MQTT_cloud_broker_subscription → Tampering appears only in test (20 rows).
   These are changes over time in the benign traffic and in class prevalence, i.e. temporal shift, although not in
   the detectability of seen attacks.
4. **CIC IIoT 2025 shows within-run temporal change too.** The time-blocked split has no unseen sub-attack in test, yet
   CNN multiclass macro-F1 is 0.760 against 0.888 on the random split (binary 0.937 vs 0.957), and validation → test
   on the time-blocked split drops 0.846 → 0.760 (`C1_drift_cic.csv`); every model loses 0.09–0.28 multiclass.

Verdict: "not temporal drift" is **not defensible**. Defensible: most of the X-IIoTID gap is unseen sub-attacks; the
rest is temporal shift in benign traffic and class mix, not lost recall on known sub-attacks.

### 8.2 When was Edge-IIoTset demoted?

Sources: file modification times (local clock, KST = UTC+9) and contents, `out/r2/C2_timeline.csv`,
`C2_plan_edge_lines.txt`, `C2_timeline_evidence.json`. No session transcript was used.

| time (KST) | file | what it says |
|---|---|---|
| 2026-12-01 17:10 | DATA_AUDIT.md | Edge usable only as a "reduced subset … with these conditions" |
| 2026-12-01 17:39 | PROTOCOL_P4.md (frozen) | edge8 role "main"; "Datasets with detection claims: X-IIoTID, Edge-IIoTset (reduced, caveated), CIC IIoT 2025 (F_strict)"; edge8 enters the selection score S_m |
| 2026-12-02 00:58 | train/results_s28/test_all.json | registered test results, Edge included (PLAN.md: "Stage 2 DONE … 01:05") |
| ~02:50 | manuscript draft 1 (archived in manuscript/archive/draft1) | Edge role "main (reduced)" in the audit table; Edge detection results reported |
| 02:56 | reviews/round1/TRIAGE.md | D1 "Edge-IIoTset ≈ memorisation … → demote to workload-only or rebuild from pcaps (R7, R1)" |
| 11:13–11:19 | posthoc/out/edge_memorisation.csv, selection_without_edge.json, threshold.json | 99.59 % of test rows match a train row except tcp.seq/ack; per-event FPR 0.88 (both computed on test rows) |
| 12:42 | posthoc/POSTHOC.md §7 | "Recommendation: demote Edge-IIoTset to a workload-only dataset" |
| 16:21 | manuscript/main.tex (draft 2) | "Edge-IIoTset … serves only as a workload" |

The demotion was decided on 2026-12-02, between 02:56 and 16:21 KST: after the registered test results, prompted by
round-1 reviewers, and supported by post hoc analyses that used the test rows. It is a deviation from the frozen
protocol, not an audit-time role. The registered selection (`selection.json`) still includes Edge; without it the
selected architecture is unchanged (round 1, `out/selection_without_edge.json`).

### 8.3 Did the audit's feature drops use labels on all rows?

Source: `out/r2/C3_audit_label_use.json` (code anchors in `data/audit.py`, `data/datasets.py`,
`data/cic_iiot2025_check.py`). **Yes.**

- Dropped identifier/payload/quasi-identifier columns were chosen by meaning, but the evidence recorded for each is a
  binary lookup BA on all raw rows (`audit.py` l.216–224).
- Deduplication and label-conflict removal use the multiclass label of all raw rows (l.248–253).
- Variant choices (X-IIoTID B_noHostStats, Edge B/C, CIC F_strict) were made from shortcut probes on a 50/50 split of
  the whole clean table (l.287–289), i.e. on rows that later became train, validation and test.
- The CIC capture-artefact drops come from benign-vs-attack statistics on all rows (`cic_iiot2025_check.py`).
- The Edge 8-class subset was chosen from per-class clean-row counts over all rows.
- The splits were drawn afterwards from the cleaned table. No detector of the paper existed when these decisions were
  made (audit 2026-12-01, before the protocol freeze and the first tuning run).

## 9. Sentences the manuscript can use

Each sentence is backed by the section and file given in brackets. All describe post hoc analyses unless stated.

1. **Model comparison (abstract / contribution).** "Post hoc, we compared the selected CNN with XGBoost, a random
   forest and an MLP on eight splits (48 contrasts, Holm-corrected). The tree ensembles are ahead on the random splits
   of CIC IIoT 2025 (binary macro-F1 +0.026 to +0.029, multiclass +0.087 to +0.089), X-IIoTID (binary +0.002) and
   Edge-IIoTset (multiclass +0.046 to +0.050), and XGBoost on the device-blocked CIC multiclass task (+0.063). The
   CNN's advantage over XGBoost on the per-class chronological CIC binary task (+0.025, unadjusted p = 0.048) does not
   survive the correction; its advantages over the random forest on the chronological CIC splits come from the
   forest's tied scores at the calibrated threshold and its weak multiclass results there." [§2, T2_contrasts.csv]
2. **Shift.** "Under distribution shift no model family dominates: on the per-class chronological CIC split the CNN
   has the highest binary macro-F1 (0.943) and the Transformer the highest multiclass (0.605); on the time-blocked
   split XGBoost, the CNN and the Transformer are within 0.006 of each other; and on the device-blocked split XGBoost
   and the random forest have a higher ROC-AUC than the CNN (0.962 and 0.970 against 0.923), whose TPR falls to 0.77
   at a 1 % false-positive rate." [§1, T1_detection.csv]
3. **Short abstract form.** "Post hoc, tree ensembles match or beat the convolutional detectors on most splits, and no
   model family dominates under distribution shift."
4. **X-IIoTID weak classes (replaces "not temporal drift").** "Most of the X-IIoTID drop from validation to test comes
   from three sub-attacks with no training row (69 % of the CNN's multiclass gap). Recall on the sub-attacks seen in
   training changes by at most 0.01 from validation to test, but later benign traffic produces more false positives
   into small classes, so the remaining gap (0.057 macro-F1 on seen sub-attacks) reflects temporal change in benign
   traffic and class mix." [§8.1]
5. **CIC within-run change.** "On a CIC IIoT 2025 split blocked by time within every capture run, where every test
   sub-attack also occurs in training, CNN multiclass macro-F1 is 0.760 against 0.888 on the random split." [§8.1]
6. **Operational false alarms, X-IIoTID.** "Per raw event, the attested X-IIoTID binary release raises false alarms on
   3.7 % of benign flows in the test-period stream (about 62 per active hour, 34 at the median hour), against 1.5 % for
   a random forest; counting the benign rows of removed conflict vectors, the figure is 5.4 % (about 90 per hour)."
   [§4.1, T3b_alarms.csv]
7. **Operational false alarms, CIC.** "Per raw window the attested CIC IIoT 2025 binary release raises false alarms on
   0.50 % of benign windows of the test vectors (about 680 per site-hour of 38 devices) and on 0.20 % once empty
   windows are counted (about 280 per site-hour)." [§4.1]
8. **CIC multiclass release.** "The attested CIC IIoT 2025 multiclass release labels 5.5 % of benign test windows as an
   attack, about 7,600 per site-hour; per raw window, including the empty ones, it is 1.1 % (about 1,500 per
   site-hour)." [§4.2]
9. **New devices.** "On CIC IIoT 2025 windows from devices not seen in training for their class, the CNN keeps a 1.0 %
   per-window false-positive rate at a TPR of 0.77, and raises about 150 false alarms per site-hour in the
   unseen-device raw stream, against about 70 for XGBoost." [§1, §4.1]
10. **Per-class, CIC.** "The attested CIC IIoT 2025 binary release detects 0.648 (Wilson 95 % interval 0.588–0.704)
    of bruteforce windows, against 0.988 (0.966–0.996) for XGBoost; for six of seven attack classes the intervals do
    not overlap." [§5, T4_perclass.csv]
11. **Single-feature probe.** "A single-feature lookup on the TCP window-size minimum reaches a balanced accuracy of
    0.937 on the CIC IIoT 2025 random test split (CNN 0.976) and 0.867 on the device-blocked split (CNN 0.880)."
    [§3, probes.csv]
12. **Host/TCP-stack sensitivity.** "Without the TCP window-size minimum and MSS fields, which reflect the sending
    host's TCP stack, the CNN's binary macro-F1 on CIC IIoT 2025 falls from 0.957 to 0.909, while XGBoost's falls from
    0.986 to 0.982; without all window-size fields every model loses 0.05–0.07, and XGBoost's bruteforce detection
    falls from 0.988 to 0.655." [§7, T6_nows.csv]
13. **Edge demotion.** "Edge-IIoTset was a main dataset with detection claims in the frozen protocol and in our first
    draft. We demoted it to a workload after the registered test evaluation, following review comments and post hoc
    analyses of its test rows (99.6 % of test rows equal a training row apart from the TCP sequence and acknowledgement
    numbers; 88 % per-event false-positive rate for every model). This deviates from the protocol; the registered
    selection, which includes Edge-IIoTset, is unchanged, and without it the same architecture is selected." [§8.2]
14. **Audit and labels.** "The data audit used the labels of all rows, including the rows that later formed the test
    splits, to remove label conflicts, to support column removals and to choose feature variants; the splits were
    drawn afterwards from the cleaned table, before any detector was trained." [§8.3]
15. **edge8_noseq.** "Without the TCP sequence and acknowledgement numbers, 3,130 clean Edge-IIoTset rows in four
    classes remain (625 test rows); on them seven of eight models reach binary macro-F1 0.977–0.994 and the LSTM
    collapses (0.379)." [§6.1]
16. **RDOS / Tampering.** "In X-IIoTID, RDOS is identified by the source byte count alone (one-vs-rest lookup,
    balanced accuracy 0.999 on the registered test split), and Tampering by the service field (recall 1.00, precision
    0.27)." [§6.2]
17. **Cross-dataset.** "A cross-dataset test is not possible here: the retained feature sets of X-IIoTID,
    Edge-IIoTset and CIC IIoT 2025 share no feature, and we do not introduce a feature mapping." [§6.3]
18. **Timestamps.** "X-IIoTID's Date and Timestamp columns disagree by more than a day for 48,380 raw rows (5.9 %). In
    the registered per-class chronological split, which orders rows by Timestamp, 18,665 clean rows carry this
    disagreement, all but one in training or validation; ordering by Date instead would move 1,918 clean rows to another
    part, 34 of them out of the test part (all Tampering)." [§6.4]
19. **Crypto-ransomware.** "Crypto-ransomware has no usable timestamp (295 of its 301 clean rows), so its chronological
    split follows the file order; the attested binary release detects all 60 test rows (Wilson 95 % interval
    0.940–1.000), but the multiclass release's precision on this class is 0.26." [§5, §6.5]
20. **Statistics (methods).** "Differences are paired by seed (t interval, 4 degrees of freedom) and checked with a
    hierarchical bootstrap over seeds and test rows; p-values are Holm-corrected over the 48 contrasts {XGBoost, random
    forest, MLP} minus CNN × 8 splits × 2 tasks." [§2]
21. **What registration certifies (D5).** "Registration certifies which detector and which evidence a gateway runs,
    not that the detector is fit for use: the X-IIoTID multiclass release (macro-F1 0.667) and the Edge-IIoTset
    releases are registered as test fixtures for the attestation layer, not as recommended deployments."

## 10. What the manuscript must stop claiming

1. **"tree ensembles beat them on random splits but not on a chronological one"** (abstract) and **"the CNN is better
   on a chronological split"** (contribution 4). On the registered X-IIoTID chronological split, RF is ahead in binary
   macro-F1 (+0.0015, seed-t CI excludes 0) and ROC-AUC (0.991 vs 0.980) and in multiclass (+0.089); on the CIC
   time-blocked split XGBoost is ahead; on the device-blocked split the trees are ahead. The only CNN-vs-XGBoost
   chronological advantage does not survive multiplicity correction (§2).
2. **"On the chronological CIC split the order reverses … with intervals that exclude zero."** Only the RF contrast
   survives Holm, and it is the RF tied-score threshold artefact; the XGBoost contrast has p = 0.048 unadjusted, Holm
   p = 0.24 (16 contrasts) or 1.0 (48), and its ROC-AUC difference includes 0.
3. **"The weak classes therefore measure unseen attack variants, not temporal drift."** Replace with sentence 4 of §9.
4. **"About 17 false alarms per hour at an X-IIoTID site"** as the operational figure, and **CIC "1,136 per
   site-hour"** (per-vector FPR applied to all windows, mixed units). Give the range: X-IIoTID 17 (per vector) to 62
   (test-period stream) to 90 (incl. conflict rows); CIC 280–680 per site-hour per raw window.
5. **Edge-IIoTset presented as a workload by design** (audit table role "workload", Sec. V-A wording). It was demoted
   after the test results (§8.2); label it a post hoc deviation. Table VIII's Edge binary row (TPR 1.000,
   macro-F1 0.992) needs the 88 % per-event FPR next to it.
6. **"Audited, frozen protocol" without a deviations list.** The ML pipeline deviations are: Edge demotion (post hoc);
   cic2025_time promoted from robustness to co-primary (post hoc); the X-IIoTID main split chosen against the audit's
   recommendation (round 1); the protocol-mandated items of §§3, 5, 6 not reported in draft 2; the audit's label use
   on all rows (§8.3).
7. **Unadjusted stars as evidence of a difference.** Report Holm-adjusted p (or state the family) and the hierarchical
   bootstrap interval next to the seed-t interval.
8. **"A 1-NN lookup also matches or beats the deep models there"** without restriction. It holds for multiclass on the
   random splits only (CIC random binary: 1-NN 0.940 < CNN 0.957; round 1 `out/nn_probe.json`).
9. **Any implication that the detection results single out deep models.** The word "Deep" in the title and
   "Deep Intrusion Detectors" framing are not supported: the evidence does not favour deep models over trees, and the
   CNN is the outcome of a frozen rule whose candidate set excluded trees. Consider "learned" or "machine-learning"
   detectors, and present the six releases as attestation fixtures.
10. **Binary CIC results as attack detection without the capture-session caveat.** The binary task is partly separable
    by host/TCP-stack fields and by one window-size lookup (§3, §7); keep the caveat next to every binary CIC number.
11. **The X-IIoTID chronological split as a deployment-time test window.** Each class is cut at its own time, and the
    ordering column (Timestamp) disagrees with Date for 5.9 % of rows (§6.4); call it a per-class chronological split
    that mainly tests unseen sub-attacks.

## 11. Files

Code (new, `paper4/posthoc/`): `r2_common.py` (round-2 keys, Wilson, LaTeX writer), `r2_tables.py` (T1, T2, probes),
`r2_events.py` (T3, tabular refits), `r2_perclass.py` (T4), `r2_protocol.py` (§6), `r2_nows.py` (§7), `r2_claims.py`
(§8). GPU-host code: `s28r2/r2_run.py`, `s28r2/r2_jobs.sh`, `s28r2/jobs_r2.txt`, `s28r2/r2_valpreds.py`; on the host
in `~/certus/paper4/posthoc/s28r2/` (outside `train/`). Fetched GPU results: `s28r2/fetched/` (allrows, runs_nows,
failed_oom, logs); validation dump `s28r2/valpreds_xiiotid.npz`; post hoc caches `s28r2/cache/`.

Outputs (`posthoc/out/r2/`): `runs_long.csv`, `T1_detection.csv` (+ `_binary.tex`, `_multiclass.tex`),
`T2_contrasts.csv/.tex`, `probes.csv`, `events_runs.csv`, `T3_events.csv`, `T3_events_binary.tex`, `T3b_alarms.csv`,
`T3b_alarms_binary.tex`, `events_ph_streams.json`, `T4_perclass.csv` (+ 6 `.tex`), `T4_comparator_choice.json`,
`protocol_items.json`, `P3_*.csv`, `P4_perclass_small_classes_runs.csv`, `nows_build.json`, `nows_runs.csv`,
`T6_nows.csv/.tex`, `runs_nows/` (tabular), `allrows/` (tabular), `tabrefit_check.csv`, `C1_*.csv`, `C2_*`,
`C3_audit_label_use.json`, logs `log_*.txt`, `PROGRESS.md`.

Environments: tabular models in the round-1 scratch venv (XGBoost 3.4.1, scikit-learn 1.9.1, Python 3.14, local
i5-12400F); deep models on the GPU host in `~/dacl_env` (torch 2.6.0, 3 × RTX 3090, 2 workers per GPU; the 3 OOM
reruns with 1). Nothing was installed on the GPU host.
