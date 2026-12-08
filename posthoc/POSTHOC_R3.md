# Paper 4, revision round 3: detector statistics (TRIAGE D2, E1, E2)

**Everything in this file is POST HOC.** It was produced on 2026-12-02/03 (KST), after the frozen protocol
(`PROTOCOL_P4.md`, `FROZEN_P4.txt`), the registered test evaluation (`train/results_s28/test_all.json`) and the
round-1/round-2 post hoc work (`POSTHOC.md`, `POSTHOC_R2.md`). No frozen or earlier post hoc file was changed:
`PROTOCOL_P4.md`, `FROZEN_P4.txt`, `train/`, `out/*` and `out/r2/*` were only read. Nothing was retrained or tuned:
every number comes from stored predictions and scores of registered or earlier post hoc runs. The only quantities
fitted here use **validation** data (the RF randomised tie probability q and the event-unit τ of §5). Every number
names its source file; paths are relative to `paper4/posthoc/`. The analysis decisions of §1–§2 (primary test,
family, equivalence margin, tie rule) were written to `out/r3/PROGRESS.md` before any round-3 statistic was computed.

Reviews answered: R4 M3 (pairing, two interval types, parity from non-significance, family, B = 500), R4 M4
(clustering, McNemar), R7 M1 (near-copy leakage, 1-NN), R7 M2/M3 and R1 M2 (calibration unit, CIC per-event TPR),
R1 M5(c) (RF tie-vote threshold).

## 0. Integrity checks

- The bootstrap code reproduces every per-run test macro-F1 of `out/r2/runs_long.csv` exactly with unit weights
  (max |Δ| = 3.3e-16, `out/r3/contrasts_summary.json`).
- The strict RF rule in `r3_rf_ties.py` reproduces the registered RF macro-F1 of all 40 RF binary runs (assertion).
- The per-event script reproduces round 1 exactly (`out/threshold.json`: per-vector, per-event-clean and
  incl.-ambiguous FPR and TPR of both releases; assertion in `r3_events.py`).
- The plain 1-NN of `r3_leakage.py` reproduces `out/nn_probe.json` (X-IIoTID random 0.9714 / 0.9942, CIC random
  0.8946 / 0.9399, CIC time-blocked 0.7486 / 0.9076).
- The adjacency statistic reproduces R7's figures (CIC random 72.6 % ≤ 1 s, 87.1 % ≤ 2 s, 94.3 % ≤ 5 s,
  99.7 % ≤ 60 s; X-IIoTID random 68.7 % ≤ 1 s, 76.5 % ≤ 5 s, 95.0 % ≤ 60 s).
- Test-row order of the cluster identifiers equals the frozen loader's order for every key checked.
- No GPU was needed; the GPU host s28 was not used. Environment: Python 3.14.6, numpy 2.5.3, scipy 1.18.1,
  scikit-learn 1.9.1, xgboost 3.4.1, torch 2.14.1+cpu (local).

## 1. Pairing and the primary test (R4 M3(a,b,d,e))

**Decision: seed pairing is not meaningful.** Seed *i* of the CNN and seed *i* of XGBoost, RF or the MLP share no
random element (different code, different random streams, and the tabular models were trained post hoc). The paired
t-test therefore conditions on an arbitrary matching, and because the tree ensembles have almost no seed variance
(XGBoost sd of test macro-F1 ≤ 0.003 in 11 of 16 split × task cells, up to 0.027 under device blocking; the CNN
0.0003–0.072; `out/r2/runs_long.csv`) it reduces to a one-sample test on CNN seed
noise with the wrong df.

**Primary test (pre-stated): Welch's unequal-variance t-test on the five per-seed test macro-F1 values of each model,
Holm step-down at 0.05 over the family of record A = {XGBoost, RF, MLP} − CNN × 8 splits × 2 tasks = 48 contrasts.**
Justification:
- the training run is the unit of replication; Welch uses only that unit and does not assume equal variances, which
  matters because seed variance differs by up to two orders of magnitude between families;
- it gives one procedure, one interval (Welch 95 %) and one p-value per contrast, so stars and intervals agree;
- inference is conditional on the fixed test set; that is what the registered comparison asks (how does the
  training recipe perform on this test set). Test-row sampling variance is addressed separately, with clustered
  resampling, as a secondary analysis, because row-level resampling assumes independent rows, which §3–§4 show is
  false for these data;
- the hierarchical bootstrap is not the primary test because with five seeds its seed stage resamples five values
  (variance biased down by 4/5, discrete), and its row stage is anti-conservative under clustering (iid rows) or very
  wide with few clusters (L1).
**Why family A (48):** it is the set of comparisons the post hoc baselines were trained for (one tabular-vs-registered
contrast per split and task); the 112-contrast family B mixes in comparisons among the frozen deep candidates,
which the frozen selection rule already settled on validation data. Family B is reported as secondary.
**B = 2,000** for every bootstrap (R4 M3(e)); min bootstrap p = 2/2001 ≈ 0.001, which is still below the Holm
threshold 0.05/36 for the clustered families (36 contrasts with cluster identifiers).

Source: `out/r3/contrasts.csv` (every model − CNN, 112 rows; columns: means, sds, Welch Δ / 95 % / 90 % CI / df / p,
paired-t p, TOST p at 0.005/0.01/0.02, bootstrap CIs and p for iid, L1, L2, Holm columns for families A48 and B112,
ROC-AUC Welch), `out/r3/contrasts_summary.json`. RF binary uses the tie-aware threshold (§6); `diff_strict`,
`p_welch_strict` keep the registered rule.

### 1.1 Survivors (Welch + Holm, family A)

14 of 48 (`contrasts_summary.json` → `family_A48.welch_holm_survivors`):

| split | task | contrast | Δ macro-F1 [Welch 95 %] | Holm p |
|---|---|---|---|---|
| X-IIoTID random | bin | XGB − CNN | +0.0024 [+0.0020, +0.0029] | 0.0023 |
| X-IIoTID random | bin | RF − CNN | +0.0023 [+0.0019, +0.0028] | 0.0031 |
| CIC random | bin | XGB − CNN | +0.0289 [+0.0244, +0.0333] | 0.0022 |
| CIC random | bin | RF − CNN | +0.0261 [+0.0216, +0.0306] | 0.0030 |
| CIC random | multi | XGB − CNN | +0.0890 [+0.0691, +0.1088] | 0.0090 |
| CIC random | multi | RF − CNN | +0.0868 [+0.0670, +0.1067] | 0.0097 |
| CIC device-blocked | multi | XGB − CNN | +0.0630 [+0.0356, +0.0905] | 0.035 |
| CIC device-blocked | multi | RF − CNN | +0.0477 [+0.0261, +0.0692] | 0.034 |
| Edge 8-class | multi | XGB − CNN | +0.0499 [+0.0467, +0.0531] | < 0.001 |
| Edge 8-class | multi | RF − CNN | +0.0462 [+0.0430, +0.0495] | < 0.001 |
| CIC per-class chrono | bin | RF − CNN | −0.0494 [−0.0561, −0.0426] | < 0.001 |
| CIC time-blocked | bin | RF − CNN | −0.1032 [−0.1109, −0.0955] | < 0.001 |
| CIC time-blocked | multi | RF − CNN | −0.0639 [−0.0676, −0.0602] | < 0.001 |
| Edge no-seq | multi | MLP − CNN | −0.0849 [−0.0972, −0.0726] | 0.0015 |

Changes against round 2 (paired t, strict RF rule, 14 survivors): **Edge 8-class binary RF − CNN no longer survives**
(it was the RF tie artefact, §6: Δ +0.0035 strict → −0.0003 tie-aware); **CIC device-blocked multiclass RF − CNN now
survives** (Welch Holm 0.034, paired-t Holm 0.085). Family B (112): 17 survivors — 12 of the 14 above (the two CIC
device-blocked multiclass contrasts drop out) plus BiLSTM on CIC time-blocked bin and LSTM (bin, multi), BiLSTM and
Transformer (multi) on Edge no-seq, all with the CNN ahead (`holmB112_welch`). ROC-AUC (24, Welch + Holm): 10 survivors — XGB and RF ahead on X-IIoTID random, CIC
random and Edge no-seq; RF ahead on X-IIoTID chrono (+0.0111, Holm 0.016) and CIC device-blocked (+0.0476, Holm
0.0002); RF behind on CIC per-class chrono (−0.0086, Holm 0.037) and CIC time-blocked (−0.0178, Holm 0.021)
(`holmAUC24_welch`).

### 1.2 Disagreements between methods (Holm at 0.05 within family A; bootstrap families with clusters have 36 members)

Survivor counts: Welch 14, paired t 13, hierarchical bootstrap iid rows 22, clustered L1 9, clustered L2 17
(`contrasts_summary.json`). Disagreements with the primary test:

- **Paired t** loses one: CIC device-blocked multi RF (Holm 0.085 vs Welch 0.034).
- **Bootstrap, iid rows** adds 8 that Welch does not resolve: X-IIoTID random multi XGB (+0.041) and RF (+0.054),
  CIC random bin MLP (−0.024), CIC per-class chrono bin XGB (−0.025) and multi RF (−0.058), CIC time-blocked bin XGB
  (+0.006) and MLP (−0.007), CIC device-blocked bin RF (+0.048). It treats rows as independent and resamples only five
  seeds, so it is the most liberal.
- **Bootstrap, L1 clusters** (device × run; sub-attack × host pair × hour) loses 5 Welch survivors with cluster
  identifiers — X-IIoTID random bin RF, CIC per-class chrono bin RF, CIC time-blocked multi RF, CIC device-blocked
  multi XGB and RF — and adds 3 (X-IIoTID random multi XGB and RF, CIC random bin MLP). Edge has no clusters.
- **Bootstrap, L2 (60-s blocks)** keeps all Welch survivors that have clusters and adds 6.
- **Robust core (all five procedures agree):** CIC random bin XGB (+0.029) and RF (+0.026), CIC random multi XGB
  (+0.089) and RF (+0.087), X-IIoTID random bin XGB (+0.0024), CIC time-blocked bin RF (−0.103, CNN ahead).
- The case R4 named: **X-IIoTID chrono multi RF − CNN** +0.089, Welch [−0.0003, +0.178], Holm 1.0; every bootstrap
  excludes 0 (iid [+0.027, +0.137], L1 [+0.027, +0.142], L2 [+0.028, +0.143]) but none survives Holm (L1 Holm 0.16).
  The CNN's seed sd there is 0.072; the contrast is not resolved by the primary test.
- 9 contrasts are "not resolved" under Holm although their unadjusted Welch 95 % interval excludes 0 (listed in
  `contrasts.csv`, e.g. X-IIoTID random multi XGB +0.041 [+0.018, +0.065], CIC device-blocked bin XGB +0.050
  [+0.001, +0.100]).

## 2. Equivalence (R4 M3(c))

**Margin (pre-stated): δ = 0.01 macro-F1**, TOST with Welch se/df, Holm over the 48 contrasts. Reasons: one point of
macro-F1 is the resolution at which the manuscript reports results; it is of the order of the CNN's seed sd on the
stable splits, so a smaller margin cannot be shown with five seeds; differences below 0.01 are smaller than the
changes caused by the choice of evaluation unit (§5). Sensitivity: δ = 0.005 gives the same 8, δ = 0.02 gives 14
(`contrasts_summary.json`).

**Result (family A, verdict column `verdict_A48` of `contrasts.csv`):**

| verdict | n | contrasts |
|---|---|---|
| tabular model better (Welch-Holm) | 8 | CIC random bin/multi XGB, RF; CIC device-blocked multi XGB, RF; Edge multi XGB, RF |
| tabular better but by < 0.01 (both tests hold) | 2 | X-IIoTID random bin XGB (+0.0024), RF (+0.0023) |
| CNN better (Welch-Holm) | 4 | RF on CIC per-class chrono bin, CIC time-blocked bin and multi; MLP on Edge no-seq multi |
| equivalent within ±0.01 (TOST-Holm) | 6 | X-IIoTID chrono bin XGB (+0.0007), RF (+0.0014); X-IIoTID random bin MLP (+0.0002); Edge bin XGB, RF, MLP |
| not resolved | 28 | everything else, including **every multiclass contrast on X-IIoTID chrono, CIC per-class chrono and CIC time-blocked**, and every binary contrast on CIC device-blocked |

So equivalence is shown only for **binary** tasks on X-IIoTID and Edge. On every shifted CIC split and on X-IIoTID
multiclass, the data neither show a difference nor equivalence (except the RF deficits). "Match", "parity" and
"no model family dominates" are not supported as equivalence claims. Wording in §8.

## 3. Clustered per-class intervals and paired tests (R4 M4)

Code `r3_perclass.py`; per item `out/r3/perclass_clustered.csv`, overall `out/r3/perclass_overall_mcnemar.csv`.
Releases and comparators as in round 2 (`out/r2/T4_comparator_choice.json`, chosen on validation).

**Identifiers used** (`r3_common.py`; kept occurrence of each clean vector = the cache raw row):
- **CIC IIoT 2025:** L1 = device (`device_name`) × capture run (`label4`; benign is one run of 38 devices);
  L2 = L1 × 60-s clock block. Test clusters (random split): 1,048 L1, 3,690 L2. Per class (L1): benign 38,
  bruteforce 8, ddos 294, dos 319, malware 18, mitm 61, recon 305, web 5.
- **X-IIoTID:** no device field; source hosts per class are only 1–4, so host alone gives too few clusters. L1 =
  sub-attack (`class1`) × host pair (`Scr_IP`, `Des_IP`) × clock hour (`Timestamp`); L2 = same with 60-s blocks.
  295 crypto-ransomware rows have no Timestamp (one block). Test clusters (chrono split): 1,499 L1, 17,355 L2;
  RDOS 2 and crypto-ransomware 1 L1 cluster.
- **Edge-IIoTset:** not clustered — `frame.time` lacks month/day, and attack classes have 1–2 host pairs (DDoS_TCP is
  spoofed: one pair per row). Wilson and exact McNemar only.

Method: cluster bootstrap, B = 2,000, clusters resampled within the true class; release and comparator resampled
jointly (paired difference interval); McNemar exact on per-row correctness and the Durkalski et al. (2003) clustered
McNemar over L1 clusters; Holm over the items of each release. Items with < 5 L1 clusters are flagged.

### 3.1 CIC IIoT 2025 binary release (CNN seed 2) vs XGBoost seed 1, at τ

| item | n | L1 | release, Wilson | release, cluster L1 | XGB, cluster L1 | Δ [cluster L1] | McNemar Holm: exact / clustered |
|---|---|---|---|---|---|---|---|
| FPR (benign) | 4,455 | 38 | 0.008 [0.006, 0.011] | [0.002, 0.016] | 0.010 [0.004, 0.018] | −0.002 [−0.013, +0.009] | 0.34 / 0.73 |
| bruteforce | 253 | 8 | 0.648 [0.588, 0.704] | [0.423, 0.948] | 0.988 [0.966, 1.000] | −0.340 [−0.575, −0.028] | <1e-24 / 0.44 |
| ddos | 3,182 | 294 | 0.976 [0.970, 0.981] | [0.969, 0.983] | 0.995 | −0.019 [−0.025, −0.013] | <1e-14 / 3.5e-8 |
| dos | 3,477 | 319 | 0.987 [0.983, 0.990] | [0.983, 0.991] | 0.998 | −0.011 [−0.014, −0.007] | <1e-9 / 4.7e-7 |
| malware | 1,343 | 18 | 0.908 [0.892, 0.923] | [0.839, 0.969] | 0.982 | −0.074 [−0.131, −0.015] | <1e-26 / 0.32 |
| mitm | 1,338 | 61 | 0.923 [0.907, 0.936] | [0.830, 0.970] | 0.974 | −0.051 [−0.103, −0.023] | <1e-17 / 0.038 |
| recon | 4,618 | 305 | 0.966 [0.960, 0.971] | [0.956, 0.974] | 0.986 | −0.020 [−0.029, −0.014] | <1e-27 / 3e-6 |
| web | 353 | 5 | 0.989 [0.971, 0.996] | [0.961, 1.000] | 1.000 | −0.011 [−0.039, +0.000] | 0.25 / 0.63 |

Overall (all 19,019 rows): release correct where XGBoost is wrong 46 times, the reverse 484; McNemar exact and
clustered p < 1e-6 (`perclass_overall_mcnemar.csv`).

Reading: the paired cluster-bootstrap interval of the difference excludes 0 for **6 of 7 attack classes** (all but
web), but the clustered McNemar test with Holm is significant for **4 of 7** (ddos, dos, mitm, recon); bruteforce
(8 device-runs) and malware (18) are not significant once clustering is respected, although their exact (iid)
McNemar p-values are < 1e-24. The Wilson interval for bruteforce (width 0.12) understates the uncertainty: the
cluster interval is [0.423, 0.948] (width 0.53).

**CIC multiclass release (seed 2) vs XGBoost seed 0, recall:** benign 0.945 (L1 [0.907, 0.982]) vs 0.990;
bruteforce 0.680 (L1 [0.467, 0.973]) vs 0.968, Δ −0.289 [−0.514, +0.019]; ddos −0.049 [−0.066, −0.034]; dos −0.037;
malware −0.086 [−0.151, −0.030]; mitm −0.075; recon −0.073; web +0.003. Clustered McNemar Holm < 0.05 for ddos, dos,
mitm, recon (4 of 8); not for benign (0.33), bruteforce (0.36), malware (0.19), web (0.36).

### 3.2 X-IIoTID releases

- **Binary (CNN seed 2) vs MLP seed 2:** no per-class difference (all Holm p ≥ 0.06 exact, ≥ 0.49 clustered). Overall
  the MLP is right on 82 rows where the release is wrong and the reverse on 47 (exact p 0.0026, clustered 0.024;
  accuracy 0.9751 vs 0.9755). Cluster intervals are wide where few sessions exist: Reconnaissance 0.871, Wilson
  [0.864, 0.878], L1 [0.000, 0.959] (15 L1 clusters; the fuzzing sub-attack, detection 0.001, is a large share), L2
  [0.652, 0.935]; Lateral movement 0.821, L1 [0.615, 0.941]. **Crypto-ransomware: 60 rows, 1 cluster** — the Wilson
  interval [0.940, 1.000] treats 60 rows from one file-ordered session as independent; no cluster interval is possible.
- **Multiclass (CNN seed 4) vs RF seed 3, recall:** Normal 0.988 vs 0.997, Δ −0.009 [−0.012, −0.007], clustered Holm
  7e-19; Weaponization 0.050 (L1 [0.009, 0.144]) vs 0.085, Δ −0.035 [−0.071, −0.010], clustered Holm 0.44;
  Reconnaissance 0.819 vs 0.867 (L1 [0.000, 0.902]), clustered Holm 1.0; Tampering 1.000 vs 0.979, clustered Holm
  0.45. Only Normal recall differs once clustering is respected. Overall: RF right where release wrong 1,313, reverse
  141; exact p < 1e-6, clustered 0.0026.

### 3.3 Edge-IIoTset (workload; no clusters)

Binary vs RF seed 2: every attack class 1.000 for both; benign FPR 0.009 vs 0.006 (exact McNemar p < 1e-6). But the
RF's 0.006 is below the 1 % target only because 99.4 % of benign rows tie at τ (§6); with the tie-aware rule its
expected FPR is 0.0102. Multiclass vs XGB seed 0: DDoS_HTTP 0.939 vs 0.997 and Vulnerability_scanner 0.958 vs 0.997
(exact Holm < 1e-6); all rows-independent.

## 4. Near-copy leakage (R7 M1, R1 M3)

Code `r3_leakage.py`; `out/r3/leakage_adjacency.csv`, `out/r3/leakage_nn1.csv`; supplement table `S_leakage.tex`.
Group definitions (time = kept occurrence's timestamp): CIC (a) same device and run, (b) same device (label-free),
(c) same run any device; X-IIoTID (a) same host pair and sub-attack, (b) same host pair (label-free), (c) same
sub-attack any host.

| split | random | ≤ 1 s (a) | ≤ 5 s (a) | ≤ 60 s (a) | median gap (a) | ≤ 1 s (c) | 1-NN bin / CNN bin | 1-NN multi / CNN / XGB multi | 1-NN multi, excl. ±5 s / ±60 s of (b) |
|---|---|---|---|---|---|---|---|---|---|
| X-IIoTID chrono | no | 0.000 | 0.000 | 0.000 | 22 days | 0.000 | 0.917 / 0.976 | 0.733 / 0.720 / 0.702 | — |
| X-IIoTID random | yes | **0.687** | 0.765 | 0.950 | 0 s | 0.801 | 0.994 / 0.991 | **0.971** / 0.915 / 0.956 | 0.970 / 0.969 |
| CIC random | yes | **0.726** | **0.943** | 0.997 | 1 s | 0.895 | 0.940 / 0.957 | **0.895** / 0.888 / 0.977 | 0.890 / 0.858 |
| CIC per-class chrono | no | 0.000 | 0.000 | 0.000 | 1.1 days | 0.000 | 0.907 / 0.943 | 0.476 / 0.537 / 0.556 | — |
| CIC time-blocked | no | 0.000 | 0.000 | 0.019 | 1.0 day | 0.000 | 0.908 / 0.937 | 0.749 / 0.760 / 0.762 | 0.749 / 0.745 |
| CIC device-blocked | no | 0.000 | 0.000 | 0.000 | none (by design) | 0.470 | 0.718 / 0.795 | 0.516 / 0.516 / 0.579 | — |
| Edge 8-class | yes | n/a | n/a | n/a | n/a | n/a | 1.000 / 0.991 | 0.926 / 0.891 / 0.941 | n/a |
| Edge no-seq | yes | n/a | n/a | n/a | n/a | n/a | 0.997 / 0.994 | 0.978 / 0.974 / 0.956 | n/a |

Sources: adjacency `leakage_adjacency.csv` (label-free group (b) gives identical ≤ 1 s / ≤ 5 s shares on CIC and
X-IIoTID); 1-NN `leakage_nn1.csv` = `out/nn_probe.json`; CNN/XGB means `out/r2/runs_long.csv`. Median gap for the
chrono splits is over test rows that have a same-group training row (46.7 % of CIC per-class chrono test rows have
none). Edge: `frame.time` has no month/day, so adjacency cannot be computed; instead 99.59 % of Edge test rows equal a
training row apart from tcp.seq/ack (`out/edge_memorisation.csv`). nn_probe distances (`out/nn_probe.json`): on every
random split the median test→train nearest-neighbour distance equals the within-train leave-one-out distance (CIC
0.0263 vs 0.0267; X-IIoTID random 0.00023 vs 0.00024; Edge 1.59e-5 vs 1.56e-5), while on the blocked splits it is
4–15× larger (CIC time-blocked 0.134 vs 0.025, device-blocked 0.098 vs 0.026, per-class chrono 0.390 vs 0.026).

Reading:
- On both random splits with timestamps, about 70 % of test rows have a training row of the same device/run (CIC)
  or host pair and sub-attack (X-IIoTID) within 1 s; on every chronological or blocked split, none within 5 s.
- **CIC random:** the 1-NN lookup equals the CNN on multiclass (0.895 vs 0.888); removing each test window's
  same-device training windows within ±5 s leaves 0.890, within ±60 s 0.858 (CNN 0.888). So adjacency carries part
  of the 1-NN score, and without the minute around each window the lookup falls below the CNN. Binary 1-NN (0.940) is
  below the CNN (0.957) in all variants.
- **X-IIoTID random:** the 1-NN beats the CNN on multiclass (0.971 vs 0.915) and is hardly affected by removing the
  same host pair's flows within ±60 s (0.969; 1,236 training rows removed per test row on average). Here the
  near-copies are not only adjacent in time: flows of a host pair and sub-attack repeat throughout the capture, so
  the random split is interpolation even beyond a minute.
- **Edge:** 1-NN binary 1.000 and multiclass 0.926, above the CNN on both.
- On the blocked/chronological CIC splits, 1-NN is at or below the CNN (time-blocked 0.749 vs 0.760).

## 5. CIC per-event operating point and the calibration unit (R7 M2/M3, R1 M2, R1 M5(b))

Code `r3_events.py`; `out/r3/events_units.csv`, `out/r3/events_calibration_unit.csv`; table `S_events.tex`.
Attested binary releases, registered τ, FPR and TPR in every unit; intervals by cluster bootstrap (B = 2,000; CIC
benign = device, 38 clusters; attack = device × run; X-IIoTID host pair × sub-attack × hour).

| dataset | unit | FPR [95 % cluster CI] | TPR [95 % cluster CI] | alarms / site-hour [CI] |
|---|---|---|---|---|
| CIC | per vector (registered) | 0.0083 [0.0017, 0.0157] | **0.959** [0.947, 0.970] | 1,136 [228, 2,144] |
| CIC | per event, clean | 0.0050 [0.0011, 0.0100] | 0.957 [0.944, 0.968] | 682 [152, 1,371] |
| CIC | ambiguous rows only | 0.0004 [0.0000, 0.0012] | 0.012 [0.006, 0.020] | — |
| CIC | incl. ambiguous, w = 0.2 | 0.0020 [0.0005, 0.0040] | **0.822** [0.801, 0.841] | 279 [66, 547] |
| CIC | incl. ambiguous, w = 1 | 0.0009 [0.0002, 0.0019] | 0.526 [0.491, 0.564] | 120 [25, 262] |
| X-IIoTID | per vector (registered) | 0.0098 [0.0077, 0.0123] | 0.960 [0.909, 0.981] | 17 [13, 21] |
| X-IIoTID | per event, clean | 0.0099 [0.0076, 0.0124] | 0.962 [0.917, 0.982] | 17 [13, 21] |
| X-IIoTID | test-period stream | 0.0370 [0.0322, 0.0424] | 0.975 [0.937, 0.988] | 62 [54, 71] |
| X-IIoTID | incl. ambiguous, w = 0.2 | 0.0535 [0.0432, 0.0659] | 0.947 [0.887, 0.974] | 90 [73, 111] |
| X-IIoTID | incl. ambiguous, w = 1 | 0.1927 [0.1570, 0.2341] | 0.892 [0.775, 0.954] | 325 [265, 395] |

- **CIC TPR alongside FPR:** counting the removed conflict (mostly empty) windows at w = 0.2, FPR falls from 0.0083
  to 0.0020 and **TPR falls from 0.959 to 0.822**; at w = 1 TPR is 0.526. The 13,031 attack windows in conflict
  vectors are detected at 1.2 % (12,743 of them are irreducible errors: identical to benign windows;
  `out/threshold.json`).
- **Alarms per site-hour at the 1 % target** (136,800 benign windows per site-hour = 38 devices × 3,600): exactly
  1 % would be 1,368/h; the achieved validation per-vector FPR 0.00988 gives 1,351/h; the test per-vector FPR gives
  1,136/h [228, 2,144]. The device-clustered interval is wide because false alarms concentrate on few of the 38
  benign devices.
- **Unit of τ calibration.** τ was set at 1 % FPR on **unique validation vectors** (frozen rule). On CIC the same τ
  gives a per-event validation FPR of 0.0048 (half the target), because benign vectors with high multiplicity score
  low. Calibrating on validation raw events (each vector weighted by its multiplicity; validation data only) moves
  τ from 0.833 to 0.171 and gives test per-vector FPR 0.0146, per-event 0.0079 [0.0015, 0.0181], TPR 0.962;
  incl. ambiguous (w = 0.2) FPR 0.0031, TPR 0.826. On X-IIoTID the unit barely matters (τ −2.337 → −2.166; test
  per-event FPR 0.0099 → 0.0096), so the 3.7–5.4 % per-event false alarms of the X-IIoTID release come from benign
  rows of removed conflict vectors (alarmed at 91 %) and from recurring vectors in the test period, not from the
  calibration unit. Conflict vectors belong to no split, so a calibration that includes them cannot be done from
  validation data under the frozen audit.

## 6. RF tie-vote threshold (R1 M5(c), TRIAGE E2)

Code `r3_rf_ties.py`; `out/r3/rf_ties_runs.csv`, `out/r3/rf_ties_summary.csv`; table `S_rfties.tex`. Rule chosen
(pre-stated): **randomised tie-breaking** at the registered τ, with probability q chosen on validation so that the
validation FPR is exactly 1 %; test metrics from expected counts. The inclusive rule (s ≥ τ) is the other bound.
(A τ taken as a quantile of unique scores was not used: it is not an FPR-calibrated rule.)

| split | tied at τ (val/test Normal) | argmax FPR val → test | test FPR strict / randomised / inclusive | RF macro-F1 strict → randomised | CNN | ROC-AUC RF / CNN |
|---|---|---|---|---|---|---|
| CIC per-class chrono | 0.004 / 0.011 | 0.471 → 0.515 | 0.088 / 0.094 / 0.099 | 0.8945 → 0.8934 | 0.9427 | 0.974 / 0.982 |
| CIC time-blocked | 0.003 / 0.008 | 0.322 → 0.514 | 0.287 / 0.292 / 0.295 | 0.8356 → 0.8342 | 0.9374 | 0.961 / 0.979 |
| CIC device-blocked | 0.009 / 0.005 | 0.832 → 0.332 | 0.014 / 0.018 / 0.020 | 0.8349 → 0.8432 | 0.7955 | 0.970 / 0.923 |
| Edge 8-class | **0.994 / 0.994** | 0.000 → 0.000 | **0.006 / 0.010** / 1.000 | **0.9946 → 0.9909** | 0.9911 | 1.000 / 1.000 |
| other 4 splits | ≤ 0.003 | ≤ 0.010 | change ≤ 0.002 | change ≤ 0.001 | | |

Findings:
1. **On the chronological CIC splits the RF's failure is not a tie artefact.** At most 1.1 % of test benign
   windows tie at τ; any tie rule moves the test FPR by ≤ 0.011 (0.287 → 0.295 at most). The cause is a shift of the
   RF's benign scores: half the benign test windows already get a majority attack vote (argmax FPR 0.51; validation
   0.32–0.47), and the RF's threshold-free ROC-AUC is also below the CNN's (−0.0086 and −0.0178, Welch-Holm 0.037 and
   0.021, §1.1). The three "CNN better than RF" contrasts survive with the tie-aware rule (Δ −0.049, −0.103, −0.064).
   They are genuine RF weaknesses under within-run time shift on this capture — not evidence for the CNN in general:
   XGBoost does not differ resolvably from the CNN on the same splits (Δ −0.025 to +0.019, all unresolved).
2. **On Edge 8-class the tie decides the result.** 99.4 % of benign rows have zero attack votes and sit exactly at
   τ = log(1e-6); the strict rule alarms on none of them (FPR 0.006, below target), the randomised rule on 0.42 %
   of them (FPR 0.0102). RF's binary advantage over the CNN (+0.0035, Holm-significant in round 2) becomes −0.0003
   and the contrast is now TOST-equivalent.
3. **Recommendation:** report RF with the tie-aware rule (done in every round-3 table); keep RF in the
   threshold-based contrasts; describe the chronological-CIC RF deficit as score shift, not as an artefact.

## 7. Supplement tables and main-text paragraph

LaTeX (booktabs; `S_detection` and both per-class tables use `\resizebox`, so the supplement needs `graphicx`);
compiled together in IEEEtran without errors or overfull boxes:

| file | content | source CSV |
|---|---|---|
| `out/r3/S_detection.tex` | 8 splits: CNN, XGB, RF (tie-aware), MLP, 1-NN binary macro-F1; ROC-AUC CNN/XGB/RF; multiclass macro-F1 of the same + best other DL | `S_detection.csv` |
| `out/r3/S_contrasts.tex` | 48 contrasts, Δ [Welch 95 %], +/−/≈ marks (Welch-Holm, TOST-Holm) | `contrasts.csv` |
| `out/r3/S_events.tex` | release FPR + TPR in every unit with cluster CIs and alarms per site-hour | `events_units.csv` |
| `out/r3/S_perclass_cic2025.tex`, `S_perclass_xiiotid.tex` | per class: Wilson vs cluster L1 intervals, comparator, paired Δ, McNemar exact/clustered (Holm) | `perclass_clustered.csv` |
| `out/r3/S_leakage.tex` | adjacency shares (a), (b), 1-NN vs CNN/XGB, 1-NN with neighbourhood excluded | `S_leakage.csv` |
| `out/r3/S_rfties.tex` | RF tie rules and diagnostics | `rf_ties_summary.csv` |

These replace the round-2 supplement tables T1 (detection), T2 (contrasts), T3 (events) and T4 (per class) for
CIC/X-IIoTID; the round-2 Edge per-class tables (`out/r2/T4_perclass_edge8_*.tex`) can stay with a "rows assumed
independent; no clusters" note.

**Main-text paragraph (146 words; numbers from `contrasts.csv`, `leakage_adjacency.csv`, `leakage_nn1.csv`,
`events_units.csv`):**

> The registry carries six releases of a 1-D CNN (binary and multiclass on X-IIoTID, CIC IIoT 2025 and
> Edge-IIoTset), selected among five deep models by a frozen validation rule; they are test fixtures, not
> recommended detectors. Post hoc, in 48 Holm-corrected Welch contrasts over five seeds, tree ensembles lead the CNN
> in 10 (two by less than 0.01 macro-F1) and trail it in 3, an MLP trails it in 1, 6 are equivalent within 0.01
> (TOST), and 28 are unresolved. The registered CIC split is random over 1-s windows: 72.6 % of test windows have a
> same-device, same-run training window within 1 s, and a 1-nearest-neighbour lookup reaches multiclass macro-F1
> 0.895 (CNN 0.888). Counting empty windows, the CIC binary release detects 82.2 % of attack windows (95.9 % per
> unique vector); the X-IIoTID release alarms on 3.7 % of benign flows against a 1 % target.

(3.7 % = X-IIoTID test-period stream FPR, `events_units.csv`; 82.2 % = incl. ambiguous at w = 0.2.)

## 8. Claim sentences the manuscript can use

1. **Methods.** "Seeds of different model families share no random element, so model differences are tested with
   Welch's unequal-variance t-test on the five per-seed test macro-F1 values, Holm-corrected over the 48 contrasts
   {XGBoost, random forest, MLP} minus CNN × 8 splits × 2 tasks; equivalence is tested with two one-sided Welch tests
   at a margin of 0.01 macro-F1. Inference is conditional on the test set; cluster-bootstrap analyses over devices,
   capture runs and time blocks are in the supplement." [§1–2]
2. **Comparison.** "Tree ensembles are ahead of the CNN on the random CIC IIoT 2025 split (binary +0.026 to +0.029,
   multiclass +0.087 to +0.089 macro-F1), on device-blocked CIC multiclass (+0.048 to +0.063) and on Edge-IIoTset
   multiclass (+0.046 to +0.050); on the random X-IIoTID split they are ahead in binary by 0.002, which is within the
   0.01 equivalence margin. The random forest is behind the CNN on the two time-ordered CIC splits (−0.049 to −0.103);
   its benign scores shift between validation and test there. Binary results on X-IIoTID and Edge-IIoTset are
   equivalent within 0.01 across model families; the remaining 28 contrasts, including all multiclass contrasts on
   the time-ordered splits, are not resolved by five seeds." [§1.1, §2, §6]
3. **Shift (replaces "no family dominates").** "Under the time-ordered and device-blocked splits we can neither show
   that one family is better nor that the families are equivalent, except that the random forest trails on the
   time-ordered CIC splits." [§2]
4. **Per class, CIC.** "The CIC binary release detects 0.648 of bruteforce windows (95 % cluster-bootstrap interval
   over its 8 device-runs 0.42–0.95), against 0.988 for XGBoost. Paired cluster-bootstrap intervals of the difference
   exclude zero for six of seven attack classes; a clustered McNemar test with Holm correction confirms the difference
   for four (DDoS, DoS, MitM, reconnaissance)." [§3.1]
5. **Per class, X-IIoTID.** "The X-IIoTID binary release and the validation-chosen MLP do not differ on any class;
   crypto-ransomware's 60 test rows come from one session, so its interval (Wilson 0.940–1.000) treats one
   session as 60 independent rows." [§3.2]
6. **Leakage.** "The registered CIC split is a random split of 1-s windows: 72.6 % of test windows have a training
   window of the same device and capture run within 1 s (94.3 % within 5 s), and a 1-nearest-neighbour lookup equals
   the CNN in multiclass macro-F1 (0.895 against 0.888). Without the training windows of the same device within ±60 s
   the lookup falls to 0.858. On X-IIoTID's random split 68.7 % of test flows have a same-host-pair, same-sub-attack
   training flow within 1 s and the lookup exceeds the CNN (0.971 against 0.915). On the chronological and blocked
   splits no test row has such a neighbour within 5 s." [§4]
7. **De-duplication scope.** "De-duplication removes exact copies only; it does not remove temporally adjacent
   near-copies, so rows of the random splits are not independent samples." [§4]
8. **CIC per-event.** "Counting the removed conflict windows (mostly empty) at weight 0.2, the CIC binary release's
   false-positive rate falls from 0.83 % to 0.20 % and its true-positive rate from 0.959 to 0.822 (0.526 if all such
   windows count)." [§5]
9. **Alarm budget.** "At the 1 % per-vector target, a 38-device CIC site produces about 1,350 false alarms per hour
   (test: 1,136, 95 % device-clustered interval 228–2,144; per raw window 682 and, counting empty windows, 279)."
   [§5]
10. **Calibration unit.** "τ was calibrated at 1 % false positives on unique validation vectors. On CIC IIoT 2025 this
    is 0.48 % per raw validation window; calibrating on raw windows would lower τ and roughly double the per-vector
    false-positive rate. On X-IIoTID the unit barely changes τ; the release's 3.7–5.4 % per-flow false alarms come
    from benign rows of label-conflict vectors that the audit removed and from recurring vectors, not from the unit."
    [§5]
11. **RF threshold.** "The random forest's votes take at most about 200 values. With randomised tie-breaking at τ,
    its macro-F1 changes by at most 0.002 except on CIC device-blocked (+0.008) and Edge-IIoTset, where 99.4 % of benign
    rows tie at τ and its binary advantage over the CNN disappears (+0.0035 → −0.0003)." [§6]

## 9. What must no longer be claimed

1. **"Tree ensembles match … the convolutional detectors"** and **"no model family dominates under distribution
   shift"** (abstract, Sec. V-C) as statements of parity. Equivalence is shown only for binary X-IIoTID and Edge
   (8 of 48); on the shifted CIC splits and X-IIoTID multiclass, nothing is resolved. Use sentences 2–3.
2. **"Differences to the CNN are paired by seed (95 % t interval, 4 degrees of freedom)"** and **"Fourteen of the
   48 contrasts survive"** as the paired-t result. The pairing is not meaningful; the primary test is Welch (14
   survivors, a different set: Edge binary RF out, CIC device-blocked multiclass RF in).
3. **"Checked with a hierarchical bootstrap over seeds and test rows"** as confirmation. The iid-row bootstrap
   (B = 500 in round 2) is anti-conservative; the clustered bootstrap removes 5 of the Welch survivors.
4. **"The CNN's advantages over the random forest on the chronological CIC splits come from the forest's tied scores
   at the calibrated threshold"** (Sec. V-C). False: at most 1.1 % of test benign rows tie; the RF's benign scores shift
   (argmax FPR 0.51) and its ROC-AUC is lower. The tie artefact is real only on Edge, where it *favoured* the RF.
5. **"For six of seven attack classes the [Wilson] intervals do not overlap"** (CIC binary). Wilson intervals ignore
   device/run clustering and non-overlap is not a test. Use sentence 4 (6 of 7 by paired cluster bootstrap, 4 of 7
   by clustered McNemar with Holm).
6. **Any Wilson interval for a class with < 5 clusters presented as precise**: X-IIoTID crypto-ransomware (1 session),
   RDOS (2), CIC web (5 device-runs, one device), CIC bruteforce (8). Edge per-class intervals assume independent
   rows and cannot be clustered.
7. **The CIC per-event FPR improvement (0.20 %) without the TPR loss (0.822).** Always report both (sentence 8).
8. **"About 1,100 alarms per site-hour"** without the unit and interval: per vector 1,136 [228, 2,144]; per raw window
   682 [152, 1,371]; incl. empty windows 279 [66, 547].
9. **"Rows are independent samples"** (protocol wording) and any reading of the random CIC / X-IIoTID / Edge splits
   as a generalisation test (sentence 6–7); **the registered CIC release metrics are interpolation numbers.**
10. **"A 1-NN lookup also matches or beats the deep models"** without qualification: it holds for multiclass on the
    random splits (CIC equal, X-IIoTID and Edge above); on CIC it depends on adjacent windows (0.858 at ±60 s); on
    the blocked splits 1-NN is at or below the CNN.
11. **The Edge binary RF-over-CNN contrast** as a result (round-2 Holm survivor): it was the tie artefact.

## 10. Files

Code (new, `posthoc/`): `r3_common.py` (paths, cluster identifiers, Welch/TOST/Holm/McNemar, LaTeX), `r3_rf_ties.py`
(§6), `r3_contrasts.py` (§1–2), `r3_perclass.py` (§3), `r3_leakage.py` (§4), `r3_events.py` (§5), `r3_tables.py`
(§7). Run order: rf_ties → contrasts; perclass, leakage, events independent; tables last. Environment:
`PYTHONPATH=<round-1 scratch site-packages>` for xgboost (only the RF/XGB score files are read; no model is fitted).

Outputs (`posthoc/out/r3/`): `PROGRESS.md` (pre-stated decisions + log), `rf_ties_runs.csv`, `rf_ties_summary.csv`,
`contrasts.csv`, `contrasts_summary.json`, `perclass_clustered.csv`, `perclass_overall_mcnemar.csv`,
`leakage_adjacency.csv`, `leakage_nn1.csv`, `events_units.csv`, `events_calibration_unit.csv`, `S_detection.csv`,
`S_leakage.csv`, the seven `S_*.tex` tables, logs `log_*.txt`.
