# POST HOC detector work, v8 (reviews/round7/TRIAGE.md A4 / A4b; R7 M1, M2, M5)

**Everything in this directory is POST HOC.** It was decided after the round-7 reviews, it is not pre-registered and
none of it is confirmatory. No v1-v7 file and nothing in posthoc/, train/, data/, uq/, manuscript/ or reviews/ was
modified; the data audit is unchanged. Nothing was registered on any chain by these scripts (harness_v8b.py is written
and NOT run; it registers and serve-checks only when the main agent says so, after the v8 freeze).

Numbers below are copied from `split_v8.json`, `detector_stream_v8.json`, `tables_v8.md` (generated from the JSON),
`exports_v8.json`, `verify_v6_v8.json` and `work/train_v8.json`. Scripts: `chain/xiiotid_netonly_v8.py`,
`chain/detector_stream_v8.py`, `chain/detector_export_v8.py`, `chain/harness_v8b.py`. Log: `PROGRESS_detector.md`.

## A4. X-IIoTID network-only release rebuilt at 25 features

**Defect (R7 M2, recomputed here).** On the v6/v7 split (33-feature dedup, then 8 columns dropped), 1,837 of 87,045
unique test vectors have a 25-feature projection that occurs in training (781 with the opposite binary label only),
and 2,498 validation vectors do. `split_v8.json: v7_comparison` reproduces R7's numbers exactly.

**Split rule (v8)** (`xiiotid_netonly_v8.py split`, desktop). Unit = every RAW row of the audit variant (820,834 rows,
including the rows of the 926 removed 33-feature conflict vectors), projected to the 25 network features (exact
identity; -0.0 = 0.0, NaN = NaN): 420,237 distinct 25-feature vectors (436,155 at 33 features).
1. Period of a raw row = its own (time, raw row) position against the FROZEN per-class cuts (as v7; the test period is
   asserted equal to posthoc/out/period_xiiotid.npy).
2. Owner of a vector = the earliest period in which it occurs; its rows in later periods are REMOVED from those splits
   (never moved into training). Feature values and periods only, no label.
3. Training set: one row per train-owned vector; vectors whose TRAIN rows carry both binary labels dropped.
4. Validation set: one row per val-owned vector; vectors whose VAL rows carry both binary labels dropped.
5. Test: every raw test-period row of a test-owned vector; NO label-based cleaning (test labels never used).

| | train | validation | test |
|---|---|---|---|
| period raw rows | 527,642 | 148,815 | 144,377 |
| raw rows removed (vector in an earlier split) | - | 61,046 | 53,364 |
| vectors removed (vector in an earlier split) | - | 13,498 of 97,728 | 9,867 of 92,887 |
| vectors dropped, binary label conflict | 664 (train labels) | 43 (validation labels) | none (161 test vectors carry both labels; kept, counted only) |
| set used | 252,323 vectors | 84,187 vectors | 91,013 raw rows / 83,020 vectors |

Per class (raw rows removed from val / test because the vector occurs earlier): Normal 34,439 / 23,543; RDOS 11,843 /
15,619; Reconnaissance 4,815 / 5,772; Weaponization 4,919 / 2,567; Lateral movement 4,052 / 4,635; Exfiltration 415 /
571; Tampering 397 / 439; C&C 112 / 113; crypto-ransomware 33 / 49; Exploitation 21 / 56 (full table in split_v8.json).
195 train and 12 val vectors carry several ATTACK classes (binary-consistent; label = first occurrence).
**Check: 0 vectors shared by any two splits; 0 test vectors occur in ANY train- or val-period raw row.**

Residual dependences (stated): the per-class cut positions are those of the frozen split, which was built after the
audit's 33-feature dedup / conflict removal over all rows (all labels); a per-class chronological split places every
row, test rows included, by its own class label (inherent to that design).

**Training** (s28 CPU, ~/dacl_env python 3.10.12, torch 2.6.0+cu124, 4 threads, load ~5-10 from other users; the
s28 train/ code is byte-identical to the desktop's): train/train_run.py unchanged, cnn cfg 0 ({c: 16, cap_index 0,
lr 1e-3}), frozen PROTOCOL_P4 budget, seeds 0-4. Validation macro-F1 0.98044 / 0.97943 / 0.97990 / 0.97538 / 0.97908;
**export seed 1** (median rule). Every run's validation pass re-scored bitwise equal to its val_logits.npz. Weights
sha256 of the release: e992a2270fbb7e51bc65cfe5fc8a8856170655101e87c02576425cd9eb4cc48e.

**Tau (frozen rule) on the raw validation stream** (79,906 Normal raw rows: 45,467 of val-owned vectors + 34,439
recurrences of train-owned vectors, as the gateway sees them; k = 79,108; 798 above): **tau = -0.4589226543903351,
float32 0xbeeaf7e9** (the run's own per-vector tau -0.2714998 = 0xbe8b0206 gives 0.586 % on the validation stream).

### Test results (export seed 1)

"Raw test stream" = all 144,377 test-period rows (v7-comparable; 53,364 of them are recurrences of train/val vectors).
"Split-clean stream" = the 91,013 test-period rows of test-owned vectors (no 25-feature vector seen in any train/val-
period row; the leakage-free unit R7 asked for). Clusters: host pair x sub-attack x clock hour (r3 L1; benign / attack
clusters 1,829 / 102 raw, 1,373 / 100 clean) and HOST PAIR ONLY (host pair x binary label; 70 / 9 raw, 60 / 7 clean).
Alarms per active testbed hour = FPR x 1,685.7 (testbed rate, not a site rate).

| release | stream | FPR % [95 % CI, L1 clusters] | [CI, host-pair clusters] | TPR [L1 CI] | [host-pair CI] | alarms / h |
|---|---|---|---|---|---|---|
| **v8** (tau 0xbeeaf7e9) | raw | 1.13 [1.00, 1.29] | [0.38, 2.35] | 0.8955 [0.7883, 0.9462] | [0.7979, 0.9986] | 19.1 |
| **v8** | **split-clean** | **1.63 [1.44, 1.85]** | **[0.67, 4.34]** | **0.8778 [0.8013, 0.9276]** | [0.8022, 0.9834] | 27.4 |
| v8 at the run's own tau 0xbe8b0206 | raw / split-clean | 0.70 / 1.00 | | 0.8946 / 0.8763 | | 11.8 / 16.9 |
| v7 release (tau 0xbf030646) | raw | 1.12 [0.97, 1.28] | [0.43, 2.82] | 0.8944 [0.7927, 0.9459] | | |
| v7 release | split-clean | 1.61 [1.39, 1.86] | [0.61, 4.99] | 0.8770 [0.8009, 0.9289] | | |

(The v7 raw-stream row reproduces DETECTOR_V7.md: 1.12 % / 0.8944. The v8 split-clean stream contains no vector of any
train/val-period row, so it is also leakage-free for the v7 release.)

**Reading.** Rebuilding the split at 25 features changed the release's operating point very little: on the same
streams v8 and v7 are within 0.02 pp FPR and 0.0012 TPR. The leakage-free stream is HARDER than the raw stream for both
(FPR 1.6 % vs 1.1 %: the recurring train vectors were easy benign rows). Host-pair clustering widens the FPR interval
about 5-fold ([0.67, 4.34] vs [1.44, 1.85] on the clean stream), confirming R7 M5 that the L1 intervals are too narrow.
Seed spread (each seed at its own stream tau): raw FPR 0.71-1.23 %, TPR 0.891-0.944; clean FPR 1.01-1.76 %, TPR
0.871-0.939.

**Per unique 25-feature test vector** (unit = distinct (test-owned vector, binary label) pair: 83,181 units, 83,020
vectors, 161 with both labels): stream tau FPR 1.64 % [1.44, 1.85] (host-pair CI [0.72, 4.53]), TPR 0.8857
[0.7837, 0.9380]; run tau FPR 1.01 %, TPR 0.8840.

**Per sub-attack** (raw test stream, stream tau; clean-stream detection in the last column):

| sub-attack | unseen in training | in validation | raw rows | detection [95 % CI] | clusters | clean rows / detection | v7 release (DETECTOR_V7) |
|---|---|---|---|---|---|---|---|
| fuzzing | yes | no | 1,313 | **0.0160 [0.0057, 0.0334]** | 14 | 1,305 / 0.0130 | 0.0038 |
| TCP Relay | yes | yes | 1,362 | 0.5999 [0.4665, 0.7949] | 13 | 1,314 / 0.6126 | 0.6755 |
| insider_malcious | yes | yes | 16,696 | 0.7120 [0.7067, 0.7177] | 9 | 14,375 / 0.7894 | 0.7106 |
| crypto-ransomware | no | yes | 109 | 0.7156 [0.4918, 1.0000] | 2 | 60 / 0.5000 | 0.2385 |
| C&C | no | yes | 568 | 0.8081 | 26 | 455 / 0.9956 | 0.8063 |
| Scanning_vulnerability | no | yes | 13,321 | 0.9014 | 2 | 7,557 / 0.8708 | 0.8929 |
| Exfiltration, RDOS, Modbus, Dictionary | no | | | 1.0000 | | | 1.0000 / 0.9998 |
| Reverse_shell / MQTT / False_data_injection | no | yes | 235 / 6,600 / 1,136 | 0.9872 / 0.9983 / 0.9938 | | | 0.9915 / 0.9995 / 0.9982 |

Unseen sub-attacks = 24.9 % of attack rows; detection 0.657 unseen vs 0.975 seen. **Fuzzing is still effectively not
detected (1.6 %).** crypto-ransomware rests on 2 clusters (interval uninformative).

**Per host pair** (raw test stream, stream tau, host pairs = Scr_IP>Des_IP category codes with >= 100 benign test rows):
24 host pairs (of 70 with benign rows); **4 above 2 % FPR: 18>2 12.38 % (1,018 rows), 7>2 7.85 % (1,708), 5>14 5.22 %
(115), 5>2 4.25 % (3,227)**; median 0.07 %; 12 at 0 %. Split-clean stream: 15 host pairs with >= 100 benign rows, 3
above 2 % (18>2 11.95 %, 5>2 10.67 %, 7>2 7.48 %), median 0.25 %. Full lists in tables_v8.md.

**Irreducible error at 25 features.** Raw test stream: 319 vectors carry both labels (1,072 rows; >= 410 rows wrong
under any rule, as v7). Split-clean stream: 161 vectors, 419 rows, >= 163 rows wrong under any rule.

### Export (`detector_export_v8.py build / verify`)

| release | export dir | manifest sha256 | tau (hex) | weights sha256 |
|---|---|---|---|---|
| X-IIoTID network-only v8 | export_xiiotid_netonly_v8_stream/ | 8c171af432493759caa5991eb3902f4cca51dde5c366a30e4fc0dd003c330819 | -0.4589227 (0xbeeaf7e9) | e992a227... |
| CIC IIoT 2025, non-empty-validation tau | export_cic2025_nonempty_v8/ | 0596a2bf7062e6a816f47c66f3c6639b0eda4d7942dabda120bc9d817f46fb43 | -0.1914298 (0xbe44062b) | 462d5844... (registered run) |

Netonly v8: v1 (written here) -> convert_v2 (X-IIoTID vocabulary; INPUT DOMAIN recomputed from the v8 training rows)
-> convert_v3 (policy + runtime document of the registered X-IIoTID release; v3 manifest a598fd9d...) -> recalibration
(threshold / alarm_rule / conversion / stream_calibration_sha256 only). Relations: relations_xiiotid_netonly_v8.json
(cab5fb8e...; the 105 v5 relations whose features are all network features, NOT re-derived on the v8 training rows;
train rows flagged 31, enforced 18). Both exports verify with formats_v3; the v6 conversion (provision_v6 +
formats_v6.verify_bundle_v6, TEST runtime id) verifies, served tau bits equal the export hex, decisions equal
score > tau, 3,000-row alarm agreement with the analysis scores 1.0 (max |score diff| 1.7e-5 / 2.3e-5: desktop torch
2.14 vs s28 torch 2.6). E2E rows: e2e_rows_xiiotid_netonly_v8.npz (100 attack + 100 benign rows of the SPLIT-CLEAN
test stream, seed 11) and e2e_rows_cic2025_nonempty.npz (registered test split, seed 11).

## A4b. CIC IIoT 2025: traffic-bearing windows, device-blocked (compute only)

EMPTY window = no packet and no log message (all 55 features 0/NaN; one removed conflict vector, score -2.410, never
alarmed at any tau here). Test stream (v7 primary assignment): 27,737 benign / 18,151 attack windows, of which
13,998 / 16,213 non-empty. Registered CIC release (random split), raw test stream, 38 benign / 1,045-1,048 attack
clusters (device x run):

| tau | all windows FPR % / TPR | **non-empty FPR % [CI] / TPR [CI]** | packet-bearing | clean-vector (R7) | alarms / site-hour (all) |
|---|---|---|---|---|---|
| v7 stream 0xbf94e39c (served v7) | 0.92 [0.30, 1.92] / 0.8386 | **1.81 [0.62, 3.57] / 0.9388 [0.9290, 0.9476]** | 1.62 / 0.9386 | 2.15 / 0.9742 | 1,253 [411, 2,628] |
| registered 0x3f55479f | 0.22 / 0.8216 | 0.43 [0.12, 0.79] / 0.9198 | 0.31 / 0.9209 | 0.50 / 0.9574 | 296 [64, 608] |
| **v8 non-empty-validation 0xbe44062b** | 0.45 [0.11, 1.01] / 0.8284 | **0.89 [0.24, 1.93] / 0.9274 [0.9161, 0.9376]** | 0.75 / 0.9285 | 1.04 / 0.9653 | 617 [154, 1,376] |

Validation (13,216 non-empty benign windows): the v7 stream tau runs at **1.90 %** on non-empty validation windows
(0.93 % on all); the v8 tau is the frozen rule on the non-empty validation windows (k = 13,085, 131 above, 0.991 %).
Non-empty TPR per class at the v8 tau: bruteforce 0.723, ddos 0.944, dos 0.973, malware 0.898, mitm 0.918, recon
0.903, web 0.989. Per unique test vector at the v8 tau: FPR 2.00 %, TPR 0.967 (v7 tau 4.42 % / 0.974).

**Device-blocked** (5 post hoc CNN runs; v7 primary window rule; 46,800 benign test windows of which 21,035 non-empty,
21,707 attack of which 19,561 non-empty):

| tau (per seed) | all windows FPR % / TPR (mean [min-max]) | non-empty FPR % / TPR | alarms / site-hour |
|---|---|---|---|
| v7 stream tau | 0.12 [0.10-0.15] / 0.627 [0.581-0.668] | **0.27 [0.21-0.33] / 0.696 [0.644-0.741]** | 165 / 182 |
| non-empty-validation tau | 0.12 [0.09-0.15] / 0.626 [0.578-0.668] | 0.27 [0.21-0.33] / 0.695 [0.641-0.741] | 165 / 181 |

Reading: on traffic-bearing windows the served v7 CIC operating point is ~1.8 % FPR, not 0.92 %; a tau set on
non-empty validation windows brings non-empty test FPR to 0.89 % at TPR 0.927 (vs 0.939). On unseen devices TPR
on non-empty windows is 0.64-0.74 and FPR 0.21-0.33 %: the calibration still does not transfer across devices, and
every split still draws benign windows from the single 1-h capture (session confound unresolved).

## Deviations and limits (all)
1. POST HOC throughout; the CIC non-empty tau was chosen AFTER the v7 test-stream numbers (and R7's) were seen.
2. Training on s28 CPU (as v6's network-only runs), not the GPU of the registered runs; shared host (load 5-10).
3. Per-class cut positions are the frozen ones (built after the 33-feature cleaning over all labels); see A4 residuals.
4. Binary-level conflicts only (the release is binary); 195 / 12 multi-attack-class train / val vectors labelled by
   their first occurrence.
5. Scoring: every unique 25-feature vector scored in ONE pass on s28 (validation-only passes bitwise equal to the
   runs'); tau and all metrics use the one-pass scores. Desktop scores differ by <= 2.3e-5 (no sampled decision flips).
6. Relations of the v8 release are the v5 relations restricted to 25 features, not re-derived on the v8 training rows.
7. Input domain recomputed from the v8 training rows (differs from the v7 export's, which used the 33-feature split).
8. Host pairs are the dataset's Scr_IP/Des_IP category codes; X-IIoTID alarms per hour use the testbed rate.
9. Not done: registration and end-to-end serve check (harness_v8b.py written, NOT run, by instruction; it also needs
   the main agent's harness_v8_common / gateway_v8 / lightclient_v8, which did not exist when it was written).
10. Not done (outside A4/A4b): leave-one-sub-attack-out, a device-blocked CIC export, re-deriving relations.

## Must not claim
- That the v8 rebuild improved detection: on the same streams v8 equals v7 within noise; fuzzing is still ~not
  detected (1.6 %).
- That the X-IIoTID L1 cluster intervals reflect site variability: host-pair clustering widens them ~5x; 4 of 24 host
  pairs exceed 2 % FPR (max 12.4 %).
- That CIC "approached 1 % FPR" on traffic: 1.81 % on non-empty windows at the served v7 tau; 0.89 % only with the
  post hoc non-empty tau; device-blocked TPR on non-empty windows 0.64-0.74.
- Any number here as pre-registered or confirmatory.
