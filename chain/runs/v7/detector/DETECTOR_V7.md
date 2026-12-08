# POST HOC detector recalibration (v7 fix round; reviews/round6/TRIAGE.md C1-C3)

**Everything in this directory is POST HOC.** It was decided after the round-6 reviews (R1 M1-M4, R7 M2-M4). Nothing
here was pre-registered, and none of it is a confirmatory result. Nothing was registered on any chain or TUF
repository: the coordinator does the registration and the end-to-end serve check. No v1-v6 file and no file in
posthoc/, train/, data/, uq/, manuscript/ or reviews/ was modified. No model was retrained.

Every number below was copied from a file produced here: `detector_stream_v7.json` (analysis),
`detector_stream_v7_irreducible.json`, `tables_v7.md` (generated from the JSON), `xiiotid_netonly_subattacks_v7.csv`,
`exports_v7.json` and `verify_v6_v7.json`.

## 1. What was done

1. **Scores in the calibration environment.** Both releases were re-scored on s28 in the environment of the run that
   produced them: `~/dacl_env`, python 3.10.12, torch 2.6.0+cu124, CPU. The network-only run used 4 threads and the
   registered CIC run 2 threads. Each split was scored separately in cache order with batch 4,096, which is how the
   run's own validation pass was done (`chain/detector_score_s28_v7.py`). For both releases the validation scores
   are **bitwise equal** to the run's `val_logits.npz`, and the frozen per-vector rule reproduces the previous tau
   exactly. The input covers every clean cache vector plus every removed label-conflict vector.
   - Network-only X-IIoTID: `chain/runs/v6/netonly_posthoc/.../seed2`, weights `15a7dc9d...`, the existing export
     seed (median rule). It was **not** retrained.
   - CIC: the registered run `train/results/runs/cic2025/binary/cnn/cfg2/seed2` on s28. Its weights `462d5844...`
     equal the v3 bundle's.
   - Batch composition matters. Scoring all vectors in one pass changed the last float bits for the CIC CNN (only
     92.9 % of validation scores bitwise equal, and the recomputed tau was off by about 1e-7). This is why scoring is
     per split.
2. **Tau on the raw validation stream** (`chain/detector_stream_v7.py analyze`). The frozen rule was applied without
   change to every raw validation-stream Normal row: no dedup, no conflict cleaning, and validation rows only (§2).
3. **Primary report on the raw test stream**, with conflict rows counted at their own raw labels, at the new and the
   previous tau. Also reported: cluster-bootstrap intervals and alarms per site-hour, per-unique-vector numbers
   (secondary), sub-attack detection for X-IIoTID, and the CIC device-blocked contrast.
4. **v3-format exports with the new tau** and matching relations files (`chain/detector_export_v7.py build`). Each
   was checked with `provision_v6.make_bundle_v6` + `formats_v6.verify_bundle_v6` (`... verify`).

Scripts (new files only): `chain/detector_score_s28_v7.py`, `chain/detector_stream_v7.py`,
`chain/detector_export_v7.py`.
Rerun order:
1. `detector_score_s28_v7.py` on s28, twice (commands in PROGRESS_detector.md).
2. `python -I detector_stream_v7.py scores` (desktop sensitivity), then `analyze`, then `tables`.
3. `python -I detector_export_v7.py build`, then `verify`.

## 2. Calibration rule and the rows used

**Rule.** This is the frozen rule of PROTOCOL_P4.md sec. 8 and `train/p4metrics.threshold_at_fpr`, unchanged:
- Score s = float32(logit[Attack] - logit[Normal]).
- tau = the k-th smallest validation Normal score, with k = ceil(0.99 (n + 1)) capped at n.
- An alarm is raised iff s > tau.
- tau is stored as the repr of the float32 value and as its float32 hex bits.

The only change is the set of rows. n counts **raw rows**, so a duplicated vector counts as often as it occurs, and
rows of removed label-conflict vectors are included at their raw label.

**X-IIoTID (network-only; per-class chronological split).**
- **Period of a row.** Each raw row is placed by its own position (time with NaN mapped to +inf, then raw row id),
  measured against the per-class cuts of the frozen split. This is the r3 period definition (`prep_extras.py`).
- **Validation period of class c.** It starts at the first occurrence of the earliest validation vector of c and ends
  before the first occurrence of the earliest test vector of c.
- **Validation period of Normal.** From (2020-02-03T01:27:59Z, raw row 185,448) to (2020-02-19T07:57:01Z, raw row
  450,378), exclusive.
- **Consistency checks.**
  - The re-derived test period equals `posthoc/out/period_xiiotid.npy` exactly (asserted).
  - All 87,045 validation vectors have their first occurrence inside the validation periods.
  - No training vector's first occurrence lies in a validation or test period.
- **Rows used.** n = 79,906 Normal raw rows:
  - 45,932 rows of clean validation vectors;
  - 32,310 recurrences of training vectors;
  - 1,664 rows of conflict vectors.

  They span 50,668 distinct vectors. sha256 of the sorted raw row ids: `530b6fc6...a598a8`.
- **Result.** k = 79,108, and 798 rows lie above tau, so the validation-stream FPR is 0.999 %.

**CIC IIoT 2025 (registered release; random split).**
- **Unit.** The raw 1-s device window, i.e. every row of the official CSV of the F_strict variant. Windows without
  packets are rows too, and the empty-window vector is one removed conflict vector.
- **Clean windows.** A window of a clean vector follows its vector's split (the frozen split).
- **Conflict windows.** Removed conflict vectors belong to no split: 89,563 of the 136,800 benign windows, mostly
  empty. They were assigned **per row** to train, val or test by the audit's own rule
  (`data/audit.stratified_assign`, 60/20/20 per raw label, permutation seed 0 = audit SEED).
- **Rows used.** n = 27,004 benign raw validation windows: 9,092 windows of clean validation vectors and 17,912
  conflict windows. sha256 of the sorted raw row ids: `26e5b280...8aed11`.
- **Result.** k = 26,735, and 251 windows lie above tau, so the validation-stream FPR is 0.929 %.
- **Seed sensitivity.** With assignment seeds 0-9, tau is **identical** for every seed, because every conflict window
  scores far below tau. The test-stream FPR ranges over 0.869-0.916 % and the TPR over 0.8373-0.8386.

**What "validation only" means here.**
- No test row and no test label enters the calibration rows or their scores.
- Two residual dependences remain, and they are stated here, not hidden:
  1. The period cuts (X-IIoTID) and the vector-level split (CIC) are those of the frozen split. That split was built
     after dedup and conflict removal over all rows, which used all labels.
  2. The CIC conflict-row assignment is stratified by the raw labels of all conflict rows, as any stratified split
     is. Tau did not move across the 10 assignment seeds.

## 3. New tau values

| release | stream tau (decimal) | float32 hex | previous tau (unique validation vectors) | previous hex |
|---|---|---|---|---|
| X-IIoTID network-only (25 features) | -0.5118144750595093 | 0xbf030646 | -0.015858396887779236 | 0xbc81e978 |
| CIC IIoT 2025 (registered, random split) | -1.163196086883545 | 0xbf94e39c | 0.8331241011619568 | 0x3f55479f |

On the validation stream, the previous taus gave an FPR of 0.584 % (X-IIoTID network-only) and 0.189 % (CIC), both
below the 1 % target.
- **Direction.** The stream rule therefore **lowers** both thresholds and raises the alarm volume. It does not reduce
  it.
- **Why.** The raw streams contain many low-scoring rows that the per-vector unit counted once or not at all:
  - X-IIoTID: recurrences of training vectors;
  - CIC: empty and other conflict windows, 66 % of the benign validation windows.

## 4. PRIMARY: raw test stream (conflict rows at their raw labels)

Intervals are 95 % cluster-bootstrap intervals (`r3_events.boot_rates`, B = 2,000, stratified by benign / attack):
- **X-IIoTID clusters:** host pair x sub-attack x clock hour.
- **CIC clusters:** device x capture run. All 38 benign devices come from a single capture run.

Alarms per site-hour:
- **CIC:** FPR x 136,800 windows per hour (38 devices x 3,600 s).
- **X-IIoTID:** FPR x 1,685.7 benign flows per active testbed hour (`posthoc/out/threshold.json`).

| release | tau | FPR % [95 % CI] | TPR [95 % CI] | alarms / site-hour [95 % CI] | benign / attack rows | clusters benign / attack |
|---|---|---|---|---|---|---|
| X-IIoTID network-only | **stream** 0xbf030646 | **1.12 [0.98, 1.27]** | **0.8944 [0.7909, 0.9449]** | **18.9 [16.5, 21.5]** | 66,666 / 77,711 | 1,829 / 102 |
| X-IIoTID network-only | previous 0xbc81e978 | 0.72 [0.62, 0.83] | 0.8938 [0.7857, 0.9464] | 12.2 [10.5, 14.0] | 66,666 / 77,711 | 1,829 / 102 |
| CIC IIoT 2025 (random) | **stream** 0xbf94e39c | **0.92 [0.29, 1.88]** | **0.8386 [0.8188, 0.8567]** | **1,253 [395, 2,575]** | 27,737 / 18,151 | 38 / 1,048 |
| CIC IIoT 2025 (random) | previous 0x3f55479f | 0.22 [0.05, 0.43] | 0.8216 [0.8012, 0.8400] | 296 [74, 588] | 27,737 / 18,151 | 38 / 1,048 |

**Composition of the test streams.**
- **X-IIoTID:** 144,377 raw rows, of which 979 are conflict rows and 48,576 are recurrences of training or validation
  vectors. Each class has its own test period, so this "stream" is not one calendar timeline.
- **CIC:** 45,888 windows, of which 20,519 are conflict windows.

**Split by row kind (point estimates).**

| release | tau | clean-vector rows: FPR % / TPR | conflict rows: FPR % / TPR |
|---|---|---|---|
| X-IIoTID network-only | stream | 1.11 / 0.8958 | 1.56 / 0.5740 (641 Normal / 338 attack rows) |
| X-IIoTID network-only | previous | 0.72 / 0.8952 | 1.56 / 0.5740 |
| CIC | stream | 2.15 / 0.9742 | 0.24 / 0.0295 (17,913 benign / 2,606 attack windows) |
| CIC | previous | 0.50 / 0.9574 | 0.06 / 0.0111 |

**CIC empty windows.**
- **Score and alarm.** The empty-window vector covers 69,185 benign and 9,674 attack windows and scores -2.410. It is
  **never** alarmed at either tau.
- **Effect on TPR.** If every conflict window is counted (r3's "w = 1"), the TPR is 0.5416 at the stream tau and
  0.5264 at the previous tau, with FPR 0.398 % and 0.088 %.
- **Per class (stream tau).** Detection on the CIC stream is bruteforce 0.601, ddos 0.891, dos 0.936, malware 0.866,
  mitm 0.879, recon 0.751 and web 0.873.

**Secondary: per unique clean test vector (the registered unit).**

| release | tau | FPR % [95 % CI] | TPR [95 % CI] |
|---|---|---|---|
| X-IIoTID network-only | stream | 1.62 [1.40, 1.87] | 0.8522 [0.7347, 0.9195] |
| X-IIoTID network-only | previous | 1.03 [0.89, 1.20] | 0.8512 [0.7349, 0.9181] |
| CIC | stream | 4.42 [1.24, 7.99] | 0.9737 [0.9654, 0.9805] |
| CIC | previous | 0.83 [0.18, 1.58] | 0.9590 [0.9462, 0.9700] |

The per-vector numbers at the previous tau reproduce the v6 network-only result exactly (FPR 0.010348, TPR 0.85116)
and the registered CIC metrics_summary (FPR 0.008305, TPR 0.959009).

**For context only (not recomputed here).** `posthoc/out/r3/events_units.csv` gives the period-stream FPR of the
33-feature registered X-IIoTID release at its registered tau as 3.70 % [3.22, 4.24]. The network-only release at its
own previous tau gives 0.72 % on the same stream.

## 5. X-IIoTID network-only: detection per sub-attack (raw test-period stream)

Unseen means absent from the training split (clean training vectors). None of the three unseen sub-attacks occurs in
the raw training period either.

| class2 | sub-attack | unseen in training | in validation split | test-stream rows | detection at stream tau [95 % CI] | at previous tau | clusters | per unique vector (stream / previous) |
|---|---|---|---|---|---|---|---|---|
| Reconnaissance | **fuzzing** | **YES** | no | 1,313 | **0.0038 [0.0000, 0.0101]** | 0.0038 | 14 | 0.0044 / 0.0044 |
| Lateral _movement | **TCP Relay** | **YES** | yes | 1,362 | **0.6755 [0.5607, 0.8375]** | 0.6718 | 13 | 0.6913 / 0.6875 |
| Weaponization | **insider_malcious** | **YES** | yes | 16,696 | **0.7106 [0.7045, 0.7163]** | 0.7105 | 9 | 0.6384 / 0.6382 |
| C&C | C&C | no | yes | 568 | 0.8063 [0.7778, 0.8318] | 0.7993 | 26 | 0.9934 / 0.9846 |
| Exfiltration | Exfiltration | no | yes | 4,682 | 0.9998 [0.9995, 1.0000] | 0.9998 | 5 | 0.9998 / 0.9998 |
| Exploitation | Reverse_shell | no | yes | 235 | 0.9915 [0.9718, 1.0000] | 0.9872 | 7 | 0.9886 / 0.9829 |
| Lateral _movement | MQTT_cloud_broker_subscription | no | yes | 6,600 | 0.9995 [0.9981, 1.0000] | 0.9992 | 6 | 0.9985 / 0.9975 |
| Lateral _movement | Modbus_register_reading | no | yes | 43 | 1.0000 | 1.0000 | 1 | 1.0000 / 1.0000 |
| RDOS | RDOS | no | yes | 30,964 | 1.0000 | 1.0000 | 2 | 1.0000 / 1.0000 |
| Reconnaissance | Scanning_vulnerability | no | yes | 13,321 | 0.8929 [0.7561, 0.9169] | 0.8911 | 2 | 0.8323 / 0.8293 |
| Tampering | False_data_injection | no | yes | 1,136 | 0.9982 [0.9939, 1.0000] | 0.9956 | 12 | 0.9971 / 0.9927 |
| Weaponization | Dictionary | no | no | 682 | 1.0000 | 1.0000 | 3 | 1.0000 / 1.0000 |
| crypto-ransomware | crypto-ransomware | no | yes | 109 | 0.2385 [0.0000, 0.4262] | 0.2110 | 2 | 0.4333 / 0.3833 |

**Unseen versus seen sub-attacks.**
- **Share.** The unseen sub-attacks (fuzzing, TCP Relay, insider_malcious) are 19,371 of the 77,711 attack rows of
  the test stream (24.9 %), so "mainly unseen" is wrong for this stream as well.
- **Detection at the stream tau.** 0.6603 on unseen rows against 0.9721 on seen rows.
- **Fuzzing.** It is effectively **not detected** (0.38 %), the same as before the recalibration. Validation contains
  no fuzzing.
- **TCP Relay and insider_malcious.** Both appear in validation but not in training.
- **Per class2** (stream / previous tau): C&C 0.806 / 0.799, Lateral movement 0.944 / 0.944, Reconnaissance
  0.813 / 0.812, Weaponization 0.722 / 0.722, crypto-ransomware 0.239 / 0.211 (109 rows, 2 clusters).
- **Insider attacks and the binary score.** The binary release cannot separate Weaponization from Exfiltration. The
  R1 finding that insider_malcious is predicted as Exfiltration concerns the multiclass release, which was not
  analysed here.

**Irreducible error of the 25-feature representation** (`detector_stream_v7_irreducible.json`).
- 1,938 distinct 25-feature vectors carry both binary labels over all raw rows; they cover 21,674 raw rows.
- On the test stream, 3,153 rows fall in such vectors (1,176 Normal, 1,977 attack).
- At least 410 test-stream rows are wrong under **any** decision rule on these features.

## 6. CIC: device-blocked (post hoc split, 5 CNN runs) next to random

**Sources.** The device-blocked runs are those of `posthoc/cic_splits.py` / `runs_long.csv` (key `cic2025_dev`). Their
existing scores of every cache vector and conflict vector are in `posthoc/s28r2/fetched/allrows/cic2025_dev/binary/cnn`.
No retraining and no new scoring was done for them.

**Device-blocked raw stream.**
- **Primary rule.** Every raw window follows the split of its **own** (raw label, device) group in split_dev, so a
  window of a test device is in the test stream. The web class has 1 device and is split chronologically, so its
  windows are placed by their own position against the web cuts.
- **Sensitivity rule.** Clean windows follow their vector's split. 3,760 clean windows differ between the two rules.
- **Benign windows.** Validation has 25,200 benign windows from 7 devices (17,069 of them conflict windows). Test has
  46,800 benign windows from 13 devices (35,447 conflict).
- **Tau per seed.** The stream tau is calibrated per seed on the device-blocked validation stream, and the
  validation-stream FPR at it is 0.97-1.00 %.

| split | unit | tau | macro-F1 | FPR % | TPR | alarms / site-hour |
|---|---|---|---|---|---|---|
| random (5 seeds, runs_long) | per unique vector | own (vector) | 0.9572 (sd 0.0036) | 0.87 | 0.9610 | |
| random (registered release, seed 2) | raw test stream | stream | | 0.92 [0.29, 1.88] | 0.8386 [0.8188, 0.8567] | 1,253 [395, 2,575] |
| random (registered release, seed 2) | raw test stream | own (vector) | | 0.22 [0.05, 0.43] | 0.8216 [0.8012, 0.8400] | 296 [74, 588] |
| device-blocked (5 seeds, runs_long) | per unique vector | own (vector) | 0.7955 (sd 0.0386) | 1.04 | 0.7708 (0.6975-0.8212) | |
| device-blocked (5 seeds, mean [min-max]) | raw test stream | stream (per seed) | | 0.12 [0.10-0.15] | 0.6273 [0.5806-0.6677] | 165 [132-205] |
| device-blocked (5 seeds, mean [min-max]) | raw test stream | own (vector) | | 0.11 [0.09-0.15] | 0.6223 [0.5593-0.6670] | 154 [129-199] |

**Per seed** (device-blocked, raw test stream at the per-seed stream tau, 95 % cluster-bootstrap CI). The last column
is the per-vector FPR % / TPR at the run's own tau, which reproduces runs_long exactly.

| seed | own tau | stream tau | FPR % [CI] | TPR [CI] | alarms / site-hour | per vector at own tau |
|---|---|---|---|---|---|---|
| 0 | 6.7971 | 6.7386 | 0.11 [0.00, 0.32] | 0.6188 [0.5634, 0.6719] | 146 | 0.99 / 0.7670 |
| 1 | 5.0871 | 5.0529 | 0.15 [0.00, 0.44] | 0.6677 [0.6098, 0.7206] | 205 | 1.34 / 0.8212 |
| 2 | 3.8207 | 3.7778 | 0.15 [0.01, 0.39] | 0.6643 [0.6052, 0.7151] | 199 | 1.05 / 0.8197 |
| 3 | 7.8778 | 7.8284 | 0.10 [0.00, 0.29] | 0.6053 [0.5520, 0.6563] | 132 | 0.87 / 0.7485 |
| 4 | 8.5475 | 8.0915 | 0.11 [0.00, 0.32] | 0.5806 [0.5281, 0.6352] | 146 | 0.95 / 0.6975 |

**Per class (seed 2, stream tau).** Detection on unseen devices is bruteforce 0.507, ddos 0.849, dos 0.934, malware
0.378, mitm 0.279, recon 0.658 and web 0.193. The random split's figures are in §4.

**Sensitivity (vector-follow rule).** At the stream tau, the device-blocked stream gives FPR 0.127 % (0.101-0.157)
and TPR 0.641 (0.595-0.681).

**Reading.**
- **TPR on unseen devices.** On devices never seen for a class, the CNN family detects about 0.58-0.67 of raw attack
  windows, against 0.84 on the random split.
- **Test FPR below the validation figure.** The device-blocked test FPR at the stream tau (0.10-0.15 %) is far below
  its validation-stream value (about 1 %). The 13 test devices differ from the 7 validation devices: their benign
  windows are 76 % conflict (mostly empty) windows, against 68 % in validation. Device heterogeneity is therefore
  large, and 7 validation devices calibrate poorly.
- **Session confound.** All benign windows in every split come from the single 1-h benign capture, so none of these
  splits removes the session confound (R1 M4a, R7 M3).
- **Tau reproduction.** For seeds 0 and 1, the existing allrows scores do not reproduce the runs' own tau bit for bit
  (they were scored in one pass over all vectors). The per-vector test metrics at the runs' own tau do reproduce
  runs_long exactly.

## 7. Exports with the new tau (v3 format) and relations

| release | export directory | manifest sha256 | source manifest (v3) |
|---|---|---|---|
| X-IIoTID network-only | `chain/runs/v7/detector/export_xiiotid_netonly_stream/` | dc694423dd2fe1b223834772ca7d515927467c2cfaa42404e3ba18df39960e20 | 449576a5... (built here, previous tau) |
| CIC IIoT 2025 | `chain/runs/v7/detector/export_cic2025_stream/` | a363693762091f79a99647f32954dd43ce93686781b137f656f9eeaa7c4424d8 | d75cbb53... (`runs/v3/bundles/cic2025/export__ss`) |

**What changed in the manifest.** Only four manifest keys changed, all checked in `exports_v7.json`:
- **threshold:**
  - new tau repr and float32 hex;
  - `calibrated_on` = "POST HOC (v7): raw validation stream ...";
  - the rule text, n and k;
  - the previous values under `threshold.previous`.
- **alarm_rule.tau_f32_hex.**
- **conversion:**
  - `by` = paper4/chain/detector_export_v7.py;
  - `from` = "p4-model-manifest/3 <source sha256>";
  - a note stating the POST HOC stream recalibration and that metrics_summary.json is the run's record at the
    previous tau.
- **stream_calibration_sha256.** This is the hash of the new file `stream_calibration.json`, which holds:
  - the rows used (definition, n, k, composition, sha256 of the sorted raw row ids, the validation period of Normal for
    X-IIoTID);
  - the score environment;
  - the previous tau;
  - the test-stream report.

**What stayed the same.** Weights, feature schema, preprocessing, vocabulary, input domain, runtime.json, split.json,
metrics_summary.json and code/ are byte-identical to the source. The manifest is canonical JSON, and
`formats_v3.verify_bundle_v3` passes on both.

**How the network-only export was built.** No v3 export existed for it, so `build/` holds the chain of steps used for
the official releases:
1. A v1-format export of the seed-2 run (manifest 'p4-model-manifest/1'; f68893c3...). It was written by
   detector_export_v7.py because `export_artifact.export_one` needs a test_metrics.json, which the run does not have.
   The test block of its metrics_summary is the v6 headline.
2. `convert_v2.convert`. The vocabulary is that of the X-IIoTID release. The input domain is the 25 features'
   training min/max, which equals a recomputation from the training rows (asserted).
3. `convert_v3.make_bundle`, with the registered X-IIoTID release's policy and runtime.json. The result is
   `build/xiiotid_netonly_v3` (449576a5..., at the previous tau).
4. The recalibration step.

model_id is unchanged (`p4/xiiotid_netonly/binary/cnn/cfg0/seed2/15a7dc9daf7b4aee` and
`p4/cic2025/binary/cnn/cfg2/seed2/462d58443de27f4c`). Two releases (the previous-tau and stream-tau versions) therefore
share a model_id and differ in manifest hash.

**Relations files.**
- **`relations_cic2025.json`.** A byte-identical copy of `chain/runs/v5/relations_cic2025.json` (sha256
  e794d6ab...). The schema is unchanged.
- **`relations_xiiotid_netonly.json`** (sha256 b939caae...). It keeps the 105 of the 162 relations of
  `runs/v5/relations_xiiotid.json` whose features all exist in the 25-feature schema: 21 semantic and 84 empirical.
- **Removed relations.** 57 were removed: 56 empirical relations that each use one host-log feature, and the single
  structural relation "NaN pattern seen in training", which spans all 8 host-log features.
- **Consequence.** The network-only release has **no structural (NaN-pattern) relation**. Its enforced set is the 21
  semantic relations.
- **Training rows flagged.** These were recomputed on the training rows: 32 with all kept relations and 18 with the
  enforced ones. The removed ids and the source counts are recorded in the file's `v7_posthoc_filter` block.
- **Re-deriving a 25-feature NaN-pattern relation** would be a new derivation (`consistency_v5.derive` on a
  network-only key). It was not done.

**v6 conversion check** (`verify_v6_v7.json`). The call was `provision_v6.make_bundle_v6(export, dst, ["0"*64],
relations)` followed by `formats_v6.verify_bundle_v6(dst, "0"*64, model_code)`.
- **Inputs.**
  - model_code is the sha256 of `runs/v3/bundles/xiiotid/export__ss/code/{p4common,p4data,p4models}.py`, imported
    from that directory.
  - The runtime id "0"*64 is a TEST id, as for harness_v6_common's warm-up bundle; it is not a real runtime.
- **Results.**
  - Both verify ("ok") and the integrity compare gives no difference.
  - The served tau bits equal the export's hex: 0xbf030646 and 0xbf94e39c.
  - On 3,000 sampled cache rows, the decisions equal score > tau and agree 100 % with the analysis scores. The desktop
    scores differ by at most 2.3e-5, which is the numeric-environment effect.
- **Model code.**
  - The model code of the network-only training (s28 train/ files) is **identical** to the three files in
    `export__ss/code` (all True).
  - The CIC export's code/ files have the same three sha256 values.
- **Extractors.**
  - For X-IIoTID, the X-IIoTID extractor descriptor of provision_v6 was used, with the 25 names.
  - For CIC, `extractor_cic()` in detector_export_v7.py is a **verification-only** descriptor, because provision_v6
    has none for CIC. The coordinator must decide the bound CIC descriptor.
- **Output directories.** The v6 bundles in `verify_v6/` are verification artefacts only (test runtime id); do not
  register them.

## 8. Choices and deviations (all of them)

1. **POST HOC.** Tau, the evaluation unit and the exports were decided after the round-6 reviews.
2. **Score environment.** Scores come from s28 / dacl_env (torch 2.6.0), per split, with batch 4,096.
   - Desktop scores (torch 2.14) differ by up to 2.1e-5 (X-IIoTID) and the old post hoc `art_scores` (CIC) by up to
     3.8e-5. Either would give a stream tau a few float32 ulps away: X-IIoTID 0xbf030650 against 0xbf030646, CIC
     0xbf94e39e against 0xbf94e39c.
   - No test-stream decision flipped in either case.
   - A gateway that runs another torch or CPU computes slightly different scores. Tau is bit-exact, but the score is
     not.
3. **X-IIoTID periods.** These are the r3 definitions: own (time, raw row) position against per-class cuts, with
   timestamps missing mapped to +inf. Only the Normal period matters for tau.
4. **CIC conflict windows (random split)** were assigned per row with the audit's stratified rule, seed 0, and seeds
   1-9 were run as a sensitivity. The alternative is r3's fractional weight w = 0.2. With row assignment the frozen
   k-th-score rule could be kept unchanged, and it gives disjoint validation and test streams.
5. **CIC device-blocked.** Each raw window was assigned by its own (label, device) group, with the vector-follow rule
   as a sensitivity. These are contrast numbers only. That release was **not** exported, because the five runs exist
   only as post hoc runs and no export seed was defined for them.
6. **Clusters** are the r3 definitions. CIC benign has only 38 clusters (devices) from 1 capture run. X-IIoTID attack
   intervals rest on 102 clusters, and several sub-attacks rest on 1-14 clusters (column "clusters" in §5), so those
   intervals are fragile.
7. **Alarms per site-hour for X-IIoTID** use 1,685.7 benign flows per *active testbed hour* (r1 threshold.json). This
   is a testbed rate, not a site rate.
8. **The network-only v1 manifest** was written by this script, not by `train/export_artifact.py`, and its metrics
   test block is the v6 headline (stated in the manifest's `post_hoc` field). It is not an official v1 release.
9. **model_id** was not changed (§7).
10. **Relations:** the network-only release has no structural relation (§7).

## 9. What could not be done / open points

- **Detection gaps the recalibration cannot fix.**
  - **Fuzzing.** Changing tau makes no difference: detection is 0.0038 at both the stream tau and the previous tau
    (a threshold low enough to catch fuzzing was not studied).
  - **Empty-window attacks.** The CIC empty-window attack windows (9,674) are alarmed at neither tau, and no threshold
    can separate them from the 69,185 benign empty windows.
- **The 1 % target in site units.** For CIC, "1 % of raw windows" at a 38-device site means about 1,368 alarms per
  hour by construction. A deployable operating point would have to be stated in alarms per site-hour. A target near
  1 per hour (an FPR of about 7e-6) cannot be calibrated with 27,004 benign validation windows, so it was not
  attempted.
- **Session confound.** No split separates the CIC benign capture session from the attack sessions. This would need
  benign windows from another session, which do not exist in the release.
- **No device-blocked export.** A device-blocked CIC export was not produced (deviation 5). Producing one would require
  choosing an export seed and the coordinator's decision; there are no new training runs.

## 10. Must NOT claim

- That the stream recalibration lowers false alarms. It **raises** them for both releases:
  - X-IIoTID network-only: 12.2 to 18.9 per active hour, FPR 0.72 % to 1.12 %;
  - CIC: 296 to 1,253 per site-hour, FPR 0.22 % to 0.92 %.

  The previous taus were already *below* 1 % on the raw stream, so the recalibration moves the release **to** the
  stated target. It is not a fix for alarm volume.
- That the X-IIoTID TPR gain from recalibration is material: 0.8938 to 0.8944, within the interval.
- That "1,136 alarms per site-hour" is the stream behaviour of the registered CIC tau. That figure is per-vector FPR x
  136,800. On the raw stream the registered tau gives 296 [74, 588] per site-hour, and the stream tau gives
  1,253 [395, 2,575].
- That the CIC stream tau meets 1 % FPR on new devices or days.
  - Its 0.92 % is an interpolation number: random split, with validation and test windows interleaved in the same
    benign hour.
  - Device-blocked runs show test FPR 0.10-0.15 % but TPR only 0.58-0.67.
  - All benign windows come from one capture session.
- That the CIC binary result is attack detection rather than capture-session separation (audit; R1 M4, R7 M3).
- That the network-only X-IIoTID release detects all attack types:
  - fuzzing 0.38 %;
  - crypto-ransomware 0.24 [0.00, 0.43] (2 clusters);
  - TCP Relay 0.68 [0.56, 0.84];
  - insider_malcious 0.71 [0.70, 0.72], from 9 clusters only.
- That the test set "mainly" tests unseen sub-attacks: they are 24.9 % of attack rows on the stream.
- That validation saw none of the unseen material. Validation contains TCP Relay and insider_malcious rows (not
  fuzzing), and training contains none of them.
- That tau was calibrated without any dependence on the label cleaning. The calibration rows are raw and
  validation-only, but the period cuts / vector-level split come from the frozen, cleaned split (§2).
- That the X-IIoTID stream is one calendar timeline (each class has its own test period), or that it is free of
  memorised rows (48,576 of 144,377 test-stream rows recur from training or validation vectors).
- That the exported tau holds bit-for-bit decisions on any gateway: scores differ by up to about 2e-5 across torch / CPU
  builds (§8.2).
- That these exports are registered or served. They are not: registration and the serve check are the coordinator's.
  The `verify_v6/` bundles use a test runtime id.
- That the network-only release carries the same consistency relations as the 33-feature release. 57 relations were
  removed, including the only structural (NaN-pattern) relation.
- That any of this is pre-registered or confirmatory.

## 11. Files

| file | content |
|---|---|
| `detector_stream_v7.json` | all analysis results (calibration, primary and secondary metrics, sub-attacks, CIC device-blocked, sensitivities, input hashes) |
| `detector_stream_v7_irreducible.json` | 25-feature label conflicts (X-IIoTID) |
| `tables_v7.md` | tables generated from the JSON |
| `xiiotid_netonly_subattacks_v7.csv` | per-sub-attack table |
| `exports_v7.json`, `verify_v6_v7.json` | export build record, v6 conversion / verification record |
| `export_xiiotid_netonly_stream/`, `export_cic2025_stream/` | the two v3-format exports with the stream tau |
| `relations_xiiotid_netonly.json`, `relations_cic2025.json` | relations files for the exports |
| `build/` | network-only v1 / v2 / v3 intermediate exports (v3 = previous tau) |
| `verify_v6/` | v6 bundles of the verification (test runtime id; do not register) |
| `work/` | s28 score files (`netonly_scores_s28.npz`, `cic_scores_s28.npz`), desktop scores, conflict-vector inputs, stream masks |
| `PROGRESS_detector.md` | progress log |

s28 copy: `~/certus/paper4/v7/detector/` holds the scoring script, the two conflict-vector npz files and the two score
files. No keys and no secrets were used or copied.
