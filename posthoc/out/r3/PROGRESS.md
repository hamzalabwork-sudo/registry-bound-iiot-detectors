# POSTHOC R3 progress (round-3 TRIAGE D2 + E1/E2) — all POST HOC

Started 2026-12-02 (local, KST). Frozen files untouched (PROTOCOL_P4.md, FROZEN_P4.txt, train/, earlier posthoc/out/*,
posthoc/out/r2/*). New scripts: posthoc/r3_*.py. Outputs: posthoc/out/r3/. Report: posthoc/POSTHOC_R3.md.
Environment: system Python 3.14.6 + round-1 scratch site-packages (xgboost 3.4.1, sklearn 1.9.1, numpy 2.5.3,
scipy 1.18.1, torch 2.14.1+cpu). No GPU needed (all predictions stored); s28 not used.

## Pre-stated analysis decisions (written BEFORE any r3 statistic was computed)
- Primary test for model-vs-CNN contrasts: Welch unequal-variance t-test on the 5 per-seed test macro-F1 values of
  each model (unit of replication = training run; seed i of two model families shares no random element, so no
  pairing). Inference is conditional on the fixed test set.
- Family of record: A = {XGBoost, RF, MLP} − CNN × 8 splits × 2 tasks = 48 contrasts, Holm step-down at 0.05.
  Family B (112, all seven alternatives) reported as secondary. ROC-AUC: separate family of 24 (binary only).
- Equivalence: TOST (two one-sided Welch t-tests), margin delta = 0.01 macro-F1, alpha = 0.05 each side
  (equivalent to the 90 % Welch CI lying inside [-0.01, +0.01]). Holm over the same 48 for the TOST p-values.
  Sensitivity margins 0.005 and 0.02 reported but not used for claims.
  Why 0.01: (i) it is one point of macro-F1, the resolution at which the manuscript reports and rounds results;
  (ii) it is of the order of the CNN's seed sd on the stable splits (0.003-0.016), so smaller margins cannot be
  established with 5 seeds; (iii) differences < 0.01 macro-F1 are below the shifts caused by evaluation-unit choices
  shown in round 2 (per vector vs per event), so they are not operationally meaningful.
- Secondary interval methods: hierarchical bootstrap (seeds of each model resampled independently, then test rows)
  with B = 2,000 (i.i.d. rows) and a clustered variant (clusters resampled instead of rows; CIC: device x capture run;
  X-IIoTID: see leakage script), percentile 95 %.
- RF threshold: tie-aware rule = randomised tie-breaking at tau so the validation FPR equals the 1 % target exactly
  (alarm if s > tau; alarm with prob q if s == tau); expected confusion counts used (no random draw); the inclusive
  rule (s >= tau) reported as the other bound.

## Log
- 00:00 rf_ties xiiotid done
- 00:00 rf_ties xiiotid_random done
- 00:00 rf_ties cic2025 done
- 00:00 rf_ties cic2025_time done
- 00:00 rf_ties cic2025_tblock done
- 00:00 rf_ties cic2025_dev done
- 00:00 rf_ties edge8 done
- 00:00 rf_ties edge8_noseq done
- RESULT rf_ties (out/r3/rf_ties_summary.csv): on cic2025_time / cic2025_tblock the tie-aware (randomised) rule moves
  RF test FPR 0.088->0.094 / 0.287->0.292 and macro-F1 by <= 0.0014: NOT a tie artefact; RF benign scores shift
  (val argmax FPR 0.47/0.32 -> test 0.52/0.51) and RF ROC-AUC is below the CNN's (0.974 vs 0.983; 0.961 vs 0.979).
  On edge8 99.4 % of val/test Normal rows tie at tau (zero attack votes): strict FPR 0.006 (below target),
  randomised 0.0102, macro-F1 0.9946 -> 0.9909 (CNN 0.9911). Earlier "RF tie artefact" explanation must change.
- 00:02 contrasts xiiotid binary done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:02 contrasts xiiotid multiclass done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:02 contrasts xiiotid_random binary done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:02 contrasts xiiotid_random multiclass done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:02 contrasts cic2025 binary done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:02 contrasts cic2025 multiclass done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:02 contrasts cic2025_time binary done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:02 contrasts cic2025_time multiclass done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:02 contrasts cic2025_tblock binary done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:02 contrasts cic2025_tblock multiclass done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:02 contrasts cic2025_dev binary done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:02 contrasts cic2025_dev multiclass done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:02 contrasts edge8 binary done (bootstrap variants: ['iid'])
- 00:02 contrasts edge8 multiclass done (bootstrap variants: ['iid'])
- 00:02 contrasts edge8_noseq binary done (bootstrap variants: ['iid'])
- 00:02 contrasts edge8_noseq multiclass done (bootstrap variants: ['iid'])
- 00:02 contrasts done: Welch-Holm A48 14, paired 13, TOST0.01 8
- 00:02 leakage adjacency xiiotid: a 0.000/0.000, b 0.000/0.000, c 0.000/0.000
- 00:02 leakage adjacency xiiotid_random: a 0.687/0.765, b 0.687/0.765, c 0.801/0.919
- 00:04 perclass xiiotid/binary done (10 items; clusters: L1/L2)
- 00:04 perclass xiiotid/multiclass done (20 items; clusters: L1/L2)
- 00:04 perclass edge8/binary done (8 items; clusters: none)
- 00:04 perclass edge8/multiclass done (16 items; clusters: none)
- 00:04 perclass cic2025/binary done (8 items; clusters: L1/L2)
- 00:04 perclass cic2025/multiclass done (16 items; clusters: L1/L2)
- 00:04 leakage nn1 xiiotid_random excl=None: multi 0.9714 bin 0.9942 (nn_probe.json 0.9714113869012753, 0.9942439777119481); excluded/test row 0.0
- 00:05 events cic2025: tau 0.8331, tau_event 0.1711
- 00:05 events xiiotid: tau -2.3370, tau_event -2.1660
- 00:05 contrasts xiiotid binary done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:06 contrasts xiiotid multiclass done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:06 leakage nn1 xiiotid_random excl=5.0: multi 0.9702 bin 0.9941 (nn_probe.json 0.9714113869012753, 0.9942439777119481); excluded/test row 144.7
- 00:06 contrasts xiiotid_random binary done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:06 contrasts xiiotid_random multiclass done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:06 contrasts cic2025 binary done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:06 contrasts cic2025 multiclass done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:06 contrasts cic2025_time binary done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:06 contrasts cic2025_time multiclass done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:06 contrasts cic2025_tblock binary done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:06 contrasts cic2025_tblock multiclass done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:06 contrasts cic2025_dev binary done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:07 contrasts cic2025_dev multiclass done (bootstrap variants: ['iid', 'L1', 'L2'])
- 00:07 contrasts edge8 binary done (bootstrap variants: ['iid'])
- 00:07 contrasts edge8 multiclass done (bootstrap variants: ['iid'])
- 00:07 contrasts edge8_noseq binary done (bootstrap variants: ['iid'])
- 00:07 contrasts edge8_noseq multiclass done (bootstrap variants: ['iid'])
- 00:07 contrasts done: Welch-Holm A48 14, paired 13, TOST0.01 8
- RESULT contrasts (out/r3/contrasts.csv, contrasts_summary.json): family A48, Welch+Holm 14 survivors (10 tabular better
  incl. 2 by < 0.01; 4 CNN better: RF on CIC chrono bin, RF on CIC tblock bin+multi, MLP on Edge no-seq multi);
  TOST(0.01)+Holm equivalent 8 (2 of them also "significantly better by < 0.01"); 28 not resolved.
  Paired t (r2 method) 13, boot iid 22, boot L1 9, boot L2 17 (bootstrap Holm limited by B = 2,000: min p = 0.001).
- RESULT perclass (out/r3/perclass_clustered.csv): CIC bruteforce detection 0.648, Wilson [0.588, 0.704], L1 cluster
  [0.423, 0.948] (8 device-runs); paired L1 CI of release - XGB excludes 0 for 6/7 attack classes, clustered McNemar
  Holm < 0.05 for 4/7 (ddos, dos, mitm, recon).
- RESULT events (out/r3/events_units.csv): CIC release TPR per vector 0.959 -> incl. ambiguous (w=0.2) 0.822
  [0.801, 0.841], w=1 0.526; FPR per vector 0.0083 [0.0017, 0.0157] (38 benign devices) = 1,136 alarms/site-hour
  [228, 2,144]. tau calibrated on validation raw events: CIC tau 0.833 -> 0.171 (val per-event FPR at registered tau
  was 0.0048); X-IIoTID nearly unchanged (-2.337 -> -2.166).
- 00:07 leakage nn1 xiiotid_random excl=60.0: multi 0.9690 bin 0.9940 (nn_probe.json 0.9714113869012753, 0.9942439777119481); excluded/test row 1235.6
- 00:07 leakage adjacency cic2025: a 0.726/0.943, b 0.726/0.943, c 0.895/0.997
- 00:07 leakage nn1 cic2025 excl=None: multi 0.8946 bin 0.9399 (nn_probe.json 0.8946349978358896, 0.939855749349291); excluded/test row 0.0
- 00:07 leakage nn1 cic2025 excl=5.0: multi 0.8896 bin 0.9384 (nn_probe.json 0.8946349978358896, 0.939855749349291); excluded/test row 4.8
- 00:07 leakage nn1 cic2025 excl=60.0: multi 0.8584 bin 0.9324 (nn_probe.json 0.8946349978358896, 0.939855749349291); excluded/test row 35.7
- 00:07 leakage adjacency cic2025_time: a 0.000/0.000, b 0.000/0.000, c 0.000/0.000
- 00:07 leakage adjacency cic2025_tblock: a 0.000/0.000, b 0.000/0.000, c 0.000/0.000
- 00:07 leakage nn1 cic2025_tblock excl=None: multi 0.7486 bin 0.9076 (nn_probe.json 0.7485867631322778, 0.9076457793490904); excluded/test row 0.0
- 00:07 leakage nn1 cic2025_tblock excl=5.0: multi 0.7486 bin 0.9076 (nn_probe.json 0.7485867631322778, 0.9076457793490904); excluded/test row 0.0
- 00:08 leakage nn1 cic2025_tblock excl=60.0: multi 0.7450 bin 0.9072 (nn_probe.json 0.7485867631322778, 0.9076457793490904); excluded/test row 0.5
- 00:08 leakage adjacency cic2025_dev: a 0.000/0.000, b 0.000/0.000, c 0.470/0.470
- 00:08 leakage edge8: adjacency not computable (no usable time)
- 00:08 leakage edge8_noseq: adjacency not computable (no usable time)
- RESULT leakage (out/r3/leakage_adjacency.csv, leakage_nn1.csv): CIC random 72.6 % <= 1 s, 94.3 % <= 5 s (same
  device+run); X-IIoTID random 68.7 % / 76.5 %; all chrono/blocked splits 0 within 5 s. 1-NN multi CIC 0.895 ->
  0.890 (excl. +-5 s) -> 0.858 (+-60 s), CNN 0.888; X-IIoTID random 0.971 -> 0.969 (+-60 s), CNN 0.915.
- r3_tables.py: S_detection, S_contrasts, S_events, S_perclass_cic2025, S_perclass_xiiotid, S_leakage, S_rfties
  (.tex) compile in IEEEtran (booktabs + graphicx) with no errors and no overfull boxes.
- POSTHOC_R3.md written. DONE.
