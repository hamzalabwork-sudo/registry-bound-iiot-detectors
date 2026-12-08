# POST HOC detector recalibration (v7 fix round; TRIAGE C1-C3) - progress log

All work here is POST HOC. Scripts: chain/detector_stream_v7*.py (new files only). Outputs: chain/runs/v7/detector/.
No existing file modified; nothing registered on any chain.

## Log
- 2026-12-04 start: read TRIAGE C, R1, R7, r3_events/r3_common/weights/prep_extras, netonly v6, export/convert/provision v6.
- 2026-12-04T12:18:09+00:00 scores: netonly scored 436155 vectors; check {'n_cache_vectors': 435229, 'n_conflict_vectors': 926, 'val_scores_vs_run_val_logits_max_abs_diff': 1.9073486328125e-05, 'val_scores_bitwise_equal_share': 0.1808145212246539, 'tau_recomputed_from_val_vectors': -0.01585826277732849, 'tau_run': -0.015858396887779236, 'tau_bitwise_equal': False, 'torch': '2.14.1+cpu', 'host_note': 'desktop CPU (run trained on s28 CPU)'}
- 2026-12-04T12:19:38Z netonly scores: s28 (dacl_env torch 2.6.0) -> work/netonly_scores_s28.npz (val bitwise = run val_logits, old tau reproduced); desktop torch 2.14 differs <=2.1e-5 (sensitivity only). s28 dir ~/certus/paper4/v7/detector (no keys).
- 2026-12-04T12:19:39+00:00 analyze: X-IIoTID network-only
- 2026-12-04T12:19:43+00:00   tau_new -0.5118144750595093 (old -0.015858396887779236)
- 2026-12-04T12:19:43+00:00 analyze: CIC random (registered release)
- 2026-12-04T12:19:45+00:00   tau_new -1.163196325302124 (old 0.8331241011619568)
- 2026-12-04T12:19:45+00:00 analyze: CIC device-blocked (contrast)
- 2026-12-04T12:19:46+00:00 analyze: wrote detector_stream_v7.json
- 2026-12-04T12:22:23+00:00 analyze: X-IIoTID network-only
- 2026-12-04T12:22:26+00:00   tau_new -0.5118144750595093 (old -0.015858396887779236)
- 2026-12-04T12:22:26+00:00 analyze: CIC random (registered release)
- 2026-12-04T12:22:29+00:00   tau_new -1.163196086883545 (old 0.8331241011619568)
- 2026-12-04T12:22:29+00:00 analyze: CIC device-blocked (contrast)
- 2026-12-04T12:22:30+00:00 analyze: wrote detector_stream_v7.json
- 2026-12-04T12:24:45+00:00 build: exports written; netonly b9e46dd4c51ee7965199b53f051b3b19c73486bf26b3dd380a2b2e3eb8bfcb24 cic 2d178035bbbfab7215219912a7b51637ad043d223df6021f9b0c1a20e4eb4f1b
- 2026-12-04T12:24:55+00:00 verify: {"xiiotid_netonly": "ok", "cic2025": "ok"} tau bits {'xiiotid_netonly': True, 'cic2025': True}
- 2026-12-04T12:25:56+00:00 tables: wrote tables_v7.md and detector_stream_v7_irreducible.json
- 2026-12-04T12:26:13+00:00 analyze: X-IIoTID network-only
- 2026-12-04T12:26:16+00:00   tau_new -0.5118144750595093 (old -0.015858396887779236)
- 2026-12-04T12:26:16+00:00 analyze: CIC random (registered release)
- 2026-12-04T12:26:19+00:00   tau_new -1.163196086883545 (old 0.8331241011619568)
- 2026-12-04T12:26:19+00:00 analyze: CIC device-blocked (contrast)
- 2026-12-04T12:26:20+00:00 analyze: wrote detector_stream_v7.json
- 2026-12-04T12:26:23+00:00 tables: wrote tables_v7.md and detector_stream_v7_irreducible.json
- 2026-12-04T12:27:06+00:00 analyze: X-IIoTID network-only
- 2026-12-04T12:27:09+00:00   tau_new -0.5118144750595093 (old -0.015858396887779236)
- 2026-12-04T12:27:09+00:00 analyze: CIC random (registered release)
- 2026-12-04T12:27:12+00:00   tau_new -1.163196086883545 (old 0.8331241011619568)
- 2026-12-04T12:27:12+00:00 analyze: CIC device-blocked (contrast)
- 2026-12-04T12:27:13+00:00 analyze: wrote detector_stream_v7.json
- 2026-12-04T12:27:15+00:00 tables: wrote tables_v7.md and detector_stream_v7_irreducible.json
- CIC registered run re-scored on s28 (train/results/runs/cic2025/binary/cnn/cfg2/seed2, dacl_env, 2 threads, per split) -> work/cic_scores_s28.npz; val bitwise = run val_logits, registered tau reproduced. art_scores (posthoc) differ in last bits -> sensitivity only.
- device-blocked raw stream: primary = each raw window by its OWN (label, device) group (vector-follow = sensitivity).
- exports built (detector_export_v7.py build) and verified with provision_v6.make_bundle_v6 + formats_v6.verify_bundle_v6 (verify). Remaining: DETECTOR_V7.md.
- 2026-12-04T12:27:53+00:00 build: exports written; netonly dc694423dd2fe1b223834772ca7d515927467c2cfaa42404e3ba18df39960e20 cic a363693762091f79a99647f32954dd43ce93686781b137f656f9eeaa7c4424d8
- 2026-12-04T12:27:56+00:00 verify: {"xiiotid_netonly": "ok", "cic2025": "ok"} tau bits {'xiiotid_netonly': True, 'cic2025': True}
- s28 commands (reproduction): cd ~/certus/paper4/v7/detector; T=~/certus/paper4/train; B=~/certus/paper4/v6/backdoor/paper4;
  OMP_NUM_THREADS=2 MKL_NUM_THREADS=2 ~/dacl_env/bin/python -I detector_score_s28_v7.py $T $T/results/runs/cic2025/binary/cnn/cfg2/seed2 $T/cache/cic_iiot2025__F_strict.npz conflict_cic2025.npz cic_scores_s28.npz split_random 2
  ~/dacl_env/bin/python -I detector_score_s28_v7.py $B/train $B/chain/runs/v6/netonly_posthoc/runs/xiiotid_netonly/binary/cnn/cfg0/seed2 $B/train/cache/x_iiotid__B_noHostStats.npz conflict_xiiotid.npz netonly_scores_s28.npz split_time_per_class 4
  (score files copied back with scp -p; sha256 d6d0cb89... cic, a04a61da... netonly)
- final: analyze + tables rerun, exports rebuilt against the final detector_stream_v7.json and re-verified (v6 ok both). DETECTOR_V7.md written. STATUS: DONE (nothing running).
