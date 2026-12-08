# POST HOC detector work, v8 (reviews/round7/TRIAGE.md A4 / A4b; R7 M1, M2) - progress log

EVERYTHING HERE IS POST HOC (decided after the round-7 reviews; not pre-registered; never confirmatory).
Files (new only): chain/xiiotid_netonly_v8.py, chain/detector_*_v8.py, chain/harness_v8b.py, chain/runs/v8/detector/.
s28 work dir: ~/certus/paper4/v8/detector (no keys). Nothing is registered on any chain until the main agent says so.

## Resume
1. Read to the bottom. 2. Order: split (desktop) -> train + score (s28) -> fetch scores -> analyze (desktop) ->
   export build / verify (desktop) -> CIC A4b (desktop, existing v7 scores) -> harness_v8b.py (written; NOT run).

## Log
- 2026-12-05T00:57:01+00:00 split: train 252323 val 84187 test rows 91013; disjoint {'train_val': 0, 'train_test': 0, 'val_test': 0, 'test_vectors_seen_in_any_train_or_val_period_row': 0}; v7 1837/87045
- 2026-12-05T00:59:24Z split (desktop): xiiotid_netonly_v8.py split -> work/xiiotid_v8_{trainval,vectors,split}.npz + split_v8.json (sha256 ee067e82...); train 252,323 / val 84,187 vectors, test 91,013 raw rows (83,020 vectors); 0 shared vectors across splits; R7 recomputed on v7 split: 1,837/87,045 test, 2,498 val. s28 training started (~/certus/paper4/v8/detector, dacl_env, 4 threads, seeds 0-4, then score).
- 2026-12-05T01:01:11+00:00 cic: non-empty-validation tau -0.19142977893352509 (0xbe44062b); v7 stream tau test FPR all / non-empty 0.00916 / 0.01815
- 2026-12-05T01:13:16Z s28 training + scoring done (dacl_env torch 2.6.0, 4 threads; seeds 0-4 val macro-F1 0.98044 / 0.97943 / 0.9799 / 0.97538 / 0.97908; export seed 1 by the median rule); validation passes bitwise equal to every run's val_logits.npz; copied back with scp -p, sha256 equal (work/sha256_remote.txt).
- 2026-12-05T01:13:21+00:00 xiiotid: export seed 1 stream tau -0.4589226543903351 (0xbeeaf7e9)
- 2026-12-05T01:13:22+00:00 tables: wrote tables_v8.md
- 2026-12-05T01:13:36+00:00 xiiotid: export seed 1 stream tau -0.4589226543903351 (0xbeeaf7e9)
- 2026-12-05T01:13:38+00:00 tables: wrote tables_v8.md
- 2026-12-05T01:13:57+00:00 xiiotid: export seed 1 stream tau -0.4589226543903351 (0xbeeaf7e9)
- 2026-12-05T01:14:02+00:00 tables: wrote tables_v8.md
- 2026-12-05T01:14:06+00:00 build: exports written; netonly_v8 8c171af432493759caa5991eb3902f4cca51dde5c366a30e4fc0dd003c330819 cic_nonempty 0596a2bf7062e6a816f47c66f3c6639b0eda4d7942dabda120bc9d817f46fb43
- 2026-12-05T01:14:12+00:00 verify: {"xiiotid_netonly_v8": "ok", "cic2025_nonempty": "ok"} tau bits {'xiiotid_netonly_v8': True, 'cic2025_nonempty': True}
- 2026-12-05T01:14:13+00:00 rows: e2e_rows_xiiotid_netonly_v8.npz (split-clean test stream) + e2e_rows_cic2025_nonempty.npz (registered test split; CIC test vectors are non-empty by construction: the empty window is a removed conflict vector)
- 2026-12-05T01:15:38Z analyze (desktop): detector_stream_v8.py cic + xiiotid + tables (host-pair clusters = host pair x binary label, fixed before any table was written up); v8 stream tau 0xbeeaf7e9; CIC non-empty-validation tau 0xbe44062b.
- export build / verify / rows: netonly_v8 manifest 8c171af4..., cic2025_nonempty 0596a2bf...; v6 conversion verify ok both, tau bits equal.
- harness_v8b.py written (NOT run: registration waits for the main agent's go after the v8 freeze; harness_v8_common / gateway_v8 / lightclient_v8 did not exist yet). DETECTOR_V8.md written.
STATUS: A4 / A4b compute DONE; nothing running; s28 ~/certus/paper4/v8/detector holds code, data copies, runs, logs (no keys).
- 2026-12-05T02:14:54Z harness_v8b.py: DRY mode added (local anvil stand-in, throw-away anvil keys, dev reader; no PureChain contact); --dry ran against the main agent's v8 kit (harness_v8_common / gateway_v8 / lightclient_v8 / provision_v8): both releases registered on anvil, loaded and served 200 real rows each, decisions equal to the offline reference (xiiotid sample TPR 0.90 FPR 0.00; CIC 0.98 / 0.01) -> runs/v8/detector/harness_v8b_dry.json. No PureChain registration done.
