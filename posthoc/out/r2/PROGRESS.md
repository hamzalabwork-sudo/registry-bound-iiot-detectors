# POSTHOC R2 progress (round-2 TRIAGE section D) — all POST HOC

Started 2026-12-02 (local). Frozen files untouched (PROTOCOL_P4.md, FROZEN_P4.txt, train/, train/results_s28/,
existing posthoc/out/*). New scripts: posthoc/r2_*.py, posthoc/s28r2/. Outputs: posthoc/out/r2/.

Environments: local tabular = scratchpad p4venv (xgboost 3.4.1, sklearn 1.9.1; same as round-1 baselines);
s28 = ~/dacl_env, code ~/certus/paper4/, post hoc runs in ~/certus/paper4/posthoc/s28r2/ (outside train/).

## Plan / status
- [x] T1 detection table all splits x 8 models (r2_tables.py) -> runs_long.csv, T1_detection*.csv/.tex, probes.csv
- [x] T2 contrasts + Holm (r2_tables.py) -> T2_contrasts.csv/.tex (families: A 48 tabular-vs-CNN, B 112 all-vs-CNN, C 16 manuscript Table VI)
- [x] T3 per-event + alarms per site-hour (r2_events.py)
- [x] T4 per-class Wilson, releases vs best tabular (r2_perclass.py)
- [x] T5 protocol items: probes, edge8_noseq, RDOS/Tampering, cross-dataset, Timestamp/Date, crypto-ransomware (r2_protocol.py)
- [x] T6 CIC F_strict minus window-size_min + MSS sensitivity (CNN on s28, XGB local) (r2_nows.py, s28r2/)
- [x] T7 claim checks: drift, Edge demotion timeline, audit label use (r2_claims.py)
- [x] POSTHOC_R2.md

## Log
- 16:39 KST s28: launched s28r2/jobs_r2.txt (20 CNN nows trainings + 120 scoreall of tblock/dev DL+MLP runs), 2 workers/GPU.
  3 CNN runs failed with CUDA OOM (other users hold ~21 GB per GPU) -> resource failure; to re-run unchanged with fewer workers.
- local: XGB/RF nows done (out/r2/runs_nows); r2_tables done; r2_events tabrefit running.
- 16:50 r2_perclass.py, r2_protocol.py, r2_claims.py done (T4_*, P*_*, protocol_items.json, C1_*, C2_*, C3_*).
  tabrefit: 40/40 XGB/RF refits on tblock/dev reproduce round-1 test predictions exactly (tabrefit_check.csv).
  s28r2/valpreds_xiiotid.npz fetched (val preds of registered DL runs, read-only dump).
- pending: s28 scoreall (104/120) + 3 OOM CNN reruns; then r2_events.py all; r2_nows.py agg; POSTHOC_R2.md.
- 16:53 s28 scoreall 120/120 fetched (s28r2/fetched/allrows); 3 OOM CNN runs re-run unchanged with 1 worker/GPU
  (logs kept in s28r2/fetched/failed_oom); nows CNN 20/20 fetched; r2_nows.py agg -> T6_nows.csv/.tex.
- r2_events.py all running.
- 17:10 r2_events.py all done (events_runs.csv, T3_*); POSTHOC_R2.md written; all generated .tex compile (pdflatex check). DONE.
