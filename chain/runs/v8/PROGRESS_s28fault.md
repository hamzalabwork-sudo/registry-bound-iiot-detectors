# v8 worker "s28-fault": A5 fault model (part M) + B6 cost (part C) - progress (newest at the bottom; UTC)

Files: harness_v8m.py (parts M, C), faultsearch_v8.py (targets = registered fault targets; search = POST HOC),
expected_v8_M.py, expected_v8_C.py, runs/v8/scripts/run_s28_MC_v8.sh, runs/v8/fault/ (targets_v8.json; search_v8.json).
s28: ~/certus/paper4/v8/work_m (chain_dev = development copy, smoke1 = blinded smoke copy, blind/ = smoke outputs,
search.log). Interpreter: ~/certus/paper4/v7/venv/bin/python (secure venv copy of v7, Python 3.13.5, torch 2.15.0+cpu).

## How to resume
- Registered run (only after the main agent's freeze + stamps): sync the FROZEN tree to s28:~/certus/paper4/v8/run_m/chain
  (every file of the freeze listing incl. runs/v8/fault/targets_v8.json and, for the POST HOC rows, search_v8.json),
  `frozen_v8.py check` must say equal, then
  `setsid nohup sh ~/certus/paper4/v8/run_m/chain/runs/v8/scripts/run_s28_MC_v8.sh run ~/certus/paper4/v8/run_m &`
  (M then C, never in parallel with another of our s28 parts). Copy back runs/v8/harness_v8_{M,C}.json + logs with scp -p.
- Keys: every GatewayKit under ~/certus/paper4/v8/work_m/*/ and run_m holds supervisor / alert / plant keys and the local
  TUF signing + TLS keys -> delete those trees after the runs and confirm with find (never ~/.config/atfa/purechain.key).

## Log
- 01:30 UTC: read harness_v7s (M7), R9 M1/M2, v7 M results. Design: fresh supervisor per run in every mode (avoids v7
  deviation 16, stale copies > 16); time to detect from the COMPLETION of the first write (R9 minor 5); same-account
  fault-test image needs --no-readonly-code (v8 secure-path walk refuses a launcher owned by the service account) ->
  the harness computes the runtime id with readonly_code 0 (provision_v8._runtime_id_for(..., False)) and the release
  lists it (no system file changed).
- 01:36 UTC: faultsearch_v8.py targets (rules fixed in the module docstring BEFORE any live injection), identical on
  the desktop (torch / Python 3.14) and s28 (torch 2.15.0+cpu / 3.13.5):
    w_out_small_exp  head.5.weight[0,33] = 0.35188511 -> bit 30 -> 1.1974e38 (finite)
    w_grad_small_exp features.7.weight[88] = 0.07646001 -> 2.6018e37; largest validation-gradient tensor (L2 30.66;
                     next features.3.weight 29.69, features.10.weight 20.88, head.2.weight 14.91)
  Validation-row check (2,000 + 2,000, seed 801; never test rows): w_out 90 attack rows -> benign (finite), 72 non-finite
  rows, 0 false alarms; w_grad 810 attack rows -> benign, 1,649 false alarms, 4 non-finite. tau -2.336970.
  Copied to the desktop runs/v8/fault/targets_v8.json (scp -p).
- 01:37 UTC: POST HOC search started on s28 (faultsearch_v8.py search; log ~/certus/paper4/v8/work_m/search.log).
- 01:38 UTC: dev microbenchmark on s28 (2 torch threads; host load 6.8 incl. our search): gateway_v8.critical_digest
  median 0.517 ms / p95 0.702 ms per digest (two per batch); decide() one row 0.888 ms. Note for the main agent: the
  digest is ~5x R9's 0.1-ms estimate (state_dict() rebuilt per call + per-tensor numpy views dominate, not SHA-256);
  not changed (a cost, not a bug).
- 01:45 UTC: expected_v8_M.py (32 cells, known false: no live outcome observed) and expected_v8_C.py (6 cells; the
  digest cell known true from the dev microbenchmark). Blinded smoke (run_s28_MC_v8.sh smoke, copy smoke1) started.
- (correction: the times above are approximate; s28 `date -u` read 01:39 UTC when the first smoke was provisioning.)
- 01:40 UTC: POST HOC search finished (243 s, 42,962 float32 entries x bit 30, screen 600 alarmed attack + 300 benign
  validation rows, seed 803): MANY single bit-30 flips of small biases turn EVERY alarmed attack row benign with a
  finite score and 0 false alarms (top: features.0.bias[0] = 0.0679 -> ~2.3e37; ties: features.0.bias[1, 10, 14],
  features.1.bias[0, 3, 5, 6, ...]). Test evaluation of the single flip: 1,930 / 1,930 alarmed attack rows of the
  4,000-row test sample (seed 802) and 189 / 189 of the 400 live rows decided benign, 0 false alarms, 0 non-finite.
  Greedy 5 / 10 add nothing (already saturated: ties). Copied to runs/v8/fault/search_v8.json + search_v8.log.
- 01:41-01:46 UTC: first blinded smoke stopped and restarted three times (harness only; outcomes not looked at):
  (1) every relaunch took ~27 s - the restarted TUF reader is cold until a signed time > persisted + persist_min_s (30 s
  in v7's configuration) -> M gateways now use persist_min_s 2.0 (configuration of the test gateways; fault behaviour
  independent of it); (2) gateways of finished cells stayed alive (idle supervisors competing for CPU) -> g.stop()
  after each M cell and after each secure C mode; (3) the greedy sets put several flips into one 64-byte window -> one
  pattern with several bit offsets per window. Stray supervisors of the stopped smoke killed (by path). A `pkill -f`
  over ssh matched its own shell twice (exit 255) - no other process was affected (checked with ps; a G-part process of
  the s28-iso worker under ~/certus/paper4/v8/work was left alone).
- 01:47 UTC: blinded smoke (final harness) running in ~/certus/paper4/v8/work_m/smoke1; outputs in work_m/blind.
- 01:49 UTC: blinded smoke DONE: M errors 0, C errors 0 (C 58.5 s); all registered cell names emitted. Structural
  observations only: 5-10 in-memory copies per write; launch ~5 s per fresh supervisor; in two runs a later write found
  0 copies (fault not repaired at that time) -> harness: "injected" = first write found 1-16 copies of every pattern and
  no write > 16 (cell note updated). Also: reference decisions now computed with torch.set_num_threads(2) (the
  supervisor's setting). Import check of the final harness on s28 OK (no second smoke).
- 01:52 UTC: s28 cleanup: deleted ~/certus/paper4/v8/work_m/p4v8_M_* and p4v8_C_* (gateway supervisor / alert / plant
  keys, local TUF signing + TLS keys) and /tmp/p4v8fs_* (bundles, no keys); `find ~/certus/paper4/v8/work_m /tmp -user
  s28` for *.key / *.pem / keys dirs: 0. Kept: chain_dev, smoke1 (code), blind (smoke JSON, no keys), search.log.
  ~/.config/atfa/purechain.key not touched.
STATUS 01:52 UTC: development + blinded smoke done; nothing running from this worker on s28. Registered parts M and C
NOT run (waiting for the main agent's freeze). Freeze listing must include runs/v8/fault/targets_v8.json (input of the
registered classes), runs/v8/fault/search_v8.json (input of the POST HOC rows) and runs/v8/scripts/run_s28_MC_v8.sh.
