# v9 worker "s28-plant": A5 plant socket (R3 M3, part P) + R5 M1 cost behind the same channel (part C) - newest at the bottom, UTC

Files (owned): harness_v9p.py (parts P, C + --load-worker), bare_server_v9.py, plantpeer_v9.py (namespace peers: other
account / plant account), tests/test_regression_v9_linux.py, expected_v9_P.py, expected_v9_C.py,
runs/v9/scripts/sync_s28_PC_v9.sh, runs/v9/scripts/run_s28_PC_v9.sh, this file.
s28: ~/certus/paper4/v9/plant/<dir>/chain (dev copy: plant/chain_dev); work roots ~/certus/paper4/v9/work_p (P, tests,
namespace) and ~/certus/paper4/v9/work_c (C). Interpreter ~/certus/paper4/v7/venv/bin/python.
Rule: no registered P / C cell before the main agent's freeze; development + one blinded smoke per part only.

## Log
- 12:50 UTC: read v9 PROGRESS, RESULTS_V8 sections 6 / 7 / 9, v8 PROGRESS_s28iso / _s28fault, R3 M3 + minor 7, R5 M1,
  TRIAGE A5 / B12, gateway_v9 (plant section), channel_v9, provision_v9 (service_owner), harness_v9_common,
  frozen_v9, harness_v8s (G), harness_v8m (C), iso_v6, harness_v6s Gw. s28: load 4.1-4.6, no ~/certus/paper4/v9 yet;
  /usr/bin/setpriv (util-linux 2.37.2) present.
- Design decision (plant account): v8 part G had NO separate plant account - its plant client was the harness itself
  (host user s28 = ns uid 0, i.e. the installer / namespace root), reaching the 0666 socket through the 0755 directory.
  v9 P uses ns uid 1002 / gid 1002 (iso_v6's third subordinate id, documented there as "the plant account") as the
  PLANT account for BOTH the v8 contrast and the v9 cells; the plant group = gid 1002; another account = ns uid 1001
  (gid 1001). The plant account holds its own copy of plant.key (file 0400 in a 0700 directory owned by 1002).
- Deployment requirement found by reading (before any run): gateway_v9.serve_plant chowns the socket to plant_gid;
  a non-root service can only chown to a group it is a member of, so the service account must be a member of the
  plant group (systemd SupplementaryGroups=). iso_v6's spawn does setgroups([]), so the v9 supervisor is started by
  the namespace root through `setpriv --reuid=1000 --regid=1000 --groups=1002 -- <launch cmd>` (v8 gateways: started
  as before, uid / gid 1000, no supplementary group).
- 12:55-13:02 UTC: written plantpeer_v9.py (namespace peers), bare_server_v9.py, harness_v9p.py (parts P, C, load
  worker), runs/v9/scripts/sync_s28_PC_v9.sh (frozen_v9 listing -> s28:~/certus/paper4/v9/<dir>; dev = plant_dev),
  run_s28_PC_v9.sh. Synced to ~/certus/paper4/v9/plant_dev (chmod 755 ~/certus/paper4/v9).
- 13:03-13:08 UTC: DEVELOPMENT run of part P, sections v9 + v9mis only (P4_P_SECTIONS, --dev, --keep; n = 5) on the
  development gateway_v9 (BEFORE the fix below) -> runs/v9/dev/harness_v9_P_dev_1796734984.json, errors 0. Socket
  layout dir 750 1000:1002, socket 660 1000:1002, supervisor Groups 1002; plant served 5/5 (5-11 ms); identity only
  after auth 5/5; other account EACCES 8/8 x 5; pre-auth HELLO = type/v/nonce/arrays 5/5; other-account repeated hold
  -> plant served 5/5 (5 ms); plant account opening 8 -> 4 HELLO + 4 closed at accept 5/5, held slots closed after
  2.003 s (median); SLOW-LORIS (plant account, 1 byte / 0.5 s): 4 of 4 slots STILL OPEN after 8 s, 5/5 (defect);
  7 other-account controls denied 5/5; v9mis: other account closed at accept without a frame 8/8 x 5, counter +8 x 5,
  signed PLANT_PEER_REFUSED alert "uid 1001 gid 1001", repeated hold -> plant served 5/5, flood (~1.8e5 connections /
  10 s) -> plant 16/16 served 5/5. DESCRIPTIVE: the plant account re-holding its OWN slots (reopen) locks its own
  client out (0 / 75 attempts in 15 s, "closed_before_auth") - bounded per uid (4 of 8), not prevented (limit).
  Work root deleted through the namespace root (iso_v6 rm); stale /tmp/p4v9_P_*.ctl removed (harness now unlinks it).
- 13:05 UTC: DEVELOPMENT SYSTEM FIX (gateway_v9._conn_inner, plant section; found by reading, confirmed by the run
  above): plant_auth_timeout_s was applied with settimeout(), i.e. PER RECEIVE, so a reachable peer sending one byte
  every < 2 s (v8: < 30 s) kept a pre-auth slot for ever (slow-loris; R3 M3's "30-s timeout" bound did not hold).
  Fix: a threading.Timer shuts the socket down plant_auth_timeout_s after the accept unless the handshake has
  completed (deadline from the accept; the handshake result is discarded if the timer fired first); the per-receive
  timeout stays. Module docstring updated. sha256 before: 5f49cba8...; no other change to gateway_v9.
- 13:09-13:11 UTC: tests/test_regression_v9_linux.py on s28 (plant_dev, fixed gateway_v9) ->
  runs/v9/dev/regression_linux_s28_v9.txt: 9 passed, 6 xfailed in 106 s. Every v8 variant failed (AssertionError =
  the reported defect): other account connected + HELLO; HELLO keys gateway / boot_id / build; 8 held slots -> plant
  0 / 50 attempts in 10 s; 0.5-s slow-loris: 2 / 2 slots open at 34 s; unlisted account (0666) got HELLO 2 / 2; one
  peer got 8 HELLOs. v9: EACCES; nonce-only HELLO; plant served while held; slow-loris slots closed at 2.001 / 2.002 s;
  v9mis closed at accept + signed alert; per-peer cap 4. Controls served on v8 / v9 / v9mis. Work root removed.
- 13:11 UTC: s28 shared: load 6-9; the s28-fault worker had a v9 supervisor (work_f/.../c9-hash) at ~50 % CPU.
- 13:11-13:14 UTC: first development C run (2 rounds x 5-s blocks) -> error: bare server could not import the model
  library (p4common). Harness / bare-server fix: both the bare server (sys.path[0]) and the load worker (appended) use
  the supervisor's INSTALLED code directory (gateway modules + model library = the same bytes the supervisor runs).
- 13:14-13:19 UTC: DEVELOPMENT C run (--dev: development seeds 99500+/99600+, 2 rounds x 5-s blocks, rates 10/50/200)
  -> runs/v9/dev/harness_v9_C_dev_1796735675.json (+ latencies npz, C_dev2.log), errors 0, load 5-8. Paired p50
  differences at 10 / 50 rows/s: channel - inproc 0.94 / 0.77 ms; secure_off - channel 2.27 / 2.39; secure_off -
  inproc 3.22 / 3.16 (v8: 3.13 / 3.09); hash - off 3.61 / 3.57; range - off 0.60 / 0.56. Pooled p50: inproc 2.95 /
  2.83, channel 3.89 / 3.60, secure_off 6.19 / 6.00, hash 9.83 / 9.62, range 6.81 / 6.55 ms. Supervisor counters
  (hash off): t_pre 2.14 / 2.03, t_decide 2.58 / 2.44, t_post 0.12 / 0.08 ms per request (bare server t_decide 2.71 /
  2.53); hash 3.55 / 3.06 ms per batch; range check 0.63 / 0.52. 200 rows/s (descriptive): hash ON near saturation
  (block p50 286 / 56 ms). RSS: supervisors ~279 MB, bare server 240 MB, load worker 254 MB. Ranges of expected_v9_C
  set AFTER this run (disclosed in the module); cells known_before_freeze = false by the v7 convention (registered
  seeds / rounds never run) - main agent to confirm.
- 13:19 UTC: expected_v9_P.py (30 cells: 26 known - every v9 / v9mis outcome and the v8 connect / HELLO / control
  outcomes were seen in development or the regression test; 4 NOT known - the v8 hold cells at the registered
  durations, never run before the smoke) and expected_v9_C.py (15 cells, 0 known). Name check: every registered cell
  name is emitted by the harness.
- 13:20-13:26 UTC: ONE BLINDED SMOKE per part (sync_s28_PC_v9.sh plant_smoke; run_s28_PC_v9.sh smoke
  ~/certus/paper4/v9/plant_smoke; P4_BLIND=~/certus/paper4/v9/plant_blind, P4_SMOKE=1: P 1 repetition, C 1 round x 3-s
  blocks): P errors 0, 30 / 30 registered cells present, 271 s; C errors 0, 15 / 15 present, 94 s. Only errors and
  names looked at. Both work roots deleted by the harness.
- 13:27 UTC: s28 key search (find ~/certus/paper4/v9/{work_p,work_c,plant_dev,plant_smoke,plant_blind} /tmp for
  *.key / *.pem / keys / p4v9_*): nothing; no p4v9 process / unit left. Kept on s28: code copies plant_dev,
  plant_smoke, smoke outputs plant_blind (no keys), ~/certus/paper4/v9/run_s28_PC_v9.sh. work_f / fault_dev / logs_f /
  bench_range2.py belong to the s28-fault worker (not touched).
STATUS 13:27 UTC: development, regression tests and both blinded smokes done; nothing of this worker running on s28.
  Registered parts P and C NOT run (waiting for the main agent's freeze message). After the freeze:
    sh runs/v9/scripts/sync_s28_PC_v9.sh plant_run                       (desktop; frozen tree incl. FROZEN_V9_freezeN)
    ssh -o BatchMode=yes s28 'cd ~/certus/paper4/v9/plant_run/chain && ~/certus/paper4/v7/venv/bin/python frozen_v9.py check'   (= equal)
    ssh -o BatchMode=yes s28 'setsid nohup sh ~/certus/paper4/v9/plant_run/chain/runs/v9/scripts/run_s28_PC_v9.sh run ~/certus/paper4/v9/plant_run >/dev/null 2>&1 &'
    (P ~21 min then C ~25 min; done marker ~/certus/paper4/v9/plant_run/chain/runs/v9/logs/PC_done_run.txt; no other
    of our s28 parts in parallel with C), then scp -p back runs/v9/harness_v9_P.json, harness_v9_C.json,
    harness_v9_C_latencies.npz and runs/v9/logs/{P,C}.log, host_*_{P,C}.txt, frozen_check_s28_PC.txt; key search again.
