# v8 worker "s28-iso" (TRIAGE B5 boot items + other-account layout attacks; part G) - newest at the bottom, UTC

Files: harness_v8s.py (part G), attacker_v8.py, tests/test_regression_v8_linux.py, expected_v8_G.py,
runs/v8/scripts/{sync_s28_v8.sh,run_s28_G_v8.sh}. s28 root ~/certus/paper4/v8 (code copies in <dir>/chain, work root
~/certus/paper4/v8/work). Interpreter: the secure v7 venv copy ~/certus/paper4/v7/venv (python 3.13.5).
Rule: no registered G cell before the main agent's freeze; development + one blinded smoke only.

## Log
- 01:30 UTC: read launch_v8 / boot_v8 / provision_v8 / gateway_v8, harness_v7s (G), harness_v6s (G6 attack set),
  attacker_v5-v7, iso_v6, test_regression_v7_linux.
- 01:31 UTC: DEVELOPMENT SYSTEM FIX (launch_v8._check_readonly, boot_v8._trusted_uids), found by reading before any
  run: both still added the OWNER OF THE LAUNCHER FILE to the trusted owners; inside a user namespace a launcher owned
  by an unmapped host account (e.g. installed by host root) has owner overflowuid, which made overflowuid trusted for
  EVERY path again - the v7 behaviour the B5 fix removes. Fix: overflowuid is discarded from the trusted set; an
  overflowuid-owned path (the launcher included) counts only with a host-root attestation.
- 01:40 UTC: runs/v8/scripts/sync_s28_v8.sh (frozen_v8 listing + chain/*.py, tests, v3 bundle, v5 relations; umask 022,
  chmod -R go-w; ~/certus/paper4/v8 chmod 755 - it was 775, created by the detector worker; DEPLOYMENT requirement as
  in v7) -> ~/certus/paper4/v8/chain_dev.
- 01:50 UTC: tests/test_regression_v8_linux.py, first run on s28 (v7 FIRST via xfail strict, then v8): (a) key file 0644
  (supervisor.key / alert.key): v7 booted (no refusal within 75 s) = XFAIL, v8 P4FATAL KEY_MODE (launcher / boot) =
  pass; control 0600 boots; (c) launch without any flag: v7 booted (walk skipped) = XFAIL, v8 P4FATAL CODE_UNTRUSTED
  (walk ran by default); runtime id: v7 identical with / without the check (cd4b026e...) = XFAIL, v8 differs
  (fe97ac61... checked vs e694c668... unchecked; provisioned = checked); (b) FIRST RUN INVALID FOR v7: the probe's
  install dir was group-writable (s28 umask 002), so v7 "failed" for the WRONG reason (group/world writable), and the
  v8 control failed the same way. Test fix (harness, not system): chmod -R go-w on the test installation.
- 01:52 UTC: (b) re-run: v7 trusts the unattested overflowuid-owned /usr/lib/python3.13/json/decoder.py (0 bad paths)
  = XFAIL for the reported reason; v8 refuses exactly that path ("owner uid 65534 not trusted (not attested as host
  root)"); control with the attestation: 0 bad paths. Inside the namespace: uid_map 0->1026 (s28), 1000-1002 ->
  1803936.. (subordinate ids).
- 02:00 UTC: harness_v8s.py (part G), attacker_v8.py (signal, vmread / vmwrite_at at an address read by the namespace
  root, + every v7 / v6 / v5 action), expected_v8_G.py (60 cells, 9 known before the freeze), runs/v8/scripts/
  run_s28_G_v8.sh written.
- 01:42-01:44 UTC (s28 clock 10:42): ONE BLINDED SMOKE (P4_BLIND=~/certus/paper4/v8/blind, P4_SMOKE: 1 repetition)
  from ~/certus/paper4/v8/chain_dev: errors = 0; all 60 registered cell names present (checked by name only, outcomes
  not looked at); duration 76.8 s; work root deleted through the namespace root ("work root removed: True"). The log
  contains benign tracebacks of the local TUF HTTPS server (ConnectionResetError when a client closes).
- 02:05 UTC: full regression run on the dev copy -> runs/v8/dev/regression_linux_s28_v8.txt: 7 passed, 5 xfailed (every
  v7 variant fails for the reported reason).
- 02:06 UTC: s28 key search (`find ~ /tmp` for *.key / *.pem / v8_keys*, venv / site-packages / .cache pruned): no v8
  key file; only /home/s28/.config/atfa/purechain.key (not ours, untouched). ~/certus/paper4/v8/work empty; stale
  /tmp/p4v8_*.ctl control sockets removed; no p4v8 unit or process left. Kept: code copy ~/certus/paper4/v8/chain_dev,
  blinded-smoke outputs ~/certus/paper4/v8/blind (no keys).
STATUS 02:06 UTC: part G ready; NOT run (waits for the main agent's freeze). After the freeze:
  sh runs/v8/scripts/sync_s28_v8.sh run        (desktop; then on s28 `~/certus/paper4/v7/venv/bin/python frozen_v8.py check` = equal)
  scp runs/v8/scripts/run_s28_G_v8.sh s28:certus/paper4/v8/run_s28_G_v8.sh
  ssh -o BatchMode=yes s28 'nohup sh ~/certus/paper4/v8/run_s28_G_v8.sh >/dev/null 2>&1 &'   (~5-10 min; done marker
  ~/certus/paper4/v8/run/chain/runs/v8/logs/s28_G_done.txt; the harness deletes its work root itself)
  then scp -p s28:~/certus/paper4/v8/run/chain/runs/v8/harness_v8_G.json (+ logs) back; key search again.
