#!/bin/sh
# v8 parts M (fault model) and C (cost) on s28.
#   sh run_s28_MC_v8.sh run   <dir>   registered run (after the freeze), in <dir>/chain (default ~/certus/paper4/v8/run_m)
#   sh run_s28_MC_v8.sh smoke <dir>   blinded smoke (P4_BLIND + P4_SMOKE; outcomes hidden, results outside runs/)
# M and C run one after the other (never in parallel with each other or with another of our s28 parts).
MODE=${1:-run}
D=${2:-$HOME/certus/paper4/v8/run_m}
PY=$HOME/certus/paper4/v7/venv/bin/python
cd "$D/chain" || exit 1
mkdir -p runs/v8/logs
if [ "$MODE" = smoke ]; then
  B=$HOME/certus/paper4/v8/work_m/blind
  mkdir -p "$B"
  export P4_BLIND="$B" P4_SMOKE=1
  L=$B
else
  $PY frozen_v8.py check > runs/v8/logs/frozen_check_s28_MC.txt 2>&1
  L=runs/v8/logs
fi
(uptime; ps -eo user,pcpu --sort=-pcpu | head -15) > $L/host_before_MC.txt 2>&1
$PY harness_v8m.py --part M > $L/M.log 2>&1
(uptime; ps -eo user,pcpu --sort=-pcpu | head -15) > $L/host_between_MC.txt 2>&1
$PY harness_v8m.py --part C > $L/C.log 2>&1
(uptime; ps -eo user,pcpu --sort=-pcpu | head -15) > $L/host_after_MC.txt 2>&1
echo DONE $(date -u +%H:%M:%S) > $L/MC_done.txt
