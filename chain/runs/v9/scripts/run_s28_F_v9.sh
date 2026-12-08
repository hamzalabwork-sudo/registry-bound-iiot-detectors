#!/bin/sh
# v9 part F (R9: range check vs per-batch hash - cost + detection - on the served release) on s28. Worker s28-fault.
#   sh run_s28_F_v9.sh run   <dir>   registered run (only after the freeze), in <dir>/chain (default ~/certus/paper4/v9/run_f)
#   sh run_s28_F_v9.sh smoke <dir>   blinded smoke (P4_BLIND + P4_SMOKE; outcomes hidden, results outside runs/)
# Never in parallel with another of our s28 parts. Registered duration ~85-95 min (cost ~10 min; 360 fault runs x ~13 s);
# smoke ~10 min. Gateway kits (keys) are created under ~/certus/paper4/v9/work_f/p4v9_F_* (delete after the run).
MODE=${1:-run}
D=${2:-$HOME/certus/paper4/v9/run_f}
PY=$HOME/certus/paper4/v7/venv/bin/python
cd "$D/chain" || exit 1
mkdir -p runs/v9/logs
if [ "$MODE" = smoke ]; then
  B=$HOME/certus/paper4/v9/fault_blind
  mkdir -p "$B"
  export P4_BLIND="$B" P4_SMOKE=1
  L=$B
else
  $PY frozen_v9.py check > runs/v9/logs/frozen_check_s28_F.txt 2>&1
  L=runs/v9/logs
fi
(date -u; uptime; ps -eo user,pcpu --sort=-pcpu | head -15) > $L/host_before_F.txt 2>&1
$PY harness_v9f.py --part F > $L/F.log 2>&1
(date -u; uptime; ps -eo user,pcpu --sort=-pcpu | head -15) > $L/host_after_F.txt 2>&1
echo DONE $(date -u +%H:%M:%S) > $L/F_done.txt
