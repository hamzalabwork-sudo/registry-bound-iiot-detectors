#!/bin/sh
# s28-plant worker: v9 parts P (plant socket) and C (cost behind the same channel) on s28.
#   sh run_s28_PC_v9.sh run   [<dir>]   registered run (ONLY after the main agent's freeze), in <dir>/chain
#                                       (default ~/certus/paper4/v9/plant_run); frozen_v9 check first
#   sh run_s28_PC_v9.sh smoke [<dir>]   blinded smoke (P4_BLIND + P4_SMOKE: outcomes hidden, results outside runs/)
#   PARTS="P" or PARTS="C" restricts the parts (default "P C"; never in parallel: C is a cost part).
MODE=${1:-run}
D=${2:-$HOME/certus/paper4/v9/plant_run}
PARTS=${PARTS:-"P C"}
PY=$HOME/certus/paper4/v7/venv/bin/python
cd "$D/chain" || exit 1
mkdir -p runs/v9/logs
if [ "$MODE" = smoke ]; then
  B=$HOME/certus/paper4/v9/plant_blind
  mkdir -p "$B"
  export P4_BLIND="$B" P4_SMOKE=1
  L=$B
else
  $PY frozen_v9.py check > runs/v9/logs/frozen_check_s28_PC.txt 2>&1
  L=runs/v9/logs
fi
for P in $PARTS; do
  (date -u; uptime; ps -eo user,pcpu --sort=-pcpu | head -15) > $L/host_before_$P.txt 2>&1
  $PY harness_v9p.py --part $P > $L/$P.log 2>&1
  (date -u; uptime; ps -eo user,pcpu --sort=-pcpu | head -15) > $L/host_after_$P.txt 2>&1
done
echo DONE $(date -u +%H:%M:%S) > $L/PC_done_$MODE.txt
