#!/bin/sh
# registered v9 desktop runs (after the freeze). Logs in runs/v9/logs/.
cd "/c/Users/Hamza Ibrahim/Desktop/NEW IEEE paper Hamza/paper4/chain" || exit 1
mkdir -p runs/v9/logs
SP="/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad"
export ANVIL="$SP/foundry/anvil.exe" PYTHONIOENCODING=utf-8
unset P4_BLIND P4_SMOKE P4_TARGET
PY="$SP/p5venv/Scripts/python.exe"
$PY frozen_v9.py check > runs/v9/logs/frozen_check_desktop.txt 2>&1
for p in K T A R; do $PY harness_v9k.py --part $p > runs/v9/logs/$p.log 2>&1; done
$PY -I verif_v9.py part > runs/v9/logs/V.log 2>&1
echo DONE $(date -u +%H:%M:%S) > runs/v9/logs/desktop_done.txt
