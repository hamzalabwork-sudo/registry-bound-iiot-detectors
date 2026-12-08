#!/bin/sh
# registered v7 desktop runs (after the freeze). Logs in runs/v7/logs/.
cd "/c/Users/Hamza Ibrahim/Desktop/NEW IEEE paper Hamza/paper4/chain" || exit 1
mkdir -p runs/v7/logs
export ANVIL="/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad/foundry/anvil.exe" PYTHONIOENCODING=utf-8
PY="/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad/p5venv/Scripts/python.exe"
$PY frozen_v7.py check > runs/v7/logs/frozen_check_desktop.txt 2>&1
($PY harness_v7b.py --part PC > runs/v7/logs/PC.log 2>&1) &
for p in K T GW; do $PY harness_v7k.py --part $p > runs/v7/logs/$p.log 2>&1; done
($PY harness_v7k.py --part F > runs/v7/logs/F.log 2>&1) &
$PY harness_v7k.py --part LN > runs/v7/logs/LN.log 2>&1
wait
$PY harness_v7k.py --part MUT > runs/v7/logs/MUT.log 2>&1
$PY harness_v7k.py --part V > runs/v7/logs/V.log 2>&1
echo DONE $(date -u +%H:%M:%S) > runs/v7/logs/desktop_done.txt
