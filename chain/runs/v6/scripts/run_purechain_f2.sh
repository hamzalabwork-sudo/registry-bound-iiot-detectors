#!/bin/sh
PY=/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad/p5venv/Scripts/python.exe
export P4_WORK=/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad/v6work
L=runs/v6/logs
$PY harness_v6b.py --part W > $L/W.log 2>&1
$PY harness_v6b.py --part CEN > $L/CEN.log 2>&1
$PY harness_v6b.py --part AL > $L/AL.log 2>&1
echo done > $L/purechain_f2.done
