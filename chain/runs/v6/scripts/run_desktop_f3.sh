#!/bin/sh
PY=/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad/p5venv/Scripts/python.exe
export ANVIL=/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad/foundry/anvil.exe P4_WORK=/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad/v6work
L=runs/v6/logs
mkdir -p $L/freeze2; mv $L/AL.log $L/FT.log $L/freeze2/ 2>/dev/null
$PY harness_v6t.py --part FT > $L/FT.log 2>&1 &
$PY harness_v6b.py --part AL > $L/AL.log 2>&1
wait
echo done > $L/desktop_f3.done
