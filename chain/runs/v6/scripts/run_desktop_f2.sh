#!/bin/sh
PY=/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad/p5venv/Scripts/python.exe
export ANVIL=/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad/foundry/anvil.exe FORGE=/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad/foundry/forge.exe P4_SCRATCH=/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad
L=runs/v6/logs
$PY harness_v6k.py --part STL > $L/STL.log 2>&1
$PY harness_v6t.py --part ST > $L/ST.log 2>&1
$PY harness_v6k.py --part V > $L/V.log 2>&1
$PY harness_v6t.py --part FT > $L/FT.log 2>&1
echo done > $L/desktop_f2.done
