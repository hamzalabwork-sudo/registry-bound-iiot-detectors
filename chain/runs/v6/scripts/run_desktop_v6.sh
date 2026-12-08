#!/bin/sh
# desktop parts of v6 (after the freeze); usage: sh runs/v6/scripts/run_desktop_v6.sh   (from chain/)
S=/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad
PY=$S/p5venv/Scripts/python.exe
export ANVIL=$S/foundry/anvil.exe FORGE=$S/foundry/forge.exe P4_SCRATCH=$S
L=runs/v6/logs; mkdir -p $L
$PY harness_v6k.py --part K > $L/K.log 2>&1
$PY harness_v6k.py --part STL > $L/STL.log 2>&1
$PY harness_v6t.py --part KT > $L/KT.log 2>&1
$PY harness_v6t.py --part ST > $L/ST.log 2>&1
$PY harness_v6k.py --part V > $L/V.log 2>&1
$PY harness_v6k.py --part F > $L/F.log 2>&1
$PY harness_v6t.py --part FT > $L/FT.log 2>&1
echo DESKTOP_ANVIL_DONE > $L/desktop_anvil.done
