#!/bin/sh
# desktop + PureChain parts of v6 (after the freeze)
S=/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad
PY=$S/p5venv/Scripts/python.exe
export P4_WORK=$S/v6work
L=runs/v6/logs; mkdir -p $L
$PY harness_v6b.py --part deploy > $L/deploy.log 2>&1
$PY harness_v6b.py --part RD > $L/RD.log 2>&1
$PY harness_v6b.py --part SC > $L/SC.log 2>&1
$PY harness_v6b.py --part W > $L/W.log 2>&1
$PY harness_v6b.py --part CEN > $L/CEN.log 2>&1
$PY harness_v6b.py --part AL > $L/AL.log 2>&1
echo PURECHAIN_DONE > $L/purechain.done
