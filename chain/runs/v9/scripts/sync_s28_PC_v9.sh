#!/bin/sh
# s28-plant worker (parts P, C): sync the v9 code (no secrets) to s28:~/certus/paper4/v9/<dir>/{chain,train,PROTOCOL_P4.md}
#   usage: sync_s28_PC_v9.sh <dir>      (development: plant_dev; blinded smoke: plant_smoke; registered runs: plant_run)
# Every file of the frozen_v9 listing + all chain/*.py, tests, the v3 reference bundle, v5 relations, EXPECTED/FROZEN.
# Never chain/.secrets. Directories 755 / files go-w (the namespace accounts 1000-1002 must read the code).
D=${1:-plant_dev}
SP="/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad"
cd "/c/Users/Hamza Ibrahim/Desktop/NEW IEEE paper Hamza/paper4" || exit 1
LIST=$("$SP/p5venv/Scripts/python.exe" -c "
import sys; sys.path.insert(0, 'chain')
import frozen_v9
from pathlib import Path
b = Path('.').resolve()
print(' '.join(f.relative_to(b).as_posix() for f in frozen_v9.files()))")
tar cf - --exclude=.secrets --exclude=__pycache__ --exclude='*.pyc' $LIST chain/*.py chain/ModelRegistry*.json \
  chain/tests chain/runs/v3/bundles/xiiotid/export__ss $(ls chain/runs/v5/relations_*.json) \
  $(ls chain/runs/v9/EXPECTED_V9.json chain/runs/v9/FROZEN_V9_freeze*.txt 2>/dev/null) \
  | ssh -o BatchMode=yes s28 "umask 022; mkdir -p ~/certus/paper4/v9 && chmod 755 ~/certus/paper4/v9; mkdir -p ~/certus/paper4/v9/$D && chmod 755 ~/certus/paper4/v9/$D && cd ~/certus/paper4/v9/$D && tar xf - && chmod -R go-w . && echo synced \$(find . -type f | wc -l) files"
