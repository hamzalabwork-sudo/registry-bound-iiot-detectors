#!/bin/sh
# sync the v8 code (no secrets) to s28:~/certus/paper4/v8/<dir>/{chain,train,PROTOCOL_P4.md}
#   usage: sync_s28_v8.sh <dir>      (dev: chain_dev; registered runs: run)
# Every file of the frozen_v8 listing + all chain/*.py, tests, the v3 reference bundle, v5 relations, EXPECTED/FROZEN.
D=${1:-chain_dev}
SP="/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad"
cd "/c/Users/Hamza Ibrahim/Desktop/NEW IEEE paper Hamza/paper4" || exit 1
LIST=$("$SP/p5venv/Scripts/python.exe" -c "
import sys; sys.path.insert(0, 'chain')
import frozen_v8
from pathlib import Path
b = Path('.').resolve()
print(' '.join(f.relative_to(b).as_posix() for f in frozen_v8.files()))")
tar cf - --exclude=.secrets --exclude=__pycache__ --exclude='*.pyc' $LIST chain/*.py chain/ModelRegistry*.json \
  chain/tests chain/runs/v3/bundles/xiiotid/export__ss $(ls chain/runs/v5/relations_*.json) \
  $(ls chain/runs/v8/EXPECTED_V8.json chain/runs/v8/FROZEN_V8_freeze*.txt 2>/dev/null) \
  | ssh -o BatchMode=yes s28 "umask 022; chmod 755 ~/certus/paper4/v8; mkdir -p ~/certus/paper4/v8/$D && chmod 755 ~/certus/paper4/v8/$D && cd ~/certus/paper4/v8/$D && tar xf - && chmod -R go-w . && echo synced \$(find . -type f | wc -l) files"
