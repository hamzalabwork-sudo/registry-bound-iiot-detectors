#!/bin/sh
# registered v8 part G on s28 (AFTER the freeze), in ~/certus/paper4/v8/run/chain
cd ~/certus/paper4/v8/run/chain || exit 1
mkdir -p runs/v8/logs
PY=$HOME/certus/paper4/v7/venv/bin/python
$PY frozen_v8.py check > runs/v8/logs/frozen_check_s28_G.txt 2>&1
$PY harness_v8s.py --part G > runs/v8/logs/G.log 2>&1
echo DONE $(date -u +%H:%M:%S) > runs/v8/logs/s28_G_done.txt
