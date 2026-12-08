#!/bin/sh
# registered v7 s28 runs (after the freeze), in ~/certus/paper4/v7/run/chain
cd ~/certus/paper4/v7/run/chain || exit 1
mkdir -p runs/v7/logs
PY=$HOME/certus/paper4/v7/venv/bin/python
$PY frozen_v7.py check > runs/v7/logs/frozen_check_s28.txt 2>&1
$PY harness_v7s.py --part G > runs/v7/logs/G.log 2>&1
$PY harness_v7s.py --part M > runs/v7/logs/M.log 2>&1
echo DONE $(date -u +%H:%M:%S) > runs/v7/logs/s28_done.txt
