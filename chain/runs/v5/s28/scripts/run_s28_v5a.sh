#!/bin/sh
# s28, freeze 2: A (both backends, in parallel) and G -> M -> backdoor (sequential)
cd ~/certus/paper4/v5/chain || exit 1
mkdir -p runs/v5/logs
export OMP_NUM_THREADS=2 MKL_NUM_THREADS=2
PY=../venv/bin/python
nohup nice -n 5 $PY harness_v5s.py --part A --backend ledger > runs/v5/logs/A_ledger.log 2>&1 &
nohup nice -n 5 $PY harness_v5s.py --part A --backend tuf > runs/v5/logs/A_tuf.log 2>&1 &
nohup sh -c "nice -n 5 $PY harness_v5s.py --part G > runs/v5/logs/G.log 2>&1; nice -n 5 $PY harness_v5s.py --part M > runs/v5/logs/M.log 2>&1" > /dev/null 2>&1 &
echo launched
