#!/bin/sh
while [ ! -f ~/certus/paper4/v5/chain_f4/runs/v5/harness_v5_M.json ]; do sleep 15; done
cd ~/certus/paper4/v5/chain_f6 && OMP_NUM_THREADS=2 nice -n 5 ../venv/bin/python harness_v5s.py --part M > runs/v5/logs/M_freeze6.log 2>&1
