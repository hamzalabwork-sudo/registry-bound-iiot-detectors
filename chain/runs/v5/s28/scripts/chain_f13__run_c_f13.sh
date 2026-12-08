#!/bin/sh
# freeze 13: Part C re-run (freeze 10: bare-server path; freeze 12: gateway id reused)
cd ~/certus/paper4/v5/chain_f13 || exit 1
export OMP_NUM_THREADS=2 MKL_NUM_THREADS=2
../venv/bin/python frozen_v5.py check > runs/v5/logs/check_f13.txt 2>&1
uptime > runs/v5/logs/C_load_before.txt
nice -n 5 ../venv/bin/python harness_v5s.py --part C > runs/v5/logs/C_f13.log 2>&1
uptime > runs/v5/logs/C_load_after.txt
date > runs/v5/logs/C_f13.done
