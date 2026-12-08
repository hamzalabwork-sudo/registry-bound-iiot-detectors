#!/bin/sh
# freeze 12: Part C re-run (C crashed under freeze 10: bare server missing the model library path)
cd ~/certus/paper4/v5/chain_f12 || exit 1
export OMP_NUM_THREADS=2 MKL_NUM_THREADS=2
../venv/bin/python frozen_v5.py check > runs/v5/logs/check_f12.txt 2>&1
uptime > runs/v5/logs/C_load_before.txt
nice -n 5 ../venv/bin/python harness_v5s.py --part C > runs/v5/logs/C_f12.log 2>&1
uptime > runs/v5/logs/C_load_after.txt
date > runs/v5/logs/C_f12.done
