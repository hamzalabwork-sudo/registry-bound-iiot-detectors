#!/bin/sh
# s28, freeze 9: TUF halves of B / W / FL, then (after the desktop ledger bandwidth window) C and S
cd ~/certus/paper4/v5/chain_f9 || exit 1
mkdir -p runs/v5/logs
export OMP_NUM_THREADS=2 MKL_NUM_THREADS=2
PY=../venv/bin/python
nice -n 5 $PY harness_v5b.py --part B --backends tuf > runs/v5/logs/B_tuf.log 2>&1
nice -n 5 $PY harness_v5b.py --part W --backends tuf > runs/v5/logs/W_tuf.log 2>&1
nice -n 5 $PY harness_v5b.py --part FL --backends tuf > runs/v5/logs/FL_tuf.log 2>&1
while [ $(date +%H%M) -lt 1935 ]; do sleep 30; done
nice -n 5 $PY harness_v5s.py --part C > runs/v5/logs/C.log 2>&1
nice -n 5 $PY harness_v5s.py --part S --hours 2 > runs/v5/logs/S.log 2>&1
date > runs/v5/logs/s28_f9.done
