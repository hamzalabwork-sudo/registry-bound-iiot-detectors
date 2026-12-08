#!/bin/sh
# s28, freeze 10: lost / never-run parts. A-tuf now; M after the backdoor run; then B/W/FL TUF halves, C, S.
cd ~/certus/paper4/v5/chain_f10 || exit 1
mkdir -p runs/v5/logs
export OMP_NUM_THREADS=2 MKL_NUM_THREADS=2
PY=../venv/bin/python
nice -n 5 $PY harness_v5s.py --part A --backend tuf > runs/v5/logs/A_tuf_f10.log 2>&1
while [ ! -f ~/certus/paper4/v5/bd_v5_run2.done ]; do sleep 30; done
nice -n 5 $PY harness_v5s.py --part M > runs/v5/logs/M_f10.log 2>&1
nice -n 5 $PY harness_v5b.py --part B --backends tuf > runs/v5/logs/B_tuf.log 2>&1
nice -n 5 $PY harness_v5b.py --part W --backends tuf > runs/v5/logs/W_tuf.log 2>&1
nice -n 5 $PY harness_v5b.py --part FL --backends tuf > runs/v5/logs/FL_tuf.log 2>&1
while [ ! -f .secrets/v5_keys.json ]; do sleep 30; done
nice -n 5 $PY harness_v5s.py --part C > runs/v5/logs/C.log 2>&1
nice -n 5 $PY harness_v5s.py --part S --hours 2 > runs/v5/logs/S.log 2>&1
date > runs/v5/logs/s28_f10.done
