#!/bin/sh
while ps -u s28 -o args | grep -q "[h]arness_v5s.py --part A --backend tuf"; do sleep 30; done
cd ~/certus/paper4/v5/chain_f7 && OMP_NUM_THREADS=2 nice -n 5 ../venv/bin/python harness_v5s.py --part A --backend tuf > runs/v5/logs/A_tuf_freeze7.log 2>&1
