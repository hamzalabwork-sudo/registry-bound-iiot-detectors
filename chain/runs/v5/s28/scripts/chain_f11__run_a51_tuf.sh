#!/bin/sh
# v5.1 TUF cells (freeze 11): start after the freeze-10 A-tuf harness has finished (avoid two availability runs at once)
cd ~/certus/paper4/v5/chain_f11 || exit 1
mkdir -p runs/v5/logs_v51
date > runs/v5/logs_v51/A51_wait.started
while pgrep -u s28 -f "harness_v5s.py --part A" >/dev/null; do sleep 30; done
../venv/bin/python frozen_v5.py check > runs/v5/logs_v51/check_s28.txt 2>&1
uptime > runs/v5/logs_v51/A_tuf_load_before.txt
PYTHONUNBUFFERED=1 ../venv/bin/python harness_v51.py --part A --backend tuf > runs/v5/logs_v51/A_tuf.log 2>&1
uptime > runs/v5/logs_v51/A_tuf_load_after.txt
date > runs/v5/logs_v51/A51.done
