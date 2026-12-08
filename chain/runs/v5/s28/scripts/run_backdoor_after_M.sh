#!/bin/sh
while [ ! -f ~/certus/paper4/v5/chain_f4/runs/v5/harness_v5_M.json ]; do sleep 20; done
cd ~/certus/paper4/v5/backdoor/paper4/chain || exit 1
export OMP_NUM_THREADS=4 MKL_NUM_THREADS=4 OPENBLAS_NUM_THREADS=4
date > ../../../bd_v5.started
nice -n 5 ~/dacl_env/bin/python backdoor_v5.py > bd_v5.log 2>&1
date > ../../../bd_v5.done
