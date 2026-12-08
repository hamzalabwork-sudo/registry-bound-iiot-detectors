#!/bin/sh
# s28 parts of v6 (after the freeze), sequential; run from ~/certus/paper4/v6/chain
P=~/certus/paper4/v5/venv/bin/python
L=runs/v6/logs; mkdir -p $L
for part in G D M A; do nice -n 5 $P harness_v6s.py --part $part > $L/$part.log 2>&1; done
nice -n 5 $P harness_v6t.py --part GT > $L/GT.log 2>&1
# costs never concurrent with another of our CPU jobs (backdoor / network-only training)
while pgrep -f "[b]ackdoor_v6.py|[x]iiotid_netonly_v6.py" > /dev/null; do sleep 30; done
uptime > $L/C_host_load_before.txt
nice -n 5 $P harness_v6s.py --part C > $L/C.log 2>&1
nice -n 10 $P harness_v6t.py --part WT > $L/WT.log 2>&1
echo S28_DONE > $L/s28.done
