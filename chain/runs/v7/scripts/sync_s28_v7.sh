#!/bin/sh
# sync the v7 code (no secrets) to s28:~/certus/paper4/v7/<dir>   usage: sync_s28_v7.sh <dir>
D=${1:-chain_dev}
cd "/c/Users/Hamza Ibrahim/Desktop/NEW IEEE paper Hamza/paper4/chain" || exit 1
tar cf - --exclude=.secrets --exclude=__pycache__ \
  $(ls *.py | grep -v '^detector_') ModelRegistry*.json ModelRegistryV6.sol tests foundry/test foundry/foundry.toml \
  runs/v3/bundles/xiiotid/export__ss runs/v5/relations_*.json runs/v7/detector/export_* runs/v7/detector/relations_*.json \
  runs/v7/detector/exports_v7.json $(ls runs/v7/EXPECTED_V7.json runs/v7/FROZEN_V7_freeze*.txt 2>/dev/null) \
  | ssh -o BatchMode=yes s28 "mkdir -p ~/certus/paper4/v7/$D && cd ~/certus/paper4/v7/$D && tar xf - && echo synced \$(ls | wc -l)"
