#!/bin/sh
# blinded pre-freeze smoke of the desktop parts (outcomes hidden; results in the scratchpad, never under runs/)
cd "/c/Users/Hamza Ibrahim/Desktop/NEW IEEE paper Hamza/paper4/chain" || exit 1
export ANVIL="/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad/foundry/anvil.exe" P4_BLIND="/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad/v7blind" P4_SMOKE=1 PYTHONIOENCODING=utf-8
for p in K T GW F LN MUT V; do
  echo "== $p $(date -u +%H:%M:%S)"
  "/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad/p5venv/Scripts/python.exe" harness_v7k.py --part $p 2>&1 | grep -E "ERROR|errors=|Traceback" | head -20
done
echo "== PC $(date -u +%H:%M:%S)"
"/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad/p5venv/Scripts/python.exe" harness_v7b.py --part PC 2>&1 | grep -E "ERROR|errors=|Traceback" | head -20
echo "== done $(date -u +%H:%M:%S)"
