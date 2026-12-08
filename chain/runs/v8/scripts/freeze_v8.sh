#!/bin/sh
# usage: freeze_v8.sh N   -> runs/v8/FROZEN_V8_freezeN.txt + .ots (OpenTimestamps) + .tsq/.tsr (RFC 3161, freetsa)
N=$1
SP="/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad"
cd "/c/Users/Hamza Ibrahim/Desktop/NEW IEEE paper Hamza/paper4/chain" || exit 1
F=runs/v8/FROZEN_V8_freeze$N.txt
"$SP/p5venv/Scripts/python.exe" frozen_v8.py freeze FROZEN_V8_freeze$N.txt || exit 1
"$SP/p5venv/Scripts/python.exe" "$SP/ots_tool/ots_stamp.py" $F
cp -p $F.ots $F.ots.bak 2>/dev/null
openssl ts -query -data $F -no_nonce -sha512 -cert -out $F.tsq
curl -s -H "Content-Type: application/timestamp-query" --data-binary @$F.tsq https://freetsa.org/tsr -o $F.tsr
openssl ts -verify -in $F.tsr -queryfile $F.tsq -CAfile runs/v8/tsa/cacert.pem -untrusted runs/v8/tsa/tsa.crt
openssl ts -reply -in $F.tsr -text | grep -E "Time stamp|Serial number"
sha256sum $F
