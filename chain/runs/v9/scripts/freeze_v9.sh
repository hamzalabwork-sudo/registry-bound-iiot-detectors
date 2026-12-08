#!/bin/sh
# usage: freeze_v9.sh N   -> runs/v9/FROZEN_V9_freezeN.txt + .ots (OpenTimestamps) + RFC 3161 (freetsa; DigiCert fallback)
N=$1
SP="/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad"
cd "/c/Users/Hamza Ibrahim/Desktop/NEW IEEE paper Hamza/paper4/chain" || exit 1
F=runs/v9/FROZEN_V9_freeze$N.txt
"$SP/p5venv/Scripts/python.exe" expected_v9.py || exit 1
"$SP/p5venv/Scripts/python.exe" frozen_v9.py freeze FROZEN_V9_freeze$N.txt || exit 1
"$SP/p5venv/Scripts/python.exe" "$SP/ots_tool/ots_stamp.py" $F
cp -p $F.ots $F.ots.bak 2>/dev/null
openssl ts -query -data $F -no_nonce -sha512 -cert -out $F.tsq
curl -s -m 60 -H "Content-Type: application/timestamp-query" --data-binary @$F.tsq https://freetsa.org/tsr -o $F.tsr
if openssl ts -verify -in $F.tsr -queryfile $F.tsq -CAfile runs/v8/tsa/cacert.pem -untrusted runs/v8/tsa/tsa.crt; then
  openssl ts -reply -in $F.tsr -text | grep -E "Time stamp|Serial number|Status"
else
  echo "freetsa FAILED:"; openssl ts -reply -in $F.tsr -text 2>&1 | grep -E "Status|Failure" | head -3
  openssl ts -query -data $F -no_nonce -sha256 -cert -out $F.digicert.tsq
  curl -s -m 60 -H "Content-Type: application/timestamp-query" --data-binary @$F.digicert.tsq http://timestamp.digicert.com -o $F.digicert.tsr
  openssl ts -verify -in $F.digicert.tsr -queryfile $F.digicert.tsq -CAfile "/c/Program Files/Git/mingw64/etc/ssl/certs/ca-bundle.crt"
  openssl ts -reply -in $F.digicert.tsr -text | grep -E "Time stamp|Serial number|Status"
fi
sha256sum $F
