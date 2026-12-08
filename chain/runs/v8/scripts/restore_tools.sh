#!/bin/sh
# ENVIRONMENT: executables under the Windows Temp scratchpad disappear (observed 2026-12-05 and 2026-12-08). Restore the
# desktop venv launcher and the verified foundry binaries (sha256 of the archive checked) without changing any code.
SP="/c/Users/HAMZAI~1/AppData/Local/Temp/claude/db7d25908f3262ea/f1015581-02c2-4c0d-8140-ef6f5e168e2b/scratchpad"
if [ ! -x "$SP/p5venv/Scripts/python.exe" ]; then
  mkdir -p "$SP/v8tools" && (cd "$SP/v8tools" && /c/Python314/python -m venv --upgrade "$(cygpath -w "$SP/p5venv")")
  sed -i 's/include-system-site-packages = false/include-system-site-packages = true/' "$SP/p5venv/pyvenv.cfg"
  echo "restored p5venv python.exe"
fi
if [ ! -x "$SP/foundry/anvil.exe" ] || [ ! -x "$SP/foundry/forge.exe" ]; then
  want=$(cut -d' ' -f1 "$SP/foundry_dl/foundry_v1.10.1_win32_amd64.sha256")
  got=$(sha256sum "$SP/foundry_dl/foundry_v1.10.1_win32_amd64.zip" | cut -d' ' -f1)
  [ "$want" = "$got" ] || { echo "foundry archive sha256 mismatch"; exit 1; }
  mkdir -p "$SP/foundry" && (cd "$SP/foundry" && unzip -o -q ../foundry_dl/foundry_v1.10.1_win32_amd64.zip)
  echo "restored foundry (archive sha256 $got)"
fi
"$SP/p5venv/Scripts/python.exe" -c "import web3, tuf, torch, hypothesis; print('python ok')"
"$SP/foundry/anvil.exe" --version | head -1
