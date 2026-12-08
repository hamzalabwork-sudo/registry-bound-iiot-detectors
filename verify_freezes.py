"""Recompute the SHA-256 of every file listed in every freeze file. Usage: python verify_freezes.py <repo root>"""
import os, re, sys, hashlib, glob
os.chdir(sys.argv[1])
fz = sorted(glob.glob('chain/runs/*/FROZEN*.txt')) + glob.glob('FROZEN_P4.txt') \
    + glob.glob('posthoc/**/FROZEN*.txt', recursive=True) + glob.glob('uq/**/*.sha256', recursive=True)
for f in fz:
    ok = bad = miss = 0; misses = []
    for line in open(f, encoding='utf-8', errors='ignore'):
        m = re.match(r'^([0-9a-f]{64})\s+\*?(.+?)\s*$', line)
        if not m:
            continue
        h, path = m.groups(); path = path.replace(chr(92), '/')
        cands = [path, path.split('paper4/', 1)[-1], os.path.join(os.path.dirname(f), path), 'chain/' + path, 'train/' + path,
                 'chain/runs/v8/freeze1_code/' + path]
        p = next((c for c in cands if os.path.isfile(c)), None)
        if not p:
            miss += 1; misses.append(path); continue
        if any(os.path.isfile(c) and hashlib.sha256(open(c, 'rb').read()).hexdigest() == h for c in cands):
            ok += 1
        else:
            bad += 1; misses.append('BAD ' + path)
    print(f, 'ok', ok, 'bad', bad, 'missing', miss, misses[:6])
