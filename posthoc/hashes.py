"""POST HOC (R7 M7, R4 M5, TRIAGE D6). (a) SHA-256, size and modification time of every raw dataset source file read by
the audit loader (data/datasets.py SPECS); (b) SHA-256 and mtime of every audit / preprocessing / cache file that is
NOT covered by FROZEN_P4.txt (which hashes only PROTOCOL_P4.md, train/*.py, train/*.sh and the split hashes), with
its mtime relative to the freeze (2026-12-01T08:39:38Z).

  python hashes.py -> out/hashes.json, out/hashes.csv
"""
import datetime as dt
import re

import pandas as pd

from common import DATA, OUT, P4, TRAIN, jdump
import datasets as dsmod
from p4common import sha256_file

FREEZE = dt.datetime(2026, 12, 1, 8, 39, 38, tzinfo=dt.timezone.utc)


def info(p, role):
    st = p.stat()
    m = dt.datetime.fromtimestamp(st.st_mtime, tz=dt.timezone.utc)
    return {"role": role, "path": str(p.relative_to(P4.parent)).replace("\\", "/"), "bytes": st.st_size,
            "sha256": sha256_file(p), "mtime_utc": m.isoformat(timespec="seconds"),
            "before_freeze": m < FREEZE}


def main():
    rows = []
    used = {"x_iiotid": "X-IIoTID (detection: xiiotid, xiiotid_random)",
            "edge_iiotset": "Edge-IIoTset DNN file (detection: edge8, edge8_noseq)",
            "cic_iiot2025": "CIC IIoT 2025 1-s windows (detection: cic2025, cic2025_time)",
            "wustl_iiot": "WUSTL-IIoT-2021 (latency workload only)",
            "ciciot2023": "CICIoT2023 prep sample (audited, then dropped; no claim)"}
    for ds, sp in dsmod.SPECS.items():
        ps = sp["path"] if isinstance(sp["path"], list) else [sp["path"]]
        for p in ps:
            rows.append(info(p, "raw source: " + used[ds]))
            print(rows[-1]["path"], rows[-1]["sha256"], flush=True)
    frozen = set(re.findall(r"\*(\S+)", (P4 / "FROZEN_P4.txt").read_text(encoding="utf-8")))
    for p in sorted(DATA.glob("*.py")):
        rows.append(info(p, "audit code (not in freeze)"))
    for p in sorted((DATA / "out").glob("*")):
        rows.append(info(p, "audit output (not in freeze; *_splits.npz pinned only via the split hashes)"))
    for p in [P4 / "DATA_AUDIT.md", P4 / "PLAN.md"]:
        rows.append(info(p, "audit/plan document (not in freeze)"))
    for p in sorted((TRAIN / "cache").glob("*")):
        rows.append(info(p, "training cache (not in freeze; content pinned via split hashes in FROZEN_P4.txt)"))
    for p in sorted(TRAIN.glob("*.py")) + sorted(TRAIN.glob("*.sh")):
        if p.name not in frozen:
            rows.append(info(p, "train/ file NOT in freeze"))
    for p in sorted((DATA / "cache").glob("*.pkl")):
        rows.append(info(p, "audit loader cache (derived; not in freeze)"))
    df = pd.DataFrame(rows)
    df.to_csv(OUT / "hashes.csv", index=False)
    jdump(OUT / "hashes.json", {"freeze_utc": FREEZE.isoformat(), "frozen_files": sorted(frozen), "files": rows})
    print(df[["role", "path", "before_freeze"]].to_string())


if __name__ == "__main__":
    main()
