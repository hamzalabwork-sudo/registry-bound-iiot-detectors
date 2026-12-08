"""Analytic bytes-per-read model of the v6 ledger reader (work item 7), fitted to and validated on the W6 counters.
ANALYSIS script (written after the W6 run; not a registered cell).

  bytes/read = f * calls/read + h * headers/read + p * proof_rounds/read            (socket bytes, through the proxy)
f = per-RPC-call framing (HTTP request / response headers, TLS records, JSON envelope, eth_blockNumber); h = bytes per
header (eth_getBlockByNumber JSON); p = bytes per eth_getProof round. Fitted by least squares on all 9 readers (3 per
interval), validated by leave-one-interval-out prediction. Then the model is evaluated as a function of block rate r
and read interval I with the reader's rules (full linking for gaps <= 16, tip window of 5 headers beyond; a proof
round only when the confirmed stateRoot changed).
  python bwmodel_v6.py > runs/v6/bwmodel_v6.md   (+ runs/v6/bwmodel_v6.json)
"""
import json
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
RUNS = HERE / "runs" / "v6"


def main():
    d = json.loads((RUNS / "harness_v6_W.json").read_text())
    rows = []
    for r in d["rows"]:
        if r["cell"].endswith("_bytes_per_read") and "readers" in r:
            iv = float(r["cell"].split("_")[2].rstrip("s"))
            for x in r["readers"]:
                rows.append((iv, x["sock_per_read"], x["body_per_read"], x["calls_per_read"],
                             x["headers_fetched_per_read"], x["proof_rounds_per_read"]))
    A = np.array([[c, h, p] for _, _, _, c, h, p in rows])
    y = np.array([s for _, s, _, _, _, _ in rows])
    coef, *_ = np.linalg.lstsq(A, y, rcond=None)
    pred = A @ coef
    out = {"coef": {"f_per_call": coef[0], "h_per_header": coef[1], "p_per_proof": coef[2]},
           "fit": [{"interval": iv, "measured": s, "predicted": float(pv)} for (iv, s, *_), pv in zip(rows, pred)]}
    loo = []
    for iv in sorted({r[0] for r in rows}):
        tr = [i for i, r in enumerate(rows) if r[0] != iv]
        te = [i for i, r in enumerate(rows) if r[0] == iv]
        c2, *_ = np.linalg.lstsq(A[tr], y[tr], rcond=None)
        loo.append({"held_out_interval": iv, "measured_mean": float(y[te].mean()),
                    "predicted_mean": float((A[te] @ c2).mean())})
    out["leave_one_interval_out"] = loo
    cen = next((r for r in d["rows"] if r["cell"] == "W6_census"), {})
    empty = cen.get("empty", 0) / max(1, cen.get("blocks", 1))
    out["census"] = {k: cen.get(k) for k in ("blocks", "empty", "seconds", "gap_max", "gaps_over_30s")}
    f, h, p = coef
    grid = []
    for r in (0.1, 1.0):
        for I in (1, 10, 60, 600):
            g = r * I
            headers = g if g <= 16 else 5
            q = 1 - empty ** max(g, 1e-9)
            calls = 2 + (1 if headers else 0) + q
            grid.append({"blocks_per_s": r, "interval_s": I, "bytes_per_read": float(f * calls + h * headers + p * q),
                         "mb_per_day": float((f * calls + h * headers + p * q) * 86400 / I / 1e6)})
    out["model_grid"] = grid
    (RUNS / "bwmodel_v6.json").write_text(json.dumps(out, indent=1, default=float))
    print(f"# bandwidth model (fitted on {len(rows)} readers)\n\nf = {f:.0f} B per call, h = {h:.0f} B per header, "
          f"p = {p:.0f} B per proof round; empty-block share in the window {empty:.3f}\n")
    print("| held-out interval | measured | predicted |\n|---|---|---|")
    for x in loo:
        print(f"| {x['held_out_interval']:.0f} s | {x['measured_mean']:.0f} | {x['predicted_mean']:.0f} |")
    print("\n| blocks / s | interval (s) | bytes / read | MB / day |\n|---|---|---|---|")
    for x in grid:
        print(f"| {x['blocks_per_s']} | {x['interval_s']} | {x['bytes_per_read']:.0f} | {x['mb_per_day']:.1f} |")


if __name__ == "__main__":
    main()
