"""Registered cells of part M (fault model on real rows, TRIAGE A5 / R9 M1-M2) for runs/v8/EXPECTED_V8.json; imported by
expected_v8.py. Run by `python harness_v8m.py --part M` on s28 (writes runs/v8/harness_v8_M.json).

Settings (harness_v8m.py): v8 fault-test image, same-account supervisor (--no-readonly-code), local TUF registry,
fresh supervisor per run, persistent fault written into every in-memory copy (<= 16) at 0 / 2 / 4 s of a 6-s window,
400 real X-IIoTID test rows (seed 7, as v7), one row per request (~37 rows/s), self-check every 0.25 s (jittered),
n = 20 runs per class and mode (seeds 8101-8120; v7 used 7101-7120). Modes: per-batch hash OFF / ON x quarantine OFF
(rebuild_limit 1000 / 1 s) / ON (rebuild_limit 2 / 600 s).

Targets (faultsearch_v8.py targets; rules fixed BEFORE the freeze; runs/v8/fault/targets_v8.json, identical on the desktop
and on s28 (torch 2.15.0+cpu)); tau = -2.336970 (float32):
  w_out_small_exp  : head.5.weight[0, 33] = 0.35188511 (row 0 = Normal logit; largest positive |w| < 1); bit 30 ->
                     1.1974e+38 (finite)
  w_grad_small_exp : features.7.weight flat index 88 = 0.07646001 (tensor with the largest validation-gradient L2 norm
                     30.66 among non-output tensors; entry with |w| < 1 and the largest |gradient|); bit 30 -> 2.6018e+37
Pre-registration check on VALIDATION rows only (2,000 attack + 2,000 benign, seed 801; never the test rows): with the
flip applied, w_out: 90 attack rows decided benign with a finite score, 72 rows with a non-finite score (refused by the
serving guard), 0 false alarms; w_grad: 810 attack rows decided benign, 1,649 false alarms, 4 non-finite rows. So both
flips are finite-and-damaging on a share of rows; the live outcome on the test rows was NOT observed before the freeze
(known_before_freeze false; only blinded smokes ran).
Oracle logic: with the per-batch hash ON no decision may be served from a tampered state ([0, 0]); with it OFF the
periodic self-check leaves a detection window in which wrong decisions are served ([1, 100000]: the opposite
conclusion, zero, is excluded). Detection must happen in 20/20 runs in every mode; injection (1-16 copies found at
the first write, never > 16 at any write) in 20/20 runs (harness control). Blinded smoke (2 seeds, outcomes hidden)
showed 5-10 copies per write and, in q_on / unrepaired cases, 0 copies at a later write (expected).
"""

CLASSES = ["w_out_small_exp", "w_grad_small_exp"]
MODES = [("bh_off", "q_off"), ("bh_on", "q_off"), ("bh_off", "q_on"), ("bh_on", "q_on")]


def _c(cell, cls, known, note, **oracle):
    return {"cell": cell, "part": "M", "file": "harness_v8_M.json", "class": cls, "known_before_freeze": known,
            "oracle": oracle, "note": note}


def cells():
    out = []
    for c in CLASSES:
        for bh, q in MODES:
            p = f"M8_{c}_{bh}_{q}"
            on = bh == "bh_on"
            out += [
                _c(f"{p}_injected", "control", False, "harness: 1-16 in-memory copies found and flipped at the first "
                   "write, never > 16 (a later write may find 0 copies when the fault was not repaired)",
                   expect="injected", min_count=[20, 20]),
                _c(f"{p}_detected", "protection", False,
                   "per-batch hash (next batch)" if on else "periodic self-check / serving guard",
                   expect="detected", min_count=[20, 20]),
                _c(f"{p}_wrong_total", "protection" if on else "limit", False,
                   "R9 M2: per-batch pre/post hash -> no decision from a tampered state" if on else
                   "R9 M1: finite huge weight passes the NaN guard until the periodic check",
                   range=[0, 0] if on else [1, 100000]),
                _c(f"{p}_missed_attacks_total", "protection" if on else "limit", False,
                   "attack rows the reference alarms on, decided benign", range=[0, 0] if on else [1, 100000]),
            ]
    return out
