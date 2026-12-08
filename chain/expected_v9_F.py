"""Registered cells of part F (R9 M3 range check vs per-batch hash: cost + detection; R9 M4 hash cost profile; R9 M5
served release) for runs/v9/EXPECTED_V9.json; imported by expected_v9.py. Run by `python harness_v9f.py --part F` on
s28 (writes runs/v9/harness_v9_F.json). Cell names F9_*.

Release: the SERVED 25-feature X-IIoTID network-only release (runs/v8/detector/export_xiiotid_netonly_v8_stream,
tau 0xbeeaf7e9 = -0.45892), NOT the 33-feature release of the v8 part M (R9 M5). Live rows: the 200 split-clean test
rows of the v8 serve check (e2e_rows_xiiotid_netonly_v8.npz; 100 attack + 100 benign, interleaved), ~38 rows/s.

FAULT TARGETS (faultsearch_v9.py targets; rules in its docstring; VALIDATION rows only - 2,000 attack + 2,000 benign of
the v8 split's validation set, seed 901; screen 600 alarmed attack + 300 benign, seed 903; runs/v9/fault/targets_v9.json,
computed on the desktop (torch 2.14.1), checked on s28 with `faultsearch_v9.py verify`). Validation effect with the change
applied (of 4,000 rows: missed attacks / false alarms / changed with a finite score / non-finite rows):
  out of range (a per-tensor range check sees them):
    w_out_small_exp  head.5.weight[16] (row 0) 0.4105 -> 1.397e38 (bit 30)      302 /  0 /  303 /  244
    w_grad_small_exp features.3.weight[165] 0.1538 -> 5.235e37 (bit 30)          76 / 64 /  141 / 2,836
    bias_small_exp   features.0.bias[10] 0.3060 -> 1.041e38 (bit 30)          1,940 /  0 / 1,973 /    0
  in range (value finite and inside the tensor's verified [min, max] = [-0.5057, 0.5318]):
    inr_sign         features.0.bias[3] -0.3331 -> +0.3331 (bit 31)          1,735 /  1 / 1,767 /    0
    inr_mant         features.0.bias[3] -0.3331 -> -0.1665 (bit 23)            146 / 95 /  261 /    0
    inr_bias_value   features.0.bias[3] -0.3331 -> 0.5318 (tensor max)       1,932 /  0 / 1,964 /    0
(So a single IN-RANGE change of one first-layer bias silences ~87-97 % of the alarmed validation attacks; a range check
cannot see it.) The live outcomes on the TEST rows were NOT observed before the freeze (no live injection, no offline
evaluation on test rows; only the blinded smoke ran) -> fault cells known_before_freeze false.

PREDICTION MODEL for wrong decisions without a per-batch check (modes "off" and, for the in-range classes, "range"):
wrong = R x p, R = rows served while a fault is live and undetected over 20 runs x 3 writes, p = validation share of
rows whose decision changes with a finite score. R is calibrated on v8 part M (same stream rate, window, self-check
interval 0.25 s): 8 / 0.0225 = 356, 190 / 0.615 = 309, 185 / 0.4725 = 392 -> R in [300, 400]. Registered band:
[floor(300 p / 2.5), ceil(400 p x 2.5)] (a factor of ~8 in width; it allows the test rows to differ from validation by
2.5x). Missed attacks: the same with p_missed = validation missed / 4,000. Exception w_grad_small_exp: 71 % of rows get
a NON-FINITE score, so the serving guard refuses the batch and starts the fault path at the first such row (~1.4 rows
after a write): expected finite rows before detection 0.41 per write x 60 writes x 0.12 changed share ~ 3 -> [0, 15]
(the lower bound 0 cannot fail; stated).
Detection: every class is detected 20/20 in every mode (the periodic self-check hashes the weights every 0.25 s).
Range / hash modes: the check runs BEFORE and AFTER every batch, so a batch is served only from an unchanged (hash) /
in-range (range) state -> 0 wrong decisions for the classes the check sees; time to detect = the next batch
(<= 26 ms + alert path) -> median in [-5, 60] ms. Off mode: periodic check (v8: medians 121-170 ms) -> [40, 400] ms,
except w_grad (non-finite guard on the next row: [0, 80] ms) and w_out (6 % non-finite rows: [20, 400] ms).
LIMIT cells (the contrast that can fail): the range check fires in 0 of 20 runs for each in-range class and serves the
same wrong decisions as mode off; the per-batch hash fires in >= 18 / 20 runs for every class.
"range fired" counts runs whose range mismatch counter moved; >= 18 of 20 (not 20) because the periodic self-check can
detect a write before the next batch (~10 % per write, 3 writes per run).
"""

ROWS_LO, ROWS_HI, BAND = 300, 400, 2.5
# validation effect (of 4,000 rows) from runs/v9/fault/targets_v9.json: (changed_finite, missed_attacks, false_alarms)
VAL = {"w_out_small_exp": (303, 302, 0), "w_grad_small_exp": (141, 76, 64), "bias_small_exp": (1973, 1940, 0),
       "inr_sign": (1767, 1735, 1), "inr_mant": (261, 146, 95), "inr_bias_value": (1964, 1932, 0)}
OUT_OF_RANGE = ["w_out_small_exp", "w_grad_small_exp", "bias_small_exp"]
IN_RANGE = ["inr_sign", "inr_mant", "inr_bias_value"]
CLASSES = OUT_OF_RANGE + IN_RANGE
MODES = ["off", "range", "hash"]
N = 20


def C(cell, part, cls, known, note="", **oracle):
    return {"cell": cell, "part": part, "file": f"harness_v9_{part}.json", "class": cls, "known_before_freeze": known,
            "oracle": oracle, "note": note}


def band(count):
    import math
    p = count / 4000.0
    return [int(math.floor(ROWS_LO * p / BAND)), int(math.ceil(ROWS_HI * p * BAND))]


def fault_cells():
    out = []
    for c in CLASSES:
        sees = c in OUT_OF_RANGE
        ch, mi, fa = VAL[c]
        for m in MODES:
            p = f"F9_{c}_{m}"
            protected = m == "hash" or (m == "range" and sees)
            out.append(C(f"{p}_injected", "F", "control", False, "harness: 1-16 in-memory copies found and written at "
                         "the first write, never > 16", expect="injected", min_count=[N, N]))
            out.append(C(f"{p}_detected", "F", "protection", False, "periodic self-check / serving guards / per-batch "
                         "check", expect="detected", min_count=[N, N]))
            if protected:
                out.append(C(f"{p}_wrong_total", "F", "protection", False,
                             "per-batch check before and after every batch -> no decision from a changed state",
                             range=[0, 0]))
                out.append(C(f"{p}_missed_attacks_total", "F", "protection", False, "", range=[0, 0]))
                out.append(C(f"{p}_ttd_median_ms", "F", "measurement", False, "next batch", range=[-5.0, 60.0]))
            else:
                lim = "limit" if (m == "off" or not sees) else "measurement"
                note = ("in-range change: the range check cannot see it (same as mode off)" if m == "range" else
                        "periodic check only: wrong decisions until it runs")
                if c == "w_grad_small_exp":
                    out.append(C(f"{p}_wrong_total", "F", lim, False, note + "; non-finite guard first (see docstring)",
                                 range=[0, 15]))
                    out.append(C(f"{p}_missed_attacks_total", "F", lim, False, "", range=[0, 15]))
                    out.append(C(f"{p}_ttd_median_ms", "F", "measurement", False, "non-finite guard on the next row",
                                 range=[0.0, 80.0]))
                else:
                    out.append(C(f"{p}_wrong_total", "F", lim, False, note + f"; R x p, p = {ch}/4000",
                                 range=band(ch)))
                    out.append(C(f"{p}_missed_attacks_total", "F", lim, False, f"p = {mi}/4000", range=band(mi)))
                    out.append(C(f"{p}_ttd_median_ms", "F", "measurement", False, "periodic self-check (0.25 s)",
                                 range=[20.0, 400.0] if c == "w_out_small_exp" else [40.0, 400.0]))
                if c == "inr_mant":
                    out.append(C(f"{p}_false_alarms_total", "F", lim, False, f"p = {fa}/4000", range=band(fa)))
            out.append(C(f"{p}_unavailable_fraction", "F", "measurement", False, "refused rows / requests in the 6-s "
                         "window (v8: 0.001-0.015 without quarantine)", range=[0.0, 0.1]))
            if m == "range":
                out.append(C(f"{p}_range_fired_runs", "F", "protection" if sees else "limit", False,
                             "range mismatch counter moved" if sees else
                             "R9 M3: an in-range change passes the range check in every run",
                             range=[18, 20] if sees else [0, 0]))
            if m == "hash":
                out.append(C(f"{p}_hash_fired_runs", "F", "protection", False, "hash mismatch counter moved",
                             range=[18, 20]))
    return out


def offline_cells():
    out = []
    for c in CLASSES:
        out.append(C(f"F9_offline_range_check_{c}", "F", "control" if c in OUT_OF_RANGE else "limit", True,
                     "range_ok on the verified detector with the class applied (implied by targets_v9.json "
                     "new_value_in_tensor_range)", expect="detected" if c in OUT_OF_RANGE else "missed"))
        out.append(C(f"F9_offline_digest_{c}", "F", "control", True, "critical_digest changes for every class",
                     expect="detected"))
    out.append(C("F9_offline_restored", "F", "control", True, "state restored after the offline controls",
                 expect="restored"))
    return out


def cost_cells():
    """R9 M4. Development runs on s28 (2026-12-08, host load 5-13 from other users) showed every cost number below
    (known_before_freeze true) except where stated; ranges are ~2x around the development value (shared host).
    Development values (dev_cost1 = range check before the dev fixes; dev_cost2 = final code):
      bare critical_digest HOT 0.47 ms (v8: 0.49): hashlib 0.30 (65 %), per-tensor convert 0.086, state_dict() 0.058,
      scalars 0.019; sha256 of the 155,496 bytes alone 0.28 ms (no SHA extensions on the i9-10940X).
      SPACED by idle 26-ms gaps: 1.90 ms (4.0x; every part 3.5-5x slower; thread CPU = wall: no waiting);
      SPACED by busy-waiting: 0.55 ms (1.17x) -> the idle gap (cold caches / clock after idle), not the spacing.
      REQUEST pattern (digest, decide one row, digest per 26 ms): two digests 3.51 ms; in-gateway per-batch hash at
      ~38 rows/s 3.41 ms (ratio 0.97); process CPU per batch hash - off 3.19 ms (CPU / wall 0.94: CPU work, not lock
      or GIL waiting); closed loop 1.67 ms per batch (0.49x the stream value); saturation 235 rows/s with the hash vs
      336 without (0.70); the gateway's other threads (self-check every 0.25 s) add ~5 % in the bare replica.
      range_ok: torch.aminmax version 50 us hot / 364 us idle-spaced; final numpy version (one copy into a per-thread
      buffer + element-wise compare, one struct.pack for the scalars) 40 us hot / 303 us idle-spaced.
      dev_cost2 (final code, load 7-10): bare hot 0.46 ms, idle-spaced 1.86 (4.0x), busy-spaced 0.55 (1.2x), hashlib
      share 0.66; in-gateway hash 3.52 ms per batch at ~38 rows/s (CPU / wall 0.99; bare request / gateway 0.99),
      1.75 ms closed loop (0.50x); range check 0.44 ms per batch (two checks) at ~38 rows/s, 0.21 closed loop;
      hash / range 8.1; closed-loop rows/s off 365, range 335 (0.92), hash 228 (0.63), both 212 (0.58)."""
    k = True
    out = [
        C("F9_cost_bare_parts_digest_equal", "F", "control", k, "the instrumented digest equals critical_digest",
          expect="equal"),
        C("F9_cost_bare_digest_hot_ms", "F", "measurement", k, "v8 microbenchmark reproduced (dev 0.47)",
          range=[0.3, 0.9]),
        C("F9_cost_bare_digest_spaced_sleep_ms", "F", "measurement", k, "dev 1.90", range=[1.0, 3.5]),
        C("F9_cost_bare_sleep_over_hot", "F", "explanation", k, "idle gaps make each digest >= 2x slower (dev 4.0)",
          range=[2.0, 8.0]),
        C("F9_cost_bare_spin_over_hot", "F", "explanation", k, "busy gaps do not (dev 1.17)", range=[0.8, 1.6]),
        C("F9_cost_bare_hashlib_share_hot", "F", "explanation", k, "SHA-256 dominates the hot digest (dev 0.65)",
          range=[0.45, 0.85]),
        C("F9_cost_bare_sha256only_hot_ms", "F", "measurement", k, "dev 0.28", range=[0.15, 0.5]),
        C("F9_cost_bare_range_ok_hot_us", "F", "measurement", k, "final range_ok, dev 40 us", range=[10.0, 100.0]),
        C("F9_cost_gw_hash_ms_per_batch_stream", "F", "measurement", k, "dev 3.41 (v8 3.47 at 10 rows/s)",
          range=[2.0, 5.5]),
        C("F9_cost_gw_hash_ms_per_batch_closed", "F", "measurement", k, "dev 1.67 (v8 1.7-1.9 at saturation)",
          range=[0.8, 2.8]),
        C("F9_cost_gw_hash_closed_over_stream", "F", "explanation", k, "per-batch cost falls when the gateway is "
          "busy (dev 0.49)", range=[0.25, 0.75]),
        C("F9_cost_gw_hash_cpu_over_wall_stream", "F", "explanation", k, "CPU, not waiting (dev 0.94)",
          range=[0.7, 1.3]),
        C("F9_cost_gw_hash_stream_over_bare_request", "F", "explanation", k, "the bare process with the gateway's "
          "call pattern reproduces the in-gateway cost (dev 0.97)", range=[0.6, 1.6]),
        C("F9_cost_gw_hash_stream_over_bare_hot2", "F", "explanation", k, "R9's gap (in-gateway / two hot bare "
          "digests; dev 3.6)", range=[2.0, 6.0]),
        C("F9_cost_gw_range_ms_per_batch_stream", "F", "measurement", k, "two range checks per batch, idle-gap "
          "pattern (dev_cost2 0.44)", range=[0.1, 0.9]),
        C("F9_cost_gw_hash_over_range_stream", "F", "contrast", k, "per batch the hash costs >= 4x the range check "
          "(dev 8.1)", range=[4.0, 30.0]),
        C("F9_cost_gw_closed_hash_over_off_throughput", "F", "measurement", k, "dev 0.70", range=[0.5, 0.9]),
        C("F9_cost_gw_closed_range_over_off_throughput", "F", "measurement", k, "dev 0.99 (old range code), 0.92 "
          "(final)", range=[0.8, 1.1]),
    ]
    for c in CLASSES:
        out.append(C(f"F9_{c}_range_range_ms_per_batch", "F", "measurement", True, "fault-test image, fault runs "
                     "(a class-independent cost; the dev class showed 0.56 ms before the last range_ok speed-up; "
                     "production image 0.44)", range=[0.1, 0.9]))
        out.append(C(f"F9_{c}_hash_hash_ms_per_batch", "F", "measurement", True, "fault-test image, fault runs (v8 "
                     "3.57-3.63; dev class 3.18)", range=[2.0, 5.5]))
    return out


def cells():
    return offline_cells() + fault_cells() + cost_cells()


if __name__ == "__main__":
    cs = cells()
    names = [c["cell"] for c in cs]
    assert len(names) == len(set(names)), "duplicate cells"
    for c in cs:
        print(c["cell"], c["class"], c["known_before_freeze"], c["oracle"])
    print(len(cs), "cells;", sum(c["known_before_freeze"] for c in cs), "known before the freeze")
