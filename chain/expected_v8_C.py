"""Registered cells of part C (cost on v8 code, TRIAGE B6 / R3, R5, R10) for runs/v8/EXPECTED_V8.json; imported by
expected_v8.py. Run by `python harness_v8m.py --part C` on s28 (writes runs/v8/harness_v8_C.json), never in parallel
with another of our s28 parts; host load recorded before / after every rate cell.

Settings (harness_v8m.py): BARE = the verified detector in a separate process (torch threads 2 / interop 1, the
supervisor configuration's OMP / MKL variables); SECURE = v8 supervisor, PRODUCTION image, plant channel, per-batch
hash OFF / ON; open-loop Poisson arrivals, one row per request, one connection, latency = completion - scheduled
arrival; rates 10 / 50 / 200 then 400 / 800 / 1600 / 3200 until the first saturated rate (achieved < 0.9 x offered in
>= half of the repetitions); 5 repetitions x 15 s (+2 s warm-up); 2,000 REAL X-IIoTID test rows (seed 9).
Cell values are medians over the 5 repetitions of each repetition's p50.

Development observation (known before the freeze): gateway_v8.critical_digest on s28 (2 torch threads, host load
6.8 with our POST HOC search running): median 0.517 ms, p95 0.702 ms per digest (a batch computes two); detector
decide() for one row: median 0.888 ms. The latency cells were NOT observed (only a blinded smoke ran).
Oracle logic: digest median in [0.1, 1.5] ms ("sub-millisecond, comparable to one inference": excludes both
"negligible" and "costlier than the request"); per-batch hash ON - OFF at 10 / 50 rows/s in [0.3, 3.0] ms (a
measurable but small cost: excludes "no cost" and "> 3 ms"); secure - bare at 10 / 50 rows/s in [1.0, 20.0] ms
(excludes "no overhead" and "prohibitive"); the secure supervisor's maximum throughput is below bare's.
Saturation rates, CPU fractions and the 200-rows/s and sweep latencies are DESCRIPTIVE (not registered).
"""


def _c(cell, cls, known, note, **oracle):
    return {"cell": cell, "part": "C", "file": "harness_v8_C.json", "class": cls, "known_before_freeze": known,
            "oracle": oracle, "note": note}


def cells():
    return [
        _c("C8_batch_hash_digest_median_ms", "measurement", True,
           "dev microbenchmark on s28: 0.517 ms (load 6.8)", range=[0.1, 1.5]),
        _c("C8_hash_on_minus_off_p50_ms_10", "measurement", False, "two digests per one-row batch",
           range=[0.3, 3.0]),
        _c("C8_hash_on_minus_off_p50_ms_50", "measurement", False, "two digests per one-row batch",
           range=[0.3, 3.0]),
        _c("C8_secure_minus_bare_p50_ms_10", "measurement", False,
           "plant channel + supervisor checks vs detector call", range=[1.0, 20.0]),
        _c("C8_secure_minus_bare_p50_ms_50", "measurement", False,
           "plant channel + supervisor checks vs detector call", range=[1.0, 20.0]),
        _c("C8_secure_max_throughput_below_bare", "measurement", False, "max achieved rows/s over the sweep",
           expect="secure_lower"),
    ]
