"""Registered cells of v9 part C (TRIAGE B12 / R5 M1: cost behind the SAME channel; s28; `harness_v9p.py --part C` ->
runs/v9/harness_v9_C.json). Imported by expected_v9.py (main agent). Never run in parallel with another of our s28
parts (the s28-fault worker's cost cells included); host load recorded per block.

Settings (harness_v9p.py): five modes behind one load-generator process - bare_inproc (det.decide in the load process;
v8's "bare"), bare_channel (bare_server_v9.py: the SAME verified release through formats_v6.verify_bundle_v6, the
supervisor's installed code, same threads / env, served over the v9 plant channel with the same authentication and
frame MACs, NO supervisor checks), secure_off (v9 supervisor, production image, hash OFF), secure_hash (per-batch hash
ON), secure_range (weight_range_check ON). INTERLEAVED: 5 rounds; in each round all (mode, rate) blocks in a seeded
random order (random.Random(99100 + round)); block = 2-s warm-up + 15 s; Poisson arrivals (seed 99000 + 1000 round +
rate, identical for every mode of a round), one row per request, one connection per block, latency = completion -
scheduled arrival. 2,000 real X-IIoTID test rows (seed 9). All five servers up for the whole part.
Cell values: median over the 5 rounds of the PAIRED per-round difference of block p50s (A - B in the same round);
"internal" cells: median over the 5 blocks of the supervisor's own per-request counters (t_pre + t_post = checks,
t_decide = model call). Rates 10 and 50 rows/s registered; 200 rows/s and every pooled p95 / p99 DESCRIPTIVE.

known_before_freeze = false for every cell (v7 convention: these cells' registered seeds / rounds were never run).
DEVELOPMENT OBSERVATION (disclosed; the ranges below were set after it): one development run on s28 (2 rounds x 5-s
blocks, development seeds 99500+ / 99600+, load average 5-8, the s28-fault worker active) gave, at 10 / 50 rows/s:
channel - inproc 0.94 / 0.77 ms; secure_off - channel 2.27 / 2.39; secure_off - inproc 3.22 / 3.16 (v8: 3.13 /
3.09); hash - off 3.61 / 3.57 (v8: 3.78 / 3.81); range - off 0.60 / 0.56; supervisor internal checks 2.26 / 2.11 ms,
internal decide 2.58 / 2.44 ms; RSS supervisor - bare server 38.7 MB (supervisors ~279 MB, bare server 240 MB).
Ranges: centred on the development values, wide enough for a shared host whose load average reached 13 in v8, narrow
enough that each excludes the alternative conclusion named in its note; each width is stated.
"""

PART, FILE = "C", "harness_v9_C.json"


def C(cell, cls, known, note="", **oracle):
    return {"cell": cell, "part": PART, "file": FILE, "class": cls, "known_before_freeze": known, "oracle": oracle,
            "note": note}


def cells():
    out = []
    for rate in (10, 50):
        out += [
            C(f"C9_channel_minus_inproc_p50_ms_{rate}", "measurement", False,
              "bare_channel - bare_inproc: the plant channel (socket, framing, HMACs, client + server threads) without "
              "any supervisor check. Range [0.3, 2.0] ms, width 1.7 ms: excludes 'free' (< 0.3) and 'the channel "
              "explains most of v8's 3.1-ms supervisor overhead' (> 2.0)", range=[0.3, 2.0]),
            C(f"C9_secure_minus_channel_p50_ms_{rate}", "measurement", False,
              "secure_off - bare_channel: the supervisor's own request path behind the same channel (R5 M1 (a)). "
              "Range [1.0, 4.0] ms, width 3.0 ms: excludes 'checks negligible' (< 1) and 'more than v8's whole "
              "secure - bare difference + 1 ms'", range=[1.0, 4.0]),
            C(f"C9_secure_minus_inproc_p50_ms_{rate}", "measurement", False,
              "secure_off - bare_inproc: v8's comparison repeated on v9 code with interleaved blocks (v8 C: 3.13 / "
              "3.09 ms). Range [2.0, 5.5] ms, width 3.5 ms", range=[2.0, 5.5]),
            C(f"C9_hash_minus_off_p50_ms_{rate}", "measurement", False,
              "secure_hash - secure_off: two critical digests per one-row batch (v8 C: 3.78 / 3.81 ms, a DIFF against "
              "v8's [0.3, 3.0]). Range [2.5, 5.5] ms, width 3.0 ms: excludes 'sub-millisecond' and 'more than double "
              "v8'", range=[2.5, 5.5]),
            C(f"C9_range_minus_off_p50_ms_{rate}", "measurement", False,
              "secure_range - secure_off: the R9 weight range check (aminmax of every floating tensor + scalar "
              "compare) per one-row batch. Range [0.1, 1.5] ms, width 1.4 ms: excludes 'free' (< 0.1) and 'as costly "
              "as the per-batch hash' (>= 2.5)", range=[0.1, 1.5]),
            C(f"C9_secure_off_internal_checks_ms_{rate}", "measurement", False,
              "supervisor's own counters, hash off: (t_pre + t_post) per request = request checks before and after the "
              "model call (revocation lookup, freshness, extractor binding, parameter finiteness, input domain, "
              "consistency, score finiteness, alarm accounting). Range [1.0, 4.0] ms, width 3.0 ms",
              range=[1.0, 4.0]),
            C(f"C9_secure_off_internal_decide_ms_{rate}", "measurement", False,
              "supervisor's own t_decide per request (the model call incl. preprocessing). Range [1.5, 4.0] ms, width "
              "2.5 ms (bare in-process end-to-end p50 in v8: 2.8-3.0 ms)", range=[1.5, 4.0]),
        ]
    out.append(C("C9_supervisor_rss_minus_bare_server_mb", "measurement", False,
                 "RSS at the end: median of the three supervisors - the bare server (same release, same torch). "
                 "Range [15, 70] MB, width 55 MB: excludes 'no memory cost' and 'more than ~30 % of the bare server (240 MB in development)'",
                 range=[15.0, 70.0]))
    return out
