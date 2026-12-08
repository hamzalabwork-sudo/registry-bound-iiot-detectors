# Deviations from uq/UQ_PLAN.md (plan sha256 ce998e1e..., RFC 3161 2026-12-04 08:25:08Z) — logged before computing

D1 (2026-12-04, before any UQ computation) Wording correction: the plan says it was written "BEFORE any v6 result
   exists". That is inaccurate. v6 freeze 1 was stamped 07:08:35Z and v6 cells were running before the plan was
   stamped at 08:25:08Z (freeze 3 at 08:17:40Z). Accurate statement: the plan was written before the coordinator saw
   any v6 result (the v6 report arrived after 08:55Z), but v6 results already existed on disk. The UQ outputs are
   therefore labelled post hoc for both v5 and v6 data. The plan file itself is left untouched.
D2 U2: the v6 ledger bandwidth file keeps per-reader counters, not per-read values (v6 report). Bootstrap unit for
   the ledger is the reader (not the read); intervals are wider and are reported as such.
D3 U6: v6 has no revocation-latency part. U6 uses v5 FL (20 readers x 5 revocations) and v5 X/B channel delays only;
   v6 bandwidth/interval parameters are used for the poll-phase component.
D4 U1: v6 found PureChain seals no block without transactions (gaps 1,822 s and 126 s); the v5 census could not see
   stalls. U1 natural-stall inputs therefore include the v6 census in addition to v5, and the ledger scenarios are run
   both with and without the operator heartbeat (as measured in v6).

Added by the UQ run, 2026-12-04 09:06Z, after reading the input files and BEFORE computing any U1-U6 quantity:

D5 U1 (inputs / model details the plan does not fix):
   (a) Gap multisets. Only the v6 census (harness_v6_CEN.json, gap_hist) and the v6 W freeze-2 census record a gap
       multiset. The v5 census files record summaries only (census_1: count, span, median, max 477 s; census_2:
       blocks per minute) and cannot be bootstrapped as gap multisets. Natural-stall duration sources therefore are:
       N1 = v6 CEN gap histogram as recorded (literal plan reading; mixes heartbeat and no-heartbeat periods);
       N1-hb = gaps of the heartbeat-covered v6 W freeze-2 window (all 1 s); N2 = the measured stalls longer than
       max_block_age (477 s v5 census_1; 126 s and 1,822 s v6 CEN) - the only gaps that can change any policy's
       state. v5 census_2 contributes 0 such stalls (every full minute has >= 49 blocks). N2 is the no-heartbeat case
       of D4; with the heartbeat no stall > 1 s was observed (reported with a rule-of-three bound, not an estimate).
   (b) Natural stalls apply to the LEDGER only: no census of TUF timestamp gaps exists. TUF is run with the scenario
       durations only.
   (c) Episode process: alternating renewal - up-times Exp(rate lambda), then one episode; episodes do not overlap
       (the plan's Poisson rate is the rate during up-time; the effective rate lambda/(1 + lambda E[d]) is reported).
   (d) Offsets. fail_closed and bounded: v6 A6 (TUF) / AL (ledger) outage cells, 5 runs each (time to blind, last
       answer, recovery). Bounded at another B_off: time to blind = B_off + (measured TTB - 30 s) (overshoot assumed
       additive). degraded: v5 AD / A_tuf (v6 has no degraded cell). Restart gap (process down after a reboot): v5.1
       'gap' field (5 runs per backend). Bounded with a reboot inside an outage: v6 repeated-reboot cells (last answer
       - 30 s; recovery). degraded / fail_closed recovery after a reboot inside an outage: v5 reboot cells.
       Ledger natural stall (chain reachable, no new block): no measured ledger stall TTB exists (v5 hb-loss never
       stalled the chain); fail_closed blinds when the confirmed head is older than max_block_age = 30 s, i.e.
       28 s into the gap (c = 2 confirmations x the measured 1-s block interval) - a configuration-derived value;
       bounded blinds at 28 s + B_off + overshoot; recovery after the stall uses the measured fail_closed outage
       recovery as a proxy.
   (e) A reboot outside an episode blinds every policy for the restart gap; P(any blindness per day) and blind
       seconds include restart gaps and are also reported without them.
   (f) Stale-serving exposure = seconds per day during which decisions are served without a fresh confirmation
       (episode start until blind or episode end); the always-present freshness window (max_block_age) is not
       included.
D6 U2: (a) TUF per-read counters are identical across readers (604 B body, 512 B non-body, 2 requests): the bootstrap
   interval for TUF collapses to a point; stated. (b) TUF metadata growth vs tracks is reported per release / per new
   track from harness_v6_GT.json; no release frequency was measured, so none is assumed in MB/day. (c) Ledger: the
   per-read model bytes = f x calls + h x headers + p x proofs (bwmodel_v6 form) is refitted in every bootstrap draw
   with readers resampled within each interval (stratified; 3 readers x 3 intervals); calls / headers / proofs per read
   are functions of (block rate r, interval I) with the measured non-empty-block rate. (d) "Measured distribution" of
   the block rate = full-minute block counts of v5 census_2 plus the v6 W freeze-2 window. (e) v5 W ledger counters
   (calls, headers_linked, proof_rounds per reader) are used as an out-of-sample check of the v6 coefficients (the
   v5 reader design differs, so the v5 bytes are not modelled by the v6 counters). (f) No-keep-alive TUF variant =
   measured v5 TUF bytes per read (one handshake per read).
D7 U3: M = 10,000 simulated faults per (d, c) cell and draw; check schedule jittered x U(0.5, 1.5) as in M6; a fault
   counts as detected if a check STARTS inside the fault window (check duration ignored). Empirical comparison exists
   only at d = 50 ms, c = 0.25 s (M6 transient cells) and for persistent faults (time to detect vs the analytic
   residual-time distribution). Rows/s = the M6 request rate (50 / s), cross-checked with served / time-to-detect.
D8 U4: device groups: CIC IIoT 2025 = benign device (38 devices, r3 cluster definition); X-IIoTID = host pair of the
   benign vectors (r3 L1 without the hour). tau_-g = the frozen 1 % rule on validation benign vectors of all other
   groups; FPR of group g on its test benign events (occurrence-weighted) at tau_-g and at the deployed tau; own-site
   tau_g on group g's validation benign vectors only for groups with >= 100 validation benign vectors; held-out FPR only
   for groups with >= 100 test benign events. Scores = the stored exported-release scores (posthoc/out/art_scores_*),
   cluster ids from the local data caches; nothing is retrained. No M (bootstrap only); the convergence check is
   replaced by a B-doubling check (reported as such).
D9 U5: honest pool = 9 references (5 honest fine-tunes + 4 retrain seeds) per split, 99.5 % level (the v5 level);
   beta-binomial maximum likelihood with n = rows_accepted of each reference's argmax cell; Clopper-Pearson on pooled
   honest counts (ignores between-reference variation; labelled anti-conservative); bootstrap over the 9 references;
   exact permutation over C(14, 5) = 2,002 labellings; AUC with a stratified bootstrap. No M (bootstrap only); B-doubling
   check instead of M-doubling.
D10 U6: the FL result files keep only per-revocation summaries (min, p25, median, p75, max, mean of 20 readers); the
   ledger per-reader delays are recoverable from runs/v5/work/fl_out_ledger_*.jsonl (used only as a check), the TUF ones
   are not. Processing / propagation delay per revocation = the recorded per-revocation MINIMUM (fastest reader, poll
   phase ~0); gateway delay = that common delay + an independent poll phase U(0, I). The measured fleets were partly
   phase-synchronised (readers started together), so the model's spread differs from the measured spread; the model
   is validated at I = 2 s, N = 20 against the recorded per-revocation p50 / max (reported, not tuned). Push channel:
   bootstrap over the 6 single measured push / gossip delays (X01, X02, X07, B_ledger_04, V51 B_ledger_04, B_tuf_04),
   parallel delivery assumed.
D11 all: numpy / scipy / pandas / matplotlib live in the user site-packages, which python -I disables; every uq
   script adds that one directory explicitly (site.addsitedir) and is run with python -I from outside the scratchpad.

Added 2026-12-04 12:12Z (UTC) - POST HOC UQ AMENDMENT "v7", written after the round-6 reviews (reviews/round6/
TRIAGE.md B7; R4 M4, R5 M5, R8 M7) and BEFORE computing any amendment quantity. The reviews and every existing UQ output
had been read, so the amendment is post hoc with respect to all data. Existing files (UQ_PLAN.md, RESULTS_UQ.md,
u1-u6 scripts, uq/out/*) are not changed. New code: uq/u2_bandwidth_v7.py, uq/u1_offsets_v7.py; new outputs:
uq/out/u2_bandwidth_v7.json, uq/out/u1_offsets_v7.json; report: uq/RESULTS_UQ_V7.md.

D12 U2 chain-regime scenarios (replace the U2 bootstrap intervals as the reported uncertainty). No new measurement,
   no model: every regime value is a measured socket-bytes-per-read counter of the v6 reader on the same desktop ->
   PureChain path, 3 readers per interval, I = 1 / 10 / 60 s.
   (a) Regime B, "1 block/s burst (with our heartbeat)": the freeze-2 W window, chain/runs/v6/harness_v6_W.json
       (1,802 blocks in 1,836.8 s, 1,617 empty, max gap 1 s; one heartbeat tx every 10 s, 183 sent). Per-read bytes =
       each reader's sock_per_read.
   (b) Regime S, "no-heartbeat stall": the freeze-1 W window, chain/runs/v6/freeze1_results/harness_v6_W.json (1 block
       in 1,800.1 s, no heartbeat). Per-read bytes = each reader's sock_per_read, including the TLS reconnects of the
       60-s readers (connects 7-12) as measured. The CEN gaps of 126 s and 1,822 s (harness_v6_CEN.json; the 1,822-s
       gap is this window) and the v5 477-s gap (runs/v5/purechain_block_census_1.json) are the same regime; no bytes
       were measured during the 126-s and 477-s gaps, they are assigned regime-S bytes (assumption, stated).
   (c) MB/day for a day spent entirely in one regime = bytes/read x 86,400 / I / 1e6.
   (d) Reader-to-reader variation per regime and interval: mean of the 3 readers and their min-max; secondary, a
       Student-t 95 % interval for the mean (df = 2), valid only if the 3 readers were independent normal units (they
       are not: one window, one block process). The percentile bootstrap over 3 readers (U2) is not used.
   (e) Regime uncertainty: the share s of a day spent in regime S is unknown and is NOT estimated (the stalls come from
       windows with and without our own traffic; the 1,822-s stall was our own no-heartbeat run). MB/day(s) =
       (1 - s) x B + s x S is linear in s, so the amended interval per I is the regime envelope [min, max] over all 6
       readers of both regimes: a scenario range with no probability attached. Per-regime rows are also reported.
   (f) Regime-S bytes are those of a reader whose head does not advance; a gateway with max_block_age 30 s is stale for
       nearly all of such a stall (RESULTS_V6 5.13, U1). The W harness's fresh_ok counter is the reader's warm flag
       (lightclient_v6.py time_fresh = not cold), not a block-age check. Regime S is therefore not a cheaper operating
       point, and this will be stated next to its numbers.
   (g) Not included (as in U2): heartbeat transaction bytes (not measured), alert-sink traffic, the catch-up read at
       the end of a stall (not measured in either window). TUF bytes per read do not depend on the chain regime and
       are repeated unchanged from v6 WT (keep-alive) and v5 W_tuf (one handshake per read).
   (h) The U2 model extrapolations to 0.1 / 0.33 blocks/s and the crossover cells derived from them are not
       recomputed; given D13 they are withdrawn from the quotable list in RESULTS_UQ_V7. The U2 intervals [280.4,
       283.4] / [225.9, 229.4] / [21.6, 22.6] MB/day are superseded by the D12 ranges.
D13 U2 held-out checks of the bandwidth model, reported next to the D12 intervals.
   (a) Leave-one-interval-out (LOIO) exactly as chain/bwmodel_v6.py: for each held-out I in {1, 10, 60} s, least
       squares (f, h, p) on the 6 regime-B readers of the other two intervals; prediction for each held-out reader from
       its own measured counters (calls, headers_fetched, proof_rounds per read). Reported: predicted vs measured mean
       and per reader, signed error in bytes and in % of measured, fold coefficients, rank and condition number of the
       6 x 3 training design. Expected to reproduce bwmodel_v6.json (12,405 / -6,708 / 19,703 B); any difference is
       reported.
   (b) Held-out regime check: the all-9-reader regime-B coefficients (bwmodel_v6.json) applied to the regime-S readers'
       measured counters -> predicted vs measured bytes, signed error. And the U2 counter model as coded in
       uq/u2_bandwidth.py (imported unchanged, all-9-reader coefficients, kappa / tip-sync / residual calls as in its
       validation()) evaluated at r = 0 blocks/s, I = 1 / 10 / 60 s, vs the regime-S measurement (the coded model
       assumes the heartbeat's non-empty-block rate; reported whatever the result).
   (c) The in-sample errors (-0.6 % / +1.0 % / +0.9 %) and the v5 out-of-sample failure (+61 % / +220 % / +314 %) are
       restated from uq/out/u2_bandwidth.json, not recomputed.
D14 U1 availability: the intervals rest on 5 offsets.
   (a) Statement: every U1 interval rests on 5 measured runs per offset set (v6 A6 TUF / AL ledger fail_closed outage
       and bounded outage, 5 runs each; bounded repeated reboots 5; v5 / v5.1 reboot and restart-gap cells 5 each).
       They are percentile-bootstrap intervals over those 5 runs of the EXPECTED blind (stale) seconds per day (mean
       over M simulated days). They carry offset-resampling uncertainty only, given the scenario: not the day-to-day
       variation in the number of outages, not structural model error, not the dependence of the offsets on the read
       interval (offsets measured with a 2-s registry read and 75-s refused-connection outages; blackhole outages not
       measured); a percentile interval over n = 5 under-covers. Exact implication: for 5 exchangeable continuous
       offsets a future offset falls inside the measured [min, max] with probability 4/6 and above the max with 1/6.
   (b) Computation: list the 5 offsets per set from uq/out/u1_availability.json inputs_used; per-episode blind seconds
       range over the 5 runs (d - time to blind + recovery, min and max run); and, for ledger and TUF, outages of
       30 s / 5 min / 1 h at 1/day, no reboot, policies fail_closed and bounded 30 / 120 / 300 / 600 s, a DAY-LEVEL
       predictive Monte Carlo with the U1 model (alternating renewal, Exp up-times, fixed scenario duration,
       per-episode offsets drawn from the 5 measured runs, no bootstrap layer; u1_availability.day_add imported
       unchanged): P(blind > 0 on a day), mean, median, 90th / 99th percentile and max of blind and stale-serving
       seconds per day; M = 200,000 days, seed SeedSequence([20261204, 1, 7]); the same at 2M (stream 7, M doubled)
       as the convergence check; compared with the U1 interval for the expectation.
D15 all v7: POST HOC; master seed 20261204 (U2 v7 has no random component: ranges, means and t-intervals are exact);
   run with python -I, user site-packages added by uqcommon (D11), from outside the scratchpad; every output records
   input and code sha256 (uqcommon.meta). Nothing is fetched from the network or the chain.

Added 2026-12-04 12:16Z (UTC), AFTER computing the D12-D14 outputs (uq/out/u2_bandwidth_v7.json,
uq/out/u1_offsets_v7.json) - not pre-stated:
D16 U1 v7 diagnostic added after seeing the D14 outputs: the per-episode effect of the 5 offsets (<= 0.2 s ledger,
   <= 2.6 s TUF per episode) looked too small to produce the width of the U1 intervals (e.g. +/- 5.5 s on 298 s / day).
   Added to uq/u1_offsets_v7.py (re-run with the same seed; every D14 number is unchanged by construction): the
   standard deviation of the day-level blind and stale seconds per day, the Monte Carlo standard error of a mean over
   M = 10,000 days (sd / sqrt(10,000), the U1 M), its 95 % half width (1.96 x se), and the U1 95 % half width
   ((hi - lo) / 2), so the share of the U1 interval explained by Monte Carlo noise can be read. Labelled post hoc
   diagnostic in RESULTS_UQ_V7.
