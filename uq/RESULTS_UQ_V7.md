# Paper 4 - UQ amendment v7 (POST HOC, written after the round-6 reviews)

**Status: POST HOC AMENDMENT.** Written on 2026-12-04 after the round-6 reviews (`reviews/round6/TRIAGE.md` B7;
R4 M4, R5 M5, R8 M7) had been read, and after every existing UQ output had been seen. It amends U2 (bandwidth) and
annotates U1 (availability) of `uq/RESULTS_UQ.md`. Nothing in it is pre-registered or confirmatory. `uq/UQ_PLAN.md`,
`uq/RESULTS_UQ.md`, the scripts `uq/u1_availability.py` to `uq/u6_fleet.py` and `uq/out/u*.json` are unchanged.

What the amendment does was written into `uq/DEVIATIONS.md` before any amendment number was computed:
D12 to D15 at 2026-12-04 12:12Z (UTC). One diagnostic, D16, was added at 12:16Z, after the D12 to D14 outputs had been
seen, and is labelled as such below. No new measurement was made, and no network or chain access was used.

| | file | sha256 (first 16 hex; full values in each JSON `meta`) |
|---|---|---|
| code | `uq/u2_bandwidth_v7.py` | 49c7e9fdce0a542e (imports `uq/u2_bandwidth.py` unchanged, ba250bdca51e9c65) |
| code | `uq/u1_offsets_v7.py` | 7d8a8dc734213fb5 (imports `uq/u1_availability.py` unchanged, 74a6181ccdd57d5d) |
| code | `uq/uqcommon.py` | 2cf5c973124fd847 (unchanged) |
| output | `uq/out/u2_bandwidth_v7.json` | - |
| output | `uq/out/u1_offsets_v7.json` | - |
| input | `chain/runs/v6/harness_v6_W.json` (freeze 2, heartbeat) | 25d7b9204281af3c |
| input | `chain/runs/v6/freeze1_results/harness_v6_W.json` (freeze 1, no heartbeat) | 23a1701c6b418a51 |
| input | `chain/runs/v6/harness_v6_CEN.json` | 52742bac0e0a24f7 |
| input | `chain/runs/v5/purechain_block_census_1.json` | 0b1fb498ff151a45 |
| input | `chain/runs/v6/bwmodel_v6.json` | 0d671bde1f42a3ae |
| input | `chain/runs/v6/harness_v6_WT.json` | 514e5bd841b754a6 |
| input | `chain/runs/v5/harness_v5_W_tuf.json` | aef7b087d8cc5d31 |
| input | `uq/out/u2_bandwidth.json` | 9e4a842077b47217 |
| input | `uq/out/u1_availability.json` | a5893ea23d79ff1f |

Both scripts were run with `python -I` from the project directory; `uqcommon` adds the user site-packages directory
(D11). U2 v7 has no random component. U1 v7 uses the seed `SeedSequence([20261204, 1, 7])` with M = 200,000 simulated
days, and the convergence check reruns it at 2M with the same seed. Python wrote two new bytecode caches,
`uq/__pycache__/u1_availability.cpython-314.pyc` and `u2_bandwidth.cpython-314.pyc`, when it imported the unchanged
modules. No existing file was modified except the append to `uq/DEVIATIONS.md`.

---

## A. U2 amended: bandwidth per chain regime (D12)

**Why.** The U2 intervals (282.1 [280.4, 283.4] / 227.9 [225.9, 229.4] / 22.0 [21.6, 22.6] MB/day at 1 / 10 / 60 s)
come from resampling 3 concurrent readers per interval in one 30-min window. Those readers share one block process,
so the intervals leave out the largest source of variation: how the chain behaves. PureChain seals blocks on demand.
With our 10-s heartbeat it sealed ~1 block/s; without the heartbeat it sealed nothing for 30 min (RESULTS_V6 5.8,
5.13). **The U2 intervals are superseded.**

One check against the measurement: the U2 10-s interval [225.9, 229.4] does not contain any of the 3 measured 10-s
readers (220.9 to 224.4 MB/day), nor their mean (222.9). The U2 1-s median of 282.1 lies above the largest measured
1-s reader (281.6).

**Regimes.** Both are measured with the same v6 reader on the same desktop -> PureChain HTTPS path (through the
antivirus TLS proxy), 3 readers per interval. Every value below is a measured socket-bytes-per-read counter; no model
is involved.
- **B, "1 block/s burst (with our heartbeat)":** freeze-2 W window. 1,802 blocks in 1,836.8 s, 1,617 of them empty,
  maximum gap 1 s; 183 heartbeat transactions (one every 10 s).
- **S, "no-heartbeat stall":** freeze-1 W window. 1 block in 1,800.1 s and no heartbeat. Every read was a single
  `eth_blockNumber` call answered from the cache (calls 1.0, headers 0, proofs 0 per read). The 60-s readers
  reconnected 12, 7 and 9 times (TLS re-handshakes after idle closes), and these handshakes are in the measured bytes.
  - The CEN gaps of 1,822 s (this same window) and 126 s, and the v5 gap of 477 s, belong to the same regime.
  - No bytes were measured during the 126-s and 477-s gaps; they are assumed to cost the regime-S bytes.

MB/day assumes a whole day in one regime: bytes/read x 86,400 / I / 1e6.

**Notation.** Each cell shows the mean of the 3 readers, then `[min - max of the 3 readers]`, then `{t95}`. `{t95}` is
a Student-t 95 % interval for the mean with df = 2. It would be valid only if the readers were independent normal
units, which they are not: all three ran in one window on one chain. It is given as a secondary figure. No percentile
bootstrap is used.

| regime | I | bytes / read | MB / day per gateway |
|---|---|---|---|
| B burst (heartbeat) | 1 s | 3,250 [3,241 - 3,260] {3,227, 3,274} | 280.8 [280.0 - 281.6] {278.8, 282.8} |
| B burst (heartbeat) | 10 s | 25,798 [25,561 - 25,967] {25,273, 26,322} | 222.9 [220.9 - 224.4] {218.4, 227.4} |
| B burst (heartbeat) | 60 s | 15,137 [14,898 - 15,539] {14,267, 16,007} | 21.80 [21.45 - 22.38] {20.54, 23.05} |
| S stall (no heartbeat) | 1 s | 450.0 [450.0 - 450.0] (identical readers) | 38.88 [38.88 - 38.88] |
| S stall (no heartbeat) | 10 s | 450.4 [450.4 - 450.4] (identical readers) | 3.89 [3.89 - 3.89] |
| S stall (no heartbeat) | 60 s | 1,784 [1,409 - 2,214] {777, 2,791} | 2.57 [2.03 - 3.19] {1.12, 4.02} |

**Amended interval: the regime envelope.** It is the range over all 6 readers of both regimes. It is a scenario range
with no probability attached. A day spent partly in each regime costs MB/day(s) = (1 - s) x B + s x S, where s is the
share of the day in a stall. This is linear in s, so every mixture lies inside the envelope. s is **not estimated**:
the stalls we saw come from windows with and without our own traffic, and the 1,822-s stall was our own
no-heartbeat run.

| I | bytes / read, envelope | MB / day per gateway, envelope | superseded U2 value (MB / day) |
|---|---|---|---|
| 1 s | [450, 3,260] | **[38.9, 281.6]** | 282.1 [280.4, 283.4] |
| 10 s | [450, 25,967] | **[3.89, 224.4]** | 227.9 [225.9, 229.4] |
| 60 s | [1,409, 15,539] | **[2.03, 22.38]** | 22.0 [21.6, 22.6] |

**TUF does not depend on the chain regime.** The TUF figures are repeated unchanged: keep-alive (v6 WT, s28 loopback)
1,116 B per read, i.e. 96.4 / 9.64 / 1.61 MB/day at 1 / 10 / 60 s; one TLS handshake per read (v5) 3,244 B per read,
i.e. 280.3 / 28.0 / 4.67 MB/day. In regime B the ledger costs 2.91x / 23.1x / 13.6x keep-alive TUF per read. These
ratios are quotients of the tabled means, not the U2 model's 23.6x.

**How to read regime S.** It is **not a cheaper operating point.** Regime-S bytes are those of a reader whose head does
not advance. A gateway with max_block_age = 30 s is stale, and under fail-closed blind, for almost the whole stall
(RESULTS_V6 5.13; U1). The W harness's `fresh_ok` counter is the reader's warm flag (`lightclient_v6.py`:
`time_fresh = not self.cold`), not a block-age check, so it does not show freshness. A ledger that stays fresh on
PureChain needs the heartbeat, and with the heartbeat the measured regime is B.

**Not included** (unchanged from U2):
- the heartbeat transaction bytes (not measured; 8,640 transactions per day per deployment at one per 10 s);
- the alert-sink traffic (44.2 MB/day per gateway, the same for both backends);
- the catch-up read when a stall ends (measured in neither window).

**Window-to-window variation is still unknown.** Each regime has one window, so variation between windows within a
regime is not measured.

The U2 model extrapolations to 0.1 and 0.33 blocks/s, and the crossover cells built on them, are **not recomputed
and are withdrawn** from the quotable list (see section B). No such block rate was observed on PureChain: with the
heartbeat the chain sealed ~1 block/s, and without it nothing.

## B. Held-out checks of the bandwidth model (D13): the model fails

**(a) Leave-one-interval-out**, done exactly as in `chain/bwmodel_v6.py`. Each fold fits (f, h, p) by least squares on
the 6 regime-B readers of the other two intervals, then predicts each held-out reader from its own measured counters.
The results reproduce `bwmodel_v6.json` exactly (absolute difference 0 B in every fold).

| held-out I | trained on | fold coefficients f / h / p (B) | condition no. | measured mean (B) | predicted mean (B) | signed error (B) | signed error (% of measured) | predicted vs measured MB/day |
|---|---|---|---|---|---|---|---|---|
| 1 s | 10 s + 60 s | 5,446 / 2,136 / **-12,030** | 884 | 3,250 | 12,405 | **+9,155** | **+281.7 %** | 1,071.8 vs 280.8 |
| 10 s | 1 s + 60 s | 2,173 / **-4,511** / 31,547 | 2,398 | 25,798 | **-6,708** | **-32,506** | **-126.0 %** | **-58.0** vs 222.9 |
| 60 s | 1 s + 10 s | 336 / 1,152 / 13,548 | 1,494 | 15,137 | 19,703 | **+4,566** | **+30.2 %** | 28.4 vs 21.8 |

Per-reader predictions: 12,383 / 12,498 / 12,334 B at 1 s; -6,371 / -6,858 / -6,894 B at 10 s; 19,712 / 19,734 /
19,662 B at 60 s.

**Reading.** The 9 readers give only 3 distinct counter profiles for 3 parameters. Each 2-interval training design
has full rank but is badly conditioned (condition number 884 to 2,398). Its coefficients come out physically
impossible: a negative cost per proof or per header. The all-9 fit (f = 344.6, h = 2,104.4, p = 4,015.5 B) is
therefore an interpolation through 3 points. It is identified only at the measured conditions and cannot be used to
extrapolate to other intervals or block rates.

**(b) Held-out regime.**

| I | measured, regime S (B) | all-9 regime-B coefficients on the regime-S counters | U2 counter model as coded, r = 0, periodic (U2 primary) | U2 counter model, r = 0, random-proof variant |
|---|---|---|---|---|
| 1 s | 450.0 | 344.6 (-105.4 B, -23.4 %) | 792.8 (+342.8 B, +76.2 %) | 353.7 (-96.4 B, -21.4 %) |
| 10 s | 450.4 | 344.6 (-105.8 B, -23.5 %) | 4,721.9 (+4,271.5 B, **+948.4 %**) | 361.8 (-88.6 B, -19.7 %) |
| 60 s | 1,784.3 | 344.6 (-1,439.7 B, **-80.7 %**) | 4,708.5 (+2,924.2 B, +163.9 %) | 348.4 (-1,435.9 B, -80.5 %) |

- The fitted per-call cost f (344.6 B) under-predicts a bare `eth_blockNumber` read (450 B) by 23 %.
- None of the variants models the TLS reconnects of the 60-s stall readers, so all of them under-predict at 60 s by
  ~80 %.
- The U2 primary counter model fixes the non-empty-block rate at the heartbeat's 0.1007 per s. At r = 0 it therefore
  still predicts a proof on 0.10 / 1 / 1 of reads. Its error is +76 % to +948 %; it cannot represent the regime without
  the heartbeat.

**(c) Restated from `uq/out/u2_bandwidth.json`, not recomputed:**
- in-sample error of the counter model: -0.6 % / +1.0 % / +0.9 % at 1 / 10 / 60 s. This is uninformative: the model
  has 3 parameters and the data have 3 counter profiles.
- out-of-sample check on v5 (v6 coefficients x v5 counters): +61 % / +220 % / +314 %, failed.

**Conclusion for U2.** Measured values may be quoted per regime, with reader ranges. The model may be described only
as an interpolation that fails every held-out check: leave-one-interval-out, held-out regime, and v5.

## C. U1 availability: the intervals rest on 5 offsets (D14), and what they actually measure (D16)

**(a) Statement.** Every U1 interval rests on **5 measured runs per offset set**. The measured values, from
`u1_availability.json` `inputs_used`:

| offset set (5 runs) | ledger (desktop -> PureChain) | TUF (s28) |
|---|---|---|
| fail_closed outage, time to blind (s) | 1.22, 1.42, 1.02, 1.22, 1.83 | 1.24, 1.44, 1.03, 1.03, 2.05 |
| fail_closed outage, recovery (s) | 0.62, 0.62, 0.22, 0.63, 1.23 | 0.36, 0.54, 2.16, 2.13, 1.15 |
| bounded (B_off 30 s) outage, overshoot over B_off (s) | 1.29, 1.47, 1.08, 1.08, 1.93 | 1.82, 1.43, 0.97, 1.00, 2.06 |
| bounded outage, recovery (s) | 0.54, 0.74, 0.35, 0.54, 1.19 | 0.37, 0.56, 2.13, 2.17, 1.03 |
| bounded + 7 reboots, last answer (s) / recovery (s) | 29.88-30.04 / 9.07-9.83 | 30.01-30.04 / 9.54-9.84 |
| restart gap (v5.1, s) | 2.92-2.94 | 5.21-5.22 |
| degraded / fail_closed reboot recovery (v5, s) | 10.20-10.85 / 2.83-11.22 | 0.54-0.69 / 0.67-1.01 |

What this implies:
- **Coverage.** For 5 exchangeable continuous offsets, a new offset lands inside the measured [min, max] with
  probability 4/6 and above the maximum with probability 1/6. A percentile bootstrap over n = 5 under-covers.
- **Conditions.** The offsets were measured with a 2-s registry read and 75-s refused-connection outages. The time to
  blind grows with the read interval (R5 M7); blackhole outages, which time out after ~21 s in v5, were not measured.
- **Effect per episode** (d - time to blind + recovery, over the 5 runs): the offsets move blind seconds per episode by
  at most 0.2 s for the ledger and 2.6 s for TUF. Examples: ledger fail_closed, 5-min outage: 299.2-299.4 s;
  ledger bounded 120 s: 179.3-179.5 s; TUF fail_closed, 5-min: 299.1-301.1 s; TUF bounded 30 s: 268.6-271.2 s.

**(b) Day-level predictive distribution** (scenario: outages at 1/day, no reboots). It uses the same model as U1,
with offsets drawn per episode from the 5 runs and no bootstrap layer; M = 200,000 days. For comparison, the U1 column
gives the U1 interval for the **expected** blind seconds per day.

Episodes per day (5-min ledger outages): P(0) = 0.369, P(1) = 0.366, P(2) = 0.185, P(>= 3) = 0.079.

| ledger, scenario | policy | P(blind > 0 on a day) | blind s/day: mean / median / p90 / p99 | U1 expected blind s/day [95 %] |
|---|---|---|---|---|
| 30-s outages | fail_closed | 0.634 | 29.4 / 29.2 / 58.8 / 117.4 | 29.3 [28.7, 29.9] |
| 5-min outages | fail_closed | 0.632 | 298.5 / 299.2 / 598.8 / 1,197.4 | 298.2 [292.7, 303.8] |
| 5-min outages | bounded 120 s | 0.632 | 178.8 / 179.3 / 358.7 / 717.3 | 178.6 [175.4, 182.0] |
| 5-min outages | bounded 300 s | 0 | 0 (stale 299.2 / 300 / 600 / 1,200) | 0 (stale 298.9 [293.4, 304.5]) |
| 1-h outages | fail_closed | 0.647 | 3,460.8 / 3,599.2 / 7,198.8 / 14,397 | 3,454.6 [3,389.1, 3,520.1] |
| 1-h outages | bounded 600 s | 0.645 | 2,883.9 / 2,999.3 / 5,998.7 / 11,997 | 2,878.7 [2,824.1, 2,933.3] |

The TUF rows differ from the ledger rows only through the per-episode offsets above, i.e. by at most ~2.6 s per
outage. Example: TUF 30-s fail_closed has a mean of 29.9 and a p90 of 62.2 s/day. The full grid is in
`u1_offsets_v7.json` `day_level`.

**Convergence, M vs 2M (same seed):** 456 numbers compared. 28 moved by more than 1 %. Of these, 25 are sample maxima,
which grow with M by construction. The other 3 are episodes-per-day shares (P(2) and P(>= 3) for 1-h outages:
1.1 % to 1.9 %). No mean, median, p90, p99 or P(blind > 0) moved by more than 1 %.

**(c) Post hoc diagnostic (D16, added after seeing (a) and (b)).** The U1 intervals are mostly **Monte Carlo error**.
They are not the uncertainty from the 5 offsets, and not the day-to-day spread.
- U1's blind-second intervals are the spread, over bootstrap draws, of a mean over M = 10,000 simulated days. The
  Monte Carlo error of such a mean is 1.96 x sd(day) / sqrt(10,000). That half width alone already equals the U1 half
  width, with ratios of 0.96 to 1.06 in every non-zero blind row of both backends, with one exception:
  - 5-min ledger fail_closed: Monte Carlo half width 5.84 s vs U1 half width 5.53 s;
  - 1-h ledger fail_closed: 65.98 s vs 65.51 s.
  - The exception is TUF fail_closed with 30-s outages, ratio 0.57, where the TUF offsets are large relative to the
    30-s outage.
- The ratio is 0.08 to 0.11 only for fail_closed stale-serving seconds (~1.3 s/day). That quantity is the time to blind
  itself, so there the 5 offsets dominate.

So "298 s/day [293, 304]" means the following:
- the expectation under the scenario, plus Monte Carlo noise from 10,000 simulated days;
- the 5 offsets contribute about ±0.2 s per outage;
- a single day in the same scenario has 0 blind seconds with probability 0.37 (no outage that day), while its
  p90 / p99 are 598.8 / 1,197.4 s (two / four outages' worth).

Every U1 output is a scenario calculation, deterministic up to small offset uncertainty and Monte Carlo noise. The
scenario rates and durations are not estimates.

## D. Every deviation of this amendment

- **D12:** U2 chain-regime scenarios replace the U2 bootstrap intervals. Measured counters only. The two regimes come
  from the freeze-2 and freeze-1 W windows. The 126-s and 477-s gaps are assumed to cost the regime-S bytes. The
  reader range is primary and t95 secondary. The regime envelope is a scenario range, and the stall share is not
  estimated. The model extrapolations are withdrawn.
- **D13:** model held-out checks:
  - leave-one-interval-out as in `bwmodel_v6.py`, reproduced exactly;
  - regime-B coefficients on the regime-S counters;
  - U2's coded counter model at r = 0;
  - the in-sample and v5 errors restated.
- **D14:** U1 statement on the 5 offsets; per-episode offset ranges; a day-level predictive Monte Carlo (seed
  [20261204, 1, 7], M = 200,000, 2M check).
- **D15:** general settings: post hoc; seeds; python -I; sha256 recorded; no network access.
- **D16 (post hoc, after the outputs):** day-level standard deviation and the Monte Carlo share of the U1 half widths.
  The numbers pre-stated in D14 did not change when this was added (same seed, same draws).
- **Inherited and unchanged:** D1 to D11. In particular, everything in `uq/` is post hoc with respect to the v5 and v6
  data (D1).

**What could not be done, and why:**
- **Stall rate or stall share:** no estimate is possible. The 3 stalls (126, 477 and 1,822 s) come from windows with
  and without our own traffic, and one of them is our own no-heartbeat test.
- **Window-to-window variation within a regime:** one window per regime.
- **Bytes of the heartbeat transactions and of the post-stall catch-up read:** never measured.
- **Any block rate between 0 and ~1 block/s:** never observed.
- **Offsets at 10-s or 60-s read intervals, or under blackhole outages:** never measured.

## E. What the manuscript must not claim from U2 / U1 (adds to `uq/RESULTS_UQ.md` "Must not claim")

1. **No U2 bootstrap interval as a bandwidth uncertainty.** This covers 228 MB/day [226, 229] (or [225.9, 229.4]),
   [280.4, 283.4] and [21.6, 22.6] in any table or figure: they are superseded. The 10-s interval does not even contain
   the measured readers.
2. **No single ledger MB/day figure without its chain regime.** Quote the measured regime-B value (with our
   heartbeat) together with its reader range, and the regime envelope (for example 10 s: 222.9 MB/day, readers 220.9
   to 224.4, envelope [3.89, 224.4]).
3. **Regime S is not a cheaper ledger mode.** The ledger is not cheaper than TUF "when the chain is idle": in regime S
   the gateway is stale.
4. **No probability, rate or typical share for the stall regime.**
5. **The model is not a validated model or "accurate to within 1 %".** In-sample error is uninformative with 3
   parameters and 3 counter profiles.
   - The leave-one-interval-out errors must be reported next to the model wherever it appears: +9,155 B (+282 %) at
     1 s; -32,506 B (-126 %, a negative prediction of -6,708 B) at 10 s; +4,566 B (+30 %) at 60 s.
   - The held-out regime check fails too (-23 % to -81 %), and so does the v5 check (+61 % to +314 %).
6. **No result from the model at block rates or intervals other than the measured ones.** This covers the 0.1 and
   0.33 blocks/s curves, the fine-interval envelope and the crossover. It includes "the ledger is not costlier than TUF
   only for 1-s reads at 0.1 blocks/s" and the 23.6x ratio (model). Restrict any crossover statement to the measured
   points (regime B: 2.91x / 23.1x / 13.6x keep-alive TUF per read at 1 / 10 / 60 s).
7. **Ledger bytes include neither the heartbeat transactions nor the catch-up after a stall.** Do not imply they do.
   The ledger and TUF were measured on different paths (desktop -> internet through the antivirus vs s28 loopback).
8. **No U1 interval as uncertainty about what an operator will see on a day,** and no U1 interval as the uncertainty
   from the measured offsets.
   - The U1 intervals for blind and stale seconds per day are mainly the Monte Carlo error of a mean over 10,000
     simulated days (D16).
   - The 5 offsets move a 5-min outage's blind time by about 0.2 s (ledger) and 2.6 s (TUF).
   - Day-to-day, in the same scenario, blind time ranges from 0 (P = 0.37) to about 2 outages' worth at p90.
   - Label U1 outputs as scenario calculations with offset uncertainty from n = 5 runs.
9. **The measured offsets do not hold at other read intervals or for blackhole outages.** They were measured at a 2-s
   read with refused-connection outages. Nor do they bound a new run: P(next offset > max of 5) = 1/6.
