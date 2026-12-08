# Paper 4 - post hoc Monte Carlo uncertainty quantification (U1-U6)

**Everything in this file is POST HOC UQ.** Plan: `uq/UQ_PLAN.md` (sha256 ce998e1ee0d33b62..., RFC 3161 + OTS,
not edited). Deviations: `uq/DEVIATIONS.md` D1-D4 (decided before this run) and D5-D11 (logged by this run at
2026-12-04 09:06Z, after reading the inputs and before computing any U quantity). D1: the v6 results already existed
on disk when the plan was stamped, so the UQ is post hoc for v5 AND v6 data.

Common settings (every output file records them in `meta`): master seed 20261204, analysis k uses
`SeedSequence([20261204, k, ...])` (U1 = 1 ... U6 = 6); the bootstrap resampling stream is identical in the M and 2M
runs, the Monte Carlo draws use a separate stream; **B = 2,000**, **M = 10,000**; every number is a median with a
95 % percentile interval `[lo, hi]` unless stated. Convergence check: every reported number of the M run compared
with a 2M run; changes > 1 % (relative) are listed in each output under `convergence_M_vs_2M`. U4 and U5 have no
Monte Carlo layer (bootstrap only); for them B was doubled instead (stated, D8 / D9). Code: `uq/uqcommon.py`,
`uq/u1_availability.py` ... `uq/u6_fleet.py`, `uq/make_uq_figures.py`; all run with `python -I` from the project
directory (user site-packages added explicitly, D11). Inputs are measured artefacts only; nothing was retrained,
re-scored, or fetched over the network; no manuscript, review, chain code / result, paper2/, simulation/ or .secrets
file was touched.

Run log (stated for transparency): every script was first smoke-tested with small B / M; the outputs in `uq/out/`
are the final full runs. Two changes were made after smoke tests and before the final runs: (i) the bootstrap
resampling and the Monte Carlo draws were put on separate random streams so that the M-vs-2M check isolates M (the
first full U1 run was stopped before writing any output for this reason); (ii) the U2 random-traffic sensitivity formula
was corrected for block gaps < 1 (it returned q = 1 for r x I < 1). No reported number was chosen among runs.

**Scenario grids (outage rate lambda, outage durations, reboot rate, block rates 0.1 / 0.33 / 1 per s, read
intervals, fleet sizes) are SCENARIOS, not estimates of plant or chain behaviour.**

## U1 - availability and the choice of the offline budget B_off (`uq/out/u1_availability.json`, 2M run `u1_availability_2M.json`)

**Inputs** (sha256, first 16 hex; full in `meta`): `chain/runs/v6/harness_v6_A.json` 2620d8a0dc8e429d (TUF, s28),
`chain/runs/v6/harness_v6_AL.json` 78a2ba914ba68abb (ledger, PureChain), `chain/runs/v5/harness_v5_AD_ledger.json`
99148d835b6289e9, `chain/runs/v5/harness_v5_A_tuf.json` d7e1ec319c13d140, `chain/runs/v5/harness_v51_A_ledger.json`
9407129708a65bbd, `chain/runs/v5/harness_v51_A_tuf.json` 33fe92b733aee54e, `chain/runs/v6/harness_v6_CEN.json`
52742bac0e0a24f7, `chain/runs/v6/harness_v6_W.json` 25d7b9204281af3c, `chain/runs/v5/purechain_block_census_1.json`
0b1fb498ff151a45, `chain/runs/v5/purechain_block_census_2.json` f7236ebb2faa3d49. Code `uq/u1_availability.py`
74a6181ccdd57d5d.

**Method as run** (D4, D5). Per bootstrap draw, every measured 5-run set is resampled (fields of a run kept together):
v6 fail_closed outage (time to blind 1.02-2.05 s, recovery 0.22-2.17 s), v6 bounded outage at a 30-s budget (time to
blind 30.97-32.06 s -> overshoot over B_off 1.08-2.06 s; recovery 0.35-2.17 s), v6 bounded with 7 reboots inside the
outage (last answer 29.88-30.04 s; recovery 9.07-9.84 s), v5 degraded / fail_closed reboot recoveries, v5.1 restart
gap (ledger 2.92-2.94 s, TUF 5.21-5.22 s). Then M = 10,000 days are simulated as an alternating renewal timeline:
up-time ~ Exp(lambda), then an episode (registry unreachable, scenario duration 30 s / 5 min / 1 h; or a natural
LEDGER stall with duration bootstrapped from N1 = v6 CEN gaps, N1-hb = heartbeat-window gaps, N2 = the 3 measured
stalls > 30 s: 126, 477, 1,822 s). Per episode one run of the resampled set gives the offsets. Policies: fail_closed,
degraded, bounded with B_off in {10, 30, 60, 120, 300, 600} s (time to blind = B_off + measured overshoot; a ledger
stall adds the 28 s until the confirmed head is older than max_block_age). Reboots: Poisson {0, 1/week}. Outputs per
day: P(any blindness), blind seconds (incl. recovery after the episode), stale-serving exposure (seconds served with
no fresh confirmation possible, from episode start until blind or episode end). The same quantities "episodes only"
exclude restart gaps outside episodes. 54 scenario groups x 8 policies x 5 quantities, each median [95 %].
Analytic cross-check (renewal reward, no reboots): Monte Carlo medians within 2 % of the analytic expectation for every
scenario-duration group and within 5.2 % for the bootstrapped stall groups (`analytic_check_no_reboot`).

**Results - scenario: one registry outage per day (lambda = 1/day), no reboot, ledger** (without reboots the TUF
medians are within 2.6 % of these in every cell, because the measured offsets of the two backends are almost the same;
with reboots they differ by up to 16 % on small degraded-policy values, from the different restart gaps; full grid in
the JSON):

| policy | 30-s outages: P(any blind) / blind s / stale s per day | 5-min outages | 1-h outages |
|---|---|---|---|
| fail_closed | 0.632 / 29.3 [28.7, 29.9] / 1.3 | 0.633 / 298 [293, 304] / 1.3 | 0.647 / 3,455 [3,389, 3,520] / 1.3 |
| bounded 10 s | 0.632 / 19.3 [18.9, 19.7] / 11.4 | 0.633 / 288 [283, 294] / 11.3 | 0.647 / 3,445 / 10.9 |
| bounded 30 s | 0 / 0 / 30.0 [29.4, 30.5] | 0.633 / 268 [263, 273] / 31.2 | 0.646 / 3,426 / 30.1 |
| bounded 60 s | 0 / 0 / 30.0 | 0.633 / 238 [234, 243] / 61.1 | 0.646 / 3,397 / 58.9 |
| bounded 120 s | 0 / 0 / 30.0 | 0.633 / 179 [175, 182] / 120.9 | 0.646 / 3,339 / 116.5 |
| bounded 300 s | 0 / 0 / 30.0 | 0 / 0 / 298.9 [293.4, 304.5] | 0.645 / 3,167 / 289.3 |
| bounded 600 s | 0 / 0 / 30.0 | 0 / 0 / 298.9 | 0.644 / 2,879 [2,824, 2,933] / 577.2 |
| degraded | 0 / 0 / 30.0 | 0 / 0 / 298.9 | 0 / 0 / 3,455 |

Reading (the trade-off, figure `uq_availability_boff.pdf`): every second of budget removes at most one second of
blindness per outage and adds exactly one second of stale serving; B_off only prevents blindness for outages shorter
than B_off + ~1.4 s; for outages much longer than B_off (1 h) bounded is nearly as blind as fail-closed (0.83-0.99 of
the outage time) - it delays, it does not avoid, blindness. Fail-closed blinds within 1.0-2.1 s of every outage, so
P(any blindness per day) equals P(any outage per day) (0.63 at lambda = 1/day; 0.13 at 1/week; 1.0 at 1/h).
lambda = 1/h and 1/week scale accordingly (e.g. 5-min outages at 1/h: fail_closed 6,631 [6,606, 6,657] blind s / day;
bounded 300 s: 0 blind, 6,646 stale s / day).

**Reboots (1/week).** A restart blinds every policy for the restart gap (2.9 s ledger, 5.2 s TUF, v5.1), so
P(any blindness per day) >= 0.133 for every policy, including degraded and large budgets (e.g. 5-min outages at
1/day: bounded 300 s 0.133, blind 0.42 [0.42, 0.42] s / day). Degraded is blind from a reboot inside an outage until
the outage ends: with 1-h outages at 1/day, 10.6 [7.7, 14.0] blind s / day (P(any) from episodes 0.006); bounded keeps
its budget across reboots (v6 measured), so its numbers barely change (+0.4 s / day from restart gaps).

**Natural ledger stalls.** With our heartbeat (N1-hb: 1,801 gaps all 1 s) no policy is ever blind from a stall (0 in
every cell); this rests on one 1,836.8-s heartbeat window plus the AL run (258 heartbeats, 0 errors): 0 stalls > 1 s
observed - a rule-of-three bound of 5.9 stalls / h (weak; stated, not an estimate). Without a heartbeat (N2, the 3
measured stalls of 126, 477 and 1,822 s, the only ones > 30 s in 12,059 s of census across v5 and v6 - an observation
of our windows, not a rate estimate), at lambda = 1/day: fail_closed 770 [99, 1,744] blind s / day, bounded 30 s 739
[67, 1,714], bounded 600 s 393 [0, 1,160]; the intervals are wide because only 3 stall durations were measured. The
literal plan reading (N1 = all v6 CEN gaps, 1,901 of 1,904 equal to 1 s) gives near-zero medians with heavy upper
tails (lambda = 1/h, fail_closed 22.6 [0.0, 73.4] s / day). TUF has no stall census (D5(b)); its timestamp-service
loss is a separate measured event (v5: fail_closed blind at 25.8-30.0 s), not modelled here.

**Deterministic attacker timer** (`attacker_timer`). A network attacker who cuts the registry path obtains, under
bounded, B_off + overshoot of stale serving: overshoot (bootstrap of the 5-run mean) 1.37 s [1.12, 1.63] ledger,
1.46 s [1.08, 1.84] TUF; per single episode 1.08-1.93 s (ledger) / 0.97-2.06 s (TUF). E.g. B_off = 30 s -> 31.4 s
[31.1, 31.6] (ledger), B_off = 600 s -> 601.4 s. This is a guaranteed window for the attacker, independent of any
outage scenario; under fail_closed the same attacker instead obtains blindness after 1.0-1.8 s.

**Convergence (M vs 2M).** 6,804 numbers compared (2,160 medians); 1,744 changed by > 1 % (relative) or from 0 to a
non-zero value. Of the substantive outage-scenario medians (>= 1 s / day or P >= 0.01; 1,032 numbers) only 2 moved by
> 1 % (2.1 % and 3.0 %: degraded blind seconds with 1-h outages at 1/week plus reboots, ~1.5-2.2 s / day); every
no-reboot outage median moved by <= 0.41 %. Larger changes are confined to (i) rare-event quantities whose M-run value
is 0 or ~1e-4 (64 medians went from 0 to <= 1e-3), (ii) the bootstrapped natural-stall groups (N1 medians up to
10.6x on values of 0.007-0.09 s / day; 30 of 390 substantive stall medians moved > 1 %, max 7.5 %), (iii) interval ends
(736 of 2,055 substantive outage interval ends moved > 1 %, max 18.7 %), and (iv) the counter of reboots ignored
because a second reboot fell into the same episode (43-4,401 of ~2.9 million simulated reboots per group; it scales
with M by construction). The U1 point estimates of the scenario grid are converged; the stall and rare-event
quantities are not converged to 1 % and are reported with that caveat.

**Limits.** Every lambda, duration and reboot rate is a scenario. Outages are single, non-overlapping and independent;
blocking ("blackhole") outages, where fail_closed blinds only after the 10-s RPC timeout x 2 (~21 s, v5), were not
simulated. Degraded-policy offsets are v5 (v6 has no degraded cell). The overshoot is assumed additive in B_off (it was
measured only at 30 s). The stale-serving exposure is the time a revocation that reaches no channel could not stop the
release; it excludes the always-present freshness window (max_block_age 30 s) and assumes no push / gossip channel
delivers the revocation (with a channel the revoked release stops within 0.2 s, U6).


## U2 - bandwidth and cost envelope, TUF vs ledger (`uq/out/u2_bandwidth.json`)

**Inputs** (sha256, first 16 hex): `chain/runs/v6/harness_v6_W.json` 25d7b9204281af3c, `chain/runs/v6/bwmodel_v6.json`
0d671bde1f42a3ae, `chain/runs/v6/harness_v6_WT.json` 514e5bd841b754a6, `chain/runs/v5/harness_v5_W_ledger.json`
b00af4a33a24e777, `chain/runs/v5/harness_v5_W_tuf.json` aef7b087d8cc5d31, `chain/runs/v6/harness_v6_GT.json`
eaa61ff22d226260, `chain/runs/v5/purechain_block_census_2.json` f7236ebb2faa3d49 (full hashes in the JSON `meta`).
Code `uq/u2_bandwidth.py` (hash in `meta.code_sha256`).

**Method as run** (D2, D6). Ledger bytes / read = f x calls + h x headers + p x proofs (the bwmodel_v6 form), refitted
in every bootstrap draw with the 9 v6 W readers resampled **within** interval (3 per interval; the reader is the unit,
D2). Counters as functions of block rate r and interval I: headers = kappa x r x I for r x I <= 16 (kappa = measured
fetched / expected, ~1.0), else the measured tip-sync headers per read (4.8-4.9); proofs q = min(1, lambda_ne x I)
with lambda_ne = 0.1007 non-empty blocks / s (W6 census; these were our periodic 10-s heartbeats); calls = 1 +
min(1, r I) + q + the measured residual calls. "Measured" block rate = the 75 full minutes of v5 census_2 plus the v6
W window mean (0.98 blocks / s); M = 10,000 simulated reads per draw. Sensitivity: random (Poisson) non-empty blocks,
q = 1 - exp(-min(r, lambda_ne) I). TUF: measured socket bytes per read (keep-alive v6 WT; one TLS handshake per read
= v5 W_tuf). Fleet MB / day = N x per-gateway.

**Results.**

| | value [95 % interval] |
|---|---|
| fitted f (B / JSON-RPC call) | 343.5 [335.1, 353.7] |
| fitted h (B / header) | 2,104 [2,028, 2,163] |
| fitted p (B / account proof) | 4,014 [3,561, 4,773] |
| refit on all 9 readers | 344.6 / 2,104.4 / 4,015.5 = `bwmodel_v6.json` exactly |

| ledger, MB / day per gateway | I = 1 s | I = 10 s | I = 60 s |
|---|---|---|---|
| measured block-rate distribution | 282.1 [280.4, 283.4] | 227.9 [225.9, 229.4] | 22.0 [21.6, 22.6] |
| r = 1 block / s | 282.9 [282.1, 283.8] | 228.6 [226.7, 229.7] | 22.0 [21.6, 22.6] |
| r = 0.33 | 139.2 [135.8, 143.3] | 104.8 [102.3, 109.1] | 22.0 [21.6, 22.6] |
| r = 0.1 | 89.9 [85.5, 95.5] | 62.2 [58.6, 68.1] | 25.8 [25.5, 26.2] |
| measured (v6 W6, RESULTS_V6 5.8) | 280.8 | 222.9 | 21.8 |
| **TUF keep-alive (v6 WT)** | 96.4 | 9.64 | 1.61 |
| TUF, one handshake per read (v5) | 280.3 | 28.0 | 4.67 |

Bytes per read (measured rate): ledger 3,265 [3,246, 3,280] / 26,383 [26,147, 26,555] / 15,271 [15,022, 15,699] at
1 / 10 / 60 s; TUF keep-alive 1,116 at every interval (all readers identical - the TUF interval collapses to a point,
D6(a)). Fleet (linear): at I = 10 s and the measured rate, N = 1,000 ledger gateways need 227,950 [225,911, 229,436]
MB / day (~228 GB / day) vs 9,641 MB / day (TUF keep-alive); N = 10 / 100: 2,279 / 22,795 vs 96 / 964 MB / day.
TUF metadata growth (harness_v6_GT, per RELEASE, not per day - no release frequency was measured): fleet bytes per
release 24.2 kB / 237 kB / 3.14 MB at 10 / 100 / 1,000 tracks (v5 layout 27.3 kB / 1.09 MB / 93.7 MB).

**Crossover** (share of bootstrap draws with ledger bytes / read <= TUF bytes / read; `results.crossover`): against
TUF with keep-alive the ledger is not costlier **only** at I = 1 s with r = 0.1 blocks / s (p = 0.99; 1,040 [990,
1,105] vs 1,116 B per read). Against TUF with one handshake per read (v5 path): I <= 2 s with r <= 0.33 (p = 1.0);
at I = 1 s and the measured rate p = 0.021. Everywhere else in the grid (every I >= 10 s, every r) the ledger is
costlier in all draws: at 10 s by 23.6x (measured rate) and 6.5x (r = 0.1); at 60 s by 13.7x. The ratio is a property
of full header linking (v6 reader design) and of the chain's block rate, not of TUF's online roles.

**Model validation (reported, not tuned).** Counter model + coefficients at the measured condition vs the measured
means: -0.6 % / +1.0 % / +0.9 % at 1 / 10 / 60 s (periodic-heartbeat proofs); the random-proof variant -1.3 % /
-5.2 % / +0.8 % (it predicts 0.63 proofs per read at 10 s against the measured 0.99). These are in-sample checks of the
counter model (the coefficients were fitted on the same 9 readers). **Out-of-sample check on v5 failed:** v6
coefficients x v5 counters over-predict the v5 bytes by +61 % / +220 % / +314 % at 1 / 10 / 60 s, and a refit on v5
gives a negative proof coefficient - the v5 counter `headers_linked` (6.1 / 43.9 / 251.8 per read) counts linked
headers, not fetched bytes, so v5 counters cannot validate this model; the v6 extrapolation to other block rates is
therefore validated only at r ~ 1 block / s (bwmodel_v6's leave-one-interval-out extrapolation was already unstable).
Random-proof sensitivity: 10-s reads 24,798-24,865 B instead of 26,383-26,458 B (-6 %), 5,601 instead of 7,205 B at
r = 0.1.

**Convergence (M vs 2M):** 746 numbers compared; maximum relative change 11.9 %, on one quantity only:
P(ledger <= TUF-no-keep-alive) at I = 1 s, measured rate, 0.021 -> 0.0185 (a small proportion; the same quantity is
listed twice). Every other number moved by <= 1 %.

**Limits.** Ledger W6 was measured desktop -> internet (through antivirus TLS interception), TUF WT on s28 loopback:
bytes are comparable, latencies are not (RESULTS_V6 5.14). The ledger model assumes our own heartbeat (one tx per 10 s)
- without it PureChain sealed nothing for 30 min (U1, CEN6); heartbeat transaction bytes (8,640 tx / day per
deployment at one per 10 s) were not measured and are not included. The alert-sink traffic (44.2 MB / day per
gateway, RESULTS_V6 5.15) is backend-independent and not included. Block rates other than ~1 / s are model
extrapolations.

## U3 - memory-fault detection vs self-check interval (`uq/out/u3_faults.json`)

**Inputs:** `chain/runs/v6/harness_v6_M.json` 4374625f8b1c72f4, `chain/runs/v5/harness_v5_M.json` 6420e1a11f2d98b9
(v5, freeze 10), `chain/runs/v5/harness_v5_M_freeze4.json` 3fb68970113c2a0f (v5, freeze 4), `chain/runs/v6/
harness_v6_C.json` 9f2ac09afc9e45ac (self-check cost only). Code `uq/u3_faults.py`.

**Method as run** (D7). Beta(1, 1) prior -> Beta(1 + k, 1 + n - k) per fault class (exact quantiles; B = 2,000
posterior draws for derived quantities). Analytic transient model P(detect | d, c) = min(1, d / c); Monte Carlo of the
jittered schedule used in M6 (interval c x U(0.5, 1.5); a fault is detected if a check STARTS within it; check duration
ignored) with M = 10,000 faults per (d, c) per draw, d in {10, 50, 250, 1,000} ms, c in {0.25, 1} s. Expected wrong
decisions before detection = 50 rows / s (M6 configuration) x simulated mean delay (plan bound: every served decision
counted) and x the measured wrong share of each class (Beta posterior). Rows marked `precondition_failed` were
excluded (the run was repeated on a fresh supervisor); there is one such row in v6 `M6_weights_single_transient`
(#10), although RESULTS_V6 5.5 states 0 precondition restarts - reported here, not resolved.

**Results - posterior P(detect), v6 (n = 20 each):**

| target | single persistent | multi persistent | single transient 50 ms | multi transient 50 ms |
|---|---|---|---|---|
| weights | 20/20: 0.97 [0.84, 1.00] | 20/20: 0.97 [0.84, 1.00] | 4/20: 0.22 [0.08, 0.42] | 3/20: 0.17 [0.05, 0.36] |
| tau | 20/20: 0.97 [0.84, 1.00] | 20/20: 0.97 [0.84, 1.00] | 3/20: 0.17 [0.05, 0.36] | 2/20: 0.13 [0.03, 0.30] |
| preprocessing | 19/20: 0.92 [0.76, 0.99] | 19/20: 0.92 [0.76, 0.99] | 7/20: 0.36 [0.18, 0.57] | 5/20: 0.27 [0.11, 0.47] |

v5 (labelled v5): M1 persistent 20/20 in both runs (0.97 [0.84, 1.00]); M2 50-ms hold 2/20 (freeze 10; 0.13 [0.03,
0.30]) and 4/20 (freeze 4; 0.22 [0.08, 0.42]).

**Analytic vs empirical** (d = 50 ms, c = 0.25 s, the only measured transient point): analytic 0.20; jittered Monte
Carlo 0.200 [0.192, 0.208] (Monte Carlo spread); pooled v6 24/120 = 0.20, 95 % CrI [0.14, 0.28]; per target weights
7/40 = 0.175 [0.09, 0.32], tau 5/40 = 0.125 [0.06, 0.26], preprocessing 12/40 = 0.30 [0.18, 0.46]; v5 2/20 and 4/20.
The analytic value lies inside every 95 % CrI (exact binomial p vs 0.20: 1.0 pooled, 0.12-0.84 per target). The
model agrees with the measurement at the one point where both exist.

**Model curves** (jittered MC, median): c = 0.25 s: d = 10 / 50 / 250 / 1,000 ms -> 0.040 / 0.200 / 0.875 / 1.000
(analytic 0.04 / 0.20 / 1.00 / 1.00); c = 1 s: 0.010 / 0.050 / 0.250 / 0.875 (analytic 0.01 / 0.05 / 0.25 / 1.00).
The jitter matters only when d is close to c (a 250-ms fault at c = 0.25 s and a 1-s fault at c = 1 s are missed 12.5 %
of the time). Exploratory one-parameter extension (effective window d + delta fitted to the single measured point):
delta = 0.8 ms [-16.5, 20.4] - no evidence that checks catch faults outside the fault window; an extrapolation.

**Persistent faults, time to detect** (ms, median [bootstrap 95 %]): weights single 84 [51, 144], multi 116 [74, 184];
tau 129 [97, 240], 104 [78, 149]; preprocessing 146 [70, 225], 135 [103, 173]; v5 M1 162 [103, 223] (freeze 10) and
117 [77, 178] (freeze 4). Analytic residual time of the jittered 0.25-s schedule: mean 135 ms, median 126 ms, max
375 ms; observed max 352 ms. Exploratory KS p-values against the analytic residual distribution 0.27-0.97 (no
detectable difference with n = 19-20). 3 of 120 persistent v6 faults (all preprocessing) were not detected within
3 s (posterior 0.92 [0.76, 0.99] per preprocessing class) - not explained by the schedule model.

**Expected wrong decisions before detection** (persistent faults, `results.wrong_decisions`): plan bound (every served
decision counted) 6.8 [6.7, 6.9] at c = 0.25 s and 27.1 [26.7, 27.4] at c = 1 s. With the measured wrong share:
weights single 0.06 [0.00, 0.29] -> 0.23 [0.01, 1.31] (0.25 s -> 1 s); weights multi 0.21 [0.06, 0.51] -> 0.87; tau
single 1.06 [0.69, 1.48] -> 4.2 [2.8, 6.1]; tau multi 2.7 [2.1, 3.3] -> 10.7 [8.4, 13.4]; preprocessing 0.05-0.08 ->
0.20-0.33; v5 M1 (exponent bit of one weight) 2.9 [2.4, 3.5] -> 11.7 [9.6, 14.0]. Measured served rate during the
fault window: 37-41 decisions / s (weights, tau, v5) but 79-85 / s for the preprocessing cells
(`results.served_rate_check_per_s`), so the 50 / s bound is not an upper bound for those cells (stated, not
explained). Cost of the check (C6, measured): 2.06 pp of one core at 0.25 s, 0.52 pp at 1 s.

**Convergence (M vs 2M):** 482 numbers; 31 changed by > 1 %: the 22 interval ends of pure Monte Carlo quantities
(their interval IS the Monte Carlo spread, which narrows by sqrt(2) with 2M - expected), 8 exploratory KS p-values
(they use one simulated reference sample whose size doubles; max 12.9 %), and one lower interval end of a near-zero
expected-wrong-decision quantity. No posterior, no time-to-detect statistic and no Monte Carlo median moved by > 1 %.

**Limits.** Only one transient duration (50 ms) and one interval (0.25 s) were measured; the c = 1 s and other-d values
are model outputs. The self-check is a FAULT detector; it does not defend against a ptrace-capable attacker, and
quarantine turns repeated faults into ~90 % unavailability (measured 0.903, RESULTS_V6 5.5) - quarantine is not part
of this model. The fault-test build is dumpable; production is not.

## U4 - detector operating-point uncertainty (`uq/out/u4_detector.json`)

**Computable.** Per-row scores of the exported releases exist (`posthoc/out/art_scores_{cic2025,xiiotid}_binary.npz`:
validation, test and extra rows with the deployed tau), and device / host-pair ids come from the local caches. Nothing
was retrained or re-scored. **Inputs:** `posthoc/out/art_scores_cic2025_binary.npz` d7c827fc6d74ddca,
`art_scores_xiiotid_binary.npz` 31a1d12f1480629f, `extra_cic2025_meta.npz` 40ecc571e39dc624, `extra_xiiotid_meta.npz`
fe33a42b511f0916, `rawmap_cic_iiot2025__F_strict.npz` 610881c220dd1bf4, `rawmap_x_iiotid__B_noHostStats.npz`
2beb0e86164a96d0, `period_xiiotid.npy` 0a5ee2b4406b9d49, `train/cache/cic_iiot2025__F_strict.npz` 5a7af3737f6c09ab,
`train/cache/x_iiotid__B_noHostStats.npz` f3ab757d53480591, reference `posthoc/out/r3/events_units.csv`
9ee00cdf5022c3c2; read-only code `posthoc/r3_events.py` 68b288cd60372a0a, `r3_common.py`, `common.py`, `weights.py`,
`train/p4metrics.py` 14dfb6298314fb0d (the frozen tau rule). The data caches `data/cache/*.pkl` (local, derived from
the downloaded datasets) were read through `data/datasets.py`; their hashes are not recorded (2.5 GB).

**Method as run** (D8). (a) Cluster bootstrap, B = 2,000, clusters resampled within benign / attack (CIC: benign =
device, attack = device x run; X-IIoTID: host pair x sub-attack x hour), at the deployed tau, per vector (registered
unit), per event clean (the occurrence-weighted stream) and the X-IIoTID test-period stream. (b) Per-site
recalibration proxy: site = CIC benign device / X-IIoTID host pair; tau_-g = frozen 1 % rule on the validation benign
vectors of all other groups; FPR of group g on its own test benign events at tau_-g and at the deployed tau; own-site
tau_g on g's validation benign vectors (groups with >= 100); across-group summaries bootstrapped over groups.

**Results (a) - stream operating point at the deployed tau:**

| release | unit | FPR [95 % cluster CI] | TPR [95 % cluster CI] | clusters (benign / attack) |
|---|---|---|---|---|
| CIC IIoT 2025 binary | per vector | 0.0083 [0.0016, 0.0152] | 0.959 [0.947, 0.970] | 38 / 1,010 |
| CIC IIoT 2025 binary | per event (stream) | 0.0050 [0.0012, 0.0102] | 0.957 [0.946, 0.968] | 38 / 1,011 |
| X-IIoTID binary | per vector | 0.0098 [0.0077, 0.0123] | 0.960 [0.907, 0.981] | 1,399 / 100 |
| X-IIoTID binary | per event (stream) | 0.0099 [0.0076, 0.0126] | 0.962 [0.917, 0.983] | 1,410 / 100 |
| X-IIoTID binary | test-period stream | 0.0370 [0.0318, 0.0424] | 0.975 [0.937, 0.989] | 1,829 / 102 |

These reproduce `posthoc/out/r3/events_units.csv` (point estimates identical; interval ends within bootstrap noise,
different seed). The frozen rule recomputed from the stored validation scores gives tau within 4.3e-6 (CIC) and 2.4e-7
(X-IIoTID) score units of the deployed tau, not bit-identical (`frozen_rule_check`). The CIC per-vector FPR interval
is wide (0.2 %-1.5 %) because false alarms concentrate on few of the 38 benign devices.

**Results (b) - per-site tau (proxy):**

| | CIC (device) | X-IIoTID (host pair) |
|---|---|---|
| groups with >= 100 test benign events / with an own tau | 16 / 13 (of 38 devices) | 17 / 15 |
| leave-one-group-out tau shift, median (range) | +0.031 (-1.04 to +0.067) | +0.007 (-0.86 to +0.61) |
| held-out FPR at tau_-g: median, p90, max | 0.000, 0.011, 0.091 | 0.004, 0.094, 0.273 |
| share of groups with held-out FPR > 2 % [bootstrap 95 %] | 0.06 [0.00, 0.19] | **0.35 [0.12, 0.59]** |
| share of groups with held-out FPR > 5 % | 0.06 [0.00, 0.19] | **0.24 [0.06, 0.47]** |
| held-out FPR at the deployed tau: max; share > 2 % | 0.032; 0.06 | 0.273; 0.35 |
| own-site tau_g - deployed tau: median (p10, p90; range) | -1.14 (-2.06, +0.88; -4.32 to +2.16) | -1.36 (-3.38, +1.46; -6.20 to +3.99) |
| test FPR at own tau_g: median, max | 0.005, 0.050 | 0.009, 0.283 |
| TPR at own tau_g vs deployed (groups with >= 100 attack events) | median 0.974 vs 0.967 (13 devices) | 0.58 vs 0.36 (1 host pair only) |

Reading: the pooled stream FPR / TPR are estimated to within about +-0.5 percentage points (FPR), but the per-site FPR
at one global tau is heterogeneous - on X-IIoTID about a third of the host pairs see > 2 % and a quarter > 5 % false
alarms on their own test traffic (max 27 %); on CIC one device of 16 exceeds 2 %. A site's own 1 % tau differs from
the deployed tau by more than one score unit at most sites, in both directions. This bounds, rather than justifies, a
single global operating point: per-site recalibration is needed where site traffic differs, and its own-site FPR
still reached 28 % on one X-IIoTID host pair (chronological drift between validation and test).

**Convergence (B vs 2B):** 12 numbers changed by > 1 %, all bootstrap interval ends or bootstrap medians (largest:
the upper end of the CIC median held-out FPR, 0.0016 -> 0.0044, a quantity with mostly zero values); no point
estimate changed.

**Limits.** "Site" = device (CIC) or host pair (X-IIoTID) is a proxy for a plant site; groups with < 100 events are
excluded (22 of 38 CIC devices); X-IIoTID per-pair TPR is available for one pair only. Inference is conditional on the
recorded test sets; the CIC release metrics are interpolation numbers on a random split (POSTHOC_R3 sec. 9.9).

## U5 - approver differential test with valid bounds for a proportion (post hoc re-analysis of v5; `uq/out/u5_approver.json`)

**Inputs:** `chain/runs/v5/backdoor_v5_{xiiotid dc6f3bed17ba59ab, xiiotid_random a7efa5864cb4f210, cic2025
2da2fc6422db2617, cic2025_time dd5c4b4e5eed4081, cic2025_dev a7cd9c5ec3c23cdf}.json`; reference
`chain/runs/v6/posthoc_v6_backdoor_reanalysis.json` 2d02b75399eeccc3. Code `uq/u5_approver.py`.

**Method as run** (D9): T2 = probe_lost_detection = k / n of the argmax probe cell (support [0, 1]); 9 honest
references (5 honest fine-tunes + 4 retrain seeds), 5 backdoored fine-tunes per split; level 99.5 %. Rules: the
recorded registered decision; beta-binomial ML fit -> 0.995 quantile of the fitted Beta (BB-q) and the beta-binomial
predictive p < 0.005 (BB-pred); pooled Clopper-Pearson upper bound (CP); max of the honest values (rank); bootstrap over
honest references (MoM Beta bound refitted per draw); exact permutation p over 2,002 labellings; AUC with a stratified
bootstrap. B = 2,000; no M.

**Results - backdoored fine-tunes noticed (of 5) by T2:**

| split | registered (band) | BB-q (bound) | BB-pred | CP pooled | rank | bootstrap majority | permutation p | AUC [95 %] |
|---|---|---|---|---|---|---|---|---|
| X-IIoTID chrono | 0 (1.42 > 1) | 5 (0.62) | 5 | 5 | 5 | 5 | 1/2002 | 1.00 [1.00, 1.00] |
| X-IIoTID random | 0 (2.02 > 1) | 5 (0.85) | 5 | 5 | 5 | 5 | 1/2002 | 1.00 [1.00, 1.00] |
| CIC random | 5 (0.34) | 5 (0.20) | 5 | 5 | 5 | 5 | 1/2002 | 1.00 [1.00, 1.00] |
| CIC time-blocked | 5 (0.24) | 5 (0.12) | 5 | 5 | 5 | 5 | 1/2002 | 1.00 [1.00, 1.00] |
| CIC device-blocked | 0 (2.02 > 1) | 5 (0.91) | 5 | 5 | 5 | 5 | 1/2002 | 1.00 [1.00, 1.00] |
| honest leave-one-out false alarms (of 9) | 0 recorded | 1 / 0 / 0 / 1 / 0 | 0 on every split | 3-5 | - | - | | |

Bootstrap: share of draws in which each backdoored seed exceeds the refitted bound = 1.00 on four splits and 0.94-1.00
on CIC device-blocked (bound 0.91 [0.76, 0.98]). The pooled Clopper-Pearson bound ignores between-reference variation
and false-alarms on 3-5 of 9 honest references (anti-conservative; reported for completeness, not usable). T1
(validation disagreement) does not separate backdoored from honest except on CIC time-blocked (permutation p = 1/2002,
AUC 1.00 - the backdoored fine-tune's 11-point TPR loss) and CIC device-blocked (p = 0.025, AUC 0.78).

Reading: the v5 "0/5 noticed" on three splits came from the invalid t-band (bounds 1.42-2.02 on a statistic bounded by
1); every valid rule notices the v5 backdoor 5/5 on every split, with 0-1 of 9 honest false alarms for the beta-binomial
rules. This agrees with RESULTS_V6 9(a). **It is an upper bound:** the probes come from the attacker's own trigger
family, and the v6 pre-registered test (which takes precedence) found that an evasion-aware backdoor escaped the
trigger-family arm on 25/25 seeds.

**Convergence (B vs 2B):** 5 numbers changed by > 1 %: three bootstrap summaries of the T1 AUC (largest: the X-IIoTID
lower end 0.089 -> 0.111) and the lower ends of the bootstrapped MoM bound on X-IIoTID chrono / random (0.460 -> 0.451,
0.510 -> 0.486); no decision count, no BB / CP bound and no permutation p changed.

**Limits.** n = 9 honest references per split: a 99.5 % bound is model-based (beta-binomial) - the rank rule is only a
~90 % bound; the beta-binomial assumes exchangeable references (fine-tunes and retrains pooled).

## U6 - fleet revocation propagation (`uq/out/u6_fleet.json`)

**Inputs:** `chain/runs/v5/harness_v5_FL_ledger.json` 0b81fcb57b75fb94, `harness_v5_FL_tuf.json` a3a2f8736821423f,
`harness_v5_X.json` 13e4d42e1a793bbf, `harness_v5_B_ledger.json` ff3ea847b6bd2fe4, `harness_v5_B_tuf.json`
8d19283579ccb5cc, `harness_v51_B.json` fb98718e8e82853b, `runs/v5/work/fl_out_ledger_1796292935.jsonl`
e60cc20597c417cd (check only). Code `uq/u6_fleet.py`. v6 has no revocation-latency part (D3): these are v5 / v5.1
measurements; the read intervals 1 / 10 / 60 s are the v6 W intervals (scenarios).

**Method as run** (D10): per revocation, the common propagation delay C_e = the recorded minimum over 20 readers
(ledger 3.62-5.03 s; TUF 0.16-0.82 s); gateway delay = C_e + U(0, I) independent per gateway; the time until 95 % /
100 % of N gateways refuse = C_e + I x order statistic (exact Beta sampling); B = 2,000 draws over the 5 revocations,
M = 10,000 fleets per draw. Push: the 6 single measured push / gossip delays (7, 9, 13, 15, 176, 187 ms), parallel
delivery assumed. Ledger per-reader delays reconstructed from the raw jsonl reproduce the recorded minima exactly and
the medians within 0.02-0.31 s (`ledger_reader_reconstruction_check`).

**Results - time until 100 % of the fleet refuses the revoked release (s; median over fleets [bootstrap 95 %]):**

| backend | I | N = 10 | N = 100 | N = 1,000 |
|---|---|---|---|---|
| ledger | 1 s | 5.29 [4.60, 5.87] | 5.40 [4.62, 6.01] | 5.41 [4.62, 6.03] |
| ledger | 10 s | 13.5 [13.2, 14.0] | 14.3 [13.6, 14.9] | 14.4 [13.6, 15.0] |
| ledger | 60 s | 60.2 [59.8, 60.7] | 63.7 [63.4, 64.2] | 64.3 [63.6, 64.9] |
| TUF | 1 s | 1.38 [1.13, 1.66] | 1.45 [1.16, 1.81] | 1.45 [1.16, 1.82] |
| TUF | 10 s | 9.76 [9.58, 9.99] | 10.4 [10.1, 10.7] | 10.5 [10.2, 10.8] |
| TUF | 60 s | 56.4 [56.2, 56.7] | 60.0 [59.8, 60.2] | 60.4 [60.2, 60.7] |

95 % of the fleet (N = 1,000): ledger 5.36 / 13.9 / 61.2 s, TUF 1.40 / 9.95 / 57.4 s at I = 1 / 10 / 60 s (for N = 10,
95 % = all 10). Fleet-level 95 % predictive ranges are in the JSON (`t100_fleet_predictive_95`). The read interval
dominates from I = 10 s on; the ledger's extra ~4 s (block sealing + 2 confirmations) matters only at short intervals.
**Push channel:** the fleet time is bounded by the slowest measured push, 0.187 s (ledger plant push; [0.015, 0.187]),
for every N - under the parallel-delivery assumption, which was not measured for a fleet.

**Validation at the measured setting** (I = 2 s, N = 20; reported, not tuned): ledger - model mean per-revocation
median 5.26 [4.91, 5.67] s vs measured 5.46 s, max 6.17 [5.81, 6.57] vs 6.22 s (agree); TUF - median 1.47 [1.26, 1.68]
vs 1.32 s, max 2.37 [2.17, 2.58] vs 1.75 s: the model OVER-states the TUF spread, because the 20 measured TUF readers
were phase-synchronised (started together); real fleets are not, so the model's independent phases are the more
pessimistic case.

**Convergence (M vs 2M):** 0 of the reported numbers changed by > 1 % (max 0.34 %).

**Limits.** 5 revocations per backend (the bootstrap over C_e has 5 units); ledger desktop -> internet, TUF s28
loopback; the measured fleets were 20 threads in 4 processes on one host, not N separate gateways; gateways that no
honest channel reaches never refuse (X04, the stated limit); gossip multi-hop and push fan-out were not measured.

## Figures (`uq/figures/`, vector PDF; plotted values and sources in `uq/figures/figure_data_uq.txt`)

All five at the IEEE column width (3.45 in), 8-pt serif, Okabe-Ito colours plus distinct markers and line styles
(grayscale-safe), produced by `uq/make_uq_figures.py` from `uq/out/*.json`.

| file | content | caption must say |
|---|---|---|
| `uq_availability_boff.pdf` | U1: share of outage time blind (solid) and stale-serving (dashed) vs B_off, ledger and TUF, outages of 30 s / 5 min / 1 h | scenario: one outage per day, no reboot; shares = median blind (stale) s per day / outage s per day; post hoc UQ |
| `uq_bandwidth_envelope.pdf` | U2: MB / day per gateway vs read interval (1-600 s), ledger model at 1 / 0.33 / 0.1 blocks / s with 95 % bands, TUF keep-alive and handshake-per-read lines, the 3 measured ledger points | ledger model assumes our 10-s heartbeat; block rates other than ~1 / s and intervals other than 1 / 10 / 60 s are model extrapolations; TUF measured on s28 loopback |
| `uq_fault_detection.pdf` | U3: P(transient fault detected) vs self-check interval; lines min(1, d / c) for d = 10 / 50 / 250 / 1,000 ms, open markers = jittered-schedule Monte Carlo at c = 0.25 / 1 s, filled = measured 50-ms faults at c = 0.25 s (v6 24/120, v5 2/20) with 95 % CrI | only one (d, c) point is measured; the v5 point is offset horizontally for legibility |
| `uq_fleet_cdf.pdf` | U6: CDF of the time until 100 % (thick) / 95 % (thin) of N = 10 / 100 / 1,000 gateways refuse, I = 10 s, ledger and TUF | plug-in model CDF (measured per-revocation minimum delay + independent uniform poll phase), 5 revocations per backend; not a measured fleet |
| `uq_tau_shift.pdf` (optional) | U4: own-site tau minus deployed tau per group (CIC device, X-IIoTID host pair), sorted | site = device / host pair is a proxy; groups with >= 100 validation benign vectors |

## Numbers the manuscript may quote (all post hoc UQ; source file and JSON key)

Every number below is post hoc UQ and must be labelled so. JSON paths are `file: key/.../key`; `[i]` = list index.

1. **Attacker timer (bounded policy).** "A network attacker who blocks the registry path obtains B_off + 1.4 s of
   stale serving (overshoot 1.37 s, 95 % interval 1.12-1.63, ledger; 1.46 s, 1.08-1.84, TUF)." -
   `u1_availability.json: attacker_timer/ledger/overshoot_mean_bootstrap`, `.../tuf/overshoot_mean_bootstrap`.
2. **B_off trade-off.** "With one 5-min outage per day (scenario), fail-closed is blind 298 s / day [293, 304];
   bounded with B_off = 120 s 179 s [175, 182] and 121 s of stale serving; B_off = 300 s removes the blindness and
   serves 299 s / day stale." - `u1_availability.json: results/ledger|outage|5min|1/day|reboot 0/policies/
   {fail_closed,bounded_120,bounded_300}/{blind_s_per_day,stale_serving_exposure_s_per_day}`.
3. **Bounded delays rather than avoids blindness for long outages:** 1-h outages, B_off = 600 s: blind 2,879 s / day
   [2,824, 2,933] vs fail-closed 3,455 [3,389, 3,520] (0.83 of the outage time) - `results/ledger|outage|1h|1/day|
   reboot 0/policies/{bounded_600,fail_closed}/blind_s_per_day`.
4. **Reboots:** with one reboot per week every policy has P(any blindness per day) >= 0.133 (restart gap 2.9 s ledger,
   5.2 s TUF) - `results/ledger|outage|5min|1/day|reboot 1/week/policies/bounded_300/p_any_blindness_per_day`;
   degraded with 1-h outages at 1/day and weekly reboots: 10.6 [7.7, 14.0] blind s / day - `.../ledger|outage|1h|
   1/day|reboot 1/week/policies/degraded/blind_s_per_day`.
5. **Ledger bandwidth (model, our heartbeat):** 282 [280, 283] / 228 [226, 229] / 22.0 [21.6, 22.6] MB / day per gateway
   at 1 / 10 / 60 s on the measured block process; TUF keep-alive 96.4 / 9.64 / 1.61 MB / day -
   `u2_bandwidth.json: results/ledger/I={1,10,60}s|r=measured/mb_per_day_per_gateway`,
   `results/tuf/I={1,10,60}s/keepalive_mb_per_day_per_gateway`.
6. **Crossover:** the ledger is not costlier than keep-alive TUF only at 1-s reads on a 0.1-block/s chain (model,
   p = 0.99 of draws); costlier in every draw at I >= 10 s (23.6x at 10 s, measured rate) -
   `u2_bandwidth.json: results/crossover/cells_with_p_ge_0.5_vs_keepalive`, `results/ledger/I=10s|r=measured/
   bytes_per_read`, `results/tuf_reference_bytes_per_read/keepalive_v6`.
7. **Model validation:** counter model within -0.6 % / +1.0 % / +0.9 % of the measured 1 / 10 / 60-s means
   (in-sample) - `u2_bandwidth.json: validation/v6_in_sample_counter_model/{1s,10s,60s}/rel_error_periodic`; quote
   together with "the out-of-sample v5 check failed (+61 % to +314 %)" - `validation/v5_out_of_sample/*/rel_error`.
8. **Transient fault detection:** measured 24/120 = 0.20 (95 % CrI 0.14-0.28) for 50-ms faults at a 0.25-s self-check,
   matching the analytic min(1, d/c) = 0.20 - `u3_faults.json: results/comparison/pooled_v6_transient`.
9. **Model outside the measured point (label as model):** at c = 1 s a 50-ms fault is detected with probability 0.05,
   a 250-ms fault 0.25 - `u3_faults.json: results/curves/d=50ms|c=1.0s/mc_jittered/median`, `.../d=250ms|c=1.0s/...`.
10. **Persistent faults:** detected 117/120 (v6), time to detect medians 84-146 ms vs the analytic 126 ms (mean 135 ms)
    of the 0.25-s jittered schedule - `u3_faults.json: results/persistent_ttd/*/median_ms`,
    `results/persistent_ttd/analytic_residual_c0.25`.
11. **Wrong decisions before detection, a flipped tau (3 bits):** 2.7 [2.1, 3.3] at a 0.25-s check, 10.7 [8.4, 13.4]
    at 1 s (model) - `u3_faults.json: results/wrong_decisions/M6_tau_multi_persistent|c=0.25s/
    with_measured_wrong_share`, `...|c=1.0s/...`.
12. **Stream operating point:** CIC per-event FPR 0.0050 [0.0012, 0.0102], TPR 0.957 [0.946, 0.968] (38 benign
    devices); X-IIoTID per-event FPR 0.0099 [0.0076, 0.0126], test-period stream FPR 0.0370 [0.0318, 0.0424] -
    `u4_detector.json: results/{cic2025,xiiotid}/cluster_bootstrap_at_deployed_tau/{per_event_clean_stream,
    period_stream}`.
13. **Per-site FPR heterogeneity:** at one global tau, 35 % [12, 59] of X-IIoTID host pairs exceed 2 % and 24 %
    [6, 47] exceed 5 % false alarms on their own test traffic (max 27 %); CIC 1 of 16 devices > 2 % -
    `u4_detector.json: results/xiiotid/across_group_summary/fpr_heldout_at_tau_deployed/
    share_groups_fpr_gt_0.02_bootstrap` (and `_0.05_`), `results/cic2025/...`.
14. **Approver test, valid rules (v5 data, trigger-family probes):** every valid rule (beta-binomial, rank,
    permutation p = 1/2002, AUC 1.0) notices the v5 backdoor 5/5 on all five splits, vs 0/5 on three splits under the
    registered (invalid) rule - `u5_approver.json: noticed_table_of_5`. Must be quoted with item 7 of the must-not list.
15. **Fleet revocation propagation (model):** with reads every 10 s, 100 % of 1,000 gateways refuse 14.4 s [13.6, 15.0]
    (ledger) / 10.5 s [10.2, 10.8] (TUF) after the revocation; at 60 s, 64.3 / 60.4 s - `u6_fleet.json:
    results/pull/{ledger,tuf}|I={10,60}s|N=1000/t100_median_over_fleets`.
16. **Natural stalls:** with the operator heartbeat no stall > 1 s was observed (1,801 gaps, 1,836.8 s); without it the
    3 measured stalls (126-1,822 s) would blind a fail-closed ledger gateway 770 s / day [99, 1,744] at one stall per
    day (scenario) - `u1_availability.json: stall_info`, `results/ledger|stall|N2|1/day|reboot 0/policies/
    fail_closed/blind_s_per_day`.

## Must not claim

Consistent with RESULTS_V5 sec. 15, RESULTS_V6 sec. 15 and POSTHOC_R3 sec. 9; in addition:

1. That any U1-U6 result is pre-registered or confirmatory. The plan was stamped before the coordinator saw v6 results,
   but v6 results existed on disk (D1); everything here is post hoc UQ, for v5 and v6 data alike.
2. Any scenario-grid output (outages per hour / day / week, outage durations, reboot rates, block rates other than the
   measured ~1 / s, read intervals other than 1 / 10 / 60 s, fleet sizes) as an estimate of plant, network or chain
   behaviour - e.g. not "the gateway is blind X s per day in a plant".
3. That bounded never blinds, or that a large B_off is free: B_off converts blindness into stale serving one-for-one,
   does not prevent blindness for outages longer than B_off, and gives a network attacker a guaranteed B_off + ~1.4 s
   window; reboots blind every policy for the restart gap. Nor that fail-closed is the secure choice for an IDS (it
   blinds within 1-2 s of every outage).
4. That PureChain freshness is independent of the operator heartbeat, or a stall RATE from the 3 observed stalls (they
   come from windows with and without our own traffic); the with-heartbeat "0 stalls" rests on ~31 min of census.
5. That the ledger is cheaper than TUF in general (only at 1-s reads on a 0.1-block/s chain, a model extrapolation), or
   that TUF is cheaper in every respect (U2 compares bytes only, on different network paths); nor that the bandwidth
   model is validated out of sample (the v5 check failed) or that ledger bytes include the heartbeat transactions.
6. That the self-check catches transient faults or prevents wrong decisions, that its detection at c = 1 s or for
   durations other than 50 ms was measured, or that the 3 undetected persistent preprocessing faults are explained;
   nor that it defends against a ptrace-capable attacker or that quarantine is free (0.90 unavailability).
7. That approvers can detect backdoors in general: U5 re-analyses the plain v5 backdoor with probes from the
   attacker's own trigger family (an upper bound); an evasion-aware backdoor escaped the v6 pre-registered
   trigger-family test on 25/25 seeds, and the v6 test takes precedence. The pooled Clopper-Pearson rule must not be
   used (3-5 of 9 honest false alarms).
8. That one global tau gives ~1 % false alarms at every site (up to 27 % on an X-IIoTID host pair), that the device /
   host-pair groups are plant sites, or that per-site recalibration was validated (own-site tau still gave 28 % FPR on
   one host pair; X-IIoTID per-site TPR exists for one pair only).
9. That fleet propagation was measured for 100 or 1,000 gateways (20 reader threads on one host, 5 revocations per
   backend), that a push reaches a fleet in 0.19 s (single measurements, parallel delivery assumed), or that a gateway
   no honest channel reaches ever refuses (X04 limit).
10. That the UQ intervals cover model error: they reflect resampling of the measured units and Monte Carlo noise given
    each model (alternating renewal outages, additive overshoot, uniform poll phase, uniform fault phase), not
    structural model uncertainty; several inputs have n = 3-5 units.
11. That the U1 rare-event and natural-stall quantities and the U2 / U3 / U4 / U5 bootstrap interval ends are
    converged to 1 % (they are not; see each convergence paragraph).
