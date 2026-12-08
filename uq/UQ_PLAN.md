# Paper 4 — Monte Carlo uncertainty quantification plan (fixed before computing)

Written 2026-12-04, BEFORE any v6 result exists and before any of the analyses below is computed. Author decision
2026-12-04: add Monte Carlo UQ as a complement to the measured system evaluation. Status: POST HOC with respect to
v5 data (v5 results were already seen) and PRE-SPECIFIED with respect to v6 data. Every output is labelled
"post hoc UQ" in the manuscript. This plan is stamped (RFC 3161 freetsa + OpenTimestamps) before any computation;
any later change is logged in uq/DEVIATIONS.md with reason and time, and the original plan stays untouched.

General rules
- Code in uq/*.py, run with python -I; seeds fixed: master seed 20261204, one derived seed per analysis (U1=1 ... U6=6).
- Inputs are only measured artefacts (paths below); no number is invented. Where no field data exist (e.g. outage
  frequency), a SCENARIO GRID is used and reported as scenarios, never as estimates.
- Uncertainty: nonparametric bootstrap over the measured units (B = 2,000) wrapped around the Monte Carlo
  simulation (M = 10,000 simulated days / fleets per bootstrap draw unless stated); report median and 95 % percentile
  intervals. Convergence check: rerun with M doubled; report if any reported quantity moves by > 1 % (relative).
- Every result file records input file sha256, code sha256, seeds, B and M.

U1 Availability and the choice of the offline budget B_off
- Inputs: inter-block gaps from chain/runs/v5/purechain_block_census_1.json, _2.json and any v6 census file;
  measured time-to-blind offsets per policy/backend from v5 Part A / AD and v6 availability cells.
- Model: per simulated day, registry-unreachable episodes arrive as a Poisson process with rate
  lambda in {1/h, 1/day, 1/week} (scenario grid); durations drawn by bootstrap from the measured block-gap
  distribution (natural stalls) and, separately, from a scenario grid {30 s, 5 min, 1 h}. Policies: fail-closed
  (blind when staleness > freshness bound), bounded (blind when offline time > B_off), degraded (blind only after
  cold start during an outage; reboot rate scenario {0, 1/week}). Measured detection offsets added by bootstrap.
- B_off grid {10, 30, 60, 120, 300, 600} s. Outputs: P(any blindness per day), expected blind seconds per day,
  and the stale-serving exposure (seconds per day a revoked release could still be served) — the trade-off curve
  used to justify B_off. Also report the deterministic attacker timer (a network attacker obtains a B_off window).

U2 Bandwidth and cost envelope (TUF vs ledger)
- Inputs: v6 Part W counters (header bytes, proof bytes, request overhead, handshakes) for both backends at
  1/10/60 s; v5 W counters as a second source; block-rate distribution from the censuses.
- Model: bytes/read = header bytes x blocks per interval x (1 - skip share) + proof bytes x P(state root changed)
  + per-request overhead (+ handshake if no keep-alive); TUF: body bytes + overhead (+ handshake) + metadata growth
  vs tracks (from v6 synthetic 10/100/1,000-track measurements). Parameters resampled by bootstrap over reads;
  block rate in {measured distribution, 0.1, 0.33, 1 blocks/s}; interval {1, 10, 60} s; fleet {10, 100, 1,000}.
- Outputs: MB/day per gateway and per fleet (median, 95 % interval); model validation error against the measured
  means (report, do not tune); crossover region where the ledger is not costlier than TUF, if any.

U3 Memory-fault detection vs self-check interval
- Inputs: v6 fault-injection results (detections, wrong decisions, quarantines per fault class, n >= 20 each) and
  v5 Part M results (labelled v5).
- Model: Beta(1,1) prior -> posterior per fault class for P(detect); analytic transient model
  P(detect | duration d, interval c) = min(1, d / c) (uniform phase), compared with the empirical rates; Monte Carlo
  over d in {10, 50, 250, 1,000} ms and c in {0.25, 1} s; expected wrong decisions before detection = rows/s x
  detection delay (measured rows/s).
- Outputs: detection-probability curves with 95 % credible intervals; agreement of analytic vs empirical.

U4 Detector operating-point uncertainty
- Inputs: posthoc/out/r3 per-row predictions / scores at the deployed tau (X-IIoTID, CIC IIoT 2025), device/session
  ids.
- Model: cluster bootstrap (resample devices/sessions) of FPR and TPR at the deployed tau on the deployed stream
  (occurrence-weighted); per-site recalibration proxy: leave-one-device-group-out tau re-estimation at the 1 %
  target -> distribution of tau shifts and of the resulting FPR on the held-out group.
- Outputs: 95 % intervals for stream FPR/TPR; distribution of per-site tau shift (justifies or bounds per-site
  recalibration).

U5 Approver differential test with a valid bound for a proportion (post hoc re-analysis of v5)
- Inputs: chain/runs/v5/backdoor_v5_*.json (honest reference T2 values, backdoored T2, per seed).
- Model: (a) Clopper-Pearson / beta-binomial upper bound on honest T2 (the statistic's support is [0,1]);
  (b) bootstrap over honest references; (c) exact permutation p-value backdoored vs honest; (d) ROC/AUC of T2.
- Outputs: noticed counts per split under each valid rule, next to the registered (invalid, > 1) rule; always
  labelled post hoc. The v6 pre-registered corrected test is reported separately and takes precedence.

U6 Fleet revocation propagation
- Inputs: per-gateway revocation delays from v5 FL (20 readers x 5 revocations) and v6 fleet/revocation cells.
- Model: fleet of N in {10, 100, 1,000} gateways; each gateway's delay = poll phase (uniform on the read interval)
  + bootstrap draw of the measured processing/propagation delay; any-channel push modelled separately with its
  measured delays.
- Outputs: distribution of time until 95 % and 100 % of the fleet refuse the revoked release (median, 95 %
  interval), per backend and interval.

Deliverables: uq/RESULTS_UQ.md (each U section: inputs with sha256, method, results, limits), uq/out/*.json,
figures for the manuscript (availability-vs-B_off curve, bandwidth envelope, detection-vs-interval curve,
fleet propagation CDF), uq/DEVIATIONS.md.
