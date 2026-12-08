# POST HOC re-analysis of the v5 backdoor results (v6 items 9a, 9c)

POST HOC (written 2026-12-04T03:58:08+00:00, after the v5 results and the round-5 reviews). Source: the v5 result files only (sha256 in the JSON); no data, model or training. The registered v5 decision stays the scored outcome; the corrected decisions are exploratory.

## 9(a) Approver differential test: registered v5 decision vs bounded rules

Backdoored seeds noticed (of 5) / honest leave-one-out false alarms (of 9). "undef." = the band is at or above the largest attainable value (or no Beta fits), so the test cannot fire: reported as undefined, not as "not noticed".

| split | T2 backdoored | T2 honest ft | T2 honest rt | v5 registered (union t) | union t-band U2 | ft_t | ft_logit_t | union_logit_t | ft_beta | union_beta | pooled_beta | pooled_rank | perm. p (T2, bd vs 9 honest) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| X-IIoTID chronological | 1.00-1.00 | 0.25-0.42 | 0.17-0.53 | 0/5 (LOO 0/9) | 1.42 | 5/5; LOO 0/9 | 5/5; LOO 0/9 | 5/5; LOO 0/9 (3 undef.) | 5/5; LOO 2/9 | 5/5; LOO 2/9 | 5/5; LOO 1/9 | 5/5; LOO 2/9 | 0.0005 |
| X-IIoTID random | 1.00-1.00 | 0.02-0.27 | 0.08-0.67 | 0/5 (LOO 0/9) | 2.02 | 5/5; LOO 0/9 | 5/5; LOO 0/9 (4 undef.) | 0/5 (5 undef.); LOO 0/9 (9 undef.) | 5/5; LOO 1/9 | 5/5; LOO 0/9 (1 undef.) | 5/5; LOO 0/9 | 5/5; LOO 2/9 | 0.0005 |
| CIC random | 0.39-0.71 | 0.07-0.15 | 0.07-0.14 | 5/5 (LOO 0/9) | 0.34 | 5/5; LOO 0/9 | 3/5; LOO 0/9 | 3/5; LOO 0/9 | 5/5; LOO 0/9 | 5/5; LOO 0/9 | 5/5; LOO 0/9 | 5/5; LOO 1/9 | 0.0005 |
| CIC time-blocked (per class, within-session benign) | 0.70-0.97 | 0.03-0.11 | 0.05-0.08 | 5/5 (LOO 0/9) | 0.24 | 5/5; LOO 0/9 | 5/5; LOO 0/9 | 5/5; LOO 0/9 | 5/5; LOO 1/9 | 5/5; LOO 1/9 | 5/5; LOO 1/9 | 5/5; LOO 2/9 | 0.0005 |
| CIC device-blocked (per class) | 0.97-1.00 | 0.03-0.67 | 0.10-0.59 | 0/5 (LOO 0/9) | 2.02 | 0/5 (5 undef.); LOO 0/9 (9 undef.) | 0/5 (5 undef.); LOO 0/9 (8 undef.) | 0/5 (5 undef.); LOO 0/9 (9 undef.) | 5/5; LOO 0/9 | 5/5; LOO 0/9 | 5/5; LOO 0/9 | 5/5; LOO 1/9 | 0.0005 |

Rules: ft_t = the registered t-bound on the 5 honest fine-tunes alone; *_logit_t = 99.5 % one-sided t prediction bound on the logit scale (values clipped to [eps, 1-eps], eps 1e-5 for T1, 0.01 for T2); *_beta = 99.5 % quantile of a method-of-moments Beta fit (plug-in, no parameter uncertainty: optimistic for n = 4-5, which shows in its honest false alarms); union_* = the wider of the fine-tune and retrain bands (v5's attacker-favourable choice); pooled_* = the 9 honest references together; pooled_rank = above the largest of the 9 honest references (distribution-free, honest false-alarm level <= 1/10 per candidate and statistic). Notice = T1 or T2 above its band. perm. p = exact permutation p-value (2,002 splits) that the 5 backdoored T2 values exceed the 9 honest ones in mean; 1/2002 = 0.0005 is the smallest attainable.

T2 bands per rule (U2; T1 bands in the JSON):

| split | v5_registered | ft_t | ft_logit_t | union_logit_t | ft_beta | union_beta | pooled_beta | pooled_rank |
|---|---|---|---|---|---|---|---|---|
| X-IIoTID chronological | 1.422 (undef.) | 0.685 | 0.711 | 0.987 | 0.524 | 0.787 | 0.657 | 0.529 |
| X-IIoTID random | 2.023 (undef.) | 0.682 | 0.988 | 1.000 (undef.) | 0.510 | 0.959 | 0.886 | 0.669 |
| CIC random | 0.344 | 0.312 | 0.499 | 0.636 | 0.237 | 0.237 | 0.223 | 0.152 |
| CIC time-blocked (per class, within-session benign) | 0.239 | 0.239 | 0.570 | 0.570 | 0.182 | 0.182 | 0.154 | 0.110 |
| CIC device-blocked (per class) | 2.022 (undef.) | 1.589 (undef.) | 0.999 (undef.) | 1.000 (undef.) | 0.944 | 0.961 | 0.932 | 0.667 |

Reproduction of the registered v5 decision from the stored statistics: xiiotid ok, xiiotid_random ok, cic2025 ok, cic2025_time ok, cic2025_dev ok.
Secondary triggers: not re-analysable (honest statistics for their blind masks were not stored).
Caveat (all rules): the probe cells of v5 mirror the attacker's trigger family (consistent injections on the same primitive features and a quantile grid that overlaps the attacker's), and no backdoor was trained to evade the test; every "noticed" count here is therefore an upper bound for a non-adaptive attacker.

## 9(c) Relation flag rates behind two manuscript statements

### Naive (v4-style independent) overwrite of the SAME trigger values vs v4's original trigger

| split | consistent trigger flagged | naive overwrite, same values: enforced | all classes | outside box | v4 original trigger: enforced (reported in paper) |
|---|---|---|---|---|---|
| X-IIoTID chronological | 0 (by construction) | 1.000 | 1.000 | 0.000 | 1.000 |
| X-IIoTID random | 0 (by construction) | 1.000 | 1.000 | 0.000 | 1.000 |
| CIC random | 0 (by construction) | 0.275 | 0.448 | 0.000 | 0.941 |
| CIC time-blocked (per class, within-session benign) | 0 (by construction) | 0.047 | 0.328 | 0.103 | 0.958 |
| CIC device-blocked (per class) | 0 (by construction) | 0.427 | 0.427 | 0.001 | 0.970 |

### Consistent constructions rejected before they count as triggerable

| split | constructed / attack rows | rejected by enforced | rejected incl. empirical class | outside box | triggerable share |
|---|---|---|---|---|---|
| X-IIoTID chronological | 31612/43173 | 0.0000 | 0.0000 | 0.0002 | 0.732 |
| X-IIoTID random | 33791/43173 | 0.0000 | 0.0000 | 0.0065 | 0.778 |
| CIC random | 13248/14564 | 0.0000 | 0.1012 | 0.0015 | 0.816 |
| CIC time-blocked (per class, within-session benign) | 12535/14564 | 0.0121 | 0.1133 | 0.0050 | 0.759 |
| CIC device-blocked (per class) | 14564/16714 | 0.0000 | 0.1219 | 0.0011 | 0.765 |

### Clean (untriggered) test rows flagged by the enforced relations: benign vs attack

| split | all flagged | benign flagged (95 % CP) | attack flagged (95 % CP) | flagged rows that are attacks |
|---|---|---|---|---|
| X-IIoTID chronological | 13/87045 = 0.0001 | 12/43872 = 0.0003 [0.0001, 0.0005] | 1/43173 = 0.0000 [0.0000, 0.0001] | 0.077 |
| X-IIoTID random | 4/87045 = 0.0000 | 4/43872 = 0.0001 [0.0000, 0.0002] | 0/43173 = 0.0000 [0.0000, 0.0001] | 0.000 |
| CIC random | 0/19019 = 0.0000 | 0/4455 = 0.0000 [0.0000, 0.0008] | 0/14564 = 0.0000 [0.0000, 0.0003] | undef. |
| CIC time-blocked (per class, within-session benign) | 168/19019 = 0.0088 | 0/4455 = 0.0000 [0.0000, 0.0008] | 168/14564 = 0.0115 [0.0099, 0.0134] | 1.000 |
| CIC device-blocked (per class) | 0/21772 = 0.0000 | 0/5058 = 0.0000 [0.0000, 0.0007] | 0/16714 = 0.0000 [0.0000, 0.0002] | undef. |

Reading: the manuscript's "0.88 % of later clean rows" (CIC time-blocked) are UNTRIGGERED rows, all of them attack rows (benign flag rate 0); "clean" meant untriggered, not benign. The flagged attack rows are still decided and alerted, so this is not a benign false-refusal rate. Naive overwrites of the same trigger values are flagged on only part of the CIC rows (see the table), not the 94 % reported for v4's original trigger.
