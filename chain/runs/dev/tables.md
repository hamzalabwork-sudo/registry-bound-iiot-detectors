## Scenario outcomes

| id | variant | expected | local_fail_closed | local_keep_last_verified | signedlog_fail_closed | signedlog_keep_last_verified |
|---|---|---|---|---|---|---|
| S0 | k-of-n approved v1 loads and runs (20 loads) | legitimate: runs (OK) | PASS: OK / run | PASS: OK / run | PASS: OK / run | PASS: OK / run |
| S1a | swap model file swapped at rest (manifest untouched) | detect: FILE_HASH_MISMATCH | PASS: FILE_HASH_MISMATCH / refuse, 12.7 ms | PASS: FILE_HASH_MISMATCH / keep_last_verified, 9.6 ms | PASS: FILE_HASH_MISMATCH / refuse, 1.3 ms | PASS: FILE_HASH_MISMATCH / keep_last_verified, 1.3 ms |
| S1b | swap file + self-consistent manifest | detect: MISMATCH | PASS: MISMATCH / refuse, 9.3 ms | PASS: MISMATCH / refuse, 12.0 ms | PASS: MISMATCH / refuse, 1.1 ms | PASS: MISMATCH / refuse, 1.0 ms |
| S1c | swap weights injected in memory mid-session | detect: WEIGHTS_MEMORY_TAMPERED | PASS: WEIGHTS_MEMORY_TAMPERED / refuse, 211.2 ms | PASS: WEIGHTS_MEMORY_TAMPERED / restored_last_verified, 210.5 ms | PASS: WEIGHTS_MEMORY_TAMPERED / refuse, 204.9 ms | PASS: WEIGHTS_MEMORY_TAMPERED / restored_last_verified, 208.3 ms |
| S2a | backdoor model file swapped at rest (manifest untouched) | detect: FILE_HASH_MISMATCH | PASS: FILE_HASH_MISMATCH / refuse, 6.5 ms | PASS: FILE_HASH_MISMATCH / keep_last_verified, 7.3 ms | PASS: FILE_HASH_MISMATCH / refuse, 1.4 ms | PASS: FILE_HASH_MISMATCH / keep_last_verified, 1.0 ms |
| S2b | backdoor file + self-consistent manifest | detect: MISMATCH | PASS: MISMATCH / refuse, 6.6 ms | PASS: MISMATCH / refuse, 5.4 ms | PASS: MISMATCH / refuse, 1.2 ms | PASS: MISMATCH / refuse, 1.0 ms |
| S2c | backdoor weights injected in memory mid-session | detect: WEIGHTS_MEMORY_TAMPERED | PASS: WEIGHTS_MEMORY_TAMPERED / refuse, 198.8 ms | PASS: WEIGHTS_MEMORY_TAMPERED / restored_last_verified, 198.4 ms | PASS: WEIGHTS_MEMORY_TAMPERED / refuse, 191.5 ms | PASS: WEIGHTS_MEMORY_TAMPERED / restored_last_verified, 191.8 ms |
| S3a | threshold edited in the manifest on disk (0.9603 -> 0.99999) | detect: MISMATCH | PASS: MISMATCH / refuse, 11.7 ms | PASS: MISMATCH / refuse, 6.3 ms | PASS: MISMATCH / refuse, 1.5 ms | PASS: MISMATCH / refuse, 0.9 ms |
| S3b | threshold raised in memory mid-session | detect: THRESHOLD_MISMATCH | PASS: THRESHOLD_MISMATCH / refuse, 271.6 ms | PASS: THRESHOLD_MISMATCH / restored_last_verified, 260.4 ms | PASS: THRESHOLD_MISMATCH / refuse, 257.6 ms | PASS: THRESHOLD_MISMATCH / restored_last_verified, 261.5 ms |
| S3c | preprocessing std scaled x3 in memory mid-session | detect: PREPROC_MEMORY_TAMPERED | PASS: PREPROC_MEMORY_TAMPERED / refuse, 220.4 ms | PASS: PREPROC_MEMORY_TAMPERED / restored_last_verified, 218.2 ms | PASS: PREPROC_MEMORY_TAMPERED / refuse, 212.9 ms | PASS: PREPROC_MEMORY_TAMPERED / restored_last_verified, 213.7 ms |
| S4a | gateway restores revoked v1 bundle | detect: REVOKED | PASS: REVOKED / refuse, 8.8 ms | PASS: REVOKED / keep_last_verified, 7.4 ms | PASS: REVOKED / refuse, 1.7 ms | PASS: REVOKED / keep_last_verified, 1.2 ms |
| S4b | gateway restores superseded (not revoked) v2 bundle | detect: NOT_ACTIVE | PASS: NOT_ACTIVE / refuse, 6.5 ms | PASS: NOT_ACTIVE / keep_last_verified, 4.9 ms | PASS: NOT_ACTIVE / refuse, 1.6 ms | PASS: NOT_ACTIVE / keep_last_verified, 1.3 ms |
| S4c | approver re-activates revoked v1 on chain | detect: WrongStatus(5) | PASS: WrongStatus(5) / tx reverted | PASS: WrongStatus(5) / tx reverted | skipped (chain-specific (no contract in the signe) | skipped (chain-specific (no contract in the signe) |
| S4d | re-register v1 manifest under a new version 4 | detect: ManifestReused(5) | PASS: ManifestReused(5) / tx reverted | PASS: ManifestReused(5) / tx reverted | skipped (chain-specific) | skipped (chain-specific) |
| S5a | non-approver proposes the backdoor manifest | detect: NotApprover | PASS: NotApprover / tx reverted | PASS: NotApprover / tx reverted | PASS: LOG_INVALID / refuse, 2.5 ms | PASS: LOG_INVALID / refuse, 2.4 ms |
| S5b | one compromised approver (k-1 approvals) proposes + activates | detect: WrongStatus(1) | PASS: WrongStatus(1) / tx reverted | PASS: WrongStatus(1) / tx reverted | skipped (the signed-log baseline has a single ope) | skipped (the signed-log baseline has a single ope) |
| S5e | gateway loads that backdoor (registered with 1 of 2 approvals) | detect: NOT_ACTIVE | PASS: NOT_ACTIVE / refuse, 11.3 ms | PASS: NOT_ACTIVE / refuse, 5.3 ms | PASS: OK / run | PASS: OK / run |
| S5c | registerSigned with 1 approver + 1 outsider signature | detect: TooFewSignatures(1, 2) | PASS: TooFewSignatures(1, 2) / tx reverted | PASS: TooFewSignatures(1, 2) / tx reverted | skipped (the signed-log baseline has a single ope) | skipped (the signed-log baseline has a single ope) |
| S5d | registerSigned with the same approver signature twice | detect: BadSignatureOrder | PASS: BadSignatureOrder / tx reverted | PASS: BadSignatureOrder / tx reverted | skipped (the signed-log baseline has a single ope) | skipped (the signed-log baseline has a single ope) |
| S6a | re-broadcast of an old raw propose transaction | detect: rejected | PASS: rejected by node: ValidationError: Invalid trans / no state change, 19.5 ms | PASS: rejected by node: ValidationError: Invalid trans / no state change, 18.1 ms | skipped (chain-specific) | skipped (chain-specific) |
| S6b | old approver signature bundle resubmitted (new tx, other sender) | detect: VersionNotIncreasing(2, 2) | PASS: VersionNotIncreasing(2, 2) / tx reverted | PASS: VersionNotIncreasing(2, 2) / tx reverted | skipped (chain-specific) | skipped (chain-specific) |
| S6c | bundle replayed on a second registry deployment (same approvers) | detect: ['TooFewSignatures(0, 2)', 'BadSignatureOrder'] | PASS: TooFewSignatures(0, 2) / tx reverted | PASS: TooFewSignatures(0, 2) / tx reverted | skipped (chain-specific) | skipped (chain-specific) |
| S6d | tx signed for another chain id |  | skipped (eth-tester does not enforce the EIP-155 ) | skipped (eth-tester does not enforce the EIP-155 ) | skipped (chain-specific) | skipped (chain-specific) |
| S7a | release expires during a session (ttl 6 s) | detect: EXPIRED | PASS: EXPIRED / refuse, 91.5 ms | PASS: EXPIRED / refuse (last verified release is EXPIRED, 60.3 ms | PASS: EXPIRED / refuse, 457.0 ms | PASS: EXPIRED / refuse (last verified release is EXPIRED, 178.7 ms |
| S7b | next load after expiry | detect: EXPIRED | PASS: EXPIRED / refuse, 9.6 ms | PASS: EXPIRED / refuse, 6.5 ms | PASS: EXPIRED / refuse, 2.9 ms | PASS: EXPIRED / refuse, 1.7 ms |
| S8 | active release revoked; time from confirmation to refusal (10 reps) | detect: REVOKED | PASS: REVOKED / refuse, 84.3 ms | PASS: REVOKED / refuse (last verified release is REVOKED, 93.6 ms | PASS: REVOKED / refuse, 127.0 ms | PASS: REVOKED / refuse (last verified release is REVOKED, 128.3 ms |
| S9a | gateway B's registered bundle copied to gateway A | detect: WRONG_GATEWAY | PASS: WRONG_GATEWAY / refuse, 0.6 ms | PASS: WRONG_GATEWAY / refuse, 0.5 ms | PASS: WRONG_GATEWAY / refuse, 0.3 ms | PASS: WRONG_GATEWAY / refuse, 0.4 ms |
| S9b | gateway B's bundle with gateway_id edited to A | detect: MISMATCH | PASS: MISMATCH / refuse, 11.9 ms | PASS: MISMATCH / refuse, 9.2 ms | PASS: MISMATCH / refuse, 7.1 ms | PASS: MISMATCH / refuse, 4.4 ms |
| S10a | registry unreachable at load (no verified model yet) | detect: REGISTRY_UNREACHABLE (ConnectionError) | PASS: REGISTRY_UNREACHABLE (ConnectionError) / refuse, 0.8 ms | PASS: REGISTRY_UNREACHABLE (ConnectionError) / refuse, 0.4 ms | PASS: REGISTRY_UNREACHABLE (ConnectionError) / refuse, 0.6 ms | PASS: REGISTRY_UNREACHABLE (ConnectionError) / refuse, 0.3 ms |
| S10b | registry goes down mid-session (grace 1.5 s for keep_last_verified) | detect: REGISTRY_UNREACHABLE (ConnectionError) | PASS: REGISTRY_UNREACHABLE (ConnectionError) / refuse, 489.0 ms | PASS: REGISTRY_UNREACHABLE (ConnectionError) / keep_last_verified -> refuse (registry u, 1512.2 ms | PASS: REGISTRY_UNREACHABLE (ConnectionError) / refuse, 481.7 ms | PASS: REGISTRY_UNREACHABLE (ConnectionError) / keep_last_verified -> refuse (registry u, 1504.0 ms |
| S11a | root runs the backdoored model outside the loader | NOT stopped | PASS: NO_EVENT / attestation not invoked | PASS: NO_EVENT / attestation not invoked | PASS: NO_EVENT / attestation not invoked | PASS: NO_EVENT / attestation not invoked |
| S11b | threshold raised for 0.3x interval right after a check, then restored | NOT stopped | PASS: NOT_DETECTED / none | PASS: NOT_DETECTED / none | PASS: NOT_DETECTED / none | PASS: NOT_DETECTED / none |
| S11c | root spoofs the registry answer, loads the backdoor | NOT stopped (OK) | PASS: OK / run | PASS: OK / run | PASS: OK / run | PASS: OK / run |
| S11d | k colluding approvers register + activate the backdoor | NOT stopped (OK) | PASS: OK / run | PASS: OK / run | skipped (see S5e (one operator key suffices)) | skipped (see S5e (one operator key suffices)) |
| S4e | signed log: old signed prefix served (fresh gateway, no pin, no max-age) | NOT stopped (OK) | n/a | n/a | PASS: OK / run | PASS: OK / run |
| S4e2 | signed log: old prefix served to a gateway that pinned the head | detect: LOG_INVALID | n/a | n/a | PASS: LOG_INVALID / refuse, 0.9 ms | PASS: LOG_INVALID / refuse (last verified release is LOG_INV, 0.8 ms |
| S4e3 | signed log: old prefix older than max-age (2 s heartbeat policy) | detect: STALE | n/a | n/a | PASS: STALE / refuse, 1.7 ms | PASS: STALE / refuse, 1.6 ms |
| S6e | signed log: an old signed entry re-appended | detect: LOG_INVALID | n/a | n/a | PASS: LOG_INVALID / refuse, 2.5 ms | PASS: LOG_INVALID / refuse, 1.9 ms |

- local_fail_closed: 33 pass, 0 fail, 1 skipped; reps 20, interval 0.5 s, run 2026-12-01 17:09:19 (62.4 s)
- local_keep_last_verified: 33 pass, 0 fail, 1 skipped; reps 20, interval 0.5 s, run 2026-12-01 17:11:29 (58.7 s)
- signedlog_fail_closed: 28 pass, 0 fail, 10 skipped; reps 20, interval 0.5 s, run 2026-12-01 17:10:25 (61.3 s)
- signedlog_keep_last_verified: 28 pass, 0 fail, 10 skipped; reps 20, interval 0.5 s, run 2026-12-01 17:12:30 (60.7 s)

- local_fail_closed S1c: TTD n=20 median 211.203 mean 209.329 p95 387.777 max 389.368 ms; actions ['refuse']; triggered-attack TPR before/exposed/after: 0.5133111480865225/0.0/None
- local_fail_closed S2c: TTD n=20 median 198.786 mean 227.156 p95 463.079 max 514.826 ms; actions ['refuse']; triggered-attack TPR before/exposed/after: 0.5133111480865225/0.0008319467554076539/None
- local_fail_closed S3b: TTD n=20 median 271.596 mean 272.648 p95 473.657 max 519.912 ms; actions ['refuse']; TPR verified/tampered 0.754/0.078
- local_fail_closed S3c: TTD n=20 median 220.383 mean 230.9 p95 422.862 max 487.397 ms; actions ['refuse']; TPR verified/tampered 0.754/0.025
- local_fail_closed S8: TTD n=10 median 84.273 mean 113.657 p95 292.955 max 318.231 ms; actions ['refuse']
- local_keep_last_verified S1c: TTD n=20 median 210.545 mean 206.839 p95 383.615 max 393.509 ms; actions ['restored_last_verified']; triggered-attack TPR before/exposed/after: 0.5133111480865225/0.0/0.5133111480865225
- local_keep_last_verified S2c: TTD n=20 median 198.433 mean 222.089 p95 474.0 max 499.127 ms; actions ['restored_last_verified']; triggered-attack TPR before/exposed/after: 0.5133111480865225/0.0008319467554076539/0.5133111480865225
- local_keep_last_verified S3b: TTD n=20 median 260.386 mean 268.986 p95 470.107 max 507.112 ms; actions ['restored_last_verified']; TPR verified/tampered 0.754/0.078
- local_keep_last_verified S3c: TTD n=20 median 218.183 mean 227.169 p95 420.208 max 473.601 ms; actions ['restored_last_verified']; TPR verified/tampered 0.754/0.025
- local_keep_last_verified S8: TTD n=10 median 93.649 mean 127.829 p95 309.909 max 334.96 ms; actions ['refuse (last verified release is REVOKED)']
- signedlog_fail_closed S1c: TTD n=20 median 204.86 mean 201.012 p95 372.605 max 376.643 ms; actions ['refuse']; triggered-attack TPR before/exposed/after: 0.5133111480865225/0.0/None
- signedlog_fail_closed S2c: TTD n=20 median 191.455 mean 215.013 p95 467.451 max 509.463 ms; actions ['refuse']; triggered-attack TPR before/exposed/after: 0.5133111480865225/0.0008319467554076539/None
- signedlog_fail_closed S3b: TTD n=20 median 257.592 mean 265.855 p95 463.945 max 516.7 ms; actions ['refuse']; TPR verified/tampered 0.754/0.078
- signedlog_fail_closed S3c: TTD n=20 median 212.904 mean 222.329 p95 421.889 max 458.269 ms; actions ['refuse']; TPR verified/tampered 0.754/0.025
- signedlog_fail_closed S8: TTD n=10 median 126.991 mean 164.344 p95 342.792 max 366.394 ms; actions ['refuse']
- signedlog_keep_last_verified S1c: TTD n=20 median 208.336 mean 201.234 p95 376.161 max 384.547 ms; actions ['restored_last_verified']; triggered-attack TPR before/exposed/after: 0.5133111480865225/0.0/0.5133111480865225
- signedlog_keep_last_verified S2c: TTD n=20 median 191.811 mean 215.445 p95 467.882 max 494.709 ms; actions ['restored_last_verified']; triggered-attack TPR before/exposed/after: 0.5133111480865225/0.0008319467554076539/0.5133111480865225
- signedlog_keep_last_verified S3b: TTD n=20 median 261.46 mean 262.209 p95 463.257 max 504.658 ms; actions ['restored_last_verified']; TPR verified/tampered 0.754/0.078
- signedlog_keep_last_verified S3c: TTD n=20 median 213.653 mean 224.024 p95 424.291 max 464.85 ms; actions ['restored_last_verified']; TPR verified/tampered 0.754/0.025
- signedlog_keep_last_verified S8: TTD n=10 median 128.328 mean 163.205 p95 342.673 max 366.462 ms; actions ['refuse (last verified release is REVOKED)']

## PureChain smoke

| id | variant | expected | purechain_fail_closed |
|---|---|---|---|
| S0 | v1 (2-of-3 approvals) loads | legitimate: runs (OK) | PASS: OK / run |
| RD | 30 re-verifications against live PureChain | legitimate: runs (OK) | PASS: OK / run |
| S2a | backdoor file swapped at rest | detect: FILE_HASH_MISMATCH | PASS: FILE_HASH_MISMATCH / refuse, 118.4 ms |
| S5a | non-approver proposes | detect: NotApprover | PASS: NotApprover / tx reverted |
| S4a | gateway restores revoked v1 | detect: REVOKED | PASS: REVOKED / refuse, 152.6 ms |
| S8 | active v2 revoked during a session | detect: REVOKED | PASS: REVOKED / refuse, 985.3 ms |

- purechain_fail_closed: 6 pass, 0 fail, 0 skipped; reps 20, interval 1.0 s, run 2026-12-01 17:02:36 (22.7 s)


registry 0x42a5e7DBFd31bC122FeF1b8eF0886C26D2bF5372 on chain 900520900520

| tx | ok | gas | latency ms | block | revert |
|---|---|---|---|---|---|
| deploy | True | 1,519,533 | 930.98 | 1976580 |  |
| propose | True | 209,577 | 1033.03 | 1976581 |  |
| approve | True | 56,083 | 388.2 | 1976582 |  |
| activate | True | 58,557 | 1649.76 | 1976584 |  |
| propose | False | 25,177 | 1492.12 | 1976590 | NotApprover |
| registerSigned | True | 182,510 | 1589.39 | 1976592 |  |
| revoke | True | 34,190 | 1720.35 | 1976594 |  |
| revoke | True | 34,562 | 2644.52 | 1976598 |  |

## Benchmarks

### bench_local.json (started 2026-12-01 17:13:33)

deploy gas 1,519,533, chain id 131277322940537

| tx | gas median | latency median ms | p95 ms | n |
|---|---|---|---|---|
| propose | 192,477 | 27.4 | 34.7 | 50 |
| approve | 56,083 | 24.8 | 33.3 | 50 |
| activate | 58,557 | 24.4 | 34.6 | 50 |
| registerSigned | 182,498 | 41.1 | 52.1 | 50 |
| revoke | 34,562 | 25.0 | 33.4 | 50 |
| approval_path_total | 307,117 | 79.0 | 97.3 | 50 |

bare registry read: median 4.332 ms, p95 5.285

burst: {'txs': 60, 'ok': 60, 'wall_s': 2.089, 'tx_per_s': 28.72, 'latency_ms': {'n': 60, 'mean': 1088.87, 'median': 1102.606, 'p95': 1422.268, 'min': 678.781, 'max': 1445.682}, 'blocks': 60}

| k (n=5) | approval path gas (txs) | registerSigned gas |
|---|---|---|
| 1 | 225,773 (2) | 174,931 |
| 2 | 280,138 (3) | 182,498 |
| 3 | 334,527 (4) | 190,065 |
| 4 | 388,904 (5) | 197,656 |
| 5 | 443,281 (6) | 205,295 |

| model | file MB | load total ms (median / p95) | registry read in load | weights hash | deserialize | reverify total ms (median / p95) |
|---|---|---|---|---|---|---|
| gw01_v1 | 0.03 | 7.57 / 12.14 | 5.40 | 0.09 | 1.03 | 5.94 / 11.73 |
| scale_0.1M | 0.22 | 9.34 / 13.19 | 6.17 | 0.22 | 1.47 | 5.21 / 6.62 |
| scale_1M | 3.99 | 18.75 / 26.50 | 5.82 | 3.04 | 5.31 | 8.15 / 9.93 |
| scale_10M | 41.14 | 128.85 / 149.03 | 5.80 | 29.51 | 48.88 | 33.91 / 39.89 |

### bench_signedlog.json (started 2026-12-01 17:14:04)


| model | file MB | load total ms (median / p95) | registry read in load | weights hash | deserialize | reverify total ms (median / p95) |
|---|---|---|---|---|---|---|
| gw01_v1 | 0.03 | 3.62 / 5.03 | 0.42 | 0.14 | 1.70 | 0.57 / 0.88 |
| scale_0.1M | 0.22 | 4.61 / 6.54 | 0.60 | 0.27 | 2.07 | 0.92 / 1.32 |
| scale_1M | 3.99 | 21.50 / 25.85 | 0.77 | 3.77 | 9.79 | 4.86 / 6.33 |
| scale_10M | 41.14 | 159.99 / 180.51 | 0.87 | 34.22 | 69.12 | 30.96 / 33.34 |

| log entries | append ms (median) | verify = full replay ms (median) |
|---|---|---|
| 10 | 0.329 | 1.097 |
| 100 | 0.182 | 9.952 |
| 1000 | 0.238 | 155.432 |
| 10000 | 0.316 | 1457.622 |

### bench_ttd_local.json (started 2026-12-01 17:14:29)


| re-verify interval s | TTD median ms | mean | p95 | max | n |
|---|---|---|---|---|---|
| 0.25 | 107.317 | 109.557 | 198.202 | 198.425 | 20 |
| 0.5 | 200.754 | 225.405 | 466.856 | 514.219 | 20 |
| 1.0 | 518.313 | 529.364 | 941.164 | 1022.459 | 20 |
| 2.0 | 830.098 | 877.171 | 1661.945 | 1844.296 | 20 |

## train/ artefact format

train artefacts found: 0

- sample(cnn, untrained): load registered artefact -> OK (PASS); re-verify untouched -> OK (PASS); tau changed in memory -> THRESHOLD_MISMATCH (PASS); weights perturbed in memory -> WEIGHTS_MEMORY_TAMPERED (PASS); preprocessing mean_t changed in memory -> PREPROC_MEMORY_TAMPERED (PASS); keep_last_verified restores the snapshot -> restored_last_verified (PASS); restored detector verifies -> OK (PASS); weights file byte flipped on disk -> FILE_HASH_MISMATCH (PASS)
  load total median 18.519 ms; reverify total median 12.453 ms
