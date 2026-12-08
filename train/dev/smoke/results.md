# DEVELOPMENT SMOKE TEST (small subsets, 3 epochs, 1 seed) - NOT RESULTS

Selected model: **cnn** (S = bilstm 0.4684, cnn 0.8918, cnn_bilstm 0.7754, lstm 0.3766, transformer 0.8283; tie set ['cnn'])

Selection flags: xiiotid/binary/cnn: seeds 1-4 incomplete ([0]); dev fallback to available; xiiotid/multiclass/cnn: seeds 1-4 incomplete ([0]); dev fallback to available; edge8/binary/cnn: seeds 1-4 incomplete ([0]); dev fallback to available; edge8/multiclass/cnn: seeds 1-4 incomplete ([0]); dev fallback to available; cic2025/binary/cnn: seeds 1-4 incomplete ([0]); dev fallback to available; cic2025/multiclass/cnn: seeds 1-4 incomplete ([0]); dev fallback to available; xiiotid/binary/lstm: seeds 1-4 incomplete ([0]); dev fallback to available; xiiotid/multiclass/lstm: seeds 1-4 incomplete ([0]); dev fallback to available; edge8/binary/lstm: seeds 1-4 incomplete ([0]); dev fallback to available; edge8/multiclass/lstm: seeds 1-4 incomplete ([0]); dev fallback to available; cic2025/binary/lstm: seeds 1-4 incomplete ([0]); dev fallback to available; cic2025/multiclass/lstm: seeds 1-4 incomplete ([0]); dev fallback to available; xiiotid/binary/bilstm: seeds 1-4 incomplete ([0]); dev fallback to available; xiiotid/multiclass/bilstm: seeds 1-4 incomplete ([0]); dev fallback to available; edge8/binary/bilstm: seeds 1-4 incomplete ([0]); dev fallback to available; edge8/multiclass/bilstm: seeds 1-4 incomplete ([0]); dev fallback to available; cic2025/binary/bilstm: seeds 1-4 incomplete ([0]); dev fallback to available; cic2025/multiclass/bilstm: seeds 1-4 incomplete ([0]); dev fallback to available; xiiotid/binary/cnn_bilstm: seeds 1-4 incomplete ([0]); dev fallback to available; xiiotid/multiclass/cnn_bilstm: seeds 1-4 incomplete ([0]); dev fallback to available; edge8/binary/cnn_bilstm: seeds 1-4 incomplete ([0]); dev fallback to available; edge8/multiclass/cnn_bilstm: seeds 1-4 incomplete ([0]); dev fallback to available; cic2025/binary/cnn_bilstm: seeds 1-4 incomplete ([0]); dev fallback to available; cic2025/multiclass/cnn_bilstm: seeds 1-4 incomplete ([0]); dev fallback to available; xiiotid/binary/transformer: seeds 1-4 incomplete ([0]); dev fallback to available; xiiotid/multiclass/transformer: seeds 1-4 incomplete ([0]); dev fallback to available; edge8/binary/transformer: seeds 1-4 incomplete ([0]); dev fallback to available; edge8/multiclass/transformer: seeds 1-4 incomplete ([0]); dev fallback to available; cic2025/binary/transformer: seeds 1-4 incomplete ([0]); dev fallback to available; cic2025/multiclass/transformer: seeds 1-4 incomplete ([0]); dev fallback to available

## xiiotid (main) — binary

X-IIoTID, host-resource statistics removed; per-class chronological 60/20/20 split

Audit reference (single feature, value lookup, BA on the audit 50/50 split of all classes): Des_bytes 0.8132

| model | cfg | seeds | val macro-F1 | test acc | test macro-F1 | test weighted-F1 | test BA | FPR@τ | TPR@τ | ROC-AUC | macro-F1 argmax | params | size B | CPU b1 µs | CPU b256 µs/row | GPU b1 µs | GPU b256 µs/row |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cnn | 0 | 1 | 0.9674 | 0.1950 | 0.1947 | 0.1830 | 0.5494 | 0.0000 | 0.0988 | 0.9585 | 0.9021 | 40722 | 166248 | 226 | 26.1 |  |  |
| lstm | 0 | 1 | 0.6058 | 0.2548 | 0.2509 | 0.2936 | 0.5183 | 0.1467 | 0.1833 | 0.6697 | 0.5321 | 9698 | 39680 | 182 | 19.2 |  |  |
| bilstm | 0 | 1 | 0.6058 | 0.2505 | 0.2464 | 0.2903 | 0.5042 | 0.1733 | 0.1817 | 0.6852 | 0.5321 | 19330 | 78568 | 327 | 44.0 |  |  |
| cnn_bilstm | 4 | 1 | 0.9115 | 0.1801 | 0.1792 | 0.1576 | 0.5410 | 0.0000 | 0.0821 | 0.9358 | 0.8571 | 278338 | 1116592 | 657 | 224.9 |  |  |
| transformer | 0 | 1 | 0.8682 | 0.2206 | 0.2205 | 0.2275 | 0.5549 | 0.0200 | 0.1299 | 0.8593 | 0.7977 | 12930 | 53312 | 255 | 94.7 |  |  |

Test detection rate at τ per attack class (mean over seeds):

| class | cnn | lstm | bilstm | cnn_bilstm | transformer |
|---|---|---|---|---|---|
| C&C | 0.060 | 0.280 | 0.280 | 0.000 | 0.267 |
| Exfiltration | 0.000 | 0.833 | 0.833 | 0.000 | 0.000 |
| Exploitation | 0.347 | 0.000 | 0.000 | 0.627 | 0.520 |
| Lateral _movement | 0.153 | 0.000 | 0.000 | 0.000 | 0.013 |
| RDOS | 0.000 | 0.000 | 0.000 | 0.000 | 0.213 |
| Reconnaissance | 0.180 | 0.013 | 0.013 | 0.040 | 0.007 |
| Tampering | 0.053 | 0.027 | 0.027 | 0.000 | 0.053 |
| Weaponization | 0.033 | 0.013 | 0.000 | 0.020 | 0.000 |
| crypto-ransomware | 0.000 | 1.000 | 1.000 | 0.000 | 0.036 |

## xiiotid (main) — multiclass

X-IIoTID, host-resource statistics removed; per-class chronological 60/20/20 split

Audit reference (single feature, value lookup, BA on the audit 50/50 split of all classes): Scr_bytes 0.7063

| model | cfg | seeds | val macro-F1 | test acc | test macro-F1 | test weighted-F1 | test BA | FPR (Normal→attack) | params | size B | CPU b1 µs | CPU b256 µs/row | GPU b1 µs | GPU b256 µs/row |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cnn | 4 | 1 | 0.9413 | 0.9473 | 0.9496 | 0.9474 | 0.9507 | 0.0133 | 647242 | 2594712 | 369 | 141.2 |  |  |
| lstm | 0 | 1 | 0.1248 | 0.2804 | 0.1385 | 0.1479 | 0.2627 | 1.0000 | 9962 | 40736 | 185 | 19.3 |  |  |
| bilstm | 4 | 1 | 0.3785 | 0.4940 | 0.3833 | 0.3849 | 0.5260 | 1.0000 | 615754 | 2465000 | 1727 | 836.6 |  |  |
| cnn_bilstm | 4 | 1 | 0.8151 | 0.8142 | 0.8245 | 0.8151 | 0.8260 | 0.3067 | 280394 | 1124824 | 680 | 223.3 |  |  |
| transformer | 4 | 1 | 0.7899 | 0.8484 | 0.8538 | 0.8457 | 0.8568 | 0.4000 | 238282 | 957000 | 985 | 672.4 |  |  |

Test per-class F1 (mean over seeds):

| class | cnn | lstm | bilstm | cnn_bilstm | transformer |
|---|---|---|---|---|---|
| C&C | 0.993 | 0.000 | 0.607 | 0.784 | 0.952 |
| Exfiltration | 1.000 | 0.648 | 0.000 | 0.909 | 0.980 |
| Exploitation | 0.846 | 0.000 | 0.000 | 0.780 | 0.804 |
| Lateral _movement | 0.956 | 0.342 | 0.526 | 0.772 | 0.769 |
| Normal | 0.855 | 0.000 | 0.000 | 0.746 | 0.596 |
| RDOS | 0.993 | 0.000 | 0.961 | 0.958 | 0.958 |
| Reconnaissance | 0.916 | 0.000 | 0.000 | 0.617 | 0.669 |
| Tampering | 0.976 | 0.000 | 0.844 | 0.897 | 0.970 |
| Weaponization | 0.977 | 0.395 | 0.535 | 0.819 | 0.865 |
| crypto-ransomware | 0.982 | 0.000 | 0.361 | 0.965 | 0.973 |

## edge8 (main) — binary

Edge-IIoTset reduced subset: 8 classes with >= 1,000 clean rows; DDoS_UDP/MITM (misaligned), DDoS_ICMP/Fingerprinting (no clean rows), Password/XSS/Uploading (< 1,000) excluded

Audit reference (single feature, value lookup, BA on the audit 50/50 split of all classes): tcp.seq 0.9375

| model | cfg | seeds | val macro-F1 | test acc | test macro-F1 | test weighted-F1 | test BA | FPR@τ | TPR@τ | ROC-AUC | macro-F1 argmax | params | size B | CPU b1 µs | CPU b256 µs/row | GPU b1 µs | GPU b256 µs/row |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cnn | 2 | 1 | 0.9981 | 0.9942 | 0.9869 | 0.9942 | 0.9967 | 0.0000 | 0.9933 | 1.0000 | 0.9943 | 96290 | 389296 | 231 | 24.2 |  |  |
| lstm | 0 | 1 | 0.4667 | 0.5125 | 0.4744 | 0.5805 | 0.7100 | 0.0267 | 0.4467 | 0.8611 | 0.4667 | 8738 | 35840 | 162 | 14.8 |  |  |
| bilstm | 0 | 1 | 0.4667 | 0.4258 | 0.4075 | 0.4856 | 0.6719 | 0.0000 | 0.3438 | 0.7138 | 0.4667 | 18370 | 74728 | 251 | 22.5 |  |  |
| cnn_bilstm | 4 | 1 | 0.9536 | 0.4308 | 0.4112 | 0.4918 | 0.6719 | 0.0067 | 0.3505 | 0.9956 | 0.9620 | 278338 | 1116592 | 561 | 116.1 |  |  |
| transformer | 2 | 1 | 0.9962 | 0.3000 | 0.2982 | 0.3246 | 0.6000 | 0.0000 | 0.2000 | 0.9994 | 0.9962 | 71874 | 290232 | 426 | 138.7 |  |  |

Test detection rate at τ per attack class (mean over seeds):

| class | cnn | lstm | bilstm | cnn_bilstm | transformer |
|---|---|---|---|---|---|
| Backdoor | 1.000 | 0.440 | 0.560 | 0.000 | 0.413 |
| DDoS_HTTP | 1.000 | 0.267 | 0.847 | 0.147 | 0.000 |
| DDoS_TCP | 1.000 | 0.000 | 0.000 | 1.000 | 0.000 |
| Port_Scanning | 1.000 | 1.000 | 0.000 | 1.000 | 0.000 |
| Ransomware | 1.000 | 0.493 | 0.507 | 0.000 | 0.340 |
| SQL_injection | 1.000 | 0.807 | 0.380 | 0.293 | 0.000 |
| Vulnerability_scanner | 0.953 | 0.120 | 0.113 | 0.013 | 0.647 |

## edge8 (main) — multiclass

Edge-IIoTset reduced subset: 8 classes with >= 1,000 clean rows; DDoS_UDP/MITM (misaligned), DDoS_ICMP/Fingerprinting (no clean rows), Password/XSS/Uploading (< 1,000) excluded

Audit reference (single feature, value lookup, BA on the audit 50/50 split of all classes): tcp.seq 0.4688

| model | cfg | seeds | val macro-F1 | test acc | test macro-F1 | test weighted-F1 | test BA | FPR (Normal→attack) | params | size B | CPU b1 µs | CPU b256 µs/row | GPU b1 µs | GPU b256 µs/row |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cnn | 4 | 1 | 0.8090 | 0.8458 | 0.8043 | 0.8043 | 0.8458 | 0.0200 | 384584 | 1544080 | 293 | 72.0 |  |  |
| lstm | 0 | 1 | 0.0278 | 0.1250 | 0.0278 | 0.0278 | 0.1250 | 1.0000 | 8936 | 36632 | 163 | 12.5 |  |  |
| bilstm | 4 | 1 | 0.2599 | 0.3842 | 0.2713 | 0.2713 | 0.3842 | 1.0000 | 614280 | 2459096 | 1160 | 473.1 |  |  |
| cnn_bilstm | 4 | 1 | 0.6486 | 0.6450 | 0.6321 | 0.6321 | 0.6450 | 0.0067 | 279880 | 1122760 | 645 | 123.6 |  |  |
| transformer | 2 | 1 | 0.7904 | 0.8242 | 0.7829 | 0.7829 | 0.8242 | 0.0067 | 72264 | 291792 | 402 | 134.0 |  |  |

Test per-class F1 (mean over seeds):

| class | cnn | lstm | bilstm | cnn_bilstm | transformer |
|---|---|---|---|---|---|
| Backdoor | 0.000 | 0.000 | 0.000 | 0.353 | 0.659 |
| DDoS_HTTP | 0.918 | 0.000 | 0.000 | 0.013 | 0.848 |
| DDoS_TCP | 1.000 | 0.000 | 0.000 | 1.000 | 1.000 |
| Normal | 0.990 | 0.000 | 0.000 | 0.937 | 0.980 |
| Port_Scanning | 1.000 | 0.000 | 0.601 | 1.000 | 1.000 |
| Ransomware | 0.667 | 0.222 | 0.350 | 0.337 | 0.000 |
| SQL_injection | 0.915 | 0.000 | 0.395 | 0.553 | 0.862 |
| Vulnerability_scanner | 0.946 | 0.000 | 0.824 | 0.863 | 0.914 |

## cic2025 (main) — binary

CIC IIoT 2025 (DataSense) official 1-s windows, variant F_strict (55 features; sensor values, TTL, inter-packet time deltas and frame sizes removed); binary results carry a capture-session caveat (benign is one separate 1-hour capture)

Audit reference (single feature, value lookup, BA on the audit 50/50 split of all classes): network_window-size_min 0.8909

| model | cfg | seeds | val macro-F1 | test acc | test macro-F1 | test weighted-F1 | test BA | FPR@τ | TPR@τ | ROC-AUC | macro-F1 argmax | params | size B | CPU b1 µs | CPU b256 µs/row | GPU b1 µs | GPU b256 µs/row |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cnn | 4 | 1 | 0.8344 | 0.2817 | 0.2809 | 0.2988 | 0.5867 | 0.0067 | 0.1800 | 0.9485 | 0.8287 | 579650 | 2324344 | 347 | 132.7 |  |  |
| lstm | 2 | 1 | 0.7479 | 0.2100 | 0.2091 | 0.1893 | 0.5371 | 0.0267 | 0.1010 | 0.7688 | 0.6715 | 60578 | 243536 | 369 | 95.7 |  |  |
| bilstm | 4 | 1 | 0.7648 | 0.2167 | 0.2158 | 0.1962 | 0.5524 | 0.0000 | 0.1048 | 0.7634 | 0.7011 | 613474 | 2455872 | 1625 | 778.1 |  |  |
| cnn_bilstm | 4 | 1 | 0.7435 | 0.2258 | 0.2254 | 0.2113 | 0.5576 | 0.0000 | 0.1152 | 0.8258 | 0.7050 | 278338 | 1116592 | 667 | 212.0 |  |  |
| transformer | 4 | 1 | 0.7963 | 0.5842 | 0.5289 | 0.6499 | 0.7481 | 0.0333 | 0.5295 | 0.9186 | 0.7765 | 236162 | 948520 | 950 | 563.7 |  |  |

Test detection rate at τ per attack class (mean over seeds):

| class | cnn | lstm | bilstm | cnn_bilstm | transformer |
|---|---|---|---|---|---|
| bruteforce | 0.000 | 0.000 | 0.000 | 0.007 | 0.280 |
| ddos | 0.533 | 0.220 | 0.247 | 0.113 | 0.613 |
| dos | 0.453 | 0.247 | 0.247 | 0.140 | 0.687 |
| malware | 0.033 | 0.013 | 0.000 | 0.380 | 0.420 |
| mitm | 0.000 | 0.207 | 0.240 | 0.000 | 0.500 |
| recon | 0.240 | 0.020 | 0.000 | 0.167 | 0.253 |
| web | 0.000 | 0.000 | 0.000 | 0.000 | 0.953 |

## cic2025 (main) — multiclass

CIC IIoT 2025 (DataSense) official 1-s windows, variant F_strict (55 features; sensor values, TTL, inter-packet time deltas and frame sizes removed); binary results carry a capture-session caveat (benign is one separate 1-hour capture)

Audit reference (single feature, value lookup, BA on the audit 50/50 split of all classes): network_packets_dst_count 0.6008

| model | cfg | seeds | val macro-F1 | test acc | test macro-F1 | test weighted-F1 | test BA | FPR (Normal→attack) | params | size B | CPU b1 µs | CPU b256 µs/row | GPU b1 µs | GPU b256 µs/row |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cnn | 4 | 1 | 0.8008 | 0.8100 | 0.8117 | 0.8117 | 0.8100 | 0.3067 | 581192 | 2330512 | 341 | 137.9 |  |  |
| lstm | 4 | 1 | 0.2867 | 0.3658 | 0.2923 | 0.2923 | 0.3658 | 0.1800 | 226536 | 907384 | 803 | 287.7 |  |  |
| bilstm | 4 | 1 | 0.3349 | 0.3783 | 0.3029 | 0.3029 | 0.3783 | 0.6200 | 615016 | 2462040 | 1434 | 751.7 |  |  |
| cnn_bilstm | 4 | 1 | 0.5801 | 0.6167 | 0.5890 | 0.5890 | 0.6167 | 0.4467 | 279880 | 1122760 | 723 | 204.2 |  |  |
| transformer | 4 | 1 | 0.7290 | 0.7217 | 0.7251 | 0.7251 | 0.7217 | 0.3000 | 236744 | 950848 | 904 | 545.0 |  |  |

Test per-class F1 (mean over seeds):

| class | cnn | lstm | bilstm | cnn_bilstm | transformer |
|---|---|---|---|---|---|
| benign | 0.686 | 0.473 | 0.383 | 0.570 | 0.625 |
| bruteforce | 0.741 | 0.000 | 0.000 | 0.577 | 0.541 |
| ddos | 0.849 | 0.452 | 0.108 | 0.088 | 0.813 |
| dos | 0.839 | 0.113 | 0.428 | 0.589 | 0.743 |
| malware | 0.815 | 0.514 | 0.588 | 0.638 | 0.729 |
| mitm | 0.711 | 0.000 | 0.025 | 0.482 | 0.537 |
| recon | 0.919 | 0.441 | 0.371 | 0.866 | 0.884 |
| web | 0.934 | 0.345 | 0.521 | 0.901 | 0.929 |

## edge8_noseq (sensitivity) — binary

Edge subset without tcp.seq/tcp.ack (re-deduplicated audit variant C); classes of the 8 that keep >= 1 clean row in every split

Audit reference (single feature, value lookup, BA on the audit 50/50 split of all classes): http.request.method 0.9441

| model | cfg | seeds | val macro-F1 | test acc | test macro-F1 | test weighted-F1 | test BA | FPR@τ | TPR@τ | ROC-AUC | macro-F1 argmax | params | size B | CPU b1 µs | CPU b256 µs/row | GPU b1 µs | GPU b256 µs/row |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cnn | 2 | 1 | 0.6416 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 0.6842 | 104482 | 422064 | 206 | 27.4 |  |  |
| lstm | 0 | 1 | 0.3932 | 0.4294 | 0.3046 | 0.2647 | 0.4959 | 0.0133 | 0.0051 | 0.4661 | 0.3837 | 8834 | 36224 | 163 | 12.9 |  |  |
| bilstm | 0 | 1 | 0.6948 | 0.7550 | 0.7521 | 0.7484 | 0.7843 | 0.0000 | 0.5685 | 0.9415 | 0.6887 | 18466 | 75112 | 282 | 23.7 |  |  |
| cnn_bilstm | 4 | 1 | 0.6553 | 0.9135 | 0.9133 | 0.9139 | 0.9231 | 0.0067 | 0.8528 | 0.9399 | 0.6885 | 278338 | 1116592 | 534 | 135.9 |  |  |
| transformer | 2 | 1 | 0.6370 | 0.9942 | 0.9941 | 0.9942 | 0.9933 | 0.0133 | 1.0000 | 0.9990 | 0.6712 | 72258 | 291768 | 394 | 139.0 |  |  |

Test detection rate at τ per attack class (mean over seeds):

| class | cnn | lstm | bilstm | cnn_bilstm | transformer |
|---|---|---|---|---|---|
| DDoS_HTTP | 1.000 | 0.000 | 0.000 | 0.938 | 1.000 |
| SQL_injection | 1.000 | 0.000 | 0.000 | 0.419 | 1.000 |
| Vulnerability_scanner | 1.000 | 0.007 | 0.747 | 0.933 | 1.000 |

## edge8_noseq (sensitivity) — multiclass

Edge subset without tcp.seq/tcp.ack (re-deduplicated audit variant C); classes of the 8 that keep >= 1 clean row in every split

Audit reference (single feature, value lookup, BA on the audit 50/50 split of all classes): tcp.len 0.4647

| model | cfg | seeds | val macro-F1 | test acc | test macro-F1 | test weighted-F1 | test BA | FPR (Normal→attack) | params | size B | CPU b1 µs | CPU b256 µs/row | GPU b1 µs | GPU b256 µs/row |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cnn | 4 | 1 | 0.6744 | 0.8559 | 0.6508 | 0.8355 | 0.6869 | 0.1600 | 416324 | 1671040 | 305 | 75.6 |  |  |
| lstm | 0 | 1 | 0.1494 | 0.4323 | 0.1509 | 0.2609 | 0.2500 | 0.0000 | 8900 | 36488 | 160 | 11.6 |  |  |
| bilstm | 4 | 1 | 0.1494 | 0.4323 | 0.1509 | 0.2609 | 0.2500 | 0.0000 | 613348 | 2455368 | 1228 | 509.8 |  |  |
| cnn_bilstm | 4 | 1 | 0.3883 | 0.4986 | 0.3727 | 0.3586 | 0.4803 | 0.9800 | 278852 | 1118648 | 602 | 147.6 |  |  |
| transformer | 2 | 1 | 0.9347 | 0.9308 | 0.8883 | 0.9371 | 0.9396 | 0.0067 | 72388 | 292288 | 418 | 155.5 |  |  |

Test per-class F1 (mean over seeds):

| class | cnn | lstm | bilstm | cnn_bilstm | transformer |
|---|---|---|---|---|---|
| DDoS_HTTP | 0.000 | 0.000 | 0.000 | 0.000 | 0.909 |
| Normal | 0.863 | 0.604 | 0.604 | 0.039 | 0.997 |
| SQL_injection | 0.845 | 0.000 | 0.000 | 0.833 | 0.723 |
| Vulnerability_scanner | 0.895 | 0.000 | 0.000 | 0.618 | 0.925 |

## xiiotid_random (robustness) — binary

X-IIoTID B with the stratified random split (robustness check)

Audit reference (single feature, value lookup, BA on the audit 50/50 split of all classes): Des_bytes 0.8132

| model | cfg | seeds | val macro-F1 | test acc | test macro-F1 | test weighted-F1 | test BA | FPR@τ | TPR@τ | ROC-AUC | macro-F1 argmax | params | size B | CPU b1 µs | CPU b256 µs/row | GPU b1 µs | GPU b256 µs/row |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cnn | 0 | 1 | 0.9330 | 0.2569 | 0.2555 | 0.2810 | 0.5841 | 0.0000 | 0.1681 | 0.9581 | 0.9216 | 40722 | 166248 | 214 | 20.8 |  |  |
| lstm | 0 | 1 | 0.5649 | 0.2819 | 0.2779 | 0.3199 | 0.5863 | 0.0267 | 0.1992 | 0.8275 | 0.5711 | 9666 | 39552 | 190 | 19.2 |  |  |
| bilstm | 0 | 1 | 0.5578 | 0.1359 | 0.1313 | 0.0812 | 0.5075 | 0.0200 | 0.0351 | 0.7979 | 0.5587 | 19298 | 78440 | 304 | 42.8 |  |  |
| cnn_bilstm | 4 | 1 | 0.8969 | 0.1523 | 0.1493 | 0.1093 | 0.5226 | 0.0067 | 0.0518 | 0.9450 | 0.8723 | 278338 | 1116592 | 642 | 212.9 |  |  |
| transformer | 0 | 1 | 0.6912 | 0.1395 | 0.1353 | 0.0879 | 0.5095 | 0.0200 | 0.0390 | 0.7860 | 0.6787 | 12866 | 53056 | 281 | 99.1 |  |  |

Test detection rate at τ per attack class (mean over seeds):

| class | cnn | lstm | bilstm | cnn_bilstm | transformer |
|---|---|---|---|---|---|
| C&C | 0.053 | 0.293 | 0.293 | 0.000 | 0.327 |
| Exfiltration | 0.527 | 0.833 | 0.000 | 0.000 | 0.000 |
| Exploitation | 0.267 | 0.000 | 0.000 | 0.000 | 0.000 |
| Lateral _movement | 0.073 | 0.000 | 0.000 | 0.020 | 0.000 |
| RDOS | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| Reconnaissance | 0.040 | 0.013 | 0.000 | 0.020 | 0.000 |
| Tampering | 0.053 | 0.000 | 0.000 | 0.013 | 0.000 |
| Weaponization | 0.280 | 0.160 | 0.000 | 0.013 | 0.000 |
| crypto-ransomware | 0.309 | 1.000 | 0.000 | 1.000 | 0.000 |

## xiiotid_random (robustness) — multiclass

X-IIoTID B with the stratified random split (robustness check)

Audit reference (single feature, value lookup, BA on the audit 50/50 split of all classes): Scr_bytes 0.7063

| model | cfg | seeds | val macro-F1 | test acc | test macro-F1 | test weighted-F1 | test BA | FPR (Normal→attack) | params | size B | CPU b1 µs | CPU b256 µs/row | GPU b1 µs | GPU b256 µs/row |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cnn | 4 | 1 | 0.9377 | 0.9359 | 0.9375 | 0.9339 | 0.9400 | 0.0733 | 647242 | 2594712 | 397 | 159.9 |  |  |
| lstm | 0 | 1 | 0.1296 | 0.2641 | 0.1279 | 0.1365 | 0.2473 | 1.0000 | 9930 | 40608 | 261 | 27.1 |  |  |
| bilstm | 4 | 1 | 0.3805 | 0.4705 | 0.3721 | 0.3753 | 0.5040 | 1.0000 | 615722 | 2464872 | 1844 | 845.2 |  |  |
| cnn_bilstm | 4 | 1 | 0.7328 | 0.7274 | 0.7143 | 0.6950 | 0.7447 | 0.4667 | 280394 | 1124824 | 762 | 251.7 |  |  |
| transformer | 4 | 1 | 0.8497 | 0.8448 | 0.8429 | 0.8384 | 0.8547 | 0.5067 | 238090 | 956232 | 1181 | 652.0 |  |  |

Test per-class F1 (mean over seeds):

| class | cnn | lstm | bilstm | cnn_bilstm | transformer |
|---|---|---|---|---|---|
| C&C | 0.990 | 0.000 | 0.656 | 0.987 | 0.958 |
| Exfiltration | 0.997 | 0.590 | 0.000 | 0.836 | 0.997 |
| Exploitation | 0.860 | 0.000 | 0.739 | 0.739 | 0.799 |
| Lateral _movement | 0.923 | 0.299 | 0.000 | 0.757 | 0.811 |
| Normal | 0.888 | 0.000 | 0.000 | 0.606 | 0.609 |
| RDOS | 0.997 | 0.000 | 0.949 | 0.940 | 0.983 |
| Reconnaissance | 0.800 | 0.390 | 0.000 | 0.415 | 0.601 |
| Tampering | 0.990 | 0.000 | 0.564 | 0.863 | 0.955 |
| Weaponization | 0.940 | 0.000 | 0.487 | 0.000 | 0.807 |
| crypto-ransomware | 0.991 | 0.000 | 0.325 | 1.000 | 0.909 |

## cic2025_time (robustness) — binary

CIC IIoT 2025 F_strict with the per-class chronological split: 29 sub-attacks (13,443 rows) occur only in val/test, so this is a partial unseen-sub-attack test

Audit reference (single feature, value lookup, BA on the audit 50/50 split of all classes): network_window-size_min 0.8909

| model | cfg | seeds | val macro-F1 | test acc | test macro-F1 | test weighted-F1 | test BA | FPR@τ | TPR@τ | ROC-AUC | macro-F1 argmax | params | size B | CPU b1 µs | CPU b256 µs/row | GPU b1 µs | GPU b256 µs/row |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cnn | 4 | 1 | 0.8719 | 0.7792 | 0.6933 | 0.8150 | 0.8738 | 0.0000 | 0.7476 | 0.9566 | 0.8352 | 579650 | 2324344 | 372 | 137.1 |  |  |
| lstm | 2 | 1 | 0.6983 | 0.1867 | 0.1836 | 0.1458 | 0.5324 | 0.0067 | 0.0714 | 0.7987 | 0.7067 | 60578 | 243536 | 370 | 104.1 |  |  |
| bilstm | 4 | 1 | 0.7400 | 0.2442 | 0.2441 | 0.2408 | 0.5681 | 0.0000 | 0.1362 | 0.8084 | 0.7358 | 613474 | 2455872 | 1522 | 760.7 |  |  |
| cnn_bilstm | 4 | 1 | 0.7158 | 0.2625 | 0.2624 | 0.2693 | 0.5786 | 0.0000 | 0.1571 | 0.9010 | 0.6967 | 278338 | 1116592 | 652 | 210.4 |  |  |
| transformer | 4 | 1 | 0.8593 | 0.7600 | 0.6756 | 0.7997 | 0.8629 | 0.0000 | 0.7257 | 0.9383 | 0.8181 | 236162 | 948520 | 922 | 576.6 |  |  |

Test detection rate at τ per attack class (mean over seeds):

| class | cnn | lstm | bilstm | cnn_bilstm | transformer |
|---|---|---|---|---|---|
| bruteforce | 0.420 | 0.000 | 0.000 | 0.020 | 0.353 |
| ddos | 0.940 | 0.220 | 0.393 | 0.120 | 0.920 |
| dos | 0.987 | 0.153 | 0.433 | 0.213 | 0.967 |
| malware | 0.833 | 0.000 | 0.000 | 0.660 | 0.800 |
| mitm | 0.253 | 0.120 | 0.127 | 0.000 | 0.240 |
| recon | 0.813 | 0.007 | 0.000 | 0.087 | 0.813 |
| web | 0.987 | 0.000 | 0.000 | 0.000 | 0.987 |

## cic2025_time (robustness) — multiclass

CIC IIoT 2025 F_strict with the per-class chronological split: 29 sub-attacks (13,443 rows) occur only in val/test, so this is a partial unseen-sub-attack test

Audit reference (single feature, value lookup, BA on the audit 50/50 split of all classes): network_packets_dst_count 0.6008

| model | cfg | seeds | val macro-F1 | test acc | test macro-F1 | test weighted-F1 | test BA | FPR (Normal→attack) | params | size B | CPU b1 µs | CPU b256 µs/row | GPU b1 µs | GPU b256 µs/row |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cnn | 4 | 1 | 0.7601 | 0.7392 | 0.7469 | 0.7469 | 0.7392 | 0.5800 | 581192 | 2330512 | 370 | 132.5 |  |  |
| lstm | 4 | 1 | 0.2867 | 0.3550 | 0.3034 | 0.3034 | 0.3550 | 0.2400 | 226536 | 907384 | 695 | 302.2 |  |  |
| bilstm | 4 | 1 | 0.2752 | 0.3792 | 0.2900 | 0.2900 | 0.3792 | 0.5533 | 615016 | 2462040 | 1576 | 762.5 |  |  |
| cnn_bilstm | 4 | 1 | 0.5365 | 0.6408 | 0.6278 | 0.6278 | 0.6408 | 0.5000 | 279880 | 1122760 | 699 | 212.6 |  |  |
| transformer | 4 | 1 | 0.5542 | 0.6917 | 0.6549 | 0.6549 | 0.6917 | 0.2667 | 236744 | 950848 | 962 | 575.1 |  |  |

Test per-class F1 (mean over seeds):

| class | cnn | lstm | bilstm | cnn_bilstm | transformer |
|---|---|---|---|---|---|
| benign | 0.525 | 0.441 | 0.429 | 0.564 | 0.675 |
| bruteforce | 0.612 | 0.326 | 0.000 | 0.653 | 0.621 |
| ddos | 0.903 | 0.429 | 0.000 | 0.413 | 0.730 |
| dos | 0.878 | 0.341 | 0.415 | 0.555 | 0.614 |
| malware | 0.739 | 0.435 | 0.667 | 0.733 | 0.756 |
| mitm | 0.475 | 0.000 | 0.026 | 0.292 | 0.026 |
| recon | 0.853 | 0.455 | 0.268 | 0.841 | 0.838 |
| web | 0.990 | 0.000 | 0.516 | 0.974 | 0.980 |

