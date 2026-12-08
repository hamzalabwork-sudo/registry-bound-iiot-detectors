
## edge_iiotset

rows 2,219,201; columns 63; labels ['Attack_label', 'Attack_type']; binary = Attack_label; multiclass = Attack_type; exact duplicate raw rows (all columns) 815; columns that are a function of the label: none

### Dropped columns

| column | type | n_unique | role | reason | raw_rows_lookup_bin_BA |
|---|---|---|---|---|---|
| frame.time | categorical | 2206364 | drop_id | capture timestamp (and truncated: month/day missing) | 0.5107 |
| ip.src_host | categorical | 137167 | drop_id | IP address | 0.675 |
| ip.dst_host | categorical | 52424 | drop_id | IP address | 0.6622 |
| arp.dst.proto_ipv4 | categorical | 8 | drop_id | IP address (ARP) | 0.5113 |
| arp.src.proto_ipv4 | categorical | 9 | drop_id | IP address (ARP) | 0.5017 |
| icmp.checksum | numeric | 54645 | drop_quasi | checksum | 0.557 |
| icmp.seq_le | numeric | 56328 | drop_quasi | ICMP sequence counter | 0.5658 |
| icmp.transmit_timestamp | numeric | 84 | drop_id | timestamp (ICMP) | 0.5 |
| icmp.unused | numeric | 1 | auto_drop | constant |  |
| http.file_data | categorical | 2395 | drop_payload | HTTP body text | 0.5349 |
| http.request.uri.query | categorical | 5524 | drop_payload | URI query text (attack string) | 0.5077 |
| http.referer | categorical | 4 | drop_payload | header text (contains attack strings, e.g. shellshock) | 0.5005 |
| http.request.full_uri | categorical | 11407 | drop_payload | URI text (attack string) | 0.5186 |
| http.request.version | categorical | 12 | drop_payload | request-line text (contains attack strings) | 0.5266 |
| http.tls_port | numeric | 1 | auto_drop | constant |  |
| tcp.ack | numeric | 146980 | drop_quasi | relative ACK number: position inside a session | 0.7954 |
| tcp.ack_raw | numeric | 915938 | drop_quasi | raw (absolute) ACK number: random per-connection ISN | 0.7168 |
| tcp.checksum | numeric | 65536 | drop_quasi | checksum: function of payload/addresses | 0.6636 |
| tcp.dstport | numeric | 43341 | drop_id | port | 0.9418 |
| tcp.options | categorical | 242564 | drop_payload | raw TCP options (hex, carries TS values) | 0.5349 |
| tcp.payload | categorical | 274918 | drop_payload | raw payload (hex) | 0.5916 |
| tcp.seq | numeric | 213310 | drop_quasi | relative sequence number: position inside a session | 0.8225 |
| tcp.srcport | categorical | 61974 | drop_id | port | 0.9083 |
| udp.port | numeric | 440 | drop_id | port | 0.5007 |
| udp.stream | numeric | 120450 | drop_quasi | tshark stream index: capture-order identifier | 0.5011 |
| dns.qry.name | numeric | 12450 | drop_payload | DNS query name text | 0.5002 |
| dns.qry.type | numeric | 1 | auto_drop | constant |  |
| mqtt.msg_decoded_as | numeric | 1 | auto_drop | constant |  |
| mqtt.msg | categorical | 135 | drop_payload | MQTT payload (sensor value hex) | 0.5258 |
| mqtt.protoname | categorical | 2 | auto_drop | identical to mqtt.conflag.cleansess |  |
| mqtt.ver | numeric | 2 | auto_drop | identical to mqtt.proto_len |  |
| mbtcp.trans_id | numeric | 151 | drop_quasi | Modbus transaction counter | 0.5 |

### Missing / unparseable / inf tokens (raw)

| column | missing_tokens | garbage_to_nan | inf |
|---|---|---|---|
| http.request.uri.query | 4 | 0 | 0 |
| tcp.options | 0 | 0 | 1 |
| tcp.payload | 0 | 0 | 4 |

### Variants: dedup, conflicts, shortcut probes

| variant | features | classes dropped | dup rows % | unique | conflict rows (multi/bin) | clean rows | tree8 BA bin/multi | best stump | best lookup exact bin | best lookup binned bin | n feats >= .95 (bin) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| A_ids | 37 | - | 13.99 | 1,908,659 | 44,172/41,512 | 1,864,487 | 0.965/0.541 | tcp.flags 0.715 | tcp.ack 0.827 | tcp.ack 0.849 | 0 |
| B_aligned_noIDcounters | 31 | DDoS_UDP, MITM | 82.15 | 374,110 | 1,535/81 | 372,575 | 1.000/0.732 | tcp.seq 0.911 | tcp.seq 0.882 | tcp.seq 0.938 | 0 |
| C_aligned_strict | 29 | DDoS_UDP, MITM | 99.81 | 3,903 | 742/721 | 3,161 | 0.997/0.583 | http.request.method 0.946 | http.request.method 0.944 | http.request.method 0.944 | 0 |

#### A_ids: top-5 shortcut features

- stump (bin): tcp.flags 0.715; tcp.flags.ack 0.701; tcp.seq 0.697; tcp.checksum 0.682; tcp.ack 0.664
- lookup exact (bin): tcp.ack 0.827; tcp.seq 0.818; tcp.flags 0.752; tcp.ack_raw 0.736; tcp.flags.ack 0.701
- lookup binned<=64 (bin): tcp.ack 0.849; tcp.seq 0.812; tcp.flags 0.752; tcp.flags.ack 0.701; tcp.checksum 0.681
- lookup exact (multi): tcp.ack 0.423; tcp.len 0.369; tcp.seq 0.354; tcp.ack_raw 0.312; tcp.flags 0.259
- lookup binned<=64 (multi): tcp.ack 0.365; tcp.seq 0.294; tcp.ack_raw 0.285; tcp.len 0.270; tcp.flags 0.259
- features with any binary probe >= 0.95: none
- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): none
- depth-8 tree (bin) top importances: {'tcp.flags': 0.316, 'tcp.ack': 0.302, 'tcp.seq': 0.285, 'tcp.len': 0.07, 'mqtt.len': 0.017}
- splits: random: sizes [1118691, 372899, 372897], cross-split identical 0, <100 in a split: MITM; grouped_connection: sizes [1113766, 375827, 374894], cross-split identical 0, <100 in a split: Fingerprinting, MITM
- connection groups: 271,593; largest group 9.71% of clean rows

| class | raw | after_dedup | multiclass_conflict_rows | binary_conflict_rows | clean | random_train | random_val | random_test | grouped_connection_train | grouped_connection_val | grouped_connection_test | best_feature | ovr_lookup_BA | tree8_multi_recall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Normal | 1615643 | 1362986 | 18951 | 18951 | 1344035 | 806421 | 268807 | 268807 | 806421 | 268803 | 268811 | tcp.ack | 0.8584 | 0.0582 |
| Backdoor | 24862 | 24026 | 699 | 611 | 23327 | 13996 | 4666 | 4665 | 11624 | 6309 | 5394 | tcp.ack_raw | 0.9453 | 0.4667 |
| DDoS_HTTP | 49911 | 48544 | 9660 | 8791 | 38884 | 23330 | 7777 | 7777 | 23256 | 7873 | 7755 | tcp.ack | 0.8571 | 0.0187 |
| DDoS_ICMP | 116436 | 67939 | 4 | 3 | 67935 | 40761 | 13587 | 13587 | 40761 | 13587 | 13587 | tcp.flags | 0.9656 | 0.9999 |
| DDoS_TCP | 50062 | 50062 | 1 | 1 | 50061 | 30037 | 10012 | 10012 | 30036 | 10012 | 10013 | tcp.flags | 0.9832 | 0.9981 |
| DDoS_UDP | 121568 | 121567 | 0 | 0 | 121567 | 72940 | 24314 | 24313 | 72940 | 24313 | 24314 | tcp.flags | 0.9799 | 1.0 |
| Fingerprinting | 1001 | 853 | 105 | 89 | 748 | 449 | 149 | 150 | 446 | 1 | 301 | tcp.flags | 0.919 | 0.746 |
| MITM | 1214 | 358 | 1 | 1 | 357 | 214 | 72 | 71 | 115 | 26 | 216 | udp.time_delta | 0.9581 | 0.9218 |
| Password | 50153 | 49933 | 3591 | 3167 | 46342 | 27805 | 9269 | 9268 | 27812 | 9237 | 9293 | tcp.ack | 0.8996 | 0.0732 |
| Port_Scanning | 22564 | 19977 | 3 | 3 | 19974 | 11984 | 3995 | 3995 | 11984 | 3995 | 3995 | tcp.flags | 0.9753 | 0.9988 |
| Ransomware | 10925 | 9689 | 489 | 428 | 9200 | 5520 | 1840 | 1840 | 3142 | 3298 | 2760 | tcp.ack_raw | 0.9364 | 0.0 |
| SQL_injection | 51203 | 50826 | 3457 | 3044 | 47369 | 28421 | 9474 | 9474 | 28442 | 9497 | 9430 | tcp.ack | 0.8888 | 0.9801 |
| Uploading | 37634 | 36807 | 5836 | 5208 | 30971 | 18583 | 6194 | 6194 | 18652 | 6099 | 6220 | tcp.ack | 0.8783 | 0.0 |
| Vulnerability_scanner | 50110 | 50026 | 393 | 350 | 49633 | 29780 | 9926 | 9927 | 29726 | 9924 | 9983 | tcp.ack | 0.9519 | 0.7795 |
| XSS | 15915 | 15066 | 982 | 865 | 14084 | 8450 | 2817 | 2817 | 8409 | 2853 | 2822 | tcp.ack | 0.873 | 0.0795 |

#### B_aligned_noIDcounters: top-5 shortcut features

- stump (bin): tcp.seq 0.911; tcp.len 0.776; tcp.ack 0.713; tcp.flags 0.689; tcp.flags.ack 0.689
- lookup exact (bin): tcp.seq 0.882; tcp.len 0.835; tcp.flags 0.747; tcp.ack 0.695; tcp.flags.ack 0.689
- lookup binned<=64 (bin): tcp.seq 0.938; tcp.ack 0.909; tcp.len 0.809; tcp.flags 0.747; tcp.flags.ack 0.689
- lookup exact (multi): tcp.len 0.542; tcp.seq 0.532; tcp.ack 0.441; tcp.flags 0.264; tcp.connection.syn 0.182
- lookup binned<=64 (multi): tcp.seq 0.469; tcp.len 0.429; tcp.ack 0.403; tcp.flags 0.264; tcp.connection.syn 0.182
- features with any binary probe >= 0.95: none
- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): DDoS_TCP (tcp.len 1.000)
- depth-8 tree (bin) top importances: {'tcp.seq': 0.693, 'tcp.ack': 0.298, 'udp.time_delta': 0.005, 'http.response': 0.002, 'tcp.len': 0.001}
- splits: random: sizes [223546, 74513, 74516], cross-split identical 0, <100 in a split: DDoS_ICMP, Fingerprinting, Password, Uploading, XSS; grouped_connection: sizes [57857, 208067, 106651], cross-split identical 0, <100 in a split: Normal, DDoS_ICMP, Fingerprinting, Password, Uploading, XSS
- connection groups: 46,412; largest group 48.58% of clean rows

| class | raw | after_dedup | multiclass_conflict_rows | binary_conflict_rows | clean | random_train | random_val | random_test | grouped_connection_train | grouped_connection_val | grouped_connection_test | best_feature | ovr_lookup_BA | tree8_multi_recall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Normal | 1615643 | 268592 | 16 | 16 | 268576 | 161146 | 53715 | 53715 | 61 | 184016 | 84499 | tcp.seq | 0.9375 | 0.9959 |
| Backdoor | 24862 | 22117 | 327 | 4 | 21790 | 13074 | 4358 | 4358 | 10919 | 6254 | 4617 | tcp.seq | 0.8875 | 0.6651 |
| DDoS_HTTP | 49911 | 14151 | 378 | 16 | 13773 | 8264 | 2754 | 2755 | 8279 | 2755 | 2739 | tcp.ack | 0.9708 | 0.8088 |
| DDoS_ICMP | 116436 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | arp.opcode | 0.5 |  |
| DDoS_TCP | 50062 | 29153 | 1 | 1 | 29152 | 17491 | 5831 | 5830 | 17491 | 5830 | 5831 | tcp.len | 0.9999 | 0.9999 |
| Fingerprinting | 1001 | 5 | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | arp.opcode | 0.5 |  |
| Password | 50153 | 65 | 15 | 6 | 50 | 30 | 10 | 10 | 32 | 8 | 10 | tcp.seq | 0.9597 | 0.0 |
| Port_Scanning | 22564 | 9991 | 4 | 3 | 9987 | 5992 | 1998 | 1997 | 5992 | 1997 | 1998 | tcp.connection.syn | 0.9598 | 1.0 |
| Ransomware | 10925 | 8291 | 323 | 4 | 7968 | 4781 | 1593 | 1594 | 2410 | 2899 | 2659 | tcp.seq | 0.8513 | 0.8981 |
| SQL_injection | 51203 | 1633 | 255 | 6 | 1378 | 827 | 275 | 276 | 811 | 277 | 290 | tcp.seq | 0.9613 | 0.8171 |
| Uploading | 37634 | 274 | 11 | 6 | 263 | 158 | 52 | 53 | 95 | 114 | 54 | tcp.seq | 0.9206 | 0.855 |
| Vulnerability_scanner | 50110 | 19609 | 166 | 6 | 19443 | 11666 | 3888 | 3889 | 11648 | 3890 | 3905 | tcp.seq | 0.9578 | 0.9119 |
| XSS | 15915 | 226 | 31 | 6 | 195 | 117 | 39 | 39 | 119 | 27 | 49 | tcp.seq | 0.952 | 0.1031 |

#### C_aligned_strict: top-5 shortcut features

- stump (bin): http.request.method 0.946; http.content_length 0.858; tcp.len 0.707; udp.time_delta 0.688; tcp.flags 0.687
- lookup exact (bin): http.request.method 0.944; http.content_length 0.848; tcp.len 0.807; udp.time_delta 0.688; tcp.flags 0.687
- lookup binned<=64 (bin): http.request.method 0.944; tcp.len 0.889; http.content_length 0.848; udp.time_delta 0.688; tcp.flags 0.687
- lookup exact (multi): http.request.method 0.368; tcp.flags 0.227; tcp.connection.fin 0.222; http.content_length 0.210; tcp.len 0.204
- lookup binned<=64 (multi): tcp.len 0.465; http.request.method 0.368; tcp.flags 0.227; tcp.connection.fin 0.222; http.content_length 0.210
- features with any binary probe >= 0.95: none
- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): DDoS_HTTP (tcp.connection.fin 0.998), XSS (http.request.method 1.000)
- depth-8 tree (bin) top importances: {'http.request.method': 0.81, 'tcp.connection.fin': 0.122, 'http.response': 0.064, 'tcp.flags': 0.003, 'tcp.len': 0.0}
- splits: random: sizes [1897, 633, 631], cross-split identical 0, <100 in a split: Backdoor, DDoS_HTTP, DDoS_ICMP, DDoS_TCP, Fingerprinting, Password, Port_Scanning, Ransomware, SQL_injection, Uploading, XSS; grouped_connection: sizes [1345, 255, 1561], cross-split identical 0, <100 in a split: Normal, Backdoor, DDoS_HTTP, DDoS_ICMP, DDoS_TCP, Fingerprinting, Password, Port_Scanning, Ransomware, SQL_injection, Uploading, XSS
- connection groups: 976; largest group 36.29% of clean rows

| class | raw | after_dedup | multiclass_conflict_rows | binary_conflict_rows | clean | random_train | random_val | random_test | grouped_connection_train | grouped_connection_val | grouped_connection_test | best_feature | ovr_lookup_BA | tree8_multi_recall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Normal | 1615643 | 2203 | 297 | 297 | 1906 | 1144 | 381 | 381 | 600 | 2 | 1304 | http.request.method | 0.9457 | 0.9937 |
| Backdoor | 24862 | 138 | 137 | 134 | 1 | 1 | 0 | 0 | 0 | 0 | 1 | arp.opcode | 0.5 | 0.0 |
| DDoS_HTTP | 49911 | 226 | 139 | 135 | 87 | 52 | 18 | 17 | 51 | 18 | 18 | tcp.connection.fin | 0.998 | 1.0 |
| DDoS_ICMP | 116436 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | arp.opcode | 0.5 |  |
| DDoS_TCP | 50062 | 3 | 2 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 1 | arp.opcode | 0.5 | 0.0 |
| Fingerprinting | 1001 | 5 | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | arp.opcode | 0.5 |  |
| Password | 50153 | 17 | 10 | 8 | 7 | 4 | 2 | 1 | 3 | 2 | 2 | tcp.len | 0.8035 | 0.3333 |
| Port_Scanning | 22564 | 5 | 5 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | arp.opcode | 0.5 |  |
| Ransomware | 10925 | 32 | 32 | 30 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | arp.opcode | 0.5 |  |
| SQL_injection | 51203 | 180 | 10 | 10 | 170 | 102 | 34 | 34 | 102 | 33 | 35 | tcp.len | 0.8462 | 0.9412 |
| Uploading | 37634 | 31 | 28 | 25 | 3 | 2 | 0 | 1 | 1 | 1 | 1 | http.content_length | 0.642 | 0.0 |
| Vulnerability_scanner | 50110 | 1013 | 46 | 42 | 967 | 580 | 194 | 193 | 577 | 195 | 195 | http.content_length | 0.9472 | 0.9814 |
| XSS | 15915 | 47 | 28 | 28 | 19 | 11 | 4 | 4 | 11 | 4 | 4 | http.request.method | 0.9997 | 1.0 |

## x_iiotid

rows 820,834; columns 68; labels ['class3', 'class2', 'class1']; binary = class3; multiclass = class2; exact duplicate raw rows (all columns) 6,222; columns that are a function of the label: none

### Dropped columns

| column | type | n_unique | role | reason | raw_rows_lookup_bin_BA |
|---|---|---|---|---|---|
| Date | categorical | 48 | drop_id | capture date | 0.8523 |
| Timestamp | numeric | 218988 | drop_id | capture timestamp | 0.8944 |
| Scr_IP | categorical | 35 | drop_id | IP address | 0.9965 |
| Scr_port | numeric | 57459 | drop_id | port | 0.6113 |
| Des_IP | categorical | 95 | drop_id | IP address | 0.6546 |
| Des_port | numeric | 6443 | drop_id | port | 0.8119 |
| Bad_checksum | numeric | 1 | auto_drop | constant |  |
| is_SYN_with_RST | numeric | 1 | auto_drop | constant |  |

### Missing / unparseable / inf tokens (raw)

| column | missing_tokens | garbage_to_nan | inf |
|---|---|---|---|
| Date | 332 | 0 | 0 |
| Timestamp | 451 | 0 | 0 |
| Scr_IP | 154 | 0 | 0 |
| Scr_port | 154 | 0 | 0 |
| Des_IP | 154 | 0 | 0 |
| Des_port | 154 | 0 | 0 |
| Protocol | 154 | 0 | 0 |
| Duration | 75761 | 0 | 0 |
| Scr_bytes | 223871 | 0 | 0 |
| Des_bytes | 223871 | 0 | 0 |
| missed_bytes | 154 | 0 | 0 |
| Scr_pkts | 152743 | 0 | 0 |
| Scr_ip_bytes | 152743 | 1 | 0 |
| Des_pkts | 152743 | 0 | 0 |
| Des_ip_bytes | 152743 | 0 | 0 |
| anomaly_alert | 154 | 0 | 0 |
| total_bytes | 223872 | 0 | 0 |
| total_packet | 152743 | 0 | 0 |
| paket_rate | 223871 | 0 | 0 |
| byte_rate | 223872 | 0 | 0 |
| Scr_packts_ratio | 152743 | 0 | 0 |
| Des_pkts_ratio | 152743 | 0 | 0 |
| Scr_bytes_ratio | 223872 | 0 | 0 |
| Des_bytes_ratio | 223872 | 0 | 0 |
| Avg_user_time | 482 | 18 | 0 |
| Std_user_time | 480 | 0 | 0 |
| Avg_nice_time | 480 | 0 | 0 |
| Std_nice_time | 480 | 0 | 0 |
| Avg_system_time | 485 | 0 | 0 |
| Std_system_time | 485 | 0 | 0 |
| Avg_iowait_time | 485 | 0 | 0 |
| Std_iowait_time | 485 | 0 | 0 |
| Avg_ideal_time | 480 | 0 | 0 |
| Std_ideal_time | 480 | 0 | 0 |
| Avg_tps | 492 | 0 | 0 |
| Std_tps | 492 | 0 | 0 |
| Avg_rtps | 492 | 0 | 0 |
| Std_rtps | 492 | 0 | 0 |
| Avg_wtps | 492 | 0 | 0 |
| Std_wtps | 492 | 0 | 0 |
| Avg_ldavg_1 | 526 | 0 | 0 |
| Std_ldavg_1 | 526 | 0 | 0 |
| Avg_kbmemused | 1113 | 0 | 0 |
| Std_kbmemused | 1113 | 0 | 0 |
| Avg_num_Proc/s | 479 | 0 | 0 |
| Std_num_proc/s | 479 | 0 | 0 |
| Avg_num_cswch/s | 479 | 0 | 0 |
| std_num_cswch/s | 479 | 0 | 0 |

### Variants: dedup, conflicts, shortcut probes

| variant | features | classes dropped | dup rows % | unique | conflict rows (multi/bin) | clean rows | tree8 BA bin/multi | best stump | best lookup exact bin | best lookup binned bin | n feats >= .95 (bin) | missingness-pattern lookup BA bin/multi |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| A_ids | 57 | - | 14.58 | 701,149 | 8/8 | 701,141 | 0.969/0.959 | Service 0.755 | Scr_bytes 0.874 | total_bytes 0.807 | 0 | 0.517/0.226 |
| B_noHostStats | 33 | - | 46.75 | 437,097 | 1,868/1,202 | 435,229 | 0.993/0.964 | Service 0.717 | Scr_ip_bytes 0.879 | Des_bytes 0.813 | 0 | 0.501/0.192 |

#### A_ids: top-5 shortcut features

- stump (bin): Service 0.755; Avg_num_cswch/s 0.727; Avg_system_time 0.725; Avg_ideal_time 0.671; byte_rate 0.659
- lookup exact (bin): Scr_bytes 0.874; Scr_ip_bytes 0.873; total_bytes 0.865; Std_ideal_time 0.865; Std_user_time 0.865
- lookup binned<=64 (bin): total_bytes 0.807; Scr_ip_bytes 0.801; Scr_bytes 0.798; Service 0.774; Des_ip_bytes 0.772
- lookup exact (multi): Scr_ip_bytes 0.706; Scr_bytes 0.692; total_bytes 0.664; Des_ip_bytes 0.625; Scr_bytes_ratio 0.610
- lookup binned<=64 (multi): total_bytes 0.654; Scr_bytes 0.646; Des_bytes_ratio 0.639; Scr_ip_bytes 0.632; Scr_bytes_ratio 0.624
- features with any binary probe >= 0.95: none
- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): RDOS (Std_user_time 0.999), Tampering (Service 0.991)
- depth-8 tree (bin) top importances: {'Service': 0.397, 'Avg_nice_time': 0.252, 'Process_activity': 0.111, 'read_write_physical.process': 0.07, 'Des_ip_bytes': 0.038}
- splits: random: sizes [420685, 140227, 140229], cross-split identical 0, <100 in a split: crypto-ransomware; time_per_class: sizes [420685, 140227, 140229], cross-split identical 0, <100 in a split: crypto-ransomware; time_global: sizes [420684, 140228, 140229], cross-split identical 0, <100 in a split: C&C, Exfiltration, Exploitation, Lateral _movement, RDOS, Reconnaissance, Tampering, Weaponization, crypto-ransomware

| class | raw | after_dedup | multiclass_conflict_rows | binary_conflict_rows | clean | random_train | random_val | random_test | time_per_class_train | time_per_class_val | time_per_class_test | time_global_train | time_global_val | time_global_test | best_feature | ovr_lookup_BA | tree8_multi_recall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Normal | 421417 | 406194 | 4 | 4 | 406190 | 243714 | 81238 | 81238 | 243714 | 81238 | 81238 | 260648 | 95152 | 50390 | Scr_bytes | 0.8549 | 0.9563 |
| C&C | 2863 | 2849 | 1 | 1 | 2848 | 1709 | 569 | 570 | 1709 | 569 | 570 | 0 | 2680 | 168 | Duration | 0.8998 | 0.9853 |
| Exfiltration | 22134 | 22133 | 0 | 0 | 22133 | 13280 | 4426 | 4427 | 13280 | 4426 | 4427 | 0 | 0 | 22133 | Duration | 0.9757 | 0.9992 |
| Exploitation | 1133 | 1127 | 0 | 0 | 1127 | 676 | 226 | 225 | 676 | 226 | 225 | 1127 | 0 | 0 | Service | 0.917 | 0.9485 |
| Lateral _movement | 31596 | 28875 | 0 | 0 | 28875 | 17325 | 5775 | 5775 | 17325 | 5775 | 5775 | 1600 | 27275 | 0 | Service | 0.8908 | 0.9908 |
| RDOS | 141261 | 77134 | 0 | 0 | 77134 | 46280 | 15427 | 15427 | 46280 | 15427 | 15427 | 0 | 15121 | 62013 | Std_user_time | 0.9987 | 0.9968 |
| Reconnaissance | 127590 | 93459 | 3 | 3 | 93456 | 56074 | 18691 | 18691 | 56074 | 18691 | 18691 | 93456 | 0 | 0 | Std_ideal_time | 0.9776 | 0.753 |
| Tampering | 5122 | 5101 | 0 | 0 | 5101 | 3061 | 1020 | 1020 | 3061 | 1020 | 1020 | 34 | 0 | 5067 | Service | 0.9909 | 0.9965 |
| Weaponization | 67260 | 63819 | 0 | 0 | 63819 | 38291 | 12764 | 12764 | 38291 | 12764 | 12764 | 63819 | 0 | 0 | Std_user_time | 0.9702 | 0.9841 |
| crypto-ransomware | 458 | 458 | 0 | 0 | 458 | 275 | 91 | 92 | 275 | 91 | 92 | 0 | 0 | 458 | Service | 0.9606 | 0.9782 |

#### B_noHostStats: top-5 shortcut features

- stump (bin): Service 0.717; read_write_physical.process 0.696; Scr_bytes_ratio 0.688; Des_bytes_ratio 0.688; Des_bytes 0.660
- lookup exact (bin): Scr_ip_bytes 0.879; Scr_bytes 0.878; total_bytes 0.874; Des_bytes 0.850; Des_ip_bytes 0.849
- lookup binned<=64 (bin): Des_bytes 0.813; total_bytes 0.811; Scr_bytes 0.803; Scr_ip_bytes 0.802; Des_ip_bytes 0.796
- lookup exact (multi): Scr_bytes 0.766; Scr_ip_bytes 0.749; total_bytes 0.691; Des_ip_bytes 0.681; Des_bytes 0.667
- lookup binned<=64 (multi): Scr_bytes 0.706; Scr_bytes_ratio 0.692; total_bytes 0.689; Des_bytes_ratio 0.676; Des_ip_bytes 0.669
- features with any binary probe >= 0.95: none
- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): RDOS (Scr_bytes 0.999), Tampering (Service 0.991)
- depth-8 tree (bin) top importances: {'read_write_physical.process': 0.433, 'Service': 0.243, 'FIN or RST': 0.186, 'total_bytes': 0.04, 'Duration': 0.039}
- splits: random: sizes [261139, 87045, 87045], cross-split identical 0, <100 in a split: crypto-ransomware; time_per_class: sizes [261139, 87045, 87045], cross-split identical 0, <100 in a split: crypto-ransomware; time_global: sizes [261137, 87046, 87046], cross-split identical 0, <100 in a split: C&C, Exfiltration, Exploitation, Lateral _movement, RDOS, Reconnaissance, Tampering, Weaponization, crypto-ransomware

| class | raw | after_dedup | multiclass_conflict_rows | binary_conflict_rows | clean | random_train | random_val | random_test | time_per_class_train | time_per_class_val | time_per_class_test | time_global_train | time_global_val | time_global_test | best_feature | ovr_lookup_BA | tree8_multi_recall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Normal | 421417 | 219955 | 594 | 594 | 219361 | 131617 | 43872 | 43872 | 131617 | 43872 | 43872 | 152001 | 34083 | 33277 | Scr_bytes | 0.8422 | 0.8873 |
| C&C | 2863 | 2281 | 5 | 5 | 2276 | 1366 | 455 | 455 | 1366 | 455 | 455 | 0 | 2140 | 136 | Service | 0.9556 | 0.9842 |
| Exfiltration | 22134 | 20852 | 3 | 0 | 20849 | 12509 | 4170 | 4170 | 12509 | 4170 | 4170 | 0 | 0 | 20849 | Duration | 0.9733 | 0.9982 |
| Exploitation | 1133 | 1048 | 174 | 4 | 874 | 524 | 175 | 175 | 524 | 175 | 175 | 874 | 0 | 0 | Service | 0.934 | 0.9519 |
| Lateral _movement | 31596 | 16642 | 31 | 11 | 16611 | 9967 | 3322 | 3322 | 9967 | 3322 | 3322 | 13350 | 3261 | 0 | Service | 0.9458 | 0.968 |
| RDOS | 141261 | 76833 | 157 | 17 | 76676 | 46006 | 15335 | 15335 | 46006 | 15335 | 15335 | 0 | 47562 | 29114 | Scr_bytes | 0.9986 | 0.9973 |
| Reconnaissance | 127590 | 45102 | 901 | 570 | 44201 | 26521 | 8840 | 8840 | 26521 | 8840 | 8840 | 44201 | 0 | 0 | Scr_bytes | 0.8763 | 0.8747 |
| Tampering | 5122 | 3403 | 0 | 0 | 3403 | 2042 | 680 | 681 | 2042 | 680 | 681 | 34 | 0 | 3369 | Service | 0.9905 | 0.9935 |
| Weaponization | 67260 | 50680 | 3 | 1 | 50677 | 30406 | 10136 | 10135 | 30406 | 10136 | 10135 | 50677 | 0 | 0 | Duration | 0.925 | 0.9912 |
| crypto-ransomware | 458 | 301 | 0 | 0 | 301 | 181 | 60 | 60 | 181 | 60 | 60 | 0 | 0 | 301 | Service | 0.9878 | 0.9934 |

## wustl_iiot

rows 1,194,464; columns 49; labels ['Target', 'Traffic']; binary = Target; multiclass = Traffic; exact duplicate raw rows (all columns) 0; columns that are a function of the label: none

### Dropped columns

| column | type | n_unique | role | reason | raw_rows_lookup_bin_BA |
|---|---|---|---|---|---|
| StartTime | categorical | 25267 | drop_id | flow start timestamp | 0.9759 |
| LastTime | categorical | 25276 | drop_id | flow end timestamp | 0.9757 |
| SrcAddr | categorical | 14 | drop_id | IP address | 0.9996 |
| DstAddr | categorical | 132 | drop_id | IP address | 0.6142 |
| Sport | numeric | 51057 | drop_id | port | 0.7237 |
| Dport | numeric | 7781 | drop_id | port | 0.8488 |
| IdleTime | numeric | 200 | drop_quasi | epoch-like absolute time value (1.548e9 s) | 0.962 |
| Min | numeric | 81522 | auto_drop | identical to Sum |  |
| Max | numeric | 81522 | auto_drop | identical to Sum |  |
| sIpId | numeric | 44717 | drop_quasi | IP identification field (per-host counter) | 0.8405 |
| dIpId | numeric | 65536 | drop_quasi | IP identification field (per-host counter) | 0.9607 |
| RunTime | numeric | 81522 | auto_drop | identical to Sum |  |

### Variants: dedup, conflicts, shortcut probes

| variant | features | classes dropped | dup rows % | unique | conflict rows (multi/bin) | clean rows | tree8 BA bin/multi | best stump | best lookup exact bin | best lookup binned bin | n feats >= .95 (bin) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| A_ids | 38 | - | 1.86 | 1,172,268 | 0/0 | 1,172,268 | 0.998/0.993 | DIntPkt 0.988 | SAppBytes 0.995 | DIntPkt 0.988 | 29 |
| B_strict | 35 | - | 4.01 | 1,146,537 | 18/4 | 1,146,519 | 0.999/0.985 | DIntPkt 0.994 | SAppBytes 0.998 | DstPkts 0.991 | 27 |
| C_strict_noHostFP | 31 | - | 4.18 | 1,144,572 | 48/4 | 1,144,524 | 0.999/0.971 | DIntPkt 0.994 | SAppBytes 0.998 | DstPkts 0.990 | 25 |
| D_diag_noFlagged | 8 | - | 95.17 | 57,749 | 40/40 | 57,709 | 0.998/0.971 | Proto 0.797 | Proto 0.797 | SrcJitAct 0.891 | 0 |

#### A_ids: top-5 shortcut features

- stump (bin): DIntPkt 0.988; DstJitter 0.987; DstBytes 0.986; DstPkts 0.986; DAppBytes 0.985
- lookup exact (bin): SAppBytes 0.995; sTtl 0.995; TotAppByte 0.995; SrcBytes 0.993; TotBytes 0.992
- lookup binned<=64 (bin): DIntPkt 0.988; TotAppByte 0.988; SAppBytes 0.988; DstJitter 0.987; DstPkts 0.986
- lookup exact (multi): IdleTime 0.955; sTtl 0.791; SrcLoss 0.743; SrcBytes 0.712; Loss 0.706
- lookup binned<=64 (multi): IdleTime 0.944; SIntPkt 0.796; SrcJitter 0.690; Rate 0.631; TotAppByte 0.631
- features with any binary probe >= 0.95: DAppBytes, DIntPkt, DstBytes, DstJitter, DstLoad, DstLoss, DstPkts, DstRate, Dur, IdleTime, Load, Rate, SAppBytes, SIntPkt, SrcBytes, SrcJitter, SrcLoad, SrcPkts, SrcRate, Sum, SynAck, TcpRtt, TotAppByte, TotBytes, TotPkts, dIpId, dTtl, pLoss, sTtl
- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): normal (SrcBytes 0.997), CommInj (sTtl 0.994), DoS (TotAppByte 0.993), Reconn (sTtl 0.998)
- depth-8 tree (bin) top importances: {'DIntPkt': 0.963, 'sTtl': 0.024, 'Load': 0.006, 'IdleTime': 0.003, 'DstLoad': 0.002}
- splits: random: sizes [703361, 234453, 234454], cross-split identical 0, <100 in a split: Backdoor, CommInj; time_per_class: sizes [703361, 234453, 234454], cross-split identical 0, <100 in a split: Backdoor, CommInj; time_global: sizes [703360, 234454, 234454], cross-split identical 0, <100 in a split: Backdoor, CommInj, DoS, Reconn

| class | raw | after_dedup | multiclass_conflict_rows | binary_conflict_rows | clean | random_train | random_val | random_test | time_per_class_train | time_per_class_val | time_per_class_test | time_global_train | time_global_val | time_global_test | best_feature | ovr_lookup_BA | tree8_multi_recall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| normal | 1107448 | 1107293 | 0 | 0 | 1107293 | 664376 | 221458 | 221459 | 664376 | 221458 | 221459 | 638597 | 234242 | 234454 | SrcBytes | 0.9969 | 0.9996 |
| Backdoor | 212 | 212 | 0 | 0 | 212 | 127 | 43 | 42 | 127 | 43 | 42 | 0 | 212 | 0 | sTtl | 0.9753 | 0.9717 |
| CommInj | 259 | 258 | 0 | 0 | 258 | 155 | 51 | 52 | 155 | 51 | 52 | 258 | 0 | 0 | sTtl | 0.9942 | 0.9922 |
| DoS | 78305 | 56266 | 0 | 0 | 56266 | 33760 | 11253 | 11253 | 33760 | 11253 | 11253 | 56266 | 0 | 0 | TotAppByte | 0.9927 | 0.9989 |
| Reconn | 8240 | 8239 | 0 | 0 | 8239 | 4943 | 1648 | 1648 | 4943 | 1648 | 1648 | 8239 | 0 | 0 | sTtl | 0.9983 | 1.0 |

#### B_strict: top-5 shortcut features

- stump (bin): DIntPkt 0.994; DstJitter 0.993; DstPkts 0.991; DstBytes 0.991; TcpRtt 0.990
- lookup exact (bin): SAppBytes 0.998; TotAppByte 0.997; sTtl 0.996; TotPkts 0.994; SrcBytes 0.993
- lookup binned<=64 (bin): DstPkts 0.991; DIntPkt 0.991; DstBytes 0.991; DAppBytes 0.990; DstJitter 0.990
- lookup exact (multi): sTtl 0.805; SrcLoss 0.756; SrcBytes 0.749; DstPkts 0.743; SrcPkts 0.730
- lookup binned<=64 (multi): SIntPkt 0.850; sTtl 0.705; TotBytes 0.661; Sum 0.660; TotPkts 0.650
- features with any binary probe >= 0.95: DAppBytes, DIntPkt, DstBytes, DstJitter, DstLoad, DstLoss, DstPkts, DstRate, Dur, Load, Rate, SAppBytes, SIntPkt, SrcBytes, SrcJitter, SrcLoad, SrcPkts, SrcRate, Sum, SynAck, TcpRtt, TotAppByte, TotBytes, TotPkts, dTtl, pLoss, sTtl
- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): normal (SAppBytes 0.999), CommInj (sTtl 0.994), DoS (TotAppByte 0.998), Reconn (Loss 0.998)
- depth-8 tree (bin) top importances: {'DIntPkt': 0.977, 'sTtl': 0.019, 'DstLoad': 0.001, 'SIntPkt': 0.001, 'SrcPkts': 0.001}
- splits: random: sizes [687912, 229303, 229304], cross-split identical 0, <100 in a split: Backdoor, CommInj; time_per_class: sizes [687912, 229303, 229304], cross-split identical 0, <100 in a split: Backdoor, CommInj; time_global: sizes [687911, 229304, 229304], cross-split identical 0, <100 in a split: Backdoor, CommInj, DoS, Reconn

| class | raw | after_dedup | multiclass_conflict_rows | binary_conflict_rows | clean | random_train | random_val | random_test | time_per_class_train | time_per_class_val | time_per_class_test | time_global_train | time_global_val | time_global_test | best_feature | ovr_lookup_BA | tree8_multi_recall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| normal | 1107448 | 1094875 | 2 | 2 | 1094873 | 656924 | 218974 | 218975 | 656924 | 218974 | 218975 | 636466 | 229103 | 229304 | SAppBytes | 0.9987 | 0.9988 |
| Backdoor | 212 | 209 | 8 | 1 | 201 | 121 | 40 | 40 | 121 | 40 | 40 | 0 | 201 | 0 | sTtl | 0.9746 | 0.9505 |
| CommInj | 259 | 248 | 8 | 1 | 240 | 144 | 48 | 48 | 144 | 48 | 48 | 240 | 0 | 0 | sTtl | 0.9944 | 0.975 |
| DoS | 78305 | 48209 | 0 | 0 | 48209 | 28925 | 9642 | 9642 | 28925 | 9642 | 9642 | 48209 | 0 | 0 | TotAppByte | 0.9979 | 0.9997 |
| Reconn | 8240 | 2996 | 0 | 0 | 2996 | 1798 | 599 | 599 | 1798 | 599 | 599 | 2996 | 0 | 0 | Loss | 0.998 | 0.9993 |

#### C_strict_noHostFP: top-5 shortcut features

- stump (bin): DIntPkt 0.994; DstJitter 0.993; DstPkts 0.990; DstBytes 0.990; TcpRtt 0.990
- lookup exact (bin): SAppBytes 0.998; TotAppByte 0.997; TotPkts 0.994; SrcBytes 0.993; DstPkts 0.992
- lookup binned<=64 (bin): DstPkts 0.990; DstBytes 0.990; DAppBytes 0.990; DIntPkt 0.990; DstLoss 0.989
- lookup exact (multi): SrcLoss 0.770; SrcBytes 0.748; DstPkts 0.746; SrcPkts 0.724; TcpRtt 0.713
- lookup binned<=64 (multi): SIntPkt 0.766; TotPkts 0.661; TotBytes 0.657; Sum 0.641; Dur 0.640
- features with any binary probe >= 0.95: DAppBytes, DIntPkt, DstBytes, DstJitter, DstLoad, DstLoss, DstPkts, DstRate, Dur, Load, Rate, SAppBytes, SIntPkt, SrcBytes, SrcJitter, SrcLoad, SrcPkts, SrcRate, Sum, SynAck, TcpRtt, TotAppByte, TotBytes, TotPkts, pLoss
- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): normal (SAppBytes 0.999), CommInj (DstRate 0.992), DoS (TotAppByte 0.998), Reconn (Loss 0.997)
- depth-8 tree (bin) top importances: {'DIntPkt': 0.979, 'Proto': 0.017, 'DstLoad': 0.001, 'SIntPkt': 0.001, 'TcpRtt': 0.001}
- splits: random: sizes [686715, 228904, 228905], cross-split identical 0, <100 in a split: Backdoor, CommInj; time_per_class: sizes [686715, 228904, 228905], cross-split identical 0, <100 in a split: Backdoor, CommInj; time_global: sizes [686714, 228905, 228905], cross-split identical 0, <100 in a split: Backdoor, CommInj, DoS, Reconn

| class | raw | after_dedup | multiclass_conflict_rows | binary_conflict_rows | clean | random_train | random_val | random_test | time_per_class_train | time_per_class_val | time_per_class_test | time_global_train | time_global_val | time_global_test | best_feature | ovr_lookup_BA | tree8_multi_recall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| normal | 1107448 | 1094850 | 2 | 2 | 1094848 | 656909 | 218969 | 218970 | 656909 | 218969 | 218970 | 637239 | 228704 | 228905 | SAppBytes | 0.9987 | 0.9987 |
| Backdoor | 212 | 209 | 8 | 1 | 201 | 121 | 40 | 40 | 121 | 40 | 40 | 0 | 201 | 0 | SAppBytes | 0.9752 | 0.9208 |
| CommInj | 259 | 248 | 8 | 1 | 240 | 144 | 48 | 48 | 144 | 48 | 48 | 240 | 0 | 0 | DstRate | 0.9923 | 0.9417 |
| DoS | 78305 | 46680 | 15 | 0 | 46665 | 27999 | 9333 | 9333 | 27999 | 9333 | 9333 | 46665 | 0 | 0 | TotAppByte | 0.9979 | 1.0 |
| Reconn | 8240 | 2585 | 15 | 0 | 2570 | 1542 | 514 | 514 | 1542 | 514 | 514 | 2570 | 0 | 0 | Loss | 0.9968 | 0.9953 |

#### D_diag_noFlagged: top-5 shortcut features

- stump (bin): Proto 0.797; Loss 0.786; SrcLoss 0.785; SrcJitAct 0.715; DstJitAct 0.657
- lookup exact (bin): Proto 0.797; Loss 0.792; SrcLoss 0.786; Mean 0.656; SrcJitAct 0.507
- lookup binned<=64 (bin): SrcJitAct 0.891; Proto 0.797; Loss 0.786; SrcLoss 0.785; Mean 0.656
- lookup exact (multi): Proto 0.520; SrcJitAct 0.500; Mean 0.494; Loss 0.458; SrcLoss 0.442
- lookup binned<=64 (multi): SrcJitAct 0.719; SrcLoss 0.630; Loss 0.630; Proto 0.520; Mean 0.494
- features with any binary probe >= 0.95: none
- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): CommInj (SrcJitAct 0.997)
- depth-8 tree (bin) top importances: {'Proto': 0.427, 'DstJitAct': 0.4, 'Mean': 0.085, 'SrcJitAct': 0.064, 'SrcLoss': 0.021}
- splits: random: sizes [34626, 11541, 11542], cross-split identical 0, <100 in a split: Backdoor, CommInj, Reconn; time_per_class: sizes [34626, 11541, 11542], cross-split identical 0, <100 in a split: Backdoor, CommInj, Reconn; time_global: sizes [34625, 11542, 11542], cross-split identical 0, <100 in a split: Backdoor, CommInj, Reconn

| class | raw | after_dedup | multiclass_conflict_rows | binary_conflict_rows | clean | random_train | random_val | random_test | time_per_class_train | time_per_class_val | time_per_class_test | time_global_train | time_global_val | time_global_test | best_feature | ovr_lookup_BA | tree8_multi_recall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| normal | 1107448 | 13553 | 17 | 17 | 13536 | 8122 | 2707 | 2707 | 8122 | 2707 | 2707 | 6115 | 452 | 6969 | SrcJitAct | 0.891 | 0.9967 |
| Backdoor | 212 | 145 | 11 | 11 | 134 | 80 | 27 | 27 | 80 | 27 | 27 | 0 | 0 | 134 | SrcJitAct | 0.9849 | 0.8955 |
| CommInj | 259 | 65 | 2 | 2 | 63 | 38 | 12 | 13 | 38 | 12 | 13 | 0 | 0 | 63 | SrcJitAct | 0.997 | 1.0 |
| DoS | 78305 | 43982 | 6 | 6 | 43976 | 26386 | 8795 | 8795 | 26386 | 8795 | 8795 | 28510 | 11090 | 4376 | SrcJitAct | 0.8937 | 0.9933 |
| Reconn | 8240 | 4 | 4 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | Mean | 0.5 |  |

## ciciot2023

rows 1,154,375; columns 41; labels ['category', 'label']; binary = derived: category != benign; multiclass = category; exact duplicate raw rows (all columns) 111,803; columns that are a function of the label: none

### Dropped columns

| column | type | n_unique | role | reason |
|---|---|---|---|---|
| LLC | numeric | 223 | auto_drop | identical to IPv |
| Tot size | numeric | 77351 | auto_drop | identical to AVG |

### Missing / unparseable / inf tokens (raw)

| column | missing_tokens | garbage_to_nan | inf |
|---|---|---|---|
| Rate | 0 | 0 | 43 |
| Std | 38 | 0 | 0 |
| Variance | 38 | 0 | 0 |

### Variants: dedup, conflicts, shortcut probes

| variant | features | classes dropped | dup rows % | unique | conflict rows (multi/bin) | clean rows | tree8 BA bin/multi | best stump | best lookup exact bin | best lookup binned bin | n feats >= .95 (bin) | missingness-pattern lookup BA bin/multi |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| A_asis | 37 | - | 10.22 | 1,036,389 | 28,480/646 | 1,007,909 | 0.898/0.681 | Number 0.834 | HTTPS 0.839 | Number 0.833 | 0 | 0.500/0.125 |
| B_noNumber | 36 | - | 10.22 | 1,036,389 | 28,480/646 | 1,007,909 | 0.903/0.635 | HTTPS 0.825 | HTTPS 0.839 | HTTPS 0.829 | 0 | 0.500/0.125 |

#### A_asis: top-5 shortcut features

- stump (bin): Number 0.834; HTTPS 0.825; IAT 0.756; Time_To_Live 0.751; Rate 0.748
- lookup exact (bin): HTTPS 0.839; Number 0.834; Header_Length 0.829; ack_count 0.829; AVG 0.826
- lookup binned<=64 (bin): Number 0.833; HTTPS 0.829; ack_count 0.824; Tot sum 0.802; ack_flag_number 0.790
- lookup exact (multi): Max 0.530; Tot sum 0.495; AVG 0.482; Header_Length 0.433; Time_To_Live 0.357
- lookup binned<=64 (multi): Tot sum 0.469; Max 0.458; AVG 0.416; Header_Length 0.381; IAT 0.348
- features with any binary probe >= 0.95: none
- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): none
- depth-8 tree (bin) top importances: {'Number': 0.719, 'HTTPS': 0.07, 'Max': 0.062, 'Min': 0.058, 'syn_flag_number': 0.033}
- splits: random: sizes [604746, 201580, 201583], cross-split identical 0, <100 in a split: none

| class | raw | after_dedup | multiclass_conflict_rows | binary_conflict_rows | clean | random_train | random_val | random_test | best_feature | ovr_lookup_BA | tree8_multi_recall |
|---|---|---|---|---|---|---|---|---|---|---|---|
| benign | 193053 | 192315 | 239 | 239 | 192076 | 115246 | 38415 | 38415 | HTTPS | 0.8391 | 0.5838 |
| BruteForce | 13064 | 13062 | 12 | 11 | 13050 | 7830 | 2610 | 2610 | Max | 0.8184 | 0.5991 |
| DDoS | 418354 | 330717 | 13819 | 0 | 316898 | 190139 | 63379 | 63380 | Tot sum | 0.8562 | 0.7873 |
| DoS | 161011 | 137437 | 13819 | 0 | 123618 | 74171 | 24723 | 24724 | Header_Length | 0.8139 | 0.9248 |
| Mirai | 105151 | 104814 | 0 | 0 | 104814 | 62888 | 20963 | 20963 | Tot sum | 0.9809 | 0.9916 |
| Recon | 160936 | 158879 | 227 | 146 | 158652 | 95191 | 31731 | 31730 | Tot sum | 0.8307 | 0.3728 |
| Spoofing | 77977 | 74439 | 276 | 188 | 74163 | 44498 | 14832 | 14833 | Max | 0.8632 | 0.7566 |
| Web | 24829 | 24726 | 88 | 62 | 24638 | 14783 | 4927 | 4928 | Tot sum | 0.7785 | 0.4347 |

#### B_noNumber: top-5 shortcut features

- stump (bin): HTTPS 0.825; IAT 0.756; Time_To_Live 0.751; Rate 0.748; ack_flag_number 0.744
- lookup exact (bin): HTTPS 0.839; Header_Length 0.829; ack_count 0.829; AVG 0.826; ack_flag_number 0.820
- lookup binned<=64 (bin): HTTPS 0.829; ack_count 0.824; Tot sum 0.802; ack_flag_number 0.790; Header_Length 0.787
- lookup exact (multi): Max 0.530; Tot sum 0.495; AVG 0.482; Header_Length 0.433; Time_To_Live 0.357
- lookup binned<=64 (multi): Tot sum 0.469; Max 0.458; AVG 0.416; Header_Length 0.381; IAT 0.348
- features with any binary probe >= 0.95: none
- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): none
- depth-8 tree (bin) top importances: {'HTTPS': 0.623, 'Time_To_Live': 0.078, 'Max': 0.073, 'rst_count': 0.067, 'Min': 0.044}
- splits: random: sizes [604746, 201580, 201583], cross-split identical 0, <100 in a split: none

| class | raw | after_dedup | multiclass_conflict_rows | binary_conflict_rows | clean | random_train | random_val | random_test | best_feature | ovr_lookup_BA | tree8_multi_recall |
|---|---|---|---|---|---|---|---|---|---|---|---|
| benign | 193053 | 192315 | 239 | 239 | 192076 | 115246 | 38415 | 38415 | HTTPS | 0.8391 | 0.391 |
| BruteForce | 13064 | 13062 | 12 | 11 | 13050 | 7830 | 2610 | 2610 | Max | 0.8184 | 0.3249 |
| DDoS | 418354 | 330717 | 13819 | 0 | 316898 | 190139 | 63379 | 63380 | Tot sum | 0.8562 | 0.7923 |
| DoS | 161011 | 137437 | 13819 | 0 | 123618 | 74171 | 24723 | 24724 | Header_Length | 0.8139 | 0.8403 |
| Mirai | 105151 | 104814 | 0 | 0 | 104814 | 62888 | 20963 | 20963 | Tot sum | 0.9809 | 0.9931 |
| Recon | 160936 | 158879 | 227 | 146 | 158652 | 95191 | 31731 | 31730 | Tot sum | 0.8307 | 0.2328 |
| Spoofing | 77977 | 74439 | 276 | 188 | 74163 | 44498 | 14832 | 14833 | Max | 0.8632 | 0.9424 |
| Web | 24829 | 24726 | 88 | 62 | 24638 | 14783 | 4927 | 4928 | Tot sum | 0.7785 | 0.5646 |

## cic_iiot2025

rows 227,191; columns 94; labels ['label1', 'label2', 'label4']; binary = label1; multiclass = label2; exact duplicate raw rows (all columns) 0; columns that are a function of the label: none

### Dropped columns

| column | type | n_unique | role | reason | raw_rows_lookup_bin_BA |
|---|---|---|---|---|---|
| device_name | categorical | 38 | drop_id | device identity (window owner) | 0.6134 |
| device_mac | categorical | 38 | drop_id | MAC address (device identity) | 0.6134 |
| label_full | categorical | 937 | drop_id | label text (label4 + attacker/target device names): leaks the label | 1.0 |
| label3 | categorical | 61 | drop_id | label text (attack name without category): leaks the label | 1.0 |
| timestamp | categorical | 92136 | drop_id | window id (start_end timestamps) | 0.5102 |
| timestamp_start | categorical | 92136 | drop_id | capture timestamp | 0.5102 |
| timestamp_end | categorical | 92136 | drop_id | capture timestamp | 0.5102 |
| network_ips_all | categorical | 20004 | drop_id | IP address list | 0.7893 |
| network_ips_dst | categorical | 19141 | drop_id | IP address list | 0.8007 |
| network_ips_src | categorical | 19119 | drop_id | IP address list | 0.797 |
| network_macs_all | categorical | 19416 | drop_id | MAC address list | 0.7944 |
| network_macs_dst | categorical | 18124 | drop_id | MAC address list | 0.8029 |
| network_macs_src | categorical | 17291 | drop_id | MAC address list | 0.8123 |
| network_macs_src_count | numeric | 41 | auto_drop | identical to network_macs_dst_count |  |
| network_ports_all | categorical | 64550 | drop_id | port list | 0.5539 |
| network_ports_dst | categorical | 57883 | drop_id | port list | 0.588 |
| network_ports_src | categorical | 64015 | drop_id | port list | 0.5571 |
| network_protocols_all | categorical | 2423 | drop_payload | protocol-name list as text (order-dependent, 2,423 distinct lists); network_protocols_all_count is kept | 0.7825 |
| network_protocols_dst | categorical | 1670 | drop_payload | protocol-name list as text (order-dependent, 1,670 distinct lists); network_protocols_dst_count is kept | 0.7627 |
| network_protocols_src | categorical | 913 | drop_payload | protocol-name list as text (order-dependent, 913 distinct lists); network_protocols_src_count is kept | 0.7857 |

### Variants: dedup, conflicts, shortcut probes

| variant | features | classes dropped | dup rows % | unique | conflict rows (multi/bin) | clean rows | tree8 BA bin/multi | best stump | best lookup exact bin | best lookup binned bin | n feats >= .95 (bin) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| A_ids | 71 | - | 35.1 | 147,438 | 62/30 | 147,376 | 0.972/0.914 | network_packets_all_count 0.879 | network_ttl_avg 0.904 | network_time-delta_min 0.942 | 0 |
| B_noSensorValues | 67 | - | 35.14 | 147,357 | 59/27 | 147,298 | 0.972/0.914 | network_packets_dst_count 0.879 | network_ttl_avg 0.906 | network_time-delta_min 0.943 | 0 |
| C_networkOnly | 63 | - | 35.16 | 147,306 | 43/13 | 147,263 | 0.973/0.911 | network_packets_all_count 0.879 | network_ttl_avg 0.906 | network_time-delta_min 0.943 | 0 |
| D_noSensorValues_noTTL | 63 | - | 35.14 | 147,356 | 59/27 | 147,297 | 0.972/0.913 | network_packets_all_count 0.878 | network_ip-length_avg 0.898 | network_time-delta_min 0.943 | 0 |
| E_noSensorValues_noTimeDelta | 63 | - | 56.89 | 97,951 | 885/842 | 97,066 | 0.987/0.855 | network_packet-size_min 0.881 | network_window-size_min 0.934 | network_packet-size_min 0.915 | 0 |
| F_strict | 55 | - | 57.73 | 96,033 | 942/893 | 95,091 | 0.978/0.834 | network_packets_all_count 0.852 | network_window-size_min 0.936 | network_window-size_min 0.891 | 0 |

#### A_ids: top-5 shortcut features

- stump (bin): network_packets_all_count 0.879; network_packets_dst_count 0.878; network_ports_all_count 0.841; network_ports_src_count 0.838; network_time-delta_avg 0.804
- lookup exact (bin): network_ttl_avg 0.904; network_ip-length_avg 0.899; network_packet-size_min 0.882; network_packets_all_count 0.880; network_packets_dst_count 0.879
- lookup binned<=64 (bin): network_time-delta_min 0.942; network_packets_dst_count 0.878; network_packets_all_count 0.878; network_packet-size_min 0.875; network_ttl_avg 0.866
- lookup exact (multi): network_ip-length_max 0.539; network_window-size_min 0.520; network_packets_dst_count 0.491; network_packets_all_count 0.478; network_ports_src_count 0.473
- lookup binned<=64 (multi): network_ip-length_avg 0.577; network_packets_all_count 0.559; network_packets_dst_count 0.548; network_interval-packets 0.523; network_time-delta_std_deviation 0.517
- features with any binary probe >= 0.95: none
- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): none
- depth-8 tree (bin) top importances: {'network_packets_all_count': 0.636, 'network_packet-size_min': 0.162, 'network_ip-flags_std_deviation': 0.093, 'network_mss_avg': 0.057, 'network_time-delta_avg': 0.017}
- splits: random: sizes [88424, 29476, 29476], cross-split identical 0, <100 in a split: none; time_per_class: sizes [88424, 29476, 29476], cross-split identical 0, <100 in a split: none; time_global: sizes [88425, 29475, 29476], cross-split identical 0, <100 in a split: bruteforce, ddos, dos, malware, mitm, recon, web

| class | raw | after_dedup | multiclass_conflict_rows | binary_conflict_rows | clean | random_train | random_val | random_test | time_per_class_train | time_per_class_val | time_per_class_test | time_global_train | time_global_val | time_global_test | best_feature | ovr_lookup_BA | tree8_multi_recall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| benign | 136800 | 66959 | 10 | 10 | 66949 | 40169 | 13390 | 13390 | 40169 | 13390 | 13390 | 7998 | 29475 | 29476 | network_time-delta_min | 0.9422 | 0.9681 |
| bruteforce | 1868 | 1460 | 1 | 1 | 1459 | 875 | 292 | 292 | 875 | 292 | 292 | 1459 | 0 | 0 | network_window-size_avg | 0.8734 | 0.9355 |
| ddos | 18056 | 16593 | 15 | 6 | 16578 | 9947 | 3315 | 3316 | 9947 | 3315 | 3316 | 16578 | 0 | 0 | network_packets_dst_count | 0.8877 | 0.9143 |
| dos | 18420 | 17670 | 8 | 2 | 17662 | 10597 | 3533 | 3532 | 10597 | 3533 | 3532 | 17662 | 0 | 0 | network_packets_dst_count | 0.9272 | 0.9262 |
| malware | 7541 | 7189 | 7 | 1 | 7182 | 4309 | 1437 | 1436 | 4309 | 1437 | 1436 | 7182 | 0 | 0 | network_time-delta_min | 0.8535 | 0.9153 |
| mitm | 8062 | 7392 | 9 | 6 | 7383 | 4430 | 1476 | 1477 | 4430 | 1476 | 1477 | 7383 | 0 | 0 | network_window-size_min | 0.8407 | 0.8361 |
| recon | 33648 | 27775 | 11 | 3 | 27764 | 16658 | 5553 | 5553 | 16658 | 5553 | 5553 | 27764 | 0 | 0 | network_ttl_min | 0.8928 | 0.8426 |
| web | 2796 | 2400 | 1 | 1 | 2399 | 1439 | 480 | 480 | 1439 | 480 | 480 | 2399 | 0 | 0 | network_ttl_min | 0.9855 | 0.975 |

#### B_noSensorValues: top-5 shortcut features

- stump (bin): network_packets_dst_count 0.879; network_packets_all_count 0.879; network_ports_all_count 0.842; network_ports_src_count 0.839; network_time-delta_avg 0.804
- lookup exact (bin): network_ttl_avg 0.906; network_ip-length_avg 0.899; network_packets_all_count 0.881; network_packets_dst_count 0.880; network_packet-size_min 0.880
- lookup binned<=64 (bin): network_time-delta_min 0.943; network_packets_dst_count 0.879; network_packets_all_count 0.878; network_packet-size_min 0.873; network_ttl_avg 0.872
- lookup exact (multi): network_ip-length_max 0.540; network_window-size_min 0.522; network_packets_dst_count 0.493; network_packets_all_count 0.477; network_ports_src_count 0.473
- lookup binned<=64 (multi): network_ip-length_avg 0.575; network_packets_all_count 0.560; network_packets_dst_count 0.553; network_time-delta_std_deviation 0.519; network_interval-packets 0.516
- features with any binary probe >= 0.95: none
- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): none
- depth-8 tree (bin) top importances: {'network_packets_all_count': 0.636, 'network_packet-size_min': 0.162, 'network_ip-flags_std_deviation': 0.094, 'network_mss_min': 0.057, 'network_time-delta_avg': 0.012}
- splits: random: sizes [88378, 29461, 29459], cross-split identical 0, <100 in a split: none; time_per_class: sizes [88378, 29461, 29459], cross-split identical 0, <100 in a split: none; time_global: sizes [88378, 29460, 29460], cross-split identical 0, <100 in a split: bruteforce, ddos, dos, malware, mitm, recon, web

| class | raw | after_dedup | multiclass_conflict_rows | binary_conflict_rows | clean | random_train | random_val | random_test | time_per_class_train | time_per_class_val | time_per_class_test | time_global_train | time_global_val | time_global_test | best_feature | ovr_lookup_BA | tree8_multi_recall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| benign | 136800 | 66899 | 8 | 8 | 66891 | 40135 | 13378 | 13378 | 40135 | 13378 | 13378 | 7971 | 29460 | 29460 | network_time-delta_min | 0.9425 | 0.9639 |
| bruteforce | 1868 | 1460 | 1 | 1 | 1459 | 875 | 292 | 292 | 875 | 292 | 292 | 1459 | 0 | 0 | network_ports_all_count | 0.8742 | 0.9218 |
| ddos | 18056 | 16592 | 16 | 7 | 16576 | 9946 | 3315 | 3315 | 9946 | 3315 | 3315 | 16576 | 0 | 0 | network_packets_dst_count | 0.8871 | 0.8977 |
| dos | 18420 | 17670 | 8 | 2 | 17662 | 10597 | 3533 | 3532 | 10597 | 3533 | 3532 | 17662 | 0 | 0 | network_packets_dst_count | 0.9268 | 0.9319 |
| malware | 7541 | 7189 | 7 | 1 | 7182 | 4309 | 1437 | 1436 | 4309 | 1437 | 1436 | 7182 | 0 | 0 | network_time-delta_min | 0.8533 | 0.905 |
| mitm | 8062 | 7372 | 7 | 4 | 7365 | 4419 | 1473 | 1473 | 4419 | 1473 | 1473 | 7365 | 0 | 0 | network_window-size_min | 0.8454 | 0.8732 |
| recon | 33648 | 27775 | 11 | 3 | 27764 | 16658 | 5553 | 5553 | 16658 | 5553 | 5553 | 27764 | 0 | 0 | network_ttl_min | 0.8931 | 0.8487 |
| web | 2796 | 2400 | 1 | 1 | 2399 | 1439 | 480 | 480 | 1439 | 480 | 480 | 2399 | 0 | 0 | network_ttl_min | 0.9837 | 0.9675 |

#### C_networkOnly: top-5 shortcut features

- stump (bin): network_packets_all_count 0.879; network_packets_dst_count 0.879; network_ports_all_count 0.842; network_ports_src_count 0.839; network_time-delta_avg 0.805
- lookup exact (bin): network_ttl_avg 0.906; network_ip-length_avg 0.898; network_packet-size_min 0.881; network_packets_all_count 0.881; network_packets_dst_count 0.879
- lookup binned<=64 (bin): network_time-delta_min 0.943; network_packets_dst_count 0.879; network_packets_all_count 0.879; network_packet-size_min 0.875; network_ttl_avg 0.867
- lookup exact (multi): network_ip-length_max 0.538; network_window-size_min 0.522; network_packets_dst_count 0.496; network_packets_all_count 0.476; network_ports_src_count 0.472
- lookup binned<=64 (multi): network_ip-length_avg 0.583; network_packets_all_count 0.557; network_packets_dst_count 0.554; network_time-delta_std_deviation 0.515; network_interval-packets 0.514
- features with any binary probe >= 0.95: none
- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): none
- depth-8 tree (bin) top importances: {'network_packets_all_count': 0.637, 'network_packet-size_min': 0.16, 'network_ip-flags_std_deviation': 0.094, 'network_mss_max': 0.058, 'network_time-delta_avg': 0.014}
- splits: random: sizes [88357, 29453, 29453], cross-split identical 0, <100 in a split: none; time_per_class: sizes [88357, 29453, 29453], cross-split identical 0, <100 in a split: none; time_global: sizes [88357, 29453, 29453], cross-split identical 0, <100 in a split: bruteforce, ddos, dos, malware, mitm, recon, web

| class | raw | after_dedup | multiclass_conflict_rows | binary_conflict_rows | clean | random_train | random_val | random_test | time_per_class_train | time_per_class_val | time_per_class_test | time_global_train | time_global_val | time_global_test | best_feature | ovr_lookup_BA | tree8_multi_recall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| benign | 136800 | 66881 | 3 | 3 | 66878 | 40127 | 13375 | 13376 | 40127 | 13375 | 13376 | 7972 | 29453 | 29453 | network_time-delta_min | 0.9429 | 0.9519 |
| bruteforce | 1868 | 1460 | 1 | 1 | 1459 | 875 | 292 | 292 | 875 | 292 | 292 | 1459 | 0 | 0 | network_window-size_avg | 0.8755 | 0.9218 |
| ddos | 18056 | 16586 | 10 | 2 | 16576 | 9946 | 3315 | 3315 | 9946 | 3315 | 3315 | 16576 | 0 | 0 | network_packets_dst_count | 0.8871 | 0.8986 |
| dos | 18420 | 17670 | 8 | 2 | 17662 | 10597 | 3533 | 3532 | 10597 | 3533 | 3532 | 17662 | 0 | 0 | network_packets_dst_count | 0.9267 | 0.9248 |
| malware | 7541 | 7189 | 7 | 1 | 7182 | 4309 | 1437 | 1436 | 4309 | 1437 | 1436 | 7182 | 0 | 0 | network_time-delta_min | 0.8542 | 0.9064 |
| mitm | 8062 | 7346 | 3 | 1 | 7343 | 4406 | 1468 | 1469 | 4406 | 1468 | 1469 | 7343 | 0 | 0 | network_window-size_min | 0.8466 | 0.8712 |
| recon | 33648 | 27774 | 10 | 2 | 27764 | 16658 | 5553 | 5553 | 16658 | 5553 | 5553 | 27764 | 0 | 0 | network_ttl_min | 0.8928 | 0.8477 |
| web | 2796 | 2400 | 1 | 1 | 2399 | 1439 | 480 | 480 | 1439 | 480 | 480 | 2399 | 0 | 0 | network_ttl_min | 0.9835 | 0.9675 |

#### D_noSensorValues_noTTL: top-5 shortcut features

- stump (bin): network_packets_all_count 0.878; network_packets_dst_count 0.878; network_ports_all_count 0.841; network_ports_src_count 0.838; network_time-delta_avg 0.804
- lookup exact (bin): network_ip-length_avg 0.898; network_packet-size_min 0.880; network_packets_all_count 0.879; network_packets_dst_count 0.878; network_time-delta_min 0.871
- lookup binned<=64 (bin): network_time-delta_min 0.943; network_packets_dst_count 0.878; network_packets_all_count 0.876; network_packet-size_min 0.874; network_packets_src_count 0.850
- lookup exact (multi): network_ip-length_max 0.536; network_window-size_min 0.519; network_packets_dst_count 0.494; network_packets_all_count 0.481; network_ports_src_count 0.473
- lookup binned<=64 (multi): network_ip-length_avg 0.574; network_packets_all_count 0.561; network_packets_dst_count 0.552; network_time-delta_std_deviation 0.521; network_interval-packets 0.516
- features with any binary probe >= 0.95: none
- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): none
- depth-8 tree (bin) top importances: {'network_packets_all_count': 0.639, 'network_packet-size_min': 0.159, 'network_ip-flags_std_deviation': 0.092, 'network_mss_max': 0.058, 'network_time-delta_avg': 0.012}
- splits: random: sizes [88378, 29460, 29459], cross-split identical 0, <100 in a split: none; time_per_class: sizes [88378, 29460, 29459], cross-split identical 0, <100 in a split: none; time_global: sizes [88378, 29459, 29460], cross-split identical 0, <100 in a split: bruteforce, ddos, dos, malware, mitm, recon, web

| class | raw | after_dedup | multiclass_conflict_rows | binary_conflict_rows | clean | random_train | random_val | random_test | time_per_class_train | time_per_class_val | time_per_class_test | time_global_train | time_global_val | time_global_test | best_feature | ovr_lookup_BA | tree8_multi_recall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| benign | 136800 | 66899 | 8 | 8 | 66891 | 40135 | 13378 | 13378 | 40135 | 13378 | 13378 | 7972 | 29459 | 29460 | network_time-delta_min | 0.9426 | 0.9546 |
| bruteforce | 1868 | 1460 | 1 | 1 | 1459 | 875 | 292 | 292 | 875 | 292 | 292 | 1459 | 0 | 0 | network_ports_all_count | 0.8737 | 0.952 |
| ddos | 18056 | 16592 | 16 | 7 | 16576 | 9946 | 3315 | 3315 | 9946 | 3315 | 3315 | 16576 | 0 | 0 | network_packets_dst_count | 0.8875 | 0.9042 |
| dos | 18420 | 17670 | 8 | 2 | 17662 | 10597 | 3533 | 3532 | 10597 | 3533 | 3532 | 17662 | 0 | 0 | network_packets_dst_count | 0.927 | 0.9229 |
| malware | 7541 | 7189 | 7 | 1 | 7182 | 4309 | 1437 | 1436 | 4309 | 1437 | 1436 | 7182 | 0 | 0 | network_time-delta_min | 0.8499 | 0.8986 |
| mitm | 8062 | 7372 | 7 | 4 | 7365 | 4419 | 1473 | 1473 | 4419 | 1473 | 1473 | 7365 | 0 | 0 | network_window-size_min | 0.8388 | 0.8653 |
| recon | 33648 | 27774 | 11 | 3 | 27763 | 16658 | 5552 | 5553 | 16658 | 5552 | 5553 | 27763 | 0 | 0 | network_tcp-flags_std_deviation | 0.8706 | 0.8458 |
| web | 2796 | 2400 | 1 | 1 | 2399 | 1439 | 480 | 480 | 1439 | 480 | 480 | 2399 | 0 | 0 | network_ip-length_min | 0.9643 | 0.96 |

#### E_noSensorValues_noTimeDelta: top-5 shortcut features

- stump (bin): network_packet-size_min 0.881; network_packets_dst_count 0.854; network_packets_all_count 0.851; network_ports_all_count 0.840; network_tcp-flags_avg 0.837
- lookup exact (bin): network_window-size_min 0.934; network_packet-size_min 0.917; network_ttl_avg 0.912; network_ttl_std_deviation 0.880; network_ports_all_count 0.876
- lookup binned<=64 (bin): network_packet-size_min 0.915; network_window-size_min 0.906; network_ports_all_count 0.873; network_ports_src_count 0.872; network_ttl_avg 0.864
- lookup exact (multi): network_window-size_min 0.561; network_ip-length_max 0.520; network_packets_dst_count 0.508; network_ports_all_count 0.500; network_ports_src_count 0.498
- lookup binned<=64 (multi): network_packets_dst_count 0.602; network_ip-length_avg 0.579; network_packets_all_count 0.574; network_window-size_std_deviation 0.567; network_ports_all_count 0.551
- features with any binary probe >= 0.95: none
- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): web (network_ttl_min 0.991)
- depth-8 tree (bin) top importances: {'network_packet-size_min': 0.632, 'network_packets_dst_count': 0.191, 'network_ttl_std_deviation': 0.073, 'network_ip-length_std_deviation': 0.026, 'network_tcp-flags-rst_count': 0.016}
- splits: random: sizes [58240, 19413, 19413], cross-split identical 0, <100 in a split: none; time_per_class: sizes [58240, 19413, 19413], cross-split identical 0, <100 in a split: none; time_global: sizes [58239, 19413, 19414], cross-split identical 0, <100 in a split: benign, bruteforce, ddos, dos, malware, mitm, recon, web

| class | raw | after_dedup | multiclass_conflict_rows | binary_conflict_rows | clean | random_train | random_val | random_test | time_per_class_train | time_per_class_val | time_per_class_test | time_global_train | time_global_val | time_global_test | best_feature | ovr_lookup_BA | tree8_multi_recall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| benign | 136800 | 22679 | 347 | 347 | 22332 | 13399 | 4467 | 4466 | 13399 | 4467 | 4466 | 0 | 2918 | 19414 | network_window-size_min | 0.9345 | 0.8037 |
| bruteforce | 1868 | 1273 | 8 | 6 | 1265 | 759 | 253 | 253 | 759 | 253 | 253 | 0 | 1265 | 0 | network_packet-size_avg | 0.8719 | 0.8278 |
| ddos | 18056 | 16007 | 89 | 81 | 15918 | 9551 | 3183 | 3184 | 9551 | 3183 | 3184 | 14515 | 1403 | 0 | network_packets_dst_count | 0.8925 | 0.8889 |
| dos | 18420 | 17428 | 41 | 36 | 17387 | 10432 | 3478 | 3477 | 10432 | 3478 | 3477 | 15871 | 1516 | 0 | network_packets_dst_count | 0.9191 | 0.9424 |
| malware | 7541 | 6762 | 36 | 26 | 6726 | 4036 | 1345 | 1345 | 4036 | 1345 | 1345 | 0 | 6726 | 0 | network_ips_all_count | 0.8407 | 0.6304 |
| mitm | 8062 | 6748 | 57 | 53 | 6691 | 4015 | 1338 | 1338 | 4015 | 1338 | 1338 | 2434 | 4257 | 0 | network_window-size_min | 0.8336 | 0.8984 |
| recon | 33648 | 25276 | 303 | 289 | 24973 | 14984 | 4994 | 4995 | 14984 | 4994 | 4995 | 24973 | 0 | 0 | network_ttl_min | 0.9368 | 0.8678 |
| web | 2796 | 1778 | 4 | 4 | 1774 | 1064 | 355 | 355 | 1064 | 355 | 355 | 446 | 1328 | 0 | network_ttl_min | 0.9906 | 0.9786 |

#### F_strict: top-5 shortcut features

- stump (bin): network_packets_all_count 0.852; network_packets_dst_count 0.852; network_ports_all_count 0.838; network_tcp-flags_avg 0.838; network_ports_src_count 0.831
- lookup exact (bin): network_window-size_min 0.936; network_ports_all_count 0.877; network_ports_src_count 0.873; network_tcp-flags_std_deviation 0.871; network_packets_all_count 0.869
- lookup binned<=64 (bin): network_window-size_min 0.891; network_ports_all_count 0.877; network_ports_src_count 0.871; network_packets_all_count 0.865; network_packets_dst_count 0.860
- lookup exact (multi): network_window-size_min 0.563; network_ip-length_max 0.516; network_packets_dst_count 0.511; network_ports_all_count 0.500; network_ports_src_count 0.494
- lookup binned<=64 (multi): network_packets_dst_count 0.601; network_ip-length_avg 0.576; network_window-size_std_deviation 0.571; network_packets_all_count 0.570; network_ports_all_count 0.554
- features with any binary probe >= 0.95: none
- classes isolated by one feature (one-vs-rest lookup BA >= 0.99): none
- depth-8 tree (bin) top importances: {'network_packets_all_count': 0.562, 'network_mss_min': 0.191, 'network_window-size_std_deviation': 0.089, 'network_window-size_min': 0.05, 'network_ips_src_count': 0.021}
- splits: random: sizes [57055, 19017, 19019], cross-split identical 0, <100 in a split: none; time_per_class: sizes [57055, 19017, 19019], cross-split identical 0, <100 in a split: none; time_global: sizes [57054, 19018, 19019], cross-split identical 0, <100 in a split: benign, bruteforce, ddos, dos, malware, mitm, recon, web

| class | raw | after_dedup | multiclass_conflict_rows | binary_conflict_rows | clean | random_train | random_val | random_test | time_per_class_train | time_per_class_val | time_per_class_test | time_global_train | time_global_val | time_global_test | best_feature | ovr_lookup_BA | tree8_multi_recall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| benign | 136800 | 22645 | 372 | 372 | 22273 | 13364 | 4454 | 4455 | 13364 | 4454 | 4455 | 0 | 3254 | 19019 | network_window-size_min | 0.9364 | 0.9644 |
| bruteforce | 1868 | 1273 | 8 | 6 | 1265 | 759 | 253 | 253 | 759 | 253 | 253 | 0 | 1265 | 0 | network_ip-length_avg | 0.8659 | 0.8847 |
| ddos | 18056 | 16006 | 95 | 84 | 15911 | 9547 | 3182 | 3182 | 9547 | 3182 | 3182 | 14508 | 1403 | 0 | network_packets_dst_count | 0.8911 | 0.9155 |
| dos | 18420 | 17426 | 43 | 37 | 17383 | 10430 | 3476 | 3477 | 10430 | 3476 | 3477 | 15868 | 1515 | 0 | network_interval-packets | 0.9187 | 0.9448 |
| malware | 7541 | 6760 | 46 | 36 | 6714 | 4028 | 1343 | 1343 | 4028 | 1343 | 1343 | 0 | 6714 | 0 | network_ips_all_count | 0.8411 | 0.6619 |
| mitm | 8062 | 6748 | 60 | 55 | 6688 | 4013 | 1337 | 1338 | 4013 | 1337 | 1338 | 2434 | 4254 | 0 | network_window-size_min | 0.8378 | 0.8074 |
| recon | 33648 | 23406 | 314 | 299 | 23092 | 13855 | 4619 | 4618 | 13855 | 4619 | 4618 | 23092 | 0 | 0 | network_tcp-flags_std_deviation | 0.8974 | 0.8082 |
| web | 2796 | 1769 | 4 | 4 | 1765 | 1059 | 353 | 353 | 1059 | 353 | 353 | 1152 | 613 | 0 | network_ip-length_min | 0.9635 | 0.6886 |