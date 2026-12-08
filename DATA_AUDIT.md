# Paper 4: data audit (phase 1, data only, no model trained)

Date: 2026-12-01. Code: `paper4/data/` (`datasets.py` specs and loader, `audit.py` checks, `prep.py` split
loader for phase 3, `make_tables.py`, `edge_alignment_check.py`, `x_iiotid_time_check.py`). Every number below
is in `paper4/data/out/` (`tables.md` holds the full tables; `<ds>_summary.json`, `<ds>_columns.csv`,
`<ds>_<variant>_{class_counts,shortcuts,perclass_shortcut}.csv`, `<ds>_<variant>_splits.npz`).
Re-run: `python audit.py <ds>` and then `python make_tables.py`.

## Method (fixed before looking at any result of a model)

- **Load**: CSVs are read as text in chunks. A column is numeric if fewer than 100 of its non-missing tokens fail
  to parse (TRUE/FALSE -> 1/0). Missing tokens are `'' - ? #DIV/0! nan NA`. Text columns become category codes.
  Number-looking text is normalised first ("0" and "0.0" get the same code), so number formatting cannot act as a
  label shortcut.
- **Column roles**: identifiers (IP, port, MAC, timestamps), payload or free text, and quasi-identifiers
  (checksums, raw sequence numbers, stream or transaction counters, IP-ID) are dropped with a stated reason.
  Constant columns, exact copies of another column and text columns with more than 1,000 levels are dropped
  automatically. A column that is constant within every class is a function of the label: none was found in any
  dataset.
- **Dedup and conflicts**: exact duplicates of (kept features + multiclass label) are removed (where there is a
  timestamp, the earliest row is kept). Feature vectors that occur with more than one multiclass label are label
  conflicts. All rows of a conflicting vector are removed. The result is the **clean table**: each feature
  vector appears once and has one label.
- **Shortcut probes**: the clean table is split 50/50, stratified by class (seed 0). All scores are balanced
  accuracy (BA).
  - Stump: the best depth-1 tree on each single feature, Normal vs attack.
  - Value lookup: each value is mapped to the class-prior-weighted majority label of its training rows. This is
    done on exact values and on at most 64 train-quantile bins, for the binary and the multiclass label, and also
    one-vs-rest for each class.
  - A depth-8 tree on all kept features, as a reference for how easy the data is.
  - A lookup on the missingness pattern alone.
  - A feature is flagged if any of its binary probes reaches 0.95 or more.
- **Splits** (of the clean table):
  - Stratified random 60/20/20 per class (seed 0).
  - Chronological splits where a usable timestamp exists: per class (earliest 60% of each class to train), and
    global (one time cut).
  - Edge-IIoTset only: a split grouped by connection (unordered IP:port pair + UDP port).
  - Because the clean table has unique vectors, no feature-identical row can be in two splits. The check confirms
    **0** for every split of every variant.
- Variants (`datasets.VARIANTS`) re-run every probe after further drops.

## Summary

| dataset | raw rows | clean rows (recommended variant) | classes | worst shortcut after fixes | depth-8 tree BA bin / multi | verdict |
|---|---|---|---|---|---|---|
| Edge-IIoTset (DNN file) | 2,219,201 | 372,575 (B) | 15 delivered -> 11 with clean rows | tcp.seq + tcp.ack (session position) | 1.000 / 0.732 | **not usable as delivered**; only a reduced, caveated subset (see 1) |
| X-IIoTID | 820,834 | 435,229 (B) | 10 | none >= 0.95; RDOS isolated by Scr_bytes (0.999) | 0.993 / 0.964 | **usable after fixes** |
| WUSTL-IIoT-2021 | 1,194,464 | 1,144,524 (C) | 5 | 25 of 31 features alone give BA >= 0.95 | 0.999 / 0.971 | **not usable as evidence of detection quality** (only as an easy or sanity workload) |
| CICIoT2023 (prep sample) | 1,154,375 | 1,007,909 (B) | 8 categories (34 labels) | none >= 0.95 (Number artefact removed) | 0.903 / 0.635 | **usable after fixes**; provenance must be fixed before final runs |
| CIC IIoT 2025 / DataSense (official 1-s files) | 227,191 | 95,091 (F) | 8 (84 fine labels) | none >= 0.95 after removing two capture artefacts (timestamp resolution, Ethernet padding) | 0.978 / 0.834 | **usable after fixes** (substitute dataset); binary claims carry a capture-session caveat (see 5) |

---

## 1. Edge-IIoTset: `Selected dataset for ML and DL/DNN-EdgeIIoT-dataset.csv`

**Shape.** 2,219,201 rows x 63 columns. The binary label is `Attack_label` (0/1). The multiclass label is
`Attack_type` (15 classes) and is consistent with `Attack_label`. There are 815 exact duplicate raw rows.

**Other files in the folder** (`out/edge_side_files.csv`). These are only part of the full release:

- `Backdoor_attack.csv`: 24,862 lines, the same count as the Backdoor class in the DNN file.
- `DDoS_HTTP_Flood_attack.csv`: 229,022 lines; the DNN file keeps 49,911 of them.
- `OS_Fingerprinting_attack.csv`: 1,001 lines.
- `Normal traffic/Modbus/Modbus.csv`: 159,502 lines.
- Four pcaps: DDoS ICMP, OS fingerprinting, Uploading, Temperature_and_Humidity.

All CSVs have the same header as the DNN file. There is no raw CSV for DDoS_UDP or MITM.

**Defects in the file**

1. **Misaligned rows** (`out/edge_misaligned_rows.csv`, `edge_misaligned_examples.csv`). All 121,568 DDoS_UDP
   rows have an IPv4 address in `frame.time`. All 1,214 MITM rows have "6.0" there. The other fields are shifted
   or zero (for example, MITM ARP-spoofing rows have every `arp.*` field equal to 0, and `tcp.srcport` holds the
   host name "DESKTOP-UHF0SF2"). The values of these two classes are not in their documented columns. This
   cannot be repaired from this file.
2. **`frame.time` has no month or day** (" 2021 11:44:10.08 ..."). The file is ordered by class, not by time.
   **No temporal split is possible.**
3. **Columns that look shifted.**
   - `dns.qry.name` holds numbers, while `dns.qry.name.len` holds query names for 1,845 Normal rows.
   - `mqtt.conack.flags` mixes hex flags with large integers.
   - Both columns are kept as categories, but their meaning is doubtful.

**Dropped columns, with the binary lookup BA of each on the raw rows (evidence)**

| group | columns | reason |
|---|---|---|
| identifiers | frame.time, ip.src_host, ip.dst_host, arp.src/dst.proto_ipv4, tcp.srcport (0.908), tcp.dstport (0.942), udp.port, icmp.transmit_timestamp | addresses, ports and time do not transfer to a new network; they let a model recognise the attacker host |
| payload / text | tcp.payload, tcp.options, http.file_data, http.request.full_uri, http.request.uri.query, http.referer, http.request.version, mqtt.msg, dns.qry.name | raw payload or attack strings (signature, not a learned behaviour) |
| random per-packet identifiers (B) | tcp.ack_raw, tcp.checksum, icmp.checksum, udp.stream, icmp.seq_le, mbtcp.trans_id | random or counter values; they make each packet unique and hide duplicates |
| session position (C, diagnostic) | tcp.seq (0.823), tcp.ack (0.795) | relative sequence and ACK numbers measure how far a packet is into its session |
| automatic | icmp.unused, http.tls_port, dns.qry.type, mqtt.msg_decoded_as (constant); mqtt.protoname (= mqtt.conflag.cleansess), mqtt.ver (= mqtt.proto_len) | no information / duplicate |

**Variants** (BA on the clean 50/50 split)

| variant | features | classes | dup % | clean rows | best single feature (bin) | tree8 bin / multi |
|---|---|---|---|---|---|---|
| A_ids: identifiers + payload dropped (common practice) | 37 | 15 | 14.0 | 1,864,487 | tcp.ack lookup 0.849 | 0.965 / 0.541 |
| B_aligned_noIDcounters: A + random identifiers dropped, DDoS_UDP and MITM removed | 31 | 13 (11 with rows) | 82.2 | 372,575 | tcp.seq lookup 0.938, stump 0.911 | **1.000** / 0.732 |
| C_aligned_strict: B + tcp.seq and tcp.ack dropped | 29 | 13 (9 with rows) | 99.8 | 3,161 | http.request.method 0.946 | 0.997 / 0.583 |

**What the variants show**

- In A, the per-packet checksum, raw ACK and stream index make almost every packet unique. Dedup then looks
  harmless (14%).
- Once those random values are dropped (B), 82% of rows are duplicates.
  - Normal falls from 1,615,643 rows to 268,592.
  - Password keeps 50 clean rows, XSS 195 and Uploading 263.
  - **DDoS_ICMP (116,436 rows) collapses to 3 vectors, and Fingerprinting to 5. All of them also occur with other
    labels, so neither class has a single learnable row.** At packet level, an ICMP flood packet looks exactly
    like any other ICMP packet in this feature set.
- In B, the binary problem is solved almost completely by **tcp.seq and tcp.ack**: their tree importances are
  0.69 and 0.30, and the depth-8 tree reaches BA 0.9995.
  - These fields encode how far a packet is into its TCP session. That separates long-lived MQTT/Modbus sessions
    from short attack sessions. It is a session-length shortcut, not attack semantics.
  - Without them (C), only 3,161 unique rows remain.
- One-vs-rest, DDoS_TCP is isolated by tcp.len alone (BA 1.000).
- A split grouped by connection is not feasible. The largest connection holds 48.6% of the clean rows in B, and
  Normal gets only 61 training rows.

**Splits for B** (random 60/20/20 by class; cross-split identical rows: 0)

| class | clean | train | val | test |
|---|---|---|---|---|
| Normal | 268,576 | 161,146 | 53,715 | 53,715 |
| Backdoor | 21,790 | 13,074 | 4,358 | 4,358 |
| DDoS_HTTP | 13,773 | 8,264 | 2,754 | 2,755 |
| DDoS_TCP | 29,152 | 17,491 | 5,831 | 5,830 |
| Port_Scanning | 9,987 | 5,992 | 1,998 | 1,997 |
| Ransomware | 7,968 | 4,781 | 1,593 | 1,594 |
| SQL_injection | 1,378 | 827 | 275 | 276 |
| Vulnerability_scanner | 19,443 | 11,666 | 3,888 | 3,889 |
| Uploading (**<100**) | 263 | 158 | 52 | 53 |
| XSS (**<100**) | 195 | 117 | 39 | 39 |
| Password (**<100**) | 50 | 30 | 10 | 10 |
| DDoS_ICMP, Fingerprinting | 0 | 0 | 0 | 0 |

**Recommendation: not usable as delivered.** Any 99%+ result on this file is explained by artefacts:

- per-packet identifiers and counters;
- two misaligned classes;
- session-position fields.

If the paper must include Edge-IIoTset, there are two options:

1. **Preferred:** rebuild flow- or window-level features from the raw pcaps of the full release, including
   DDoS_UDP and MITM. This needs a download; only 4 pcaps are here.
2. **Reduced subset:** use variant B with the 8 classes that have at least 1,000 clean rows (Normal, Backdoor,
   DDoS_HTTP, DDoS_TCP, Port_Scanning, Ransomware, SQL_injection, Vulnerability_scanner), with these conditions:
   - state that DDoS_UDP, MITM, DDoS_ICMP and Fingerprinting are excluded, and why;
   - report a sensitivity run without tcp.seq and tcp.ack (C shows how little remains);
   - state that a connection-grouped split is impossible, so packets of one session can be in train and test.

Note: the earlier configs (`simulation/`, `paper2/simulation/`, `paper3/sim_v*`, `certify-operating-point`)
include DDoS_UDP and keep udp.stream, the checksums and tcp.ack_raw as features. Nothing there was changed.

---

## 2. X-IIoTID: `X-IIoTID/X-IIoTID dataset.csv`

**Shape and labels.** 820,834 rows x 68 columns. There are 6,222 exact duplicate raw rows.

| label | role | classes / values |
|---|---|---|
| `class3` | binary | Normal / Attack |
| `class2` | multiclass | 10 classes |
| `class1` | fine label | 19 classes; each maps to exactly one class2 |

**Columns.** Dropped:

- Date, Timestamp: time.
- Scr_IP (lookup BA 0.997: the attacker host), Des_IP: addresses.
- Scr_port, Des_port: ports.
- Bad_checksum, is_SYN_with_RST: constant.

**Missing values.**

- '-' is Zeek's "unset" marker. It occurs in 75,761 Duration, 223,871 byte and 152,743 packet cells (raw).
- 154 crypto-ransomware rows have '?' in IP, port and Protocol.
- The kbmemused columns contain '#DIV/0!' as well as '-' (1,113 missing cells each, raw).
- Avg_user_time has 18 unparseable tokens (for example "aza").
- All of these are NaN in the clean table.
- The missingness pattern alone is **not** a shortcut: lookup BA is 0.50 binary and 0.19 to 0.23 multiclass.

**Timestamps** (`out/x_iiotid_time_check.csv`).

- Date and Timestamp disagree by more than one day for 48,380 rows (5.9%), mostly in Normal (43,124) and
  Lateral_movement (5,005).
- All 458 crypto-ransomware rows lack a parseable date or timestamp, and so do 28 Tampering rows (486 in total).
- Each attack class was captured in its own time window. For example, RDOS covers 16 minutes on 2020-02-24, and
  Exfiltration covers 2020-02-25 to 02-27.

**Variants**

| variant | features | dup % | clean rows | best single feature (bin) | flags >= 0.95 | classes isolated (one-vs-rest >= 0.99) | tree8 bin / multi |
|---|---|---|---|---|---|---|---|
| A_ids | 57 | 14.6 | 701,141 | Scr_bytes lookup 0.874 | 0 | RDOS by Std_user_time 0.999; Tampering by Service 0.991 | 0.969 / 0.959 |
| B_noHostStats: A minus 24 host-resource Avg_/Std_ columns | 33 | 46.8 | 435,229 | Scr_ip_bytes lookup 0.879 | 0 | RDOS by Scr_bytes 0.999; Tampering by Service 0.991 | 0.993 / 0.964 |

- In A, a whole class is identified by a CPU statistic. The host-resource columns are averages over the victim's
  capture window, so they encode **when** a capture was made, not what the traffic was. B removes them.
- The B isolations look like traffic properties: fixed-size reflection payloads for RDOS, and a targeted
  protocol for Tampering. They are worth a sentence in the paper.
- No single feature reaches 0.95 for Normal vs attack.

**Splits for B** (cross-split identical rows: 0 for all three)

| class | clean | random train / val / test | per-class chronological train / val / test |
|---|---|---|---|
| Normal | 219,361 | 131,617 / 43,872 / 43,872 | same sizes |
| RDOS | 76,676 | 46,006 / 15,335 / 15,335 | same |
| Weaponization | 50,677 | 30,406 / 10,136 / 10,135 | same |
| Reconnaissance | 44,201 | 26,521 / 8,840 / 8,840 | same |
| Exfiltration | 20,849 | 12,509 / 4,170 / 4,170 | same |
| Lateral _movement | 16,611 | 9,967 / 3,322 / 3,322 | same |
| Tampering | 3,403 | 2,042 / 680 / 681 | same |
| C&C | 2,276 | 1,366 / 455 / 455 | same |
| Exploitation | 874 | 524 / 175 / 175 | same |
| crypto-ransomware (**<100**) | 301 | 181 / 60 / 60 | same |

A **global** chronological split is not usable. Every attack class falls entirely into one part: for example,
Exfiltration and crypto-ransomware are entirely in test, and Reconnaissance, Weaponization and Exploitation are
entirely in train.

**Recommendation: usable after fixes.**

- Use variant B: identifiers, constant columns and host-resource statistics dropped.
- Treat '-' as missing, with a missing indicator.
- Use the random split, plus the per-class chronological split as a robustness check.
- Report crypto-ransomware with confidence intervals (60 test rows), or merge it.
- The data is easy but not trivial: the depth-8 tree reaches 0.993 binary. Report per-class results, not
  accuracy alone.

---

## 3. WUSTL-IIoT-2021: `wustl_iiot_2021.csv`

**Shape.** 1,194,464 rows x 49 columns. The binary label is `Target`; the multiclass label is `Traffic` (normal,
DoS, Reconn, CommInj, Backdoor). There are no exact duplicate raw rows and no missing or inf values.

**Dropped columns**

| column(s) | reason | raw lookup BA |
|---|---|---|
| StartTime, LastTime | time | 0.976 |
| SrcAddr, DstAddr | addresses | SrcAddr 0.9996 |
| Sport, Dport | ports | |
| IdleTime | epoch-like absolute time; multiclass lookup BA 0.955 | |
| sIpId, dIpId | IP-ID counters | dIpId 0.961 |
| sTtl, dTtl, sTos, sDSb (C) | IP header values that fingerprint the sending host; sTtl alone isolates Reconn (0.998) and CommInj (0.994) | |
| Min, Max, RunTime | exact copies of Sum | |

**Variants**

| variant | features | clean rows | best stump (bin) | best lookup (bin) | features >= 0.95 | tree8 bin / multi |
|---|---|---|---|---|---|---|
| A_ids | 38 | 1,172,268 | DIntPkt 0.988 | SAppBytes 0.995 | 29 | 0.998 / 0.993 |
| B_strict (+ IP-ID, IdleTime) | 35 | 1,146,519 | DIntPkt 0.994 | SAppBytes 0.998 | 27 | 0.999 / 0.985 |
| C_strict_noHostFP (+ TTL/ToS/DSb) | 31 | 1,144,524 | DIntPkt 0.994 | SAppBytes 0.998 | **25** | 0.999 / 0.971 |
| D_diag: C minus all 27 flagged features | 8 | 57,709 (Reconn has no clean rows) | Proto 0.797 | SrcJitAct (binned) 0.891 | 0 | **0.998** / 0.971 |

**Why this cannot be fixed by dropping columns**

- Normal vs attack is separable by almost any single flow statistic: 25 of the 31 features in C each reach
  BA >= 0.95.
- Even the 8 features that are not flagged on their own give a depth-8 tree BA of 0.998.
- Normal traffic is periodic Modbus polling between fixed hosts. Each attack is a burst in its own window on
  2019-08-19:
  - Reconn: 11:04 to 11:29
  - DoS: 12:25 to 13:07
  - CommInj: 13:40 to 14:04
  - Backdoor: 14:17 to 14:43
- A **global** chronological split puts all of DoS, Reconn and CommInj in train and all of Backdoor in val.
- Small classes: Backdoor has 201 clean rows and CommInj 240, which is 40 and 48 rows per val/test split
  (**<100**).

**Splits for C** (cross-split identical rows: 0)

| class | clean | train / val / test (random; per-class chronological gives the same sizes) |
|---|---|---|
| normal | 1,094,848 | 656,909 / 218,969 / 218,970 |
| DoS | 46,665 | 27,999 / 9,333 / 9,333 |
| Reconn | 2,570 | 1,542 / 514 / 514 |
| CommInj (**<100**) | 240 | 144 / 48 / 48 |
| Backdoor (**<100**) | 201 | 121 / 40 / 40 |

**Recommendation: not usable as evidence of detection quality.** 99%+ accuracy is guaranteed by trivial
single-feature separation, and no column drop removes it.

- At most, use it as a clearly labelled "easy" or sanity workload, for example for attestation latency or
  throughput where detector quality is not the claim.
- If it is used, take variant C with the per-class chronological split, and report a one-feature baseline next
  to every model.
- Otherwise drop it from the paper.

---

## 4. CICIoT2023: `CICIoT2023/ciciot2023_prep.csv`

**How it was made.** The file was written by `paper3/sim_v2/prep_ciciot2023.py`. The same file (identical md5)
is in `paper3/sim_v3..v9` and `certify-operating-point/code/study{1,2,3}`.

- **Source:** the Hugging Face mirror `bencorn/CIC-IoT-2023`, folder `CSV/CSV/<class>/`. It is **not** the
  official UNB download (cicresearch.ca). The mirror does not claim to be official. Its dataset viewer reports
  about 96.1M rows.
- **Sample:** an HTTP range request takes the **leading 8 MB of the first CSV file of each of the 34 class
  folders**, and the leading 40 MB of the first of the 4 Benign files. The last partial line is dropped.
  - This is a head-of-file sample, not a random one.
  - Everything else is dropped: the other files of each class, and the rest of Benign.
  - The sample is 1,154,375 rows, about 1.2% of the mirror.
  - Classes whose first file is smaller than 8 MB are complete (for example Uploading_Attack 1,252, Recon-PingSweep
    2,262, Backdoor_Malware 3,218). The other attacks have about 36k to 43k rows each.
- **Schema:** the mirror files have **39 features**, while the paper and UNB page list 46. These are missing:
  flow_duration, Duration, Srate, Drate, urg_count, Magnitue, Radius, Covariance, Weight. Time_To_Live and IGMP
  are extra. **Results are therefore not comparable with published CICIoT2023 numbers.**
- **Labels:** `label` has 34 classes. `category` has 8 values, mapped by the script: the 7 official groups plus
  benign. Binary is category != benign.

**Columns.**

- There are no identifier columns.
- Dropped automatically: LLC (= IPv) and Tot size (= AVG).
- Rate has 43 inf values; Std and Variance have 38 NaN each.
- There are 111,803 exact duplicate raw rows (9.7%).

**`Number` is an artefact.** It is the extraction window size:

- 100 for DDoS (417,399 rows), DoS (160,712) and Mirai (104,544);
- 10 for every other class;
- fewer than 1,000 rows per class take other values.

It is a setting of the feature extractor, not a property of the traffic. Alone it gives BA 0.834, and it has the
largest tree importance (0.72). Variant B drops it.

**Variants**

| variant | features | clean rows | best single feature (bin) | flags >= 0.95 | tree8 bin / multi |
|---|---|---|---|---|---|
| A_asis | 37 | 1,007,909 | HTTPS lookup 0.839; Number stump 0.834 | 0 | 0.898 / 0.681 |
| B_noNumber | 36 | 1,007,909 | HTTPS lookup 0.839 | 0 | 0.903 / 0.635 |

**Label conflicts.** 13,819 feature vectors occur as both DDoS and DoS. That is 27,638 rows, 97% of the
28,480 multiclass conflict rows. Window statistics cannot tell one attacker from many. Binary conflicts are only
646 rows. No class is isolated by one feature (best one-vs-rest: Mirai by Tot sum, 0.981).

**Splits for B** (random 60/20/20 by class; cross-split identical rows: 0; no timestamp, so no temporal split)

| class | clean | train | val | test |
|---|---|---|---|---|
| DDoS | 316,898 | 190,139 | 63,379 | 63,380 |
| benign | 192,076 | 115,246 | 38,415 | 38,415 |
| Recon | 158,652 | 95,191 | 31,731 | 31,730 |
| DoS | 123,618 | 74,171 | 24,723 | 24,724 |
| Mirai | 104,814 | 62,888 | 20,963 | 20,963 |
| Spoofing | 74,163 | 44,498 | 14,832 | 14,833 |
| Web | 24,638 | 14,783 | 4,927 | 4,928 |
| BruteForce | 13,050 | 7,830 | 2,610 | 2,610 |

**Recommendation: usable after fixes.**

- Drop Number and the two duplicate columns.
- Handle the inf values.
- Either merge DDoS and DoS for the multiclass task, or report their confusion explicitly.
- This is the only one of the four datasets without a trivial shortcut, and the hardest (tree8 binary 0.90). It
  is the most informative benchmark here.
- Before the final runs, replace the head-of-file sample with a documented, reproducible sample. Two options:
  - uniform random rows from all files of every class folder, keeping the script and file hashes;
  - the official UNB CSV release with the 46-feature schema, which allows comparison with the literature.
- State the mirror and the schema difference in the paper.

---

## 5. CIC IIoT 2025 / DataSense: `CIC-IIoT-2025/{benign_data,attack_data}/*_samples_1sec.csv` (substitute dataset)

Added 2026-12-01 as a substitute dataset. Same loader, checks and table format as sections 1 to 4. Extra checks
are in `data/cic_iiot2025_check.py` (outputs `out/cic_iiot2025_{provenance,sessions,time_resolution,frame_padding}.csv`,
`out/cic_iiot2025_F_strict_{time_split_label4,device_probe}.csv`, log `out/log_cic_iiot2025_check.txt`). The backup
CICAPT-IIoT2024 was not audited, because CIC IIoT 2025 is usable after fixes.

**Files and provenance**

| file | what it is |
|---|---|
| `benign_data/benign_samples_1sec.csv` (136,800 rows), `attack_data/attack_samples_1sec.csv` (90,391 rows) | **official release files.** Each is the only member of the release archive `*_1sec.csv.tar.xz` (byte-identical, md5 checked). The sha256 of both archives matches the checksum files shipped in `checksums/`. Those files carry the dataset builder's path (`.../datasense/dataset_publish/results/csv/...`), and the archive members are dated 2025-09-16 |
| `*_samples_{2..10}sec.csv.tar.xz` | the same data in 2 to 10 s windows (not extracted, not audited) |
| `cic_iiot_2025_1s.csv` (227,191 rows, 76 columns) | **not official.** It was written by `paper3/sim_v*/prep_cic2025.py` (identical md5 in all copies, and in `certify-operating-point/code/study*`): the benign rows, then the attack rows, with 18 columns removed (device name and MAC, label1/3/4, label_full, the 3 timestamps, IP/MAC/port lists). It has the same rows in the same order, and the values are numerically identical: 48,228 cells differ only in the last digit of the float text (pandas round trip), 0 differ at rtol 1e-12 |

- Paper: Firouzi, Dadkhah, Maret, Ghorbani, "DataSense: A Real-Time Sensor-Based Benchmark Dataset for Attack
  Analysis in IIoT with Multi-Objective Feature Selection", Electronics 14(20):4095, 2025 (`firouzi2025datasense`
  in paper 3).
- `paper3/PROTOCOL.md` records that the author downloaded it on 2026-11-20 and verified the checksums.
- There is no README, version string or licence file in the folder. The download URL cannot be confirmed from
  the folder.
- The audit reads the two official files (benign first, then attack), because they keep the timestamps.
  `cic_iiot_2025_1s.csv` has no time column and keeps the artefact columns listed below.

**Shape and labels.** 227,191 rows x 94 columns. One row is one device's 1-s window (38 devices). There are no
exact duplicate raw rows and no missing, unparseable or inf values.

| label | role | values |
|---|---|---|
| `label1` | binary | benign / attack (consistent with label2) |
| `label2` | multiclass | 8: benign, recon, dos, ddos, mitm, malware, web, bruteforce |
| `label4` | fine | 84 values: 83 sub-attacks (`<label2>_<label3>`) + benign; each maps to exactly one label2. 19 have fewer than 100 rows (5 ddos, 14 dos), so the fine label is not usable as a class |
| `label3`, `label_full` | dropped | attack name without category (61 values); label4 plus the attacker/target device names (937 values) |

**Capture sessions** (`out/cic_iiot2025_sessions.csv`)

- **Benign is one 60-minute capture on 2025-09-09** (14:09 to 15:09 UTC): all 38 devices, 3,600 windows each.
- The 83 attack sub-types are separate runs between 2025-01-15 and 2025-02-25. The exception is the 2 malware
  runs, captured on 2025-06-12.
- Each attack row is a window of an involved device:
  - the attacked device ("self"): bruteforce, dos, ddos, web and part of recon;
  - victim or attacker of an attacker-to-victim run: malware and mitm;
  - every device during a whole-network scan: 19,983 recon rows.
- There are no bystander windows, and no benign traffic was recorded on attack days. **The benign/attack label
  is therefore fully confounded with the capture session.**
- 69,185 benign windows (51%) and 9,674 attack windows have no packet and no log message. All of them become one
  conflicting vector and are removed by dedup.

**Capture artefacts found** (data only, `cic_iiot2025_check.py`)

1. **Timestamp resolution** (`out/cic_iiot2025_time_resolution.csv`). This is measured on windows with at least
   2 packets.
   - In benign and in all 5 web sub-attacks, every inter-packet time delta is a whole number of microseconds. The
     smallest delta is 0 in 71% of benign and 74% of web windows.
   - In all 78 other sub-attacks, 98 to 100% of windows have sub-microsecond deltas. The per-class median of the
     smallest delta is 26 to 56 ns. This holds even for slowloris and SSH brute force, so it is the capture tool's
     nanosecond timestamps, not attack timing.
   - The one-bit indicator "a sub-us delta is present" separates benign from attack with BA 0.985. Without web it
     reaches 1.000.
   - Effect: `network_time-delta_min` is the best binned lookup in A to D (0.942 to 0.943).
2. **Ethernet padding** (`out/cic_iiot2025_frame_padding.csv`). Take windows whose smallest IP packet is 40 bytes
   (a bare TCP/IP header).
   - The smallest frame is 54 bytes (unpadded) in all 40,011 benign windows of this kind.
   - It is 60 bytes (padded) in all 54,862 attack windows of this kind, web included.
   - 60% of benign windows contain a frame shorter than 60 bytes; no attack window does.
   - Frame sizes (`network_packet-size_*`) therefore encode the capture point. IP-level sizes
     (`network_ip-length_*`) do not, and are kept.
3. **IP TTL** fingerprints the sending host. For example, web traffic arrives with TTL 63 and benign mostly with
   64. In E, which keeps TTL, `network_ttl_min` alone isolates web (one-vs-rest 0.991).
4. **Sensor reading values** (`log_data-ranges_*`) are physical readings taken on the capture date. Removing them
   (B) changes nothing measurable, but they are dropped on principle.

**Dropped columns** (binary lookup BA of each on the raw rows, as evidence)

| group | columns | reason |
|---|---|---|
| identifiers | device_name, device_mac (0.613), timestamp, timestamp_start, timestamp_end (0.510), network_ips_{all,dst,src} (0.79 to 0.80), network_macs_{all,dst,src} (0.79 to 0.81), network_ports_{all,dst,src} (0.55 to 0.59) | device identity, window id and time, address and port lists |
| label text | label_full, label3 (1.000) | contain the label |
| text lists | network_protocols_{all,dst,src} (913 to 2,423 order-dependent lists; 0.76 to 0.79) | free text; the `*_count` columns are kept |
| automatic | network_macs_src_count | identical to network_macs_dst_count |
| capture artefacts (F) | network_time-delta_{avg,max,min,std_deviation}, network_packet-size_{avg,max,min,std_deviation}, network_ttl_{avg,max,min,std_deviation}, log_data-ranges_{avg,max,min,std_deviation} | items 1 to 4 above |

No column is a function of the label.

**Variants** (BA on the clean 50/50 split; there is no feature with any binary probe >= 0.95 in any variant)

| variant | features | dup % | clean rows | best single feature (bin) | classes isolated (one-vs-rest >= 0.99) | tree8 bin / multi |
|---|---|---|---|---|---|---|
| A_ids: identifiers, label texts, lists dropped (about what `prep_cic2025.py` kept) | 71 | 35.1 | 147,376 | time-delta_min binned lookup 0.942 | none (web by ttl_min 0.986) | 0.972 / 0.914 |
| B_noSensorValues | 67 | 35.1 | 147,298 | time-delta_min binned 0.943 | none | 0.972 / 0.914 |
| C_networkOnly (diagnostic: all log_* removed) | 63 | 35.2 | 147,263 | time-delta_min binned 0.943 | none | 0.973 / 0.911 |
| D: B minus TTL | 63 | 35.1 | 147,297 | time-delta_min binned 0.943 | none | 0.972 / 0.913 |
| E: B minus time deltas | 63 | 56.9 | 97,066 | window-size_min lookup 0.934 | web by ttl_min 0.991 | 0.987 / 0.855 |
| **F_strict: B minus TTL, time deltas, frame sizes (recommended)** | **55** | **57.7** | **95,091** | window-size_min lookup 0.936; packets_all_count stump 0.852 | none | **0.978 / 0.834** |

- Top 5 in F (from `out/tables.md`):
  - stump: packets_all_count 0.852, packets_dst_count 0.852, ports_all_count 0.838, tcp-flags_avg 0.838,
    ports_src_count 0.831;
  - exact lookup: window-size_min 0.936, ports_all_count 0.877, ports_src_count 0.873, tcp-flags_std_deviation
    0.871, packets_all_count 0.869;
  - depth-8 tree importances: packets_all_count 0.56, mss_min 0.19, window-size_std 0.09.
- These are TCP header fields and traffic volume. Plausible attack-tool signatures, not capture artefacts.
- In B, benign windows are unique only through their continuous time deltas. Without them (E, F), benign
  collapses from 66,891 to 22,273 clean rows, and conflicts rise to 942 rows. Most of those are recon or
  benign windows that look like each other.
- Device probe (F, `out/cic_iiot2025_F_strict_device_probe.csv`):
  - The device is only weakly recoverable from the features: depth-8 tree BA 0.27 over 38 devices, chance 0.03.
  - The device alone gives a multiclass lookup BA of 0.36 and binary 0.66. It is not a shortcut.

**Splits for F** (random 60/20/20 by class; cross-split identical rows: 0 for all three splits; no class has fewer than 100 rows in any split)

| class | clean | random train / val / test | per-class chronological train / val / test |
|---|---|---|---|
| recon | 23,092 | 13,855 / 4,619 / 4,618 | same sizes |
| benign | 22,273 | 13,364 / 4,454 / 4,455 | same |
| dos | 17,383 | 10,430 / 3,476 / 3,477 | same |
| ddos | 15,911 | 9,547 / 3,182 / 3,182 | same |
| malware | 6,714 | 4,028 / 1,343 / 1,343 | same |
| mitm | 6,688 | 4,013 / 1,337 / 1,338 | same |
| web | 1,765 | 1,059 / 353 / 353 | same |
| bruteforce | 1,265 | 759 / 253 / 253 | same |

- **Per-class chronological split.** Because each sub-attack is its own run, 29 sub-attacks occur only in val
  or test (13,443 rows; `out/cic_iiot2025_F_strict_time_split_label4.csv`):
  - ddos: 14 (for example synonymousip and slowloris);
  - dos: 12;
  - mitm: impersonation;
  - web: backdoor-upload and command-injection.

  It is therefore a partly "unseen sub-attack" test: a useful robustness check, but not the main split. Benign
  is split within its single hour.
- **Global chronological split: not usable.** Benign (September) falls entirely into val and test, and every
  attack class into train or val.

**Recommendation: usable after fixes; take it as the substitute dataset.**

- Variant **F_strict**, 55 features, 95,091 clean rows, 8 classes.
- The random split is the main split; the per-class chronological split is the robustness check.
- It has no trivial shortcut once the two capture artefacts are removed. It is harder than X-IIoTID for
  multiclass (tree8 0.834 vs 0.964).
- Caveats to state in the paper:
  1. Benign comes from one hour on one day, with a different capture configuration than the attacks. We removed
     the two configuration differences we could detect (timestamp resolution and padding). Others cannot be
     ruled out, so binary benign-vs-attack results measure in part the separation of capture sessions, and should
     be reported with this caveat and next to the single-feature baselines.
  2. Multiclass separation among attacks is less exposed (they share the attack capture setup, except web).
  3. Results are not comparable with numbers reported on the full feature set, since 36 columns are removed.
  4. Web (1,765) and bruteforce (1,265) are the smallest classes: report them with intervals.
- Note: paper 3 used `cic_iiot_2025_1s.csv`, which keeps time deltas, frame sizes, TTL and sensor values, i.e.
  both capture artefacts. Nothing there was changed.
- For the phase-3 registry (`paper4/train/p4data.py`, not edited here): `src="cic_iiot2025"`,
  `variant="F_strict"`, `split="random"`, `normal="benign"`. A robustness entry uses `split="time_per_class"`.

---

## Cross-cutting decisions for phase 2

- Splits: the clean table of the chosen variant, random 60/20/20 stratified by class (seed 0) as the main split.
  Where a timestamp exists (X-IIoTID, WUSTL), the per-class chronological split is a robustness check. Splits are
  stored in `out/<ds>_<variant>_splits.npz` (raw CSV row numbers) and loaded with `prep.get_split`.
- Classes with fewer than 100 rows in a split must be reported with intervals, or merged. The rule must be fixed
  before training.
- Every result table should show the best single-feature baseline (from `*_shortcuts.csv`) next to the models.
- Open decisions for the author:
  1. Edge-IIoTset: rebuild from pcaps, or use the reduced subset B with caveats?
  2. WUSTL-IIoT-2021: keep as a sanity workload only, or drop?
  3. CICIoT2023: re-download a reproducible sample, or the official release?
  4. CIC IIoT 2025: accept F_strict as the substitute dataset, with the capture-session caveat on binary results
     (section 5)? Its per-class chronological split is a further robustness check.
